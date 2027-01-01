//! A hosted environment's shell that survives the network (#3827): the
//! connection logic of plain `cw shell`, without the terminal, so every
//! client runs the same loop (#3825).
//!
//! The shell is an unnamed daemon session launched with a 10-minute grace:
//! after a drop (sleep, a Wi-Fi change) it is reattached from its output
//! offset and nothing is lost; it ends with `exit`, and the daemon ends it
//! once no client has been attached for 10 minutes, so abandoned shells don't
//! pile up. Each attachment goes over the environment's tailnet first (direct
//! UDP, then peer relay, then DERP) and over the API only when the tailnet
//! cannot carry it.
//!
//! A client brings a [`ShellTerminal`]: where keys come from, where output
//! goes, and how its user is told what the connection does.

use std::future::Future;
use std::time::{Duration, Instant};

use crate::tailnet_session::{EnvironmentTailnet, TailnetPathReport};
use crate::{
    AttachSessionOpen, AttachSessionRequest, AttachSessionResize, ClientError, CodewireClient,
    EnvironmentSession, EnvironmentSessionAttachment, EnvironmentSessionState,
    LaunchSessionRequest, SshTransportMode, attach_session_request, attach_session_response,
};
pub use input_stream::{InputNotice, InputStream};
use restart::ServerAnswer as _;

/// How long the shell keeps running with no client attached (owner,
/// 2026-11-01, on #3827), and so how long a client keeps trying to reattach
/// after a drop.
pub const SHELL_GRACE: Duration = Duration::from_secs(10 * 60);

/// How soon a shell on the API fallback tries the tailnet again, and how far
/// apart the tries grow. The API is the last resort (owner, 2026-11-01, on
/// #3827), and a fallback can come from a failure that has already cleared:
/// a long network cut lands here as soon as the network returns (#3895).
pub const TAILNET_RETRY_FIRST: Duration = Duration::from_secs(5);
const TAILNET_RETRY_LIMIT: Duration = Duration::from_secs(60);

/// How long a first tailnet connection waits for direct UDP before it says
/// which path it is on; every connection starts on DERP and usually moves to
/// direct UDP within this time.
pub const TAILNET_DIRECT_WAIT: Duration = Duration::from_secs(2);

/// Far longer than the server takes: it answers on opening, and its heartbeat
/// is 15 s.
const API_ATTACH_ANSWER_WAIT: Duration = Duration::from_secs(30);

/// An attachment that lasted this long was a working connection, so the next
/// drop is a new one even if the session printed nothing.
const RECONNECT_STAYED_UP: Duration = Duration::from_secs(30);

/// Paces reattachments to a hosted shell while the connection is down. Only an
/// attachment that stayed up for [`RECONNECT_STAYED_UP`] or carried new output
/// starts a fresh reconnect window and notice; a flapping attachment neither
/// spams [`ShellNotice::Reconnecting`] nor extends [`SHELL_GRACE`].
#[derive(Default)]
struct ReconnectPacing {
    dropped_at: Option<tokio::time::Instant>,
    attached_at: Option<tokio::time::Instant>,
    last_output_offset: u64,
    attempt: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LostDecision {
    notify: bool,
    recovered: bool,
    wait: Duration,
}

impl ReconnectPacing {
    fn reconnecting(&self) -> bool {
        self.dropped_at.is_some()
    }

    fn attached(&mut self) {
        self.attached_at = Some(tokio::time::Instant::now());
    }

    fn restarted(&mut self) {
        self.dropped_at = Some(tokio::time::Instant::now());
        self.attached_at = None;
        self.attempt = self.attempt.max(1);
    }

    fn switched_to_tailnet(&mut self, output_offset: u64) {
        if self.check_recovered(output_offset) {
            self.dropped_at = None;
            self.attempt = 0;
        }
        self.attached_at = None;
        self.last_output_offset = output_offset;
    }

    fn lost(&mut self, output_offset: u64) -> Option<LostDecision> {
        let recovered = self.check_recovered(output_offset);
        self.attached_at = None;
        if recovered {
            self.dropped_at = None;
            self.attempt = 0;
        }
        self.last_output_offset = output_offset;
        let since = *self
            .dropped_at
            .get_or_insert_with(tokio::time::Instant::now);
        if since.elapsed() >= SHELL_GRACE {
            return None;
        }
        let notify = self.attempt == 0;
        self.attempt += 1;
        Some(LostDecision {
            notify,
            recovered,
            wait: Duration::from_millis(250 * u64::from(self.attempt.min(8))),
        })
    }

    fn check_recovered(&self, output_offset: u64) -> bool {
        let stayed_up = self
            .attached_at
            .is_some_and(|attached| attached.elapsed() >= RECONNECT_STAYED_UP);
        stayed_up || output_offset > self.last_output_offset
    }
}

/// Transport operations used by [`run_session_loop`]: attaching, detecting API
/// fallback, waiting for the tailnet to return, and evicting a stale tailnet
/// handle on interruption.
trait ShellTransport {
    type Tailnet;

    fn attach(
        &mut self,
        open: AttachSessionOpen,
    ) -> impl Future<Output = Result<(EnvironmentSessionAttachment, Via), HostedShellError>>;

    fn on_api_fallback(&self) -> anyhow::Result<bool>;

    fn tailnet_again(&self, retry_after: Duration) -> impl Future<Output = Self::Tailnet>;

    fn install_tailnet(&mut self, tailnet: Self::Tailnet);

    fn evict_interrupted(&mut self) -> Result<(), HostedShellError>;
}

struct LiveTransport<'a> {
    client: &'a CodewireClient,
    org_id: &'a str,
    environment_id: &'a str,
    tailnet: Option<EnvironmentTailnet>,
    /// Speculative tailnet connection started concurrently with
    /// `launch_session`, consumed by the first attach.
    preconnect: Option<(
        Result<EnvironmentTailnet, anyhow::Error>,
        tokio::time::Instant,
    )>,
}

impl ShellTransport for LiveTransport<'_> {
    type Tailnet = EnvironmentTailnet;

    fn attach(
        &mut self,
        open: AttachSessionOpen,
    ) -> impl Future<Output = Result<(EnvironmentSessionAttachment, Via), HostedShellError>> {
        let preconnect = self.preconnect.take();
        attach_with_preconnect(self.client, open, &mut self.tailnet, preconnect)
    }

    fn on_api_fallback(&self) -> anyhow::Result<bool> {
        on_api_fallback(&self.tailnet)
    }

    fn tailnet_again(&self, retry_after: Duration) -> impl Future<Output = EnvironmentTailnet> {
        tailnet_again(self.client, self.org_id, self.environment_id, retry_after)
    }

    fn install_tailnet(&mut self, tailnet: EnvironmentTailnet) {
        self.tailnet = Some(tailnet);
    }

    fn evict_interrupted(&mut self) -> Result<(), HostedShellError> {
        evict_interrupted_tailnet(&mut self.tailnet)
    }
}

/// Evict a tailnet handle after an interrupted attachment so the next try
/// rebuilds a fresh tailnet or falls back to the API instead of reusing a
/// half-dead SSH handle whose `is_closed()` has not flipped yet. If the
/// coordinator already refused this client, surface that refusal instead.
fn evict_interrupted_tailnet(
    tailnet: &mut Option<EnvironmentTailnet>,
) -> Result<(), HostedShellError> {
    if let Some(refused) = tailnet.as_ref().and_then(EnvironmentTailnet::refusal) {
        return Err(HostedShellError::Client(refused));
    }
    *tailnet = None;
    Ok(())
}

/// Why a hosted shell or an attachment failed.
#[derive(Debug, thiserror::Error)]
pub enum HostedShellError {
    /// The server's answer, for the client to word.
    #[error(transparent)]
    Client(ClientError),
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// The path an attachment took.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Via {
    /// The tailnet; its path, if it could be read.
    Tailnet(Option<TailnetPathReport>),
    /// The API, and why not the tailnet.
    Api { tailnet_unavailable: String },
}

/// What a hosted shell tells its user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShellNotice {
    /// An attachment opened, over this path.
    Attached(Via),
    /// The connection dropped; reconnecting to the same shell. Once per drop.
    Reconnecting,
    /// After a reattach: the keys typed during the drop were sent again, or
    /// were lost (#3993).
    Input(InputNotice),
    /// The environment is restarting, such as when its runtime is replaced
    /// (#4342); the shell waits for it. Once per restart.
    Restarting,
}

/// The local end of a hosted shell: where its keys come from, where its
/// output goes, and what its user is told.
pub trait ShellTerminal {
    type Keys: TerminalKeys;
    type Sizes: TerminalSizes;
    type Output: TerminalOutput;

    /// Take the terminal for one attachment. Dropping the parts, keys first,
    /// gives it back, between attachments as well as at the end.
    #[allow(clippy::type_complexity)]
    fn attach(
        &mut self,
    ) -> impl Future<Output = anyhow::Result<AttachedTerminal<Self::Keys, Self::Sizes, Self::Output>>>;

    fn notice(&mut self, notice: ShellNotice);
}

/// The terminal during one attachment, in parts that run independently.
pub struct AttachedTerminal<K, S, O> {
    pub keys: K,
    pub sizes: S,
    pub output: O,
}

pub trait TerminalKeys {
    /// The next keys, or `None` once no more can come.
    fn read(&mut self) -> impl Future<Output = Option<Vec<u8>>>;
}

pub trait TerminalSizes {
    /// The size now, if the terminal has one.
    fn current(&mut self) -> Option<(u16, u16)>;

    /// The next size it changed to, if it can say.
    fn changed(&mut self) -> impl Future<Output = Option<(u16, u16)>>;
}

pub trait TerminalOutput {
    /// Show the shell's output.
    fn write(&mut self, data: &[u8]) -> impl Future<Output = std::io::Result<()>>;
}

/// The shell to launch: its command, environment and terminal.
pub struct ShellLaunch {
    pub command: Vec<String>,
    pub env: std::collections::BTreeMap<String, String>,
    pub term: String,
    pub columns: u16,
    pub rows: u16,
}

/// Launch the shell and run it to its end. Returns its exit status.
pub async fn run(
    client: &CodewireClient,
    org_id: &str,
    environment_id: &str,
    launch: ShellLaunch,
    terminal: &mut impl ShellTerminal,
) -> Result<i32, HostedShellError> {
    let ask = || restart::ask_environment(client, org_id, environment_id);
    let request = LaunchSessionRequest {
        org_id: org_id.into(),
        environment_id: environment_id.into(),
        command: launch.command,
        env: launch.env.into_iter().collect(),
        pty: true,
        term: launch.term,
        columns: launch.columns.into(),
        rows: launch.rows.into(),
        end_after_detached_seconds: SHELL_GRACE.as_secs() as u32,
        ..Default::default()
    };
    // Overlap tailnet setup (coordinator, DERP, WireGuard, SSH, direct UDP)
    // with `launch_session` so they pay max(launch, tailnet) instead of the
    // sum, and direct UDP gets a head start before attaching. If `launch` fails
    // or has to wait through an environment restart, the speculative tailnet
    // attempt is discarded immediately.
    let mode = SshTransportMode::from_env()?;
    let connect_started = tokio::time::Instant::now();
    let restarted = std::cell::Cell::new(false);
    let launch_fut = restart::through_restart(
        &ask,
        || {
            restarted.set(true);
            terminal.notice(ShellNotice::Restarting);
        },
        || async {
            client
                .launch_session(request.clone())
                .await
                .map_err(HostedShellError::Client)
        },
    );
    let (launched, preconnect) = if mode == SshTransportMode::WebSocket {
        (launch_fut.await?, None)
    } else {
        let (launched, preconnected) = launch_and_preconnect(
            launch_fut,
            || restarted.get(),
            EnvironmentTailnet::connect(client, org_id, environment_id),
        )
        .await?;
        (
            launched,
            preconnected.map(|result| (result, connect_started)),
        )
    };
    let session_id = launched
        .session
        .as_option()
        .map(|session| session.session_id.clone())
        .ok_or_else(|| anyhow::anyhow!("the launched shell has no session id"))?;

    let mut transport = LiveTransport {
        client,
        org_id,
        environment_id,
        tailnet: None,
        preconnect,
    };
    run_session_loop(
        org_id,
        environment_id,
        &session_id,
        terminal,
        &mut transport,
        &ask,
    )
    .await
}

/// Runs `launch` and `preconnect` concurrently:
/// - If `launch` fails first, cancels `preconnect` immediately and returns the
///   launch error.
/// - If `launch` succeeds after waiting through a restart (`restarted()` is
///   true), discards any pre-restart `preconnect` result so the caller dials
///   the restarted Pod fresh.
/// - Otherwise returns both once complete.
async fn launch_and_preconnect<L, E, P, FLaunch, FPre>(
    launch: FLaunch,
    restarted: impl Fn() -> bool,
    preconnect: FPre,
) -> Result<(L, Option<P>), E>
where
    FLaunch: Future<Output = Result<L, E>>,
    FPre: Future<Output = P>,
{
    tokio::pin!(launch);
    tokio::pin!(preconnect);
    let mut preconnected: Option<P> = None;
    loop {
        tokio::select! {
            launched = &mut launch => {
                let launched = launched?;
                if restarted() {
                    return Ok((launched, None));
                }
                let ready = match preconnected {
                    Some(value) => value,
                    None => preconnect.await,
                };
                return Ok((launched, Some(ready)));
            }
            ready = &mut preconnect, if preconnected.is_none() => {
                preconnected = Some(ready);
            }
        }
    }
}

async fn run_session_loop<T, Ask, Asked>(
    org_id: &str,
    environment_id: &str,
    session_id: &str,
    terminal: &mut impl ShellTerminal,
    transport: &mut T,
    ask: &Ask,
) -> Result<i32, HostedShellError>
where
    T: ShellTransport,
    Ask: Fn() -> Asked,
    Asked: Future<Output = restart::EnvironmentAnswer>,
{
    let mut output_offset = 0;
    let mut input_stream = InputStream::default();
    let mut pacing = ReconnectPacing::default();
    let mut retry_after = TAILNET_RETRY_FIRST;
    loop {
        let (stream, input_offset) = input_stream.open();
        let open = AttachSessionOpen {
            org_id: org_id.into(),
            environment_id: environment_id.into(),
            session_id: session_id.to_owned(),
            output_offset,
            input_stream: stream,
            input_offset,
            ..Default::default()
        };
        let mut attached_over_tailnet = false;
        let pumped = match transport.attach(open).await {
            Ok((attachment, via)) => {
                attached_over_tailnet = matches!(via, Via::Tailnet(_));
                terminal.notice(ShellNotice::Attached(via));
                pacing.attached();
                let on_fallback = transport.on_api_fallback()?;
                let back = async {
                    if !on_fallback {
                        return std::future::pending().await;
                    }
                    transport.tailnet_again(retry_after).await
                };
                pump(attachment, output_offset, &mut input_stream, terminal, back).await?
            }
            Err(error) => {
                // A restart is waited out and doesn't count as a lost network
                // (#4342): its time can outlast SHELL_GRACE, and the
                // environment's daemon starts after it, so the next reattach
                // is paced as after a drop.
                if restart::failed_for_restart(ask, &error).await {
                    terminal.notice(ShellNotice::Restarting);
                    restart::wait_for_restart(ask).await?;
                    transport.evict_interrupted()?;
                    pacing.restarted();
                    continue;
                }
                // After a drop only the network is worth trying again; any
                // other answer, such as the session gone, is the server's.
                let network = error
                    .server_answer()
                    .is_none_or(restart::is_network_failure);
                if !pacing.reconnecting() || !network {
                    return Err(error);
                }
                tracing::debug!(error = %error_chain(&error), "reattach failed");
                Pumped::Interrupted { output_offset }
            }
        };
        match pumped {
            Pumped::Ended(Ok(status)) => return Ok(status),
            Pumped::Ended(Err(reason)) => {
                return Err(anyhow::anyhow!("the shell ended: {reason}").into());
            }
            Pumped::Interrupted {
                output_offset: next,
            } => {
                transport.evict_interrupted()?;
                output_offset = next;
                let Some(lost) = pacing.lost(output_offset) else {
                    return Err(anyhow::anyhow!(
                        "the connection to the environment was lost for 10 minutes; the shell has ended"
                    )
                    .into());
                };
                if attached_over_tailnet && lost.recovered {
                    retry_after = TAILNET_RETRY_FIRST;
                }
                if lost.notify {
                    terminal.notice(ShellNotice::Reconnecting);
                }
                tokio::time::sleep(lost.wait).await;
            }
            Pumped::TailnetBack {
                output_offset: next,
                tailnet: connected,
            } => {
                output_offset = next;
                pacing.switched_to_tailnet(output_offset);
                transport.install_tailnet(connected);
                // Longer next time, if this attachment lands on the API again.
                retry_after = next_retry(retry_after);
            }
        }
    }
}

fn error_chain(error: &HostedShellError) -> String {
    match error {
        HostedShellError::Client(error) => error.to_string(),
        HostedShellError::Other(error) => format!("{error:#}"),
    }
}

/// Attach to a hosted environment's session over its tailnet first: direct
/// UDP, then peer relay, then DERP (#3827). The API carries it only when the
/// tailnet cannot, and the result says which path it took and why.
/// `CW_SSH_TRANSPORT=tailnet` refuses the API fallback;
/// `CW_SSH_TRANSPORT=websocket` skips the tailnet.
pub async fn attach(
    client: &CodewireClient,
    open: AttachSessionOpen,
    tailnet: &mut Option<EnvironmentTailnet>,
) -> Result<(EnvironmentSessionAttachment, Via), HostedShellError> {
    attach_with_preconnect(client, open, tailnet, None).await
}

async fn attach_with_preconnect(
    client: &CodewireClient,
    open: AttachSessionOpen,
    tailnet: &mut Option<EnvironmentTailnet>,
    preconnect: Option<(
        Result<EnvironmentTailnet, anyhow::Error>,
        tokio::time::Instant,
    )>,
) -> Result<(EnvironmentSessionAttachment, Via), HostedShellError> {
    let mode = SshTransportMode::from_env()?;
    let fallback = if mode == SshTransportMode::WebSocket {
        "CW_SSH_TRANSPORT=websocket".to_owned()
    } else {
        if let Some(refused) = tailnet.as_ref().and_then(EnvironmentTailnet::refusal) {
            return Err(HostedShellError::Client(refused));
        }
        if tailnet.as_ref().is_some_and(EnvironmentTailnet::is_closed) {
            *tailnet = None;
        }
        let mut reason = None;
        let mut fresh_connect_started = None;
        if tailnet.is_none() {
            let (connect_result, started) = match preconnect {
                Some((result, started)) => (result, started),
                None => {
                    let started = tokio::time::Instant::now();
                    (
                        EnvironmentTailnet::connect(client, &open.org_id, &open.environment_id)
                            .await,
                        started,
                    )
                }
            };
            match connect_result {
                Ok(connected) => {
                    fresh_connect_started = Some(started);
                    *tailnet = Some(connected);
                }
                Err(error) if mode == SshTransportMode::Tailnet => {
                    return Err(error
                        .context("tailnet attach (CW_SSH_TRANSPORT=tailnet)")
                        .into());
                }
                Err(error) => reason = Some(format!("{error:#}")),
            }
        }
        if let Some(connected) = tailnet.as_ref() {
            // Open the session attachment immediately without blocking on
            // direct UDP first: WireGuard rides DERP and upgrades to direct
            // UDP in parallel with the SSH channel open and daemon answer.
            match connected.attach(open.clone()).await {
                Ok(attachment) => {
                    if let Some(started) = fresh_connect_started {
                        let remaining = TAILNET_DIRECT_WAIT.saturating_sub(started.elapsed());
                        if !remaining.is_zero() {
                            connected.wait_for_direct(remaining).await.ok();
                        }
                    }
                    return Ok((attachment, Via::Tailnet(connected.path().ok())));
                }
                Err(error) if mode == SshTransportMode::Tailnet => {
                    if let Some(refused) = connected.refusal() {
                        return Err(HostedShellError::Client(refused));
                    }
                    *tailnet = None;
                    return Err(HostedShellError::Client(error));
                }
                Err(error) => {
                    if let Some(refused) = connected.refusal() {
                        return Err(HostedShellError::Client(refused));
                    }
                    *tailnet = None;
                    reason = Some(error.message().to_owned());
                }
            }
        }
        reason.unwrap_or_else(|| "the tailnet is unavailable".into())
    };
    let attachment = attach_over_api(client, open)
        .await
        .map_err(HostedShellError::Client)?;
    Ok((
        attachment,
        Via::Api {
            tailnet_unavailable: fallback,
        },
    ))
}

/// Attach over the API, once the server has answered: only then is the
/// session reached, whatever the stream says about itself (#3895).
pub async fn attach_over_api(
    client: &CodewireClient,
    open: AttachSessionOpen,
) -> Result<EnvironmentSessionAttachment, ClientError> {
    let mut attachment = client.attach_session(open).await?;
    attachment.wait_for_answer(API_ATTACH_ANSWER_WAIT).await?;
    Ok(attachment)
}

/// Whether an attachment that has just opened came in over the API because
/// the tailnet failed, rather than because `CW_SSH_TRANSPORT` asked for it.
pub fn on_api_fallback(tailnet: &Option<EnvironmentTailnet>) -> anyhow::Result<bool> {
    Ok(tailnet.is_none() && SshTransportMode::from_env()? == SshTransportMode::Auto)
}

/// The tailnet, tried until it connects: after `first`, then at growing
/// intervals.
pub async fn tailnet_again(
    client: &CodewireClient,
    org_id: &str,
    environment_id: &str,
    first: Duration,
) -> EnvironmentTailnet {
    keep_trying(first, || async {
        let connected = EnvironmentTailnet::connect(client, org_id, environment_id).await?;
        connected.wait_for_direct(TAILNET_DIRECT_WAIT).await.ok();
        anyhow::Ok(connected)
    })
    .await
}

/// Runs `attempt` after `first`, then at growing intervals, until it succeeds.
async fn keep_trying<T, F, Attempt>(first: Duration, mut attempt: F) -> T
where
    F: FnMut() -> Attempt,
    Attempt: Future<Output = anyhow::Result<T>>,
{
    let mut delay = first;
    loop {
        tokio::time::sleep(delay).await;
        match attempt().await {
            Ok(value) => return value,
            Err(error) => {
                tracing::debug!(error = %format!("{error:#}"), "tailnet retry failed");
            }
        }
        delay = next_retry(delay);
    }
}

pub fn next_retry(delay: Duration) -> Duration {
    (delay * 2).min(TAILNET_RETRY_LIMIT)
}

/// Whether a session has ended, by its state.
pub fn session_has_ended(session: &EnvironmentSession) -> bool {
    matches!(
        session.state.as_known(),
        Some(
            EnvironmentSessionState::Stopped
                | EnvironmentSessionState::Exited
                | EnvironmentSessionState::Failed
                | EnvironmentSessionState::Interrupted
        )
    )
}

/// How one attachment ended.
#[derive(Debug, PartialEq)]
enum Pumped<T> {
    /// The shell ended; its exit status, or the session's reason.
    Ended(Result<i32, String>),
    /// The connection dropped; reattach from here.
    Interrupted { output_offset: u64 },
    /// The tailnet came back while on the API; reattach over it from here.
    TailnetBack { output_offset: u64, tailnet: T },
}

/// Carry one attachment: keys in, output out, resizes; every byte passes
/// through. It ends early if `tailnet_back` completes.
async fn pump<T>(
    mut attachment: EnvironmentSessionAttachment,
    mut output_offset: u64,
    input_stream: &mut InputStream,
    terminal: &mut impl ShellTerminal,
    tailnet_back: impl Future<Output = T>,
) -> Result<Pumped<T>, HostedShellError> {
    tokio::pin!(tailnet_back);
    let input = attachment.input_handle();
    let AttachedTerminal {
        mut keys,
        mut sizes,
        mut output,
    } = terminal.attach().await?;
    if let Some((columns, rows)) = sizes.current() {
        let _ = input.send(resize(columns, rows)).await;
    }
    input_stream.attaching();
    let mut keys_open = true;
    let pumped = loop {
        tokio::select! {
            tailnet = &mut tailnet_back => break Pumped::TailnetBack { output_offset, tailnet },
            read = keys.read(), if keys_open => match read {
                None => keys_open = false,
                Some(keys) => {
                    if let Some(request) = input_stream.typed(keys, Instant::now())
                        && input.send(request).await.is_err()
                    {
                        break Pumped::Interrupted { output_offset };
                    }
                }
            },
            size = sizes.changed() => {
                if let Some((columns, rows)) = size {
                    let _ = input.send(resize(columns, rows)).await;
                }
            }
            event = attachment.next_output() => match event {
                Ok(Some(response)) => match response.event {
                    Some(attach_session_response::Event::Output(chunk)) => {
                        output.write(&chunk.data).await.map_err(anyhow::Error::from)?;
                        output_offset = chunk.next_offset;
                    }
                    Some(attach_session_response::Event::HistoryGap(gap)) => {
                        output_offset = gap.retained_start_offset;
                    }
                    Some(attach_session_response::Event::Status(status)) => {
                        let written = status.session.as_option().and_then(|session| session.input_end_offset);
                        let (requests, notices) = input_stream.status(written, Instant::now());
                        let mut sent = true;
                        for request in requests {
                            sent &= input.send(request).await.is_ok();
                        }
                        for notice in notices {
                            terminal.notice(ShellNotice::Input(notice));
                        }
                        if !sent {
                            break Pumped::Interrupted { output_offset };
                        }
                        if let Some(session) = status.session.as_option()
                            && session_has_ended(session)
                        {
                            break Pumped::Ended(match session.exit_code {
                                Some(code) => Ok(code),
                                None => Err(session.status_message.clone()),
                            });
                        }
                    }
                    None => {}
                },
                Ok(None) => break Pumped::Interrupted { output_offset },
                Err(error) if error.is_retryable_transport_interruption() => {
                    break Pumped::Interrupted { output_offset };
                }
                Err(error) => return Err(HostedShellError::Client(error)),
            },
        }
    };
    drop(keys);
    drop(sizes);
    drop(output);
    Ok(pumped)
}

fn resize(columns: u16, rows: u16) -> AttachSessionRequest {
    AttachSessionRequest {
        input: Some(attach_session_request::Input::Resize(Box::new(
            AttachSessionResize {
                columns: columns.into(),
                rows: rows.into(),
                ..Default::default()
            },
        ))),
        ..Default::default()
    }
}

#[path = "hosted_shell/input_stream.rs"]
mod input_stream;
#[cfg(test)]
#[path = "hosted_shell/reconnect_tests.rs"]
mod reconnect_tests;
#[path = "hosted_shell/restart.rs"]
pub mod restart;
#[path = "hosted_shell/terminal_reports.rs"]
mod terminal_reports;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn the_tailnet_is_tried_at_growing_intervals_until_it_connects() {
        let started = tokio::time::Instant::now();
        let mut tries = Vec::new();
        let value = keep_trying(TAILNET_RETRY_FIRST, || {
            tries.push(started.elapsed().as_secs());
            let attempt = tries.len();
            async move {
                if attempt < 6 {
                    anyhow::bail!("not yet");
                }
                Ok(attempt)
            }
        })
        .await;
        assert_eq!(value, 6);
        assert_eq!(tries, [5, 15, 35, 75, 135, 195], "capped at one a minute");
    }

    /// A terminal with no keys and no size, which discards output.
    struct Detached;

    impl ShellTerminal for Detached {
        type Keys = Detached;
        type Sizes = Detached;
        type Output = Detached;

        async fn attach(
            &mut self,
        ) -> anyhow::Result<AttachedTerminal<Detached, Detached, Detached>> {
            Ok(AttachedTerminal {
                keys: Detached,
                sizes: Detached,
                output: Detached,
            })
        }

        fn notice(&mut self, _: ShellNotice) {}
    }

    impl TerminalKeys for Detached {
        async fn read(&mut self) -> Option<Vec<u8>> {
            None
        }
    }

    impl TerminalSizes for Detached {
        fn current(&mut self) -> Option<(u16, u16)> {
            None
        }

        async fn changed(&mut self) -> Option<(u16, u16)> {
            std::future::pending().await
        }
    }

    impl TerminalOutput for Detached {
        async fn write(&mut self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn output(next_offset: u64) -> Result<crate::AttachSessionResponse, crate::ClientError> {
        Ok(crate::AttachSessionResponse {
            event: Some(attach_session_response::Event::Output(Box::new(
                crate::EnvironmentSessionOutputChunk {
                    next_offset,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        })
    }

    #[tokio::test(start_paused = true)]
    async fn a_shell_on_the_api_moves_at_its_output_offset_when_the_tailnet_is_back() {
        let (sender, outputs) = tokio::sync::mpsc::channel(4);
        sender.send(output(7)).await.unwrap();
        let back = async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            "tailnet"
        };
        let attachment = EnvironmentSessionAttachment::from_output(outputs);
        let pumped = pump(
            attachment,
            0,
            &mut InputStream::default(),
            &mut Detached,
            back,
        )
        .await
        .unwrap();
        assert_eq!(
            pumped,
            Pumped::TailnetBack {
                output_offset: 7,
                tailnet: "tailnet",
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_shell_with_no_tailnet_to_return_to_stays_until_its_connection_drops() {
        let (sender, outputs) = tokio::sync::mpsc::channel(4);
        sender.send(output(7)).await.unwrap();
        let carrier = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(600)).await;
            sender.send(output(9)).await.unwrap();
        });
        let attachment = EnvironmentSessionAttachment::from_output(outputs);
        let back = std::future::pending::<()>();
        let pumped = pump(
            attachment,
            0,
            &mut InputStream::default(),
            &mut Detached,
            back,
        )
        .await
        .unwrap();
        carrier.await.unwrap();
        assert_eq!(pumped, Pumped::Interrupted { output_offset: 9 });
    }

    #[test]
    fn a_failed_switch_waits_longer_before_the_next() {
        assert_eq!(next_retry(TAILNET_RETRY_FIRST), Duration::from_secs(10));
        assert_eq!(next_retry(TAILNET_RETRY_LIMIT), TAILNET_RETRY_LIMIT);
    }

    #[tokio::test(start_paused = true)]
    async fn launch_and_preconnect_overlap_instead_of_running_serially() {
        let started = tokio::time::Instant::now();
        let (launched, preconnected) = launch_and_preconnect(
            async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                Ok::<_, &'static str>("session-1")
            },
            || false,
            async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                "tailnet-ready"
            },
        )
        .await
        .unwrap();
        assert_eq!(launched, "session-1");
        assert_eq!(preconnected, Some("tailnet-ready"));
        assert_eq!(
            started.elapsed(),
            Duration::from_millis(300),
            "launch and tailnet connect must overlap (max, not sum)"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn launch_and_preconnect_cancels_slow_tailnet_when_launch_fails_fast() {
        let started = tokio::time::Instant::now();
        let err = launch_and_preconnect(
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Err::<&'static str, _>("permission denied")
            },
            || false,
            async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                "never"
            },
        )
        .await
        .unwrap_err();
        assert_eq!(err, "permission denied");
        assert_eq!(started.elapsed(), Duration::from_millis(20));
    }

    #[tokio::test(start_paused = true)]
    async fn launch_and_preconnect_discards_pre_restart_tailnet() {
        let restarted = std::cell::Cell::new(false);
        let (launched, preconnected) = launch_and_preconnect(
            async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                restarted.set(true);
                Ok::<_, &'static str>("session-after-restart")
            },
            || restarted.get(),
            async { "stale-tailnet" },
        )
        .await
        .unwrap();
        assert_eq!(launched, "session-after-restart");
        assert_eq!(
            preconnected, None,
            "pre-restart tailnet handle must be discarded after a restart"
        );
    }

    #[tokio::test]
    async fn launch_and_preconnect_cancel_stops_coordinator_and_drops_tailnet_conn() {
        use russh::keys::PrivateKey;
        use russh::keys::ssh_key::private::Ed25519Keypair;

        let key = PrivateKey::from(Ed25519Keypair::from_seed(&[19; 32]));
        let host_key = key.public_key().to_openssh().unwrap();
        let (conn, weak_conn, coordinator_guard, coordinator_dropped, peer) =
            crate::tailnet_session::test_conn_and_coordinator();
        let (client_end, _stalled_server_end) = tokio::io::duplex(4096);
        let dialed_notify = std::sync::Arc::new(tokio::sync::Notify::new());
        let dialed_notify_tx = std::sync::Arc::clone(&dialed_notify);
        let dialed_notify_launch = std::sync::Arc::clone(&dialed_notify);

        let err = launch_and_preconnect(
            async move {
                // Wait until the speculative tailnet connect has spawned its
                // coordinator task and entered the SSH handshake, then fail
                // `launch_session` just as a real rejected or timed-out launch does.
                dialed_notify_launch.notified().await;
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
                Err::<&'static str, _>("launch_session failed")
            },
            || false,
            crate::tailnet_session::connect_with_dialer(
                || {
                    let host_key = host_key.clone();
                    async move { Ok(host_key) }
                },
                async move {
                    dialed_notify_tx.notify_one();
                    Ok(crate::tailnet_session::DialedSession {
                        stream: client_end,
                        coordinator_task: coordinator_guard,
                        conn,
                        peer,
                        environment_uuid: uuid::Uuid::new_v4(),
                        dial_timeout: Duration::from_secs(30),
                    })
                },
                |_conn, _uuid, _timeout| async { Err(anyhow::anyhow!("unexpected redial")) },
            ),
        )
        .await
        .err()
        .expect("launch error must be returned");
        assert_eq!(err, "launch_session failed");

        tokio::time::timeout(Duration::from_secs(2), coordinator_dropped)
            .await
            .expect("cancelling speculative preconnect must abort the coordinator task")
            .expect("coordinator task drop signal must fire");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while weak_conn.upgrade().is_some() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "cancelling speculative preconnect must drop Arc<Conn>"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}
