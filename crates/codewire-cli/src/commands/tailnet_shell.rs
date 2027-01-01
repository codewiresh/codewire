//! Plain `cw shell ENV` on a hosted environment (owner, 2026-11-01, on
//! #3827): a normal shell, like `ssh`, over the environment's tailnet: direct
//! UDP whenever it can work, then peer relay, then DERP.
//!
//! The shell is an unnamed daemon session launched with a 10-minute grace:
//! after a drop (sleep, a Wi-Fi change) this `cw shell` reattaches from its
//! output offset and nothing is lost; it ends with `exit`, and the daemon
//! ends it once no client has been attached for 10 minutes, so abandoned
//! shells don't pile up. No session name, started line or detach hint is
//! shown, and every key, Ctrl+B included, reaches the shell.
//! `cw shell --durable` keeps a named session that outlives the client.
//!
//! The connection logic is `codewire_client::hosted_shell`, shared with the
//! other clients (#3825); this is its terminal.

use std::io::{IsTerminal as _, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use codewire_client::hosted_shell::{
    self, AttachedTerminal, HostedShellError, InputNotice, SHELL_GRACE, ShellLaunch, ShellNotice,
    ShellTerminal, TerminalKeys, TerminalOutput, TerminalSizes, Via,
};
use codewire_client::tailnet_session::TailnetPath;
use codewire_client::{ClientError, CodewireClient, ErrorCode};
use tokio::io::AsyncWriteExt as _;

use super::platform_commands::display_client_error;
use super::sessions::{login_shell_command, login_shell_env, via_line_with_elapsed};
use crate::terminal_attach::{
    RawModeGuard, SessionScreen, TerminalInput, WindowSizeWatch, eprint_terminal_notice,
    terminal_input, terminal_size, write_terminal_notice,
};

/// An attachment that lasted this long was a working connection, so the next
/// drop is a new one even if the session printed nothing.
const RECONNECT_STAYED_UP: Duration = Duration::from_secs(30);

/// Whether a failed call says nothing about the session: the server wasn't
/// reached or didn't answer in time. Any other failure is the server's answer,
/// such as access removed or the session gone, and ending there is right.
pub(crate) fn is_network_failure(error: &anyhow::Error) -> bool {
    error.downcast_ref::<ClientError>().is_some_and(|error| {
        error.is_retryable_transport_interruption() || error.code() == ErrorCode::DeadlineExceeded
    })
}

/// Paces an attachment to a hosted session while the network is down. The
/// session runs on in the environment, so a long cut is not a reason to leave
/// it (#3895): keep trying for as long as a plain shell would, then say how to
/// come back. A failing server looks the same as a dead network from here, so
/// this still ends: only output or a connection that stayed up starts it over.
#[derive(Default)]
pub(crate) struct ReconnectPacing {
    dropped_at: Option<Instant>,
    attached_at: Option<Instant>,
    last_output_offset: u64,
    attempt: u32,
}

impl ReconnectPacing {
    /// Whether a connection has dropped and not yet come back.
    pub(crate) fn reconnecting(&self) -> bool {
        self.dropped_at.is_some()
    }

    /// The server has answered this attachment.
    pub(crate) fn attached(&mut self) {
        self.attached_at = Some(Instant::now());
    }

    /// The environment runs again after a restart (#4342). Its daemon starts
    /// after it, so reattaching continues as after a drop, with the time to
    /// keep trying counted from now, and without saying the connection was
    /// lost.
    pub(crate) fn restarted(&mut self) {
        self.dropped_at = Some(Instant::now());
        self.attached_at = None;
        self.attempt = self.attempt.max(1);
    }

    /// The connection is lost at `output_offset`: how long to wait before the
    /// next try, or `None` once the time to keep trying has run out.
    pub(crate) fn lost(&mut self, output_offset: u64) -> Option<Duration> {
        let stayed_up = self
            .attached_at
            .take()
            .is_some_and(|attached| attached.elapsed() >= RECONNECT_STAYED_UP);
        if stayed_up || output_offset > self.last_output_offset {
            self.dropped_at = None;
            self.attempt = 0;
        }
        self.last_output_offset = output_offset;
        if self.dropped_at.get_or_insert_with(Instant::now).elapsed() >= SHELL_GRACE {
            return None;
        }
        if self.attempt == 0 {
            eprint_terminal_notice("[cw] connection lost; reconnecting to the same session");
        }
        self.attempt += 1;
        Some(Duration::from_millis(250 * u64::from(self.attempt.min(8))))
    }
}

/// The line before a hosted session that says which path it took: printed
/// at the first attachment, and at a reattachment only when the path
/// changed. A reattachment's line lands in the screen of whatever the
/// session runs, such as a full-screen agent (#5090).
#[derive(Default)]
pub(crate) struct PathLine {
    printed: Option<PathTaken>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PathTaken {
    Tailnet(Option<TailnetPath>),
    Api,
}

impl PathLine {
    pub(crate) fn print_with_elapsed(&mut self, via: &Via, elapsed: Option<Duration>) {
        let reattached = self.printed.is_some();
        if let Some(line) = self.next_with_elapsed(via, elapsed) {
            if reattached {
                eprint_terminal_notice(&line);
            } else {
                eprintln!("{line}");
            }
        }
    }

    /// The line to print for an attachment over `via`, if any.
    #[cfg(test)]
    fn next(&mut self, via: &Via) -> Option<String> {
        self.next_with_elapsed(via, None)
    }

    fn next_with_elapsed(&mut self, via: &Via, elapsed: Option<Duration>) -> Option<String> {
        let taken = match via {
            Via::Tailnet(report) => PathTaken::Tailnet(report.as_ref().map(|report| report.path)),
            Via::Api { .. } => PathTaken::Api,
        };
        (self.printed != Some(taken)).then(|| {
            self.printed = Some(taken);
            via_line_with_elapsed(via, elapsed)
        })
    }
}

/// Launch the shell and run it to its end, under a failed setup's warning
/// (#4767). Returns its exit status.
pub(crate) async fn run(
    client: &CodewireClient,
    org_id: &str,
    environment_id: &str,
    setup: Option<&super::sessions::setup::SetupSnapshot>,
    started: Instant,
) -> anyhow::Result<i32> {
    super::sessions::setup::ready_or_cached(client, org_id, environment_id, setup).await?;
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let (columns, rows) = interactive
        .then(terminal_size)
        .and_then(Result::ok)
        .unwrap_or((80, 24));
    let term = std::env::var("TERM")
        .ok()
        .filter(|term| !term.is_empty())
        .unwrap_or_else(|| "xterm-256color".into());
    let launch = ShellLaunch {
        command: login_shell_command(),
        env: login_shell_env(),
        term,
        columns,
        rows,
    };
    let mut terminal = ProcessTerminal::new(
        interactive,
        std::io::stdout().is_terminal(),
        std::io::stderr().is_terminal(),
    )
    .with_connect_started(started);
    let result = tokio::select! {
        result = hosted_shell::run(client, org_id, environment_id, launch, &mut terminal) => {
            result.map_err(display_hosted_shell_error)
        }
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("interrupted")),
    };
    // Restore alternate screen and terminal modes before returning so any `✗`
    // error rendered by the caller lands on a clean normal-screen line (#6927).
    terminal.release_screen();
    result
}

/// A hosted shell's failure, worded as `cw` words the server's answers.
pub(crate) fn display_hosted_shell_error(error: HostedShellError) -> anyhow::Error {
    match error {
        HostedShellError::Client(error) => display_client_error(error),
        HostedShellError::Other(error) => error,
    }
}

/// This process's terminal: raw mode while attached, keys from stdin, size
/// changes, and output to stdout; notices go to stderr. Tracks [`SessionScreen`]
/// across reattachments so leaving the shell restores alternate-screen and TUI
/// modes cleanly before diagnostics print (#6927).
struct ProcessTerminal {
    interactive: bool,
    stderr_is_terminal: bool,
    path_line: PathLine,
    connect_started: Option<Instant>,
    screen: Arc<Mutex<SessionScreen>>,
    raw: Option<RawModeGuard>,
}

impl ProcessTerminal {
    fn new(interactive: bool, stdout_is_terminal: bool, stderr_is_terminal: bool) -> Self {
        Self {
            interactive,
            stderr_is_terminal,
            path_line: PathLine::default(),
            connect_started: None,
            screen: Arc::new(Mutex::new(SessionScreen::new(
                interactive && stdout_is_terminal,
            ))),
            raw: None,
        }
    }

    fn with_connect_started(mut self, started: Instant) -> Self {
        self.connect_started = Some(started);
        self
    }

    fn release_screen(&mut self) {
        self.screen
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .release();
        self.raw = None;
    }

    #[cfg(test)]
    fn release_screen_to(&mut self, writer: &mut impl Write) {
        self.screen
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .release_to(writer);
    }

    fn emit_notice(&mut self, notice: ShellNotice, stderr: &mut impl Write) {
        let drawn = self
            .screen
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .drawn();
        match notice {
            ShellNotice::Attached(via) => {
                let elapsed = self.connect_started.take().map(|at| at.elapsed());
                if let Some(line) = self.path_line.next_with_elapsed(&via, elapsed) {
                    if drawn {
                        write_terminal_notice(stderr, &line, self.stderr_is_terminal);
                    } else {
                        let _ = writeln!(stderr, "{line}");
                        let _ = stderr.flush();
                    }
                }
            }
            ShellNotice::Reconnecting => {
                write_terminal_notice(
                    stderr,
                    "[cw] connection lost; reconnecting to the same shell",
                    self.stderr_is_terminal,
                );
            }
            ShellNotice::Restarting => {
                write_terminal_notice(
                    stderr,
                    "[cw] the environment is restarting; waiting for it",
                    self.stderr_is_terminal,
                );
            }
            ShellNotice::Input(InputNotice::Resent(keys)) => {
                write_terminal_notice(
                    stderr,
                    &format!("[cw] resent {keys} key(s) typed during the drop"),
                    self.stderr_is_terminal,
                );
            }
            ShellNotice::Input(InputNotice::Lost(keys)) => {
                write_terminal_notice(
                    stderr,
                    &format!("[cw] {keys} key(s) typed during the drop were lost"),
                    self.stderr_is_terminal,
                );
            }
        }
    }
}

impl Drop for ProcessTerminal {
    fn drop(&mut self) {
        self.release_screen();
    }
}

impl ShellTerminal for ProcessTerminal {
    type Keys = ProcessKeys;
    type Sizes = WindowSizeWatch;
    type Output = ProcessOutput;

    async fn attach(
        &mut self,
    ) -> anyhow::Result<AttachedTerminal<ProcessKeys, WindowSizeWatch, ProcessOutput>> {
        if self.interactive && self.raw.is_none() {
            self.raw = Some(RawModeGuard::enable()?);
        }
        let sizes = WindowSizeWatch::new(self.interactive);
        let stdin = terminal_input().await;
        Ok(AttachedTerminal {
            keys: ProcessKeys { stdin },
            sizes,
            output: ProcessOutput {
                stdout: tokio::io::stdout(),
                screen: Arc::clone(&self.screen),
            },
        })
    }

    fn notice(&mut self, notice: ShellNotice) {
        let mut stderr = std::io::stderr();
        self.emit_notice(notice, &mut stderr);
    }
}

/// Keys from stdin, sharing the process-wide reader across reconnects.
struct ProcessKeys {
    stdin: tokio::sync::MutexGuard<'static, TerminalInput>,
}

impl TerminalKeys for ProcessKeys {
    async fn read(&mut self) -> Option<Vec<u8>> {
        let mut buffer = [0_u8; 4096];
        match self.stdin.read(&mut buffer).await {
            Ok(0) | Err(_) => None,
            Ok(read) => Some(buffer[..read].to_vec()),
        }
    }
}

impl TerminalSizes for WindowSizeWatch {
    fn current(&mut self) -> Option<(u16, u16)> {
        WindowSizeWatch::current(self)
    }

    async fn changed(&mut self) -> Option<(u16, u16)> {
        WindowSizeWatch::changed(self).await
    }
}

struct ProcessOutput {
    stdout: tokio::io::Stdout,
    screen: Arc<Mutex<SessionScreen>>,
}

impl TerminalOutput for ProcessOutput {
    async fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.screen
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .observe(data);
        self.stdout.write_all(data).await?;
        self.stdout.flush().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_network_failure_is_worth_trying_again() {
        use crate::commands::platform_commands::display_client_error;
        let failure = |code| display_client_error(ClientError::new(code, "synthetic"));
        assert!(is_network_failure(&failure(ErrorCode::Unavailable)));
        assert!(is_network_failure(&failure(ErrorCode::DeadlineExceeded)));
        assert!(is_network_failure(
            &failure(ErrorCode::DeadlineExceeded).context("read the session")
        ));
        for answer in [
            ErrorCode::PermissionDenied,
            ErrorCode::NotFound,
            ErrorCode::Unauthenticated,
            ErrorCode::Internal,
        ] {
            assert!(!is_network_failure(&failure(answer)), "{answer:?}");
        }
        assert!(!is_network_failure(&anyhow::anyhow!("not from the server")));
        // connectrpc's error for a response cut off part way.
        let cut_off = connectrpc::ConnectError::internal(
            "failed to read response body: request or response body error",
        );
        assert!(is_network_failure(&display_client_error(cut_off.into())));
    }

    #[test]
    fn the_path_line_is_printed_at_the_first_attachment_and_then_only_when_the_path_changes() {
        use codewire_client::tailnet_session::TailnetPathReport;
        let tailnet = |path, reason: Option<&str>| {
            Via::Tailnet(Some(TailnetPathReport {
                path,
                reason: reason.map(str::to_owned),
            }))
        };
        let api = |why: &str| Via::Api {
            tailnet_unavailable: why.into(),
        };
        let mut line = PathLine::default();
        let direct = tailnet(TailnetPath::DirectUdp, None);
        assert_eq!(line.next(&direct).as_deref(), Some("  via direct UDP"));
        assert_eq!(line.next(&direct), None, "a reattach on the same path");
        let derp = tailnet(TailnetPath::Derp, Some("UDP may be blocked"));
        assert!(
            line.next(&derp)
                .is_some_and(|text| text.starts_with("  via DERP"))
        );
        assert_eq!(
            line.next(&tailnet(TailnetPath::Derp, Some("another reason"))),
            None,
            "the same path for another reason"
        );
        assert!(line.next(&api("timed out")).is_some());
        assert_eq!(line.next(&api("refused")), None);
        assert!(line.next(&Via::Tailnet(None)).is_some());
        assert!(line.next(&direct).is_some());
    }

    #[test]
    fn the_path_line_includes_elapsed_connect_duration_when_provided() {
        use codewire_client::tailnet_session::TailnetPathReport;
        let tailnet = |path, reason: Option<&str>| {
            Via::Tailnet(Some(TailnetPathReport {
                path,
                reason: reason.map(str::to_owned),
            }))
        };
        assert_eq!(
            via_line_with_elapsed(
                &tailnet(TailnetPath::DirectUdp, None),
                Some(Duration::from_millis(42))
            ),
            "  via direct UDP (42ms)"
        );
        assert_eq!(
            via_line_with_elapsed(
                &tailnet(TailnetPath::PeerRelay, None),
                Some(Duration::from_millis(185))
            ),
            "  via relay (185ms)"
        );
        assert_eq!(
            via_line_with_elapsed(
                &tailnet(TailnetPath::Derp, Some("UDP blocked")),
                Some(Duration::from_millis(1250))
            ),
            "  via DERP (1.2s) · direct UDP unavailable: UDP blocked"
        );
        assert_eq!(
            via_line_with_elapsed(
                &Via::Api {
                    tailnet_unavailable: "timed out".into()
                },
                Some(Duration::from_millis(2100))
            ),
            "  via API (2.1s) · tailnet unavailable: timed out"
        );
    }

    #[test]
    fn a_cut_is_retried_past_the_old_three_tries_with_growing_waits() {
        let mut pacing = ReconnectPacing::default();
        assert!(!pacing.reconnecting());
        let waits: Vec<_> = (0..10).map(|_| pacing.lost(42).unwrap()).collect();
        assert!(pacing.reconnecting());
        assert_eq!(waits[0], Duration::from_millis(250));
        assert_eq!(waits[1], Duration::from_millis(500));
        assert_eq!(waits[9], Duration::from_secs(2), "capped");
    }

    #[test]
    fn trying_ends_after_the_grace_with_no_output_or_lasting_connection() {
        let mut pacing = ReconnectPacing::default();
        assert!(pacing.lost(42).is_some());
        pacing.dropped_at = Some(Instant::now() - SHELL_GRACE);
        // A connection that opens and drops at once doesn't start it over.
        pacing.attached();
        assert_eq!(pacing.lost(42), None);
    }

    #[test]
    fn a_restart_starts_the_time_over_without_saying_the_connection_was_lost() {
        let mut pacing = ReconnectPacing::default();
        assert!(pacing.lost(42).is_some());
        // A restart that outlasted the time a lost network gets.
        pacing.dropped_at = Some(Instant::now() - SHELL_GRACE);
        pacing.restarted();
        assert!(pacing.reconnecting());
        assert!(
            pacing.lost(42).is_some(),
            "the restart's time isn't counted"
        );
        assert!(pacing.attempt > 1, "no second connection-lost notice");
    }

    #[test]
    fn output_or_a_lasting_connection_starts_the_time_over() {
        let long_ago = Instant::now() - SHELL_GRACE;

        let mut progress = ReconnectPacing::default();
        assert!(progress.lost(42).is_some());
        progress.dropped_at = Some(long_ago);
        assert!(progress.lost(43).is_some());
        assert!(progress.dropped_at.is_some_and(|at| at > long_ago));

        let mut idle = ReconnectPacing::default();
        assert!(idle.lost(42).is_some());
        idle.dropped_at = Some(long_ago);
        idle.attached_at = Some(Instant::now() - RECONNECT_STAYED_UP);
        assert!(idle.lost(42).is_some());
        assert!(idle.dropped_at.is_some_and(|at| at > long_ago));
    }

    /// Regression for #6927: disconnecting from a guest `tmux` alternate-screen
    /// session must clear and reset the line before `[cw]` reconnect notices
    /// and leave the alternate screen before `✗` diagnostics are rendered.
    #[test]
    fn disconnect_from_alternate_screen_clears_reconnect_line_and_restores_before_error() {
        use codewire_client::tailnet_session::TailnetPathReport;

        let mut terminal = ProcessTerminal::new(true, true, true);
        let mut stderr = Vec::new();

        // Initial path line lands cleanly before any guest output is drawn.
        terminal.emit_notice(
            ShellNotice::Attached(Via::Tailnet(Some(TailnetPathReport {
                path: TailnetPath::DirectUdp,
                reason: None,
            }))),
            &mut stderr,
        );
        assert_eq!(
            String::from_utf8(stderr.clone()).unwrap(),
            "  via direct UDP\n"
        );
        stderr.clear();

        // Guest tmux enters alternate screen and draws a status bar line.
        terminal.screen.lock().unwrap().observe(
            b"\x1b[?1049h\x1b[1;23r\x1b[24;1H\x1b[30;42m[0] 0:bash* \"codewire\" 20:11 01-Dec-26",
        );
        assert!(terminal.screen.lock().unwrap().alternate());

        // Reconnect notice clears and resets the current line so it never
        // truncates or collides with the tmux status bar, while keeping the
        // alternate screen active in case the network reconnects.
        terminal.emit_notice(ShellNotice::Reconnecting, &mut stderr);
        assert_eq!(
            String::from_utf8(stderr.clone()).unwrap(),
            "\r\n\x1b[0m\x1b[?7h\x1b[2K[cw] connection lost; reconnecting to the same shell\r\n"
        );
        assert!(
            terminal.screen.lock().unwrap().alternate(),
            "transient reconnect keeps the alternate screen until the shell exits"
        );
        stderr.clear();

        // Path change after output was drawn also clears the line cleanly.
        terminal.emit_notice(
            ShellNotice::Attached(Via::Api {
                tailnet_unavailable: "timed out".into(),
            }),
            &mut stderr,
        );
        let api_notice = String::from_utf8(stderr.clone()).unwrap();
        assert!(
            api_notice.starts_with("\r\n\x1b[0m\x1b[?7h\x1b[2K  via "),
            "{api_notice:?}"
        );
        assert!(api_notice.ends_with("\r\n"), "{api_notice:?}");
        stderr.clear();

        // Input and restart notices reset/clear the line cleanly too.
        terminal.emit_notice(ShellNotice::Restarting, &mut stderr);
        terminal.emit_notice(ShellNotice::Input(InputNotice::Resent(3)), &mut stderr);
        terminal.emit_notice(ShellNotice::Input(InputNotice::Lost(2)), &mut stderr);
        let notices = String::from_utf8(stderr).unwrap();
        assert_eq!(
            notices,
            "\r\n\x1b[0m\x1b[?7h\x1b[2K[cw] the environment is restarting; waiting for it\r\n\
             \r\n\x1b[0m\x1b[?7h\x1b[2K[cw] resent 3 key(s) typed during the drop\r\n\
             \r\n\x1b[0m\x1b[?7h\x1b[2K[cw] 2 key(s) typed during the drop were lost\r\n"
        );

        // Exiting on hibernate releases the alternate screen and resets modes
        // before the caller renders the `✗` error report.
        let mut stdout = Vec::new();
        terminal.release_screen_to(&mut stdout);
        assert!(
            stdout.starts_with(b"\x1b[?1049l"),
            "must exit alternate screen before error output: {stdout:?}"
        );
        assert!(stdout.ends_with(b"\x1b[J\r\n"), "{stdout:?}");

        // Release is idempotent (subsequent Drop writes nothing).
        let mut second = Vec::new();
        terminal.release_screen_to(&mut second);
        assert!(second.is_empty());
    }

    #[test]
    fn non_terminal_stderr_notices_emit_no_ansi_escapes() {
        let mut terminal = ProcessTerminal::new(false, false, false);
        terminal.screen.lock().unwrap().observe(b"\x1b[?1049hframe");

        let mut stderr = Vec::new();
        terminal.emit_notice(ShellNotice::Reconnecting, &mut stderr);
        assert_eq!(
            String::from_utf8(stderr).unwrap(),
            "[cw] connection lost; reconnecting to the same shell\n"
        );

        let mut stdout = Vec::new();
        terminal.release_screen_to(&mut stdout);
        assert!(stdout.is_empty(), "non-tty stdout emits no screen reset");
    }
}
