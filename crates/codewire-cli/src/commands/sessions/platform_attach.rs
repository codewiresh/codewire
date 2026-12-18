//! A session's attachment to a local VM's or hosted environment's session
//! service: its output to this terminal, this terminal's keys to it.

use std::io::Write;

use super::attach_mode::TerminalMode;
use super::status_bar::{ScreenStatusBar, StatusBarState};
use super::*;
use crate::commands::osc_bridge::load_cli_preferences;

/// Failure from one attachment attempt before caller-level recovery.
#[derive(Debug)]
pub(super) enum AttachFailure {
    /// A live PTY attachment met `FailedPrecondition` (most often a resize or
    /// key reaching an older daemon after a fast command already ended, #6371).
    LivePtyPrecondition {
        output_offset: u64,
        error: codewire_client::ClientError,
    },
    Other(anyhow::Error),
}

impl AttachFailure {
    pub(super) fn into_anyhow(self) -> anyhow::Error {
        match self {
            Self::LivePtyPrecondition { error, .. } => display_client_error(error),
            Self::Other(error) => error,
        }
    }
}

impl From<anyhow::Error> for AttachFailure {
    fn from(error: anyhow::Error) -> Self {
        Self::Other(error)
    }
}

/// Passes an attachment's status to its input stream (#3993): on the first
/// one, sends the resend and the held keys and says what happened to the keys
/// typed during a drop. False when the attachment closed meanwhile.
pub(super) async fn send_stream_status(
    input: &codewire_client::EnvironmentSessionAttachmentInput,
    input_stream: &mut InputStream,
    status: &codewire_client::AttachSessionStatus,
    stderr: &mut impl Write,
) -> bool {
    let written = status
        .session
        .as_option()
        .and_then(|session| session.input_end_offset);
    let (requests, notices) = input_stream.status(written, std::time::Instant::now());
    for notice in notices {
        match notice {
            InputNotice::Resent(keys) => {
                // Terminal notices are best-effort; a closed stderr does not end the session.
                let _ = write!(
                    stderr,
                    "\r\n[cw] resent {keys} key(s) typed during the drop\r\n"
                );
            }
            InputNotice::Lost(keys) => {
                // Terminal notices are best-effort; a closed stderr does not end the session.
                let _ = write!(
                    stderr,
                    "\r\n[cw] {keys} key(s) typed during the drop were lost\r\n"
                );
            }
        }
        // Best-effort flush matching eprint!.
        let _ = stderr.flush();
    }
    for request in requests {
        if input.send(request).await.is_err() {
            return false;
        }
    }
    true
}

pub(super) fn classify_client_error(
    mode: TerminalMode,
    output_offset: u64,
    error: codewire_client::ClientError,
) -> AttachFailure {
    if mode.has_live_pty() && error.code() == connectrpc::ErrorCode::FailedPrecondition {
        AttachFailure::LivePtyPrecondition {
            output_offset,
            error,
        }
    } else {
        AttachFailure::Other(display_client_error(error))
    }
}

/// Recover from a `LivePtyPrecondition` failure when refreshing the session
/// confirms it had already ended before the resize or key arrived (#6371).
pub(super) async fn recover_ended_precondition(
    target: &EnvironmentSessionTarget,
    session: &mut EnvironmentSessionView,
    output_offset: &mut u64,
    failure: AttachFailure,
) -> anyhow::Result<()> {
    match failure {
        AttachFailure::LivePtyPrecondition {
            output_offset: next_offset,
            error,
        } => {
            if !session_is_terminal(session)
                && let Ok(refreshed) = target.get(&session.session_id).await
                && session_is_terminal(&refreshed)
            {
                *session = refreshed;
                *output_offset = next_offset;
                return Ok(());
            }
            Err(display_client_error(error))
        }
        AttachFailure::Other(error) => Err(error),
    }
}

/// Carry one attachment and recover once if a live PTY session ended before
/// our resize or input reached an older daemon (#6371). Returns `Ok(None)`
/// after updating `session` and `output_offset` when the caller should
/// immediately reattach without sizing.
#[allow(clippy::too_many_arguments)]
pub(super) async fn carry_platform_attachment(
    target: &EnvironmentSessionTarget,
    session: &mut EnvironmentSessionView,
    attachment: codewire_client::EnvironmentSessionAttachment,
    output_offset: &mut u64,
    input_stream: &mut InputStream,
    kind: AttachKind,
    screen: &mut SessionScreen,
    raw_mode: &mut Option<RawModeGuard>,
    bridge: &mut OscSessionBridge,
    tailnet_back: impl std::future::Future<Output = ()>,
    lost_output: &mut u64,
) -> anyhow::Result<Option<AttachExit>> {
    let mode = TerminalMode::for_session(session, kind);
    let prefs = load_cli_preferences();
    let place = SessionPlace::of(target);
    let mut bar_state = StatusBarState::new(
        place.location,
        place.environment,
        session_reference(session),
        prefs.prefix,
    );
    bar_state.program_status = session.program_status.clone();
    bar_state.blocked_count = bridge.other_blocked_count();
    let mut status_bar = ScreenStatusBar::new(
        prefs.status_bar,
        kind == AttachKind::Attach
            && mode.has_live_pty()
            && std::io::stdin().is_terminal()
            && std::io::stdout().is_terminal(),
        bar_state,
    );
    match attach_platform_environment_session_with_bar(
        attachment,
        *output_offset,
        input_stream,
        mode,
        kind,
        true,
        screen,
        raw_mode,
        Some(bridge),
        &mut status_bar,
        tailnet_back,
        lost_output,
    )
    .await
    {
        Ok(exit) => Ok(Some(exit)),
        Err(failure) => {
            recover_ended_precondition(target, session, output_offset, failure).await?;
            Ok(None)
        }
    }
}

/// Follow a session's output without taking over the terminal (`cw logs --follow`).
pub(super) async fn follow_platform_attachment(
    attachment: codewire_client::EnvironmentSessionAttachment,
    start_offset: u64,
    input_stream: &mut InputStream,
    raw_output: bool,
    lost_output: &mut u64,
) -> anyhow::Result<AttachExit> {
    let mut raw_mode = None;
    attach_platform_environment_session(
        attachment,
        start_offset,
        input_stream,
        TerminalMode::OutputOnly,
        AttachKind::Attach,
        raw_output,
        &mut SessionScreen::new(false),
        &mut raw_mode,
        None,
        std::future::pending(),
        lost_output,
    )
    .await
    .map_err(AttachFailure::into_anyhow)
}

/// Carry one attachment opened at `start_offset`. It ends early if
/// `tailnet_back` completes.
#[allow(clippy::too_many_arguments)]
pub(super) async fn attach_platform_environment_session(
    attachment: codewire_client::EnvironmentSessionAttachment,
    start_offset: u64,
    input_stream: &mut InputStream,
    mode: TerminalMode,
    kind: AttachKind,
    raw_output: bool,
    screen: &mut SessionScreen,
    raw_mode: &mut Option<RawModeGuard>,
    bridge: Option<&mut OscSessionBridge>,
    tailnet_back: impl std::future::Future<Output = ()>,
    lost_output: &mut u64,
) -> Result<AttachExit, AttachFailure> {
    let mut status_bar = ScreenStatusBar::disabled();
    attach_platform_environment_session_with_bar(
        attachment,
        start_offset,
        input_stream,
        mode,
        kind,
        raw_output,
        screen,
        raw_mode,
        bridge,
        &mut status_bar,
        tailnet_back,
        lost_output,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn attach_platform_environment_session_with_bar(
    attachment: codewire_client::EnvironmentSessionAttachment,
    start_offset: u64,
    input_stream: &mut InputStream,
    mode: TerminalMode,
    kind: AttachKind,
    raw_output: bool,
    screen: &mut SessionScreen,
    raw_mode: &mut Option<RawModeGuard>,
    bridge: Option<&mut OscSessionBridge>,
    status_bar: &mut ScreenStatusBar,
    tailnet_back: impl std::future::Future<Output = ()>,
    lost_output: &mut u64,
) -> Result<AttachExit, AttachFailure> {
    let mode = mode.with_tty(std::io::stdin().is_terminal() && std::io::stdout().is_terminal());
    mode.ensure_raw_mode(raw_mode)
        .context("enabling raw mode")?;
    let stdin = crate::terminal_attach::terminal_input().await;
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    // Only a live PTY session can be sized; an ended session has no PTY left
    // (#5584, #6371).
    let sizes = reattach::PtySizes::new(
        crate::terminal_attach::WindowSizeWatch::new(mode.has_live_pty()),
        screen,
    );
    let result = drive_platform_attachment_with_bar(
        attachment,
        start_offset,
        input_stream,
        mode,
        kind,
        raw_output,
        screen,
        bridge,
        status_bar,
        AttachNavigationDecoder::from_config(kind.plain()),
        sizes,
        stdin,
        &mut stdout,
        &mut stderr,
        tailnet_back,
        lost_output,
    )
    .await;
    status_bar.clear(&mut stdout);
    result
}

struct AttachLoop {
    mode: TerminalMode,
    kind: AttachKind,
    raw_output: bool,
    filter: LogsOutputFilter,
    decoder: AttachNavigationDecoder,
    output_offset: u64,
    stdin_closed: bool,
    output_open: bool,
    terminal: bool,
}

struct AttachIo<'a, Out, Err> {
    input_stream: &'a mut InputStream,
    screen: &'a mut SessionScreen,
    bridge: Option<&'a mut OscSessionBridge>,
    status_bar: &'a mut ScreenStatusBar,
    stdout: &'a mut Out,
    stderr: &'a mut Err,
    lost_output: &'a mut u64,
}

impl AttachLoop {
    fn new(
        mode: TerminalMode,
        kind: AttachKind,
        raw_output: bool,
        start_offset: u64,
        decoder: AttachNavigationDecoder,
    ) -> Self {
        Self {
            mode,
            kind,
            raw_output,
            filter: LogsOutputFilter::default(),
            decoder,
            output_offset: start_offset,
            stdin_closed: !mode.takes_terminal(),
            output_open: true,
            terminal: false,
        }
    }

    async fn on_output<Out: Write, Err: Write>(
        &mut self,
        event: Result<Option<codewire_client::AttachSessionResponse>, codewire_client::ClientError>,
        input: &codewire_client::EnvironmentSessionAttachmentInput,
        sizes: &mut reattach::PtySizes,
        io: &mut AttachIo<'_, Out, Err>,
    ) -> Result<Option<AttachExit>, AttachFailure> {
        let event = match event {
            Ok(Some(event)) => event,
            Ok(None) => {
                if !self.raw_output {
                    let trailing = self.filter.finish();
                    if !trailing.is_empty() {
                        write_session_output(io.stdout, &trailing, true)?;
                    }
                }
                if self.terminal && self.mode.takes_terminal() {
                    self.output_open = false;
                    return Ok(None);
                }
                return Ok(Some(AttachExit::StreamEnded {
                    output_offset: self.output_offset,
                }));
            }
            Err(error) if error.is_retryable_transport_interruption() => {
                return Ok(Some(AttachExit::StreamInterrupted {
                    output_offset: self.output_offset,
                }));
            }
            Err(error) => {
                return Err(classify_client_error(self.mode, self.output_offset, error));
            }
        };
        match event.event {
            Some(codewire_client::attach_session_response::Event::HistoryGap(gap)) => {
                // Terminal notices are best-effort; a closed stderr does not end the session.
                let _ = writeln!(
                    io.stderr,
                    "\r\n[cw] older output unavailable; replaying recent history"
                );
                let _ = io.stderr.flush();
                *io.lost_output += gap.retained_start_offset.saturating_sub(self.output_offset);
                self.output_offset = gap.retained_start_offset;
                self.filter = LogsOutputFilter::default();
            }
            Some(codewire_client::attach_session_response::Event::Output(output)) => {
                if self.raw_output && self.mode.takes_terminal() {
                    io.screen.observe(&output.data);
                }
                sizes.output(output.next_offset);
                if self.raw_output {
                    write_session_output(io.stdout, &output.data, true)?;
                } else {
                    let filtered = self.filter.process(&output.data);
                    if !filtered.is_empty() {
                        write_session_output(io.stdout, &filtered, true)?;
                    }
                }
                self.output_offset = output.next_offset;
            }
            Some(codewire_client::attach_session_response::Event::Status(status))
                if status
                    .session
                    .as_option()
                    .is_some_and(platform_session_is_terminal) =>
            {
                send_stream_status(input, io.input_stream, &status, io.stderr).await;
                self.terminal = true;
                if !self.raw_output {
                    let trailing = self.filter.finish();
                    if !trailing.is_empty() {
                        write_session_output(io.stdout, &trailing, true)?;
                    }
                }
                // A shell or foreground run ends with its program, as `ssh`
                // does; only `cw attach` at a terminal offers a restart.
                if self.kind.ends_with_program(self.mode.takes_terminal()) {
                    return Ok(Some(AttachExit::Terminal));
                }
                io.screen.release();
                // Terminal notices are best-effort; a closed stderr does not end the session.
                let prefix = self.decoder.prefix().label();
                let _ = write!(
                    io.stderr,
                    "[cw] session exited; {prefix} r restarts, Ctrl+C leaves\r\n"
                );
                let _ = io.stderr.flush();
            }
            Some(codewire_client::attach_session_response::Event::Status(status)) => {
                if let Some(session) = status.session.as_option() {
                    let program_status = session
                        .program_status
                        .as_option()
                        .cloned()
                        .and_then(ProgramStatusView::from_platform);
                    if let Some(bridge) = io.bridge.as_deref_mut() {
                        bridge.update_program_status(program_status.clone());
                    }
                    io.status_bar
                        .update_program_status(io.stdout, program_status);
                }
                let sent = send_stream_status(input, io.input_stream, &status, io.stderr).await;
                sizes.answered(
                    status
                        .session
                        .as_option()
                        .map_or(0, |session| session.output_end_offset),
                );
                if !sent {
                    return Ok(Some(AttachExit::StreamInterrupted {
                        output_offset: self.output_offset,
                    }));
                }
            }
            None => {}
        }
        Ok(None)
    }

    async fn on_stdin(
        &mut self,
        read: std::io::Result<usize>,
        buf: &[u8],
        input: &codewire_client::EnvironmentSessionAttachmentInput,
        input_stream: &mut InputStream,
    ) -> Result<Option<AttachExit>, AttachFailure> {
        let read = read.context("read terminal input")?;
        if read == 0 {
            let pending = self.decoder.finish();
            if !self.terminal
                && self.mode.has_live_pty()
                && !pending.is_empty()
                && let Some(request) = input_stream.typed(pending, std::time::Instant::now())
            {
                reattach::send_keys(input, request)
                    .await
                    .map_err(|error| classify_client_error(self.mode, self.output_offset, error))?;
            }
            self.stdin_closed = true;
            return Ok(None);
        }
        let (action, forward) = self.decoder.feed(&buf[..read]);
        let (forward, action) =
            match attach_mode::route_stdin(self.mode, self.terminal, action, forward) {
                attach_mode::StdinOutcome::Exit(exit) => return Ok(Some(exit)),
                attach_mode::StdinOutcome::Continue => return Ok(None),
                attach_mode::StdinOutcome::Forward { bytes, action } => (bytes, action),
            };
        if !forward.is_empty()
            && let Some(request) = input_stream.typed(forward, std::time::Instant::now())
        {
            reattach::send_keys(input, request)
                .await
                .map_err(|error| classify_client_error(self.mode, self.output_offset, error))?;
        }
        if let Some(action) = action {
            if matches!(action, AttachExit::Detached) && self.output_open {
                // Detaching is local: an attachment that closed meanwhile needs no notice.
                let _ = input
                    .send(codewire_client::AttachSessionRequest {
                        input: Some(codewire_client::attach_session_request::Input::Detach(
                            Box::default(),
                        )),
                        ..Default::default()
                    })
                    .await;
            }
            return Ok(Some(action));
        }
        Ok(None)
    }
}

pub(super) trait StdinSource {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize>;
}

impl StdinSource for tokio::sync::MutexGuard<'_, crate::terminal_attach::TerminalInput> {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        crate::terminal_attach::TerminalInput::read(self, buf).await
    }
}

#[cfg(test)]
impl StdinSource for tokio::io::DuplexStream {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        tokio::io::AsyncReadExt::read(self, buf).await
    }
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn drive_platform_attachment(
    attachment: codewire_client::EnvironmentSessionAttachment,
    start_offset: u64,
    input_stream: &mut InputStream,
    mode: TerminalMode,
    kind: AttachKind,
    raw_output: bool,
    screen: &mut SessionScreen,
    bridge: Option<&mut OscSessionBridge>,
    sizes: reattach::PtySizes,
    stdin: impl StdinSource,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    tailnet_back: impl std::future::Future<Output = ()>,
    lost_output: &mut u64,
) -> Result<AttachExit, AttachFailure> {
    let mut status_bar = ScreenStatusBar::disabled();
    drive_platform_attachment_with_bar(
        attachment,
        start_offset,
        input_stream,
        mode,
        kind,
        raw_output,
        screen,
        bridge,
        &mut status_bar,
        AttachNavigationDecoder::new(kind.plain()),
        sizes,
        stdin,
        stdout,
        stderr,
        tailnet_back,
        lost_output,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn drive_platform_attachment_with_bar(
    mut attachment: codewire_client::EnvironmentSessionAttachment,
    start_offset: u64,
    input_stream: &mut InputStream,
    mode: TerminalMode,
    kind: AttachKind,
    raw_output: bool,
    screen: &mut SessionScreen,
    bridge: Option<&mut OscSessionBridge>,
    status_bar: &mut ScreenStatusBar,
    decoder: AttachNavigationDecoder,
    mut sizes: reattach::PtySizes,
    mut stdin: impl StdinSource,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
    tailnet_back: impl std::future::Future<Output = ()>,
    lost_output: &mut u64,
) -> Result<AttachExit, AttachFailure> {
    tokio::pin!(tailnet_back);
    let input = attachment.input_handle();
    let mut stdin_buf = [0_u8; 4096];
    let mut state = AttachLoop::new(mode, kind, raw_output, start_offset, decoder);
    let mut io = AttachIo {
        input_stream,
        screen,
        bridge,
        status_bar,
        stdout,
        stderr,
        lost_output,
    };
    if let Some(size) = sizes.first() {
        io.status_bar.on_resize(io.stdout, size);
        // A lost resize is cosmetic; any daemon refusal surfaces on output.
        let _ = input
            .send(reattach::resize_request(io.status_bar.pty_size(size)))
            .await;
    }
    // Keys wait for this attachment's first status, which says whether the
    // server keeps input offsets (#3993).
    io.input_stream.attaching();
    loop {
        if !state.output_open && state.stdin_closed {
            return Ok(if state.terminal {
                AttachExit::Terminal
            } else {
                AttachExit::StreamEnded {
                    output_offset: state.output_offset,
                }
            });
        }
        tokio::select! {
            () = &mut tailnet_back, if state.output_open => {
                return Ok(AttachExit::TailnetBack { output_offset: state.output_offset });
            }
            size = sizes.changed(), if state.output_open && !state.terminal => {
                if let Some(size) = size {
                    io.status_bar.on_resize(io.stdout, size);
                    // A lost resize is cosmetic.
                    let _ = input
                        .send(reattach::resize_request(io.status_bar.pty_size(size)))
                        .await;
                }
            }
            event = attachment.next_output(), if state.output_open => {
                if let Some(exit) = state
                    .on_output(event, &input, &mut sizes, &mut io)
                    .await?
                {
                    return Ok(exit);
                }
            }
            read = stdin.read(&mut stdin_buf), if !state.stdin_closed => {
                if let Some(exit) = state.on_stdin(read, &stdin_buf, &input, io.input_stream).await? {
                    return Ok(exit);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
