//! Whether and how an attachment takes this terminal, by the session's state
//! and the command attaching to it.

use super::EnvironmentSessionView;

/// How an attachment uses this terminal.
///
/// Separating terminal takeover from live-PTY sizing keeps an ended session
/// from being resized (#5584, #6371) while still letting `cw attach` at a
/// terminal stay open and offer `Ctrl+B r` once output finishes replaying.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TerminalMode {
    /// Stream output only: `cw logs --follow`, non-PTY sessions, non-TTY
    /// callers, or `cw shell`/`cw run` draining an ended session.
    OutputOnly,
    /// Live PTY session at a terminal: raw mode, stdin forwarded, and the
    /// session's PTY tracks this terminal's size.
    LivePty,
    /// Already-ended PTY session under `cw attach` at a terminal: raw mode
    /// and local keys (`Ctrl+B r`, `Ctrl+C`, navigation) stay active without
    /// resizing or forwarding stdin to the ended session.
    EndedAttach,
}

impl TerminalMode {
    pub(super) fn for_session(session: &EnvironmentSessionView, kind: AttachKind) -> Self {
        if !session.pty {
            return Self::OutputOnly;
        }
        if !session_is_terminal(session) {
            return Self::LivePty;
        }
        match kind {
            AttachKind::Attach => Self::EndedAttach,
            AttachKind::Shell | AttachKind::Run => Self::OutputOnly,
        }
    }

    pub(super) fn with_tty(self, on_tty: bool) -> Self {
        if on_tty { self } else { Self::OutputOnly }
    }

    /// Whether this attachment enables raw mode and reads terminal input.
    pub(super) fn takes_terminal(self) -> bool {
        !matches!(self, Self::OutputOnly)
    }

    /// Whether the session still has a live PTY to size and write stdin to.
    pub(super) fn has_live_pty(self) -> bool {
        matches!(self, Self::LivePty)
    }
}

pub(super) fn session_is_terminal(session: &EnvironmentSessionView) -> bool {
    matches!(
        session.state.as_str(),
        "Stopped" | "Exited" | "Failed" | "Interrupted"
    )
}

pub(crate) fn platform_session_is_terminal(session: &codewire_client::EnvironmentSession) -> bool {
    codewire_client::hosted_shell::session_has_ended(session)
}

/// Whether an ended session whose stream closed should finish now rather than
/// reattaching to drain remaining output or show the `Ctrl+B r` prompt.
pub(super) fn ends_on_drained_stream(
    session: &EnvironmentSessionView,
    kind: AttachKind,
    on_tty: bool,
) -> bool {
    kind.ends_with_program(
        TerminalMode::for_session(session, kind)
            .with_tty(on_tty)
            .takes_terminal(),
    )
}

pub(super) fn stop_after_stream_end(
    refreshed: &EnvironmentSessionView,
    kind: AttachKind,
    output_offset: u64,
    stalled: u8,
) -> bool {
    let on_tty = std::io::IsTerminal::is_terminal(&std::io::stdin())
        && std::io::IsTerminal::is_terminal(&std::io::stdout());
    (output_offset >= refreshed.output_end_offset
        && ends_on_drained_stream(refreshed, kind, on_tty))
        || stalled >= 2
}

/// Whose attachment it is, which says how it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AttachKind {
    /// A plain `cw shell`: every key goes to the session, so it can neither
    /// detach nor move to another session, and it ends with its shell.
    Shell,
    /// A foreground `cw run`: it ends with its command (#6355).
    Run,
    /// `cw attach`: an ended session stays on screen and offers a restart.
    Attach,
}

impl AttachKind {
    pub(super) fn plain(self) -> bool {
        self == Self::Shell
    }

    /// Whether the attachment ends when its program does. Only `cw attach`
    /// at a terminal stays, to offer a restart; with no terminal there is
    /// nothing to offer it on.
    pub(super) fn ends_with_program(self, takes_terminal: bool) -> bool {
        !takes_terminal || self != Self::Attach
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A shell and a foreground run end with their program; only `cw
    /// attach` at a terminal stays to offer a restart (#6355).
    #[test]
    fn only_attach_at_a_terminal_outlives_its_program() {
        for kind in [AttachKind::Shell, AttachKind::Run, AttachKind::Attach] {
            assert!(kind.ends_with_program(false), "{kind:?}");
        }
        assert!(AttachKind::Shell.ends_with_program(true));
        assert!(AttachKind::Run.ends_with_program(true));
        assert!(!AttachKind::Attach.ends_with_program(true));
        assert!(AttachKind::Shell.plain());
        assert!(!AttachKind::Run.plain() && !AttachKind::Attach.plain());
    }

    fn session(name: &str, state: &str) -> EnvironmentSessionView {
        EnvironmentSessionView {
            session_id: "session-11111111-1111-4111-8111-111111111111".into(),
            name: name.into(),
            parent_session_id: String::new(),
            cleanup_unknown: false,
            started_at: String::new(),
            launch_generation: 1,
            state: state.into(),
            command: vec!["sh".into()],
            working_dir: "/workspace".into(),
            pty: true,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            status_message: String::new(),
        }
    }

    /// Ended sessions are never sized (#5584), while `cw attach` at a
    /// terminal still takes the terminal so it can offer `Ctrl+B r` (#6371).
    #[test]
    fn terminal_mode_separates_live_pty_sizing_from_ended_attach() {
        let running = session("shell", "Running");
        for kind in [AttachKind::Shell, AttachKind::Run, AttachKind::Attach] {
            let mode = TerminalMode::for_session(&running, kind);
            assert_eq!(mode, TerminalMode::LivePty, "{kind:?}");
            assert!(mode.takes_terminal());
            assert!(mode.has_live_pty());
            assert_eq!(mode.with_tty(false), TerminalMode::OutputOnly);
        }

        for ended_state in ["Exited", "Stopped", "Failed", "Interrupted"] {
            let ended = session("sh", ended_state);
            for kind in [AttachKind::Shell, AttachKind::Run] {
                let mode = TerminalMode::for_session(&ended, kind);
                assert_eq!(mode, TerminalMode::OutputOnly, "{kind:?}/{ended_state}");
                assert!(!mode.takes_terminal());
                assert!(!mode.has_live_pty());
                assert!(ends_on_drained_stream(&ended, kind, true));
            }
            let attach = TerminalMode::for_session(&ended, AttachKind::Attach);
            assert_eq!(attach, TerminalMode::EndedAttach, "{ended_state}");
            assert!(attach.takes_terminal());
            assert!(!attach.has_live_pty());
            assert!(!ends_on_drained_stream(&ended, AttachKind::Attach, true));
            assert!(ends_on_drained_stream(&ended, AttachKind::Attach, false));
        }

        let mut plain = session("job", "Running");
        plain.pty = false;
        for kind in [AttachKind::Shell, AttachKind::Run, AttachKind::Attach] {
            assert_eq!(
                TerminalMode::for_session(&plain, kind),
                TerminalMode::OutputOnly
            );
        }
    }
}
