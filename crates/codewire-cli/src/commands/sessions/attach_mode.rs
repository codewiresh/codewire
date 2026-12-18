//! Whether and how an attachment takes this terminal, by the session's state
//! and the command attaching to it.

use super::{AttachExit, EnvironmentSessionView};

/// How an attachment uses this terminal.
///
/// Separating terminal takeover from live-PTY sizing keeps an ended or non-PTY
/// session from being resized (#5584, #6371, #5351) while still letting
/// `cw attach` at a terminal read navigation keys (`Ctrl+B d`, `Ctrl+B r`, etc.).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TerminalMode {
    /// Stream output only: `cw logs --follow`, non-TTY callers, or
    /// `cw shell`/`cw run` on a non-PTY or ended session.
    OutputOnly,
    /// Live PTY session at a terminal: raw mode, stdin forwarded, and the
    /// session's PTY tracks this terminal's size.
    LivePty,
    /// Live non-PTY session under `cw attach` at a terminal: raw input without
    /// local echo and local navigation keys (`Ctrl+B d` detaches, other `Ctrl+B`
    /// keys match PTY attach), without resizing or forwarding stdin.
    NonPtyAttach,
    /// Already-ended session under `cw attach` at a terminal: raw input and
    /// local keys (`Ctrl+B r`, `Ctrl+C`, navigation) stay active without
    /// resizing or forwarding stdin to the ended session.
    EndedAttach,
}

impl TerminalMode {
    pub(super) fn for_session(session: &EnvironmentSessionView, kind: AttachKind) -> Self {
        if session_is_terminal(session) {
            return match kind {
                AttachKind::Attach => Self::EndedAttach,
                AttachKind::Shell | AttachKind::Run => Self::OutputOnly,
            };
        }
        if session.pty {
            return Self::LivePty;
        }
        match kind {
            AttachKind::Attach => Self::NonPtyAttach,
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

    /// Whether the session had already ended before this attachment opened.
    pub(super) fn is_ended_attach(self) -> bool {
        matches!(self, Self::EndedAttach)
    }

    fn raw_mode_kind(self) -> Option<crate::terminal_attach::RawModeKind> {
        if !self.takes_terminal() {
            None
        } else if self.has_live_pty() {
            Some(crate::terminal_attach::RawModeKind::Raw)
        } else {
            Some(crate::terminal_attach::RawModeKind::RawInput)
        }
    }

    /// Ensures the local terminal matches `self`, reusing any existing
    /// [`RawModeGuard`] across reattachments so the terminal stays in raw mode
    /// while reconnecting (#5305).
    pub(super) fn ensure_raw_mode(
        self,
        raw_mode: &mut Option<crate::terminal_attach::RawModeGuard>,
    ) -> anyhow::Result<()> {
        let Some(kind) = self.raw_mode_kind() else {
            *raw_mode = None;
            return Ok(());
        };
        if let Some(guard) = raw_mode.as_mut() {
            guard.set_kind(kind)
        } else {
            *raw_mode = Some(crate::terminal_attach::RawModeGuard::enable_kind(kind)?);
            Ok(())
        }
    }
}

/// Outcome of routing decoded terminal input for an attachment.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum StdinOutcome {
    /// Forward any bytes to a live PTY, then handle any navigation action.
    Forward {
        bytes: Vec<u8>,
        action: Option<AttachExit>,
    },
    /// Leave the attachment without sending a detach frame to the daemon.
    Exit(AttachExit),
    /// Ignore the bytes and keep the attachment open.
    Continue,
}

/// Routes decoded terminal input according to the attachment's [`TerminalMode`]
/// and whether the session has already ended.
pub(super) fn route_stdin(
    mode: TerminalMode,
    terminal: bool,
    action: Option<AttachExit>,
    forward: Vec<u8>,
) -> StdinOutcome {
    if terminal || mode.is_ended_attach() {
        // The program is gone (or had already ended before attach), so
        // keystrokes have nowhere to go. Ctrl-C, Ctrl-D and Ctrl+B d
        // leave; Ctrl+B r restarts and navigation moves on.
        let exit = if forward.iter().any(|byte| matches!(byte, 0x03 | 0x04))
            || action == Some(AttachExit::Detached)
        {
            Some(AttachExit::Terminal)
        } else {
            action
        };
        return match exit {
            Some(exit) => StdinOutcome::Exit(exit),
            None => StdinOutcome::Continue,
        };
    }
    let bytes = if mode.has_live_pty() {
        forward
    } else {
        Vec::new()
    };
    StdinOutcome::Forward { bytes, action }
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
            program_status: None,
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
        for kind in [AttachKind::Shell, AttachKind::Run] {
            let mode = TerminalMode::for_session(&plain, kind);
            assert_eq!(mode, TerminalMode::OutputOnly, "{kind:?}");
            assert!(!mode.takes_terminal());
            assert!(!mode.has_live_pty());
        }
        let non_pty_attach = TerminalMode::for_session(&plain, AttachKind::Attach);
        assert_eq!(non_pty_attach, TerminalMode::NonPtyAttach);
        assert!(non_pty_attach.takes_terminal());
        assert!(!non_pty_attach.has_live_pty());
        assert!(!non_pty_attach.is_ended_attach());
        assert_eq!(non_pty_attach.with_tty(false), TerminalMode::OutputOnly);

        for ended_state in ["Exited", "Stopped", "Failed", "Interrupted"] {
            let mut ended_plain = session("job", ended_state);
            ended_plain.pty = false;
            for kind in [AttachKind::Shell, AttachKind::Run] {
                assert_eq!(
                    TerminalMode::for_session(&ended_plain, kind),
                    TerminalMode::OutputOnly,
                    "{kind:?}/{ended_state}"
                );
                assert!(ends_on_drained_stream(&ended_plain, kind, true));
            }
            let ended_attach = TerminalMode::for_session(&ended_plain, AttachKind::Attach);
            assert_eq!(ended_attach, TerminalMode::EndedAttach, "{ended_state}");
            assert!(ended_attach.takes_terminal());
            assert!(!ended_attach.has_live_pty());
            assert!(ended_attach.is_ended_attach());
            assert!(!ends_on_drained_stream(
                &ended_plain,
                AttachKind::Attach,
                true
            ));
            assert!(ends_on_drained_stream(
                &ended_plain,
                AttachKind::Attach,
                false
            ));
        }
    }

    #[test]
    fn route_stdin_forwards_only_for_live_pty_and_detaches_running_non_pty() {
        assert_eq!(
            route_stdin(TerminalMode::LivePty, false, None, b"ls\r".to_vec()),
            StdinOutcome::Forward {
                bytes: b"ls\r".to_vec(),
                action: None,
            }
        );
        assert_eq!(
            route_stdin(
                TerminalMode::NonPtyAttach,
                false,
                None,
                vec![b'a', 0x03, 0x04]
            ),
            StdinOutcome::Forward {
                bytes: Vec::new(),
                action: None,
            }
        );
        assert_eq!(
            route_stdin(
                TerminalMode::NonPtyAttach,
                false,
                Some(AttachExit::Detached),
                b"ignored".to_vec()
            ),
            StdinOutcome::Forward {
                bytes: Vec::new(),
                action: Some(AttachExit::Detached),
            }
        );
        assert_eq!(
            route_stdin(
                TerminalMode::NonPtyAttach,
                false,
                Some(AttachExit::NextSession),
                Vec::new()
            ),
            StdinOutcome::Forward {
                bytes: Vec::new(),
                action: Some(AttachExit::NextSession),
            }
        );
        assert_eq!(
            route_stdin(
                TerminalMode::NonPtyAttach,
                true,
                Some(AttachExit::Detached),
                Vec::new()
            ),
            StdinOutcome::Exit(AttachExit::Terminal)
        );
        assert_eq!(
            route_stdin(TerminalMode::EndedAttach, false, None, vec![0x03]),
            StdinOutcome::Exit(AttachExit::Terminal)
        );
        assert_eq!(
            route_stdin(
                TerminalMode::EndedAttach,
                false,
                Some(AttachExit::Restart),
                Vec::new()
            ),
            StdinOutcome::Exit(AttachExit::Restart)
        );
        assert_eq!(
            route_stdin(TerminalMode::EndedAttach, false, None, b"abc".to_vec()),
            StdinOutcome::Continue
        );
    }

    #[test]
    fn raw_mode_kind_matches_terminal_mode() {
        use crate::terminal_attach::RawModeKind;

        assert_eq!(TerminalMode::OutputOnly.raw_mode_kind(), None);
        assert_eq!(
            TerminalMode::LivePty.raw_mode_kind(),
            Some(RawModeKind::Raw)
        );
        assert_eq!(
            TerminalMode::NonPtyAttach.raw_mode_kind(),
            Some(RawModeKind::RawInput)
        );
        assert_eq!(
            TerminalMode::EndedAttach.raw_mode_kind(),
            Some(RawModeKind::RawInput)
        );
    }
}
