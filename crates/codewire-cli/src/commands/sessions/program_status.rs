//! Sanitized OSC 7501 program status view for durable sessions (#8026).

use super::EnvironmentSessionView;

/// Semantic program state reported by a live PTY via OSC 7501.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ProgramStatusState {
    Idle,
    Working,
    Blocked,
    Done,
    Error,
}

impl ProgramStatusState {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Working => "working",
            Self::Blocked => "blocked",
            Self::Done => "done",
            Self::Error => "error",
        }
    }

    pub(crate) const fn glyph(self) -> &'static str {
        match self {
            Self::Idle => "○",
            Self::Working => "●",
            Self::Blocked => "◆",
            Self::Done => "✓",
            Self::Error => "✕",
        }
    }
}

/// Sanitized OSC 7501 program status attached to an [`EnvironmentSessionView`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ProgramStatusView {
    pub(crate) state: ProgramStatusState,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) app: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub(crate) message: String,
}

impl ProgramStatusView {
    pub(crate) fn from_platform(
        status: codewire_proto::codewire::v1::EnvironmentSessionProgramStatus,
    ) -> Option<Self> {
        use codewire_proto::codewire::v1::EnvironmentSessionProgramStatusState as ProtoState;
        let state = match status.state.as_known()? {
            ProtoState::Idle => ProgramStatusState::Idle,
            ProtoState::Working => ProgramStatusState::Working,
            ProtoState::Blocked => ProgramStatusState::Blocked,
            ProtoState::Done => ProgramStatusState::Done,
            ProtoState::Error => ProgramStatusState::Error,
            ProtoState::Unspecified => return None,
        };
        Some(Self {
            state,
            app: status.app,
            kind: status.kind,
            title: status.title,
            message: status.message,
        })
    }

    #[cfg(unix)]
    pub(crate) fn from_daemon(
        status: codewire_daemon_proto::daemon::v1::SessionProgramStatus,
    ) -> Option<Self> {
        use codewire_daemon_proto::daemon::v1::ProgramStatusState as DaemonState;
        let state = match DaemonState::try_from(status.state).ok()? {
            DaemonState::Idle => ProgramStatusState::Idle,
            DaemonState::Working => ProgramStatusState::Working,
            DaemonState::Blocked => ProgramStatusState::Blocked,
            DaemonState::Done => ProgramStatusState::Done,
            DaemonState::Error => ProgramStatusState::Error,
            DaemonState::Unspecified => return None,
        };
        Some(Self {
            state,
            app: status.app,
            kind: status.kind,
            title: status.title,
            message: status.message,
        })
    }

    /// Plain-text label for the `STATUS` column in session tables (`cw ls ENV`).
    pub(crate) fn table_label(&self) -> String {
        if self.state == ProgramStatusState::Blocked && !self.kind.is_empty() {
            format!("blocked: {}", self.kind)
        } else {
            self.state.as_str().to_owned()
        }
    }
}

/// Counts sessions currently reporting `ProgramStatusState::Blocked`,
/// optionally excluding the active session ID.
pub(crate) fn count_blocked_sessions(
    sessions: &[EnvironmentSessionView],
    exclude_session_id: Option<&str>,
) -> usize {
    sessions
        .iter()
        .filter(|session| exclude_session_id.is_none_or(|id| session.session_id != id))
        .filter(|session| {
            session
                .program_status
                .as_ref()
                .is_some_and(|status| status.state == ProgramStatusState::Blocked)
        })
        .count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_platform_program_status_and_drops_unspecified() {
        let unspecified = codewire_proto::codewire::v1::EnvironmentSessionProgramStatus {
            state: codewire_proto::codewire::v1::EnvironmentSessionProgramStatusState::Unspecified
                .into(),
            ..Default::default()
        };
        assert_eq!(ProgramStatusView::from_platform(unspecified), None);

        let blocked = codewire_proto::codewire::v1::EnvironmentSessionProgramStatus {
            state: codewire_proto::codewire::v1::EnvironmentSessionProgramStatusState::Blocked
                .into(),
            app: "claude".into(),
            kind: "permission".into(),
            title: "Run cargo test?".into(),
            message: "Approve command".into(),
            ..Default::default()
        };
        let view = ProgramStatusView::from_platform(blocked).expect("blocked status");
        assert_eq!(view.state, ProgramStatusState::Blocked);
        assert_eq!(view.state.as_str(), "blocked");
        assert_eq!(view.state.glyph(), "◆");
        assert_eq!(view.table_label(), "blocked: permission");
        assert_eq!(view.app, "claude");
        assert_eq!(view.message, "Approve command");
    }

    #[cfg(unix)]
    #[test]
    fn converts_daemon_program_status() {
        use codewire_daemon_proto::daemon::v1;
        let working = v1::SessionProgramStatus {
            state: v1::ProgramStatusState::Working as i32,
            app: "codex".into(),
            kind: String::new(),
            title: "Refactoring".into(),
            message: String::new(),
            updated_at: None,
        };
        let view = ProgramStatusView::from_daemon(working).expect("working status");
        assert_eq!(view.state, ProgramStatusState::Working);
        assert_eq!(view.state.glyph(), "●");
        assert_eq!(view.table_label(), "working");
    }

    #[test]
    fn counts_blocked_sessions_excluding_active() {
        let mk = |id: &str, state: Option<ProgramStatusState>| EnvironmentSessionView {
            session_id: id.into(),
            name: id.into(),
            parent_session_id: String::new(),
            cleanup_unknown: false,
            started_at: String::new(),
            launch_generation: 1,
            state: "Running".into(),
            command: vec!["bash".into()],
            working_dir: String::new(),
            pty: true,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            status_message: String::new(),
            program_status: state.map(|state| ProgramStatusView {
                state,
                app: String::new(),
                kind: String::new(),
                title: String::new(),
                message: String::new(),
            }),
        };
        let sessions = [
            mk("s1", Some(ProgramStatusState::Blocked)),
            mk("s2", Some(ProgramStatusState::Working)),
            mk("s3", Some(ProgramStatusState::Blocked)),
            mk("s4", None),
        ];
        assert_eq!(count_blocked_sessions(&sessions, None), 2);
        assert_eq!(count_blocked_sessions(&sessions, Some("s1")), 1);
        assert_eq!(count_blocked_sessions(&sessions, Some("s2")), 2);
    }
}
