use codewire_daemon_proto::daemon::v1::SessionOutputStream;

use super::*;

#[test]
fn agent_turn_observer_tracks_v1_turn_start_and_end_without_delta_noise() {
    let mut observer = AgentTurnObserver::default();
    let stdout = SessionOutputStream::Stdout as i32;
    let pty = SessionOutputStream::Pty as i32;

    assert!(!observer.observe(stdout, b"plain driver log line\n"));
    assert!(!observer.observe(
        pty,
        b"\x1eCW_AGENT_V1 {\"v\":1,\"t\":\"turn_start\",\"msg\":\"m1\"}\n"
    ));

    // Split a v1 turn_start line across two chunks.
    let part1 = format!("{AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_start\",");
    let part2 = "\"msg\":\"m1\"}\n";
    assert!(!observer.observe(stdout, part1.as_bytes()));
    assert!(observer.observe(stdout, part2.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Working));

    // Repeated turn_start, deltas, and tool events do not re-trigger.
    let noise = format!(
        "{AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_start\",\"msg\":\"m1\"}}\n\
         {AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"delta\",\"msg\":\"m1\",\"text\":\"hi\"}}\n\
         {AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"tool_start\",\"msg\":\"m1\",\"id\":\"c1\"}}\n\
         {AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"tool_end\",\"msg\":\"m1\",\"id\":\"c1\"}}\n"
    );
    assert!(!observer.observe(stdout, noise.as_bytes()));

    // turn_end transitions Working -> Idle once.
    let turn_end = format!(
        "{AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_end\",\"msg\":\"m1\",\"state\":\"completed\"}}\n"
    );
    assert!(observer.observe(stdout, turn_end.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Idle));
    assert!(!observer.observe(stdout, turn_end.as_bytes()));

    // Starting a second turn transitions Idle -> Working again.
    let next_start =
        format!("{AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_start\",\"msg\":\"m2\"}}\n");
    assert!(observer.observe(stdout, next_start.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Working));
}

#[test]
fn agent_turn_observer_handles_legacy_stderr_until_v1_stdout_is_seen() {
    let mut observer = AgentTurnObserver::default();
    let stdout = SessionOutputStream::Stdout as i32;
    let stderr = SessionOutputStream::Stderr as i32;
    let msg_id = "2b339dae-e527-8e52-82a9-0d81d6a49f8c";

    assert!(!observer.observe(
        stderr,
        b"cw agent driver: message not-a-uuid running\n\
          cw agent driver: message 2b339dae-e527-8e52-82a9-0d81d6a49f8c stays paused\n"
    ));

    let start = format!("cw agent driver: message {msg_id} running: fix dots\n");
    assert!(observer.observe(stderr, start.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Working));

    let done = format!("cw agent driver: message {msg_id} completed\n");
    assert!(observer.observe(stderr, done.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Idle));

    // Once v1 stdout events arrive, legacy stderr lines are ignored.
    let v1_start = format!(
        "{AGENT_STREAM_EVENT_PREFIX}{{\"v\":1,\"t\":\"turn_start\",\"msg\":\"{msg_id}\"}}\n"
    );
    assert!(observer.observe(stdout, v1_start.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Working));
    assert!(!observer.observe(stderr, done.as_bytes()));
    assert_eq!(observer.state, Some(ObservedAgentTurnState::Working));
}

#[test]
fn session_status_observer_notifies_on_osc7501_transitions_and_ignores_duplicates() {
    let mut observer = crate::api::live::SessionStatusObserver::default();
    let make_status = |state: v1::SessionLifecycleState,
                       program_status: Option<v1::SessionProgramStatus>| {
        v1::SessionStatus {
            session_id: "session-1".into(),
            state: state as i32,
            exit_code: None,
            output_end_offset: 0,
            output_start_offset: 0,
            message: String::new(),
            input_end_offset: None,
            program_status,
        }
    };
    let program =
        |state: v1::ProgramStatusState, msg: &str, with_ts: bool| v1::SessionProgramStatus {
            state: state as i32,
            app: "claude".into(),
            kind: String::new(),
            title: "Walk7039".into(),
            message: msg.into(),
            updated_at: with_ts.then(Default::default),
        };

    assert!(!observer.has_observed());
    // Initial status establishes baseline without firing a redundant notice.
    assert!(!observer.observe(&make_status(v1::SessionLifecycleState::Running, None)));
    assert!(observer.has_observed());

    // Transitioning to Working fires.
    assert!(observer.observe(&make_status(
        v1::SessionLifecycleState::Running,
        Some(program(
            v1::ProgramStatusState::Working,
            "Running tests",
            false
        )),
    )));
    // Heartbeat with identical semantic fields and changed timestamp does not fire.
    assert!(!observer.observe(&make_status(
        v1::SessionLifecycleState::Running,
        Some(program(
            v1::ProgramStatusState::Working,
            "Running tests",
            true
        )),
    )));
    // Transitioning to Blocked fires.
    assert!(observer.observe(&make_status(
        v1::SessionLifecycleState::Running,
        Some(program(v1::ProgramStatusState::Blocked, "Approve?", true)),
    )));
    // Clearing program status fires.
    assert!(observer.observe(&make_status(v1::SessionLifecycleState::Running, None)));
    // Process exit fires.
    assert!(observer.observe(&make_status(v1::SessionLifecycleState::Exited, None)));
}
