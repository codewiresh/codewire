use std::collections::BTreeMap;

use buffa_types::Timestamp;
use codewire_proto::codewire::v1::{
    EnvironmentSessionProgramStatus, EnvironmentSessionProgramStatusState,
};

use super::*;

const SID_1: &str = "session-00000000-0000-0000-0000-000000000001";
const SID_2: &str = "session-00000000-0000-0000-0000-000000000002";
const SID_3: &str = "session-00000000-0000-0000-0000-000000000003";

#[test]
fn suspended_and_hibernated_sandboxes_are_never_probed() {
    let mut running = Environment {
        state: EnvironmentState::Running.into(),
        ..Default::default()
    };
    assert!(is_active_running_sandbox(&running));

    running.suspended_at = Some(Timestamp::from_unix(1_700_000_000, 0)).into();
    assert!(!is_active_running_sandbox(&running));

    let hibernated = Environment {
        state: EnvironmentState::Running.into(),
        hibernated_at: Some(Timestamp::from_unix(1_700_000_000, 0)).into(),
        ..Default::default()
    };
    assert!(!is_active_running_sandbox(&hibernated));

    let stopped = Environment {
        state: EnvironmentState::Stopped.into(),
        ..Default::default()
    };
    assert!(!is_active_running_sandbox(&stopped));
}

#[test]
fn sidebar_items_merge_agents_osc7501_terminals_and_desktop_without_duplication() {
    let agent = EnvironmentSession {
        session_id: SID_1.into(),
        state: EnvironmentSessionState::Running.into(),
        pty: true,
        name: "Claude · Refactor sidebar".into(),
        launch_generation: 2,
        program_status: Some(EnvironmentSessionProgramStatus {
            state: EnvironmentSessionProgramStatusState::Working.into(),
            app: "claude".into(),
            title: "Refactor sidebar".into(),
            message: "Editing dashboard.css".into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    let duplicate_driver_pty = EnvironmentSession {
        session_id: SID_1.into(),
        state: EnvironmentSessionState::Running.into(),
        pty: true,
        name: "driver".into(),
        ..Default::default()
    };
    let desktop_pty = EnvironmentSession {
        session_id: SID_2.into(),
        state: EnvironmentSessionState::Running.into(),
        pty: true,
        name: DESKTOP_SESSION_NAME.into(),
        ..Default::default()
    };
    let blocked_pty = EnvironmentSession {
        session_id: SID_3.into(),
        state: EnvironmentSessionState::Running.into(),
        pty: true,
        name: "shell".into(),
        program_status: Some(EnvironmentSessionProgramStatus {
            state: EnvironmentSessionProgramStatusState::Blocked.into(),
            app: "codex".into(),
            kind: "permission".into(),
            title: "Run migration".into(),
            message: "Approve?".into(),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };

    let items = build_sidebar_items(
        vec![agent],
        &BTreeMap::new(),
        vec![duplicate_driver_pty, desktop_pty, blocked_pty],
        Some(EnvironmentDesktopState::Running as i32),
    );
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].kind, "agent");
    assert_eq!(items[0].app, "claude");
    assert_eq!(items[0].title, "Refactor sidebar");
    assert_eq!(items[0].state, "working");
    assert_eq!(items[0].activity, "Editing dashboard.css");

    assert_eq!(items[1].kind, "terminal");
    assert_eq!(items[1].app, "codex");
    assert_eq!(items[1].title, "Run migration");
    assert_eq!(items[1].state, "blocked");
    assert_eq!(items[1].activity, "");
    assert_eq!(items[1].kind_detail, "permission");

    assert_eq!(items[2].kind, "desktop");
    assert_eq!(items[2].state, "connected");
}

#[test]
fn parse_agent_runtime_status_maps_driver_phases_and_active_messages() {
    let busy = parse_agent_runtime_status(
        br#"{"driver":{"agent":"claude","phase":"busy","active_message_id":"m1","queued":0},"messages":[]}"#,
    )
    .expect("busy record");
    assert_eq!(busy.state, SidebarSessionState::Working);
    assert_eq!(busy.app.as_deref(), Some("claude"));

    let starting = parse_agent_runtime_status(
        br#"{"driver":{"agent":"codex","phase":"starting","active_message_id":null,"queued":0},"messages":[]}"#,
    )
    .expect("starting record");
    assert_eq!(starting.state, SidebarSessionState::Working);
    assert_eq!(starting.app.as_deref(), Some("codex"));

    // Right after control accepts a message, the message summary can show
    // "accepted" before the driver updates phase from "idle" to "busy".
    let accepted = parse_agent_runtime_status(
        br#"{"driver":{"agent":"pi","phase":"idle","active_message_id":null,"queued":0},"messages":[{"id":"m1","state":"accepted"}]}"#,
    )
    .expect("accepted message");
    assert_eq!(accepted.state, SidebarSessionState::Working);
    assert_eq!(accepted.app.as_deref(), Some("pi"));

    let queued = parse_agent_runtime_status(
        br#"{"driver":{"agent":"agy","phase":"idle","active_message_id":null,"queued":1},"messages":[]}"#,
    )
    .expect("queued message");
    assert_eq!(queued.state, SidebarSessionState::Working);
    assert_eq!(queued.app.as_deref(), Some("agy"));

    let idle = parse_agent_runtime_status(
        br#"{"driver":{"agent":"claude","phase":"idle","active_message_id":null,"queued":0},"messages":[{"id":"m1","state":"completed"}]}"#,
    )
    .expect("idle record");
    assert_eq!(idle.state, SidebarSessionState::Idle);
    assert_eq!(idle.app.as_deref(), Some("claude"));

    let failed = parse_agent_runtime_status(
        br#"{"driver":{"agent":"codex","phase":"failed","active_message_id":null,"queued":0},"messages":[]}"#,
    )
    .expect("failed record");
    assert_eq!(failed.state, SidebarSessionState::Error);

    assert!(parse_agent_runtime_status(b"not-json").is_none());
}

#[test]
fn sidebar_items_reflect_managed_agent_working_idle_and_error_states_without_osc7501() {
    let make_agent = |id: &str, state: EnvironmentSessionState, name: &str| EnvironmentSession {
        session_id: id.into(),
        state: state.into(),
        pty: false,
        name: name.into(),
        launch_generation: 1,
        ..Default::default()
    };

    let mut statuses = BTreeMap::new();
    statuses.insert(
        SID_1.to_owned(),
        AgentRuntimeStatus {
            state: SidebarSessionState::Working,
            app: Some("claude".into()),
        },
    );
    statuses.insert(
        SID_2.to_owned(),
        AgentRuntimeStatus {
            state: SidebarSessionState::Error,
            app: Some("pi".into()),
        },
    );

    let items = build_sidebar_items(
        vec![
            make_agent(SID_1, EnvironmentSessionState::Running, "Refactor sidebar"),
            make_agent(SID_2, EnvironmentSessionState::Running, "Fix migration"),
            make_agent(SID_3, EnvironmentSessionState::Starting, "New chat"),
        ],
        &statuses,
        Vec::new(),
        None,
    );
    assert_eq!(items.len(), 3);
    assert_eq!(items[0].kind, "agent");
    assert_eq!(items[0].app, "claude");
    assert_eq!(items[0].state, "working");

    assert_eq!(items[1].kind, "agent");
    assert_eq!(items[1].app, "pi");
    assert_eq!(items[1].state, "error");

    // Starting agent without a persisted current record still renders working.
    assert_eq!(items[2].kind, "agent");
    assert_eq!(items[2].state, "working");

    // Clearing the turn to Idle drops the working state immediately.
    statuses.insert(
        SID_1.to_owned(),
        AgentRuntimeStatus {
            state: SidebarSessionState::Idle,
            app: Some("claude".into()),
        },
    );
    let settled = build_sidebar_items(
        vec![make_agent(
            SID_1,
            EnvironmentSessionState::Running,
            "Refactor sidebar",
        )],
        &statuses,
        Vec::new(),
        None,
    );
    assert_eq!(settled.len(), 1);
    assert_eq!(settled[0].state, "idle");
}
