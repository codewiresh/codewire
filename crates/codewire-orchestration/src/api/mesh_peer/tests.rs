use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_server_core::AppError;

use super::commands::append_bounded;
use super::inbox::parse_inbox_entries;
use super::messages::select_terminal_session;
use super::peers::daemon_session_to_peer_session;
use super::settlement::{ParsedManagedMessageRecord, parse_single_managed_record};
use super::*;

#[test]
fn effective_access_narrows_never_widens() {
    assert_eq!(effective_access("ports", None), "ports");
    assert_eq!(effective_access("ports", Some("commands")), "ports");
    assert_eq!(effective_access("managed", None), "managed");
    assert_eq!(effective_access("managed", Some("commands")), "managed");
    assert_eq!(effective_access("managed", Some("ports")), "ports");
    assert_eq!(effective_access("commands", None), "commands");
    assert_eq!(effective_access("commands", Some("managed")), "managed");
    assert_eq!(effective_access("commands", Some("ports")), "ports");
}

#[test]
fn server_attested_framing_includes_origin() {
    assert_eq!(
        format_mesh_framed_text("msg-1", "frontend", "sess-a", "hello"),
        "[Mesh message msg-1 from frontend/sess-a]\nhello"
    );
    assert_eq!(
        format_mesh_framed_text("msg-2", "frontend", "", "hello"),
        "[Mesh message msg-2 from frontend]\nhello"
    );
}

#[test]
fn append_bounded_respects_output_cap() {
    let mut stdout = Vec::new();
    let stderr = vec![b'e'; MAX_EXEC_OUTPUT_BYTES - 4];
    let mut truncated = false;
    append_bounded(&mut stdout, &stderr, b"123456", &mut truncated);
    assert_eq!(stdout, b"1234");
    assert!(truncated);
}

#[test]
fn daemon_session_to_peer_session_identifies_managed_agent_drivers_and_busy_status() {
    let managed = daemon_v1::SessionRecord {
        session_id: "session-11111111-1111-4111-8111-111111111111".into(),
        name: "lead-agent".into(),
        state: daemon_v1::SessionLifecycleState::Running as i32,
        command: vec![
            "/codewire/bin/cw".into(),
            "__platform-agent-driver".into(),
            "--environment".into(),
            "env-1".into(),
            "--driver-id".into(),
            "11111111-1111-4111-8111-111111111111".into(),
        ],
        program_status: Some(daemon_v1::SessionProgramStatus {
            state: daemon_v1::ProgramStatusState::Working as i32,
            app: "codex".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let peer_managed = daemon_session_to_peer_session(&managed);
    assert!(peer_managed.managed);
    assert_eq!(peer_managed.agent_kind, "codex");
    assert!(peer_managed.busy);
    assert_eq!(peer_managed.state, "running");

    let shell = daemon_v1::SessionRecord {
        session_id: "session-22222222-2222-4222-8222-222222222222".into(),
        name: "build-shell".into(),
        state: daemon_v1::SessionLifecycleState::Running as i32,
        command: vec!["/bin/bash".into()],
        ..Default::default()
    };
    let peer_shell = daemon_session_to_peer_session(&shell);
    assert!(!peer_shell.managed);
    assert_eq!(peer_shell.agent_kind, "");
    assert!(!peer_shell.busy);
}

#[test]
fn select_terminal_session_excludes_managed_agent_drivers() {
    let managed = daemon_v1::SessionRecord {
        session_id: "session-11111111-1111-4111-8111-111111111111".into(),
        name: "agent".into(),
        state: daemon_v1::SessionLifecycleState::Running as i32,
        command: vec!["/codewire/bin/cw".into(), "__platform-agent-driver".into()],
        ..Default::default()
    };
    let shell = daemon_v1::SessionRecord {
        session_id: "session-22222222-2222-4222-8222-222222222222".into(),
        name: "worker-shell".into(),
        state: daemon_v1::SessionLifecycleState::Running as i32,
        command: vec!["/bin/bash".into()],
        ..Default::default()
    };
    let running = vec![managed, shell];

    // Omitted target_session picks the sole terminal session despite the running managed agent.
    let chosen = select_terminal_session(&running, "").expect("sole terminal session selected");
    assert_eq!(chosen.name, "worker-shell");

    // Explicitly targeting a managed conversation with --terminal fails closed.
    let err = select_terminal_session(&running, "agent")
        .expect_err("raw terminal input into a managed conversation must be refused");
    assert!(
        matches!(err, AppError::BadRequest(ref msg) if msg.contains("omit --terminal")),
        "unexpected error: {err:?}"
    );
}

#[test]
fn parse_single_managed_record_unwraps_daemon_record_envelope_and_states() {
    let completed = serde_json::to_vec(&serde_json::json!({
        "record": {
            "id": "550e8400-e29b-41d4-a716-446655440001",
            "state": "completed",
            "result": "All checks green.",
            "error": null
        },
        "session": { "session_id": "session-1" }
    }))
    .unwrap();
    assert_eq!(
        parse_single_managed_record(&completed),
        Some(ParsedManagedMessageRecord {
            state: Some(ManagedRecordState::Completed),
            reply_text: "All checks green.".into(),
            error_reason: String::new(),
        })
    );

    let errored = serde_json::to_vec(&serde_json::json!({
        "record": {
            "id": "550e8400-e29b-41d4-a716-446655440002",
            "state": "undelivered",
            "result": null,
            "error": "driver exited"
        }
    }))
    .unwrap();
    assert_eq!(
        parse_single_managed_record(&errored),
        Some(ParsedManagedMessageRecord {
            state: Some(ManagedRecordState::Error),
            reply_text: String::new(),
            error_reason: "driver exited".into(),
        })
    );
}

#[test]
fn parse_inbox_entries_extracts_result_and_server_attested_mesh_origins() {
    let payload = serde_json::json!({
        "messages": [
            {
                "id": "550e8400-e29b-41d4-a716-446655440001",
                "action": "message",
                "state": "completed",
                "text": "[Mesh message 550e8400-e29b-41d4-a716-446655440001 from lead/session-aaa]\nRun unit tests",
                "result": "All 42 unit tests passed.",
                "error": null,
                "created_at": "2026-12-12T17:00:00Z",
                "updated_at": "2026-12-12T17:00:05Z"
            },
            {
                "id": "550e8400-e29b-41d4-a716-446655440002",
                "action": "notification",
                "state": "pipe_written",
                "text": "[Mesh reply to 550e8400-e29b-41d4-a716-446655440000 from worker/session-bbb (completed)]\nFinished task.",
                "result": null,
                "error": null
            }
        ]
    });
    let bytes = serde_json::to_vec(&payload).unwrap();
    let entries = parse_inbox_entries(&bytes, 10);
    assert_eq!(entries.len(), 2);

    assert_eq!(
        entries[0].message_id,
        "550e8400-e29b-41d4-a716-446655440001"
    );
    assert_eq!(entries[0].from_peer_name, "lead");
    assert_eq!(entries[0].from_session_id, "session-aaa");
    assert_eq!(entries[0].reply_text, "All 42 unit tests passed.");
    assert_eq!(
        entries[0].state.as_known(),
        Some(proto::MeshMessageState::Completed)
    );
    assert!(entries[0].created_at.as_option().is_some());

    assert_eq!(entries[1].action, "notification");
    assert_eq!(entries[1].from_peer_name, "worker");
    assert_eq!(entries[1].from_session_id, "session-bbb");
    assert_eq!(
        entries[1].state.as_known(),
        Some(proto::MeshMessageState::Accepted)
    );
}
