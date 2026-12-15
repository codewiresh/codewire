use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_server_core::AppError;

use super::commands::append_bounded;
use super::host_managed::{parse_host_managed_session, select_host_managed_session};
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

#[test]
fn parse_host_managed_session_verifies_pinned_runtime_launcher_and_guest_root() {
    let digest = "a".repeat(64);
    let executable = format!("/run/codewire-runtime/cw/{digest}/cw");
    let guest_env = "11111111-1111-4111-8111-111111111111";
    let driver_id = "22222222-2222-4222-8222-222222222222";
    let guest_root = format!("/home/codewire/.local/state/codewire/managed-agents-v1/{guest_env}");
    let args = vec![
        "_agent-driver".to_owned(),
        "--environment".to_owned(),
        guest_env.to_owned(),
        "--driver-id".to_owned(),
        driver_id.to_owned(),
        "--guest-root".to_owned(),
        guest_root.clone(),
    ];
    let verified_cmd =
        codewire_daemon_proto::verified_guest_runtime::command(&executable, &args).unwrap();
    let record = daemon_v1::SessionRecord {
        session_id: format!("session-{driver_id}"),
        name: "byom-agent".into(),
        state: daemon_v1::SessionLifecycleState::Running as i32,
        command: verified_cmd,
        ..Default::default()
    };
    let parsed = parse_host_managed_session(&record).expect("valid verified-runtime session");
    assert_eq!(parsed.executable, executable);
    assert_eq!(parsed.guest_environment_id, guest_env);
    assert_eq!(parsed.driver_id, driver_id);
    assert_eq!(parsed.guest_root, guest_root);

    // Unpinned runtime path must be rejected.
    let mut unpinned = record.clone();
    unpinned.command = vec![
        "/tmp/cw".into(),
        "_agent-driver".into(),
        "--environment".into(),
        guest_env.into(),
        "--driver-id".into(),
        driver_id.into(),
        "--guest-root".into(),
        guest_root.clone(),
    ];
    assert!(parse_host_managed_session(&unpinned).is_none());

    // Tampered launcher prefix before executable must be rejected.
    let mut tampered_launcher = record.clone();
    tampered_launcher.command[0] = "/bin/sh".into();
    assert!(parse_host_managed_session(&tampered_launcher).is_none());

    // Mismatched --guest-root path traversal must be rejected.
    let mut bad_root = record;
    let last = bad_root.command.len() - 1;
    bad_root.command[last] = "/tmp/evil-root".into();
    assert!(parse_host_managed_session(&bad_root).is_none());
}

#[test]
fn select_host_managed_session_defaults_to_sole_session_and_refuses_ambiguous() {
    let digest = "b".repeat(64);
    let mk = |sid: &str, name: &str, driver_id: &str| {
        let guest_env = "11111111-1111-4111-8111-111111111111";
        parse_host_managed_session(&daemon_v1::SessionRecord {
            session_id: sid.into(),
            name: name.into(),
            command: vec![
                format!("/run/codewire-runtime/cw/{digest}/cw"),
                "_agent-driver".into(),
                "--environment".into(),
                guest_env.into(),
                "--driver-id".into(),
                driver_id.into(),
                "--guest-root".into(),
                format!("/home/codewire/.local/state/codewire/managed-agents-v1/{guest_env}"),
            ],
            ..Default::default()
        })
        .unwrap()
    };
    let s1 = mk("session-1", "lead", "22222222-2222-4222-8222-222222222222");
    let s2 = mk(
        "session-2",
        "reviewer",
        "33333333-3333-4333-8333-333333333333",
    );

    assert!(matches!(
        select_host_managed_session(&[], ""),
        Err(AppError::Precondition(_))
    ));
    assert_eq!(
        select_host_managed_session(std::slice::from_ref(&s1), "")
            .unwrap()
            .session_name,
        "lead"
    );
    let both = [s1, s2];
    match select_host_managed_session(&both, "") {
        Err(AppError::BadRequest(msg)) => {
            assert!(
                msg.contains("lead") && msg.contains("reviewer"),
                "expected clashing running session names in error, got: {msg}"
            );
        }
        other => panic!("expected BadRequest for ambiguous host sessions, got: {other:?}"),
    }
    assert_eq!(
        select_host_managed_session(&both, "reviewer")
            .unwrap()
            .session_id,
        "session-2"
    );
    assert!(matches!(
        select_host_managed_session(&both, "missing"),
        Err(AppError::NotFound(_))
    ));
}

#[test]
fn select_managed_session_picks_sole_running_ignoring_stopped() {
    let mk =
        |sid: &str, name: &str, state: proto::EnvironmentSessionState| proto::EnvironmentSession {
            session_id: sid.into(),
            name: name.into(),
            state: state.into(),
            ..Default::default()
        };

    // 1 running + >=1 stopped -> picks the single running conversation.
    let restarted = [
        mk(
            "session-old-1",
            "lead",
            proto::EnvironmentSessionState::Stopped,
        ),
        mk(
            "session-old-2",
            "lead-prev",
            proto::EnvironmentSessionState::Exited,
        ),
        mk(
            "session-live",
            "lead",
            proto::EnvironmentSessionState::Running,
        ),
        mk(
            "session-old-3",
            "helper",
            proto::EnvironmentSessionState::Failed,
        ),
    ];
    let picked = select_managed_session(&restarted, "").expect("sole running should be selected");
    assert_eq!(picked.session_id, "session-live");

    // Explicit target_session with shared name prefers the running session over stopped.
    let explicit = select_managed_session(&restarted, "lead").expect("named target");
    assert_eq!(explicit.session_id, "session-live");

    // 2 running + 1 stopped -> BadRequest naming only the clashing running sessions.
    let ambiguous = [
        mk(
            "session-old",
            "archived",
            proto::EnvironmentSessionState::Stopped,
        ),
        mk("session-1", "lead", proto::EnvironmentSessionState::Running),
        mk(
            "session-2",
            "reviewer",
            proto::EnvironmentSessionState::Starting,
        ),
    ];
    match select_managed_session(&ambiguous, "") {
        Err(AppError::BadRequest(msg)) => {
            assert!(
                msg.contains("lead") && msg.contains("reviewer"),
                "expected clashing running session names in error, got: {msg}"
            );
            assert!(
                !msg.contains("archived"),
                "stopped session should not be listed as clashing running: {msg}"
            );
        }
        other => panic!("expected BadRequest for multiple running sessions, got: {other:?}"),
    }

    // 0 running + >=1 stopped -> Precondition stating no running conversation and noting stopped.
    let only_stopped = [
        mk(
            "session-old-1",
            "lead",
            proto::EnvironmentSessionState::Stopped,
        ),
        mk("session-old-2", "", proto::EnvironmentSessionState::Exited),
    ];
    match select_managed_session(&only_stopped, "") {
        Err(AppError::Precondition(msg)) => {
            assert!(
                msg.contains("no running managed conversation"),
                "expected no running message, got: {msg}"
            );
            assert!(
                msg.contains("lead") && msg.contains("session-old-2"),
                "expected stopped session names/ids in error, got: {msg}"
            );
        }
        other => panic!("expected Precondition when only stopped sessions exist, got: {other:?}"),
    }

    // 0 sessions -> Precondition stating no running conversation.
    assert!(matches!(
        select_managed_session(&[], ""),
        Err(AppError::Precondition(_))
    ));
}

#[test]
fn report_validation_and_canonical_fingerprinting_bounds() {
    use super::mailbox::{
        InboxCursor, MAX_MAILBOX_META_KEYS, fingerprint_send_request, validate_report_and_metadata,
    };

    // Report requires a non-unspecified status.
    let missing_status = proto::SendMeshMessageRequest {
        text: "done".into(),
        report: true,
        status: proto::MeshReportStatus::Unspecified.into(),
        ..Default::default()
    };
    assert!(matches!(
        validate_report_and_metadata(&missing_status),
        Err(AppError::BadRequest(_))
    ));

    // Report cannot be combined with allow_terminal.
    let report_terminal = proto::SendMeshMessageRequest {
        text: "done".into(),
        report: true,
        allow_terminal: true,
        status: proto::MeshReportStatus::Done.into(),
        ..Default::default()
    };
    assert!(matches!(
        validate_report_and_metadata(&report_terminal),
        Err(AppError::BadRequest(_))
    ));

    // Rejects invalid key characters and excess key counts.
    let mut bad_key_req = proto::SendMeshMessageRequest {
        text: "blocked".into(),
        report: true,
        status: proto::MeshReportStatus::Blocked.into(),
        ..Default::default()
    };
    bad_key_req.metadata.insert("UPPER".into(), "1".into());
    assert!(matches!(
        validate_report_and_metadata(&bad_key_req),
        Err(AppError::BadRequest(_))
    ));

    let mut too_many = proto::SendMeshMessageRequest {
        text: "blocked".into(),
        report: true,
        status: proto::MeshReportStatus::Blocked.into(),
        ..Default::default()
    };
    for i in 0..=MAX_MAILBOX_META_KEYS {
        too_many.metadata.insert(format!("k{i}"), "v".into());
    }
    assert!(matches!(
        validate_report_and_metadata(&too_many),
        Err(AppError::BadRequest(_))
    ));

    // Valid report passes validation and hashes metadata deterministically.
    let mut r1 = proto::SendMeshMessageRequest {
        text: "ready".into(),
        report: true,
        status: proto::MeshReportStatus::Done.into(),
        ..Default::default()
    };
    r1.metadata.insert("b".into(), "2".into());
    r1.metadata.insert("a".into(), "1".into());
    assert_eq!(validate_report_and_metadata(&r1).unwrap(), "done");

    let mut r2 = r1.clone();
    r2.metadata.clear();
    r2.metadata.insert("a".into(), "1".into());
    r2.metadata.insert("b".into(), "2".into());
    assert_eq!(
        fingerprint_send_request(&r1, "done"),
        fingerprint_send_request(&r2, "done")
    );

    // Changing metadata changes the fingerprint so idempotency detects drift without storing meta in PG.
    r2.metadata.insert("b".into(), "3".into());
    assert_ne!(
        fingerprint_send_request(&r1, "done"),
        fingerprint_send_request(&r2, "done")
    );

    // Legacy non-report messages preserve exact sha256(text) fingerprint.
    let legacy = proto::SendMeshMessageRequest {
        text: "hello".into(),
        ..Default::default()
    };
    assert_eq!(
        fingerprint_send_request(&legacy, "unspecified"),
        sha256_hex("hello")
    );

    // Explicit cursor covers seq <= acked_through_seq and out-of-order message IDs.
    let mut cursor = InboxCursor {
        acked_through_seq: 5,
        ..Default::default()
    };
    cursor.acked_message_ids.insert("id-9".into());
    assert!(cursor.is_acked(5, "id-5"));
    assert!(!cursor.is_acked(6, "id-6"));
    assert!(cursor.is_acked(9, "id-9"));
}
