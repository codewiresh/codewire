//! Unit tests for the Automations execution runner and scheduler helpers (#6750).

use codewire_platform_credentials::ConfirmedWith;
use codewire_project::{CredentialBinding, NetworkBinding, ProjectSpec};
use time::OffsetDateTime;

use super::runner::{
    OutputBuffer, SandboxPollState, automation_create_request_id, automation_sandbox_name,
    build_action_command, build_sandbox_create_body, sanitize_error_message,
};
use super::scheduler::scheduled_occurrence_key;
use super::{AutomationActionKind, AutomationCadence, AutomationRecord};

#[test]
fn build_action_command_formats_bash_and_supported_agents() {
    let bash = build_action_command(AutomationActionKind::Command, None, "echo automation-smoke")
        .expect("bash command");
    assert_eq!(bash, vec!["bash", "-lc", "echo automation-smoke"]);

    let codex = build_action_command(
        AutomationActionKind::AgentPrompt,
        Some("Codex"),
        "- return automation-agent-smoke",
    )
    .expect("codex command");
    assert_eq!(
        codex,
        vec![
            "codex",
            "exec",
            "--skip-git-repo-check",
            "--dangerously-bypass-approvals-and-sandbox",
            "--",
            "- return automation-agent-smoke",
        ]
    );

    let claude = build_action_command(
        AutomationActionKind::AgentPrompt,
        Some("Claude Code"),
        "summarize PRs",
    )
    .expect("claude command");
    assert_eq!(
        claude,
        vec![
            "claude",
            "-p",
            "summarize PRs",
            "--permission-mode",
            "bypassPermissions",
        ]
    );

    let agy = build_action_command(
        AutomationActionKind::AgentPrompt,
        Some("  Antigravity "),
        "check builds",
    )
    .expect("antigravity command");
    assert_eq!(
        agy,
        vec![
            "agy",
            "-p",
            "check builds",
            "--dangerously-skip-permissions",
        ]
    );
}

#[test]
fn build_action_command_rejects_empty_input_missing_agent_and_unknown_agent() {
    let empty = build_action_command(AutomationActionKind::Command, None, "   ").unwrap_err();
    assert_eq!(empty.code, "action_input_required");

    let missing_agent =
        build_action_command(AutomationActionKind::AgentPrompt, None, "hi").unwrap_err();
    assert_eq!(missing_agent.code, "action_agent_required");

    let unsupported =
        build_action_command(AutomationActionKind::AgentPrompt, Some("unknown-bot"), "hi")
            .unwrap_err();
    assert_eq!(unsupported.code, "unsupported_agent");
}

#[test]
fn output_buffer_strips_nul_bytes_and_truncates_cleanly() {
    let mut buf = OutputBuffer::new(10);
    buf.push_bytes(b"hello\0 ");
    buf.push_bytes(b"world!");
    assert_eq!(buf.finish(), "hello worl\n[output truncated]");

    let mut untruncated = OutputBuffer::new(64);
    untruncated.push_bytes(b"line1\n\0line2\n");
    assert_eq!(untruncated.finish(), "line1\nline2\n");
}

#[test]
fn sandbox_name_request_id_and_occurrence_key_are_deterministic_and_bounded() {
    let run_id = "550e8400-e29b-41d4-a716-446655440000";
    let name = automation_sandbox_name(run_id);
    assert!(name.starts_with("auto-"));
    assert!(name.len() <= 63);
    assert!(
        name.chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-')
    );

    let req_id = automation_create_request_id(run_id);
    assert!(
        (16..=64).contains(&req_id.len()),
        "request_id length out of bounds: {}",
        req_id.len()
    );
    let short_req_id = automation_create_request_id("r1");
    assert!(
        (16..=64).contains(&short_req_id.len()),
        "short request_id length out of bounds: {}",
        short_req_id.len()
    );

    let ts =
        codewire_orchestration_core::time_util::parse_rfc3339_utc("2026-11-29T14:30:00Z").unwrap();
    assert_eq!(
        scheduled_occurrence_key(ts),
        "scheduled:2026-11-29T14:30:00Z"
    );
    assert_eq!(sanitize_error_message("\0  \0"), "automation run failed");
}

#[test]
fn build_sandbox_create_body_forwards_network_policy_defaults_image_and_never_remerges_preset() {
    let now = OffsetDateTime::now_utc();
    let base = AutomationRecord {
        id: "auto-1".to_owned(),
        org_id: "org-1".to_owned(),
        owner_user_id: Some("owner-1".to_owned()),
        name: "Nightly".to_owned(),
        action_kind: AutomationActionKind::Command,
        action_agent: None,
        action_input: "echo ok".to_owned(),
        preset_id: None,
        project_spec: ProjectSpec {
            schema_version: codewire_project::PROJECT_SCHEMA_VERSION,
            ..ProjectSpec::default()
        },
        cadence: AutomationCadence::Daily,
        weekday: None,
        local_time: "09:00".to_owned(),
        timezone: "UTC".to_owned(),
        paused: false,
        next_run_at: Some(now),
        created_at: now,
        updated_at: now,
        latest_run: None,
    };

    // 1. Default Sandbox automation (preset_id: None, empty image & repos) gets
    //    the canonical default workspace image and no network policy.
    let default_body = build_sandbox_create_body(&base, "550e8400-e29b-41d4-a716-446655440000");
    assert_eq!(default_body.preset_id, None);
    assert!(default_body.project_spec.preset.is_empty());
    assert_eq!(
        default_body.project_spec.image,
        crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE
    );
    assert_eq!(default_body.network_policy, None);
    assert!(!default_body.confirm_personal_credentials);
    assert_eq!(default_body.confirmed_with, ConfirmedWith::UserToken);

    // 2. Snapshotted preset + restrictive network policy + personal credential profile:
    //    preset_id and project_spec.preset are cleared so live preset edits cannot
    //    merge into the run, custom image is preserved, and network_policy is always
    //    forwarded so create_environment_core fails closed if network policies are off.
    let mut configured = base;
    configured.preset_id = Some("preset-123".to_owned());
    configured.project_spec.preset = "org-preset-slug".to_owned();
    configured.project_spec.image = "ghcr.io/example/custom:1".to_owned();
    configured.project_spec.network = Some(NetworkBinding {
        policy: "locked".to_owned(),
    });
    configured.project_spec.credentials = Some(CredentialBinding {
        profile: "user/work".to_owned(),
    });

    let body = build_sandbox_create_body(&configured, "550e8400-e29b-41d4-a716-446655440000");
    assert_eq!(body.preset_id, None);
    assert!(body.project_spec.preset.is_empty());
    assert_eq!(body.project_spec.image, "ghcr.io/example/custom:1");
    assert_eq!(body.network_policy.as_deref(), Some("locked"));
    assert!(body.confirm_personal_credentials);
    assert_eq!(body.confirmed_with, ConfirmedWith::UserToken);
}

#[test]
fn sandbox_poll_state_treats_creating_and_startup_states_as_booting() {
    for state in ["pending", "creating", "starting"] {
        assert_eq!(
            SandboxPollState::parse(state, false, ""),
            SandboxPollState::Booting,
            "state {state} must stay Booting"
        );
    }
    assert_eq!(
        SandboxPollState::parse("running", false, ""),
        SandboxPollState::Booting
    );
    assert_eq!(
        SandboxPollState::parse("running", true, ""),
        SandboxPollState::Ready
    );
    assert_eq!(
        SandboxPollState::parse("error", false, ""),
        SandboxPollState::TerminalError
    );
    assert_eq!(
        SandboxPollState::parse("creating", false, "boom"),
        SandboxPollState::TerminalError
    );
    for state in ["stopping", "stopped", "destroying", "destroyed"] {
        assert_eq!(
            SandboxPollState::parse(state, false, ""),
            SandboxPollState::TerminalStopped,
            "state {state} must fail as TerminalStopped"
        );
    }
}
