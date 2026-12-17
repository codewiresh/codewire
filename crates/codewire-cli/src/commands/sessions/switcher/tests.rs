use super::*;
use crate::commands::sessions::program_status::ProgramStatusView;

fn mk_session(
    id: &str,
    name: &str,
    state: &str,
    program_status: Option<ProgramStatusView>,
) -> EnvironmentSessionView {
    EnvironmentSessionView {
        session_id: id.into(),
        name: name.into(),
        parent_session_id: String::new(),
        cleanup_unknown: false,
        started_at: String::new(),
        launch_generation: 1,
        state: state.into(),
        command: vec!["bash".into()],
        working_dir: "/workspace".into(),
        pty: true,
        exit_code: if state == "Exited" { Some(0) } else { None },
        output_end_offset: 0,
        output_start_offset: 0,
        status_message: String::new(),
        program_status,
    }
}

fn mk_env(
    name: &str,
    location: Location,
    state: &str,
    sessions: Vec<EnvironmentSessionView>,
) -> SwitcherEnvironment {
    SwitcherEnvironment {
        target: CurrentTargetConfig {
            kind: match location {
                Location::Local => "local".into(),
                Location::Cloud => "env".into(),
                Location::Host => "host".into(),
            },
            target_ref: format!("id-{name}"),
            name: name.into(),
        },
        organization_id: None,
        name: name.into(),
        location,
        state: state.into(),
        sessions,
        collapsed: false,
    }
}

fn sample_environments() -> Vec<SwitcherEnvironment> {
    vec![
        mk_env(
            "api-dev",
            Location::Local,
            "running",
            vec![
                mk_session(
                    "s-claude",
                    "claude",
                    "Running",
                    Some(ProgramStatusView {
                        state: ProgramStatusState::Working,
                        app: "claude".into(),
                        kind: String::new(),
                        title: "Refactoring oidc.rs".into(),
                        message: String::new(),
                    }),
                ),
                mk_session(
                    "s-codex",
                    "codex",
                    "Running",
                    Some(ProgramStatusView {
                        state: ProgramStatusState::Blocked,
                        app: "codex".into(),
                        kind: "permission".into(),
                        title: String::new(),
                        message: "Run cargo test?".into(),
                    }),
                ),
                mk_session("s-shell", "shell", "Running", None),
            ],
        ),
        mk_env("frontend-vm", Location::Local, "stopped", vec![]),
        mk_env(
            "staging-repro",
            Location::Cloud,
            "running",
            vec![mk_session("s-tests", "tests", "Exited", None)],
        ),
    ]
}

#[test]
fn attention_section_surfaces_blocked_sessions_and_selects_them_first() {
    let mut switcher = WorkspaceSwitcher::new(sample_environments(), None, None);
    let rendered = switcher
        .render(Style::new(false, Charset::Unicode), 100, 20)
        .join("\n");
    assert!(rendered.contains("ATTENTION (1)"), "{rendered}");
    assert!(rendered.contains("LOCAL VMs"), "{rendered}");
    assert!(rendered.contains("CLOUD SANDBOXES"), "{rendered}");
    assert!(rendered.contains("blocked: permission"), "{rendered}");
    assert!(rendered.contains("\"Run cargo test?\""), "{rendered}");
    assert!(!rendered.contains('\x1b'));

    // Enter immediately attaches to the focused blocked session.
    assert_eq!(
        switcher.handle(Key::Enter),
        Step::Done(SwitcherAction::AttachSession {
            env_index: 0,
            session_id: "s-codex".into(),
        })
    );
}

#[test]
fn collapse_and_expand_vm_with_left_and_right_keys() {
    let mut switcher = WorkspaceSwitcher::new(sample_environments(), None, None);
    // Move down from Attention row to api-dev VM row.
    assert_eq!(switcher.handle(Key::Char('j')), Step::Continue);
    assert_eq!(switcher.handle(Key::Left), Step::Continue);
    let collapsed = switcher
        .render(Style::new(false, Charset::Unicode), 100, 20)
        .join("\n");
    assert!(!collapsed.contains("+ new session\n  ▸"), "{collapsed}");
    assert!(collapsed.contains("▸ ● api-dev"), "{collapsed}");

    assert_eq!(switcher.handle(Key::Right), Step::Continue);
    let expanded = switcher
        .render(Style::new(false, Charset::Unicode), 100, 20)
        .join("\n");
    assert!(expanded.contains("▾ ● api-dev"), "{expanded}");
}

#[test]
fn fuzzy_filter_supports_substring_and_subsequence_and_clears_on_escape() {
    assert!(fuzzy_match("staging-repro", "stg"));
    assert!(fuzzy_match("api-dev", "api"));
    assert!(!fuzzy_match("api-dev", "xyz"));

    let mut switcher = WorkspaceSwitcher::new(sample_environments(), None, None);
    assert_eq!(switcher.handle(Key::Char('/')), Step::Continue);
    assert!(switcher.is_filtering());
    for c in "stgrp".chars() {
        assert_eq!(switcher.handle(Key::Char(c)), Step::Continue);
    }
    assert_eq!(switcher.query(), "stgrp");
    let filtered = switcher
        .render(Style::new(false, Charset::Unicode), 100, 20)
        .join("\n");
    assert!(filtered.contains("staging-repro"), "{filtered}");
    assert!(!filtered.contains("frontend-vm"), "{filtered}");

    assert_eq!(switcher.handle(Key::Escape), Step::Continue);
    assert!(!switcher.is_filtering());
    assert!(switcher.query().is_empty());
}

#[test]
fn stop_session_requires_confirmation_and_new_vm_or_session_shortcuts_work() {
    let mut switcher = WorkspaceSwitcher::new(sample_environments(), None, None);
    // Focused on blocked session `s-codex`: press x then n (cancel).
    assert_eq!(switcher.handle(Key::Char('x')), Step::Continue);
    let prompt = switcher
        .render(Style::new(false, Charset::Unicode), 100, 20)
        .join("\n");
    assert!(
        prompt.contains("Stop session api-dev/codex? [y/N]"),
        "{prompt}"
    );
    assert_eq!(switcher.handle(Key::Char('n')), Step::Continue);

    // Press x then y (confirm).
    assert_eq!(switcher.handle(Key::Char('x')), Step::Continue);
    assert_eq!(
        switcher.handle(Key::Char('y')),
        Step::Done(SwitcherAction::StopSession {
            env_index: 0,
            session_id: "s-codex".into(),
        })
    );

    // Shortcut `c` creates a session in the highlighted running VM.
    assert_eq!(
        switcher.handle(Key::Char('c')),
        Step::Done(SwitcherAction::NewSession { env_index: 0 })
    );
    // Shortcut `n` creates a new VM.
    assert_eq!(
        switcher.handle(Key::Char('n')),
        Step::Done(SwitcherAction::NewEnvironment)
    );
    // Shortcut `s` toggles sidebar mode.
    assert_eq!(
        switcher.handle(Key::Char('s')),
        Step::Done(SwitcherAction::ToggleSidebar)
    );
}

#[test]
fn selecting_stopped_vm_requests_wake_and_attach() {
    let envs = vec![mk_env("frontend-vm", Location::Local, "stopped", vec![])];
    let mut switcher = WorkspaceSwitcher::new(envs, None, None);
    assert_eq!(
        switcher.handle(Key::Enter),
        Step::Done(SwitcherAction::WakeAndAttach { env_index: 0 })
    );
}
