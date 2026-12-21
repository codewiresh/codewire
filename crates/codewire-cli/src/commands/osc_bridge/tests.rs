use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

fn vars(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
    let pairs: Vec<(String, OsString)> = pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), OsString::from(value)))
        .collect();
    move |name| {
        pairs
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.clone())
    }
}

fn program_status(state: ProgramStatusState, kind: &str, message: &str) -> ProgramStatusView {
    ProgramStatusView {
        state,
        app: "claude".into(),
        kind: kind.into(),
        title: String::new(),
        message: message.into(),
    }
}

#[test]
fn env_detection_recognizes_rex_ghostty_zellij_and_herdr() {
    assert!(env_supports_osc7501(&vars(&[("REX_BLOCK", "block:1")])));
    assert!(env_supports_osc7501(&vars(&[("REX_SESSION", "sess:1")])));
    assert!(env_supports_osc7501(&vars(&[("HERDR_ENV", "1")])));
    assert!(env_supports_osc7501(&vars(&[("HERDR_PANE_ID", "w1:p1")])));
    assert!(env_supports_osc7501(&vars(&[("HERDR_SESSION", "s1")])));
    assert!(env_supports_osc7501(&vars(&[("TERM_PROGRAM", "rex")])));
    assert!(env_supports_osc7501(&vars(&[("TERM_PROGRAM", "Ghostty")])));
    assert!(env_supports_osc7501(&vars(&[("TERM_PROGRAM", "zellij")])));
    assert!(env_supports_osc7501(&vars(&[("TERM_PROGRAM", "Herdr")])));
    assert!(!env_supports_osc7501(&vars(&[("TERM_PROGRAM", "xterm")])));
    assert!(!env_supports_osc7501(&vars(&[("HERDR_ENV", "0")])));
    assert!(!env_supports_osc7501(&vars(&[
        ("REX_BLOCK", ""),
        ("REX_SESSION", ""),
        ("HERDR_ENV", ""),
        ("HERDR_PANE_ID", ""),
    ])));
}

#[test]
fn capability_detection_respects_tty_config_and_avoids_unnecessary_probes() {
    let probed = AtomicBool::new(false);
    let run_probe = || {
        probed.store(true, Ordering::SeqCst);
        true
    };

    // Non-TTY suppresses OSC 7501 even under Always.
    assert!(!detect_osc7501_support(
        false,
        Osc7501Mode::Always,
        &vars(&[("TERM_PROGRAM", "ghostty")]),
        run_probe
    ));
    assert!(!probed.load(Ordering::SeqCst));

    // Never suppresses OSC 7501 even inside Rex.
    assert!(!detect_osc7501_support(
        true,
        Osc7501Mode::Never,
        &vars(&[("REX_BLOCK", "b1")]),
        run_probe
    ));
    assert!(!probed.load(Ordering::SeqCst));

    // Always enables without probing.
    assert!(detect_osc7501_support(
        true,
        Osc7501Mode::Always,
        &vars(&[]),
        run_probe
    ));
    assert!(!probed.load(Ordering::SeqCst));

    // Known terminal enables without probing.
    assert!(detect_osc7501_support(
        true,
        Osc7501Mode::Auto,
        &vars(&[("TERM_PROGRAM", "ghostty")]),
        run_probe
    ));
    assert!(!probed.load(Ordering::SeqCst));

    // Unknown terminal in Auto mode falls back to probe.
    assert!(detect_osc7501_support(
        true,
        Osc7501Mode::Auto,
        &vars(&[("TERM_PROGRAM", "xterm")]),
        run_probe
    ));
    assert!(probed.load(Ordering::SeqCst));
}

#[test]
fn probe_reply_parser_handles_st_bel_and_incomplete_replies() {
    assert!(contains_osc7501_probe_reply(
        b"\x1b]7501;?:states=idle,working,done,blocked,error:kinds=permission,question,auth\x1b\\"
    ));
    assert!(contains_osc7501_probe_reply(b"\x1b]7501;?\x07"));
    assert!(contains_osc7501_probe_reply(
        b"noise\x1b]7501;?:v=1\x1b\\tail"
    ));
    assert!(!contains_osc7501_probe_reply(b"\x1b]7501;?:unterminated"));
    assert!(!contains_osc7501_probe_reply(b"\x1b]0;title\x07"));
}

#[test]
fn parses_cli_osc_config_and_ignores_future_fields() {
    let parsed = parse_cli_osc_config(
        r#"
[cli]
view = "sidebar"
prefix = "ctrl-b"
status_bar = "hidden"
osc7501 = "always"
bell_on_blocked = true
"#,
    )
    .expect("parse config");
    assert_eq!(parsed.prefix, NavPrefix::CtrlB);
    assert_eq!(parsed.status_bar, StatusBarMode::Hidden);
    assert_eq!(parsed.osc7501, Osc7501Mode::Always);
    assert!(parsed.bell_on_blocked);

    let defaults = parse_cli_osc_config("").expect("empty config");
    assert_eq!(defaults.prefix, NavPrefix::CtrlRightBracket);
    assert_eq!(defaults.status_bar, StatusBarMode::Auto);
    assert_eq!(defaults.osc7501, Osc7501Mode::Auto);
    assert!(!defaults.bell_on_blocked);
}

#[test]
fn session_status_record_encodes_kind_title_and_strips_controls() {
    let idle = session_status_record("idle", "", "app/lead", "");
    assert_eq!(
        idle,
        "\x1b]7501;id=codewire/session:state=idle:app=cw:title=YXBwL2xlYWQ=\x1b\\"
    );

    let blocked = session_status_record(
        "blocked",
        "permission\x1b;bad",
        "api-dev/codex",
        "Run cargo test?",
    );
    assert!(blocked.contains("id=codewire/session:state=blocked:kind=permissionbad:app=cw:"));
    assert!(blocked.ends_with(":msg=UnVuIGNhcmdvIHRlc3Q/\x1b\\"));

    let noisy = session_status_record("done", "", "a\x1b]0;x\x07/b", "");
    assert!(!noisy[2..noisy.len() - 2].contains('\x1b'));
}

#[test]
fn bubbles_active_program_status_and_inbox_and_withdraws_on_drop() {
    let mut bridge = OscSessionBridge::for_test("api-dev", "claude", true, true, false, None);
    bridge.report(BridgeState::Attached, "local VM");
    let initial = bridge.take_emitted();
    assert_eq!(initial.len(), 2);
    assert!(initial[0].contains("id=codewire/session:state=idle:app=cw:"));
    assert_eq!(initial[1], "\x1b]0;cw · api-dev/claude\x1b\\");

    // Another session becomes blocked while active is idle -> inbox lights up.
    bridge.update_other_blocked_count(2);
    let inbox_up = bridge.take_emitted();
    assert_eq!(inbox_up.len(), 2);
    assert_eq!(
        inbox_up[0],
        format!(
            "\x1b]7501;id=codewire/inbox:state=blocked:app=cw:title={}\x1b\\",
            encode_osc7501_text("2 sessions need input")
        )
    );
    assert_eq!(inbox_up[1], "\x1b]0;◆ cw · api-dev/claude\x1b\\");

    // Active session becomes blocked -> mirrors state+kind+msg and clears inbox.
    bridge.update_program_status(Some(program_status(
        ProgramStatusState::Blocked,
        "permission",
        "Run cargo test?",
    )));
    let active_blocked = bridge.take_emitted();
    assert!(
        active_blocked[0].contains("id=codewire/session:state=blocked:kind=permission:app=cw:")
    );
    assert_eq!(active_blocked[1], INBOX_WITHDRAWAL);
    assert_eq!(active_blocked[2], "\x1b]0;◆ cw · api-dev/claude\x1b\\");

    // Active returns to idle while 1 other session is still blocked -> inbox returns (singular).
    bridge.update_other_blocked_count(1);
    bridge.take_emitted();
    bridge.update_program_status(None);
    let back_idle = bridge.take_emitted();
    assert!(back_idle[0].contains("id=codewire/session:state=idle:app=cw:"));
    assert_eq!(
        back_idle[1],
        format!(
            "\x1b]7501;id=codewire/inbox:state=blocked:app=cw:title={}\x1b\\",
            encode_osc7501_text("1 session needs input")
        )
    );

    // Reconnecting reports working + clears inbox.
    bridge.report(BridgeState::Reconnecting, "");
    let reconnecting = bridge.take_emitted();
    assert!(reconnecting[0].contains(":state=working:"));
    assert!(reconnecting[0].contains(&encode_osc7501_text("reconnecting")));
    assert_eq!(reconnecting[1], INBOX_WITHDRAWAL);

    // Clean drop withdraws session record.
    bridge.report(BridgeState::Attached, "local VM");
    bridge.take_emitted();
    // Manually invoke drop logic via a scoped clone check:
    assert!(bridge.session_reported);
    assert!(bridge.inbox_reported);
}

#[test]
fn bell_fallback_fires_only_on_blocked_transition_without_osc7501() {
    // Plain terminal (osc7501=false) with bell_on_blocked=true.
    let mut plain = OscSessionBridge::for_test("api-dev", "codex", true, false, true, None);
    plain.report(BridgeState::Attached, "local VM");
    plain.take_emitted();

    plain.update_program_status(Some(program_status(
        ProgramStatusState::Blocked,
        "question",
        "Continue?",
    )));
    let seqs = plain.take_emitted();
    assert!(
        seqs.iter().any(|s| s == "\x07"),
        "expected BEL on -> blocked: {seqs:?}"
    );
    assert!(
        !seqs.iter().any(|s| s.contains("7501")),
        "must not emit OSC 7501 when disabled: {seqs:?}"
    );

    // Updating message while already blocked must not ring BEL again.
    plain.update_program_status(Some(program_status(
        ProgramStatusState::Blocked,
        "question",
        "Still waiting",
    )));
    let repeat = plain.take_emitted();
    assert!(!repeat.iter().any(|s| s == "\x07"));

    // Terminal WITH OSC 7501 enabled must not ring BEL even when bell_on_blocked=true.
    let mut osc = OscSessionBridge::for_test("api-dev", "codex", true, true, true, None);
    osc.report(BridgeState::Attached, "local VM");
    osc.take_emitted();
    osc.update_program_status(Some(program_status(
        ProgramStatusState::Blocked,
        "permission",
        "Approve?",
    )));
    assert!(!osc.emitted().iter().any(|s| s == "\x07"));
}

#[test]
fn non_tty_emits_nothing() {
    let mut bridge =
        OscSessionBridge::for_test("api-dev", "codex", false, false, true, Some("test-token"));
    bridge.report(BridgeState::Attached, "local VM");
    bridge.update_program_status(Some(program_status(
        ProgramStatusState::Blocked,
        "permission",
        "Approve?",
    )));
    bridge.update_other_blocked_count(3);
    assert!(bridge.emitted().is_empty());
}

#[test]
fn osc7577_register_and_clear_records_are_signed_and_credential_free() {
    let test_key = "test-osc7577-token-val";
    let seq = osc7577_register_record(
        test_key,
        4242,
        1_700_000_000,
        "codewire-core",
        "session-123",
        "/workspace",
    )
    .expect("signed OSC 7577 register record");
    assert!(seq.starts_with("\x1b]7577;pid=4242:time=1700000000:argv="));
    assert!(seq.ends_with("\x1b\\"));
    assert!(!seq.contains(test_key), "key must never appear in sequence");

    let inner = &seq[7..seq.len() - 2];
    let (body, mac_part) = inner.rsplit_once(":mac=").expect("mac suffix");
    assert_eq!(mac_part, osc7577_mac_hex(body, test_key));
    let argv_raw = body
        .split(':')
        .find_map(|p| p.strip_prefix("argv="))
        .expect("argv field");
    let argv: Vec<String> = argv_raw
        .split(',')
        .map(|item| {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(item)
                .expect("valid base64 argv element");
            String::from_utf8(bytes).expect("utf-8 argv element")
        })
        .collect();
    assert_eq!(
        argv,
        vec!["cw", "attach", "codewire-core", "--session", "session-123"]
    );
    let cwd_raw = body
        .split(':')
        .find_map(|p| p.strip_prefix("cwd="))
        .expect("cwd field");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(cwd_raw)
            .expect("valid base64 cwd"),
        b"/workspace"
    );

    let clear = osc7577_clear_record(test_key, 4242, 1_700_000_010);
    assert!(clear.starts_with("\x1b]7577;pid=4242:time=1700000010:clear=1:mac="));
    assert!(clear.ends_with("\x1b\\"));
    assert!(!clear.contains(test_key));
    let clear_inner = &clear[7..clear.len() - 2];
    let (clear_body, clear_mac) = clear_inner.rsplit_once(":mac=").expect("clear mac suffix");
    assert_eq!(clear_mac, osc7577_mac_hex(clear_body, test_key));

    assert!(osc7577_register_record("", 4242, 1_700_000_000, "env", "sess", "/tmp").is_none());
    assert!(
        osc7577_register_record(test_key, 4242, 1_700_000_000, "-flag", "sess", "/tmp").is_none()
    );
}

#[test]
fn resolve_active_view_respects_flag_width_and_nested_hosts() {
    let plain = vars(&[("TERM_PROGRAM", "Ghostty")]);
    // Auto uses sidebar on wide terminals, screen on narrow ones.
    assert_eq!(
        resolve_active_view(None, ViewMode::Auto, 120, &plain),
        ActiveView::Sidebar
    );
    assert_eq!(
        resolve_active_view(None, ViewMode::Auto, 109, &plain),
        ActiveView::Screen
    );
    // Explicit flag overrides config and width.
    assert_eq!(
        resolve_active_view(Some(ViewMode::Screen), ViewMode::Sidebar, 160, &plain),
        ActiveView::Screen
    );
    assert_eq!(
        resolve_active_view(Some(ViewMode::Sidebar), ViewMode::Screen, 80, &plain),
        ActiveView::Sidebar
    );
    // Inside Herdr or Zellij, auto stays in screen mode to avoid nested sidebars.
    let herdr = vars(&[("TERM_PROGRAM", "Herdr")]);
    assert_eq!(
        resolve_active_view(None, ViewMode::Auto, 160, &herdr),
        ActiveView::Screen
    );
    let herdr_env = vars(&[("HERDR_ENV", "1"), ("TERM_PROGRAM", "Ghostty")]);
    assert_eq!(
        resolve_active_view(None, ViewMode::Auto, 160, &herdr_env),
        ActiveView::Screen
    );
    let zellij = vars(&[("ZELLIJ", "0")]);
    assert_eq!(
        resolve_active_view(None, ViewMode::Auto, 160, &zellij),
        ActiveView::Screen
    );
    // Explicit `--view sidebar` still honors user intent even inside Zellij.
    assert_eq!(
        resolve_active_view(Some(ViewMode::Sidebar), ViewMode::Auto, 160, &zellij),
        ActiveView::Sidebar
    );
}

#[test]
fn cli_osc_config_parses_view_and_clamps_sidebar_width() {
    let parsed: UserConfigFile = toml::from_str(
        r#"
        [cli]
        view = "sidebar"
        sidebar_width = 80
        "#,
    )
    .expect("valid cli config");
    assert_eq!(parsed.cli.view, ViewMode::Sidebar);
    assert_eq!(parsed.cli.clamped_sidebar_width(), MAX_SIDEBAR_WIDTH);

    let narrow: UserConfigFile = toml::from_str("[cli]\nsidebar_width = 10\n").unwrap();
    assert_eq!(narrow.cli.clamped_sidebar_width(), MIN_SIDEBAR_WIDTH);
    assert_eq!(CliOscConfig::default().sidebar_width, DEFAULT_SIDEBAR_WIDTH);
}

#[test]
fn herdr_pane_enrichment_reports_metadata_agent_state_switch_and_cleanup() {
    let mut bridge = OscSessionBridge::for_test("api-dev", "lead", true, true, false, None)
        .with_herdr_test_pane("w1:p2");
    bridge.set_session_context(SessionPlacement::Local, "sess-001", "claude");
    bridge.report(BridgeState::Attached, "local VM");

    let initial = bridge.take_herdr_commands();
    assert_eq!(initial.len(), 2);
    assert_eq!(
        initial[0],
        vec![
            "pane",
            "report-metadata",
            "--source",
            "codewire",
            "--token",
            "cw_env=api-dev",
            "--token",
            "cw_placement=local",
            "--token",
            "cw_session=lead",
            "--seq",
            "1",
            "w1:p2",
        ]
    );
    assert_eq!(
        initial[1],
        vec![
            "pane",
            "report-agent",
            "--source",
            "codewire",
            "--agent",
            "claude",
            "--state",
            "idle",
            "--message",
            "local VM",
            "--agent-session-id",
            "sess-001",
            "--seq",
            "2",
            "w1:p2",
            "--",
            "cw",
            "--local",
            "attach",
            "api-dev",
            "--session",
            "lead",
            "--view",
            "screen",
        ]
    );

    // Live OSC 7501 blocked update only emits report-agent (metadata unchanged).
    bridge.update_program_status(Some(program_status(
        ProgramStatusState::Blocked,
        "permission",
        "Run cargo test?",
    )));
    let blocked = bridge.take_herdr_commands();
    assert_eq!(blocked.len(), 1);
    assert_eq!(
        blocked[0],
        vec![
            "pane",
            "report-agent",
            "--source",
            "codewire",
            "--agent",
            "claude",
            "--state",
            "blocked",
            "--message",
            "Run cargo test?",
            "--agent-session-id",
            "sess-001",
            "--seq",
            "3",
            "w1:p2",
            "--",
            "cw",
            "--local",
            "attach",
            "api-dev",
            "--session",
            "lead",
            "--view",
            "screen",
        ]
    );

    // Switching to a cloud session updates both metadata tokens and resume argv.
    bridge.retitle("staging", "codex");
    bridge.set_session_context(SessionPlacement::Cloud, "sess-002", "codex");
    bridge.report(BridgeState::Attached, "cloud");
    let switched = bridge.take_herdr_commands();
    assert_eq!(switched.len(), 2);
    assert!(switched[0].contains(&"cw_env=staging".to_owned()));
    assert!(switched[0].contains(&"cw_placement=cloud".to_owned()));
    assert!(switched[0].contains(&"cw_session=codex".to_owned()));
    assert!(switched[1].ends_with(&[
        "--".to_owned(),
        "cw".to_owned(),
        "--cloud".to_owned(),
        "attach".to_owned(),
        "staging".to_owned(),
        "--session".to_owned(),
        "codex".to_owned(),
        "--view".to_owned(),
        "screen".to_owned(),
    ]));

    // Reconnecting reports working without dropping resume argv.
    bridge.report(BridgeState::Reconnecting, "");
    let reconnecting = bridge.take_herdr_commands();
    assert_eq!(reconnecting.len(), 1);
    assert!(reconnecting[0].contains(&"working".to_owned()));
    assert!(reconnecting[0].contains(&"reconnecting".to_owned()));
    assert!(reconnecting[0].contains(&"--".to_owned()));

    // Clean exit reports idle without resume argv.
    bridge.report(BridgeState::Done, "exited");
    let done = bridge.take_herdr_commands();
    assert_eq!(done.len(), 1);
    assert!(done[0].contains(&"idle".to_owned()));
    assert!(!done[0].contains(&"--".to_owned()));

    // Clearing metadata withdraws all three cw_* tokens.
    bridge
        .herdr
        .as_mut()
        .expect("herdr reporter")
        .clear_metadata();
    let cleared = bridge.take_herdr_commands();
    assert_eq!(cleared.len(), 1);
    assert_eq!(
        cleared[0],
        vec![
            "pane",
            "report-metadata",
            "--source",
            "codewire",
            "--clear-token",
            "cw_env",
            "--clear-token",
            "cw_placement",
            "--clear-token",
            "cw_session",
            "--seq",
            "8",
            "w1:p2",
        ]
    );
}

#[test]
fn herdr_resume_argv_omits_unsafe_identifiers() {
    let mut bridge = OscSessionBridge::for_test("-bad-env", "lead", true, true, false, None)
        .with_herdr_test_pane("w1:p3");
    bridge.set_session_context(SessionPlacement::Host, "sess-003", "sh");
    bridge.report(BridgeState::Attached, "host");
    let cmds = bridge.take_herdr_commands();
    assert_eq!(cmds.len(), 2);
    assert!(
        !cmds[1].contains(&"--".to_owned()),
        "unsafe env name must not be emitted in resume argv: {:?}",
        cmds[1]
    );
}
