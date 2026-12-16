use std::collections::BTreeMap;

use super::*;
use crate::commands::report_types::ReportTarget;
use crate::{Cli, Command};

#[test]
fn report_args_target_matches_cw_msg_positional_rules() {
    let parse = |argv: &[&str]| -> ReportTarget<'static> {
        let cli = Box::leak(Box::new(Cli::try_parse_from(argv).unwrap()));
        let Command::Report(args) = &cli.command else {
            panic!("expected Command::Report");
        };
        args.target()
    };

    assert_eq!(
        parse(&[
            "cw",
            "report",
            "coordinator",
            "--status",
            "done",
            "PR #7785 ready"
        ]),
        ReportTarget {
            environment: Some("coordinator"),
            text: "PR #7785 ready".into(),
        }
    );
    assert_eq!(
        parse(&[
            "cw",
            "report",
            "--in",
            "coordinator",
            "--status",
            "blocked",
            "CI",
            "runner",
            "flaked"
        ]),
        ReportTarget {
            environment: Some("coordinator"),
            text: "CI runner flaked".into(),
        }
    );
    // Single quoted text omits peer so coordinator/parent fallback applies.
    assert_eq!(
        parse(&["cw", "report", "--status", "progress", "50% complete"]),
        ReportTarget {
            environment: None,
            text: "50% complete".into(),
        }
    );
}

#[test]
fn validate_wait_any_message_ids_deduplicates_and_enforces_32_cap() {
    let id1 = Uuid::new_v4().hyphenated().to_string();
    let id2 = Uuid::new_v4().hyphenated().to_string();
    let deduped = validate_wait_any_message_ids(&[id1.clone(), id2.clone(), id1.clone()]).unwrap();
    assert_eq!(deduped, vec![id1, id2]);

    assert!(validate_wait_any_message_ids(&[]).is_err());
    assert!(validate_wait_any_message_ids(&["not-a-uuid".into()]).is_err());

    let thirty_three: Vec<String> = (0..=MAX_WAIT_ANY_MESSAGES)
        .map(|_| Uuid::new_v4().hyphenated().to_string())
        .collect();
    let err = validate_wait_any_message_ids(&thirty_three)
        .unwrap_err()
        .to_string();
    assert!(err.contains("32"), "{err}");
}

#[test]
fn unified_inbox_and_report_text_have_no_escapes_when_piped() {
    let mut meta = BTreeMap::new();
    meta.insert("pr".into(), "7785".into());
    let entry = MailboxEntry {
        version: 1,
        seq: 7,
        id: "11111111-1111-1111-1111-111111111111".into(),
        request_id: "22222222-2222-2222-2222-222222222222".into(),
        created_at: "2026-12-15T12:00:00.000Z".into(),
        from_peer: "worker-a".into(),
        from_session: None,
        to_peer: "coordinator".into(),
        to_session: None,
        status: ReportStatus::Blocked,
        text: "Grype flaked".into(),
        metadata: meta,
        fingerprint_sha256: "a".repeat(64),
    };
    let delivery_text = format_report_delivery_text(&entry, false);
    assert!(delivery_text.contains("delivered to coordinator (blocked, seq #7)"));
    assert!(delivery_text.contains("cw inbox coordinator --unread --all"));
    assert!(!delivery_text.contains('\x1b'));

    let unified = UnifiedInboxEntry::from_mailbox(entry, false);
    let inbox_text = format_unified_inbox_text("coordinator", &[unified], 1, true);
    assert!(inbox_text.contains("#7 "));
    assert!(inbox_text.contains("blocked"));
    assert!(inbox_text.contains("unread"));
    assert!(inbox_text.contains("worker-a"));
    assert!(inbox_text.contains("[pr=7785]"));
    assert!(inbox_text.contains("cw inbox coordinator --ack-all"));
    assert!(!inbox_text.contains('\x1b'));

    let empty_text = format_unified_inbox_text("coordinator", &[], 0, true);
    assert!(empty_text.contains("No unread inbox entries in coordinator."));
    assert!(!empty_text.contains('\x1b'));
}

#[tokio::test]
async fn ensure_report_target_offline_fails_fast_with_target_offline_and_request_id() {
    let tmp = tempfile::tempdir().unwrap();
    let env = HostEnvironment {
        id: Uuid::new_v4().hyphenated().to_string(),
        name: "coord-stopped".into(),
        path: tmp.path().to_path_buf(),
        created_at: "2026-12-15T00:00:00Z".into(),
        state: "stopped".into(),
        network: None,
        network_access: None,
        runtime_root: Some(tmp.path().join("rt")),
    };
    let target = EnvironmentSessionTarget::Host {
        target: env.current_target(),
        environment: env,
    };
    let req_id = Uuid::new_v4().hyphenated().to_string();
    let err = ensure_report_target_online(&target, "coord-stopped", &req_id)
        .await
        .unwrap_err();
    let msg = format!("{err:#}");
    assert!(msg.contains("target_offline"), "{msg}");
    let next = crate::error_report::next_step(&err).unwrap_or_default();
    assert!(next.contains(&req_id), "{next}");
}

#[test]
fn cli_flags_parse_verify_wait_any_wait_inbox_and_inbox_ack_without_conflicts() {
    use clap::Parser as _;

    // `--verify` with default 5s does NOT swallow following positional text.
    let cli =
        Cli::try_parse_from(["cw", "msg", "worker-b", "--verify", "Rebase PR #7712"]).unwrap();
    let Command::Msg(msg_args) = cli.command else {
        panic!("expected Command::Msg");
    };
    assert_eq!(msg_args.verify.as_deref(), Some("5s"));
    assert_eq!(msg_args.target().environment, Some("worker-b"));
    assert_eq!(msg_args.target().text, "Rebase PR #7712");

    // `--verify=10s` overrides default duration.
    let cli =
        Cli::try_parse_from(["cw", "msg", "worker-b", "--verify=10s", "Rebase PR #7712"]).unwrap();
    let Command::Msg(msg_args) = cli.command else {
        panic!("expected Command::Msg");
    };
    assert_eq!(msg_args.verify.as_deref(), Some("10s"));

    // `cw wait --any --message ID1 --message ID2`
    let cli = Cli::try_parse_from([
        "cw",
        "wait",
        "--any",
        "--message",
        "11111111-1111-1111-1111-111111111111",
        "--message",
        "22222222-2222-2222-2222-222222222222",
        "-o",
        "json",
    ])
    .unwrap();
    let Command::Wait(wait_args) = cli.command else {
        panic!("expected Command::Wait");
    };
    assert!(wait_args.any);
    assert_eq!(wait_args.message.len(), 2);
    assert!(wait_selection(&wait_args).unwrap().is_none());

    // Multiple `--message` without `--any` is rejected with guidance.
    let cli = Cli::try_parse_from([
        "cw",
        "wait",
        "--message",
        "11111111-1111-1111-1111-111111111111",
        "--message",
        "22222222-2222-2222-2222-222222222222",
    ])
    .unwrap();
    let Command::Wait(wait_no_any) = cli.command else {
        panic!("expected Command::Wait");
    };
    assert!(wait_selection(&wait_no_any).is_err());

    // `cw wait --inbox` conflicts with `--message` and `--session`.
    assert!(Cli::try_parse_from(["cw", "wait", "--inbox", "--message", "abc"]).is_err());
    assert!(Cli::try_parse_from(["cw", "wait", "--inbox", "--session", "s1"]).is_err());

    // `cw inbox --ack` conflicts with `--ack-all`; `--all` conflicts with `--session`.
    assert!(Cli::try_parse_from(["cw", "inbox", "--ack", "abc", "--ack-all"]).is_err());
    assert!(Cli::try_parse_from(["cw", "inbox", "--all", "--session", "s1"]).is_err());
}

#[tokio::test]
async fn wait_for_inbox_unread_is_level_triggered_wakes_on_arrival_and_never_acks() {
    let tmp = tempfile::tempdir().unwrap();
    let rt = tmp.path().join("coord-rt");
    let env = HostEnvironment {
        id: Uuid::new_v4().hyphenated().to_string(),
        name: "coordinator".into(),
        path: tmp.path().to_path_buf(),
        created_at: "2026-12-15T00:00:00Z".into(),
        state: "running".into(),
        network: None,
        network_access: None,
        runtime_root: Some(rt.clone()),
    };
    let target = EnvironmentSessionTarget::Host {
        target: env.current_target(),
        environment: env,
    };
    let mailbox = EnvironmentMailbox::new(rt);

    // 1. Pre-existing unread report -> returns immediately (level-triggered), cursor untouched.
    mailbox
        .append(NewMailboxReport {
            request_id: Uuid::new_v4().hyphenated().to_string(),
            from_peer: "worker-a".into(),
            from_session: None,
            to_peer: "coordinator".into(),
            to_session: None,
            status: ReportStatus::Done,
            text: "already arrived".into(),
            metadata: BTreeMap::new(),
        })
        .unwrap();
    let filter = MailboxFilter {
        unread_only: true,
        ..Default::default()
    };
    let (entries, _) = wait_for_inbox_unread(
        &target,
        &mailbox,
        "coordinator",
        &filter,
        false,
        Duration::from_secs(5),
        Duration::from_millis(20),
    )
    .await
    .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].seq, Some(1));
    assert!(!mailbox.cursor_path().exists());

    // 2. Ack-all -> wait blocks until a matching filtered report arrives concurrently.
    mailbox.ack_all(SCOPE_ALL, &[], None).unwrap();
    let bg_mailbox = mailbox.clone();
    let producer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        // Non-matching status should not wake the filtered waiter.
        bg_mailbox
            .append(NewMailboxReport {
                request_id: Uuid::new_v4().hyphenated().to_string(),
                from_peer: "worker-a".into(),
                from_session: None,
                to_peer: "coordinator".into(),
                to_session: None,
                status: ReportStatus::Progress,
                text: "still working".into(),
                metadata: BTreeMap::new(),
            })
            .unwrap();
        tokio::time::sleep(Duration::from_millis(40)).await;
        // Matching blocked report from worker-b wakes the waiter.
        bg_mailbox
            .append(NewMailboxReport {
                request_id: Uuid::new_v4().hyphenated().to_string(),
                from_peer: "worker-b".into(),
                from_session: None,
                to_peer: "coordinator".into(),
                to_session: None,
                status: ReportStatus::Blocked,
                text: "needs review".into(),
                metadata: BTreeMap::new(),
            })
            .unwrap();
    });

    let blocked_filter = MailboxFilter {
        unread_only: true,
        status: Some(ReportStatus::Blocked),
        from_peer: Some("worker-b".into()),
        session: None,
    };
    let (woke, cursor) = wait_for_inbox_unread(
        &target,
        &mailbox,
        "coordinator",
        &blocked_filter,
        false,
        Duration::from_secs(5),
        Duration::from_millis(20),
    )
    .await
    .unwrap();
    producer.await.unwrap();
    assert_eq!(woke.len(), 1);
    assert_eq!(woke[0].seq, Some(3));
    assert_eq!(woke[0].status, Some(ReportStatus::Blocked));
    // Cursor must still sit at seq 1 (wait never mutates cursor).
    assert_eq!(cursor.acked_through_seq, 1);

    // 3. Timeout when nothing new arrives for a filtered peer.
    let miss_filter = MailboxFilter {
        unread_only: true,
        status: Some(ReportStatus::Failed),
        from_peer: None,
        session: None,
    };
    let timed_out = wait_for_inbox_unread(
        &target,
        &mailbox,
        "coordinator",
        &miss_filter,
        false,
        Duration::from_millis(60),
        Duration::from_millis(15),
    )
    .await;
    assert!(timed_out.is_err());
}
