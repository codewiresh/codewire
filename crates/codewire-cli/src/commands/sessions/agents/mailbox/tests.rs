use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;

use super::*;

fn sample_report(
    request_id: &str,
    from: &str,
    status: ReportStatus,
    text: &str,
) -> NewMailboxReport {
    let mut metadata = BTreeMap::new();
    metadata.insert("pr".into(), "7785".into());
    NewMailboxReport {
        request_id: request_id.into(),
        from_peer: from.into(),
        from_session: Some("sess-worker".into()),
        to_peer: "coordinator".into(),
        to_session: None,
        status,
        text: text.into(),
        metadata,
    }
}

#[test]
fn append_assigns_monotonic_seq_enforces_private_perms_and_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("env-coord");
    let mb = EnvironmentMailbox::new(root.clone());

    let req1 = Uuid::new_v4().hyphenated().to_string();
    let first = mb
        .append(sample_report(
            &req1,
            "worker-a",
            ReportStatus::Done,
            "PR ready",
        ))
        .unwrap();
    assert!(!first.deduplicated);
    assert_eq!(first.entry.seq, 1);
    assert_eq!(first.entry.status, ReportStatus::Done);
    assert_eq!(first.entry.fingerprint_sha256.len(), 64);

    // Owner-private directory and file modes.
    let dir_mode = fs::metadata(mb.mailbox_dir()).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let entry_path = mb
        .mailbox_dir()
        .join(entry_filename(first.entry.seq, &first.entry.id));
    let file_mode = fs::metadata(&entry_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600);

    // Repeating exact request_id is idempotent and does not advance seq.
    let replay = mb
        .append(sample_report(
            &req1,
            "worker-a",
            ReportStatus::Done,
            "PR ready",
        ))
        .unwrap();
    assert!(replay.deduplicated);
    assert_eq!(replay.entry.id, first.entry.id);
    assert_eq!(replay.entry.seq, 1);

    // Reusing request_id with a different payload fails explicitly.
    let conflict = mb.append(sample_report(
        &req1,
        "worker-a",
        ReportStatus::Failed,
        "changed payload",
    ));
    assert!(matches!(
        conflict,
        Err(MailboxError::ConflictingRequestId { .. })
    ));

    // A fresh request_id advances seq to 2.
    let req2 = Uuid::new_v4().hyphenated().to_string();
    let second = mb
        .append(sample_report(
            &req2,
            "worker-b",
            ReportStatus::Blocked,
            "CI runner down",
        ))
        .unwrap();
    assert_eq!(second.entry.seq, 2);
}

#[test]
fn ring_buffer_evicts_oldest_by_entry_count_and_byte_cap() {
    let tmp = tempfile::tempdir().unwrap();
    let mb = EnvironmentMailbox::with_limits(
        tmp.path().join("env-count"),
        MailboxLimits {
            max_entries: 3,
            max_bytes: DEFAULT_MAX_MAILBOX_BYTES,
        },
    );
    for i in 1..=5 {
        let req = Uuid::new_v4().hyphenated().to_string();
        mb.append(sample_report(
            &req,
            "worker-a",
            ReportStatus::Progress,
            &format!("step {i}"),
        ))
        .unwrap();
    }
    let kept = mb.list_entries().unwrap();
    let seqs: Vec<u64> = kept.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, vec![3, 4, 5]);

    // Byte cap eviction keeps only entries that fit (and always the newest).
    let mb_bytes = EnvironmentMailbox::with_limits(
        tmp.path().join("env-bytes"),
        MailboxLimits {
            max_entries: 500,
            max_bytes: 1200,
        },
    );
    for i in 1..=4 {
        let req = Uuid::new_v4().hyphenated().to_string();
        mb_bytes
            .append(sample_report(
                &req,
                "worker-a",
                ReportStatus::Progress,
                &format!("payload-{i}-{}", "x".repeat(300)),
            ))
            .unwrap();
    }
    let kept_bytes = mb_bytes.list_entries().unwrap();
    assert!(kept_bytes.len() <= 2, "kept {} entries", kept_bytes.len());
    assert_eq!(kept_bytes.last().unwrap().seq, 4);
}

#[test]
fn reading_never_mutates_cursor_and_ack_supports_out_of_order_and_bulk() {
    let tmp = tempfile::tempdir().unwrap();
    let mb = EnvironmentMailbox::new(tmp.path().join("env-cursor"));

    let mut ids = Vec::new();
    for (from, status, text) in [
        ("worker-a", ReportStatus::Done, "one"),
        ("worker-b", ReportStatus::Blocked, "two"),
        ("worker-c", ReportStatus::Waiting, "three"),
    ] {
        let req = Uuid::new_v4().hyphenated().to_string();
        let res = mb.append(sample_report(&req, from, status, text)).unwrap();
        ids.push(res.entry.id);
    }

    // Reading unread entries must NOT create inbox-cursor.json.
    assert!(!mb.cursor_path().exists());
    let unread = mb
        .query_entries(
            SCOPE_ALL,
            &MailboxFilter {
                unread_only: true,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(unread.len(), 3);
    assert!(!mb.cursor_path().exists());

    // Filtering by status and from_peer works without mutating cursor.
    let blocked = mb
        .query_entries(
            SCOPE_ALL,
            &MailboxFilter {
                unread_only: true,
                status: Some(ReportStatus::Blocked),
                from_peer: Some("worker-b".into()),
                session: None,
            },
        )
        .unwrap();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0].0.id, ids[1]);
    assert!(!mb.cursor_path().exists());

    // Out-of-order ack of entry #2 leaves #1 and #3 unread and acked_through_seq == 0.
    let ack2 = mb.ack_ids(SCOPE_ALL, &[ids[1].clone()]).unwrap();
    assert_eq!(ack2.acked_through_seq, 0);
    let unread_after_2: Vec<u64> = mb
        .query_entries(
            SCOPE_ALL,
            &MailboxFilter {
                unread_only: true,
                ..Default::default()
            },
        )
        .unwrap()
        .into_iter()
        .map(|(e, _)| e.seq)
        .collect();
    assert_eq!(unread_after_2, vec![1, 3]);

    // Acking entry #1 compacts the contiguous prefix [1, 2] -> acked_through_seq == 2!
    let ack1 = mb.ack_ids(SCOPE_ALL, &[ids[0].clone()]).unwrap();
    assert_eq!(ack1.acked_through_seq, 2);
    let cursor = mb.read_cursor(SCOPE_ALL).unwrap();
    assert_eq!(cursor.acked_through_seq, 2);
    assert!(cursor.acked_ids.is_empty());

    // Bulk ack-all advances acked_through_seq to 3, leaving future seq 4 unread.
    let bulk = mb.ack_all(SCOPE_ALL, &[], None).unwrap();
    assert_eq!(bulk.acked_count, 1);
    assert_eq!(bulk.acked_through_seq, 3);

    let req4 = Uuid::new_v4().hyphenated().to_string();
    mb.append(sample_report(&req4, "worker-d", ReportStatus::Done, "four"))
        .unwrap();
    let unread_after_4: Vec<u64> = mb
        .query_entries(
            SCOPE_ALL,
            &MailboxFilter {
                unread_only: true,
                ..Default::default()
            },
        )
        .unwrap()
        .into_iter()
        .map(|(e, _)| e.seq)
        .collect();
    assert_eq!(unread_after_4, vec![4]);
}

#[test]
fn session_message_cursor_watermark_does_not_false_ack_same_timestamp_arrivals() {
    let cursor = InboxCursor {
        acked_through_seq: 0,
        acked_ids: ["msg-a".to_owned()].into_iter().collect(),
        acked_session_before: Some("2026-12-15T12:00:00.000Z".to_owned()),
        updated_at: String::new(),
    };
    // Older than watermark -> acked.
    assert!(is_session_message_acked(
        &cursor,
        "msg-older",
        "2026-12-15T11:59:59.999Z"
    ));
    // Explicitly acked at the exact watermark timestamp -> acked.
    assert!(is_session_message_acked(
        &cursor,
        "msg-a",
        "2026-12-15T12:00:00.000Z"
    ));
    // Newly arrived at the exact watermark timestamp (not in acked_ids) -> still unread!
    assert!(!is_session_message_acked(
        &cursor,
        "msg-new-same-ms",
        "2026-12-15T12:00:00.000Z"
    ));
}
