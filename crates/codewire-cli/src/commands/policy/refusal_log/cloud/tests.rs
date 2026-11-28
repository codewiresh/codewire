//! `cw --cloud policy log` against the preview (`docs/design/previews/
//! cw-audit.txt`): a refused event is a local log's row, the step names
//! `--cloud`, and its empty and left-out lines.

use codewire_proto::codewire::v1::AuditRefusal;

use super::*;

const PREVIEW: &str = include_str!("../../../../../../../docs/design/previews/cw-audit.txt");

fn refused(destination: &str, port: Option<u32>, revision: u32, count: u64) -> AuditEvent {
    AuditEvent {
        kind: AuditEventKind::AUDIT_EVENT_KIND_REFUSED.into(),
        first: Some(buffa_types::Timestamp::from_unix(1_795_442_702, 0)).into(),
        last: Some(buffa_types::Timestamp::from_unix(1_795_442_980, 0)).into(),
        count,
        detail: Some(Detail::from(AuditRefusal {
            destination: destination.into(),
            withheld: destination.is_empty(),
            port,
            protocol: if port.is_some() {
                AuditProtocol::AUDIT_PROTOCOL_TCP
            } else {
                AuditProtocol::AUDIT_PROTOCOL_DNS
            }
            .into(),
            reason: "name_not_allowed".into(),
            source: "network".into(),
            policy: "walk-docs".into(),
            revision,
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn style() -> crate::output::Style {
    Capabilities::from_process(OutputMode::Machine).stdout_style()
}

#[test]
fn a_refused_event_is_the_row_a_local_log_prints() {
    let row = Row::from_audit(&refused("pypi.org", Some(443), 2, 3)).expect("a row");
    assert_eq!(row.destination.as_deref(), Some("pypi.org"));
    assert!(row.named);
    assert_eq!((row.protocol, row.port), (Protocol::Tcp, Some(443)));
    assert_eq!(row.reason, Reason::Network(RefusalReason::NameNotAllowed));
    assert_eq!(row.policy, Some(("walk-docs".to_owned(), 2)));
    assert_eq!(row.count, 3);
    assert_eq!(row.first_unix_ms, 1_795_442_702_000);

    let withheld = Row::from_audit(&refused("", None, 1, 1)).expect("a row");
    assert_eq!(withheld.destination, None);
    assert_eq!((withheld.protocol, withheld.port), (Protocol::Dns, None));

    let mut unknown = refused("pypi.org", Some(443), 2, 3);
    if let Some(Detail::Refused(refusal)) = &mut unknown.detail {
        refusal.reason = "a_reason_from_later".into();
    }
    assert!(
        Row::from_audit(&unknown).is_none(),
        "a reason this build can't read"
    );
}

#[test]
fn the_step_names_the_cloud_store_and_skips_a_refusal_already_allowed() {
    let rows = [
        Row::from_audit(&refused("pypi.org", Some(443), 2, 3)).expect("a row"),
        Row::from_audit(&refused("crates.io", Some(443), 1, 12)).expect("a row"),
    ];
    let selected: HashMap<String, u32> = [("walk-docs".to_owned(), 2)].into_iter().collect();
    let found = Found {
        environment: "walk-docs",
        audit_target: "walk-docs",
        rows: &rows,
        left_out: 0,
        range: &Range::Last(TimeDelta::days(7)),
        selected: &selected,
    };
    let printed = text(&found, 1_795_442_980_000 + 60_000, usize::MAX, style());
    assert!(printed.contains("Showing the last 7 days.\n"), "{printed}");
    assert!(
        printed.ends_with("\n-> cw --cloud policy allow walk-docs pypi.org:443\n")
            || printed.ends_with("\n→ cw --cloud policy allow walk-docs pypi.org:443\n"),
        "{printed}"
    );
    assert!(PREVIEW.contains("→ cw --cloud policy allow walk-docs pypi.org:443"));

    let crates_only = [rows[1].clone()];
    let found = Found {
        rows: &crates_only,
        ..found
    };
    let printed = text(&found, 0, usize::MAX, style());
    assert!(
        !printed.contains("policy allow"),
        "refused under rev 1: {printed}"
    );
}

#[test]
fn nothing_refused_and_destinations_left_out_say_so() {
    let selected = HashMap::new();
    let empty = Found {
        environment: "walk-docs",
        audit_target: "walk-docs",
        rows: &[],
        left_out: 0,
        range: &Range::Last(TimeDelta::days(7)),
        selected: &selected,
    };
    let printed = text(&empty, 0, usize::MAX, style());
    assert!(printed.starts_with("Nothing refused by walk-docs in the last 7 days.\n"));
    assert!(PREVIEW.contains("Nothing refused by walk-docs in the last 7 days."));
    assert!(printed.contains("cw audit walk-docs"), "{printed}");

    let rows = [Row::from_audit(&refused("pypi.org", Some(443), 2, 3)).expect("a row")];
    let some = Found {
        rows: &rows,
        left_out: 37,
        ..empty
    };
    assert!(
        text(&some, 0, usize::MAX, style())
            .contains("\n37 more refused destinations are not listed.\n")
    );
}

#[test]
fn cw_info_counts_the_weeks_refusals_and_names_the_log() {
    assert_eq!(
        info_text(20, 1_000_000, 1_000_000 + 60_000, "walk-docs"),
        "Refused:       20 requests in the last 7 days, the last 1m ago; `cw --cloud policy log walk-docs` lists them\n"
    );
    assert!(info_text(1, 0, 5_000, "walk-docs").contains(" 1 request in the last 7 days"));
}
