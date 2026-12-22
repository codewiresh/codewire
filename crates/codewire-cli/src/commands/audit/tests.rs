//! `cw audit`'s text and JSON against `docs/design/previews/cw-audit.txt`:
//! its wrapping at 80 columns, its day headings, its range and empty lines,
//! `--since` and the JSON's shape.

use codewire_audit_text::{Line, Piece};
use codewire_proto::codewire::v1::__buffa::oneof::{audit_actor, audit_event::Detail};
use codewire_proto::codewire::v1::{
    AuditActor, AuditEnvironment, AuditEvent, AuditEventKind, AuditPolicyRevision, AuditProtocol,
    AuditRefusal, AuditSandbox, ListAuditEventsResponse,
};
use time::{Date, Duration, Month, PrimitiveDateTime, Time};

use super::*;

const PREVIEW: &str = include_str!("../../../../../docs/design/previews/cw-audit.txt");
/// The words start at column 22, so 80 columns leave them 58.
const WIDTH_80: usize = 80 - 22;

fn parts(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| (*part).to_owned()).collect()
}

/// Each case's parts wrap as the preview's 80-column text prints them.
#[test]
fn lines_wrap_after_a_dot_where_they_can_and_never_start_with_one() {
    for (case, expected) in [
        (
            parts(&[
                "Refused crates.io:443 (tcp)",
                "name not allowed by walk-docs rev 1",
                "12×",
                "14:05–14:09",
                "Allowed since rev 2",
            ]),
            vec![
                "Refused crates.io:443 (tcp) ·",
                "name not allowed by walk-docs rev 1 · 12× · 14:05–14:09 ·",
                "Allowed since rev 2",
            ],
        ),
        (
            parts(&[
                "Desktop opened by lee@example.com (admin) from 192.0.2.44",
                "18:02–18:20",
            ]),
            vec![
                "Desktop opened by lee@example.com (admin) from",
                "192.0.2.44 · 18:02–18:20",
            ],
        ),
        (
            parts(&[
                "Egress failed closed: lockdown not applied",
                "by the platform",
                "no outbound traffic until enforcing",
            ]),
            vec![
                "Egress failed closed: lockdown not applied ·",
                "by the platform · no outbound traffic until enforcing",
            ],
        ),
        (
            parts(&[
                "Refused 8.8.8.8:53 (udp)",
                "UDP not carried",
                "4×",
                "14:06–14:07",
            ]),
            vec![
                "Refused 8.8.8.8:53 (udp) · UDP not carried · 4× ·",
                "14:06–14:07",
            ],
        ),
        (
            parts(&["Started by ana@example.com"]),
            vec!["Started by ana@example.com"],
        ),
        (
            parts(&["Resized by ana@example.com: 2 vCPU · 4 GiB RAM → 4 vCPU · 8 GiB RAM"]),
            vec![
                "Resized by ana@example.com: 2 vCPU · 4 GiB RAM → 4 vCPU ·",
                "8 GiB RAM",
            ],
        ),
    ] {
        let wrapped = text::wrap(&case, WIDTH_80);
        assert_eq!(wrapped, expected);
        for line in &wrapped {
            assert!(line.chars().count() <= WIDTH_80, "{line}");
            assert!(!line.starts_with('·'), "{line}");
        }
        for line in expected {
            assert!(PREVIEW.contains(line), "the preview prints {line:?}");
        }
    }
}

#[test]
fn events_go_under_their_day_with_time_kind_and_words() {
    let today = Date::from_calendar_date(2026, Month::November, 23).expect("a date");
    let at = |day: u8, hour: u8, minute: u8| {
        let naive = PrimitiveDateTime::new(
            Date::from_calendar_date(2026, Month::November, day).expect("a date"),
            Time::from_hms(hour, minute, 0).expect("a time"),
        );
        crate::time_util::local_from_primitive(naive).expect("a local time")
    };
    let line = |kind: &'static str, words: &str| Line {
        kind,
        sentence: vec![Piece::Text(words.to_owned())],
        details: Vec::new(),
        refusal: None,
        allowed_since: None,
    };
    let started = line("lifecycle", "Started by ana@example.com");
    let created = line("lifecycle", "Created by ana@example.com");
    let older = line(
        "access",
        "Terminal opened by ana@example.com from 203.0.113.7",
    );
    let printed = [
        text::Printed {
            first: at(23, 13, 52),
            line: &started,
        },
        text::Printed {
            first: at(22, 9, 30),
            line: &created,
        },
        text::Printed {
            first: at(16, 8, 0),
            line: &older,
        },
    ];
    let style = crate::output::Capabilities::from_process(crate::output::OutputMode::Machine)
        .stdout_style();
    assert_eq!(
        text::events(&printed, today, 140, style),
        "Today\n  13:52  lifecycle    Started by ana@example.com\n\nYesterday\n  09:30  lifecycle    Created by ana@example.com\n\nMonday 16 November\n  08:00  access       Terminal opened by ana@example.com from 203.0.113.7\n"
    );
    assert!(PREVIEW.contains("  13:52  lifecycle    Started by ana@example.com\n"));
}

#[test]
fn the_range_and_the_empty_answer_read_as_the_preview() {
    let week = Range::Last(Duration::days(7));
    assert_eq!(text::showing(&[], &week), "Showing the last 7 days.");
    assert_eq!(
        text::showing(&[KindArg::Refused], &week),
        "Showing refused events from the last 7 days."
    );
    assert_eq!(
        text::nothing("walk-docs", &[], &week),
        "Nothing recorded for walk-docs in the last 7 days."
    );
    assert_eq!(
        text::nothing(
            "walk-docs",
            &[KindArg::Credentials],
            &Range::Last(Duration::hours(1))
        ),
        "No credential events for walk-docs in the last hour."
    );
    for line in [
        "Showing the last 7 days.",
        "Showing refused events from the last 7 days.",
        "Nothing recorded for walk-docs in the last 7 days.",
        "No credential events for walk-docs in the last hour.",
    ] {
        assert!(PREVIEW.contains(line), "the preview prints {line:?}");
    }
    assert_eq!(
        what_was_read("walk-docs", "refusals", &Range::Last(Duration::days(90))),
        "90 days of walk-docs's refusals"
    );
}

#[test]
fn since_takes_a_duration_or_a_time_and_nothing_else() {
    assert_eq!(
        parse_when("24h").ok(),
        Some(Range::Last(Duration::hours(24)))
    );
    assert_eq!(
        parse_when("90d").ok(),
        Some(Range::Last(Duration::days(90)))
    );
    assert_eq!(
        parse_when("30m").ok(),
        Some(Range::Last(Duration::minutes(30)))
    );
    assert!(matches!(
        parse_when("2026-11-20T10:00:00Z"),
        Ok(Range::Since(_))
    ));
    assert!(matches!(parse_when("2026-11-20"), Ok(Range::Since(_))));
    for bad in [
        "",
        "7",
        "0d",
        "-1d",
        "7w",
        "yesterday",
        "24–",
        "é",
        "999999999999999999d",
        "999999999999999999h",
        "999999999999999999m",
    ] {
        assert!(parse_when(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn deleted_sandbox_id_detection_and_display_target_fallbacks() {
    for id in [
        "550e8400e29b41d4a716446655440000",
        "550e8400-e29b-41d4-a716-446655440000",
        "env_9c41d2e7a0b3",
    ] {
        assert!(looks_like_deleted_environment_id(id), "{id:?}");
    }
    for name in ["", "walk-docs", "walk-log", "env_", "env_bad/id"] {
        assert!(!looks_like_deleted_environment_id(name), "{name:?}");
    }

    let empty_name = ListAuditEventsResponse {
        environment: Some(AuditEnvironment {
            id: "550e8400e29b41d4a716446655440000".into(),
            name: String::new(),
            deleted: false,
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    assert_eq!(
        display_and_command_target(
            &empty_name,
            "550e8400e29b41d4a716446655440000",
            "550e8400e29b41d4a716446655440000",
        ),
        (
            "550e8400e29b41d4a716446655440000".to_owned(),
            "550e8400e29b41d4a716446655440000".to_owned(),
        )
    );

    let deleted = ListAuditEventsResponse {
        environment: Some(AuditEnvironment {
            id: "550e8400e29b41d4a716446655440000".into(),
            name: "old-box".into(),
            deleted: true,
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    assert_eq!(
        display_and_command_target(
            &deleted,
            "550e8400e29b41d4a716446655440000",
            "550e8400e29b41d4a716446655440000",
        ),
        (
            "old-box".to_owned(),
            "550e8400e29b41d4a716446655440000".to_owned(),
        )
    );
}

#[test]
fn json_holds_the_answer_with_each_events_own_fields_beside_its_common_ones() {
    let mut event = AuditEvent {
        id: "aud_0d72a4e19c5b".into(),
        kind: AuditEventKind::AUDIT_EVENT_KIND_REFUSED.into(),
        first: Some(buffa_types::Timestamp::from_unix(1_795_442_702, 0)).into(),
        last: Some(buffa_types::Timestamp::from_unix(1_795_442_980, 0)).into(),
        count: 12,
        actor: Some(AuditActor {
            actor: Some(audit_actor::Actor::from(AuditSandbox::default())),
            ..Default::default()
        })
        .into(),
        ..Default::default()
    };
    event.detail = Some(Detail::from(AuditRefusal {
        destination: "crates.io".into(),
        address: "192.0.2.80".into(),
        port: Some(443),
        protocol: AuditProtocol::AUDIT_PROTOCOL_TCP.into(),
        reason: "name_not_allowed".into(),
        source: "network".into(),
        policy: "walk-docs".into(),
        revision: 1,
        allowed_since_revision: Some(2),
        ..Default::default()
    }));
    let answer = ListAuditEventsResponse {
        environment: Some(AuditEnvironment {
            id: "env_9c41d2e7a0b3".into(),
            name: "walk-docs".into(),
            ..Default::default()
        })
        .into(),
        policy: Some(AuditPolicyRevision {
            name: "walk-docs".into(),
            revision: 2,
            ..Default::default()
        })
        .into(),
        events: vec![event],
        ..Default::default()
    };
    assert_eq!(
        json::answer(&answer),
        serde_json::json!({
            "environment": {"id": "env_9c41d2e7a0b3", "name": "walk-docs"},
            "policy": {"name": "walk-docs", "revision": 2},
            "events": [{
                "id": "aud_0d72a4e19c5b",
                "kind": "refused",
                "action": "refused",
                "first": "2026-11-23T14:05:02Z",
                "last": "2026-11-23T14:09:40Z",
                "count": 12,
                "actor": {"type": "sandbox"},
                "destination": "crates.io",
                "withheld": false,
                "address": "192.0.2.80",
                "port": 443,
                "protocol": "tcp",
                "reason": "name_not_allowed",
                "source": "network",
                "policy": "walk-docs",
                "revision": 1,
                "allowed_since_revision": 2
            }],
            "next_cursor": null
        })
    );
}

#[test]
fn cloud_and_local_placement_flags_are_accepted_before_or_after_audit() {
    use crate::{Cli, Command, EnvironmentPlacement};

    for (argv, expected) in [
        (vec!["cw", "audit", "walk-docs"], None),
        (
            vec!["cw", "--cloud", "audit", "walk-docs"],
            Some(EnvironmentPlacement::Platform),
        ),
        (
            vec!["cw", "audit", "--cloud", "walk-docs"],
            Some(EnvironmentPlacement::Platform),
        ),
        (
            vec!["cw", "audit", "walk-docs", "--cloud"],
            Some(EnvironmentPlacement::Platform),
        ),
        (
            vec!["cw", "--local", "audit", "walk-log"],
            Some(EnvironmentPlacement::Local),
        ),
        (
            vec!["cw", "audit", "--local", "walk-log"],
            Some(EnvironmentPlacement::Local),
        ),
    ] {
        let matches = crate::cli_command()
            .try_get_matches_from(argv.clone())
            .unwrap_or_else(|error| panic!("{argv:?}: {error}"));
        let cli = <Cli as clap::FromArgMatches>::from_arg_matches(&matches).unwrap();
        let placement = cli.placement().unwrap();
        assert_eq!(placement, expected, "{argv:?}");
        assert!(matches!(cli.command, Command::Audit(_)), "{argv:?}");
        crate::validate_placement_scope(
            &cli.command,
            matches.subcommand_name().unwrap(),
            placement,
        )
        .unwrap_or_else(|error| panic!("{argv:?}: {error}"));
    }
}

#[tokio::test]
async fn local_placement_refuses_cw_audit_with_policy_log_next_step() {
    let globals = Globals {
        server: None,
        placement: Some(crate::EnvironmentPlacement::Local),
        org: None,
    };
    let args = AuditArgs {
        env: "walk-log".into(),
        kinds: Vec::new(),
        since: None,
        until: None,
        limit: 100,
        cursor: None,
        output: OutputFormat::Text,
    };
    let error = handle(&globals, args).await.unwrap_err();
    let rendered = crate::error_report::render(
        &error,
        crate::output::Style::new(false, crate::output::Charset::Unicode),
    );
    assert_eq!(
        rendered,
        "✗ The environment walk-log is a local VM, and local VMs have no audit log\n\
         → cw --local policy log walk-log\n"
    );
}
