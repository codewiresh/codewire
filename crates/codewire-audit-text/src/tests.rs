//! The preview's example, walk-docs, event by event: every line must read as
//! `docs/design/previews/cw-audit.txt` prints it at 140 columns.

use buffa_types::google::protobuf::Timestamp;
use codewire_proto::codewire::v1::__buffa::oneof::{audit_actor, audit_event};
use codewire_proto::codewire::v1::{
    AuditAccess, AuditActor, AuditApiKey, AuditCredentials, AuditEvent, AuditEventKind,
    AuditLifecycle, AuditPlatform, AuditPlatformReason, AuditPolicyChange, AuditProtocol,
    AuditRefusal, AuditRole, AuditSandbox, AuditSize, AuditSurface, AuditUser, audit_credentials,
    audit_lifecycle, audit_policy_change,
};

use super::{Line, Piece, Step, WITHHELD, next_step, render};

const PREVIEW: &str = include_str!("../../../docs/design/previews/cw-audit.txt");

/// 2026-11-23T00:00:00Z, the preview's "Today"; the preview's time zone is UTC.
const TODAY: i64 = 1_795_392_000;

fn at(days_ago: i64, hour: i64, minute: i64) -> i64 {
    TODAY - days_ago * 86_400 + hour * 3_600 + minute * 60
}

fn clock(seconds: i64) -> String {
    format!(
        "{:02}:{:02}",
        seconds.rem_euclid(86_400) / 3_600,
        seconds.rem_euclid(3_600) / 60
    )
}

fn user(email: &str, role: AuditRole) -> audit_actor::Actor {
    AuditUser {
        id: format!("usr_{email}"),
        email: email.to_owned(),
        role: role.into(),
        ..Default::default()
    }
    .into()
}

fn ana() -> audit_actor::Actor {
    user("ana@example.com", AuditRole::AUDIT_ROLE_MEMBER)
}

fn platform() -> audit_actor::Actor {
    AuditPlatform::default().into()
}

fn sandbox() -> audit_actor::Actor {
    AuditSandbox::default().into()
}

fn event(
    kind: AuditEventKind,
    first: i64,
    last: Option<i64>,
    count: u64,
    actor: audit_actor::Actor,
    detail: audit_event::Detail,
) -> AuditEvent {
    let time = |seconds| Timestamp {
        seconds,
        ..Default::default()
    };
    AuditEvent {
        id: format!("aud_{first}"),
        kind: kind.into(),
        first: time(first).into(),
        last: last.map_or_else(Default::default, |seconds| time(seconds).into()),
        count,
        actor: AuditActor {
            actor: Some(actor),
            ..Default::default()
        }
        .into(),
        detail: Some(detail),
        ..Default::default()
    }
}

fn refused(first: (i64, i64), last: (i64, i64), count: u64, refusal: AuditRefusal) -> AuditEvent {
    event(
        AuditEventKind::AUDIT_EVENT_KIND_REFUSED,
        at(0, first.0, first.1),
        Some(at(0, last.0, last.1)),
        count,
        sandbox(),
        refusal.into(),
    )
}

fn refusal(
    destination: &str,
    port: Option<u32>,
    protocol: AuditProtocol,
    reason: &str,
    revision: u32,
) -> AuditRefusal {
    AuditRefusal {
        destination: destination.to_owned(),
        withheld: destination.is_empty(),
        port,
        protocol: protocol.into(),
        reason: reason.to_owned(),
        source: "network".to_owned(),
        policy: "walk-docs".to_owned(),
        revision,
        ..Default::default()
    }
}

fn lifecycle(action: audit_lifecycle::Action) -> AuditLifecycle {
    AuditLifecycle {
        action: action.into(),
        ..Default::default()
    }
}

fn policy(action: audit_policy_change::Action) -> AuditPolicyChange {
    AuditPolicyChange {
        action: action.into(),
        ..Default::default()
    }
}

fn access(surface: AuditSurface, client_ip: &str) -> AuditAccess {
    AuditAccess {
        surface: surface.into(),
        client_ip: client_ip.to_owned(),
        ..Default::default()
    }
}

fn size(vcpu: u32, gib: u64) -> AuditSize {
    AuditSize {
        vcpu,
        memory_mib: gib * 1024,
        ..Default::default()
    }
}

/// The preview's 20 events, newest first, each with the line it prints.
fn walk_docs() -> Vec<(AuditEvent, &'static str)> {
    use AuditEventKind as K;
    use audit_lifecycle::Action as L;
    use audit_policy_change::Action as P;
    let mut pypi = refusal(
        "pypi.org",
        Some(443),
        AuditProtocol::AUDIT_PROTOCOL_TCP,
        "name_not_allowed",
        2,
    );
    pypi.address = "192.0.2.91".to_owned();
    let mut crates = refusal(
        "crates.io",
        Some(443),
        AuditProtocol::AUDIT_PROTOCOL_TCP,
        "name_not_allowed",
        1,
    );
    crates.allowed_since_revision = Some(2);
    let mut edited = policy(P::ACTION_EDITED);
    edited.policy = "walk-docs".to_owned();
    edited.from_revision = 1;
    edited.to_revision = 2;
    edited.added = vec!["crates.io:443".to_owned()];
    let enforcing = |revision| {
        let mut change = policy(P::ACTION_ENFORCING);
        change.policy = "walk-docs".to_owned();
        change.revision = revision;
        change
    };
    let mut failed = policy(P::ACTION_FAILED_CLOSED);
    failed.failure_code = "lockdown_not_applied".to_owned();
    let mut selected = policy(P::ACTION_SELECTED);
    selected.from = "open".to_owned();
    selected.to = "walk-docs".to_owned();
    let mut stopped = lifecycle(L::ACTION_STOPPED);
    stopped.reason = AuditPlatformReason::AUDIT_PLATFORM_REASON_IDLE.into();
    stopped.idle_stop_seconds = 1_800;
    let mut restarted = lifecycle(L::ACTION_RESTARTED);
    restarted.reason = AuditPlatformReason::AUDIT_PLATFORM_REASON_RUNTIME_REPLACED.into();
    let mut resized = lifecycle(L::ACTION_RESIZED);
    resized.from = size(2, 4).into();
    resized.to = size(4, 8).into();
    let mut snapshot = lifecycle(L::ACTION_SNAPSHOT_TAKEN);
    snapshot.snapshot = "before-resize".to_owned();
    let mut created = lifecycle(L::ACTION_CREATED);
    created.preset = "Rust".to_owned();
    let used = AuditCredentials {
        action: audit_credentials::Action::ACTION_USED.into(),
        provider: "github".to_owned(),
        host: "api.github.com".to_owned(),
        ..Default::default()
    };
    let attached = AuditCredentials {
        action: audit_credentials::Action::ACTION_ATTACHED.into(),
        provider: "github".to_owned(),
        name: "github".to_owned(),
        ..Default::default()
    };
    let ci_runner: audit_actor::Actor = AuditApiKey {
        id: "key_ci".to_owned(),
        name: "ci-runner".to_owned(),
        ..Default::default()
    }
    .into();
    vec![
        (
            refused((14, 38), (14, 40), 3, pypi),
            "Refused pypi.org:443 (tcp) · name not allowed by walk-docs rev 2 · 3× · 14:38–14:40",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_POLICY,
                at(0, 14, 12),
                None,
                1,
                platform(),
                enforcing(2).into(),
            ),
            "Enforcing walk-docs rev 2 · by the platform",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_POLICY,
                at(0, 14, 11),
                None,
                1,
                ana(),
                edited.into(),
            ),
            "walk-docs edited by ana@example.com: rev 1 → rev 2 · allows crates.io:443",
        ),
        (
            refused(
                (14, 6),
                (14, 7),
                4,
                refusal(
                    "8.8.8.8",
                    Some(53),
                    AuditProtocol::AUDIT_PROTOCOL_UDP,
                    "udp_not_carried",
                    1,
                ),
            ),
            "Refused 8.8.8.8:53 (udp) · UDP not carried · 4× · 14:06–14:07",
        ),
        (
            refused((14, 5), (14, 9), 12, crates),
            "Refused crates.io:443 (tcp) · name not allowed by walk-docs rev 1 · 12× · 14:05–14:09 · Allowed since rev 2",
        ),
        (
            refused(
                (14, 5),
                (14, 5),
                1,
                refusal(
                    "",
                    None,
                    AuditProtocol::AUDIT_PROTOCOL_DNS,
                    "name_not_allowed",
                    1,
                ),
            ),
            "Refused (a name cw won't show) (dns) · name not allowed by walk-docs rev 1 · 1×",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_ACCESS,
                at(0, 14, 2),
                Some(at(0, 14, 31)),
                1,
                ana(),
                access(AuditSurface::AUDIT_SURFACE_TERMINAL, "203.0.113.7").into(),
            ),
            "Terminal opened by ana@example.com from 203.0.113.7 · 14:02–14:31",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_CREDENTIALS,
                at(0, 14, 0),
                Some(at(0, 14, 36)),
                37,
                sandbox(),
                used.into(),
            ),
            "GitHub used for api.github.com · 37× in the hour 14:00",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_CREDENTIALS,
                at(0, 13, 55),
                None,
                1,
                ana(),
                attached.into(),
            ),
            "GitHub credential attached by ana@example.com",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_ACCESS,
                at(0, 13, 53),
                Some(at(0, 13, 58)),
                6,
                ci_runner,
                access(AuditSurface::AUDIT_SURFACE_EXEC, "198.51.100.20").into(),
            ),
            "Exec by API key ci-runner from 198.51.100.20 · 6 sessions · 13:53–13:58",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_LIFECYCLE,
                at(0, 13, 52),
                None,
                1,
                ana(),
                lifecycle(L::ACTION_STARTED).into(),
            ),
            "Started by ana@example.com",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_LIFECYCLE,
                at(1, 23, 41),
                None,
                1,
                platform(),
                stopped.into(),
            ),
            "Stopped by the platform: idle for 30 minutes",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_POLICY,
                at(1, 23, 12),
                None,
                1,
                platform(),
                enforcing(1).into(),
            ),
            "Enforcing walk-docs rev 1 · by the platform",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_POLICY,
                at(1, 23, 11),
                None,
                1,
                platform(),
                failed.into(),
            ),
            "Egress failed closed: lockdown not applied · by the platform · no outbound traffic until enforcing",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_LIFECYCLE,
                at(1, 23, 10),
                None,
                1,
                platform(),
                restarted.into(),
            ),
            "Restarted by the platform: its runtime was replaced",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_POLICY,
                at(1, 23, 4),
                None,
                1,
                ana(),
                selected.into(),
            ),
            "Policy changed from open to walk-docs by ana@example.com",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_ACCESS,
                at(1, 18, 2),
                Some(at(1, 18, 20)),
                1,
                user("lee@example.com", AuditRole::AUDIT_ROLE_ADMIN),
                access(AuditSurface::AUDIT_SURFACE_DESKTOP, "192.0.2.44").into(),
            ),
            "Desktop opened by lee@example.com (admin) from 192.0.2.44 · 18:02–18:20",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_LIFECYCLE,
                at(1, 17, 45),
                None,
                1,
                ana(),
                resized.into(),
            ),
            "Resized by ana@example.com: 2 vCPU · 4 GiB RAM → 4 vCPU · 8 GiB RAM",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_LIFECYCLE,
                at(1, 17, 40),
                None,
                1,
                ana(),
                snapshot.into(),
            ),
            "Snapshot taken by ana@example.com · before-resize",
        ),
        (
            event(
                K::AUDIT_EVENT_KIND_LIFECYCLE,
                at(1, 9, 30),
                None,
                1,
                ana(),
                created.into(),
            ),
            "Created by ana@example.com · preset Rust",
        ),
    ]
}

#[test]
fn every_event_of_the_preview_reads_as_the_preview_prints_it() {
    let events = walk_docs();
    assert_eq!(events.len(), 20);
    for (event, expected) in &events {
        let line = render(event);
        assert_eq!(line.plain(clock), *expected);
        // The 140-column listing holds the same line, after its time and kind.
        let first = event
            .first
            .as_option()
            .map(|time| time.seconds)
            .unwrap_or_default();
        let printed = format!("  {}  {:<11}  {expected}\n", clock(first), line.kind);
        assert!(
            PREVIEW.contains(&printed),
            "the preview no longer prints: {printed}"
        );
    }
}

#[test]
fn names_and_hosts_are_code_and_times_are_left_to_the_caller() {
    let events = walk_docs();
    let pypi = render(&events[0].0);
    assert_eq!(
        pypi.sentence,
        vec![
            Piece::Text("Refused ".to_owned()),
            Piece::Code("pypi.org:443".to_owned()),
            Piece::Text(" (tcp)".to_owned()),
        ]
    );
    assert_eq!(
        pypi.details[2],
        vec![
            Piece::Time(at(0, 14, 38)),
            Piece::Text("–".to_owned()),
            Piece::Time(at(0, 14, 40)),
        ]
    );
    let used = render(&events[7].0);
    assert_eq!(used.sentence[1], Piece::Code("api.github.com".to_owned()));
    // A withheld name is never code: there is no text to show.
    let withheld = render(&events[5].0);
    assert!(
        withheld
            .sentence
            .iter()
            .all(|piece| !matches!(piece, Piece::Code(_)))
    );
    assert!(withheld.plain(clock).contains(WITHHELD));
}

#[test]
fn the_step_allows_the_newest_refusal_a_rule_can_and_nothing_else() {
    let lines: Vec<Line> = walk_docs().iter().map(|(event, _)| render(event)).collect();
    let step = Step::Allow {
        policy: "walk-docs".to_owned(),
        target: "pypi.org:443".to_owned(),
    };
    assert_eq!(
        next_step(&lines, Some(("walk-docs", 2))),
        Some(step.clone())
    );
    assert_eq!(lines[0].step(Some(("walk-docs", 2))), Some(step));
    // UDP: no rule carries it. Allowed since rev 2: nothing to do. Withheld:
    // no text to allow.
    for index in [3, 4, 5] {
        assert_eq!(
            lines[index].step(Some(("walk-docs", 2))),
            None,
            "line {index}"
        );
    }
    // Refused under an older revision: an edit since may already allow it.
    assert_eq!(lines[0].step(Some(("walk-docs", 3))), None);
    // Nothing selected, or another policy now.
    assert_eq!(lines[0].step(None), None);
    assert_eq!(lines[0].step(Some(("other", 2))), None);
}

#[test]
fn under_a_built_in_the_step_is_a_new_policy_from_locked_or_none() {
    let at_locked = |name: &str| {
        let mut refusal = refusal(
            "pypi.org",
            Some(443),
            AuditProtocol::AUDIT_PROTOCOL_TCP,
            "name_not_allowed",
            0,
        );
        refusal.policy = name.to_owned();
        render(&refused((10, 0), (10, 0), 1, refusal))
    };
    assert_eq!(
        at_locked("locked").step(Some(("locked", 0))),
        Some(Step::CreateFromLocked {
            target: "pypi.org:443".to_owned()
        })
    );
    assert_eq!(at_locked("open").step(Some(("open", 0))), None);
    assert_eq!(at_locked("web").step(Some(("web", 0))), None);
    // A built-in has no revision to name.
    assert_eq!(
        at_locked("locked").plain(clock),
        "Refused pypi.org:443 (tcp) · name not allowed by locked · 1×"
    );
}

#[test]
fn a_protected_address_names_no_policy_and_offers_no_step() {
    let mut refusal = refusal(
        "",
        Some(443),
        AuditProtocol::AUDIT_PROTOCOL_TCP,
        "protected_address",
        2,
    );
    refusal.withheld = false;
    refusal.address = "2001:db8::1".to_owned();
    let line = render(&refused((10, 0), (10, 2), 2, refusal));
    assert_eq!(
        line.plain(clock),
        "Refused [2001:db8::1]:443 (tcp) · protected address · 2× · 10:00–10:02"
    );
    assert_eq!(line.step(Some(("walk-docs", 2))), None);
}

#[test]
fn an_hours_overflow_is_counted_and_never_offered_a_step() {
    let overflow = |subjects, at_least| {
        let detail = codewire_proto::codewire::v1::AuditRefusalOverflow {
            subjects,
            at_least,
            ..Default::default()
        };
        render(&event(
            AuditEventKind::AUDIT_EVENT_KIND_REFUSED,
            at(0, 15, 0),
            Some(at(0, 15, 59)),
            5_210,
            sandbox(),
            detail.into(),
        ))
    };
    let line = overflow(1_204, false);
    assert_eq!(line.kind, "refused");
    assert_eq!(
        line.plain(clock),
        "Refused 5210 more requests to 1204 other destinations · 15:00–15:59"
    );
    assert_eq!(line.step(Some(("walk-docs", 2))), None);
    assert_eq!(
        overflow(2_000, true).plain(clock),
        "Refused 5210 more requests to at least 2000 other destinations · 15:00–15:59"
    );
}

#[test]
fn dropped_refusals_are_counted_as_not_recorded_with_no_step() {
    let line = render(&event(
        AuditEventKind::AUDIT_EVENT_KIND_REFUSED,
        at(0, 15, 0),
        Some(at(0, 15, 12)),
        42,
        sandbox(),
        codewire_proto::codewire::v1::AuditRefusalDropped::default().into(),
    ));
    assert_eq!(line.kind, "refused");
    assert_eq!(
        line.plain(clock),
        "Refused 42 requests not recorded · 15:00–15:12"
    );
    assert_eq!(line.step(Some(("walk-docs", 2))), None);

    let single = render(&event(
        AuditEventKind::AUDIT_EVENT_KIND_REFUSED,
        at(0, 15, 0),
        Some(at(0, 15, 0)),
        1,
        sandbox(),
        codewire_proto::codewire::v1::AuditRefusalDropped::default().into(),
    ));
    assert_eq!(single.plain(clock), "Refused 1 request not recorded");
}

#[test]
fn an_open_session_says_so_and_an_unknown_event_still_reads() {
    let open = event(
        AuditEventKind::AUDIT_EVENT_KIND_ACCESS,
        at(0, 9, 0),
        None,
        1,
        user("owner@example.com", AuditRole::AUDIT_ROLE_OWNER),
        access(AuditSurface::AUDIT_SURFACE_SSH, "203.0.113.9").into(),
    );
    assert_eq!(
        render(&open).plain(clock),
        "SSH session opened by owner@example.com (owner) from 203.0.113.9 · open since 09:00"
    );
    let unknown = AuditEvent {
        kind: AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE.into(),
        actor: AuditActor {
            actor: Some(platform()),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    };
    assert_eq!(
        render(&unknown).plain(clock),
        "Something happened, by the platform"
    );
}

#[test]
fn checkpoint_taken_renders_name_or_generic() {
    let named = event(
        AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE,
        at(0, 10, 15),
        None,
        1,
        ana(),
        AuditLifecycle {
            action: audit_lifecycle::Action::ACTION_CHECKPOINT_TAKEN.into(),
            checkpoint: "before-refactor".to_owned(),
            ..Default::default()
        }
        .into(),
    );
    assert_eq!(
        render(&named).plain(clock),
        "Checkpoint taken by ana@example.com · before-refactor"
    );

    let unnamed = event(
        AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE,
        at(0, 10, 16),
        None,
        1,
        ana(),
        lifecycle(audit_lifecycle::Action::ACTION_CHECKPOINT_TAKEN).into(),
    );
    assert_eq!(
        render(&unnamed).plain(clock),
        "Checkpoint taken by ana@example.com"
    );

    let restored_live = event(
        AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE,
        at(0, 10, 17),
        None,
        1,
        ana(),
        AuditLifecycle {
            action: audit_lifecycle::Action::ACTION_RESTORED.into(),
            checkpoint: "before-refactor".to_owned(),
            restored_live: Some(true),
            ..Default::default()
        }
        .into(),
    );
    assert_eq!(
        render(&restored_live).plain(clock),
        "Restored from checkpoint by ana@example.com · before-refactor · live"
    );

    let restored_cold = event(
        AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE,
        at(0, 10, 18),
        None,
        1,
        ana(),
        AuditLifecycle {
            action: audit_lifecycle::Action::ACTION_RESTORED.into(),
            checkpoint: "before-refactor".to_owned(),
            restored_live: Some(false),
            ..Default::default()
        }
        .into(),
    );
    assert_eq!(
        render(&restored_cold).plain(clock),
        "Restored from checkpoint by ana@example.com · before-refactor · cold boot"
    );

    let forked = event(
        AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE,
        at(0, 10, 19),
        None,
        1,
        ana(),
        AuditLifecycle {
            action: audit_lifecycle::Action::ACTION_CREATED.into(),
            forked_from_environment: "dev-box".to_owned(),
            ..Default::default()
        }
        .into(),
    );
    assert_eq!(
        render(&forked).plain(clock),
        "Created by ana@example.com · forked from dev-box"
    );
}
