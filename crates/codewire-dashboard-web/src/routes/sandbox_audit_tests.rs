use askama::Template as _;
use buffa_types::google::protobuf::Timestamp;
use codewire_proto::codewire::v1::__buffa::oneof::audit_actor;
use codewire_proto::codewire::v1::{
    AuditActor, AuditEnvironment, AuditEvent, AuditEventKind, AuditLifecycle, AuditPolicyRevision,
    AuditProtocol, AuditRefusal, AuditRole, AuditSandbox, AuditUser, ListAuditEventsResponse,
    audit_lifecycle,
};

use super::view::{Fragment, Offer};
use super::*;
use crate::view::{DashboardView, OrganizationContext, OrganizationRow};

/// 2026-11-23T00:00:00Z, the preview's "Today".
const TODAY: i64 = 1_795_392_000;
const NOW: i64 = TODAY + 15 * 3_600;

fn organization(can_admin: bool) -> OrganizationContext {
    OrganizationContext::from_row(&OrganizationRow {
        id: "org-test".into(),
        name: "Test organization".into(),
        slug: "acme".into(),
        billing_plan: "none".into(),
        role: if can_admin { "Owner" } else { "Member" },
        can_admin,
        url: "/acme/".into(),
        joined: String::new(),
        only_owner: false,
        agent_chat: false,
        automations: false,
        gvisor_environments: false,
        tailscale: false,
        cloud_activation_pending: false,
        assistant_channels: false,
        artifacts: false,
        mesh_inbox: false,
        otel_export: false,
    })
}

fn time(seconds: i64) -> Timestamp {
    Timestamp {
        seconds,
        ..Default::default()
    }
}

fn refused(
    id: &str,
    first: i64,
    destination: &str,
    protocol: AuditProtocol,
    reason: &str,
    revision: u32,
    since: Option<u32>,
) -> AuditEvent {
    AuditEvent {
        id: id.into(),
        kind: AuditEventKind::AUDIT_EVENT_KIND_REFUSED.into(),
        first: time(first).into(),
        last: time(first + 120).into(),
        count: 3,
        actor: AuditActor {
            actor: Some(AuditSandbox::default().into()),
            ..Default::default()
        }
        .into(),
        detail: Some(
            AuditRefusal {
                destination: destination.into(),
                port: Some(if protocol == AuditProtocol::AUDIT_PROTOCOL_UDP {
                    53
                } else {
                    443
                }),
                protocol: protocol.into(),
                reason: reason.into(),
                source: "network".into(),
                policy: "walk-docs".into(),
                revision,
                allowed_since_revision: since,
                ..Default::default()
            }
            .into(),
        ),
        ..Default::default()
    }
}

fn created(first: i64) -> AuditEvent {
    let ana: audit_actor::Actor = AuditUser {
        id: "usr_ana".into(),
        email: "ana@example.com".into(),
        role: AuditRole::AUDIT_ROLE_MEMBER.into(),
        ..Default::default()
    }
    .into();
    AuditEvent {
        id: "aud_created".into(),
        kind: AuditEventKind::AUDIT_EVENT_KIND_LIFECYCLE.into(),
        first: time(first).into(),
        count: 1,
        actor: AuditActor {
            actor: Some(ana),
            ..Default::default()
        }
        .into(),
        detail: Some(
            AuditLifecycle {
                action: audit_lifecycle::Action::ACTION_CREATED.into(),
                preset: "Rust".into(),
                ..Default::default()
            }
            .into(),
        ),
        ..Default::default()
    }
}

/// walk-docs on rev 2: pypi.org refused under it, crates.io allowed since,
/// 8.8.8.8 over UDP, and its create yesterday.
fn walk_docs(next_cursor: &str) -> ListAuditEventsResponse {
    ListAuditEventsResponse {
        environment: AuditEnvironment {
            id: "11111111-1111-1111-1111-111111111111".into(),
            name: "walk-docs".into(),
            ..Default::default()
        }
        .into(),
        policy: AuditPolicyRevision {
            name: "walk-docs".into(),
            revision: 2,
            ..Default::default()
        }
        .into(),
        events: vec![
            refused(
                "aud_pypi",
                TODAY + 14 * 3_600 + 38 * 60,
                "pypi.org",
                AuditProtocol::AUDIT_PROTOCOL_TCP,
                "name_not_allowed",
                2,
                None,
            ),
            refused(
                "aud_udp",
                TODAY + 14 * 3_600 + 6 * 60,
                "8.8.8.8",
                AuditProtocol::AUDIT_PROTOCOL_UDP,
                "udp_not_carried",
                1,
                None,
            ),
            refused(
                "aud_crates",
                TODAY + 14 * 3_600 + 5 * 60,
                "crates.io",
                AuditProtocol::AUDIT_PROTOCOL_TCP,
                "name_not_allowed",
                1,
                Some(2),
            ),
            created(TODAY - 86_400 + 9 * 3_600 + 30 * 60),
        ],
        next_cursor: next_cursor.into(),
        ..Default::default()
    }
}

fn render(page: AuditPage, filters: Filters, can_admin: bool) -> String {
    SandboxAuditTemplate {
        view: &DashboardView::default(),
        organization: &organization(can_admin),
        page: &AuditPageView {
            chips: view::chips(&filters),
            ranges: view::ranges(&filters),
            page,
            csrf_token: "csrf".into(),
        },
        active_tab: "sandboxes",
    }
    .render()
    .expect("the audit page renders")
}

#[test]
fn events_read_in_cw_audits_words_under_their_days() {
    let filters = Filters::parse("");
    let page = view::page(&walk_docs(""), &filters, NOW, true);
    let headings: Vec<&str> = page.days.iter().map(|day| day.heading.as_str()).collect();
    assert_eq!(headings, ["Today", "Yesterday"]);
    assert_eq!(
        page.days[0].rows[0].time,
        Fragment::Time {
            iso: "2026-11-23T14:38:00Z".into(),
            text: "14:38".into()
        }
    );
    let html = render(page, filters, true);
    assert!(html.contains("Refused <code>pypi.org:443</code> (tcp)"));
    assert!(html.contains("name not allowed by walk-docs rev 2 · 3× · <time datetime=\"2026-11-23T14:38:00Z\">14:38</time>–"));
    assert!(html.contains("Created by ana@example.com</p><p class=\"cw-audit-meta\">preset Rust"));
    assert!(html.contains("Showing the last 7 days."));
}

#[test]
fn only_the_refusal_a_rule_can_allow_now_offers_allow_and_only_to_an_admin() {
    let filters = Filters::parse("");
    let admin = view::page(&walk_docs(""), &filters, NOW, true);
    let offers: Vec<&Offer> = admin.days[0].rows.iter().map(|row| &row.offer).collect();
    assert_eq!(
        offers,
        [
            &Offer::Allow {
                policy: "walk-docs".into(),
                revision: 2,
                target: "pypi.org:443".into(),
                host: "pypi.org".into(),
                port: "443".into(),
            },
            &Offer::None,
            &Offer::AllowedSince(2),
        ]
    );
    let html = render(admin, filters.clone(), true);
    assert_eq!(html.matches("audit/_actions/allow").count(), 1);
    assert!(html.contains(r#"name="target" value="pypi.org:443""#));
    assert!(html.contains("Allowed since rev 2"));
    let member = view::page(&walk_docs(""), &filters, NOW, false);
    assert_eq!(
        member.days[0].rows[0].offer,
        Offer::Ask {
            target: "pypi.org:443".into()
        }
    );
    let html = render(member, filters, false);
    assert!(!html.contains("_actions/allow"));
    assert!(html.contains("Ask an owner or admin to allow pypi.org:443"));
}

#[test]
fn filters_come_from_the_query_and_go_back_into_it() {
    let filters =
        Filters::parse("kind=refused&kind=bogus&kind=refused&range=1h&cursor=abc&other=1");
    assert_eq!(filters.kinds, ["refused"]);
    assert_eq!(filters.range, "1h");
    assert_eq!(filters.cursor, "abc");
    assert_eq!(
        filters.proto_kinds(),
        [AuditEventKind::AUDIT_EVENT_KIND_REFUSED]
    );
    assert_eq!(filters.query("90d", ""), "kind=refused&range=90d");
    assert_eq!(Filters::parse("range=forever").range, "7d");
    let html = render(
        view::page(&walk_docs(""), &filters, NOW, true),
        filters,
        true,
    );
    assert!(html.contains(r#"value="refused" checked"#));
    assert!(html.contains(r#"<option value="1h" selected>"#));
}

#[test]
fn empty_and_filtered_empty_say_so_in_cw_audits_words() {
    let empty = ListAuditEventsResponse {
        environment: AuditEnvironment {
            name: "walk-docs".into(),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    };
    let all = view::page(&empty, &Filters::parse(""), NOW, true);
    assert_eq!(
        all.empty,
        "Nothing recorded for walk-docs in the last 7 days"
    );
    assert_eq!(
        all.empty_link,
        Some(("Show older events", "?range=90d".to_owned()))
    );
    assert!(all.showing.is_empty());
    let filtered = view::page(
        &empty,
        &Filters::parse("kind=credentials&range=1h"),
        NOW,
        true,
    );
    assert_eq!(
        filtered.empty,
        "No credential events for walk-docs in the last hour"
    );
    assert_eq!(
        filtered.empty_link,
        Some(("Show everything", "?".to_owned()))
    );
}

#[test]
fn older_events_follow_the_cursor_then_the_90_days() {
    let filters = Filters::parse("kind=refused");
    let paged = view::page(&walk_docs("next-page"), &filters, NOW, true);
    assert_eq!(
        paged.older.as_deref(),
        Some("?kind=refused&cursor=next-page")
    );
    assert_eq!(
        paged.showing,
        "Showing refused events from the last 7 days."
    );
    let last = view::page(&walk_docs(""), &filters, NOW, true);
    assert_eq!(last.older.as_deref(), Some("?kind=refused&range=90d"));
    let whole = view::page(&walk_docs(""), &Filters::parse("range=90d"), NOW, true);
    assert_eq!(whole.older, None);
}

#[test]
fn a_server_without_the_read_says_it_has_no_audit_log() {
    let html = render(
        AuditPage {
            unavailable: true,
            ..AuditPage::default()
        },
        Filters::parse(""),
        true,
    );
    assert!(html.contains("This Codewire server has no audit log yet"));
    assert!(!html.contains("data-audit-filters"));
    assert!(!html.contains("Kept for 90 days"));
}

#[test]
fn allow_targets_become_one_rule_on_one_port() {
    let rule_of = |target: &str| rule(target).map(|rule| (rule.target, rule.ports));
    assert_eq!(
        rule_of("pypi.org:443"),
        Some(("pypi.org".into(), vec![443]))
    );
    assert_eq!(
        rule_of("[2001:db8::1]:8443"),
        Some(("2001:db8::1".into(), vec![8443]))
    );
    assert_eq!(
        rule_of("203.0.113.9"),
        Some(("203.0.113.9".into(), vec![443]))
    );
    assert_eq!(rule_of("pypi.org:0"), None);
    assert_eq!(rule_of("pypi.org:x"), None);
    assert_eq!(rule_of(""), None);
}

#[test]
fn locked_builtin_refusal_offers_create_policy_for_admin_and_ask_for_member() {
    let mut response = walk_docs("");
    response.policy = AuditPolicyRevision {
        name: "locked".into(),
        revision: 0,
        ..Default::default()
    }
    .into();
    response.events = vec![AuditEvent {
        id: "aud_locked".into(),
        kind: AuditEventKind::AUDIT_EVENT_KIND_REFUSED.into(),
        first: time(TODAY + 14 * 3_600).into(),
        last: time(TODAY + 14 * 3_600 + 60).into(),
        count: 2,
        actor: AuditActor {
            actor: Some(AuditSandbox::default().into()),
            ..Default::default()
        }
        .into(),
        detail: Some(
            AuditRefusal {
                destination: "pypi.org".into(),
                port: Some(443),
                protocol: AuditProtocol::AUDIT_PROTOCOL_TCP.into(),
                reason: "name_not_allowed".into(),
                source: "network".into(),
                policy: "locked".into(),
                revision: 0,
                ..Default::default()
            }
            .into(),
        ),
        ..Default::default()
    }];
    let filters = Filters::parse("");
    let admin = view::page(&response, &filters, NOW, true);
    assert_eq!(
        admin.days[0].rows[0].offer,
        Offer::CreateFromLocked {
            target: "pypi.org:443".into(),
            host: "pypi.org".into(),
            port: "443".into(),
        }
    );
    let admin_html = render(admin, filters.clone(), true);
    assert!(admin_html.contains(
        r#"href="/acme/network-policies/?create=1&amp;target=pypi.org&amp;ports=443">Make a policy from locked with pypi.org:443</a>"#
    ));
    let member = view::page(&response, &filters, NOW, false);
    assert_eq!(
        member.days[0].rows[0].offer,
        Offer::Ask {
            target: "pypi.org:443".into(),
        }
    );
    let member_html = render(member, filters, false);
    assert!(!member_html.contains("Make a policy from locked"));
    assert!(member_html.contains("Ask an owner or admin to allow pypi.org:443"));
}
