use askama::Template as _;

use super::*;
use crate::network_policies_connect::{CheckAnswer, RuleRow, Usage};
use crate::view::OrganizationRow;

/// The not-enforced sentence as rendered; askama escapes its apostrophe.
const NOT_ENFORCED_SHOWN: &str =
    "enforced on this deployment, so a policy here changes nothing a Sandbox can reach.";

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

fn policy(name: &str, rules: &[(&str, &[u32])], usage: Usage) -> PolicyRow {
    PolicyRow {
        id: format!("id-{name}"),
        name: name.into(),
        revision: 3,
        digest: String::new(),
        rules: rules
            .iter()
            .map(|(target, ports)| RuleRow {
                target: (*target).into(),
                ports: ports.to_vec(),
                protocol: codewire_egress_policy::typed::RuleProtocol::Tcp,
            })
            .collect(),
        allow_public_udp: false,
        saved: "4m ago".into(),
        usage,
    }
}

fn usage(sandboxes: u32, names: &[&str]) -> Usage {
    Usage {
        sandboxes,
        names: names.iter().map(|name| (*name).into()).collect(),
    }
}

fn list_page(store: StoreState, list: PolicyList, can_admin: bool) -> String {
    NetworkPoliciesTemplate {
        view: &DashboardView::default(),
        organization: &organization(can_admin),
        page: &ListPageView {
            store,
            list,
            csrf_token: "csrf".into(),
            message: "",
            error: "",
            create: CreateForm::default(),
        },
        active_tab: "network-policies",
    }
    .render()
    .expect("render the list")
}

#[test]
fn ports_parse_as_the_cli_takes_them() {
    assert_eq!(parse_ports(""), Ok(vec![]));
    assert_eq!(parse_ports("443"), Ok(vec![443]));
    assert_eq!(parse_ports(" 22, 80 ,443 "), Ok(vec![22, 80, 443]));
    assert!(parse_ports("0").is_err());
    assert!(parse_ports("65536").is_err());
    assert!(parse_ports("https").is_err());
}

#[test]
fn only_a_name_the_store_could_hold_is_a_policy_page() {
    assert!(valid_name("docs-and-crates"));
    assert!(valid_name("a.b_c"));
    assert!(!valid_name(""));
    assert!(!valid_name("Docs"));
    assert!(!valid_name("../x"));
    assert!(!valid_name(&"a".repeat(65)));
}

#[test]
fn an_empty_organization_shows_the_built_ins_and_its_hint_below_create() {
    let html = list_page(StoreState::Ready, PolicyList::default(), true);
    assert!(html.contains("No policies yet"));
    assert!(html.contains("By default, Sandboxes with no policy can reach any public address."));
    assert!(html.contains(r#"<p class="cw-empty-hint">Or from a terminal:"#));
    assert!(html.contains(NOT_ENFORCED_SHOWN));
    assert!(html.contains("cw-page-header--stacked"));
    assert!(html.contains(r#"id="create-network-policy""#));
    assert!(html.contains(r#"<strong class="cw-mono">open</strong><p>The default. DNS, and any public address over TCP.</p>"#));
    assert!(html.contains(r#"<strong class="cw-mono">web</strong><p>DNS, and public addresses on TCP ports 22, 80 and 443.</p>"#));
    assert!(html.contains(r#"<strong class="cw-mono">locked</strong><p>No outbound traffic. The terminal, SSH and the dashboard keep working.</p>"#));
    assert!(!html.contains("select no policy"));
    assert!(!html.contains("selects no policy"));
    assert!(!html.contains("Other UDP is blocked."));
}

#[test]
fn used_by_is_a_number_and_its_popover_names_ten_then_the_rest() {
    let names: Vec<String> = (0..10).map(|n| format!("sandbox-{n:02}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let list = PolicyList {
        policies: vec![
            policy("web", &[("docs.rs", &[443])], usage(12, &refs)),
            policy("idle", &[], usage(0, &[])),
        ],
        ..Default::default()
    };
    let html = list_page(StoreState::Ready, list, true);
    assert!(html.contains(r#"popovertarget="used-id-web" popovertargetaction="show" data-field-help-trigger>12<span class="cw-sr-only"> Sandboxes use web</span>"#));
    assert!(html.contains("<li>sandbox-09</li>"));
    assert!(html.contains("and 2 more"));
    assert!(html.contains(r#"<span class="cw-network-policy-count">0</span>"#));
    assert!(html.contains("docs.rs (443)"));
}

#[test]
fn a_member_reads_and_cannot_change() {
    let list = PolicyList {
        policies: vec![policy("web", &[("docs.rs", &[443])], usage(0, &[]))],
        ..Default::default()
    };
    let html = list_page(StoreState::Ready, list, false);
    assert!(html.contains("Owners and admins change them."));
    assert!(!html.contains("create-network-policy"));
}

#[test]
fn a_switched_off_store_and_a_failed_read_say_so_in_plain_words() {
    let off = list_page(StoreState::SwitchedOff, PolicyList::default(), true);
    assert!(off.contains("Network policies aren't available here yet"));
    assert!(!off.contains("Sandboxes reach any public address"));
    assert!(!off.contains(NOT_ENFORCED_SHOWN));
    let failed = list_page(StoreState::Unavailable, PolicyList::default(), true);
    assert!(failed.contains("This doesn't mean you have none."));
    assert!(failed.contains(">Retry</a>"));
}

fn policy_page(policy: PolicyRow, hosted_policies_enforced: bool) -> String {
    let page = PolicyPageView {
        policy,
        hosted_policies_enforced,
        csrf_token: "csrf".into(),
        message: "",
        error: String::new(),
        allow: AllowForm::default(),
        check_input: String::new(),
        check: None,
        check_error: "",
        refusals: Vec::new(),
    };
    NetworkPolicyTemplate {
        view: &DashboardView::default(),
        organization: &organization(true),
        page: &page,
        active_tab: "network-policies",
    }
    .render()
    .expect("render the policy")
}

#[test]
fn the_not_enforced_notice_follows_deployment_enforcement_on_list_and_detail_pages() {
    let enforced_list = list_page(
        StoreState::Ready,
        PolicyList {
            web: usage(2, &["docs", "web-app"]),
            hosted_policies_enforced: true,
            ..Default::default()
        },
        true,
    );
    assert!(!enforced_list.contains(NOT_ENFORCED_SHOWN));
    assert!(!enforced_list.contains("cw-alert--warning"));
    assert!(enforced_list.contains(r#"<strong class="cw-mono">open</strong><p>The default. DNS, and any public address over TCP. Other UDP is blocked.</p>"#));
    assert!(
        enforced_list.contains(
            "By default, Sandboxes with no policy can reach any public address over TCP."
        )
    );
    assert!(enforced_list.contains(r#"popovertarget="used-web" popovertargetaction="show" data-field-help-trigger>2<span class="cw-sr-only"> Sandboxes use web</span>"#));

    let unenforced_list = list_page(
        StoreState::Ready,
        PolicyList {
            hosted_policies_enforced: false,
            ..Default::default()
        },
        true,
    );
    assert!(unenforced_list.contains(NOT_ENFORCED_SHOWN));
    assert!(unenforced_list.contains("cw-alert--warning"));
    assert!(!unenforced_list.contains("Other UDP is blocked."));

    let row = policy(
        "docs-and-crates",
        &[("docs.rs", &[443])],
        usage(1, &["api"]),
    );
    let enforced_detail = policy_page(row.clone(), true);
    assert!(!enforced_detail.contains(NOT_ENFORCED_SHOWN));
    assert!(!enforced_detail.contains("cw-alert--warning"));
    assert!(enforced_detail.contains(
        "TCP and opt-in UDP to these destinations. DNS always works; other UDP is blocked. UDP port 443 to credential-intercepted hosts is always refused so HTTP/3 falls back to TCP HTTPS."
    ));

    let unenforced_detail = policy_page(row, false);
    assert!(unenforced_detail.contains(NOT_ENFORCED_SHOWN));
    assert!(unenforced_detail.contains("cw-alert--warning"));
    assert!(!unenforced_detail.contains("other UDP is blocked."));
}

#[test]
fn the_policy_page_shows_the_check_in_the_cli_words_and_keeps_a_refused_edit() {
    let page = PolicyPageView {
        policy: policy(
            "web",
            &[("*.crates.io", &[22, 80, 443])],
            usage(1, &["api"]),
        ),
        hosted_policies_enforced: true,
        csrf_token: "csrf".into(),
        message: "",
        error: String::new(),
        allow: AllowForm {
            protocol: "tcp".into(),
            target: "10.0.0.0/8".into(),
            ports: "443".into(),
            error: "the range includes protected addresses".into(),
        },
        check_input: "pypi.org:443".into(),
        check: Some(CheckAnswer {
            destination: "pypi.org:443".into(),
            allowed: false,
            detail: "name not allowed".into(),
            within: String::new(),
        }),
        check_error: "",
        refusals: Vec::new(),
    };
    let html = NetworkPolicyTemplate {
        view: &DashboardView::default(),
        organization: &organization(true),
        page: &page,
        active_tab: "network-policies",
    }
    .render()
    .expect("render the policy");
    assert!(html.contains("by web rev 3 (name not allowed)"));
    assert!(html.contains(r#"value="10.0.0.0/8""#));
    assert!(html.contains("the range includes protected addresses"));
    assert!(html.contains(r#"name="revision" value="3""#));
    assert!(html.contains("ports 22, 80, 443"));
    assert!(html.contains("Used by 1 Sandbox"));
    assert_eq!(html.matches("class=\"cw-back-link\"").count(), 1);
    assert!(html.contains(
        r#"<a class="cw-back-link" href="/acme/network-policies/"><svg class="cw-icon" aria-hidden="true"><use href="/assets/codewire/icons-v2.svg#icon-chevron-left"/></svg><span>Back</span></a>"#
    ));
    let back_pos = html.find(r#"class="cw-back-link""#).unwrap();
    let heading_pos = html.find(r#"<h1 class="cw-page-title"#).unwrap();
    assert!(
        back_pos < heading_pos,
        "Back link must sit above page title"
    );
    assert!(html.contains(
        r#"<button class="cw-button cw-danger-button" type="button" data-dialog-open="delete-network-policy" aria-haspopup="dialog" aria-controls="delete-network-policy">Delete</button>"#
    ));
    assert!(!html.contains(NOT_ENFORCED_SHOWN));
}

#[test]
fn list_page_and_fragment_wire_live_network_policy_refresh_outside_the_create_dialog() {
    let list = PolicyList {
        policies: vec![policy(
            "walk-dash",
            &[("docs.rs", &[443])],
            usage(1, &["api"]),
        )],
        hosted_policies_enforced: true,
        ..Default::default()
    };
    let full = list_page(StoreState::Ready, list.clone(), true);
    assert!(full.contains("/assets/codewire/network-policies-v1.js"));
    assert!(full.contains(
        r#"id="network-policies-list" data-network-policies-list data-organization-id="org-test" data-refresh-url="/acme/_fragments/network-policies""#
    ));
    let region_start = full.find(r#"id="network-policies-list""#).unwrap();
    let dialog_start = full.find(r#"id="create-network-policy""#).unwrap();
    assert!(
        region_start < dialog_start,
        "live list region must sit above the create dialog"
    );
    assert!(
        full[region_start..dialog_start].contains("</div>"),
        "create dialog must live outside the swapped live region"
    );

    let page = ListPageView {
        store: StoreState::Ready,
        list,
        csrf_token: String::new(),
        message: "",
        error: "",
        create: CreateForm::default(),
    };
    let fragment = NetworkPoliciesListFragmentTemplate {
        organization: &organization(true),
        page: &page,
    }
    .render()
    .expect("render list fragment");
    assert!(fragment.contains("data-network-policies-list"));
    assert!(fragment.contains("walk-dash"));
    assert!(fragment.contains("rev 3"));
    assert!(fragment.contains("docs.rs (443)"));
    assert!(!fragment.contains("create-network-policy-form"));
}

#[test]
fn policy_page_renders_recent_refusals_with_one_step_allow_for_admin_and_ask_for_member() {
    use crate::routes::sandbox_audit::view::{Fragment, Offer, PolicyRefusalRow, Row};

    let refusal_row = |offer: Offer| PolicyRefusalRow {
        environment_id: "11111111-1111-1111-1111-111111111111".into(),
        environment_name: "walk-docs".into(),
        sort_seconds: 1_795_392_000,
        row: Row {
            id: "aud_1".into(),
            kind: "refused",
            label: "Refused",
            tone: "warning",
            time: Fragment::Time {
                iso: "2026-11-23T00:00:00Z".into(),
                text: "00:00".into(),
            },
            sentence: vec![
                Fragment::Text("Refused ".into()),
                Fragment::Code("pypi.org:443".into()),
                Fragment::Text(" (tcp)".into()),
            ],
            details: vec![vec![Fragment::Text("name not allowed".into())]],
            offer,
        },
    };

    let admin_page = PolicyPageView {
        policy: policy(
            "docs-and-crates",
            &[("docs.rs", &[443])],
            usage(1, &["walk-docs"]),
        ),
        hosted_policies_enforced: true,
        csrf_token: "csrf".into(),
        message: "",
        error: String::new(),
        allow: AllowForm::default(),
        check_input: String::new(),
        check: None,
        check_error: "",
        refusals: vec![
            refusal_row(Offer::Allow {
                policy: "docs-and-crates".into(),
                revision: 3,
                target: "pypi.org:443".into(),
                host: "pypi.org".into(),
                port: "443".into(),
            }),
            refusal_row(Offer::AllowedSince(3)),
        ],
    };
    let admin_html = NetworkPolicyTemplate {
        view: &DashboardView::default(),
        organization: &organization(true),
        page: &admin_page,
        active_tab: "network-policies",
    }
    .render()
    .expect("render policy with refusals");
    assert!(admin_html.contains("Recent refusals"));
    assert!(admin_html.contains("pypi.org:443"));
    assert!(admin_html.contains(
        r#"href="/acme/11111111-1111-1111-1111-111111111111/audit/?kind=refused">walk-docs</a>"#
    ));
    assert!(
        admin_html.contains(r#"action="/acme/network-policies/docs-and-crates/_actions/allow""#)
    );
    assert!(admin_html.contains(r#"<input type="hidden" name="target" value="pypi.org">"#));
    assert!(admin_html.contains(r#"<input type="hidden" name="ports" value="443">"#));
    assert!(admin_html.contains("Allowed since rev 3"));

    let member_page = PolicyPageView {
        refusals: vec![refusal_row(Offer::Ask {
            target: "pypi.org:443".into(),
        })],
        ..admin_page
    };
    let member_html = NetworkPolicyTemplate {
        view: &DashboardView::default(),
        organization: &organization(false),
        page: &member_page,
        active_tab: "network-policies",
    }
    .render()
    .expect("render member policy refusals");
    assert!(member_html.contains("Ask an owner or admin to allow pypi.org:443"));
    assert!(!member_html.contains(r#"aria-label="Allow pypi.org:443"#));
}

#[test]
fn create_dialog_prefills_target_and_ports_when_opened_from_locked_refusal() {
    let html = NetworkPoliciesTemplate {
        view: &DashboardView::default(),
        organization: &organization(true),
        page: &ListPageView {
            store: StoreState::Ready,
            list: PolicyList::default(),
            csrf_token: "csrf".into(),
            message: "",
            error: "",
            create: CreateForm {
                open: true,
                target: "pypi.org".into(),
                ports: "443".into(),
                ..Default::default()
            },
        },
        active_tab: "network-policies",
    }
    .render()
    .expect("render prefilled create dialog");
    assert!(html.contains("data-dialog-auto-open"));
    assert!(html.contains(r#"id="network-policy-target" name="target" value="pypi.org""#));
    assert!(html.contains(r#"id="network-policy-ports" name="ports" value="443""#));
}

#[test]
fn protocol_parsing_and_udp_policy_rendering_preserve_default_deny_and_443_note() {
    assert_eq!(
        parse_rule_protocol_and_target("", "docs.rs"),
        Ok((RuleProtocol::Tcp, "docs.rs".into()))
    );
    assert_eq!(
        parse_rule_protocol_and_target("udp", "stun.example.org"),
        Ok((RuleProtocol::Udp, "stun.example.org".into()))
    );
    assert_eq!(
        parse_rule_protocol_and_target("tcp", "udp:stun.example.org"),
        Ok((RuleProtocol::Udp, "stun.example.org".into()))
    );
    assert!(parse_rule_protocol_and_target("icmp", "docs.rs").is_err());

    let udp_policy = PolicyRow {
        id: "id-webrtc".into(),
        name: "webrtc".into(),
        revision: 2,
        digest: String::new(),
        rules: vec![
            RuleRow {
                target: "docs.rs".into(),
                ports: vec![443],
                protocol: RuleProtocol::Tcp,
            },
            RuleRow {
                target: "stun.example.org".into(),
                ports: vec![3478],
                protocol: RuleProtocol::Udp,
            },
        ],
        allow_public_udp: false,
        saved: "2m ago".into(),
        usage: usage(1, &["voice-agent"]),
    };
    let list_html = list_page(
        StoreState::Ready,
        PolicyList {
            policies: vec![udp_policy.clone()],
            hosted_policies_enforced: true,
            ..Default::default()
        },
        true,
    );
    assert!(list_html.contains("docs.rs (443) · udp:stun.example.org (3478)"));
    assert!(list_html.contains(r#"id="network-policy-protocol" name="protocol""#));
    assert!(list_html.contains("UDP (opt-in)"));

    let detail_page = PolicyPageView {
        policy: udp_policy,
        hosted_policies_enforced: true,
        csrf_token: "csrf".into(),
        message: "",
        error: String::new(),
        allow: AllowForm {
            protocol: "udp".into(),
            target: "turn.example.org".into(),
            ports: String::new(),
            error: "UDP rules require at least one explicit port (1 to 65535).".into(),
        },
        check_input: "udp:example.org:443".into(),
        check: Some(CheckAnswer {
            destination: "udp:example.org:443".into(),
            allowed: true,
            detail: "when the name answers public addresses".into(),
            within: String::new(),
        }),
        check_error: "",
        refusals: Vec::new(),
    };
    let detail_html = NetworkPolicyTemplate {
        view: &DashboardView::default(),
        organization: &organization(true),
        page: &detail_page,
        active_tab: "network-policies",
    }
    .render()
    .expect("render UDP policy detail");
    assert!(detail_html.contains("UDP port 3478"));
    assert!(detail_html.contains(r#"<option value="udp" selected>UDP (opt-in)</option>"#));
    assert!(detail_html.contains("UDP rules require at least one explicit port (1 to 65535)."));
    assert!(detail_html.contains("UDP port 443 to credential-intercepted hosts is always refused at runtime so HTTP/3 clients fall back to intercepted TCP HTTPS."));
}
