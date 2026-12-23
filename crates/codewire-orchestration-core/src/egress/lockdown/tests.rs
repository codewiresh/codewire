use serde_json::{Value, json};

use super::*;
use crate::sandbox::LABEL_TYPE;
use crate::sandbox::template::{SANDBOX_UID_LABEL, warm_member_daemon_bridge_name};

const ENVIRONMENT: &str = "0f8c2f6e-2c1e-4a8e-9c55-3b1f0f7d9a11";
const ANOTHER: &str = "9d2a4b7c-51f3-4e0a-8b66-2a7c1e5f3d08";
/// The guest's template hash, and another template's.
const HASH: &str = "2f9c41ab";
const ANOTHER_HASH: &str = "77d0e3c5";
const TEMPLATE_POLICY: &str = "warm-2000m-4096mi-20gi-r7-network-policy";
/// The Sandbox UID the guest's warm binding recorded, and another Sandbox's.
const SANDBOX_UID: &str = "51c208bf-0e29-452b-8d74-06d77da367a9";
const ANOTHER_SANDBOX_UID: &str = "c3a1e7d2-6f4b-4b9a-9e2d-7a5f0c1b8e44";

fn guest(labels: &[(&str, &str)]) -> MemberFacts {
    MemberFacts {
        name: Some("cw-guest".to_owned()),
        namespace: Some("dev-sandboxes".to_owned()),
        uid: Some("6bf8d155-e84c-4fc5-b479-b17022fe41dd".to_owned()),
        terminating: false,
        service_account: None,
        controllers: Vec::new(),
        labels: labels
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect(),
        annotations: Default::default(),
        has_spec: true,
        volumes: Vec::new(),
        containers: Vec::new(),
        init_containers: Vec::new(),
        image_ids: Vec::new(),
        ip: String::new(),
        ips: Vec::new(),
        phase: Some("Running".to_owned()),
        node_name: None,
        spec_json: serde_json::Value::Null,
    }
}

fn bound() -> MemberFacts {
    guest(&[
        (LABEL_ENV_ID, ENVIRONMENT),
        (LABEL_TYPE, "workspace"),
        (EGRESS_MODE_LABEL, EGRESS_MODE_BROKER),
        (TEMPLATE_REF_HASH_LABEL, HASH),
    ])
}

/// A policy shaped like the one orchestration renders for `ENVIRONMENT`.
fn rendered() -> NetworkPolicyFacts {
    NetworkPolicyFacts {
        spec: json!({
            "podSelector": {"matchLabels": {LABEL_ENV_ID: ENVIRONMENT, LABEL_TYPE: "workspace"}},
            "policyTypes": ["Ingress", "Egress"],
            "egress": [{
                "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
                "ports": [{"protocol": "UDP", "port": 53}],
            }],
        }),
    }
}

/// The controller's policy for the guest's template, shaped like the one
/// orchestration renders for a broker-mode template.
fn template() -> NetworkPolicyFacts {
    template_for(HASH)
}

fn template_for(hash: &str) -> NetworkPolicyFacts {
    NetworkPolicyFacts {
        spec: json!({
            "podSelector": {"matchLabels": {TEMPLATE_REF_HASH_LABEL: hash}},
            "policyTypes": ["Ingress", "Egress"],
            "egress": [{
                "to": [{"podSelector": {"matchLabels": {"app": "cw-egress"}}}],
                "ports": [{"protocol": "TCP", "port": 8089}],
            }],
        }),
    }
}

/// The controller's default for a template with no `networkPolicy`: every
/// public address. A template made before hosted egress has this.
fn wide_template() -> NetworkPolicyFacts {
    NetworkPolicyFacts {
        spec: json!({
            "podSelector": {"matchLabels": {TEMPLATE_REF_HASH_LABEL: HASH}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{"from": [{"podSelector": {"matchLabels": {"app": "sandbox-router"}}}]}],
            "egress": [{"to": [
                {"ipBlock": {"cidr": "0.0.0.0/0", "except": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]}},
                {"ipBlock": {"cidr": "::/0", "except": ["fc00::/7", "fe80::/10"]}},
            ]}],
        }),
    }
}

fn named(name: &str, facts: NetworkPolicyFacts) -> NamedNetworkPolicy {
    NamedNetworkPolicy {
        name: name.to_owned(),
        facts,
    }
}

fn own(facts: NetworkPolicyFacts) -> NamedNetworkPolicy {
    named(&policy_name(ENVIRONMENT), facts)
}

fn live(edit: impl FnOnce(&mut Value)) -> NetworkPolicyFacts {
    let mut policy = rendered();
    edit(&mut policy.spec);
    policy
}

fn check(guest: &MemberFacts, live: &[NamedNetworkPolicy]) -> Result<(), LockdownRefusal> {
    lockdown_applied(
        guest,
        ENVIRONMENT,
        Some(&rendered()),
        Some(&template()),
        Some(&bridge_for(SANDBOX_UID)),
        live,
    )
}

fn differs(policy: &str) -> Result<(), LockdownRefusal> {
    Err(LockdownRefusal::PolicyDiffers {
        policy: policy.to_owned(),
    })
}

#[test]
fn a_bound_broker_pod_under_exactly_the_rendered_policy_passes() {
    assert_eq!(
        policy_name(ENVIRONMENT),
        workspace_daemon_network_policy_name(ENVIRONMENT)
    );
    assert_eq!(check(&bound(), &[own(rendered())]), Ok(()));
    assert_eq!(
        check(
            &bound(),
            &[own(rendered()), named(TEMPLATE_POLICY, template())]
        ),
        Ok(())
    );
}

#[test]
fn a_bound_pod_is_checked_whatever_its_labels_say() {
    let stripped = guest(&[
        (LABEL_TYPE, "workspace"),
        (EGRESS_MODE_LABEL, EGRESS_MODE_BROKER),
    ]);
    let relabelled = guest(&[
        (LABEL_ENV_ID, ANOTHER),
        (LABEL_TYPE, "workspace"),
        (EGRESS_MODE_LABEL, EGRESS_MODE_BROKER),
    ]);
    for guest in [stripped, relabelled] {
        assert_eq!(
            check(&guest, &[own(rendered())]),
            Err(LockdownRefusal::NotLabelledForItsBinding)
        );
    }
    let not_broker = guest(&[(LABEL_ENV_ID, ENVIRONMENT), (LABEL_TYPE, "workspace")]);
    assert_eq!(
        check(&not_broker, &[own(rendered())]),
        Err(LockdownRefusal::NotBrokerMode)
    );
}

#[test]
fn any_difference_from_the_rendered_policy_fails_closed() {
    assert_eq!(check(&bound(), &[]), Err(LockdownRefusal::PolicyMissing));
    assert_eq!(
        check(&bound(), &[named(TEMPLATE_POLICY, template())]),
        Err(LockdownRefusal::PolicyMissing)
    );
    assert_eq!(
        lockdown_applied(&bound(), ENVIRONMENT, None, None, None, &[own(rendered())]),
        Err(LockdownRefusal::PolicyUnmanaged)
    );
    let allow_all = live(|spec| spec["egress"] = json!([{}]));
    let extra_rule = live(|spec| {
        spec["egress"]
            .as_array_mut()
            .unwrap()
            .push(json!({"to": [{"ipBlock": {"cidr": "10.0.0.0/8"}}]}));
    });
    let no_rules = live(|spec| {
        spec.as_object_mut().unwrap().remove("egress");
    });
    let ingress_only = live(|spec| spec["policyTypes"] = json!(["Ingress"]));
    let every_pod = live(|spec| spec["podSelector"] = json!({}));
    let another_environment =
        live(|spec| spec["podSelector"]["matchLabels"][LABEL_ENV_ID] = json!(ANOTHER));
    for different in [
        allow_all,
        extra_rule,
        no_rules,
        ingress_only,
        every_pod,
        another_environment,
    ] {
        assert_eq!(
            check(&bound(), &[own(different.clone())]),
            differs(&policy_name(ENVIRONMENT)),
            "{}",
            different.spec
        );
    }
}

#[test]
fn the_rendered_policy_must_select_the_pod() {
    let untyped = guest(&[
        (LABEL_ENV_ID, ENVIRONMENT),
        (EGRESS_MODE_LABEL, EGRESS_MODE_BROKER),
    ]);
    assert_eq!(
        check(&untyped, &[own(rendered())]),
        Err(LockdownRefusal::PolicyDoesNotSelect)
    );
    for unselective in [
        json!({"podSelector": {}}),
        json!({"podSelector": {"matchLabels": {}}}),
        json!({"podSelector": {
            "matchLabels": {LABEL_ENV_ID: ENVIRONMENT},
            "matchExpressions": [{"key": LABEL_TYPE, "operator": "Exists"}],
        }}),
    ] {
        let policy = NetworkPolicyFacts { spec: unselective };
        assert_eq!(
            lockdown_applied(
                &bound(),
                ENVIRONMENT,
                Some(&policy),
                None,
                None,
                &[own(policy.clone())]
            ),
            Err(LockdownRefusal::PolicyDoesNotSelect),
            "{}",
            policy.spec
        );
    }
}

#[test]
fn a_wide_template_policy_beside_an_exact_environment_policy_fails_closed() {
    // #4964: a template made before hosted egress keeps the controller's
    // default, which adds every public address to what the Pod may reach.
    assert_eq!(
        check(
            &bound(),
            &[own(rendered()), named(TEMPLATE_POLICY, wide_template())]
        ),
        differs(TEMPLATE_POLICY)
    );
    // The template's form under another name is not the controller's policy.
    assert_eq!(
        check(
            &bound(),
            &[own(rendered()), named("copied-policy", template())]
        ),
        differs("copied-policy")
    );
    // A Pod without a template hash has no template policy to accept.
    let unhashed = guest(&[
        (LABEL_ENV_ID, ENVIRONMENT),
        (LABEL_TYPE, "workspace"),
        (EGRESS_MODE_LABEL, EGRESS_MODE_BROKER),
    ]);
    let any_hash = NetworkPolicyFacts {
        spec: json!({
            "podSelector": {},
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
        }),
    };
    assert_eq!(
        lockdown_applied(
            &unhashed,
            ENVIRONMENT,
            Some(&rendered()),
            None,
            None,
            &[own(rendered()), named(TEMPLATE_POLICY, any_hash)]
        ),
        differs(TEMPLATE_POLICY)
    );
}

#[test]
fn another_templates_policy_does_not_select_the_pod() {
    assert_eq!(
        check(
            &bound(),
            &[
                own(rendered()),
                named("warm-other-network-policy", template_for(ANOTHER_HASH))
            ]
        ),
        Ok(())
    );
}

#[test]
fn any_other_policy_with_a_rule_that_selects_the_pod_fails_closed() {
    let wide = |selector: Value| NetworkPolicyFacts {
        spec: json!({
            "podSelector": selector,
            "policyTypes": ["Egress"],
            "egress": [{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}],
        }),
    };
    for selector in [
        json!({}),
        json!({"matchLabels": {LABEL_TYPE: "workspace"}}),
        json!({"matchExpressions": [{"key": LABEL_TYPE, "operator": "In", "values": ["workspace", "other"]}]}),
        json!({"matchExpressions": [{"key": LABEL_TYPE, "operator": "NotIn", "values": ["other"]}]}),
        json!({"matchExpressions": [{"key": "absent", "operator": "DoesNotExist"}]}),
        json!({"matchExpressions": [{"key": LABEL_ENV_ID, "operator": "Exists"}]}),
        // One this cannot read counts as selecting.
        json!({"matchExpressions": [{"key": LABEL_TYPE, "operator": "Gt", "values": ["1"]}]}),
    ] {
        assert_eq!(
            check(
                &bound(),
                &[own(rendered()), named("extra", wide(selector.clone()))]
            ),
            differs("extra"),
            "{selector}"
        );
    }
    // A selector the Pod does not match is someone else's policy.
    for selector in [
        json!({"matchLabels": {LABEL_TYPE: "other"}}),
        json!({"matchExpressions": [{"key": LABEL_TYPE, "operator": "In", "values": ["other"]}]}),
        json!({"matchExpressions": [{"key": LABEL_TYPE, "operator": "NotIn", "values": ["workspace"]}]}),
        json!({"matchExpressions": [{"key": "absent", "operator": "Exists"}]}),
        json!({"matchExpressions": [{"key": LABEL_TYPE, "operator": "DoesNotExist"}]}),
    ] {
        assert_eq!(
            check(
                &bound(),
                &[own(rendered()), named("elsewhere", wide(selector.clone()))]
            ),
            Ok(()),
            "{selector}"
        );
    }
}

#[test]
fn a_policy_with_no_rules_allows_nothing_and_passes() {
    // cw-security on #4964: zero rules in both directions, whatever the types.
    for allow_free in [
        json!({"podSelector": {}, "policyTypes": ["Ingress", "Egress"]}),
        json!({"podSelector": {}, "policyTypes": ["Egress"], "egress": []}),
        json!({"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [], "egress": []}),
    ] {
        assert_eq!(
            check(
                &bound(),
                &[
                    own(rendered()),
                    named(
                        "default-deny",
                        NetworkPolicyFacts {
                            spec: allow_free.clone()
                        }
                    )
                ]
            ),
            Ok(()),
            "{allow_free}"
        );
    }
    // One empty rule allows everything in its direction.
    for allow_all in [
        json!({"podSelector": {}, "policyTypes": ["Ingress"], "ingress": [{}]}),
        json!({"podSelector": {}, "policyTypes": ["Egress"], "egress": [{}]}),
    ] {
        assert_eq!(
            check(
                &bound(),
                &[
                    own(rendered()),
                    named(
                        "allow-all",
                        NetworkPolicyFacts {
                            spec: allow_all.clone()
                        }
                    )
                ]
            ),
            differs("allow-all"),
            "{allow_all}"
        );
    }
}

/// The adopted warm member's bridge (#2434), shaped like the one orchestration
/// renders for `ENVIRONMENT`'s member `uid`: ingress only, by Sandbox UID.
fn bridge_for(uid: &str) -> NetworkPolicyFacts {
    NetworkPolicyFacts {
        spec: json!({
            "podSelector": {"matchLabels": {SANDBOX_UID_LABEL: uid, LABEL_TYPE: "workspace"}},
            "policyTypes": ["Ingress"],
            "ingress": [{
                "from": [{
                    "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "dev"}},
                    "podSelector": {"matchLabels": {"app.kubernetes.io/component": "orchestration"}},
                }],
                "ports": [{"protocol": "TCP", "port": 7777}],
            }],
        }),
    }
}

fn claimed() -> MemberFacts {
    guest(&[
        (LABEL_ENV_ID, ENVIRONMENT),
        (LABEL_TYPE, "workspace"),
        (EGRESS_MODE_LABEL, EGRESS_MODE_BROKER),
        (TEMPLATE_REF_HASH_LABEL, HASH),
        (SANDBOX_UID_LABEL, SANDBOX_UID),
    ])
}

#[test]
fn a_claimed_warm_member_under_its_rendered_bridge_passes() {
    // Dev, 2026-11-21 (#4000): a pooled create's member carried its own
    // policy, its template's and its bridge, each as orchestration rendered
    // it, and was refused `policy_differs` on the bridge.
    assert_eq!(
        check(
            &claimed(),
            &[
                own(rendered()),
                named(TEMPLATE_POLICY, template()),
                named(
                    &warm_member_daemon_bridge_name(ENVIRONMENT),
                    bridge_for(SANDBOX_UID)
                ),
            ]
        ),
        Ok(())
    );
}

#[test]
fn a_bridge_that_is_not_exactly_the_rendered_one_fails_closed() {
    let name = warm_member_daemon_bridge_name(ENVIRONMENT);
    let bridge = |edit: fn(&mut Value)| {
        let mut policy = bridge_for(SANDBOX_UID);
        edit(&mut policy.spec);
        policy
    };
    for (live_name, live_policy) in [
        // One rule added to it.
        (
            name.clone(),
            bridge(|spec| {
                spec["ingress"]
                    .as_array_mut()
                    .unwrap()
                    .push(json!({"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}));
            }),
        ),
        // A render from other settings: an older revision's.
        (
            name.clone(),
            bridge(|spec| spec["ingress"][0]["ports"][0]["port"] = json!(7778)),
        ),
        // The same name, with egress added.
        (
            name.clone(),
            bridge(|spec| {
                spec["policyTypes"] = json!(["Ingress", "Egress"]);
                spec["egress"] = json!([{"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}]);
            }),
        ),
        // Another environment's bridge, selecting this member.
        (
            warm_member_daemon_bridge_name(ANOTHER),
            bridge_for(SANDBOX_UID),
        ),
        // The rendered content under another name.
        ("copied-bridge".to_owned(), bridge_for(SANDBOX_UID)),
    ] {
        assert_eq!(
            check(
                &claimed(),
                &[own(rendered()), named(&live_name, live_policy.clone())]
            ),
            differs(&live_name),
            "{live_name}: {}",
            live_policy.spec
        );
    }
    // With no rendered bridge (a binding that recorded no Sandbox UID), a
    // live one is not accepted either.
    assert_eq!(
        lockdown_applied(
            &claimed(),
            ENVIRONMENT,
            Some(&rendered()),
            Some(&template()),
            None,
            &[own(rendered()), named(&name, bridge_for(SANDBOX_UID))]
        ),
        differs(&name)
    );
}

#[test]
fn a_bridge_for_another_sandbox_does_not_select_the_member() {
    // Rendered for the binding's Sandbox, a bridge naming another Sandbox's
    // UID selects another Pod, so it neither passes nor fails this one.
    assert_eq!(
        check(
            &claimed(),
            &[
                own(rendered()),
                named(
                    &warm_member_daemon_bridge_name(ENVIRONMENT),
                    bridge_for(ANOTHER_SANDBOX_UID)
                ),
            ]
        ),
        Ok(())
    );
}

#[test]
fn direct_warm_pool_network_policy_is_accepted_only_when_exact_spec_matches() {
    let mut direct_guest = bound();
    direct_guest.labels.insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.into(),
        "cw-pool-500m-1024mi-5gi-6b714524".into(),
    );
    let direct_policy = NetworkPolicyFacts {
        spec: json!({
            "podSelector": {
                "matchExpressions": [{
                    "key": crate::sandbox::DIRECT_WARM_POOL_LABEL,
                    "operator": "Exists"
                }]
            },
            "policyTypes": ["Ingress", "Egress"],
            "egress": [{
                "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "codewire"}}}]
            }]
        }),
    };
    let tampered_direct_policy = NetworkPolicyFacts {
        spec: json!({
            "podSelector": {
                "matchExpressions": [{
                    "key": crate::sandbox::DIRECT_WARM_POOL_LABEL,
                    "operator": "Exists"
                }]
            },
            "policyTypes": ["Ingress", "Egress"],
            "egress": [{}]
        }),
    };
    let name = crate::sandbox::DIRECT_WARM_POOL_NETWORK_POLICY;

    // Exact rendered spec passes lockdown.
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &LockdownExpected {
                own: Some(&rendered()),
                template: None,
                warm_bridge: None,
                direct_pool: Some(&direct_policy),
                direct_claimed: None,
                live_migration: None,
            },
            &[own(rendered()), named(name, direct_policy.clone())],
        ),
        Ok(())
    );

    // Widened/tampered cw-direct-warm-pool fails closed with PolicyDiffers.
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &LockdownExpected {
                own: Some(&rendered()),
                template: None,
                warm_bridge: None,
                direct_pool: Some(&direct_policy),
                direct_claimed: None,
                live_migration: None,
            },
            &[own(rendered()), named(name, tampered_direct_policy)],
        ),
        differs(name)
    );

    // When direct_pool is not expected (e.g. non-direct Pod), cw-direct-warm-pool fails closed.
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &LockdownExpected {
                own: Some(&rendered()),
                template: None,
                warm_bridge: None,
                direct_pool: None,
                direct_claimed: None,
                live_migration: None,
            },
            &[own(rendered()), named(name, direct_policy)],
        ),
        differs(name)
    );
}

fn broker_template_opts(profile: &str) -> crate::sandbox::template::TemplateOpts {
    use crate::sandbox::template::{GatewayPeer, HostedEgressTemplate, TemplateOpts};

    TemplateOpts {
        server_namespace: "dev".into(),
        runtime_profile: profile.into(),
        direct_udp_lb_enabled: true,
        direct_udp_lb_ip: "203.0.113.10".into(),
        hosted_egress: Some(HostedEgressTemplate {
            stream_addr: "10.0.0.1:8089".into(),
            binding_addr: "10.0.0.2:8087".into(),
            fence_revision: "rev-1".into(),
            gateway: GatewayPeer {
                namespace: "envoy-gateway-system".into(),
                gateway_name: "codewire-sandbox".into(),
                gateway_namespace: "gateway-codewire".into(),
                port: 10443,
            },
            derp_tls_port: 8443,
            gateway_addr: "10.0.0.3:443".into(),
            derp_addr: "derp.example=10.0.0.5:8443".into(),
            cluster_dns_ip: "10.96.0.10".into(),
            udp_relay_peers: Vec::new(),
            oci_mirror_addr: None,
        }),
        ..Default::default()
    }
}

#[test]
fn direct_warm_claimed_policy_renders_and_isolates_unclaimed_pods() {
    use crate::sandbox::template::{
        RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_STANDARD,
        render_direct_warm_claimed_network_policy,
    };

    let mut standard_opts = broker_template_opts(RUNTIME_PROFILE_STANDARD);
    standard_opts.environment_id = ENVIRONMENT.into();
    let claimed_facts = NetworkPolicyFacts {
        spec: render_direct_warm_claimed_network_policy(&standard_opts)["spec"].clone(),
    };

    // Standard broker claimed policy includes orchestration ingress + world UDP 31000.
    let ingress_rules = claimed_facts.spec["ingress"].as_array().unwrap();
    assert_eq!(ingress_rules.len(), 2);
    assert_eq!(ingress_rules[1]["ports"][0]["protocol"], "UDP");
    assert_eq!(ingress_rules[1]["ports"][0]["port"], 31000);

    // Commodity broker claimed policy omits world UDP 31000 ingress (#5002, #6836).
    let commodity_claimed =
        render_direct_warm_claimed_network_policy(&broker_template_opts(RUNTIME_PROFILE_COMMODITY));
    assert_eq!(
        commodity_claimed["spec"]["ingress"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    // Selector isolation: unclaimed direct warm Pod (no codewire.sh/claimed=true) is NOT selected.
    let unclaimed_direct = guest(&[
        (LABEL_TYPE, "workspace"),
        (EGRESS_MODE_LABEL, EGRESS_MODE_BROKER),
        (
            crate::sandbox::DIRECT_WARM_POOL_LABEL,
            "cw-pool-500m-1024mi-5gi-6b714524",
        ),
    ]);
    assert!(
        !may_select(&claimed_facts, &unclaimed_direct),
        "unclaimed warm Pod must not be selected by cw-direct-warm-claimed"
    );
    assert!(
        !selects_direct_claimed(&claimed_facts, &unclaimed_direct),
        "unclaimed warm Pod must not satisfy selects_direct_claimed"
    );

    let mut direct_guest = bound();
    direct_guest.labels.insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.into(),
        "cw-pool-500m-1024mi-5gi-6b714524".into(),
    );
    direct_guest
        .labels
        .insert(crate::sandbox::LABEL_CLAIMED.into(), "true".into());
    assert!(may_select(&claimed_facts, &direct_guest));
    assert!(selects_direct_claimed(&claimed_facts, &direct_guest));
}

#[test]
fn direct_warm_claimed_policy_satisfies_lockdown_only_for_exact_direct_pods() {
    use crate::sandbox::template::{
        RUNTIME_PROFILE_STANDARD, render_direct_warm_claimed_network_policy,
        render_direct_warm_pool_network_policy,
    };

    let mut standard_opts = broker_template_opts(RUNTIME_PROFILE_STANDARD);
    standard_opts.environment_id = ENVIRONMENT.into();
    let claimed_facts = NetworkPolicyFacts {
        spec: render_direct_warm_claimed_network_policy(&standard_opts)["spec"].clone(),
    };
    let pool_facts = NetworkPolicyFacts {
        spec: render_direct_warm_pool_network_policy(&standard_opts)["spec"].clone(),
    };

    let mut direct_guest = bound();
    direct_guest.labels.insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.into(),
        "cw-pool-500m-1024mi-5gi-6b714524".into(),
    );
    direct_guest
        .labels
        .insert(crate::sandbox::LABEL_CLAIMED.into(), "true".into());

    let pool_name = crate::sandbox::DIRECT_WARM_POOL_NETWORK_POLICY;
    let claimed_name = crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY;
    let expected_direct = LockdownExpected {
        own: Some(&rendered()),
        template: None,
        warm_bridge: None,
        direct_pool: Some(&pool_facts),
        direct_claimed: Some(&claimed_facts),
        live_migration: None,
    };

    // Exact cw-direct-warm-claimed satisfies lockdown without cw-daemon-net-<env>.
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &expected_direct,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, claimed_facts.clone()),
            ],
        ),
        Ok(())
    );

    // Rolling-upgrade compatibility: both cw-daemon-net-<env> and exact cw-direct-warm-claimed pass.
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &expected_direct,
            &[
                own(rendered()),
                named(pool_name, pool_facts.clone()),
                named(claimed_name, claimed_facts.clone()),
            ],
        ),
        Ok(())
    );

    // Drifted/tampered cw-direct-warm-claimed fails closed (with or without cw-daemon-net-<env>).
    let mut tampered_claimed = claimed_facts.clone();
    tampered_claimed.spec["egress"] = json!([{}]);
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &expected_direct,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, tampered_claimed.clone()),
            ],
        ),
        differs(claimed_name)
    );
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &expected_direct,
            &[
                own(rendered()),
                named(pool_name, pool_facts.clone()),
                named(claimed_name, tampered_claimed),
            ],
        ),
        differs(claimed_name)
    );

    // Extra/unknown policy selecting the direct Pod still fails closed alongside cw-direct-warm-claimed.
    let extra = NetworkPolicyFacts {
        spec: json!({
            "podSelector": {},
            "policyTypes": ["Egress"],
            "egress": [{}],
        }),
    };
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &expected_direct,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, claimed_facts.clone()),
                named("allow-all", extra),
            ],
        ),
        differs("allow-all")
    );

    // Non-direct Pod MUST still require its exact per-env cw-daemon-net-<env>.
    let non_direct = bound();
    assert_eq!(
        lockdown_applied_with_policies(
            &non_direct,
            ENVIRONMENT,
            &expected_direct,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, claimed_facts.clone()),
            ],
        ),
        Err(LockdownRefusal::PolicyMissing)
    );

    // Pod owned by a Sandbox controller is never treated as a direct-warm Pod.
    let mut controlled = direct_guest.clone();
    controlled.controllers.push(crate::runtime::ControllerFact {
        api_version: "agents.x-k8s.io/v1beta1".into(),
        kind: "Sandbox".into(),
        name: "sbx-1".into(),
        uid: SANDBOX_UID.into(),
    });
    assert_eq!(
        lockdown_applied_with_policies(
            &controlled,
            ENVIRONMENT,
            &expected_direct,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, claimed_facts.clone()),
            ],
        ),
        Err(LockdownRefusal::PolicyMissing)
    );
}

#[test]
fn gvisor_direct_pod_excluded_from_standard_claimed_policy_passes_lockdown() {
    use crate::sandbox::template::{
        RUNTIME_PROFILE_GVISOR, RUNTIME_PROFILE_STANDARD,
        render_direct_warm_claimed_network_policy, render_direct_warm_pool_network_policy,
        render_workspace_daemon_network_policy,
    };

    let mut standard_opts = broker_template_opts(RUNTIME_PROFILE_STANDARD);
    standard_opts.environment_id = ENVIRONMENT.into();
    standard_opts.direct_udp_lb_enabled = true;
    standard_opts.direct_udp_lb_ip = "203.0.113.10".to_owned();
    standard_opts.direct_udp_lb_port = 31000;

    let mut gvisor_opts = broker_template_opts(RUNTIME_PROFILE_GVISOR);
    gvisor_opts.environment_id = ENVIRONMENT.into();
    gvisor_opts.direct_udp_lb_enabled = true;
    gvisor_opts.direct_udp_lb_ip = "203.0.113.10".to_owned();
    gvisor_opts.direct_udp_lb_port = 31000;

    let facts_of = |policy: serde_json::Value| NetworkPolicyFacts {
        spec: policy["spec"].clone(),
    };
    let pool_facts = facts_of(render_direct_warm_pool_network_policy(&gvisor_opts));
    let standard_claimed_facts =
        facts_of(render_direct_warm_claimed_network_policy(&standard_opts));
    let gvisor_own_facts = facts_of(render_workspace_daemon_network_policy(
        "dev-sandboxes",
        &gvisor_opts,
    ));
    let gvisor_claimed_expected = facts_of(render_direct_warm_claimed_network_policy(&gvisor_opts));

    let pool_name = crate::sandbox::DIRECT_WARM_POOL_NETWORK_POLICY;
    let claimed_name = crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY;

    let mut gvisor_guest = bound();
    gvisor_guest.labels.insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.to_owned(),
        "cw-pool-2000m-8192mi-120gi-abcdef01".to_owned(),
    );
    gvisor_guest
        .labels
        .insert(crate::sandbox::LABEL_CLAIMED.to_owned(), "true".to_owned());
    gvisor_guest.labels.insert(
        crate::sandbox::RUNTIME_PROFILE_LABEL.to_owned(),
        RUNTIME_PROFILE_GVISOR.to_owned(),
    );

    let gvisor_expected = LockdownExpected {
        own: Some(&gvisor_own_facts),
        template: None,
        warm_bridge: None,
        direct_pool: Some(&pool_facts),
        direct_claimed: Some(&gvisor_claimed_expected),
        live_migration: None,
    };

    // With NotIn: ["gvisor"] on cw-direct-warm-claimed, the standard claimed
    // policy (carrying world UDP 31000 ingress) does not select gVisor Pods, so
    // per-env cw-daemon-net-<env> satisfies lockdown cleanly.
    assert_eq!(
        lockdown_applied_with_policies(
            &gvisor_guest,
            ENVIRONMENT,
            &gvisor_expected,
            &[
                own(gvisor_own_facts.clone()),
                named(pool_name, pool_facts.clone()),
                named(claimed_name, standard_claimed_facts.clone()),
            ],
        ),
        Ok(())
    );

    // Without NotIn: ["gvisor"] (legacy cluster policy), cw-direct-warm-claimed
    // still selects gVisor Pods and MUST fail closed so gVisor never gets world
    // UDP 31000 ingress.
    let mut legacy_standard_claimed = standard_claimed_facts.clone();
    legacy_standard_claimed.spec["podSelector"]["matchExpressions"]
        .as_array_mut()
        .unwrap()
        .retain(|req| {
            req.get("key").and_then(serde_json::Value::as_str)
                != Some(crate::sandbox::RUNTIME_PROFILE_LABEL)
        });
    assert_eq!(
        lockdown_applied_with_policies(
            &gvisor_guest,
            ENVIRONMENT,
            &gvisor_expected,
            &[
                own(gvisor_own_facts.clone()),
                named(pool_name, pool_facts.clone()),
                named(claimed_name, legacy_standard_claimed.clone()),
            ],
        ),
        differs(claimed_name)
    );

    // Standard direct Pods accept both the legacy selector (during rolling
    // upgrade) and the new NotIn: ["gvisor"] selector without disruption.
    let mut standard_guest = bound();
    standard_guest.labels.insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.to_owned(),
        "cw-pool-2000m-8192mi-120gi-abcdef01".to_owned(),
    );
    standard_guest
        .labels
        .insert(crate::sandbox::LABEL_CLAIMED.to_owned(), "true".to_owned());
    let standard_own_facts = facts_of(render_workspace_daemon_network_policy(
        "dev-sandboxes",
        &standard_opts,
    ));
    let standard_expected = LockdownExpected {
        own: Some(&standard_own_facts),
        template: None,
        warm_bridge: None,
        direct_pool: Some(&pool_facts),
        direct_claimed: Some(&standard_claimed_facts),
        live_migration: None,
    };
    assert_eq!(
        lockdown_applied_with_policies(
            &standard_guest,
            ENVIRONMENT,
            &standard_expected,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, legacy_standard_claimed),
            ],
        ),
        Ok(())
    );
    assert_eq!(
        lockdown_applied_with_policies(
            &standard_guest,
            ENVIRONMENT,
            &standard_expected,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, standard_claimed_facts.clone()),
            ],
        ),
        Ok(())
    );
}

#[test]
fn rolling_upgrade_tolerates_exact_legacy_world_peers_on_udp_31000_only() {
    use crate::sandbox::template::{
        RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_STANDARD, legacy_world_peers,
        render_direct_warm_claimed_network_policy, render_direct_warm_pool_network_policy,
        render_warm_member_bridge, render_workspace_daemon_network_policy,
    };

    let mut standard_opts = broker_template_opts(RUNTIME_PROFILE_STANDARD);
    standard_opts.environment_id = ENVIRONMENT.into();
    let expected_own = NetworkPolicyFacts {
        spec: render_workspace_daemon_network_policy("dev-sandboxes", &standard_opts)["spec"]
            .clone(),
    };
    let expected_claimed = NetworkPolicyFacts {
        spec: render_direct_warm_claimed_network_policy(&standard_opts)["spec"].clone(),
    };
    let expected_pool = NetworkPolicyFacts {
        spec: render_direct_warm_pool_network_policy(&standard_opts)["spec"].clone(),
    };
    let expected_bridge = NetworkPolicyFacts {
        spec:
            render_warm_member_bridge("dev-sandboxes", &standard_opts, SANDBOX_UID).unwrap()["spec"]
                .clone(),
    };

    let mut legacy_claimed = expected_claimed.clone();
    legacy_claimed.spec["ingress"][1]["from"] = legacy_world_peers();
    let mut legacy_own = expected_own.clone();
    legacy_own.spec["ingress"][1]["from"] = legacy_world_peers();
    let mut legacy_bridge = expected_bridge.clone();
    legacy_bridge.spec["ingress"][1]["from"] = legacy_world_peers();

    let mut direct_guest = bound();
    direct_guest.labels.insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.into(),
        "cw-pool-500m-1024mi-5gi-6b714524".into(),
    );
    direct_guest
        .labels
        .insert(crate::sandbox::LABEL_CLAIMED.into(), "true".into());

    let pool_name = crate::sandbox::DIRECT_WARM_POOL_NETWORK_POLICY;
    let claimed_name = crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY;
    let expected_direct = LockdownExpected {
        own: Some(&expected_own),
        template: None,
        warm_bridge: Some(&expected_bridge),
        direct_pool: Some(&expected_pool),
        direct_claimed: Some(&expected_claimed),
        live_migration: None,
    };

    // Legacy cw-direct-warm-claimed (exact pre-#3319 world_peers on UDP 31000) passes during rollout.
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &expected_direct,
            &[
                named(pool_name, expected_pool.clone()),
                named(claimed_name, legacy_claimed.clone()),
            ],
        ),
        Ok(())
    );
    // Exact new cw-daemon-net-<env> alongside legacy cw-direct-warm-claimed also passes.
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &expected_direct,
            &[
                own(expected_own.clone()),
                named(pool_name, expected_pool.clone()),
                named(claimed_name, legacy_claimed.clone()),
            ],
        ),
        Ok(())
    );
    // Legacy cw-daemon-net-<env> and legacy warm-member bridge pass during rollout.
    let mut bridged_guest = bound();
    bridged_guest
        .labels
        .insert(SANDBOX_UID_LABEL.into(), SANDBOX_UID.into());
    assert_eq!(
        lockdown_applied_with_policies(
            &bridged_guest,
            ENVIRONMENT,
            &LockdownExpected {
                own: Some(&expected_own),
                template: None,
                warm_bridge: Some(&expected_bridge),
                direct_pool: None,
                direct_claimed: None,
                live_migration: None,
            },
            &[
                own(legacy_own),
                named(&warm_member_daemon_bridge_name(ENVIRONMENT), legacy_bridge),
            ],
        ),
        Ok(())
    );

    // Tampered except list (e.g. dropping 10.0.0.0/8) MUST fail closed.
    let mut dropped_private = legacy_claimed.clone();
    dropped_private.spec["ingress"][1]["from"][0]["ipBlock"]["except"] = json!([
        "100.64.0.0/10",
        "127.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16"
    ]);
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &expected_direct,
            &[
                named(pool_name, expected_pool.clone()),
                named(claimed_name, dropped_private),
            ],
        ),
        differs(claimed_name)
    );

    // Legacy world_peers on any other port MUST fail closed.
    let mut wrong_port = legacy_claimed.clone();
    wrong_port.spec["ingress"][1]["ports"] = json!([{"protocol": "UDP", "port": 31001}]);
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &expected_direct,
            &[
                named(pool_name, expected_pool.clone()),
                named(claimed_name, wrong_port),
            ],
        ),
        differs(claimed_name)
    );

    // Non-standard (commodity) policy expects no UDP 31000 world ingress, so legacy world_peers is refused.
    let commodity_opts = broker_template_opts(RUNTIME_PROFILE_COMMODITY);
    let expected_commodity_claimed = NetworkPolicyFacts {
        spec: render_direct_warm_claimed_network_policy(&commodity_opts)["spec"].clone(),
    };
    assert_eq!(
        lockdown_applied_with_policies(
            &direct_guest,
            ENVIRONMENT,
            &LockdownExpected {
                own: Some(&expected_own),
                template: None,
                warm_bridge: None,
                direct_pool: Some(&expected_pool),
                direct_claimed: Some(&expected_commodity_claimed),
                live_migration: None,
            },
            &[
                named(pool_name, expected_pool.clone()),
                named(claimed_name, legacy_claimed),
            ],
        ),
        differs(claimed_name)
    );
}

#[test]
fn live_migration_network_policy_passes_only_with_exact_spec_on_standard_direct_pods() {
    use crate::sandbox::template::{
        RUNTIME_PROFILE_GVISOR, RUNTIME_PROFILE_STANDARD,
        render_direct_warm_claimed_network_policy, render_direct_warm_pool_network_policy,
        render_live_migration_network_policy, render_workspace_daemon_network_policy,
    };

    let standard_opts = broker_template_opts(RUNTIME_PROFILE_STANDARD);
    let mut gvisor_opts = broker_template_opts(RUNTIME_PROFILE_GVISOR);
    gvisor_opts.environment_id = ENVIRONMENT.into();
    let pool_facts = NetworkPolicyFacts {
        spec: render_direct_warm_pool_network_policy(&standard_opts)["spec"].clone(),
    };
    let claimed_facts = NetworkPolicyFacts {
        spec: render_direct_warm_claimed_network_policy(&standard_opts)["spec"].clone(),
    };
    let live_migration_facts = NetworkPolicyFacts {
        spec: render_live_migration_network_policy()["spec"].clone(),
    };
    let pool_name = crate::sandbox::DIRECT_WARM_POOL_NETWORK_POLICY;
    let claimed_name = crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY;
    let migration_name = crate::sandbox::LIVE_MIGRATION_NETWORK_POLICY;

    let mut standard_guest = bound();
    standard_guest.labels.insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.into(),
        "cw-pool-2000m-8192mi-120gi-08cb46e0".into(),
    );
    standard_guest
        .labels
        .insert(crate::sandbox::LABEL_CLAIMED.into(), "true".into());
    let expected_standard = LockdownExpected {
        own: Some(&rendered()),
        template: None,
        warm_bridge: None,
        direct_pool: Some(&pool_facts),
        direct_claimed: Some(&claimed_facts),
        live_migration: Some(&live_migration_facts),
    };

    // Exact cw-live-migration passes alongside cw-direct-warm-pool and cw-direct-warm-claimed.
    assert_eq!(
        lockdown_applied_with_policies(
            &standard_guest,
            ENVIRONMENT,
            &expected_standard,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, claimed_facts.clone()),
                named(migration_name, live_migration_facts.clone()),
            ],
        ),
        Ok(())
    );

    // Widened/tampered cw-live-migration (e.g. extra port or dropped migration-target gate) fails closed.
    let mut wrong_port = live_migration_facts.clone();
    wrong_port.spec["egress"][0]["ports"] = json!([{"protocol": "TCP", "port": 7787}]);
    assert_eq!(
        lockdown_applied_with_policies(
            &standard_guest,
            ENVIRONMENT,
            &expected_standard,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, claimed_facts.clone()),
                named(migration_name, wrong_port),
            ],
        ),
        differs(migration_name)
    );

    let mut dropped_target_gate = live_migration_facts.clone();
    dropped_target_gate.spec["egress"][0]["to"][0]["podSelector"]["matchExpressions"]
        .as_array_mut()
        .unwrap()
        .retain(|req| {
            req.get("key").and_then(serde_json::Value::as_str)
                != Some(crate::sandbox::MIGRATION_TARGET_LABEL)
        });
    assert_eq!(
        lockdown_applied_with_policies(
            &standard_guest,
            ENVIRONMENT,
            &expected_standard,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, claimed_facts.clone()),
                named(migration_name, dropped_target_gate),
            ],
        ),
        differs(migration_name)
    );

    // gVisor Pods are excluded by cw-live-migration's NotIn:["gvisor"] selector,
    // so exact cw-live-migration passes when live_migration is None, while a
    // tampered policy that drops NotIn:["gvisor"] fails closed.
    let gvisor_own = NetworkPolicyFacts {
        spec: render_workspace_daemon_network_policy("dev-sandboxes", &gvisor_opts)["spec"].clone(),
    };
    let gvisor_claimed = NetworkPolicyFacts {
        spec: render_direct_warm_claimed_network_policy(&gvisor_opts)["spec"].clone(),
    };
    let mut gvisor_guest = standard_guest.clone();
    gvisor_guest.labels.insert(
        crate::sandbox::RUNTIME_PROFILE_LABEL.into(),
        RUNTIME_PROFILE_GVISOR.into(),
    );
    let expected_gvisor = LockdownExpected {
        own: Some(&gvisor_own),
        template: None,
        warm_bridge: None,
        direct_pool: Some(&pool_facts),
        direct_claimed: Some(&gvisor_claimed),
        live_migration: None,
    };
    assert_eq!(
        lockdown_applied_with_policies(
            &gvisor_guest,
            ENVIRONMENT,
            &expected_gvisor,
            &[
                own(gvisor_own.clone()),
                named(pool_name, pool_facts.clone()),
                named(claimed_name, claimed_facts.clone()),
                named(migration_name, live_migration_facts.clone()),
            ],
        ),
        Ok(())
    );

    let mut gvisor_selecting_migration = live_migration_facts.clone();
    gvisor_selecting_migration.spec["podSelector"]["matchExpressions"]
        .as_array_mut()
        .unwrap()
        .retain(|req| {
            req.get("key").and_then(serde_json::Value::as_str)
                != Some(crate::sandbox::RUNTIME_PROFILE_LABEL)
        });
    assert_eq!(
        lockdown_applied_with_policies(
            &gvisor_guest,
            ENVIRONMENT,
            &expected_gvisor,
            &[
                own(gvisor_own.clone()),
                named(pool_name, pool_facts.clone()),
                named(claimed_name, claimed_facts),
                named(migration_name, gvisor_selecting_migration),
            ],
        ),
        differs(migration_name)
    );

    // Rendered cw-live-migration spec must stay in sync with the checked-in K8s manifest.
    let manifest = include_str!(
        "../../../../../deployments/k8s/orchestration/live-migration-network-policy.yaml"
    );
    let expected_manifest_tail = "\
metadata:
  name: cw-live-migration
  namespace: prod
  labels:
    app.kubernetes.io/component: orchestration
spec:
  podSelector:
    matchExpressions:
      - key: codewire.sh/direct-warm-pool
        operator: Exists
      - key: codewire.sh/claimed
        operator: In
        values:
          - \"true\"
      - key: codewire.sh/type
        operator: In
        values:
          - workspace
      - key: codewire.sh/runtime-profile
        operator: NotIn
        values:
          - gvisor
      - key: codewire.sh/isolation-tier
        operator: DoesNotExist
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchExpressions:
              - key: codewire.sh/direct-warm-pool
                operator: Exists
              - key: codewire.sh/claimed
                operator: In
                values:
                  - \"true\"
              - key: codewire.sh/type
                operator: In
                values:
                  - workspace
              - key: codewire.sh/runtime-profile
                operator: NotIn
                values:
                  - gvisor
              - key: codewire.sh/isolation-tier
                operator: DoesNotExist
      ports:
        - protocol: TCP
          port: 7786
  egress:
    - to:
        - podSelector:
            matchExpressions:
              - key: codewire.sh/direct-warm-pool
                operator: Exists
              - key: codewire.sh/claimed
                operator: In
                values:
                  - \"true\"
              - key: codewire.sh/type
                operator: In
                values:
                  - workspace
              - key: codewire.sh/migration-target
                operator: In
                values:
                  - \"true\"
              - key: codewire.sh/runtime-profile
                operator: NotIn
                values:
                  - gvisor
              - key: codewire.sh/isolation-tier
                operator: DoesNotExist
      ports:
        - protocol: TCP
          port: 7786
";
    assert!(
        manifest.ends_with(expected_manifest_tail),
        "live-migration-network-policy.yaml drifted from render_live_migration_network_policy()"
    );
}

#[test]
fn confidential_lockdown_accepts_7777_only_and_refuses_ssh_or_preview_ingress() {
    use crate::sandbox::template::{
        RUNTIME_PROFILE_CONFIDENTIAL, render_workspace_daemon_network_policy,
    };

    let mut conf_opts = broker_template_opts(RUNTIME_PROFILE_CONFIDENTIAL);
    conf_opts.environment_id = ENVIRONMENT.into();
    let rendered = NetworkPolicyFacts {
        spec: render_workspace_daemon_network_policy("dev-sandboxes", &conf_opts)["spec"].clone(),
    };
    let expected = LockdownExpected {
        own: Some(&rendered),
        template: None,
        warm_bridge: None,
        direct_pool: None,
        direct_claimed: None,
        live_migration: None,
    };
    let guest = bound();
    assert_eq!(
        lockdown_applied_with_policies(&guest, ENVIRONMENT, &expected, &[own(rendered.clone())]),
        Ok(())
    );

    // A live policy that still opens TCP 2222 or 1-65535 must be refused.
    let mut widened = rendered.clone();
    widened.spec["ingress"][0]["ports"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "protocol": "TCP", "port": 2222 }));
    assert_eq!(
        lockdown_applied_with_policies(&guest, ENVIRONMENT, &expected, &[own(widened)]),
        differs(&policy_name(ENVIRONMENT))
    );
}

#[test]
fn low_cardinality_claimed_label_selectors_satisfy_lockdown_and_fail_closed() {
    use crate::sandbox::template::{
        RUNTIME_PROFILE_STANDARD, render_direct_warm_claimed_network_policy,
        render_direct_warm_pool_network_policy, render_live_migration_network_policy,
        render_workspace_daemon_network_policy,
    };

    let mut standard_opts = broker_template_opts(RUNTIME_PROFILE_STANDARD);
    standard_opts.environment_id = ENVIRONMENT.into();
    let own_facts = NetworkPolicyFacts {
        spec: render_workspace_daemon_network_policy("dev-sandboxes", &standard_opts)["spec"]
            .clone(),
    };
    let pool_facts = NetworkPolicyFacts {
        spec: render_direct_warm_pool_network_policy(&standard_opts)["spec"].clone(),
    };
    let expected_claimed_facts = NetworkPolicyFacts {
        spec: render_direct_warm_claimed_network_policy(&standard_opts)["spec"].clone(),
    };
    let expected_migration_facts = NetworkPolicyFacts {
        spec: render_live_migration_network_policy()["spec"].clone(),
    };

    let swap_to_legacy_env_id = |exprs: &mut Vec<serde_json::Value>| {
        for req in exprs.iter_mut() {
            if req.get("key").and_then(serde_json::Value::as_str)
                == Some(crate::sandbox::LABEL_CLAIMED)
                && req.get("operator").and_then(serde_json::Value::as_str) == Some("In")
            {
                *req = json!({
                    "key": LABEL_ENV_ID,
                    "operator": "Exists",
                });
            }
        }
    };

    let mut live_claimed_legacy = expected_claimed_facts.clone();
    swap_to_legacy_env_id(
        live_claimed_legacy.spec["podSelector"]["matchExpressions"]
            .as_array_mut()
            .unwrap(),
    );
    let mut live_migration_legacy = expected_migration_facts.clone();
    swap_to_legacy_env_id(
        live_migration_legacy.spec["podSelector"]["matchExpressions"]
            .as_array_mut()
            .unwrap(),
    );
    swap_to_legacy_env_id(
        live_migration_legacy.spec["ingress"][0]["from"][0]["podSelector"]["matchExpressions"]
            .as_array_mut()
            .unwrap(),
    );
    swap_to_legacy_env_id(
        live_migration_legacy.spec["egress"][0]["to"][0]["podSelector"]["matchExpressions"]
            .as_array_mut()
            .unwrap(),
    );

    let mut guest_with_claimed = bound();
    guest_with_claimed.controllers.clear();
    guest_with_claimed.labels.insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.into(),
        "cw-pool-2000m-8192mi-120gi-44f0fd83".into(),
    );
    guest_with_claimed
        .labels
        .insert(crate::sandbox::LABEL_CLAIMED.into(), "true".into());

    let expected = LockdownExpected {
        own: Some(&own_facts),
        template: None,
        warm_bridge: None,
        direct_pool: Some(&pool_facts),
        direct_claimed: Some(&expected_claimed_facts),
        live_migration: Some(&expected_migration_facts),
    };

    let pool_name = crate::sandbox::DIRECT_WARM_POOL_NETWORK_POLICY;
    let claimed_name = crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY;
    let migration_name = crate::sandbox::LIVE_MIGRATION_NETWORK_POLICY;

    // Canonical live policies using codewire.sh/claimed=true pass for a claimed direct Pod carrying the label.
    assert_eq!(
        lockdown_applied_with_policies(
            &guest_with_claimed,
            ENVIRONMENT,
            &expected,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, expected_claimed_facts.clone()),
                named(migration_name, expected_migration_facts.clone()),
            ],
        ),
        Ok(())
    );

    // Rolling-transition compatibility: legacy live policies using environment-id: Exists still pass until GitOps overlays switch.
    assert_eq!(
        lockdown_applied_with_policies(
            &guest_with_claimed,
            ENVIRONMENT,
            &expected,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, live_claimed_legacy),
                named(migration_name, live_migration_legacy),
            ],
        ),
        Ok(())
    );

    // A direct Pod missing codewire.sh/claimed=true must fail closed against the canonical claimed-label policy.
    let mut guest_without_claimed = guest_with_claimed.clone();
    guest_without_claimed
        .labels
        .remove(crate::sandbox::LABEL_CLAIMED);
    assert_eq!(
        lockdown_applied_with_policies(
            &guest_without_claimed,
            ENVIRONMENT,
            &expected,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, expected_claimed_facts.clone()),
            ],
        ),
        Err(LockdownRefusal::PolicyDoesNotSelect)
    );

    // A live cw-direct-warm-claimed that relaxes codewire.sh/claimed to Exists fails closed.
    let mut widened_claimed = expected_claimed_facts.clone();
    widened_claimed.spec["podSelector"]["matchExpressions"][1] = json!({
        "key": crate::sandbox::LABEL_CLAIMED,
        "operator": "Exists",
    });
    assert_eq!(
        lockdown_applied_with_policies(
            &guest_with_claimed,
            ENVIRONMENT,
            &expected,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, widened_claimed),
            ],
        ),
        differs(claimed_name)
    );

    // Partial swap on cw-live-migration (only podSelector left on environment-id, ingress/egress on claimed=true) fails closed.
    let mut partial_migration = expected_migration_facts.clone();
    swap_to_legacy_env_id(
        partial_migration.spec["podSelector"]["matchExpressions"]
            .as_array_mut()
            .unwrap(),
    );
    assert_eq!(
        lockdown_applied_with_policies(
            &guest_with_claimed,
            ENVIRONMENT,
            &expected,
            &[
                named(pool_name, pool_facts.clone()),
                named(claimed_name, expected_claimed_facts.clone()),
                named(migration_name, partial_migration),
            ],
        ),
        differs(migration_name)
    );
}

#[test]
fn gvisor_and_confidential_shared_claimed_policies_satisfy_lockdown_and_fail_closed() {
    use crate::sandbox::template::{
        RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_GVISOR,
        render_confidential_claimed_network_policy,
        render_direct_warm_claimed_gvisor_network_policy, render_direct_warm_pool_network_policy,
        render_workspace_daemon_network_policy,
    };

    // 1. gVisor direct warm Pod under cw-direct-warm-claimed-gvisor.
    let mut gvisor_opts = broker_template_opts(RUNTIME_PROFILE_GVISOR);
    gvisor_opts.environment_id = ENVIRONMENT.into();
    gvisor_opts.direct_udp_lb_enabled = true;
    gvisor_opts.direct_udp_lb_ip = "203.0.113.10".into();
    gvisor_opts.direct_udp_lb_port = 31000;

    let gvisor_own = NetworkPolicyFacts {
        spec: render_workspace_daemon_network_policy("dev-sandboxes", &gvisor_opts)["spec"].clone(),
    };
    let gvisor_pool = NetworkPolicyFacts {
        spec: render_direct_warm_pool_network_policy(&gvisor_opts)["spec"].clone(),
    };
    let gvisor_claimed = NetworkPolicyFacts {
        spec: render_direct_warm_claimed_gvisor_network_policy(&gvisor_opts)["spec"].clone(),
    };
    // gVisor claimed policy must never carry world UDP 31000 ingress.
    assert_eq!(gvisor_claimed.spec["ingress"].as_array().unwrap().len(), 1);

    let mut gvisor_guest = bound();
    gvisor_guest.controllers.clear();
    gvisor_guest.labels.insert(
        crate::sandbox::DIRECT_WARM_POOL_LABEL.into(),
        "cw-pool-2000m-8192mi-120gi-abcdef01".into(),
    );
    gvisor_guest
        .labels
        .insert(crate::sandbox::LABEL_CLAIMED.into(), "true".into());
    gvisor_guest.labels.insert(
        crate::sandbox::RUNTIME_PROFILE_LABEL.into(),
        RUNTIME_PROFILE_GVISOR.into(),
    );

    let gvisor_expected = LockdownExpected {
        own: Some(&gvisor_own),
        template: None,
        warm_bridge: None,
        direct_pool: Some(&gvisor_pool),
        direct_claimed: Some(&gvisor_claimed),
        live_migration: None,
    };
    let gvisor_name = crate::sandbox::DIRECT_WARM_CLAIMED_GVISOR_NETWORK_POLICY;
    let pool_name = crate::sandbox::DIRECT_WARM_POOL_NETWORK_POLICY;

    // Exact cw-direct-warm-claimed-gvisor satisfies lockdown without cw-daemon-net-<env>.
    assert_eq!(
        lockdown_applied_with_policies(
            &gvisor_guest,
            ENVIRONMENT,
            &gvisor_expected,
            &[
                named(pool_name, gvisor_pool.clone()),
                named(gvisor_name, gvisor_claimed.clone()),
            ],
        ),
        Ok(())
    );
    // Rolling-upgrade compatibility: both cw-daemon-net-<env> and exact cw-direct-warm-claimed-gvisor pass.
    assert_eq!(
        lockdown_applied_with_policies(
            &gvisor_guest,
            ENVIRONMENT,
            &gvisor_expected,
            &[
                own(gvisor_own.clone()),
                named(pool_name, gvisor_pool.clone()),
                named(gvisor_name, gvisor_claimed.clone()),
            ],
        ),
        Ok(())
    );
    // Missing codewire.sh/claimed=true fails closed.
    let mut gvisor_unclaimed = gvisor_guest.clone();
    gvisor_unclaimed
        .labels
        .remove(crate::sandbox::LABEL_CLAIMED);
    assert_eq!(
        lockdown_applied_with_policies(
            &gvisor_unclaimed,
            ENVIRONMENT,
            &gvisor_expected,
            &[
                named(pool_name, gvisor_pool.clone()),
                named(gvisor_name, gvisor_claimed.clone()),
            ],
        ),
        Err(LockdownRefusal::PolicyDoesNotSelect)
    );
    // Widening gVisor claimed policy with UDP 31000 fails closed.
    let mut gvisor_widened = gvisor_claimed.clone();
    gvisor_widened.spec["ingress"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "from": [{ "ipBlock": { "cidr": "0.0.0.0/0" } }], "ports": [{ "protocol": "UDP", "port": 31000 }] }));
    assert_eq!(
        lockdown_applied_with_policies(
            &gvisor_guest,
            ENVIRONMENT,
            &gvisor_expected,
            &[
                named(pool_name, gvisor_pool.clone()),
                named(gvisor_name, gvisor_widened),
            ],
        ),
        differs(gvisor_name)
    );

    // 2. Confidential direct Pod under cw-confidential-claimed.
    let mut conf_opts = broker_template_opts(RUNTIME_PROFILE_CONFIDENTIAL);
    conf_opts.environment_id = ENVIRONMENT.into();
    let conf_own = NetworkPolicyFacts {
        spec: render_workspace_daemon_network_policy("dev-sandboxes", &conf_opts)["spec"].clone(),
    };
    let conf_claimed = NetworkPolicyFacts {
        spec: render_confidential_claimed_network_policy(&conf_opts)["spec"].clone(),
    };
    // Confidential claimed policy admits TCP 7777 only.
    assert_eq!(
        conf_claimed.spec["ingress"][0]["ports"],
        json!([{ "protocol": "TCP", "port": 7777 }])
    );

    let mut conf_guest = bound();
    conf_guest.controllers.clear();
    conf_guest.labels.insert(
        crate::sandbox::direct_pool::ISOLATION_TIER_LABEL.into(),
        crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL.into(),
    );

    let conf_expected = LockdownExpected {
        own: Some(&conf_own),
        template: None,
        warm_bridge: None,
        direct_pool: None,
        direct_claimed: Some(&conf_claimed),
        live_migration: None,
    };
    let conf_name = crate::sandbox::CONFIDENTIAL_CLAIMED_NETWORK_POLICY;

    // Exact cw-confidential-claimed satisfies lockdown without cw-daemon-net-<env>.
    assert_eq!(
        lockdown_applied_with_policies(
            &conf_guest,
            ENVIRONMENT,
            &conf_expected,
            &[named(conf_name, conf_claimed.clone())],
        ),
        Ok(())
    );
    // Rolling-upgrade compatibility: both cw-daemon-net-<env> and exact cw-confidential-claimed pass.
    assert_eq!(
        lockdown_applied_with_policies(
            &conf_guest,
            ENVIRONMENT,
            &conf_expected,
            &[
                own(conf_own.clone()),
                named(conf_name, conf_claimed.clone())
            ],
        ),
        Ok(())
    );
    // Widening confidential claimed policy with SSH :2222 fails closed.
    let mut conf_widened = conf_claimed.clone();
    conf_widened.spec["ingress"][0]["ports"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "protocol": "TCP", "port": 2222 }));
    assert_eq!(
        lockdown_applied_with_policies(
            &conf_guest,
            ENVIRONMENT,
            &conf_expected,
            &[named(conf_name, conf_widened)],
        ),
        differs(conf_name)
    );
}
