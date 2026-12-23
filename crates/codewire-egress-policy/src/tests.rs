use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::*;

const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
const OTHER_PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
const PUBLIC_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));

fn request(
    address: IpAddr,
    port: u16,
    hostname: Option<&str>,
    route_class: RouteClass,
) -> EgressRequest {
    EgressRequest::tcp(address, port, hostname, route_class).unwrap()
}

fn rule(id: &str, action: PolicyAction) -> PolicyRule {
    PolicyRule {
        id: id.to_string(),
        action,
        protocols: vec![EgressProtocol::Tcp],
        ports: vec![443],
        cidrs: vec!["0.0.0.0/0".to_string()],
        destinations: Vec::new(),
        route_classes: vec![RouteClass::General],
    }
}

fn document(rules: Vec<PolicyRule>) -> PolicyDocument {
    PolicyDocument {
        version: POLICY_SCHEMA_VERSION,
        default: PolicyAction::Deny,
        rules,
        platform_peers: Vec::new(),
    }
}

#[test]
fn web_allows_public_general_dns_and_tcp_on_22_80_and_443_only() {
    let policy = BuiltinPolicy::Web.compile();
    assert_eq!(policy.digest().to_hex(), WEB_POLICY_DIGEST);
    for address in [PUBLIC_V4, PUBLIC_V6] {
        let decision = policy.evaluate(&request(address, 443, None, RouteClass::General));
        assert!(decision.is_allowed(), "public address {address} was denied");
        assert_eq!(decision.reason, DecisionReason::RuleAllow);
        assert_eq!(decision.rule_id.as_deref(), Some("developer-public-tcp"));
    }

    let query = EgressRequest::dns_query("registry.npmjs.org", RouteClass::General).unwrap();
    assert!(policy.evaluate(&query).is_allowed());
    let answer =
        EgressRequest::dns_answer("registry.npmjs.org", PUBLIC_V4, RouteClass::General).unwrap();
    assert!(policy.evaluate(&answer).is_allowed());

    let mesh = request(PUBLIC_V4, 443, None, RouteClass::Mesh);
    let uncurated_port = request(PUBLIC_V4, 25, None, RouteClass::General);
    assert_eq!(policy.evaluate(&mesh).reason, DecisionReason::DefaultDeny);
    assert_eq!(
        policy.evaluate(&uncurated_port).reason,
        DecisionReason::DefaultDeny
    );
}

#[test]
fn protected_addresses_override_an_explicit_public_allow() {
    let policy = CompiledPolicy::open();
    let cases = [
        ("0.0.0.1", AddressClass::Unspecified),
        ("10.0.0.1", AddressClass::Private),
        ("100.64.0.1", AddressClass::Shared),
        ("127.0.0.1", AddressClass::Loopback),
        ("169.254.169.254", AddressClass::LinkLocal),
        ("172.16.1.1", AddressClass::Private),
        ("192.168.1.1", AddressClass::Private),
        ("192.0.2.1", AddressClass::Documentation),
        ("198.18.0.1", AddressClass::Benchmark),
        ("198.51.100.1", AddressClass::Documentation),
        ("203.0.113.1", AddressClass::Documentation),
        ("224.0.0.1", AddressClass::Multicast),
        ("240.0.0.1", AddressClass::Reserved),
        ("::", AddressClass::Unspecified),
        ("::1", AddressClass::Loopback),
        ("::ffff:127.0.0.1", AddressClass::Mapped),
        ("::127.0.0.1", AddressClass::Mapped),
        ("64:ff9b::7f00:1", AddressClass::Mapped),
        ("64:ff9b:1::7f00:1", AddressClass::Mapped),
        ("fc00::1", AddressClass::Private),
        ("fe80::1", AddressClass::LinkLocal),
        ("fec0::1", AddressClass::Reserved),
        ("ff02::1", AddressClass::Multicast),
        ("2001:db8::1", AddressClass::Documentation),
        ("2001:2::1", AddressClass::Benchmark),
        ("2002::1", AddressClass::Reserved),
        ("3fff::1", AddressClass::Reserved),
        ("5f00::1", AddressClass::Reserved),
    ];
    for (address, class) in cases {
        let address = address.parse().unwrap();
        let decision = policy.evaluate(&request(address, 443, None, RouteClass::General));
        assert_eq!(
            decision.reason,
            DecisionReason::ProtectedAddress(class),
            "wrong classification for {address}"
        );
        assert_eq!(decision.rule_id, None);
    }
}

#[test]
fn open_allows_public_dns_and_every_tcp_port_and_nothing_protected() {
    // #3997: the document allows TCP to 0.0.0.0/0 and ::/0 on every port,
    // which reads wider than it is. Protected names and addresses are refused
    // before any rule, so only public ones are reached.
    let policy = CompiledPolicy::open();
    assert_eq!(policy.digest().to_hex(), OPEN_POLICY_DIGEST);
    for address in [PUBLIC_V4, PUBLIC_V6] {
        for port in [22, 443, 5432, 8080, 65535] {
            let decision = policy.evaluate(&request(address, port, None, RouteClass::General));
            assert!(decision.is_allowed(), "{address}:{port} was denied");
            assert_eq!(decision.rule_id.as_deref(), Some("hosted-default-tcp"));
        }
    }
    let query = EgressRequest::dns_query("registry.npmjs.org", RouteClass::General).unwrap();
    assert!(policy.evaluate(&query).is_allowed());

    for (address, class) in [
        ("10.0.0.1", AddressClass::Private),
        ("100.64.0.1", AddressClass::Shared),
        ("127.0.0.1", AddressClass::Loopback),
        ("169.254.169.254", AddressClass::LinkLocal),
        ("192.168.1.1", AddressClass::Private),
        ("::1", AddressClass::Loopback),
        ("fc00::1", AddressClass::Private),
        ("fe80::1", AddressClass::LinkLocal),
    ] {
        let address = address.parse().unwrap();
        for port in [80, 443, 6443, 10250] {
            let decision = policy.evaluate(&request(address, port, None, RouteClass::General));
            assert_eq!(
                decision.reason,
                DecisionReason::ProtectedAddress(class),
                "{address}:{port} was not refused as protected"
            );
        }
    }
    let metadata =
        EgressRequest::dns_query("metadata.google.internal", RouteClass::General).unwrap();
    assert!(!policy.evaluate(&metadata).is_allowed());
}

#[test]
fn protected_names_override_dns_and_tcp_allows() {
    let policy = CompiledPolicy::open();
    let cases = [
        ("localhost", NameClass::Localhost),
        ("api.localhost", NameClass::Localhost),
        ("printer.local", NameClass::Local),
        ("service.internal", NameClass::Internal),
        ("router.home.arpa", NameClass::Home),
        ("anything.invalid", NameClass::Reserved),
        ("fixture.test", NameClass::Reserved),
    ];
    for (name, class) in cases {
        let query = EgressRequest::dns_query(name, RouteClass::General).unwrap();
        assert_eq!(
            policy.evaluate(&query).reason,
            DecisionReason::ProtectedName(class),
            "wrong classification for {name}"
        );
        let tcp = request(PUBLIC_V4, 443, Some(name), RouteClass::General);
        assert_eq!(
            policy.evaluate(&tcp).reason,
            DecisionReason::ProtectedName(class)
        );
    }
}

#[test]
fn dns_answers_are_rechecked_against_the_address_boundary() {
    let policy = CompiledPolicy::open();
    let query = EgressRequest::dns_query("registry.npmjs.org", RouteClass::General).unwrap();
    assert!(policy.evaluate(&query).is_allowed());

    let rebound = EgressRequest::dns_answer(
        "registry.npmjs.org",
        "169.254.169.254".parse().unwrap(),
        RouteClass::General,
    )
    .unwrap();
    assert_eq!(
        policy.evaluate(&rebound).reason,
        DecisionReason::ProtectedAddress(AddressClass::LinkLocal)
    );
}

#[test]
fn explicit_deny_wins_independent_of_rule_order() {
    let allow = rule("z-allow", PolicyAction::Allow);
    let deny = rule("a-deny", PolicyAction::Deny);
    for rules in [
        vec![allow.clone(), deny.clone()],
        vec![deny.clone(), allow.clone()],
    ] {
        let policy = CompiledPolicy::compile(document(rules)).unwrap();
        let decision = policy.evaluate(&request(PUBLIC_V4, 443, None, RouteClass::General));
        assert_eq!(decision.action, DecisionAction::Deny);
        assert_eq!(decision.reason, DecisionReason::RuleDeny);
        assert_eq!(decision.rule_id.as_deref(), Some("a-deny"));
    }
}

#[test]
fn rule_categories_are_and_ed_while_values_within_them_are_or_ed() {
    let policy = CompiledPolicy::compile(document(vec![PolicyRule {
        id: "named-web".to_string(),
        action: PolicyAction::Allow,
        protocols: vec![EgressProtocol::Tcp],
        ports: vec![443, 8443],
        cidrs: vec!["8.0.0.0/8".to_string(), "93.0.0.0/8".to_string()],
        destinations: vec![
            "api.example.com".to_string(),
            "*.packages.example.com".to_string(),
        ],
        route_classes: vec![RouteClass::General],
    }]))
    .unwrap();

    assert!(
        policy
            .evaluate(&request(
                PUBLIC_V4,
                443,
                Some("api.example.com"),
                RouteClass::General,
            ))
            .is_allowed()
    );
    assert!(
        policy
            .evaluate(&request(
                OTHER_PUBLIC_V4,
                8443,
                Some("deep.packages.example.com"),
                RouteClass::General,
            ))
            .is_allowed()
    );
    for denied in [
        request(PUBLIC_V4, 80, Some("api.example.com"), RouteClass::General),
        request(PUBLIC_V4, 443, Some("example.com"), RouteClass::General),
        request(PUBLIC_V4, 443, Some("api.example.com"), RouteClass::Mesh),
        request(
            "1.1.1.1".parse().unwrap(),
            443,
            Some("api.example.com"),
            RouteClass::General,
        ),
    ] {
        assert_eq!(policy.evaluate(&denied).reason, DecisionReason::DefaultDeny);
    }
}

#[test]
fn canonical_digest_ignores_rule_and_selector_order_but_not_semantics() {
    let mut first = rule("second", PolicyAction::Allow);
    first.ports = vec![8443, 443];
    first.cidrs = vec!["93.0.0.0/8".to_string(), "8.0.0.0/8".to_string()];
    let second = rule("first", PolicyAction::Deny);

    let mut reordered_first = first.clone();
    reordered_first.ports.reverse();
    reordered_first.cidrs.reverse();
    let left = CompiledPolicy::compile(document(vec![first, second.clone()])).unwrap();
    let right = CompiledPolicy::compile(document(vec![second, reordered_first.clone()])).unwrap();
    assert_eq!(left.digest(), right.digest());
    assert_eq!(
        left.canonical_json().unwrap(),
        right.canonical_json().unwrap()
    );
    assert_eq!(left.digest().to_hex().len(), 64);

    reordered_first.action = PolicyAction::Deny;
    let changed = CompiledPolicy::compile(document(vec![reordered_first])).unwrap();
    assert_ne!(left.digest(), changed.digest());
}

#[test]
fn yaml_parser_is_strict_and_normalizes_names() {
    let policy = PolicyDocument::parse_yaml(
        br#"
version: 1
default: deny
rules:
  - id: named
    action: allow
    protocols: [tcp]
    ports: [443]
    cidrs: [93.0.0.0/8]
    destinations: [API.Example.COM.]
    route_classes: [general]
"#,
    )
    .unwrap();
    assert_eq!(
        policy.canonical_document().rules[0].destinations,
        ["api.example.com"]
    );

    let unknown = b"version: 1\ndefault: deny\nrules: []\nunknown: true\n";
    assert!(matches!(
        PolicyDocument::parse_yaml(unknown),
        Err(PolicyError::Yaml(_))
    ));
}

#[test]
fn malformed_policy_documents_fail_closed() {
    let invalid = [
        PolicyDocument {
            version: 2,
            default: PolicyAction::Deny,
            rules: Vec::new(),
            platform_peers: Vec::new(),
        },
        PolicyDocument {
            version: 1,
            default: PolicyAction::Allow,
            rules: Vec::new(),
            platform_peers: Vec::new(),
        },
        document(vec![PolicyRule {
            id: "Bad Id".to_string(),
            ..rule("valid", PolicyAction::Allow)
        }]),
        document(vec![
            rule("duplicate", PolicyAction::Allow),
            rule("duplicate", PolicyAction::Deny),
        ]),
        document(vec![PolicyRule {
            id: "duplicate-port".to_string(),
            ports: vec![443, 443],
            ..rule("ignored", PolicyAction::Allow)
        }]),
        document(vec![PolicyRule {
            id: "no-protocol".to_string(),
            protocols: Vec::new(),
            ..rule("ignored", PolicyAction::Allow)
        }]),
        document(vec![PolicyRule {
            id: "no-route".to_string(),
            route_classes: Vec::new(),
            ..rule("ignored", PolicyAction::Allow)
        }]),
        document(vec![PolicyRule {
            id: "no-destination".to_string(),
            cidrs: Vec::new(),
            destinations: Vec::new(),
            ..rule("ignored", PolicyAction::Allow)
        }]),
        document(vec![PolicyRule {
            id: "zero-port".to_string(),
            ports: vec![0],
            ..rule("ignored", PolicyAction::Allow)
        }]),
        document(vec![PolicyRule {
            id: "host-bits".to_string(),
            cidrs: vec!["10.0.0.1/8".to_string()],
            ..rule("ignored", PolicyAction::Allow)
        }]),
        document(vec![PolicyRule {
            id: "bad-name".to_string(),
            destinations: vec!["*bad.example.com".to_string()],
            ..rule("ignored", PolicyAction::Allow)
        }]),
        document(vec![PolicyRule {
            id: "dns-without-name".to_string(),
            protocols: vec![EgressProtocol::Dns],
            destinations: Vec::new(),
            ..rule("ignored", PolicyAction::Allow)
        }]),
    ];
    for document in invalid {
        assert!(CompiledPolicy::compile(document).is_err());
    }
}

#[test]
fn document_rule_and_selector_limits_are_enforced() {
    let oversized = vec![b'x'; MAX_POLICY_DOCUMENT_BYTES + 1];
    assert!(matches!(
        PolicyDocument::parse_yaml(&oversized),
        Err(PolicyError::DocumentTooLarge { .. })
    ));

    let too_many_rules = (0..=MAX_POLICY_RULES)
        .map(|index| rule(&format!("rule-{index}"), PolicyAction::Deny))
        .collect();
    assert!(matches!(
        CompiledPolicy::compile(document(too_many_rules)),
        Err(PolicyError::TooManyRules { .. })
    ));

    let mut selector_heavy = rule("selector-heavy", PolicyAction::Allow);
    selector_heavy.ports = (1..=(MAX_RULE_SELECTORS as u16)).collect();
    assert!(matches!(
        CompiledPolicy::compile(document(vec![selector_heavy])),
        Err(PolicyError::TooManySelectors { .. })
    ));
}

#[test]
fn invalid_runtime_requests_are_rejected_before_evaluation() {
    assert!(matches!(
        EgressRequest::tcp(PUBLIC_V4, 0, None, RouteClass::General),
        Err(PolicyError::InvalidRequest { field: "port", .. })
    ));
    for hostname in ["", "127.0.0.1", "bad_name.example"] {
        assert!(matches!(
            EgressRequest::dns_query(hostname, RouteClass::General),
            Err(PolicyError::InvalidRequest {
                field: "hostname",
                ..
            })
        ));
    }
}

#[test]
fn decisions_expose_only_bounded_reason_rule_and_digest() {
    let policy = CompiledPolicy::open();
    let decision = policy.evaluate(&request(
        "10.0.0.1".parse().unwrap(),
        443,
        Some("sensitive-user-input.example.com"),
        RouteClass::General,
    ));
    assert_eq!(decision.action, DecisionAction::Deny);
    assert_eq!(
        decision.reason,
        DecisionReason::ProtectedAddress(AddressClass::Private)
    );
    assert_eq!(decision.rule_id, None);
    assert_eq!(decision.policy_digest, policy.digest());
    assert_eq!(decision.reason_code(), "protected-address-private");
}

#[test]
fn builtin_policies_have_stable_names_ids_bytes_and_digests() {
    // `web` is the document `open` was before #3997, byte for byte, so its
    // digest is that document's.
    assert_eq!(
        WEB_POLICY_YAML,
        b"version: 1\ndefault: deny\nrules:\n  - id: developer-public-dns\n    action: allow\n    protocols: [dns]\n    ports: [53]\n    destinations: [\"*\"]\n    route_classes: [general]\n  - id: developer-public-tcp\n    action: allow\n    protocols: [tcp]\n    ports: [22, 80, 443]\n    cidrs: [0.0.0.0/0, \"::/0\"]\n    route_classes: [general]\n"
    );
    assert_eq!(
        WEB_POLICY_DIGEST,
        "fab8151c7bffd0d0fe6ca1a9397ae6b60fa1e0ae650a967f9c9445ac3dd4189f"
    );
    // `open` has the rules, and so the digest, of the hosted default it
    // replaces.
    assert_eq!(
        OPEN_POLICY_DIGEST,
        "384ad64a6b4de41783c369f74ae4a4265617de1c7da2c97c14f5fb9b4e40090f"
    );
    assert_eq!(
        LOCKED_POLICY_YAML,
        b"version: 1\ndefault: deny\nrules: []\n"
    );
    assert_eq!(
        LOCKED_POLICY_DIGEST,
        "145641138b37aaf7724fb49bc3dd5f59c515ff34e60a2cfbdc7d51d4da9b16ca"
    );

    assert_eq!(
        BuiltinPolicy::ALL,
        [
            BuiltinPolicy::Open,
            BuiltinPolicy::Web,
            BuiltinPolicy::Locked
        ]
    );
    for (builtin, name, id, digest) in [
        (
            BuiltinPolicy::Open,
            "open",
            "codewire-open-v1",
            OPEN_POLICY_DIGEST,
        ),
        (
            BuiltinPolicy::Web,
            "web",
            "codewire-web-v1",
            WEB_POLICY_DIGEST,
        ),
        (
            BuiltinPolicy::Locked,
            "locked",
            "codewire-locked-v1",
            LOCKED_POLICY_DIGEST,
        ),
    ] {
        assert_eq!(builtin.name(), name);
        assert_eq!(builtin.to_string(), name);
        assert_eq!(builtin.id(), id);
        assert_eq!(builtin.digest_hex(), digest);
        assert_eq!(builtin.compile().digest().to_hex(), digest);
        assert_eq!(BuiltinPolicy::from_name(name), Some(builtin));
    }
    assert_eq!(CompiledPolicy::open().digest().to_hex(), OPEN_POLICY_DIGEST);
    assert_eq!(
        CompiledPolicy::locked().digest().to_hex(),
        LOCKED_POLICY_DIGEST
    );
    assert_eq!(BuiltinPolicy::from_name("Open"), None);
    assert_eq!(BuiltinPolicy::from_name("work"), None);
    // `hosted-default` is no built-in, and no longer a name anything selects.
    assert_eq!(BuiltinPolicy::from_name("hosted-default"), None);
}

#[test]
fn builtin_names_are_reserved_in_any_letter_case() {
    for name in [
        "open", "OPEN", "Open", "web", "WEB", "Web", "locked", "LOCKED", "lOcKeD",
    ] {
        assert!(is_reserved_policy_name(name), "{name} is not reserved");
    }
    for name in ["work", "opened", "unlocked", "open-1", "web-1", "webs", ""] {
        assert!(!is_reserved_policy_name(name), "{name} is reserved");
    }
}

#[test]
fn locked_admits_no_workload_egress() {
    let policy = CompiledPolicy::locked();
    assert!(policy.canonical_document().rules.is_empty());
    for route_class in [RouteClass::General, RouteClass::Mesh] {
        let query = EgressRequest::dns_query("github.com", route_class).unwrap();
        assert_eq!(policy.evaluate(&query).reason, DecisionReason::DefaultDeny);
        for address in [PUBLIC_V4, PUBLIC_V6] {
            for port in [22, 80, 443] {
                let decision = policy.evaluate(&request(address, port, None, route_class));
                assert_eq!(decision.reason, DecisionReason::DefaultDeny);
                assert_eq!(decision.policy_digest.to_hex(), LOCKED_POLICY_DIGEST);
            }
        }
    }
}

#[test]
fn locked_is_the_empty_typed_policy_and_open_and_web_are_outside_the_subset() {
    let empty = typed::TypedPolicy::new([]).unwrap();
    assert_eq!(empty.compile().digest().to_hex(), LOCKED_POLICY_DIGEST);
    assert_eq!(
        typed::TypedPolicy::from_document(CompiledPolicy::locked().canonical_document()).unwrap(),
        empty
    );
    for (builtin, rule) in [
        (BuiltinPolicy::Open, "hosted-default-dns"),
        (BuiltinPolicy::Web, "developer-public-dns"),
    ] {
        let error =
            typed::TypedPolicy::from_document(builtin.compile().canonical_document()).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "egress policy rule {rule} is outside the supported subset: its id is not a .dns, .tcp or .udp allow rule id"
            )
        );
    }
}

#[test]
fn protected_overlap_finds_any_shared_address() {
    for (network, class) in [
        ("0.0.0.0/0", Some(AddressClass::Unspecified)),
        ("8.0.0.0/5", Some(AddressClass::Private)),
        ("10.20.0.0/16", Some(AddressClass::Private)),
        ("100.96.0.0/11", Some(AddressClass::Shared)),
        ("192.0.0.0/8", Some(AddressClass::Private)),
        ("192.0.2.0/24", Some(AddressClass::Documentation)),
        ("8.8.8.8/32", None),
        ("8.0.0.0/8", None),
        ("93.0.0.0/8", None),
        ("::/0", Some(AddressClass::Unspecified)),
        ("2000::/3", Some(AddressClass::Documentation)),
        ("2606:4700:4700::1111/128", None),
        ("fe80::/64", Some(AddressClass::LinkLocal)),
    ] {
        assert_eq!(
            protected_overlap(cidr::IpNetwork::parse(network).unwrap()),
            class,
            "{network}"
        );
    }
}

/// The `credential` route class is gone (#3999). A document that still names
/// it is refused whole, and the error says which class it did not know, so a
/// stored policy that used it fails closed and is never read without the rule.
#[test]
fn a_document_naming_the_removed_credential_route_class_is_refused_by_name() {
    const BASE: &str = include_str!("../policies/web-v1.yaml");
    assert!(BASE.contains("route_classes: [general]"));
    let named = BASE.replacen("route_classes: [general]", "route_classes: [credential]", 1);
    let Err(error) = PolicyDocument::parse_yaml(named.as_bytes()) else {
        panic!("a document naming the credential route class parsed");
    };
    assert!(matches!(error, PolicyError::Yaml(_)), "{error}");
    let message = error.to_string();
    assert!(message.contains("credential"), "{message}");
    assert!(PolicyDocument::parse_yaml(BASE.as_bytes()).is_ok());
}

/// How a policy's YAML is read (#4278), pinned from the differential against
/// serde_yaml so a reader change cannot quietly change what a policy allows.
#[test]
fn policy_yaml_keeps_yaml_1_2_meanings_and_refuses_yaml_1_1_forms() {
    const BASE: &str = include_str!("../policies/web-v1.yaml");
    let edited = |from: &str, to: &str| {
        assert!(BASE.contains(from), "{from}");
        BASE.replacen(from, to, 1)
    };
    let document = |yaml: &str| {
        serde_saphyr::from_str_with_options::<PolicyDocument>(yaml, super::yaml_options())
    };
    let base = document(BASE).unwrap();

    // Each has one meaning, so it reads as the plain form (cw-orchestrator,
    // 2026-11-12).
    for (from, to) in [
        ("version: 1", "version: '1'"),
        ("version: 1", "version: !!int '1'"),
        ("ports: [22, 80, 443]", "ports: [22, 80, 4_43]"),
    ] {
        assert_eq!(document(&edited(from, to)).unwrap(), base, "{to}");
    }

    // Words a YAML 1.1 reader takes for booleans stay the strings written.
    let words = document(&edited("id: developer-public-dns", "id: yes")).unwrap();
    assert_eq!(words.rules[0].id, "yes");
    let words = document(&edited("destinations: [\"*\"]", "destinations: [on]")).unwrap();
    assert_eq!(words.rules[0].destinations, ["on"]);

    // Anything a YAML 1.1 reader would take differently, or that YAML 1.2
    // leaves to the application, is refused rather than guessed.
    for (from, to) in [
        ("destinations: [\"*\"]", "destinations: [~]"),
        ("default: deny", "default: deny\ndefault: allow"),
        (
            "rules:\n  - id: developer-public-dns\n    action: allow",
            "base: &base {action: allow}\nrules:\n  - id: developer-public-dns\n    <<: *base",
        ),
        ("version: 1", "version: !include other.yaml"),
        ("destinations: [\"*\"]", "destinations: [!custom x]"),
        ("version: 1", "version: 01"),
        ("ports: [53]", "ports: [065]"),
    ] {
        let yaml = edited(from, to);
        assert!(document(&yaml).is_err(), "{to} was accepted");
        assert!(
            matches!(
                PolicyDocument::parse_yaml(yaml.as_bytes()),
                Err(PolicyError::Yaml(_))
            ),
            "{to} was not refused as YAML"
        );
    }
}

#[test]
fn image_pull_https_allows_public_dns_and_https_443_only() {
    let policy = CompiledPolicy::image_pull_https();

    assert!(
        policy
            .evaluate(
                &EgressRequest::dns_query("registry-1.docker.io", RouteClass::General).unwrap()
            )
            .is_allowed()
    );
    assert!(
        policy
            .evaluate(
                &EgressRequest::tcp(
                    IpAddr::V4(Ipv4Addr::new(54, 198, 86, 24)),
                    443,
                    Some("registry-1.docker.io"),
                    RouteClass::General,
                )
                .unwrap()
            )
            .is_allowed()
    );

    // Non-443 TCP ports (HTTP 80, SSH 22, arbitrary port) are denied.
    for port in [22_u16, 80, 5000, 8080] {
        let decision = policy.evaluate(
            &EgressRequest::tcp(
                IpAddr::V4(Ipv4Addr::new(54, 198, 86, 24)),
                port,
                Some("registry-1.docker.io"),
                RouteClass::General,
            )
            .unwrap(),
        );
        assert!(!decision.is_allowed(), "port {port} must be denied");
    }

    // Mesh route class is denied.
    assert!(
        !policy
            .evaluate(
                &EgressRequest::tcp(
                    IpAddr::V4(Ipv4Addr::new(54, 198, 86, 24)),
                    443,
                    None,
                    RouteClass::Mesh,
                )
                .unwrap()
            )
            .is_allowed()
    );

    // SSRF-protected addresses (RFC1918, loopback, link-local metadata, CGNAT) are denied even on 443.
    for ip in [
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(100, 64, 0, 1),
    ] {
        let decision = policy
            .evaluate(&EgressRequest::tcp(IpAddr::V4(ip), 443, None, RouteClass::General).unwrap());
        assert!(
            matches!(decision.reason, DecisionReason::ProtectedAddress(_)),
            "protected address {ip} must be denied before rules"
        );
    }

    // Protected names (localhost, .internal, metadata) are denied.
    for name in [
        "localhost",
        "kubernetes.default.svc.cluster.local",
        "metadata.google.internal",
    ] {
        let decision =
            policy.evaluate(&EgressRequest::dns_query(name, RouteClass::General).unwrap());
        assert!(
            matches!(decision.reason, DecisionReason::ProtectedName(_)),
            "protected name {name} must be denied"
        );
    }
}

#[test]
fn azure_wireserver_exact_host_is_protected_without_blocking_neighbors() {
    let policy = CompiledPolicy::open();
    let wireserver = IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16));
    let decision = policy.evaluate(&request(wireserver, 80, None, RouteClass::General));
    assert_eq!(
        decision.reason,
        DecisionReason::ProtectedAddress(AddressClass::Reserved)
    );
    assert_eq!(decision.rule_id, None);

    for neighbor in [
        Ipv4Addr::new(168, 63, 129, 15),
        Ipv4Addr::new(168, 63, 129, 17),
    ] {
        let addr = IpAddr::V4(neighbor);
        assert!(
            policy
                .evaluate(&request(addr, 443, None, RouteClass::General))
                .is_allowed(),
            "adjacent public IPv4 {neighbor} must remain allowed"
        );
    }
}
