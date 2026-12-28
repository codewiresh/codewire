use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};

use crate::host_addresses::HostAddressSet;
use crate::intercept::{InterceptBinding, InterceptSet, InterceptSuffix};
use crate::lease::{
    DnsAddress, DnsResolution, EgressLeaseTable, LeaseInstant, RefusalReason, UdpVerdict,
};
use crate::{BuiltinPolicy, CompiledPolicy, DecisionReason, PolicyDocument, RouteClass};

const PUBLIC_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
const SECOND_PUBLIC_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35));
const INTERCEPTED_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(104, 18, 32, 7));

fn parse_policy(yaml: &str) -> CompiledPolicy {
    PolicyDocument::parse_yaml(yaml.as_bytes()).expect("test policy YAML must compile")
}

fn broad_udp_policy() -> CompiledPolicy {
    parse_policy(
        r#"
version: 1
default: deny
rules:
  - id: allow-dns
    action: allow
    protocols: [dns]
    ports: [53]
    destinations: ["*"]
    route_classes: [general]
  - id: allow-udp-all
    action: allow
    protocols: [udp]
    cidrs: [0.0.0.0/0, "::/0"]
    route_classes: [general]
"#,
    )
}

fn named_udp_policy() -> CompiledPolicy {
    parse_policy(
        r#"
version: 1
default: deny
rules:
  - id: allow-dns
    action: allow
    protocols: [dns]
    ports: [53]
    destinations: ["stun.example.org"]
    route_classes: [general]
  - id: allow-stun-udp
    action: allow
    protocols: [udp]
    ports: [3478]
    destinations: ["stun.example.org"]
    route_classes: [general]
"#,
    )
}

fn resolve_single(
    table: &mut EgressLeaseTable,
    name: &str,
    address: IpAddr,
    ttl_seconds: u32,
    now: LeaseInstant,
) {
    let resolution = DnsResolution::new(
        Vec::new(),
        vec![DnsAddress::new(address, ttl_seconds).unwrap()],
    )
    .unwrap();
    table
        .admit_resolution(name, RouteClass::General, resolution, now)
        .unwrap()
        .expect("resolution should be admitted");
}

#[test]
fn builtins_keep_non_dns_udp_refused_as_udp_not_carried() {
    for builtin in BuiltinPolicy::ALL {
        let policy = builtin.compile();
        assert!(!policy.allows_any_udp(), "{builtin} must not opt into UDP");
        let mut table = EgressLeaseTable::new(policy);
        let refusal = table
            .admit_udp(PUBLIC_IP, 3478, RouteClass::General, LeaseInstant::ZERO)
            .unwrap()
            .expect_err("built-in policy must refuse non-DNS UDP");
        assert_eq!(refusal.reason, RefusalReason::UdpNotCarried);
        assert_eq!(table.refusal_counts().get(RefusalReason::UdpNotCarried), 1);
    }
}

#[test]
fn protected_and_refused_host_addresses_are_refused_identically_to_tcp() {
    let host_addresses = HostAddressSet::new([], [PUBLIC_IP]).unwrap();

    let mut table = EgressLeaseTable::new(broad_udp_policy());
    table.set_host_addresses(host_addresses);
    for blocked in [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 96, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        PUBLIC_IP,
    ] {
        let refusal = table
            .admit_udp(blocked, 3478, RouteClass::General, LeaseInstant::ZERO)
            .unwrap()
            .expect_err("protected or refused address must be blocked for UDP");
        assert_eq!(
            refusal.reason,
            RefusalReason::ProtectedAddress,
            "address {blocked}"
        );
    }
    assert_eq!(
        table.refusal_counts().get(RefusalReason::ProtectedAddress),
        6
    );

    // An unprotected public address is admitted under the opt-in UDP policy.
    let admission = table
        .admit_udp(
            SECOND_PUBLIC_IP,
            3478,
            RouteClass::General,
            LeaseInstant::ZERO,
        )
        .unwrap()
        .expect("unprotected public address should be admitted");
    assert_eq!(admission.address(), SECOND_PUBLIC_IP);
    assert_eq!(admission.port(), 3478);
    assert_eq!(admission.hostname(), None);
}

#[test]
fn intercepted_host_udp_443_is_refused_even_under_broad_udp_allow() {
    let mut table = EgressLeaseTable::new(broad_udp_policy());
    let intercepts = InterceptSet::with_suffixes(
        [
            InterceptBinding::new("api.openai.com", 443).unwrap(),
            InterceptBinding::new("github.com", 443).unwrap(),
        ],
        [InterceptSuffix::new("chatgpt.com", 443).unwrap()],
    )
    .unwrap();
    table.replace_intercepts(
        intercepts,
        std::iter::empty::<(u64, &crate::lease::TcpAdmission)>(),
        LeaseInstant::ZERO,
    );

    let now = LeaseInstant::from_millis(1_000);
    resolve_single(&mut table, "api.openai.com", INTERCEPTED_IP, 120, now);
    resolve_single(&mut table, "ab.chatgpt.com", SECOND_PUBLIC_IP, 120, now);

    // UDP 443 to exact intercepted host is refused so HTTP/3 falls back to TCP.
    let refusal = table
        .admit_udp(INTERCEPTED_IP, 443, RouteClass::General, now)
        .unwrap()
        .expect_err("UDP 443 to intercepted host must be refused");
    assert_eq!(refusal.reason, RefusalReason::UdpNotCarried);
    assert_eq!(refusal.decision.reason, DecisionReason::InterceptBinding);

    // UDP 443 to suffix-intercepted host is also refused.
    let suffix_refusal = table
        .admit_udp(SECOND_PUBLIC_IP, 443, RouteClass::General, now)
        .unwrap()
        .expect_err("UDP 443 to suffix-intercepted host must be refused");
    assert_eq!(suffix_refusal.reason, RefusalReason::UdpNotCarried);
    assert_eq!(
        suffix_refusal.decision.reason,
        DecisionReason::InterceptBinding
    );

    // Even after the lease expires (within grace window), UDP 443 stays refused.
    let after_expiry = LeaseInstant::from_millis(200_000);
    let grace_refusal = table
        .admit_udp(INTERCEPTED_IP, 443, RouteClass::General, after_expiry)
        .unwrap()
        .expect_err("UDP 443 must remain refused while intercepted lease is in grace");
    assert_eq!(grace_refusal.reason, RefusalReason::UdpNotCarried);
    assert_eq!(
        grace_refusal.decision.reason,
        DecisionReason::InterceptBinding
    );

    // A leased non-intercepted host on port 443 is still allowed under broad
    // UDP policy, while unleased direct-IP UDP 443 is refused while port 443
    // is in InterceptSet.
    resolve_single(&mut table, "example.com", PUBLIC_IP, 120, now);
    let allowed = table
        .admit_udp(PUBLIC_IP, 443, RouteClass::General, now)
        .unwrap()
        .expect("UDP 443 to leased non-intercepted host should be allowed under broad UDP policy");
    assert_eq!(allowed.address(), PUBLIC_IP);
    assert_eq!(allowed.port(), 443);
}

#[test]
fn named_udp_rule_uses_dns_lease_attribution_port_checks_and_readmission() {
    let mut table = EgressLeaseTable::new(named_udp_policy());
    let t0 = LeaseInstant::from_millis(1_000);

    // Without DNS lease, direct IP is refused as AddressNotAllowed.
    let no_lease = table
        .admit_udp(PUBLIC_IP, 3478, RouteClass::General, t0)
        .unwrap()
        .expect_err("named UDP rule requires DNS lease");
    assert_eq!(no_lease.reason, RefusalReason::AddressNotAllowed);

    resolve_single(&mut table, "stun.example.org", PUBLIC_IP, 60, t0);

    // Active lease on allowed port succeeds with hostname attribution.
    let admitted = table
        .admit_udp(PUBLIC_IP, 3478, RouteClass::General, t0)
        .unwrap()
        .expect("active lease on allowed port should succeed");
    assert_eq!(admitted.hostname(), Some("stun.example.org"));
    assert_eq!(admitted.port(), 3478);

    // Wrong port on leased name returns PortNotAllowed.
    let wrong_port = table
        .admit_udp(PUBLIC_IP, 9999, RouteClass::General, t0)
        .unwrap()
        .expect_err("disallowed UDP port must be refused");
    assert_eq!(wrong_port.reason, RefusalReason::PortNotAllowed);

    // After lease expiry (within grace), admit_udp_or_expired returns LeaseExpired
    // and readmit_expired_udp refreshes and admits it.
    let t_expired = LeaseInstant::from_millis(90_000);
    let expired = match table
        .admit_udp_or_expired(PUBLIC_IP, 3478, RouteClass::General, t_expired)
        .unwrap()
    {
        UdpVerdict::LeaseExpired(expired) => expired,
        other => panic!("expected LeaseExpired, got {other:?}"),
    };
    let refreshed =
        DnsResolution::new(Vec::new(), vec![DnsAddress::new(PUBLIC_IP, 60).unwrap()]).unwrap();
    let readmitted = table
        .readmit_expired_udp(expired, Some(refreshed), t_expired)
        .unwrap()
        .expect("readmission with matching IP should succeed");
    assert_eq!(readmitted.hostname(), Some("stun.example.org"));
}

#[test]
fn still_admits_udp_invalidates_flow_when_policy_or_intercept_tightens() {
    let mut table = EgressLeaseTable::new(broad_udp_policy());
    let now = LeaseInstant::from_millis(1_000);
    resolve_single(&mut table, "api.openai.com", INTERCEPTED_IP, 120, now);

    let admission = table
        .admit_udp(INTERCEPTED_IP, 443, RouteClass::General, now)
        .unwrap()
        .expect("allowed before interception is bound");
    assert!(table.still_admits_udp(&admission));

    // Binding interception on port 443 revokes the active UDP 443 flow.
    let intercepts =
        InterceptSet::new([InterceptBinding::new("api.openai.com", 443).unwrap()]).unwrap();
    table.replace_intercepts(
        intercepts,
        std::iter::empty::<(u64, &crate::lease::TcpAdmission)>(),
        now,
    );
    assert!(!table.still_admits_udp(&admission));

    // Replacing policy with `open` (TCP+DNS only) revokes non-intercepted UDP too.
    let other = table
        .admit_udp(PUBLIC_IP, 3478, RouteClass::General, now)
        .unwrap()
        .expect("allowed under broad UDP policy");
    assert!(table.still_admits_udp(&other));
    table.replace_policy(
        CompiledPolicy::open(),
        std::iter::empty::<(u64, &crate::lease::TcpAdmission)>(),
        now,
    );
    assert!(!table.still_admits_udp(&other));
}

#[test]
fn replace_intercepts_and_policy_report_revoked_established_udp_flows() {
    use crate::lease::EstablishedFlow;

    let mut table = EgressLeaseTable::new(broad_udp_policy());
    let now = LeaseInstant::from_millis(1_000);
    resolve_single(&mut table, "api.openai.com", INTERCEPTED_IP, 120, now);

    let quic = table
        .admit_udp(INTERCEPTED_IP, 443, RouteClass::General, now)
        .unwrap()
        .expect("allowed before interception is bound");
    let stun = table
        .admit_udp(PUBLIC_IP, 3478, RouteClass::General, now)
        .unwrap()
        .expect("allowed under broad UDP policy");

    let intercepts =
        InterceptSet::new([InterceptBinding::new("api.openai.com", 443).unwrap()]).unwrap();
    let intercept_replacement = table.replace_intercepts(
        intercepts,
        [
            ("quic", EstablishedFlow::from(&quic)),
            ("stun", EstablishedFlow::from(&stun)),
        ],
        now,
    );
    assert_eq!(intercept_replacement.reset_flows(), ["quic"]);

    let policy_replacement = table.replace_policy(
        CompiledPolicy::open(),
        [("stun", EstablishedFlow::from(&stun))],
        now,
    );
    assert_eq!(policy_replacement.refused_flows(), ["stun"]);
}

#[test]
fn udp_not_carried_precedes_protected_address_when_policy_disallows_udp() {
    let protected_targets = [
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 10)),
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        PUBLIC_IP,
    ];
    let host_addresses = HostAddressSet::new([], [PUBLIC_IP]).unwrap();

    // (a) Built-in policies do not carry outbound UDP, so UDP probes to
    // protected or host-refused addresses are strictly refused as
    // `UdpNotCarried` rather than `ProtectedAddress`.
    for builtin in BuiltinPolicy::ALL {
        let policy = builtin.compile();
        assert!(!policy.allows_any_udp(), "{builtin} must not opt into UDP");
        let mut table = EgressLeaseTable::new(policy);
        table.set_host_addresses(host_addresses.clone());
        for target in protected_targets {
            let refusal = table
                .admit_udp(target, 56_991, RouteClass::General, LeaseInstant::ZERO)
                .unwrap()
                .expect_err("non-UDP policy must refuse UDP to protected address");
            assert_eq!(
                refusal.reason,
                RefusalReason::UdpNotCarried,
                "{builtin} target {target}"
            );
        }
        assert_eq!(
            table.refusal_counts().get(RefusalReason::ProtectedAddress),
            0,
            "{builtin} must not count non-carried UDP as protected_address"
        );
        assert_eq!(
            table.refusal_counts().get(RefusalReason::UdpNotCarried),
            protected_targets.len() as u64,
            "{builtin} must count all refused probes as udp_not_carried"
        );
    }

    // (b) Once a policy opts into outbound UDP, protected and host-refused
    // addresses are strictly refused with `ProtectedAddress`.
    let mut udp_table = EgressLeaseTable::new(broad_udp_policy());
    udp_table.set_host_addresses(host_addresses);
    for target in protected_targets {
        let refusal = udp_table
            .admit_udp(target, 56_991, RouteClass::General, LeaseInstant::ZERO)
            .unwrap()
            .expect_err("UDP-enabled policy must refuse protected address");
        assert_eq!(
            refusal.reason,
            RefusalReason::ProtectedAddress,
            "UDP-enabled target {target}"
        );
    }
    assert_eq!(
        udp_table
            .refusal_counts()
            .get(RefusalReason::ProtectedAddress),
        protected_targets.len() as u64
    );
}

#[test]
fn platform_peers_never_admit_udp() {
    let policy = CompiledPolicy::locked_with_platform_peers(&[SocketAddrV4::new(
        Ipv4Addr::new(10, 96, 0, 10),
        8089,
    )])
    .expect("platform peer policy compiles");
    assert!(!policy.allows_any_udp());
    let mut table = EgressLeaseTable::new(policy);
    let refusal = table
        .admit_udp(
            IpAddr::V4(Ipv4Addr::new(10, 96, 0, 10)),
            8089,
            RouteClass::General,
            LeaseInstant::ZERO,
        )
        .unwrap()
        .expect_err("platform peers are TCP-only and must refuse UDP");
    assert_eq!(refusal.reason, RefusalReason::UdpNotCarried);
}

#[test]
fn unleased_udp_on_any_intercepted_port_is_refused_under_broad_cidrs() {
    let mut table = EgressLeaseTable::new(broad_udp_policy());
    let now = LeaseInstant::from_millis(1_000);
    // Intercept both standard 443 and a non-443 host-bound secret port (8443),
    // plus a suffix-bound port (9443).
    table.replace_intercepts(
        InterceptSet::with_suffixes(
            [
                InterceptBinding::new("api.anthropic.com", 443).unwrap(),
                InterceptBinding::new("secret.example.com", 8443).unwrap(),
            ],
            [InterceptSuffix::new("chatgpt.com", 9443).unwrap()],
        )
        .unwrap(),
        std::iter::empty::<((), crate::lease::EstablishedFlow<'_>)>(),
        now,
    );

    // Unleased direct-IP UDP on any intercepted port (443, 8443, 9443) is
    // refused under 0.0.0.0/0, while a non-intercepted port (3478) is allowed.
    for port in [443, 8443, 9443] {
        let refusal = table
            .admit_udp(PUBLIC_IP, port, RouteClass::General, now)
            .unwrap()
            .expect_err("unleased direct-IP UDP on intercepted port must be refused");
        assert_eq!(refusal.reason, RefusalReason::UdpNotCarried, "port {port}");
        assert_eq!(refusal.decision.reason, DecisionReason::InterceptBinding);
    }
    assert!(
        table
            .admit_udp(PUBLIC_IP, 3478, RouteClass::General, now)
            .unwrap()
            .is_ok()
    );

    // A non-intercepted host with an active DNS lease on that port IS allowed.
    resolve_single(&mut table, "cloudflare.com", SECOND_PUBLIC_IP, 120, now);
    let admitted = table
        .admit_udp(SECOND_PUBLIC_IP, 443, RouteClass::General, now)
        .unwrap()
        .expect("leased non-intercepted host on port 443 should be allowed");
    assert_eq!(admitted.hostname(), Some("cloudflare.com"));

    // The canonical allow-public-udp rule also never bypasses the unleased guard.
    let canonical_public_udp = parse_policy(
        r#"
version: 1
default: deny
rules:
  - id: allow-public-udp
    action: allow
    protocols: [udp]
    cidrs: [0.0.0.0/0, "::/0"]
    route_classes: [general]
"#,
    );
    let mut public_table = EgressLeaseTable::new(canonical_public_udp);
    public_table.replace_intercepts(
        InterceptSet::new([InterceptBinding::new("secret.example.com", 8443).unwrap()]).unwrap(),
        std::iter::empty::<((), crate::lease::EstablishedFlow<'_>)>(),
        now,
    );
    let refusal = public_table
        .admit_udp(PUBLIC_IP, 8443, RouteClass::General, now)
        .unwrap()
        .expect_err("allow-public-udp must not bypass unleased intercepted-port guard");
    assert_eq!(refusal.reason, RefusalReason::UdpNotCarried);
    assert_eq!(refusal.decision.reason, DecisionReason::InterceptBinding);
}

#[test]
fn explicit_narrow_cidr_allows_unleased_non_intercepted_ip_but_never_intercepted_lease() {
    let narrow_policy = parse_policy(&format!(
        r#"
version: 1
default: deny
rules:
  - id: allow-dns
    action: allow
    protocols: [dns]
    ports: [53]
    destinations: ["*"]
    route_classes: [general]
  - id: allow-narrow-udp
    action: allow
    protocols: [udp]
    ports: [8443]
    cidrs: ["{PUBLIC_IP}/32", "{INTERCEPTED_IP}/32"]
    route_classes: [general]
"#
    ));
    let mut table = EgressLeaseTable::new(narrow_policy);
    let now = LeaseInstant::from_millis(1_000);
    table.replace_intercepts(
        InterceptSet::new([InterceptBinding::new("secret.example.com", 8443).unwrap()]).unwrap(),
        std::iter::empty::<((), crate::lease::EstablishedFlow<'_>)>(),
        now,
    );

    // Unleased IP covered by an explicit narrow CIDR rule is allowed.
    let admitted = table
        .admit_udp(PUBLIC_IP, 8443, RouteClass::General, now)
        .unwrap()
        .expect("explicit narrow CIDR should allow unleased non-intercepted IP");
    assert_eq!(admitted.hostname(), None);

    // An IP holding an intercepted lease is ALWAYS refused even with a narrow /32 CIDR.
    resolve_single(&mut table, "secret.example.com", INTERCEPTED_IP, 120, now);
    let refusal = table
        .admit_udp(INTERCEPTED_IP, 8443, RouteClass::General, now)
        .unwrap()
        .expect_err("intercepted lease must beat even an explicit narrow CIDR");
    assert_eq!(refusal.reason, RefusalReason::UdpNotCarried);
    assert_eq!(refusal.decision.reason, DecisionReason::InterceptBinding);
}

#[test]
fn replace_intercepts_revokes_unleased_broad_cidr_udp_flow_on_newly_intercepted_port() {
    use crate::lease::EstablishedFlow;

    let mut table = EgressLeaseTable::new(broad_udp_policy());
    let now = LeaseInstant::from_millis(1_000);
    let unleased = table
        .admit_udp(PUBLIC_IP, 8443, RouteClass::General, now)
        .unwrap()
        .expect("allowed before port 8443 is intercepted");
    assert_eq!(unleased.hostname(), None);

    let replacement = table.replace_intercepts(
        InterceptSet::new([InterceptBinding::new("secret.example.com", 8443).unwrap()]).unwrap(),
        [("unleased", EstablishedFlow::from(&unleased))],
        now,
    );
    assert_eq!(replacement.reset_flows(), ["unleased"]);
    assert!(!table.still_admits_udp(&unleased));
}

#[test]
fn external_udp_port_53_is_always_refused_even_under_broad_udp_policy() {
    let mut table = EgressLeaseTable::new(broad_udp_policy());
    let now = LeaseInstant::from_millis(1_000);
    let refusal = table
        .admit_udp(PUBLIC_IP, 53, RouteClass::General, now)
        .unwrap()
        .expect_err("raw workload UDP port 53 must always be refused");
    assert_eq!(refusal.reason, RefusalReason::UdpNotCarried);
}
