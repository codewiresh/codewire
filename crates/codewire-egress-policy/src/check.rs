//! What a policy decides for one destination, without any I/O (#2537
//! `cw policy check`). It runs the same [`CompiledPolicy`] the brokers do and
//! names a refusal with the same [`RefusalReason`] their counters use, so the
//! answer is the same on every placement.
//!
//! A name is judged as the broker judges a guest's lookup and dial: its DNS
//! question first, then a TCP dial on the port to one of its answers. Which
//! addresses a name answers is not known offline, so the dial is decided only
//! by rules that match every address. A rule that also needs the answer
//! inside a network is reported apart, in [`PolicyCheck::allowed_within`] and
//! [`PolicyCheck::refused_within`]; the broker still refuses an answer in a
//! protected range.

use std::net::IpAddr;

use crate::hostname::{canonical_hostname, protected_name};
use crate::lease::RefusalReason;
use crate::typed::RuleProtocol;
use crate::{
    CompiledPolicy, DecisionReason, EgressProtocol, EgressRequest, PolicyAction, PolicyError,
    RouteClass, classify_address,
};

/// One destination to check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckDestination {
    Name(String),
    Address(IpAddr),
}

impl CheckDestination {
    /// An IP address, or a DNS name in canonical form.
    pub fn parse(value: &str) -> Result<Self, PolicyError> {
        if let Ok(address) = value.parse::<IpAddr>() {
            return Ok(Self::Address(address));
        }
        canonical_hostname(value)
            .map(Self::Name)
            .map_err(|detail| PolicyError::InvalidRequest {
                field: "destination",
                detail,
            })
    }
}

/// The decision for one destination and port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyCheck {
    /// `None` when allowed; otherwise the refusal's reason.
    pub refusal: Option<RefusalReason>,
    /// The rule that allows it, or the deny rule that refuses it.
    pub rule_id: Option<String>,
    /// For a name: networks that allow the dial when the name answers an
    /// address inside one, though the name alone does not.
    pub allowed_within: Vec<String>,
    /// For an allowed name: networks that refuse the dial when the name
    /// answers an address inside one.
    pub refused_within: Vec<String>,
}

impl PolicyCheck {
    pub fn is_allowed(&self) -> bool {
        self.refusal.is_none()
    }

    fn refused(reason: RefusalReason) -> Self {
        Self::refused_by_rule(reason, None)
    }

    fn refused_by_rule(reason: RefusalReason, rule_id: Option<String>) -> Self {
        Self {
            refusal: Some(reason),
            rule_id,
            allowed_within: Vec::new(),
            refused_within: Vec::new(),
        }
    }

    fn allowed(rule_id: Option<String>) -> Self {
        Self {
            refusal: None,
            rule_id,
            allowed_within: Vec::new(),
            refused_within: Vec::new(),
        }
    }
}

impl CompiledPolicy {
    /// What this policy decides for a dial to `destination` on TCP `port`.
    pub fn check(
        &self,
        destination: &CheckDestination,
        port: u16,
    ) -> Result<PolicyCheck, PolicyError> {
        self.check_protocol(destination, RuleProtocol::Tcp, port)
    }

    /// What this policy decides for a dial to `destination` on `protocol` and
    /// `port`. For UDP, policies without any UDP allow rule (including
    /// built-ins `open`, `web`, and `locked`) refuse with
    /// [`RefusalReason::UdpNotCarried`] after protected address/name checks.
    pub fn check_protocol(
        &self,
        destination: &CheckDestination,
        protocol: RuleProtocol,
        port: u16,
    ) -> Result<PolicyCheck, PolicyError> {
        let route_class = RouteClass::General;
        let egress_protocol = protocol.egress_protocol();
        match destination {
            CheckDestination::Address(address) => {
                if classify_address(*address).is_some() {
                    return Ok(PolicyCheck::refused(RefusalReason::ProtectedAddress));
                }
                if egress_protocol == EgressProtocol::Udp && (port == 53 || !self.allows_any_udp())
                {
                    return Ok(PolicyCheck::refused(RefusalReason::UdpNotCarried));
                }
                let request = match protocol {
                    RuleProtocol::Tcp => EgressRequest::tcp(*address, port, None, route_class)?,
                    RuleProtocol::Udp => EgressRequest::udp(*address, port, None, route_class)?,
                };
                let decision = self.evaluate(&request);
                if decision.is_allowed() {
                    return Ok(PolicyCheck::allowed(decision.rule_id));
                }
                if decision.reason == DecisionReason::RuleDeny {
                    return Ok(PolicyCheck::refused_by_rule(
                        RefusalReason::AddressNotAllowed,
                        decision.rule_id,
                    ));
                }
                Ok(PolicyCheck::refused(
                    if self.allows_on_another_port(&request) {
                        RefusalReason::PortNotAllowed
                    } else {
                        RefusalReason::AddressNotAllowed
                    },
                ))
            }
            CheckDestination::Name(name) => {
                if protected_name(name).is_some() {
                    return Ok(PolicyCheck::refused(RefusalReason::ProtectedAnswersOnly));
                }
                if egress_protocol == EgressProtocol::Udp && (port == 53 || !self.allows_any_udp())
                {
                    return Ok(PolicyCheck::refused(RefusalReason::UdpNotCarried));
                }
                let lookup = self.evaluate(&EgressRequest::dns_query(name, route_class)?);
                if !lookup.is_allowed() {
                    if matches!(
                        lookup.reason,
                        DecisionReason::ProtectedName(_) | DecisionReason::ProtectedAddress(_)
                    ) {
                        return Ok(PolicyCheck::refused(RefusalReason::ProtectedAnswersOnly));
                    }
                    if lookup.reason == DecisionReason::RuleDeny {
                        return Ok(PolicyCheck::refused_by_rule(
                            RefusalReason::NameNotAllowed,
                            lookup.rule_id,
                        ));
                    }
                    let dial =
                        self.judge_named_dial_protocol(name, egress_protocol, port, route_class)?;
                    if let Some((PolicyAction::Deny, rule_id)) = dial.decided_by {
                        return Ok(PolicyCheck::refused_by_rule(
                            RefusalReason::NameNotAllowed,
                            Some(rule_id),
                        ));
                    }
                    return Ok(PolicyCheck::refused(RefusalReason::NameNotAllowed));
                }
                let dial =
                    self.judge_named_dial_protocol(name, egress_protocol, port, route_class)?;
                match dial.decided_by {
                    Some((PolicyAction::Allow, rule_id)) => Ok(PolicyCheck {
                        refused_within: dial.refused_within,
                        ..PolicyCheck::allowed(Some(rule_id))
                    }),
                    Some((PolicyAction::Deny, rule_id)) => Ok(PolicyCheck::refused_by_rule(
                        RefusalReason::NameNotAllowed,
                        Some(rule_id),
                    )),
                    None => Ok(PolicyCheck {
                        allowed_within: dial.allowed_within,
                        ..PolicyCheck::refused(if dial.allowed_on_another_port {
                            RefusalReason::PortNotAllowed
                        } else {
                            RefusalReason::NameNotAllowed
                        })
                    }),
                }
            }
        }
    }
}

/// The hosts the managed GitHub credential is sent to, on [`GITHUB_PORT`].
pub const MANAGED_GITHUB_HOSTS: [&str; 2] = ["github.com", "api.github.com"];
const GITHUB_PORT: u16 = 443;

impl CompiledPolicy {
    /// Whether a rule of this policy allows a TCP dial to `name` on `port`:
    /// an allow rule for the name's lookup and an allow rule for its dial,
    /// with no deny rule against either. Never true by a default, and never
    /// by an interception binding, which lets a bound name resolve without
    /// allowing it. With no `address` the dial is judged as [`Self::check`]
    /// judges a name, by rules that match every address; with the address a
    /// broker dialled, a rule that allows that address counts too.
    /// So a policy that allows the name's lookup and only an address range
    /// for its dial is "not allowed" without an address and "allowed" for a
    /// dial inside the range. Likewise a deny rule on any network makes it
    /// "not allowed" without an address, because the name might answer
    /// inside that network; with an address the deny applies only inside it. A caller with no address, such as a credential
    /// route on the host, takes the stricter answer on purpose: its user
    /// allows the host by name.
    ///
    /// This is the question a credential asks before it is used on a host:
    /// selecting a credential must not widen a network policy (#4926).
    pub fn allows_by_rule(
        &self,
        name: &str,
        port: u16,
        address: Option<IpAddr>,
    ) -> Result<bool, PolicyError> {
        let route_class = RouteClass::General;
        let lookup = EgressRequest::dns_query(name, route_class)?;
        let Some(name) = lookup.hostname.clone() else {
            return Ok(false);
        };
        if protected_name(&name).is_some()
            || self.evaluate(&lookup).reason != DecisionReason::RuleAllow
        {
            return Ok(false);
        }
        match address {
            None => {
                let dial = self.judge_named_dial(&name, port, route_class)?;
                // A deny on a network could hold the address the name
                // answers, and no address is known here to rule that out.
                Ok(matches!(dial.decided_by, Some((PolicyAction::Allow, _)))
                    && dial.refused_within.is_empty())
            }
            Some(address) => Ok(classify_address(address).is_none()
                && self
                    .evaluate(&EgressRequest::tcp(
                        address,
                        port,
                        Some(&name),
                        route_class,
                    )?)
                    .reason
                    == DecisionReason::RuleAllow),
        }
    }

    /// Whether the managed GitHub credential may be used under this policy:
    /// a rule allows every one of [`MANAGED_GITHUB_HOSTS`] on 443. One answer
    /// for both hosts, so Git and `gh` never disagree. The credential routes
    /// on the host and through the front door both ask this, so they cannot
    /// differ.
    pub fn allows_managed_github(&self) -> bool {
        MANAGED_GITHUB_HOSTS.iter().all(|host| {
            self.allows_by_rule(host, GITHUB_PORT, None)
                .unwrap_or(false)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::BuiltinPolicy;
    use crate::typed::{AllowRule, AllowTarget, TypedPolicy};

    fn policy(rules: &[(&str, &[u16])]) -> CompiledPolicy {
        TypedPolicy::new(rules.iter().map(|(target, ports)| {
            AllowRule::new(AllowTarget::parse(target).unwrap(), ports.iter().copied()).unwrap()
        }))
        .unwrap()
        .compile()
    }

    fn check(policy: &CompiledPolicy, destination: &str, port: u16) -> Option<RefusalReason> {
        policy
            .check(&CheckDestination::parse(destination).unwrap(), port)
            .unwrap()
            .refusal
    }

    #[test]
    fn a_name_is_judged_by_its_lookup_then_its_dial_port() {
        let work = policy(&[
            ("github.com", &[22, 443]),
            ("*.npmjs.org", &[443]),
            ("185.199.108.0/22", &[443]),
        ]);
        assert_eq!(check(&work, "GitHub.com", 22), None);
        assert_eq!(check(&work, "github.com", 443), None);
        assert_eq!(
            check(&work, "github.com", 80),
            Some(RefusalReason::PortNotAllowed)
        );
        assert_eq!(check(&work, "registry.npmjs.org", 443), None);
        assert_eq!(
            check(&work, "npmjs.org", 443),
            Some(RefusalReason::NameNotAllowed),
            "a descendant pattern excludes the apex"
        );
        assert_eq!(
            check(&work, "example.com", 443),
            Some(RefusalReason::NameNotAllowed)
        );
        assert_eq!(
            check(&work, "metadata.google.internal", 80),
            Some(RefusalReason::ProtectedAnswersOnly)
        );
    }

    #[test]
    fn a_names_dial_is_decided_by_name_rules_and_cidr_rules_are_reported_apart() {
        // 8.0.0.0/8 holds every address a name's dial was once judged for; the
        // broker admits github.com:22 only when github.com answers inside it.
        let work = policy(&[("github.com", &[443]), ("8.0.0.0/8", &[22])]);
        let check = |destination: &str, port| {
            work.check(&CheckDestination::parse(destination).unwrap(), port)
                .unwrap()
        };
        let ssh = check("github.com", 22);
        assert_eq!(ssh.refusal, Some(RefusalReason::PortNotAllowed));
        assert_eq!(ssh.allowed_within, ["8.0.0.0/8"]);
        let https = check("github.com", 443);
        assert!(https.is_allowed());
        assert!(https.allowed_within.is_empty() && https.refused_within.is_empty());
        assert_eq!(
            check("8.8.8.8", 22).refusal,
            None,
            "the address itself is still judged by its CIDR rule"
        );
        let elsewhere = check("example.com", 22);
        assert_eq!(
            elsewhere.refusal,
            Some(RefusalReason::NameNotAllowed),
            "example.com has no lookup rule, so it never resolves"
        );
        assert!(elsewhere.allowed_within.is_empty());
    }

    #[test]
    fn an_address_is_judged_by_cidr_rules_and_the_protected_ranges() {
        let work = policy(&[("185.199.108.0/22", &[443])]);
        assert_eq!(check(&work, "185.199.108.153", 443), None);
        assert_eq!(
            check(&work, "185.199.108.153", 22),
            Some(RefusalReason::PortNotAllowed)
        );
        assert_eq!(
            check(&work, "8.8.8.8", 443),
            Some(RefusalReason::AddressNotAllowed)
        );
        for protected in ["10.0.0.1", "169.254.169.254", "127.0.0.1", "fc00::1"] {
            assert_eq!(
                check(&work, protected, 443),
                Some(RefusalReason::ProtectedAddress),
                "{protected}"
            );
        }
    }

    #[test]
    fn the_managed_github_credential_needs_a_rule_for_both_hosts() {
        assert!(BuiltinPolicy::Open.compile().allows_managed_github());
        assert!(!BuiltinPolicy::Locked.compile().allows_managed_github());
        assert!(
            policy(&[("github.com", &[443]), ("api.github.com", &[443])]).allows_managed_github()
        );
        assert!(
            policy(&[("github.com", &[22, 443]), ("*.github.com", &[443])]).allows_managed_github()
        );
        for (rules, why) in [
            (&[("github.com", &[443][..])][..], "one host only"),
            (
                &[("github.com", &[443]), ("api.github.com", &[22])],
                "the other host on another port",
            ),
            (
                &[("185.199.108.0/22", &[443])],
                "an address range alone resolves no name",
            ),
            (
                &[("github.com", &[443]), ("185.199.108.0/22", &[443])],
                "an address range does not stand in for the other host",
            ),
        ] {
            assert!(!policy(rules).allows_managed_github(), "{why}");
        }
    }

    #[test]
    fn allowed_by_rule_is_never_the_default_and_a_deny_rule_wins() {
        let allow = "  - id: names\n    action: allow\n    protocols: [dns, tcp]\n    ports: [53, 443]\n    destinations: [github.com, api.github.com]\n    route_classes: [general]\n";
        let document = |rules: &str| {
            crate::PolicyDocument::parse_yaml(
                format!("version: 1\ndefault: deny\nrules:\n{rules}").as_bytes(),
            )
            .unwrap()
        };
        assert!(document(allow).allows_managed_github());
        let deny = "  - id: no-api\n    action: deny\n    protocols: [tcp]\n    destinations: [api.github.com]\n    route_classes: [general]\n";
        let denied = document(&format!("{deny}{allow}"));
        assert!(!denied.allows_managed_github());
        assert!(denied.allows_by_rule("github.com", 443, None).unwrap());
        assert!(!denied.allows_by_rule("api.github.com", 443, None).unwrap());

        // A deny on a network refuses the name when no address is known to
        // rule the network out, and only inside the network when one is.
        let deny_range = "  - id: no-range\n    action: deny\n    protocols: [tcp]\n    cidrs: [185.199.108.0/22]\n    route_classes: [general]\n";
        let ranged_deny = document(&format!("{deny_range}{allow}"));
        assert!(!ranged_deny.allows_managed_github());
        assert!(!ranged_deny.allows_by_rule("github.com", 443, None).unwrap());
        assert!(
            !ranged_deny
                .allows_by_rule("github.com", 443, Some("185.199.108.153".parse().unwrap()))
                .unwrap()
        );
        assert!(
            ranged_deny
                .allows_by_rule("github.com", 443, Some("8.8.8.8".parse().unwrap()))
                .unwrap()
        );

        // With the address a broker dialled, a rule for that address counts,
        // a protected address never does, and the name still needs its own
        // lookup rule.
        let ranged = policy(&[("github.com", &[53]), ("185.199.108.0/22", &[443])]);
        let inside = "185.199.108.153".parse().unwrap();
        assert!(!ranged.allows_by_rule("github.com", 443, None).unwrap());
        assert!(
            ranged
                .allows_by_rule("github.com", 443, Some(inside))
                .unwrap()
        );
        assert!(
            !ranged
                .allows_by_rule("github.com", 443, Some("8.8.8.8".parse().unwrap()))
                .unwrap()
        );
        assert!(
            !BuiltinPolicy::Open
                .compile()
                .allows_by_rule("github.com", 443, Some("10.0.0.1".parse().unwrap()))
                .unwrap()
        );
        assert!(
            !ranged
                .allows_by_rule("example.com", 443, Some(inside))
                .unwrap()
        );
        assert!(
            !BuiltinPolicy::Locked
                .compile()
                .allows_by_rule("github.com", 443, None)
                .unwrap()
        );
    }

    #[test]
    fn the_built_ins_answer_as_the_brokers_enforce_them() {
        let open = BuiltinPolicy::Open.compile();
        assert_eq!(check(&open, "example.com", 443), None);
        assert_eq!(check(&open, "example.com", 22), None);
        assert_eq!(check(&open, "8.8.8.8", 443), None);
        assert_eq!(check(&open, "example.com", 25), None);
        let web = BuiltinPolicy::Web.compile();
        assert_eq!(check(&web, "example.com", 443), None);
        assert_eq!(check(&web, "example.com", 22), None);
        assert_eq!(
            check(&web, "example.com", 25),
            Some(RefusalReason::PortNotAllowed)
        );
        let locked = BuiltinPolicy::Locked.compile();
        assert_eq!(
            check(&locked, "example.com", 443),
            Some(RefusalReason::NameNotAllowed)
        );
        assert_eq!(
            check(&locked, "8.8.8.8", 443),
            Some(RefusalReason::AddressNotAllowed)
        );
    }

    #[test]
    fn check_names_the_deny_rule_when_it_refuses() {
        use crate::typed::DenyRule;

        let target = |value: &str| AllowTarget::parse(value).unwrap();
        // Starting from locked (no allow rules) with a deny rule.
        let locked_deny = TypedPolicy::default()
            .with_deny_rules([
                DenyRule::new(target("api.anthropic.com"), [443]).unwrap(),
                DenyRule::new(target("185.199.108.0/22"), [443]).unwrap(),
            ])
            .unwrap();
        let compiled = locked_deny.compile();
        let refused_name = compiled
            .check(&CheckDestination::parse("api.anthropic.com").unwrap(), 443)
            .unwrap();
        assert_eq!(refused_name.refusal, Some(RefusalReason::NameNotAllowed));
        let matched = locked_deny
            .deny_rule_for_id(refused_name.rule_id.as_deref().unwrap())
            .unwrap();
        assert_eq!(matched.target().to_string(), "api.anthropic.com");

        // Another port on the same host has no deny rule.
        let default_denied = compiled
            .check(&CheckDestination::parse("api.anthropic.com").unwrap(), 80)
            .unwrap();
        assert_eq!(default_denied.refusal, Some(RefusalReason::NameNotAllowed));
        assert_eq!(default_denied.rule_id, None);

        // A CIDR deny rule names itself for addresses inside it.
        let refused_addr = compiled
            .check(&CheckDestination::parse("185.199.108.153").unwrap(), 443)
            .unwrap();
        assert_eq!(refused_addr.refusal, Some(RefusalReason::AddressNotAllowed));
        assert_eq!(
            locked_deny
                .deny_rule_for_id(refused_addr.rule_id.as_deref().unwrap())
                .unwrap()
                .target()
                .to_string(),
            "185.199.108.0/22"
        );

        // When an allow rule matches, the deny rule still wins and is named.
        let mixed = locked_deny
            .with_rules([
                AllowRule::new(target("*.anthropic.com"), [80, 443]).unwrap(),
                AllowRule::new(target("185.199.108.0/22"), [80, 443]).unwrap(),
            ])
            .unwrap();
        let mixed_compiled = mixed.compile();
        let overridden_name = mixed_compiled
            .check(&CheckDestination::parse("api.anthropic.com").unwrap(), 443)
            .unwrap();
        assert_eq!(overridden_name.refusal, Some(RefusalReason::NameNotAllowed));
        assert_eq!(
            mixed
                .deny_rule_for_id(overridden_name.rule_id.as_deref().unwrap())
                .unwrap()
                .target()
                .to_string(),
            "api.anthropic.com"
        );
        let overridden_addr = mixed_compiled
            .check(&CheckDestination::parse("185.199.108.153").unwrap(), 443)
            .unwrap();
        assert_eq!(
            overridden_addr.refusal,
            Some(RefusalReason::AddressNotAllowed)
        );
        assert!(overridden_addr.rule_id.is_some());
    }

    #[test]
    fn udp_check_refuses_builtins_and_tcp_only_policies_and_evaluates_opt_in_udp() {
        for builtin in [
            BuiltinPolicy::Open,
            BuiltinPolicy::Web,
            BuiltinPolicy::Locked,
        ] {
            let compiled = builtin.compile();
            assert_eq!(
                compiled
                    .check_protocol(
                        &CheckDestination::parse("1.1.1.1").unwrap(),
                        RuleProtocol::Udp,
                        3478,
                    )
                    .unwrap()
                    .refusal,
                Some(RefusalReason::UdpNotCarried),
                "{builtin}"
            );
            assert_eq!(
                compiled
                    .check_protocol(
                        &CheckDestination::parse("10.0.0.1").unwrap(),
                        RuleProtocol::Udp,
                        3478,
                    )
                    .unwrap()
                    .refusal,
                Some(RefusalReason::ProtectedAddress),
                "{builtin}"
            );
        }

        let udp_policy = TypedPolicy::new([
            AllowRule::new_udp(AllowTarget::parse("stun.example.org").unwrap(), [3478]).unwrap(),
            AllowRule::new_udp(AllowTarget::parse("8.0.0.0/8").unwrap(), [51820]).unwrap(),
        ])
        .unwrap()
        .compile();

        assert!(
            udp_policy
                .check_protocol(
                    &CheckDestination::parse("stun.example.org").unwrap(),
                    RuleProtocol::Udp,
                    3478,
                )
                .unwrap()
                .is_allowed()
        );
        assert_eq!(
            udp_policy
                .check_protocol(
                    &CheckDestination::parse("stun.example.org").unwrap(),
                    RuleProtocol::Udp,
                    443,
                )
                .unwrap()
                .refusal,
            Some(RefusalReason::PortNotAllowed)
        );
        assert!(
            udp_policy
                .check_protocol(
                    &CheckDestination::parse("8.8.8.8").unwrap(),
                    RuleProtocol::Udp,
                    51820,
                )
                .unwrap()
                .is_allowed()
        );
        assert_eq!(
            udp_policy
                .check_protocol(
                    &CheckDestination::parse("169.254.169.254").unwrap(),
                    RuleProtocol::Udp,
                    51820,
                )
                .unwrap()
                .refusal,
            Some(RefusalReason::ProtectedAddress)
        );
        // External UDP port 53 is always refused even when UDP is opted in.
        assert_eq!(
            udp_policy
                .check_protocol(
                    &CheckDestination::parse("8.8.8.8").unwrap(),
                    RuleProtocol::Udp,
                    53,
                )
                .unwrap()
                .refusal,
            Some(RefusalReason::UdpNotCarried)
        );
        assert_eq!(
            udp_policy
                .check_protocol(
                    &CheckDestination::parse("stun.example.org").unwrap(),
                    RuleProtocol::Udp,
                    53,
                )
                .unwrap()
                .refusal,
            Some(RefusalReason::UdpNotCarried)
        );

        // Policy-level allow_public_udp allows arbitrary public UDP ports while
        // still refusing protected addresses, port 53, and default-deny TCP.
        let public_udp = TypedPolicy::default()
            .with_allow_public_udp(true)
            .with_deny_rules([crate::typed::DenyRule::new_udp(
                AllowTarget::parse("1.1.1.1").unwrap(),
                [3478],
            )
            .unwrap()])
            .unwrap()
            .compile();
        assert!(
            public_udp
                .check_protocol(
                    &CheckDestination::parse("8.8.8.8").unwrap(),
                    RuleProtocol::Udp,
                    19302,
                )
                .unwrap()
                .is_allowed()
        );
        assert!(
            public_udp
                .check_protocol(
                    &CheckDestination::parse("2606:4700:4700::1111").unwrap(),
                    RuleProtocol::Udp,
                    51820,
                )
                .unwrap()
                .is_allowed()
        );
        assert_eq!(
            public_udp
                .check_protocol(
                    &CheckDestination::parse("10.0.0.1").unwrap(),
                    RuleProtocol::Udp,
                    3478,
                )
                .unwrap()
                .refusal,
            Some(RefusalReason::ProtectedAddress)
        );
        assert_eq!(
            public_udp
                .check_protocol(
                    &CheckDestination::parse("8.8.8.8").unwrap(),
                    RuleProtocol::Udp,
                    53,
                )
                .unwrap()
                .refusal,
            Some(RefusalReason::UdpNotCarried)
        );
        assert_eq!(
            public_udp
                .check_protocol(
                    &CheckDestination::parse("1.1.1.1").unwrap(),
                    RuleProtocol::Udp,
                    3478,
                )
                .unwrap()
                .refusal,
            Some(RefusalReason::AddressNotAllowed)
        );
        assert_eq!(
            public_udp
                .check(&CheckDestination::parse("8.8.8.8").unwrap(), 443)
                .unwrap()
                .refusal,
            Some(RefusalReason::AddressNotAllowed)
        );
    }
}
