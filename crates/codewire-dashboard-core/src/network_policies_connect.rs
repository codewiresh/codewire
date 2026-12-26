//! The Network policies pages' reads and changes (#5114): the organization's
//! stored policies through `NetworkPolicyService`, as the signed-in member,
//! and a destination checked with the engine `cw --cloud policy check` uses.

use std::net::IpAddr;

use axum::http::HeaderValue;
use codewire_egress_policy::check::CheckDestination;
use codewire_egress_policy::typed::{AllowRule, AllowTarget, RuleProtocol, TypedPolicy};
use codewire_egress_policy::{BuiltinPolicy, DEFAULT_ALLOW_PORTS};
use codewire_proto::codewire::v1::__buffa::oneof::{network_policy_selector, network_policy_usage};
use codewire_proto::codewire::v1::{
    CreateNetworkPolicyRequest, DeleteNetworkPolicyRequest, GetNetworkPolicyRequest,
    GetNetworkPolicyResponse, ListNetworkPoliciesRequest, ListNetworkPoliciesResponse,
    NetworkPolicy, NetworkPolicyProtocol, NetworkPolicyRule, NetworkPolicySelector,
    NetworkPolicyServiceClient, NetworkPolicyUsage, UpdateEnvironmentNetworkPolicyRequest,
    UpdateNetworkPolicyRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{organization_connect::past_time, state::AppState, transport::BrowserTransport};

/// The port a check uses when none is given, as `cw policy check` does.
pub const DEFAULT_CHECK_PORT: u16 = 443;

/// One stored policy at its current revision, as the pages show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRow {
    pub id: String,
    pub name: String,
    pub revision: u32,
    pub digest: String,
    pub rules: Vec<RuleRow>,
    pub allow_public_udp: bool,
    /// "4 minutes ago".
    pub saved: String,
    pub usage: Usage,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleRow {
    pub target: String,
    pub ports: Vec<u32>,
    pub protocol: RuleProtocol,
}

impl RuleRow {
    /// `docs.rs (443)`, `*.crates.io (22, 80, 443)`, or `udp:stun.example.org (3478)`.
    pub fn summary(&self) -> String {
        let ports: Vec<String> = self.ports.iter().map(u32::to_string).collect();
        match self.protocol {
            RuleProtocol::Tcp => format!("{} ({})", self.target, ports.join(", ")),
            RuleProtocol::Udp => format!("udp:{} ({})", self.target, ports.join(", ")),
        }
    }

    /// `port 443`, `ports 22, 80, 443`, or `UDP port 3478`.
    pub fn ports_text(&self) -> String {
        let ports: Vec<String> = self.ports.iter().map(u32::to_string).collect();
        let noun = if self.ports.len() == 1 {
            "port"
        } else {
            "ports"
        };
        match self.protocol {
            RuleProtocol::Tcp => format!("{noun} {}", ports.join(", ")),
            RuleProtocol::Udp => format!("UDP {noun} {}", ports.join(", ")),
        }
    }
}

/// How many hosted Sandboxes select one thing, and the first names.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub sandboxes: u32,
    pub names: Vec<String>,
}

impl Usage {
    /// How many more select it than the names show.
    pub fn more(&self) -> u32 {
        self.sandboxes
            .saturating_sub(u32::try_from(self.names.len()).unwrap_or(u32::MAX))
    }
}

/// The organization's policies and what its Sandboxes select.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PolicyList {
    pub policies: Vec<PolicyRow>,
    /// Counts Sandboxes that select nothing too: `open` is the default.
    pub open: Usage,
    pub web: Usage,
    pub locked: Usage,
    /// Whether this deployment enforces hosted network policies.
    pub hosted_policies_enforced: bool,
}

/// One stored policy read from the platform, with whether this deployment
/// enforces hosted network policies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyDetail {
    pub policy: PolicyRow,
    pub hosted_policies_enforced: bool,
}

/// An allowed destination as the user typed it, before the store judges it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuleInput {
    pub target: String,
    /// Empty means 22, 80 and 443 for TCP; UDP rules require explicit ports.
    pub ports: Vec<u32>,
    pub protocol: RuleProtocol,
}

/// A check's answer in the CLI's words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckAnswer {
    /// `static.crates.io:443`.
    pub destination: String,
    pub allowed: bool,
    /// The engine's own words: "when the name answers public addresses" for
    /// an allowed name, or the refusal's reason, such as "name not allowed".
    pub detail: String,
    /// "Also allowed if the name resolves within …", when that applies.
    pub within: String,
}

impl CheckAnswer {
    /// Runtime note shown when an allowed UDP check targets port 443.
    pub fn intercepted_udp_443_note(&self) -> Option<&'static str> {
        (self.allowed
            && self.destination.starts_with("udp:")
            && self.destination.ends_with(":443"))
        .then_some(
            "UDP port 443 to credential-intercepted hosts is always refused at runtime so HTTP/3 clients fall back to intercepted TCP HTTPS.",
        )
    }
}

fn client(state: &AppState, cookie: HeaderValue) -> NetworkPolicyServiceClient<BrowserTransport> {
    NetworkPolicyServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone())
            .with_default_timeout(std::time::Duration::from_secs(10)),
    )
}

fn by_name(name: &str) -> NetworkPolicySelector {
    NetworkPolicySelector {
        selector: Some(network_policy_selector::Selector::Name(name.to_owned())),
        ..Default::default()
    }
}

fn proto_rules(rules: &[RuleInput]) -> Vec<NetworkPolicyRule> {
    rules
        .iter()
        .map(|rule| NetworkPolicyRule {
            target: rule.target.clone(),
            ports: if rule.ports.is_empty() && rule.protocol == RuleProtocol::Tcp {
                DEFAULT_ALLOW_PORTS.map(u32::from).to_vec()
            } else {
                rule.ports.clone()
            },
            protocol: match rule.protocol {
                RuleProtocol::Tcp => NetworkPolicyProtocol::NETWORK_POLICY_PROTOCOL_TCP,
                RuleProtocol::Udp => NetworkPolicyProtocol::NETWORK_POLICY_PROTOCOL_UDP,
            }
            .into(),
            ..Default::default()
        })
        .collect()
}

fn policy_row(policy: &NetworkPolicy, usage: Usage) -> PolicyRow {
    PolicyRow {
        id: policy.id.clone(),
        name: policy.name.clone(),
        revision: policy.revision,
        digest: policy.digest.clone(),
        rules: policy
            .rules
            .iter()
            .map(|rule| RuleRow {
                target: rule.target.clone(),
                ports: rule.ports.clone(),
                protocol: match rule.protocol.as_known() {
                    Some(NetworkPolicyProtocol::NETWORK_POLICY_PROTOCOL_UDP) => RuleProtocol::Udp,
                    _ => RuleProtocol::Tcp,
                },
            })
            .collect(),
        allow_public_udp: policy.allow_public_udp,
        saved: policy
            .created_at
            .as_option()
            .map(|at| past_time(at.seconds))
            .unwrap_or_default(),
        usage,
    }
}

fn usage_of(usage: &NetworkPolicyUsage) -> Usage {
    Usage {
        sandboxes: usage.environments,
        names: usage.names.clone(),
    }
}

pub async fn update_sandbox(
    state: &AppState,
    cookie: HeaderValue,
    request: UpdateEnvironmentNetworkPolicyRequest,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .update_environment_network_policy(request)
        .await?;
    Ok(())
}

fn policy_list_from_response(response: ListNetworkPoliciesResponse) -> PolicyList {
    let mut list = PolicyList {
        hosted_policies_enforced: response.hosted_policies_enforced,
        ..Default::default()
    };
    let mut stored = std::collections::HashMap::new();
    for usage in &response.usage {
        match &usage.selection {
            Some(network_policy_usage::Selection::PolicyId(id)) => {
                stored.insert(id.clone(), usage_of(usage));
            }
            Some(network_policy_usage::Selection::Builtin(name)) => {
                match BuiltinPolicy::from_name(name) {
                    Some(BuiltinPolicy::Open) => list.open = usage_of(usage),
                    Some(BuiltinPolicy::Web) => list.web = usage_of(usage),
                    Some(BuiltinPolicy::Locked) => list.locked = usage_of(usage),
                    None => {}
                }
            }
            None => {}
        }
    }
    list.policies = response
        .policies
        .iter()
        .map(|policy| policy_row(policy, stored.remove(&policy.id).unwrap_or_default()))
        .collect();
    list
}

fn policy_detail_from_response(
    response: GetNetworkPolicyResponse,
) -> Result<PolicyDetail, ConnectError> {
    let hosted_policies_enforced = response.hosted_policies_enforced;
    let policy = response.policy.into_option().ok_or_else(|| {
        ConnectError::new(
            connectrpc::ErrorCode::Internal,
            "the network policy store answered with no policy",
        )
    })?;
    Ok(PolicyDetail {
        policy: policy_row(&policy, Usage::default()),
        hosted_policies_enforced,
    })
}

pub async fn list(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<PolicyList, ConnectError> {
    let response = client(state, cookie)
        .list_network_policies(ListNetworkPoliciesRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(policy_list_from_response(response))
}

/// One policy at its current revision, with what selects it.
pub async fn get(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    name: &str,
) -> Result<PolicyDetail, ConnectError> {
    let response = client(state, cookie.clone())
        .get_network_policy(GetNetworkPolicyRequest {
            org_id: org_id.to_owned(),
            policy: Some(by_name(name)).into(),
            ..Default::default()
        })
        .await?
        .into_owned();
    let mut detail = policy_detail_from_response(response)?;
    // Usage comes with the list; a failed read of it costs only the count.
    detail.policy.usage = list(state, cookie, org_id)
        .await
        .ok()
        .and_then(|list| {
            list.policies
                .into_iter()
                .find(|row| row.id == detail.policy.id)
        })
        .map(|row| row.usage)
        .unwrap_or_default();
    Ok(detail)
}

/// A policy at revision 1: the rules of `from` (one of the organization's
/// policies), or none, which is `locked`, plus `allow`.
pub async fn create(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    name: &str,
    from: Option<&str>,
    allow: &[RuleInput],
) -> Result<(), ConnectError> {
    client(state, cookie)
        .create_network_policy(CreateNetworkPolicyRequest {
            org_id: org_id.to_owned(),
            name: name.to_owned(),
            from: from.map(by_name).into(),
            allow: proto_rules(allow),
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// A new revision of `name` with `allow` added and `remove` dropped, made
/// only if `expected_revision` is still current.
pub async fn update(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    name: &str,
    allow: &[RuleInput],
    remove: &[String],
    expected_revision: u32,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .update_network_policy(UpdateNetworkPolicyRequest {
            org_id: org_id.to_owned(),
            policy: Some(by_name(name)).into(),
            allow: proto_rules(allow),
            remove: remove.to_vec(),
            expected_revision,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub async fn delete(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    name: &str,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .delete_network_policy(DeleteNetworkPolicyRequest {
            org_id: org_id.to_owned(),
            policy: Some(by_name(name)).into(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

/// Why a destination could not be checked, in the user's terms.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CheckError {
    /// Not a DNS name or IP address, or a port that is not 1 to 65535.
    Destination,
    /// The revision's rules don't match its digest, or don't compile.
    Policy,
}

/// `destination` (`NAME`, `NAME:PORT`, `ADDRESS`, `[V6]:PORT`, or
/// `udp:HOST:PORT`) judged against exactly the revision `policy` shows, as
/// `cw policy check` judges it.
pub fn check(policy: &PolicyRow, destination: &str) -> Result<CheckAnswer, CheckError> {
    let (protocol, host, port) = split_destination(destination.trim())?;
    let parsed = CheckDestination::parse(host).map_err(|_| CheckError::Destination)?;
    let rules = policy
        .rules
        .iter()
        .map(|rule| {
            let ports = rule
                .ports
                .iter()
                .map(|port| u16::try_from(*port))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| CheckError::Policy)?;
            let target = AllowTarget::parse(&rule.target).map_err(|_| CheckError::Policy)?;
            AllowRule::with_protocol(target, rule.protocol, ports).map_err(|_| CheckError::Policy)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let compiled = TypedPolicy::new(rules)
        .map_err(|_| CheckError::Policy)?
        .with_allow_public_udp(policy.allow_public_udp)
        .compile();
    if compiled.digest().to_hex() != policy.digest {
        return Err(CheckError::Policy);
    }
    let answer = compiled
        .check_protocol(&parsed, protocol, port)
        .map_err(|_| CheckError::Destination)?;
    let named = matches!(parsed, CheckDestination::Name(_));
    let prefix = match protocol {
        RuleProtocol::Tcp => "",
        RuleProtocol::Udp => "udp:",
    };
    let shown = match &parsed {
        CheckDestination::Name(name) => format!("{prefix}{name}:{port}"),
        CheckDestination::Address(IpAddr::V6(address)) => format!("{prefix}[{address}]:{port}"),
        CheckDestination::Address(address) => format!("{prefix}{address}:{port}"),
    };
    let detail = match answer.refusal {
        None if named => "when the name answers public addresses".to_owned(),
        None => String::new(),
        Some(reason) => reason.description().to_owned(),
    };
    let (verb, networks) = if answer.is_allowed() {
        ("refused", &answer.refused_within)
    } else {
        ("allowed", &answer.allowed_within)
    };
    let within = if networks.is_empty() {
        String::new()
    } else {
        format!(
            "Also {verb} if the name resolves within {}",
            networks.join(", ")
        )
    };
    Ok(CheckAnswer {
        destination: shown,
        allowed: answer.is_allowed(),
        detail,
        within,
    })
}

/// `host`, `host:port`, `[v6]`, `[v6]:port`, or `udp:host:port`.
/// TCP defaults to port 443; UDP requires an explicit port.
fn split_destination(value: &str) -> Result<(RuleProtocol, &str, u16), CheckError> {
    let (protocol, rest) = if let Some(rest) = value.strip_prefix("udp:") {
        (RuleProtocol::Udp, rest)
    } else if let Some(rest) = value.strip_prefix("tcp:") {
        (RuleProtocol::Tcp, rest)
    } else {
        (RuleProtocol::Tcp, value)
    };
    let port = |text: &str| {
        text.parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or(CheckError::Destination)
    };
    let default_port = || match protocol {
        RuleProtocol::Tcp => Ok(DEFAULT_CHECK_PORT),
        RuleProtocol::Udp => Err(CheckError::Destination),
    };
    if let Some(rest) = rest.strip_prefix('[') {
        let (host, tail) = rest.split_once(']').ok_or(CheckError::Destination)?;
        return match tail {
            "" => Ok((protocol, host, default_port()?)),
            _ => Ok((
                protocol,
                host,
                port(tail.strip_prefix(':').ok_or(CheckError::Destination)?)?,
            )),
        };
    }
    match rest.rsplit_once(':') {
        // A bare IPv6 address has colons and no port.
        Some(_) if rest.parse::<IpAddr>().is_ok() => Ok((protocol, rest, default_port()?)),
        Some((host, text)) => Ok((protocol, host, port(text)?)),
        None => Ok((protocol, rest, default_port()?)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A policy row whose digest is the engine's own for its rules.
    fn compiled(rules: &[(&str, &[u16])]) -> PolicyRow {
        let typed = TypedPolicy::new(
            rules
                .iter()
                .map(|(target, ports)| {
                    AllowRule::new(AllowTarget::parse(target).unwrap(), ports.to_vec()).unwrap()
                })
                .collect::<Vec<_>>(),
        )
        .unwrap();
        PolicyRow {
            id: "id".into(),
            name: "web".into(),
            revision: 2,
            digest: typed.compile().digest().to_hex(),
            rules: rules
                .iter()
                .map(|(target, ports)| RuleRow {
                    target: (*target).into(),
                    ports: ports.iter().copied().map(u32::from).collect(),
                    protocol: RuleProtocol::Tcp,
                })
                .collect(),
            allow_public_udp: false,
            saved: String::new(),
            usage: Usage::default(),
        }
    }

    #[test]
    fn a_check_answers_as_cw_policy_check_does() {
        let policy = compiled(&[("*.crates.io", &[443]), ("docs.rs", &[22, 80, 443])]);
        let allowed = check(&policy, "static.crates.io").unwrap();
        assert!(allowed.allowed);
        assert_eq!(allowed.destination, "static.crates.io:443");
        assert_eq!(allowed.detail, "when the name answers public addresses");
        let apex = check(&policy, "crates.io:443").unwrap();
        assert!(!apex.allowed);
        assert_eq!(apex.detail, "name not allowed");
        let port = check(&policy, "docs.rs:8443").unwrap();
        assert_eq!(port.detail, "port not allowed");
        let protected = check(&policy, "169.254.169.254:80").unwrap();
        assert_eq!(protected.detail, "protected address");
        assert_eq!(check(&policy, "[::1]").unwrap().destination, "[::1]:443");
    }

    #[test]
    fn a_bad_destination_or_a_revision_that_does_not_match_its_digest_is_not_checked() {
        let policy = compiled(&[("docs.rs", &[443])]);
        assert_eq!(check(&policy, "docs.rs:0"), Err(CheckError::Destination));
        assert_eq!(check(&policy, "not a name"), Err(CheckError::Destination));
        let mut tampered = policy;
        tampered.rules[0].target = "pypi.org".into();
        assert_eq!(check(&tampered, "pypi.org"), Err(CheckError::Policy));
    }

    #[test]
    fn usage_counts_what_the_names_leave_out() {
        let usage = Usage {
            sandboxes: 12,
            names: vec!["a".into(); 10],
        };
        assert_eq!(usage.more(), 2);
        assert_eq!(Usage::default().more(), 0);
    }

    #[test]
    fn list_and_get_responses_preserve_hosted_enforcement_state() {
        for enforced in [false, true] {
            let list = policy_list_from_response(ListNetworkPoliciesResponse {
                hosted_policies_enforced: enforced,
                ..Default::default()
            });
            assert_eq!(list.hosted_policies_enforced, enforced);

            let detail = policy_detail_from_response(GetNetworkPolicyResponse {
                policy: Some(NetworkPolicy {
                    id: "id-web".into(),
                    name: "web".into(),
                    revision: 2,
                    ..Default::default()
                })
                .into(),
                hosted_policies_enforced: enforced,
                ..Default::default()
            })
            .expect("decode policy detail");
            assert_eq!(detail.hosted_policies_enforced, enforced);
            assert_eq!(detail.policy.name, "web");
        }
    }

    #[test]
    fn list_response_maps_open_web_and_locked_builtin_usage() {
        let list = policy_list_from_response(ListNetworkPoliciesResponse {
            hosted_policies_enforced: true,
            usage: vec![
                NetworkPolicyUsage {
                    selection: Some(network_policy_usage::Selection::Builtin("open".into())),
                    environments: 3,
                    names: vec!["alpha".into(), "beta".into(), "gamma".into()],
                    ..Default::default()
                },
                NetworkPolicyUsage {
                    selection: Some(network_policy_usage::Selection::Builtin("web".into())),
                    environments: 2,
                    names: vec!["docs".into(), "web-app".into()],
                    ..Default::default()
                },
                NetworkPolicyUsage {
                    selection: Some(network_policy_usage::Selection::Builtin("locked".into())),
                    environments: 1,
                    names: vec!["vault".into()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        assert_eq!(list.open.sandboxes, 3);
        assert_eq!(list.web.sandboxes, 2);
        assert_eq!(list.web.names, vec!["docs", "web-app"]);
        assert_eq!(list.locked.sandboxes, 1);
    }

    #[test]
    fn udp_rules_render_with_protocol_and_verify_digest_in_check() {
        let typed = TypedPolicy::new([
            AllowRule::new(AllowTarget::parse("docs.rs").unwrap(), [443]).unwrap(),
            AllowRule::new_udp(AllowTarget::parse("stun.example.org").unwrap(), [3478]).unwrap(),
        ])
        .unwrap();
        let policy = PolicyRow {
            id: "id".into(),
            name: "webrtc".into(),
            revision: 1,
            digest: typed.compile().digest().to_hex(),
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
            saved: String::new(),
            usage: Usage::default(),
        };
        assert_eq!(policy.rules[0].summary(), "docs.rs (443)");
        assert_eq!(policy.rules[1].summary(), "udp:stun.example.org (3478)");
        assert_eq!(policy.rules[1].ports_text(), "UDP port 3478");

        let allowed = check(&policy, "udp:stun.example.org:3478").unwrap();
        assert!(allowed.allowed);
        assert_eq!(allowed.destination, "udp:stun.example.org:3478");
        assert!(allowed.intercepted_udp_443_note().is_none());

        let wrong_port = check(&policy, "udp:stun.example.org:443").unwrap();
        assert!(!wrong_port.allowed);
        assert_eq!(wrong_port.detail, "port not allowed");
        assert!(wrong_port.intercepted_udp_443_note().is_none());

        let udp_443_typed = TypedPolicy::new([AllowRule::new_udp(
            AllowTarget::parse("example.org").unwrap(),
            [443],
        )
        .unwrap()])
        .unwrap();
        let udp_443_policy = PolicyRow {
            id: "id-443".into(),
            name: "quic".into(),
            revision: 1,
            digest: udp_443_typed.compile().digest().to_hex(),
            rules: vec![RuleRow {
                target: "example.org".into(),
                ports: vec![443],
                protocol: RuleProtocol::Udp,
            }],
            allow_public_udp: false,
            saved: String::new(),
            usage: Usage::default(),
        };
        let allowed_443 = check(&udp_443_policy, "udp:example.org:443").unwrap();
        assert!(allowed_443.allowed);
        assert!(
            allowed_443
                .intercepted_udp_443_note()
                .is_some_and(|note| note.contains("credential-intercepted hosts"))
        );

        // Policy-level allow_public_udp checks match digest and enforce guards.
        let public_udp_typed = TypedPolicy::default().with_allow_public_udp(true);
        let public_udp_policy = PolicyRow {
            id: "id-public-udp".into(),
            name: "wireguard".into(),
            revision: 1,
            digest: public_udp_typed.compile().digest().to_hex(),
            rules: Vec::new(),
            allow_public_udp: true,
            saved: String::new(),
            usage: Usage::default(),
        };
        assert!(
            check(&public_udp_policy, "udp:1.1.1.1:51820")
                .unwrap()
                .allowed
        );
        assert!(
            !check(&public_udp_policy, "udp:10.0.0.1:51820")
                .unwrap()
                .allowed
        );
        assert!(!check(&public_udp_policy, "udp:8.8.8.8:53").unwrap().allowed);
        let public_udp_443 = check(&public_udp_policy, "udp:1.1.1.1:443").unwrap();
        assert!(public_udp_443.allowed);
        assert!(public_udp_443.intercepted_udp_443_note().is_some());

        // UDP check requires an explicit port.
        assert_eq!(
            check(&policy, "udp:stun.example.org"),
            Err(CheckError::Destination)
        );
    }
}
