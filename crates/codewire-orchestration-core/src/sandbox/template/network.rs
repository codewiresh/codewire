//! Workspace network-policy rendering. The environment's SSH server and
//! tailnet peer live in its workspace daemon (design §5): only orchestration
//! reaches the daemon, previews and SSH, and only the world sends to the
//! tailnet UDP port, through the environment's direct-UDP LoadBalancer.

use serde_json::{Map, Value, json};

use super::naming::{
    direct_udp_service_name, warm_member_daemon_bridge_name, warm_member_selector,
    workspace_daemon_network_policy_name, workspace_selector,
};
use super::runtime_policy::{RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_STANDARD};
use super::{
    APP_PREVIEW_MAX_PORT, APP_PREVIEW_MIN_PORT, HostedEgressTemplate, TemplateOpts,
    WORKSPACE_DAEMON_PORT,
};

/// IPv4 special-use, private, loopback, link-local, carrier-grade NAT,
/// documentation, benchmarking, multicast and reserved ranges excluded from
/// public-world NetworkPolicy peers (RFC 6890 / #3319).
pub const NON_WORLD_IPV4: [&str; 14] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

/// IPv6 special-use, unspecified, loopback, NAT64, discard, Teredo,
/// documentation, 6to4, unique-local, link-local and multicast ranges excluded
/// from public-world NetworkPolicy peers (RFC 6890 / #3319).
///
/// IPv4-mapped IPv6 (`::ffff:0:0/96`) is intentionally omitted: Kubernetes
/// rejects IPv4-mapped CIDRs in an `ipBlock`, and sockets using IPv4-mapped
/// addresses transmit IPv4 packets already governed by `NON_WORLD_IPV4`.
pub const NON_WORLD_IPV6: [&str; 11] = [
    "::/128",
    "::1/128",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/32",
    "2001:db8::/32",
    "2002::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// Pre-#3319 world-peer `except` lists, retained solely for rolling-upgrade
/// comparison tolerance in egress lockdown verification.
pub(crate) const LEGACY_NON_WORLD_IPV4: [&str; 6] = [
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

pub(crate) const LEGACY_NON_WORLD_IPV6: [&str; 1] = ["fc00::/7"];

pub(crate) fn world_peers() -> Value {
    json!([
        { "ipBlock": { "cidr": "0.0.0.0/0", "except": NON_WORLD_IPV4 } },
        { "ipBlock": { "cidr": "::/0", "except": NON_WORLD_IPV6 } },
    ])
}

pub(crate) fn legacy_world_peers() -> Value {
    json!([
        { "ipBlock": { "cidr": "0.0.0.0/0", "except": LEGACY_NON_WORLD_IPV4 } },
        { "ipBlock": { "cidr": "::/0", "except": LEGACY_NON_WORLD_IPV6 } },
    ])
}

/// The daemon's tailnet reach beyond the public internet rule (design §5):
/// STUN on the DERP servers and the public UDP relay's data plane. Traffic to
/// their public LoadBalancers is delivered to these Pods, so the rules name
/// them, on those public ports only: never DERP's TLS port, the relay's
/// allocator or any other server-namespace Pod.
fn workspace_tailnet_egress_rules(opts: &TemplateOpts) -> Vec<Value> {
    if opts.server_namespace.is_empty() {
        return Vec::new();
    }
    let server_pods = |component: &str| {
        json!([{
            "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": opts.server_namespace } },
            "podSelector": { "matchLabels": { "app.kubernetes.io/component": component } },
        }])
    };
    let mut egress = vec![json!({
        "to": server_pods("derp"),
        "ports": [ { "protocol": "UDP", "port": i64::from(codewire_daemon_proto::DERP_STUN_PORT) } ],
    })];
    if opts.udp_relay_allocator_egress_enabled || !opts.udp_relay_allocator_url.trim().is_empty() {
        egress.push(json!({
            "to": server_pods("udp-relay"),
            "ports": [ { "protocol": "UDP", "port": i64::from(codewire_daemon_proto::UDP_RELAY_DATA_PORT) } ],
        }));
    }
    egress
}

/// Broker mode (#4000 P5, infra#1822): a workspace reaches only these peers,
/// each by selector and its one port, with no address range and no DNS.
/// Everything else it sends leaves through cw-egress. The netstack resolves
/// names, and P6's self-check requires a query to cluster DNS to fail. The
/// same list serves identity-free warm members and bound workspaces, since
/// NetworkPolicies add up and either one could otherwise open the world.
fn broker_egress_rules(opts: &TemplateOpts, egress: &HostedEgressTemplate) -> Vec<Value> {
    let server = |component: &str| {
        json!({
            "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": opts.server_namespace } },
            "podSelector": { "matchLabels": {
                "app.kubernetes.io/name": "codewire",
                "app.kubernetes.io/component": component,
            } },
        })
    };
    let port =
        |protocol: &str, port: u16| json!([{ "protocol": protocol, "port": i64::from(port) }]);
    let gateway = &egress.gateway;
    let mut rules = vec![
        json!({ "to": [server("egress")], "ports": port("TCP", codewire_daemon_proto::EGRESS_STREAM_PORT) }),
        json!({ "to": [server("orchestration")], "ports": port("TCP", codewire_daemon_proto::WORKSPACE_BINDING_PORT) }),
        json!({ "to": [server("derp")], "ports": port("TCP", egress.derp_tls_port) }),
        json!({
            "to": [{
                "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": gateway.namespace } },
                "podSelector": { "matchLabels": {
                    "gateway.envoyproxy.io/owning-gateway-name": gateway.gateway_name,
                    "gateway.envoyproxy.io/owning-gateway-namespace": gateway.gateway_namespace,
                } },
            }],
            "ports": port("TCP", gateway.port),
        }),
    ];
    if opts.udp_relay_allocator_egress_enabled || !opts.udp_relay_allocator_url.trim().is_empty() {
        rules.push(json!({
            "to": [server("udp-relay")],
            "ports": port("UDP", codewire_daemon_proto::UDP_RELAY_DATA_PORT),
        }));
    }
    if let Some(rule) = confidential_kbs_egress_rule(opts) {
        rules.push(rule);
    }
    rules
}

pub(super) fn workspace_egress_rules(opts: &TemplateOpts) -> Vec<Value> {
    if let Some(egress) = &opts.hosted_egress {
        return broker_egress_rules(opts, egress);
    }
    let mut egress = vec![
        json!({ "to": world_peers() }),
        json!({
            "to": [
                { "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "kube-system" } } },
            ],
            "ports": [
                { "protocol": "UDP", "port": 53 },
                { "protocol": "TCP", "port": 53 },
            ],
        }),
        ingress_controller_egress_rule(opts),
    ];
    egress.extend(workspace_tailnet_egress_rules(opts));
    if let Some(rule) = confidential_kbs_egress_rule(opts) {
        egress.push(rule);
    }
    egress
}

/// HTTP and HTTPS to the cluster's ingress controller: RKE2's in
/// `kube-system` unless orchestration names another (a local cluster's
/// ingress-nginx, which fronts its coordinator for the daemon).
fn ingress_controller_egress_rule(opts: &TemplateOpts) -> Value {
    let namespace = match opts.ingress_namespace.trim() {
        "" => "kube-system",
        namespace => namespace,
    };
    let pod_name = match opts.ingress_pod_name.trim() {
        "" => "rke2-ingress-nginx",
        pod_name => pod_name,
    };
    json!({
        "to": [
            {
                "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": namespace } },
                "podSelector": { "matchLabels": { "app.kubernetes.io/name": pod_name } },
            },
        ],
        "ports": [
            { "protocol": "TCP", "port": 443 },
            { "protocol": "TCP", "port": 80 },
        ],
    })
}

/// The shared template egress of an identity-free workspace (design §3.5,
/// §13): today's rules, TCP 8087 to orchestration Pods in the server
/// namespace, and the daemon's tailnet reach, so a warm member's tailnet peer
/// starts at bind without waiting for its environment's own policy.
pub(super) fn identity_free_workspace_egress_rules(opts: &TemplateOpts) -> Vec<Value> {
    if let Some(egress) = &opts.hosted_egress {
        return broker_egress_rules(opts, egress);
    }
    let mut egress = vec![
        json!({ "to": world_peers() }),
        json!({
            "to": [
                { "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": "kube-system" } } },
            ],
            "ports": [
                { "protocol": "UDP", "port": 53 },
                { "protocol": "TCP", "port": 53 },
            ],
        }),
        ingress_controller_egress_rule(opts),
        json!({
            "to": [
                {
                    "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": opts.server_namespace } },
                    "podSelector": { "matchLabels": { "app.kubernetes.io/component": "orchestration" } },
                },
            ],
            "ports": [
                { "protocol": "TCP", "port": i64::from(codewire_daemon_proto::WORKSPACE_BINDING_PORT) },
            ],
        }),
    ];
    egress.extend(workspace_tailnet_egress_rules(opts));
    if let Some(rule) = confidential_kbs_egress_rule(opts) {
        egress.push(rule);
    }
    egress
}

/// Only a confidential workspace talks to the Trustee KBS: its guest's
/// confidential-data-hub attests there for image and storage keys. A standard
/// workspace, and so every identity-free warm-pool template, gets no path to
/// the KBS namespace (codewire#3332).
fn confidential_kbs_egress_rule(opts: &TemplateOpts) -> Option<Value> {
    if opts.runtime_profile_spec().profile != RUNTIME_PROFILE_CONFIDENTIAL {
        return None;
    }
    match &opts.kata_coco_kbs_peer {
        Some(peer) => peer.egress_rule(&opts.kata_coco_kbs_url),
        None => kata_coco_kbs_egress_rule(&opts.kata_coco_kbs_url),
    }
}

fn kata_coco_kbs_egress_rule(kbs_url: &str) -> Option<Value> {
    let parsed = url::Url::parse(kbs_url.trim()).ok()?;
    let host = parsed.host_str()?.trim_end_matches('.');
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() < 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2] != "svc" {
        return None;
    }

    let port = parsed.port_or_known_default()? as i64;
    // A Service DNS name does not identify its backing Pod labels. Select the
    // dedicated KBS namespace and exact port; the destination's own ingress
    // policy remains responsible for admitting only confidential callers.
    Some(json!({
        "to": [
            {
                "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": parts[1] } },
            },
        ],
        "ports": [
            { "protocol": "TCP", "port": port },
        ],
    }))
}

/// Orchestration's own identity, and nothing wider: its namespace AND its
/// Pod labels in one peer. Two peers would be an OR, admitting the whole
/// server namespace or any Pod with those labels.
fn orchestration_peer(opts: &TemplateOpts) -> Value {
    json!({
        "namespaceSelector": { "matchLabels": { "kubernetes.io/metadata.name": opts.server_namespace } },
        "podSelector": {
            "matchLabels": {
                "app.kubernetes.io/name": "codewire",
                "app.kubernetes.io/component": "orchestration",
            },
        },
    })
}

/// The shared template's one ingress rule (codewire#3626): orchestration's
/// identity on the daemon and SSH ports, from a member's birth. A bind then
/// needs no policy change before orchestration's access probe connects.
/// Before the bind nothing in a member listens on either port, so the probe
/// meets a reset. Previews and the tailnet UDP port stay in the
/// per-environment policy and the warm-member bridge, so they open only once
/// the binding committed. Confidential workspaces are never pooled and keep
/// no template ingress.
pub(super) fn identity_free_workspace_ingress_rules(opts: &TemplateOpts) -> Vec<Value> {
    if opts.server_namespace.is_empty()
        || opts.runtime_profile_spec().profile == RUNTIME_PROFILE_CONFIDENTIAL
    {
        return Vec::new();
    }
    vec![json!({
        "from": [orchestration_peer(opts)],
        "ports": [
            { "protocol": "TCP", "port": WORKSPACE_DAEMON_PORT },
            { "protocol": "TCP", "port": i64::from(codewire_daemon_proto::WORKSPACE_SSH_PORT) },
        ],
    })]
}

/// Who may reach a workspace (design §5): orchestration in the server
/// namespace on the daemon, preview and SSH ports (or only the daemon control
/// port `7777` for confidential environments, which disable Pod-IP `:2222` and
/// route user sessions over the in-guest WireGuard tailnet), and the world,
/// never a cluster or Pod address (N1), on the tailnet UDP port.
fn workspace_daemon_ingress_rules(opts: &TemplateOpts) -> Vec<Value> {
    let mut ingress = Vec::new();
    if !opts.server_namespace.is_empty() {
        let ports = if opts.runtime_profile_spec().profile == RUNTIME_PROFILE_CONFIDENTIAL {
            json!([
                { "protocol": "TCP", "port": WORKSPACE_DAEMON_PORT },
            ])
        } else {
            json!([
                { "protocol": "TCP", "port": WORKSPACE_DAEMON_PORT },
                { "protocol": "TCP", "port": i64::from(codewire_daemon_proto::WORKSPACE_SSH_PORT) },
                {
                    "protocol": "TCP",
                    "port": APP_PREVIEW_MIN_PORT,
                    "endPort": APP_PREVIEW_MAX_PORT,
                },
            ])
        };
        ingress.push(json!({
            "from": [orchestration_peer(opts)],
            "ports": ports,
        }));
    }
    if tailnet_udp_listener_enabled(opts) {
        ingress.push(json!({
            "from": world_peers(),
            "ports": [ { "protocol": "UDP", "port": i64::from(codewire_daemon_proto::WORKSPACE_TAILNET_UDP_PORT) } ],
        }));
    }
    ingress
}

/// A SandboxTemplate's `spec.networkPolicy`: the rules the sandbox controller
/// copies into the policy it makes for the template's Sandboxes.
pub(super) fn template_network_policy(opts: &TemplateOpts) -> Value {
    let mut network_policy = Map::new();
    let ingress = identity_free_workspace_ingress_rules(opts);
    if !ingress.is_empty() {
        network_policy.insert("ingress".into(), Value::Array(ingress));
    }
    network_policy.insert(
        "egress".into(),
        Value::Array(identity_free_workspace_egress_rules(opts)),
    );
    Value::Object(network_policy)
}

/// The NetworkPolicy the pinned sandbox controller makes from a template
/// rendered with `opts` (`sandboxtemplate_controller.go`), as the egress
/// lockdown check expects to read it back (#4964): it selects the template's
/// Sandboxes by their template-reference hash, names both policy types, and
/// copies the template's ingress and egress rules.
pub fn render_template_network_policy(opts: &TemplateOpts, template_ref_hash: &str) -> Value {
    let rules = template_network_policy(opts);
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "spec": {
            "podSelector": {
                "matchLabels": { crate::sandbox::warm_pool::TEMPLATE_REF_HASH_LABEL: template_ref_hash },
            },
            "policyTypes": ["Ingress", "Egress"],
            "ingress": rules.get("ingress").cloned().unwrap_or_else(|| json!([])),
            "egress": rules["egress"],
        },
    })
}

/// The static cluster-owned `cw-direct-warm-pool` NetworkPolicy that selects
/// direct warm-pool Pods (`codewire.sh/direct-warm-pool` Exists), using the
/// exact same identity-free ingress and egress rules as a warm-pool template
/// (#7060). Egress lockdown compares the live policy against this rendering.
pub fn render_direct_warm_pool_network_policy(opts: &TemplateOpts) -> Value {
    let rules = template_network_policy(opts);
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "spec": {
            "podSelector": {
                "matchExpressions": [{
                    "key": crate::sandbox::DIRECT_WARM_POOL_LABEL,
                    "operator": "Exists",
                }],
            },
            "policyTypes": ["Ingress", "Egress"],
            "ingress": rules.get("ingress").cloned().unwrap_or_else(|| json!([])),
            "egress": rules["egress"],
        },
    })
}

/// The static cluster-owned `cw-direct-warm-claimed` NetworkPolicy that selects
/// claimed direct warm-pool Pods (`codewire.sh/direct-warm-pool` Exists AND
/// `codewire.sh/claimed` In `["true"]`), granting the exact identity-free
/// workspace daemon ingress (orchestration daemon, SSH, previews, plus world
/// UDP 31000 when `tailnet_udp_listener_enabled`) and workspace egress rules
/// (#7140, #7838). Unclaimed warm Pods do not carry `codewire.sh/claimed`, so
/// previews and world UDP 31000 remain closed until `PATCH Pod` commits the
/// claim.
pub fn render_direct_warm_claimed_network_policy(opts: &TemplateOpts) -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "spec": {
            "podSelector": {
                "matchExpressions": [
                    {
                        "key": crate::sandbox::DIRECT_WARM_POOL_LABEL,
                        "operator": "Exists",
                    },
                    {
                        "key": crate::sandbox::LABEL_CLAIMED,
                        "operator": "In",
                        "values": ["true"],
                    },
                    {
                        "key": crate::sandbox::RUNTIME_PROFILE_LABEL,
                        "operator": "NotIn",
                        "values": [super::runtime_policy::RUNTIME_PROFILE_GVISOR],
                    },
                ],
            },
            "policyTypes": ["Ingress", "Egress"],
            "ingress": workspace_daemon_ingress_rules(opts),
            "egress": workspace_egress_rules(opts),
        },
    })
}

/// Static cluster-owned claimed NetworkPolicy name for a runtime profile (#7838).
pub fn claimed_network_policy_name_for_profile(profile: &str) -> &'static str {
    match profile {
        super::runtime_policy::RUNTIME_PROFILE_GVISOR => {
            crate::sandbox::DIRECT_WARM_CLAIMED_GVISOR_NETWORK_POLICY
        }
        RUNTIME_PROFILE_CONFIDENTIAL => crate::sandbox::CONFIDENTIAL_CLAIMED_NETWORK_POLICY,
        _ => crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY,
    }
}

/// Renders the static cluster-owned claimed NetworkPolicy matching `opts`'s
/// runtime profile (`cw-direct-warm-claimed`, `cw-direct-warm-claimed-gvisor`,
/// or `cw-confidential-claimed`, #7838).
pub fn render_claimed_network_policy(opts: &TemplateOpts) -> Value {
    match opts.runtime_profile_spec().profile.as_str() {
        super::runtime_policy::RUNTIME_PROFILE_GVISOR => {
            render_direct_warm_claimed_gvisor_network_policy(opts)
        }
        RUNTIME_PROFILE_CONFIDENTIAL => render_confidential_claimed_network_policy(opts),
        _ => render_direct_warm_claimed_network_policy(opts),
    }
}

/// The static cluster-owned `cw-direct-warm-claimed-gvisor` NetworkPolicy that
/// selects claimed `gvisor` direct warm-pool Pods (`codewire.sh/direct-warm-pool`
/// Exists, `codewire.sh/claimed` In `["true"]`, and `codewire.sh/runtime-profile`
/// In `["gvisor"]`), granting orchestration daemon/SSH/preview ingress (never
/// world UDP 31000) and workspace egress rules (#7838).
pub fn render_direct_warm_claimed_gvisor_network_policy(opts: &TemplateOpts) -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "spec": {
            "podSelector": {
                "matchExpressions": [
                    {
                        "key": crate::sandbox::DIRECT_WARM_POOL_LABEL,
                        "operator": "Exists",
                    },
                    {
                        "key": crate::sandbox::LABEL_CLAIMED,
                        "operator": "In",
                        "values": ["true"],
                    },
                    {
                        "key": crate::sandbox::RUNTIME_PROFILE_LABEL,
                        "operator": "In",
                        "values": [super::runtime_policy::RUNTIME_PROFILE_GVISOR],
                    },
                ],
            },
            "policyTypes": ["Ingress", "Egress"],
            "ingress": workspace_daemon_ingress_rules(opts),
            "egress": workspace_egress_rules(opts),
        },
    })
}

/// The static cluster-owned `cw-confidential-claimed` NetworkPolicy that
/// selects confidential workspace Pods (`codewire.sh/isolation-tier` In
/// `["confidential"]` AND `codewire.sh/type` In `["workspace"]`), granting
/// orchestration TCP 7777 daemon-only ingress and confidential workspace egress
/// (including the cluster Trustee KBS peer when configured, #7838).
pub fn render_confidential_claimed_network_policy(opts: &TemplateOpts) -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "spec": {
            "podSelector": {
                "matchExpressions": [
                    {
                        "key": crate::sandbox::direct_pool::ISOLATION_TIER_LABEL,
                        "operator": "In",
                        "values": [crate::sandbox::direct_pool::ISOLATION_TIER_CONFIDENTIAL],
                    },
                    {
                        "key": crate::sandbox::LABEL_TYPE,
                        "operator": "In",
                        "values": ["workspace"],
                    },
                ],
            },
            "policyTypes": ["Ingress", "Egress"],
            "ingress": workspace_daemon_ingress_rules(opts),
            "egress": workspace_egress_rules(opts),
        },
    })
}

/// Static cluster-owned NetworkPolicy for Cloud Hypervisor live migration
/// (#8023, #7838), matching `deployments/k8s/orchestration/live-migration-network-policy.yaml`.
/// Allows Pod-to-Pod TCP strictly on `POD_RUNTIME_MIGRATION_PORT` (7786)
/// between admitted claimed `standard` direct warm-pool Pods in the same
/// sandbox namespace, with egress further gated to peers carrying
/// `codewire.sh/migration-target=true`.
pub fn render_live_migration_network_policy() -> Value {
    let standard_claimed_expressions = json!([
        {
            "key": crate::sandbox::DIRECT_WARM_POOL_LABEL,
            "operator": "Exists",
        },
        {
            "key": crate::sandbox::LABEL_CLAIMED,
            "operator": "In",
            "values": ["true"],
        },
        {
            "key": crate::sandbox::LABEL_TYPE,
            "operator": "In",
            "values": ["workspace"],
        },
        {
            "key": crate::sandbox::RUNTIME_PROFILE_LABEL,
            "operator": "NotIn",
            "values": [super::runtime_policy::RUNTIME_PROFILE_GVISOR],
        },
        {
            "key": "codewire.sh/isolation-tier",
            "operator": "DoesNotExist",
        },
    ]);
    let migration_target_expressions = json!([
        {
            "key": crate::sandbox::DIRECT_WARM_POOL_LABEL,
            "operator": "Exists",
        },
        {
            "key": crate::sandbox::LABEL_CLAIMED,
            "operator": "In",
            "values": ["true"],
        },
        {
            "key": crate::sandbox::LABEL_TYPE,
            "operator": "In",
            "values": ["workspace"],
        },
        {
            "key": crate::sandbox::MIGRATION_TARGET_LABEL,
            "operator": "In",
            "values": ["true"],
        },
        {
            "key": crate::sandbox::RUNTIME_PROFILE_LABEL,
            "operator": "NotIn",
            "values": [super::runtime_policy::RUNTIME_PROFILE_GVISOR],
        },
        {
            "key": "codewire.sh/isolation-tier",
            "operator": "DoesNotExist",
        },
    ]);
    let port = i64::from(codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT);
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "spec": {
            "podSelector": {
                "matchExpressions": standard_claimed_expressions,
            },
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [{
                "from": [{
                    "podSelector": {
                        "matchExpressions": standard_claimed_expressions,
                    },
                }],
                "ports": [{
                    "protocol": "TCP",
                    "port": port,
                }],
            }],
            "egress": [{
                "to": [{
                    "podSelector": {
                        "matchExpressions": migration_target_expressions,
                    },
                }],
                "ports": [{
                    "protocol": "TCP",
                    "port": port,
                }],
            }],
        },
    })
}

pub fn render_workspace_daemon_network_policy(namespace: &str, opts: &TemplateOpts) -> Value {
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": workspace_daemon_network_policy_name(&opts.environment_id),
            "namespace": namespace,
            "labels": {
                "app.kubernetes.io/name": "codewire-workspace-daemon",
                "app.kubernetes.io/component": "workspace-daemon",
                "app.kubernetes.io/managed-by": "codewire",
                "codewire.sh/environment-id": opts.environment_id,
            },
        },
        "spec": {
            "podSelector": { "matchLabels": workspace_selector(opts) },
            "policyTypes": ["Ingress", "Egress"],
            "ingress": workspace_daemon_ingress_rules(opts),
            "egress": workspace_egress_rules(opts),
        },
    })
}

/// Whether the world may send to the daemon's tailnet UDP port. In broker mode
/// (#5002, cw-security, 2026-11-25), `commodity` and `confidential` keep world
/// ingress off so the tailnet runs over DERP and the UDP relay. On `standard`
/// in broker mode (#6836), when direct-UDP LB is configured, `pod-runtime`
/// terminates the tailnet outside the guest VM, holds Pod `0.0.0.0:31000`
/// exclusively without `SO_REUSEADDR`/`SO_REUSEPORT`, keeps WireGuard and disco
/// keys in host memory, silently drops unauthenticated UDP, passes
/// `CODEWIRE_TAILNET_HOST_TERMINATED=true` with no guest UDP bridge, and
/// splices authenticated tailnet TCP `:22` into guest SSH vsock `7782`.
pub(super) fn tailnet_udp_listener_enabled(opts: &TemplateOpts) -> bool {
    if opts.hosted_egress.is_some() {
        return direct_udp_lb_configured(opts);
    }
    direct_udp_ingress_enabled(opts)
        || direct_udp_endpoint(opts).is_some()
        || !opts.udp_relay_allocator_url.trim().is_empty()
        || !opts.udp_relay_bind_addrs.trim().is_empty()
}

fn direct_udp_ingress_enabled(opts: &TemplateOpts) -> bool {
    !opts.stun_host.trim().is_empty() || !opts.stun_servers.trim().is_empty()
}

fn direct_udp_lb_configured(opts: &TemplateOpts) -> bool {
    opts.direct_udp_lb_enabled
        && !opts.direct_udp_lb_ip.trim().is_empty()
        && (opts.hosted_egress.is_none()
            || opts.runtime_profile_spec().profile == RUNTIME_PROFILE_STANDARD)
}

fn direct_udp_endpoint(opts: &TemplateOpts) -> Option<String> {
    if !direct_udp_lb_configured(opts) {
        return None;
    }
    let ip = opts.direct_udp_lb_ip.trim();
    if opts.direct_udp_lb_port <= 0 || opts.direct_udp_lb_port > 65535 {
        return None;
    }
    Some(format!("{ip}:{}", opts.direct_udp_lb_port))
}

/// The environment's direct-UDP LoadBalancer (design §5): its shared IP and
/// allocated port, selecting the workspace Pod's tailnet peer.
pub fn render_direct_udp_service(namespace: &str, opts: &TemplateOpts) -> Option<Value> {
    let _endpoint = direct_udp_endpoint(opts)?;
    let lb_class = opts.direct_udp_lb_class.trim();
    let sharing_key = opts.direct_udp_lb_sharing_key.trim();
    let mut annotations = Map::new();
    annotations.insert(
        "lbipam.cilium.io/ips".into(),
        opts.direct_udp_lb_ip.trim().into(),
    );
    if !sharing_key.is_empty() {
        annotations.insert("lbipam.cilium.io/sharing-key".into(), sharing_key.into());
        annotations.insert(
            "lbipam.cilium.io/sharing-cross-namespace".into(),
            "*".into(),
        );
    }

    let mut labels = json!({
        "codewire.sh/environment-id": opts.environment_id,
        "codewire.sh/org-id": opts.organization_id,
        (super::super::LABEL_OPERATION_GENERATION): opts.operation_generation.to_string(),
        "app.kubernetes.io/name": "codewire-workspace",
        "app.kubernetes.io/component": "direct-udp",
        "app.kubernetes.io/managed-by": "codewire",
    });
    let labels_obj = labels.as_object_mut().expect("labels object");
    if opts.runtime_profile_spec().profile == RUNTIME_PROFILE_CONFIDENTIAL {
        labels_obj.insert("codewire.sh/isolation-tier".into(), "confidential".into());
    }
    labels_obj.insert("codewire.sh/type".into(), "direct-udp-lb".into());
    labels_obj.insert("codewire.sh/runtime-network".into(), "direct-udp".into());
    labels_obj.insert("codewire.sh/transport".into(), "direct-udp".into());
    if !opts.direct_udp_transport_zone.trim().is_empty() {
        labels_obj.insert(
            "codewire.sh/transport-zone".into(),
            opts.direct_udp_transport_zone.trim().into(),
        );
    }

    let mut spec = json!({
        "type": "LoadBalancer",
        "allocateLoadBalancerNodePorts": false,
        "ipFamilyPolicy": "SingleStack",
        "ipFamilies": ["IPv4"],
        "externalTrafficPolicy": "Cluster",
        "selector": workspace_selector(opts),
        "ports": [
            {
                "name": "tailnet-udp",
                "protocol": "UDP",
                "port": opts.direct_udp_lb_port,
                "targetPort": i64::from(codewire_daemon_proto::WORKSPACE_TAILNET_UDP_PORT),
            },
        ],
    });
    if !lb_class.is_empty() {
        spec["loadBalancerClass"] = lb_class.into();
    }

    Some(json!({
        "apiVersion": "v1",
        "kind": "Service",
        "metadata": {
            "name": direct_udp_service_name(&opts.environment_id),
            "namespace": namespace,
            "labels": labels,
            "annotations": annotations,
        },
        "spec": spec,
    }))
}

/// Program #2238 C6 (#2434): the bridge for one adopted warm-pool member.
///
/// A member gains `codewire.sh/environment-id` only when its claim relabels
/// it, and Cilium drops traffic to it until the relabelled Pod has a new
/// security identity. `cw-daemon-warm-<env>` selects the member by the label
/// the fork stamped at its birth, `agents.x-k8s.io/sandbox-uid`, together
/// with the workspace type, so the existing identity is admitted at once. It
/// grants exactly what `cw-daemon-net-<env>` grants beyond the shared
/// template: ingress from orchestration and, for the tailnet, from the world.
///
/// The caller applies it only after the warm binding that recorded
/// `sandbox_uid` committed. A Pod without the label is never selected, so
/// until the fork stamps it the bridge is inert and the environment policies
/// behave exactly as before. There is no gateway half: the gateway is gone.
pub fn render_warm_member_bridge(
    namespace: &str,
    opts: &TemplateOpts,
    sandbox_uid: &str,
) -> anyhow::Result<Value> {
    anyhow::ensure!(
        canonical_uuid(&opts.environment_id),
        "warm member bridge: the environment ID is not a canonical UUID"
    );
    anyhow::ensure!(
        canonical_uuid(sandbox_uid),
        "warm member bridge: the recorded Sandbox UID is not a canonical UUID"
    );
    let member = warm_member_selector(sandbox_uid);
    let labels = json!({
        "app.kubernetes.io/name": "codewire-warm-member-bridge",
        "app.kubernetes.io/component": "warm-member-bridge",
        "app.kubernetes.io/managed-by": "codewire",
        "codewire.sh/environment-id": opts.environment_id,
    });
    Ok(bridge_policy(
        namespace,
        &warm_member_daemon_bridge_name(&opts.environment_id),
        labels,
        member,
        workspace_daemon_ingress_rules(opts),
        Vec::new(),
    ))
}

/// A bridge declares only the directions it grants, so it never isolates a
/// direction that no other policy already isolates.
fn bridge_policy(
    namespace: &str,
    name: &str,
    labels: Value,
    selector: Value,
    ingress: Vec<Value>,
    egress: Vec<Value>,
) -> Value {
    let mut policy_types = Vec::new();
    let mut spec = json!({ "podSelector": { "matchLabels": selector } });
    if !ingress.is_empty() {
        policy_types.push("Ingress");
        spec["ingress"] = Value::Array(ingress);
    }
    if !egress.is_empty() {
        policy_types.push("Egress");
        spec["egress"] = Value::Array(egress);
    }
    spec["policyTypes"] = json!(policy_types);
    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": name,
            "namespace": namespace,
            "labels": labels,
        },
        "spec": spec,
    })
}

fn canonical_uuid(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| id.to_string() == value)
}
