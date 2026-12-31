//! The binding service's reads (#3628 PR 5b, design §4), moved unchanged
//! from `workspace_binding::service` and `access`: the incarnation by the
//! reviewed name, its runtime by name, its node's transport zone, and the
//! environment's direct-UDP Service. Each returns raw facts; the service
//! decides.

use std::net::IpAddr;
use std::time::Duration;

use k8s_openapi::api::core::v1::{Node, Pod, Service};
use k8s_openapi::api::networking::v1::{NetworkPolicy, NetworkPolicySpec};
use kube::Api;
use kube::api::{ApiResource, DynamicObject, GroupVersionKind, ListParams};
use serde_json::Value;

use super::super::observation::{
    MemberFacts, NamedNetworkPolicy, NetworkPolicyFacts, RuntimeFacts,
};
use super::observation::{member_facts, runtime_facts};
use crate::runtime_transport::TRANSPORT_ZONE_LABEL;
use crate::sandbox::{CRD_VERSION, SANDBOX_GROUP};

pub(super) async fn member(
    client: &kube::Client,
    namespace: &str,
    name: &str,
) -> anyhow::Result<Option<MemberFacts>> {
    let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
    pods.get_opt(name)
        .await?
        .as_ref()
        .map(member_facts)
        .transpose()
}

/// Live Kubernetes-attested IP addresses of any running, non-terminating
/// `cw-metal-vmm-holder` Pod on `node_name` in `server_namespace` (#8109).
///
/// Queries the API server with label + node selectors and still applies the
/// full fail-closed `attested_metal_vmm_holder_ips` predicate locally so an
/// unexpected or terminating Pod can never slip through.
pub(super) async fn metal_vmm_holder_ips(
    client: &kube::Client,
    server_namespace: &str,
    node_name: &str,
) -> anyhow::Result<Vec<IpAddr>> {
    if server_namespace.is_empty() || node_name.is_empty() {
        return Ok(Vec::new());
    }
    let pods: Api<Pod> = Api::namespaced(client.clone(), server_namespace);
    let label_selector = format!(
        "app.kubernetes.io/name={}",
        crate::egress::admission::METAL_VMM_HOLDER_APP_NAME
    );
    let field_selector = format!("spec.nodeName={node_name}");
    let params = ListParams::default()
        .labels(&label_selector)
        .fields(&field_selector);
    let members: Vec<MemberFacts> = pods
        .list(&params)
        .await?
        .items
        .iter()
        .map(member_facts)
        .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(crate::egress::admission::attested_metal_vmm_holder_ips(
        &members,
        server_namespace,
        node_name,
    ))
}

/// One named NetworkPolicy in `namespace`, or `None` when absent.
pub(super) async fn network_policy(
    client: &kube::Client,
    namespace: &str,
    name: &str,
) -> anyhow::Result<Option<NetworkPolicyFacts>> {
    let policies: Api<NetworkPolicy> = Api::namespaced(client.clone(), namespace);
    policies
        .get_opt(name)
        .await?
        .map(|policy| network_policy_facts(&policy.spec.unwrap_or_default()))
        .transpose()
}

/// Every NetworkPolicy in `namespace`. One list read, so the lockdown check
/// compares the policies as they stood together.
pub(super) async fn network_policies(
    client: &kube::Client,
    namespace: &str,
) -> anyhow::Result<Vec<NamedNetworkPolicy>> {
    let policies: Api<NetworkPolicy> = Api::namespaced(client.clone(), namespace);
    policies
        .list(&ListParams::default())
        .await?
        .items
        .into_iter()
        .map(|policy| {
            let name = policy
                .metadata
                .name
                .ok_or_else(|| anyhow::anyhow!("a NetworkPolicy without a name"))?;
            let facts = network_policy_facts(&policy.spec.unwrap_or_default())?;
            Ok(NamedNetworkPolicy { name, facts })
        })
        .collect()
}

/// The policy a rendered manifest applies, in the form one read back has.
pub(super) fn rendered_network_policy(manifest: Value) -> anyhow::Result<NetworkPolicyFacts> {
    let policy: NetworkPolicy = serde_json::from_value(manifest)?;
    network_policy_facts(&policy.spec.unwrap_or_default())
}

fn network_policy_facts(spec: &NetworkPolicySpec) -> anyhow::Result<NetworkPolicyFacts> {
    let mut spec = serde_json::to_value(spec)?;
    drop_absent(&mut spec);
    Ok(NetworkPolicyFacts { spec })
}

/// Removes what Kubernetes reads as an absent field: a null and an empty
/// list. An empty object stays: `{}` as a rule, a peer or a selector means
/// everything, so dropping it would hide an allow-all.
///
/// Nothing here fills in a default the API server adds on write, such as a
/// port's `protocol` or `policyTypes`. So the rendered policy must spell out
/// every field the server defaults, or the policy read back differs from the
/// rendering and every bound guest is refused.
fn drop_absent(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.retain(|_, field| match field {
                Value::Null => false,
                Value::Array(items) => !items.is_empty(),
                _ => true,
            });
            fields.values_mut().for_each(drop_absent);
        }
        Value::Array(items) => items.iter_mut().for_each(drop_absent),
        _ => {}
    }
}

pub(super) async fn runtime(
    client: &kube::Client,
    namespace: &str,
    name: &str,
) -> anyhow::Result<Option<RuntimeFacts>> {
    let gvk = GroupVersionKind::gvk(SANDBOX_GROUP, CRD_VERSION, "Sandbox");
    let resource = ApiResource::from_gvk_with_plural(&gvk, "sandboxes");
    let sandboxes: Api<DynamicObject> = Api::namespaced_with(client.clone(), namespace, &resource);
    sandboxes
        .get_opt(name)
        .await?
        .as_ref()
        .map(runtime_facts)
        .transpose()
}

/// The zone label of the incarnation's node; `None` when it has no node, the
/// node is gone, or the label is empty.
pub(super) async fn transport_zone(
    client: &kube::Client,
    member: &MemberFacts,
) -> anyhow::Result<Option<String>> {
    let Some(node_name) = member.node_name.as_deref().filter(|name| !name.is_empty()) else {
        return Ok(None);
    };
    let nodes: Api<Node> = Api::all(client.clone());
    let node = nodes.get_opt(node_name).await?;
    Ok(node
        .as_ref()
        .and_then(|node| node.metadata.labels.as_ref())
        .and_then(|labels| labels.get(TRANSPORT_ZONE_LABEL))
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(str::to_owned))
}

/// Short delay before retrying a single transient Kubernetes API error when
/// reading the environment's direct-UDP LoadBalancer Service (#6925).
const DIRECT_UDP_SERVICE_GET_RETRY_DELAY: Duration = Duration::from_millis(50);

/// The environment's direct-UDP endpoints: its own LoadBalancer Service's
/// address and port. Empty when none is provisioned or it has no address.
pub(super) async fn direct_udp_endpoints(
    client: &kube::Client,
    namespace: &str,
    environment_id: &str,
) -> Vec<String> {
    let services: Api<Service> = Api::namespaced(client.clone(), namespace);
    let name = crate::sandbox::template::direct_udp_service_name(environment_id);
    match services.get_opt(&name).await {
        Ok(Some(service)) => direct_udp_endpoints_from_service(&service),
        Ok(None) => Vec::new(),
        Err(first_error) => {
            tokio::time::sleep(DIRECT_UDP_SERVICE_GET_RETRY_DELAY).await;
            match services.get_opt(&name).await {
                Ok(Some(service)) => direct_udp_endpoints_from_service(&service),
                Ok(None) => Vec::new(),
                Err(second_error) => {
                    tracing::warn!(
                        service = %name,
                        namespace,
                        first_error = %first_error,
                        error = %second_error,
                        "failed to read direct-UDP LoadBalancer Service for access grant"
                    );
                    Vec::new()
                }
            }
        }
    }
}

/// Extracts the direct-UDP `ip:port` endpoint from a LoadBalancer Service.
///
/// Prefers reconciled `status.loadBalancer.ingress`, then `spec.loadBalancerIP`,
/// then Cilium LB-IPAM's requested `lbipam.cilium.io/ips` annotation so a
/// freshly created Service advertises its configured IP immediately without
/// racing Cilium LB-IPAM status writeback.
fn direct_udp_endpoints_from_service(service: &Service) -> Vec<String> {
    let ip = service
        .status
        .as_ref()
        .and_then(|status| status.load_balancer.as_ref())
        .and_then(|load_balancer| load_balancer.ingress.as_ref())
        .and_then(|ingress| {
            ingress
                .iter()
                .find_map(|entry| entry.ip.as_deref().and_then(|ip| ip.parse::<IpAddr>().ok()))
        })
        .or_else(|| {
            service
                .spec
                .as_ref()
                .and_then(|spec| spec.load_balancer_ip.as_deref())
                .and_then(|ip| ip.parse::<IpAddr>().ok())
        })
        .or_else(|| {
            service
                .metadata
                .annotations
                .as_ref()
                .and_then(|annotations| annotations.get("lbipam.cilium.io/ips"))
                .and_then(|raw| {
                    raw.split(',')
                        .map(str::trim)
                        .find_map(|candidate| candidate.parse::<IpAddr>().ok())
                })
        });
    let port = service
        .spec
        .as_ref()
        .and_then(|spec| spec.ports.as_ref())
        .and_then(|ports| ports.first())
        .and_then(|port| u16::try_from(port.port).ok())
        .filter(|port| *port > 0);
    match (ip, port) {
        (Some(ip), Some(port)) => vec![std::net::SocketAddr::new(ip, port).to_string()],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn direct_udp_endpoints_reads_rendered_service_without_status_round_trip() {
        let opts = crate::sandbox::template::TemplateOpts {
            environment_id: "1d214e0a-9808-49f9-9a69-9615faf820f7".into(),
            organization_id: "org-1".into(),
            runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD.into(),
            direct_udp_lb_enabled: true,
            direct_udp_lb_ip: "203.0.113.36".into(),
            direct_udp_lb_port: 56260,
            direct_udp_lb_class: "io.cilium/l2-announcer".into(),
            direct_udp_lb_sharing_key: "codewire-direct-udp".into(),
            ..Default::default()
        };
        let rendered = crate::sandbox::template::render_direct_udp_service("dev-sandboxes", &opts)
            .expect("rendered direct-UDP Service");
        let service: Service = serde_json::from_value(rendered).expect("valid k8s Service");
        assert_eq!(
            direct_udp_endpoints_from_service(&service),
            vec!["203.0.113.36:56260"]
        );
    }

    #[test]
    fn direct_udp_endpoints_reads_cilium_lb_ipam_annotation_before_status_reconciles() {
        let service: Service = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "cw-tailnet-udp-env-1",
                "annotations": {
                    "lbipam.cilium.io/ips": "203.0.113.36"
                }
            },
            "spec": {
                "type": "LoadBalancer",
                "ports": [{"name": "tailnet-udp", "protocol": "UDP", "port": 46464, "targetPort": 31000}]
            }
        }))
        .expect("service");
        assert_eq!(
            direct_udp_endpoints_from_service(&service),
            vec!["203.0.113.36:46464"]
        );
    }

    #[test]
    fn direct_udp_endpoints_prefers_status_ingress_over_spec_and_annotation() {
        let service: Service = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "cw-tailnet-udp-env-1",
                "annotations": {
                    "lbipam.cilium.io/ips": "203.0.113.36"
                }
            },
            "spec": {
                "type": "LoadBalancer",
                "loadBalancerIP": "203.0.113.37",
                "ports": [{"name": "tailnet-udp", "protocol": "UDP", "port": 46464, "targetPort": 31000}]
            },
            "status": {
                "loadBalancer": {
                    "ingress": [{"ip": "203.0.113.38"}]
                }
            }
        }))
        .expect("service");
        assert_eq!(
            direct_udp_endpoints_from_service(&service),
            vec!["203.0.113.38:46464"]
        );
    }

    #[test]
    fn direct_udp_endpoints_parses_comma_separated_cilium_ips_and_rejects_invalid() {
        let multi: Service = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "cw-tailnet-udp-env-1",
                "annotations": {
                    "lbipam.cilium.io/ips": " , 203.0.113.36 , 203.0.113.37 "
                }
            },
            "spec": {
                "type": "LoadBalancer",
                "ports": [{"protocol": "UDP", "port": 56260}]
            }
        }))
        .expect("service");
        assert_eq!(
            direct_udp_endpoints_from_service(&multi),
            vec!["203.0.113.36:56260"]
        );

        let missing_ip: Service = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {
                "name": "cw-tailnet-udp-env-1",
                "annotations": {
                    "lbipam.cilium.io/ips": "not-an-ip"
                }
            },
            "spec": {
                "type": "LoadBalancer",
                "ports": [{"protocol": "UDP", "port": 56260}]
            }
        }))
        .expect("service");
        assert!(direct_udp_endpoints_from_service(&missing_ip).is_empty());
    }

    #[tokio::test]
    async fn direct_udp_endpoints_retries_once_on_transient_k8s_error() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, Response, StatusCode};

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);
        let router = Router::new().fallback(move |_request: Request<Body>| {
            let attempts = Arc::clone(&attempts_srv);
            async move {
                let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                let (status, body) = if attempt == 0 {
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({"kind": "Status", "status": "Failure", "reason": "ServiceUnavailable", "code": 503}),
                    )
                } else {
                    (
                        StatusCode::OK,
                        json!({
                            "apiVersion": "v1",
                            "kind": "Service",
                            "metadata": {
                                "name": "cw-udp-env-1",
                                "namespace": "dev-sandboxes",
                                "annotations": {
                                    "lbipam.cilium.io/ips": "203.0.113.36"
                                }
                            },
                            "spec": {
                                "type": "LoadBalancer",
                                "ports": [{"name": "tailnet-udp", "protocol": "UDP", "port": 56260, "targetPort": 31000}]
                            }
                        }),
                    )
                };
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        let client = kube::Client::new(router, "dev-sandboxes");
        let endpoints = direct_udp_endpoints(&client, "dev-sandboxes", "env-1").await;
        assert_eq!(endpoints, vec!["203.0.113.36:56260"]);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn direct_udp_endpoints_does_not_retry_when_service_is_absent() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use axum::Router;
        use axum::body::Body;
        use axum::http::{Request, Response, StatusCode};

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_srv = Arc::clone(&attempts);
        let router = Router::new().fallback(move |_request: Request<Body>| {
            let attempts = Arc::clone(&attempts_srv);
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        json!({"kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404})
                            .to_string(),
                    ))
                    .unwrap()
            }
        });
        let client = kube::Client::new(router, "dev-sandboxes");
        let endpoints = direct_udp_endpoints(&client, "dev-sandboxes", "env-absent").await;
        assert!(endpoints.is_empty());
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }
}
