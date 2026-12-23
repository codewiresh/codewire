//! Integration tests for [`drain_legacy_pools`] against an in-process
//! Kubernetes API stub.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use serde_json::{Value, json};
use tower::ServiceExt;

use super::*;
use crate::sandbox::EXTENSIONS_API_VERSION;
use crate::sandbox::client::sandbox_name_hash;
use crate::sandbox::template::{
    CredentialRuntimeTemplateConfig, DOCKER_MODE_PROFILE_DEFAULT, RUNTIME_PROFILE_GVISOR,
};
use crate::worker_config::{SandboxWorkerCfg, WarmPoolConfig};

const NAMESPACE: &str = "dev-sandboxes";

fn dev_cfg(shapes: &str) -> SandboxWorkerCfg {
    SandboxWorkerCfg {
        sandbox_namespace: NAMESPACE.into(),
        credential_runtime: Some(CredentialRuntimeTemplateConfig::synthetic(NAMESPACE)),
        daemon_image: "registry.example.invalid/codewire/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
        dind_image: "docker.io/library/docker:29.7.1-dind@sha256:3333333333333333333333333333333333333333333333333333333333333333".into(),
        runtime_profile: RUNTIME_PROFILE_GVISOR.into(),
        docker_mode: DOCKER_MODE_PROFILE_DEFAULT.into(),
        workspace_storage_class: "linstor-local".into(),
        network_policy_management: "Managed".into(),
        api_base_url: "https://codewire-dev.sh".into(),
        coordinator_url: "http://codewire-coordinator.dev.svc.cluster.local:8090".into(),
        pod_namespace: "dev".into(),
        warm_pool_shapes: shapes.into(),
        ..Default::default()
    }
}

fn rendered_pool() -> DesiredPool {
    let cfg = dev_cfg("1000m/4096Mi/10Gi=2");
    let config = WarmPoolConfig::from_cfg(&cfg, None).unwrap().unwrap();
    render(&(&cfg).into(), NAMESPACE, &config.wanted)
        .unwrap()
        .pools
        .remove(0)
}

#[derive(Default)]
struct Cluster {
    templates: BTreeMap<String, Value>,
    pools: BTreeMap<String, Value>,
    sandboxes: BTreeMap<String, Value>,
    claims: Vec<Value>,
    requests: Vec<String>,
    next_delete_status: Option<StatusCode>,
}

fn list(kind: &str, items: &BTreeMap<String, Value>) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": format!("{kind}List"),
        "metadata": {},
        "items": items.values().cloned().collect::<Vec<_>>(),
    })
}

fn list_vec(kind: &str, items: &[Value]) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": format!("{kind}List"),
        "metadata": {},
        "items": items,
    })
}

fn client_for(cluster: Arc<Mutex<Cluster>>) -> kube::Client {
    let router = Router::new().fallback(move |request: Request<Body>| {
        let cluster = cluster.clone();
        async move {
            let method = request.method().to_string();
            let path = request.uri().path().to_owned();
            let body = axum::body::to_bytes(request.into_body(), usize::MAX)
                .await
                .unwrap();
            let mut state = cluster.lock().unwrap();
            state.requests.push(format!("{method} {path}"));

            let (status, response) = match method.as_str() {
                "GET" if path.ends_with("/sandboxtemplates") => {
                    (StatusCode::OK, list("SandboxTemplate", &state.templates))
                }
                "GET" if path.ends_with("/sandboxwarmpools") => {
                    (StatusCode::OK, list("SandboxWarmPool", &state.pools))
                }
                "GET" if path.ends_with("/sandboxes") => {
                    (StatusCode::OK, list("Sandbox", &state.sandboxes))
                }
                "GET" if path.ends_with("/sandboxclaims") => {
                    (StatusCode::OK, list_vec("SandboxClaim", &state.claims))
                }
                "PUT" if path.contains("/sandboxwarmpools/") => {
                    let name = path.rsplit('/').next().unwrap().to_owned();
                    let updated: Value = serde_json::from_slice(&body).unwrap();
                    state.pools.insert(name, updated.clone());
                    (StatusCode::OK, updated)
                }
                "DELETE" => {
                    if let Some(code) = state.next_delete_status.take() {
                        (
                            code,
                            json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Failure",
                                "code": code.as_u16(),
                            }),
                        )
                    } else {
                        let name = path.rsplit('/').next().unwrap();
                        if path.contains("/sandboxes/") {
                            state.sandboxes.remove(name);
                        } else if path.contains("/sandboxwarmpools/") {
                            state.pools.remove(name);
                        } else if path.contains("/sandboxtemplates/") {
                            state.templates.remove(name);
                        }
                        (
                            StatusCode::OK,
                            json!({"apiVersion": "v1", "kind": "Status", "status": "Success"}),
                        )
                    }
                }
                other => panic!("unexpected request: {other} {path}"),
            };
            (status, axum::Json(response)).into_response()
        }
    });
    kube::Client::new(
        tower::service_fn(move |request| router.clone().oneshot(request)),
        NAMESPACE,
    )
}

#[tokio::test]
async fn empty_cluster_short_circuits_without_listing_sandboxes_or_claims() {
    let cluster = Arc::new(Mutex::new(Cluster::default()));
    let client = client_for(cluster.clone());

    let result = drain_legacy_pools(&client, NAMESPACE).await.unwrap();
    assert_eq!(result, PoolPass::Unchanged);

    let requests = &cluster.lock().unwrap().requests;
    assert_eq!(
        requests.len(),
        2,
        "only pools + templates listed: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .all(|r| r.contains("/sandboxwarmpools") || r.contains("/sandboxtemplates")),
        "unexpected API calls on empty cluster: {requests:?}"
    );
}

fn legacy_warm_pool_json(pool: &DesiredPool, replicas: i64) -> Value {
    json!({
        "apiVersion": EXTENSIONS_API_VERSION,
        "kind": "SandboxWarmPool",
        "metadata": {
            "name": pool.objects.name,
            "namespace": NAMESPACE,
            "uid": "pool-uid",
            "resourceVersion": "20",
            "labels": {
                "app.kubernetes.io/managed-by": "codewire",
                "codewire.sh/type": crate::sandbox::warm_pool::WARM_POOL_TYPE,
            },
            "annotations": {
                crate::sandbox::warm_pool::POOL_REVISION_ANNOTATION: pool.objects.revision,
            },
        },
        "spec": {
            "replicas": replicas,
            "sandboxTemplateRef": { "name": pool.objects.name },
            "updateStrategy": { "type": "Recreate" },
        },
    })
}

#[tokio::test]
async fn drain_scales_to_zero_deletes_unclaimed_members_then_pool_and_template() {
    let pool = rendered_pool();
    let name = pool.objects.name.clone();
    let hash = sandbox_name_hash(&name);

    let mut live_template = pool.objects.template.clone();
    live_template["metadata"]["uid"] = json!("tmpl-uid");
    live_template["metadata"]["resourceVersion"] = json!("10");

    let live_pool = legacy_warm_pool_json(&pool, 1);

    let member = json!({
        "apiVersion": "agents.x-k8s.io/v1beta1",
        "kind": "Sandbox",
        "metadata": {
            "name": format!("{name}-abcde"),
            "namespace": NAMESPACE,
            "uid": "member-uid",
            "resourceVersion": "30",
            "labels": { MEMBER_POOL_LABEL: hash },
            "ownerReferences": [{
                "apiVersion": EXTENSIONS_API_VERSION,
                "kind": "SandboxWarmPool",
                "name": name,
                "uid": "pool-uid",
                "controller": true,
            }],
        },
    });
    let claim = json!({
        "apiVersion": EXTENSIONS_API_VERSION,
        "kind": "SandboxClaim",
        "metadata": { "name": "sandbox-legacy-1", "namespace": NAMESPACE },
        "spec": { "warmPoolRef": { "name": name } },
    });

    let cluster = Arc::new(Mutex::new(Cluster {
        templates: BTreeMap::from([(name.clone(), live_template)]),
        pools: BTreeMap::from([(name.clone(), live_pool)]),
        sandboxes: BTreeMap::from([(format!("{name}-abcde"), member)]),
        claims: vec![claim],
        ..Default::default()
    }));
    let client = client_for(cluster.clone());

    // Pass 1: scales replicas to 0.
    assert_eq!(
        drain_legacy_pools(&client, NAMESPACE).await.unwrap(),
        PoolPass::Wrote
    );
    assert_eq!(cluster.lock().unwrap().pools[&name]["spec"]["replicas"], 0);
    assert_eq!(cluster.lock().unwrap().sandboxes.len(), 1);

    // Pass 2: deletes the unclaimed member.
    assert_eq!(
        drain_legacy_pools(&client, NAMESPACE).await.unwrap(),
        PoolPass::Wrote
    );
    assert!(cluster.lock().unwrap().sandboxes.is_empty());
    assert!(cluster.lock().unwrap().pools.contains_key(&name));

    // Pass 3: SandboxClaim still references pool -> nothing removed.
    assert_eq!(
        drain_legacy_pools(&client, NAMESPACE).await.unwrap(),
        PoolPass::Unchanged
    );
    assert!(cluster.lock().unwrap().pools.contains_key(&name));
    assert!(cluster.lock().unwrap().templates.contains_key(&name));

    // Pass 4: claim gone -> deletes pool and template.
    cluster.lock().unwrap().claims.clear();
    assert_eq!(
        drain_legacy_pools(&client, NAMESPACE).await.unwrap(),
        PoolPass::Wrote
    );
    assert!(cluster.lock().unwrap().pools.is_empty());
    assert!(cluster.lock().unwrap().templates.is_empty());

    // Pass 5: cluster drained -> Unchanged.
    assert_eq!(
        drain_legacy_pools(&client, NAMESPACE).await.unwrap(),
        PoolPass::Unchanged
    );
}

#[tokio::test]
async fn drain_maps_409_to_conflict_and_404_delete_to_wrote() {
    let pool = rendered_pool();
    let name = pool.objects.name.clone();

    let live_pool = legacy_warm_pool_json(&pool, 0);

    let cluster = Arc::new(Mutex::new(Cluster {
        pools: BTreeMap::from([(name.clone(), live_pool)]),
        next_delete_status: Some(StatusCode::CONFLICT),
        ..Default::default()
    }));
    let client = client_for(cluster.clone());

    assert_eq!(
        drain_legacy_pools(&client, NAMESPACE).await.unwrap(),
        PoolPass::Conflict
    );

    cluster.lock().unwrap().next_delete_status = Some(StatusCode::NOT_FOUND);
    assert_eq!(
        drain_legacy_pools(&client, NAMESPACE).await.unwrap(),
        PoolPass::Wrote
    );
}
