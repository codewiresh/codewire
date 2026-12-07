//! Regression tests for `KubernetesDriver::claim_readiness` on direct
//! warm-Pod (`cw-dpool-*`) Sandboxes (#7142).

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response, StatusCode};
use serde_json::{Value, json};

use super::*;

fn driver_with_direct_pods(pods: Vec<Value>) -> (Arc<dyn RuntimeDriver>, Arc<Mutex<Vec<String>>>) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let seen = requests.clone();
    let list_body = json!({
        "apiVersion": "v1",
        "kind": "PodList",
        "metadata": {},
        "items": pods,
    });
    let service = Router::new().fallback(move |request: Request<Body>| {
        let seen = seen.clone();
        let list_body = list_body.clone();
        async move {
            let path = request.uri().path().to_string();
            let query = request.uri().query().unwrap_or_default().to_string();
            seen.lock()
                .unwrap()
                .push(format!("{} {path}?{query}", request.method()));
            if path.ends_with("/pods") {
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Body::from(list_body.to_string()))
                    .unwrap()
            } else {
                let not_found = json!({
                    "apiVersion": "v1",
                    "kind": "Status",
                    "status": "Failure",
                    "reason": "NotFound",
                    "code": 404
                });
                Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .header("content-type", "application/json")
                    .body(Body::from(not_found.to_string()))
                    .unwrap()
            }
        }
    });
    let client = kube::Client::new(service, "the-default-namespace");
    (
        KubernetesDriver::shared(client, Default::default()),
        requests,
    )
}

fn direct_warm_pod(name: &str, env_id: &str, phase: &str, ready: bool, reason: &str) -> Value {
    let mut condition = json!({
        "type": "Ready",
        "status": if ready { "True" } else { "False" },
    });
    if !reason.is_empty() {
        condition["reason"] = json!(reason);
    }
    json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": name,
            "namespace": "dev-sandboxes",
            "uid": format!("uid-{name}"),
            "labels": {
                (crate::sandbox::DIRECT_WARM_POOL_LABEL): "cw-pool-2000m-8192mi-120gi-44f0fd83",
                (crate::sandbox::LABEL_ENV_ID): env_id,
                (crate::sandbox::LABEL_TYPE): "workspace"
            }
        },
        "spec": {
            "serviceAccountName": codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT,
            "containers": []
        },
        "status": {
            "phase": phase,
            "podIP": "10.92.4.187",
            "conditions": [condition]
        }
    })
}

#[tokio::test]
async fn ready_direct_warm_pod_is_claim_ready_when_claim_is_absent() {
    let pod = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-1dcea65b",
        "env-1",
        "Running",
        true,
        "",
    );
    let (driver, requests) = driver_with_direct_pods(vec![pod]);

    let readiness = driver
        .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
        .await
        .unwrap();

    assert_eq!(readiness, ClaimReadiness::Ready);
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 3, "{requests:?}");
    assert!(
        requests[0].starts_with("GET ") && requests[0].contains("/sandboxclaims/sandbox-env-1")
    );
    assert!(
        requests[1].starts_with("GET ")
            && requests[1].contains("/namespaces/dev-sandboxes/sandboxclaims?"),
        "{requests:?}"
    );
    assert!(
        requests[2].starts_with("GET /api/v1/namespaces/dev-sandboxes/pods?"),
        "{requests:?}"
    );
}

#[tokio::test]
async fn unready_direct_warm_pod_reports_not_ready_with_reason() {
    let pending_with_reason = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-aaaa1111",
        "env-1",
        "Pending",
        false,
        "ContainersNotReady",
    );
    let (driver, _) = driver_with_direct_pods(vec![pending_with_reason]);
    assert_eq!(
        driver
            .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
            .await
            .unwrap(),
        ClaimReadiness::NotReady {
            reason: "ContainersNotReady".into()
        }
    );

    let mut pending_no_conditions = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-bbbb2222",
        "env-1",
        "Pending",
        false,
        "",
    );
    pending_no_conditions["status"]
        .as_object_mut()
        .unwrap()
        .remove("conditions");
    let (driver, _) = driver_with_direct_pods(vec![pending_no_conditions]);
    assert_eq!(
        driver
            .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
            .await
            .unwrap(),
        ClaimReadiness::NotReady {
            reason: "Pending".into()
        }
    );
}

#[tokio::test]
async fn invalid_terminating_or_ambiguous_direct_warm_pods_fail_closed() {
    // Terminating direct warm-Pod is treated as Absent.
    let mut terminating = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-cccc3333",
        "env-1",
        "Running",
        true,
        "",
    );
    terminating["metadata"]["deletionTimestamp"] = json!("2026-12-06T00:00:00Z");
    let (driver, _) = driver_with_direct_pods(vec![terminating]);
    assert_eq!(
        driver
            .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
            .await
            .unwrap(),
        ClaimReadiness::Absent
    );

    // Controller-owned Pod or wrong ServiceAccount is rejected as Absent.
    let mut owned = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-dddd4444",
        "env-1",
        "Running",
        true,
        "",
    );
    owned["metadata"]["ownerReferences"] = json!([{
        "apiVersion": "agents.x-k8s.io/v1beta1",
        "kind": "Sandbox",
        "name": "other",
        "uid": "other-uid",
        "controller": true
    }]);
    let mut wrong_sa = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-eeee5555",
        "env-1",
        "Running",
        true,
        "",
    );
    wrong_sa["spec"]["serviceAccountName"] = json!("default");
    let (driver, _) = driver_with_direct_pods(vec![owned, wrong_sa]);
    assert_eq!(
        driver
            .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
            .await
            .unwrap(),
        ClaimReadiness::Absent
    );

    // Multiple live direct warm-Pods for the same env fail closed with Err.
    let pod_a = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-1111aaaa",
        "env-1",
        "Running",
        true,
        "",
    );
    let pod_b = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-2222bbbb",
        "env-1",
        "Running",
        true,
        "",
    );
    let (driver, _) = driver_with_direct_pods(vec![pod_a, pod_b]);
    assert!(
        driver
            .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn failed_and_succeeded_direct_warm_pods_report_terminal_phase_reasons() {
    // A crashed workspace container leaves phase=Failed while Ready=False still
    // carries ContainersNotReady; terminal phase must win so liveness classifies
    // it as PodFailed.
    let failed = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-aaaa1111",
        "env-1",
        "Failed",
        false,
        "ContainersNotReady",
    );
    let (driver, _) = driver_with_direct_pods(vec![failed]);
    assert_eq!(
        driver
            .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
            .await
            .unwrap(),
        ClaimReadiness::NotReady {
            reason: "PodFailed".into()
        }
    );

    let mut evicted = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-bbbb2222",
        "env-1",
        "Failed",
        false,
        "ContainersNotReady",
    );
    evicted["status"]["reason"] = json!("Evicted");
    let (driver, _) = driver_with_direct_pods(vec![evicted]);
    assert_eq!(
        driver
            .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
            .await
            .unwrap(),
        ClaimReadiness::NotReady {
            reason: "Evicted".into()
        }
    );

    let succeeded = direct_warm_pod(
        "cw-dpool-2000m-8192mi-120gi-44f0fd83-cccc3333",
        "env-1",
        "Succeeded",
        false,
        "PodCompleted",
    );
    let (driver, _) = driver_with_direct_pods(vec![succeeded]);
    assert_eq!(
        driver
            .claim_readiness(&Placement::new("dev-sandboxes"), "env-1")
            .await
            .unwrap(),
        ClaimReadiness::NotReady {
            reason: "PodSucceeded".into()
        }
    );
}
