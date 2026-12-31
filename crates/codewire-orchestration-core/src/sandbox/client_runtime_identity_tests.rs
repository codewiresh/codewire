use super::*;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, Response, StatusCode};
use serde_json::json;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

const NS: &str = "dev-sandboxes";
const CLAIM: &str = "sandbox-env-test";
const CLAIM_UID: &str = "claim-uid";
const POD: &str = "workspace-existing";
const SANDBOX: &str = "sandbox-existing";
const POD_UID: &str = "pod-uid";
const TIMEOUT: Duration = Duration::from_secs(2);

fn opts() -> ClaimOpts {
    ClaimOpts {
        environment_id: "env-test".into(),
        org_id: "org-test".into(),
        operation_generation: 7,
        ..Default::default()
    }
}

fn claim(generation: i64) -> Value {
    json!({
        "apiVersion": super::super::EXTENSIONS_API_VERSION, "kind": "SandboxClaim",
        "metadata": { "name": CLAIM, "namespace": NS, "uid": CLAIM_UID, "resourceVersion": "12", "generation": 30,
            "labels": runtime_identity_labels("env-test", "org-test", generation, "sandbox"),
            "annotations": { "fixture": "preserve" }, "finalizers": [DELETION_PROTECTION_FINALIZER] },
        "spec": { "warmPoolRef": { "name": "unchanged-private-shadow" },
            "additionalPodMetadata": { "labels": runtime_identity_labels("env-test", "org-test", generation, "workspace"),
                "annotations": { "fixture": "also-preserve" } } },
        "status": { "sandbox": { "name": SANDBOX },
            "conditions": [{ "type": "Ready", "status": "True", "observedGeneration": 4 }] }
    })
}

fn owner(api: &str, kind: &str, name: &str, uid: &str) -> Value {
    json!({ "apiVersion": api, "kind": kind, "name": name, "uid": uid, "controller": true })
}

fn sandbox(generation: i64) -> Value {
    json!({
        "apiVersion": "agents.x-k8s.io/v1beta1", "kind": "Sandbox",
        "metadata": { "name": SANDBOX, "namespace": NS, "uid": "sandbox-uid", "generation": 4,
            "annotations": { "agents.x-k8s.io/pod-name": POD },
            "ownerReferences": [owner(super::super::EXTENSIONS_API_VERSION, "SandboxClaim", CLAIM, CLAIM_UID)] },
        "spec": { "podTemplate": { "metadata": {
            "labels": runtime_identity_labels("env-test", "org-test", generation, "workspace") } } },
        "status": { "conditions": [{ "type": "Ready", "status": "True", "observedGeneration": 4 }] }
    })
}

fn pod(generation: i64) -> Value {
    json!({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": { "name": POD, "namespace": NS, "uid": POD_UID,
            "labels": runtime_identity_labels("env-test", "org-test", generation, "workspace"),
            "ownerReferences": [owner("agents.x-k8s.io/v1beta1", "Sandbox", SANDBOX, "sandbox-uid")] },
        "status": { "phase": "Running", "conditions": [{ "type": "Ready", "status": "True" }] }
    })
}

type Recorded = Arc<Mutex<Vec<(Method, String, Value)>>>;

fn client(responses: Vec<(StatusCode, Value)>) -> (SandboxClient, Recorded) {
    let requests = Arc::new(Mutex::new(Vec::new()));
    let recorded = requests.clone();
    let queued = Arc::new(Mutex::new(VecDeque::from(responses)));
    let service = Router::new().fallback(move |request: Request<Body>| {
        let recorded = recorded.clone();
        let queued = queued.clone();
        async move {
            let method = request.method().clone();
            let path = request.uri().path().to_owned();
            let bytes = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
            let body = if bytes.is_empty() {
                Value::Null
            } else {
                serde_json::from_slice(&bytes).unwrap()
            };
            recorded.lock().unwrap().push((method, path, body));
            let (status, body) = queued
                .lock()
                .unwrap()
                .pop_front()
                .expect("unexpected Kubernetes call");
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });
    (
        SandboxClient::new(Client::new(service, "default"), NS),
        requests,
    )
}

fn observation() -> RuntimeIdentityObservation {
    RuntimeIdentityObservation {
        sandbox_uid: "sandbox-uid".into(),
        pod: WorkspacePodIdentity {
            name: POD.into(),
            uid: POD_UID.into(),
        },
    }
}

#[tokio::test]
async fn observation_resolves_annotated_pod_name_and_pins_both_object_uids() {
    let (client, requests) = client(vec![
        (StatusCode::OK, claim(6)),
        (StatusCode::OK, sandbox(6)),
        (StatusCode::OK, pod(6)),
    ]);
    let actual = tokio::time::timeout(
        TIMEOUT,
        client.observe_claim_runtime_identity(&opts(), CLAIM, CLAIM_UID),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(actual, observation());
    assert!(
        requests.lock().unwrap()[2]
            .1
            .ends_with(&format!("/pods/{POD}"))
    );
}

#[test]
fn claim_patch_is_uid_rv_bound_metadata_only_and_idempotent() {
    let old: DynamicObject = serde_json::from_value(claim(6)).unwrap();
    require_runtime_claim(&old, NS, &opts(), CLAIM, CLAIM_UID).unwrap();
    let patch = runtime_claim_identity_patch(&old, &opts())
        .unwrap()
        .unwrap();
    assert_eq!(patch["metadata"]["uid"], CLAIM_UID);
    assert_eq!(patch["metadata"]["resourceVersion"], "12");
    assert_eq!(patch["metadata"]["labels"][LABEL_TYPE], "sandbox");
    assert_eq!(
        patch["spec"]["additionalPodMetadata"]["labels"][LABEL_TYPE],
        "workspace"
    );
    assert_eq!(patch["spec"].as_object().unwrap().len(), 1);
    assert!(patch.pointer("/metadata/finalizers").is_none());
    assert!(patch.pointer("/metadata/ownerReferences").is_none());
    assert!(patch.pointer("/metadata/annotations").is_none());
    assert!(
        patch
            .pointer("/spec/additionalPodMetadata/annotations")
            .is_none()
    );
    let current: DynamicObject = serde_json::from_value(claim(7)).unwrap();
    assert!(
        runtime_claim_identity_patch(&current, &opts())
            .unwrap()
            .is_none()
    );
    let mut missing_rv = old;
    missing_rv.metadata.resource_version = None;
    assert!(runtime_claim_identity_patch(&missing_rv, &opts()).is_err());
}

#[test]
fn claim_identity_rejects_wrong_owner_uid_scope_deletion_and_future_generation() {
    let mutations = [
        ("/metadata/uid", json!("replacement")),
        ("/metadata/name", json!("other-claim")),
        ("/metadata/namespace", json!("other-namespace")),
        (
            "/metadata/labels/codewire.sh~1environment-id",
            json!("other-env"),
        ),
        ("/metadata/labels/codewire.sh~1org-id", json!("other-org")),
        ("/metadata/labels/codewire.sh~1type", json!("workspace")),
        (
            "/metadata/labels/codewire.sh~1environment-operation-generation",
            json!("8"),
        ),
        (
            "/metadata/labels/codewire.sh~1environment-operation-generation",
            json!("0"),
        ),
        (
            "/metadata/labels/codewire.sh~1environment-operation-generation",
            json!("opaque-canary"),
        ),
    ];
    for (path, value) in mutations {
        let mut object = claim(6);
        *object.pointer_mut(path).unwrap() = value;
        let object = serde_json::from_value(object).unwrap();
        let error = require_runtime_claim(&object, NS, &opts(), CLAIM, CLAIM_UID).unwrap_err();
        assert!(!error.to_string().contains("opaque-canary"));
    }
    let mut object = claim(6);
    object["metadata"]["deletionTimestamp"] = json!("2026-09-06T00:00:00Z");
    let object = serde_json::from_value(object).unwrap();
    assert!(require_runtime_claim(&object, NS, &opts(), CLAIM, CLAIM_UID).is_err());
    let mut absent_generation = opts();
    absent_generation.operation_generation = 0;
    assert!(
        require_runtime_claim(
            &serde_json::from_value(claim(6)).unwrap(),
            NS,
            &absent_generation,
            CLAIM,
            CLAIM_UID
        )
        .is_err()
    );
}

#[test]
fn runtime_claim_accepts_staged_restore_claim_and_refuses_foreign_or_invalid_names() {
    let staged_name = crate::sandbox::restore_claim_name("env-test", 7);
    let mut staged = claim(7);
    staged["metadata"]["name"] = json!(staged_name);
    let staged_obj: DynamicObject = serde_json::from_value(staged).unwrap();
    require_runtime_claim(&staged_obj, NS, &opts(), &staged_name, CLAIM_UID).unwrap();

    for invalid_name in [
        format!("{CLAIM}-r0"),
        format!("{CLAIM}-rabc"),
        format!("{CLAIM}-extra"),
        crate::sandbox::restore_claim_name("other-env", 7),
    ] {
        let mut obj = claim(7);
        obj["metadata"]["name"] = json!(invalid_name);
        let obj: DynamicObject = serde_json::from_value(obj).unwrap();
        assert!(
            require_runtime_claim(&obj, NS, &opts(), &invalid_name, CLAIM_UID).is_err(),
            "claim name {invalid_name} should be refused"
        );
    }
}

#[test]
fn propagation_requires_all_labels_and_current_sandbox_readiness_not_claim_generation() {
    let evaluate = |claim: Value, sandbox: Value, pod: Value| {
        runtime_identity_converged(
            &serde_json::from_value(claim).unwrap(),
            &serde_json::from_value(sandbox).unwrap(),
            &serde_json::from_value(pod).unwrap(),
            &opts(),
        )
    };
    // Claim generation is deliberately 30; its Ready forwards Sandbox's 4.
    assert!(evaluate(claim(7), sandbox(7), pod(7)));
    assert!(!evaluate(claim(6), sandbox(7), pod(7)));
    assert!(!evaluate(claim(7), sandbox(6), pod(7)));
    assert!(!evaluate(claim(7), sandbox(7), pod(6)));
    let mut stale = sandbox(7);
    stale["status"]["conditions"][0]["observedGeneration"] = json!(3);
    assert!(!evaluate(claim(7), stale, pod(7)));
    let mut not_ready = pod(7);
    not_ready["status"]["conditions"][0]["status"] = json!("False");
    assert!(!evaluate(claim(7), sandbox(7), not_ready));
    let mut stale = claim(7);
    stale["spec"]["additionalPodMetadata"]["labels"][super::super::LABEL_OPERATION_GENERATION] =
        json!("6");
    assert!(!evaluate(stale, sandbox(7), pod(7)));
}

/// A Pod whose containers have started from resolved images while DinD's
/// Docker daemon is still starting: neither the Pod nor anything above it is
/// Ready yet.
fn started_pod(generation: i64) -> Value {
    let mut pod = pod(generation);
    pod["spec"] = json!({
        "containers": [{ "name": "workspace", "image": "w" }, { "name": "dind", "image": "d" }],
        "initContainers": [{ "name": "daemon-init", "image": "i" }]
    });
    pod["status"] = json!({
        "phase": "Running",
        "conditions": [{ "type": "Ready", "status": "False" }],
        "containerStatuses": [
            { "name": "workspace", "image": "w", "imageID": "w@sha256:1", "ready": true, "started": true, "restartCount": 0 },
            { "name": "dind", "image": "d", "imageID": "d@sha256:2", "ready": false, "started": true, "restartCount": 0 }
        ],
        "initContainerStatuses": [
            { "name": "daemon-init", "image": "i", "imageID": "i@sha256:3", "ready": false, "started": false,
              "restartCount": 0, "state": { "terminated": { "exitCode": 0 } } }
        ]
    });
    pod
}

#[test]
fn the_bind_trigger_needs_converged_labels_and_started_containers_not_readiness() {
    let evaluate = |claim: Value, sandbox: Value, pod: Value| {
        runtime_bind_ready(
            &serde_json::from_value(claim).unwrap(),
            &serde_json::from_value(sandbox).unwrap(),
            &serde_json::from_value(pod).unwrap(),
            &opts(),
        )
    };
    let not_ready = |mut object: Value| {
        object["status"]["conditions"][0]["status"] = json!("False");
        object
    };
    // DinD still starting: nothing is Ready, yet the chain is bind-ready.
    assert!(evaluate(
        not_ready(claim(7)),
        not_ready(sandbox(7)),
        started_pod(7)
    ));
    assert!(!runtime_identity_converged(
        &serde_json::from_value(not_ready(claim(7))).unwrap(),
        &serde_json::from_value(not_ready(sandbox(7))).unwrap(),
        &serde_json::from_value(started_pod(7)).unwrap(),
        &opts(),
    ));
    // Labels on each object.
    assert!(!evaluate(claim(6), sandbox(7), started_pod(7)));
    assert!(!evaluate(claim(7), sandbox(6), started_pod(7)));
    assert!(!evaluate(claim(7), sandbox(7), started_pod(6)));
    // The Sandbox status must report the current spec, whatever its status.
    let mut stale = sandbox(7);
    stale["status"]["conditions"][0]["observedGeneration"] = json!(3);
    assert!(!evaluate(claim(7), stale, started_pod(7)));
    let mut missing = sandbox(7);
    missing["status"]["conditions"] = json!([]);
    assert!(!evaluate(claim(7), missing, started_pod(7)));
    // No object may be deleting.
    for target in ["claim", "sandbox", "pod"] {
        let (mut c, mut s, mut p) = (claim(7), sandbox(7), started_pod(7));
        let object = match target {
            "claim" => &mut c,
            "sandbox" => &mut s,
            _ => &mut p,
        };
        object["metadata"]["deletionTimestamp"] = json!("2026-10-02T00:00:00Z");
        assert!(!evaluate(c, s, p), "{target} deleting");
    }
    // The Pod is Running and every container started from a resolved image.
    type Mutation = (&'static str, fn(&mut Value));
    let mutations: [Mutation; 7] = [
        ("pending", |p| p["status"]["phase"] = json!("Pending")),
        ("not started", |p| {
            p["status"]["containerStatuses"][1]["started"] = json!(false)
        }),
        ("no imageID", |p| {
            p["status"]["containerStatuses"][1]["imageID"] = json!("")
        }),
        ("missing status", |p| {
            p["status"]["containerStatuses"]
                .as_array_mut()
                .unwrap()
                .pop();
        }),
        ("init running", |p| {
            p["status"]["initContainerStatuses"][0]["state"] = json!({ "running": {} });
        }),
        ("init failed", |p| {
            p["status"]["initContainerStatuses"][0]["state"]["terminated"]["exitCode"] = json!(1);
        }),
        ("init without imageID", |p| {
            p["status"]["initContainerStatuses"][0]["imageID"] = json!("")
        }),
    ];
    for (label, mutate) in mutations {
        let mut pod = started_pod(7);
        mutate(&mut pod);
        assert!(!evaluate(claim(7), sandbox(7), pod), "{label}");
    }
    // A restartable init sidecar counts once started.
    let mut sidecar = started_pod(7);
    sidecar["status"]["initContainerStatuses"][0]["state"] = json!({ "running": {} });
    sidecar["status"]["initContainerStatuses"][0]["started"] = json!(true);
    assert!(evaluate(claim(7), sandbox(7), sidecar));
}

#[test]
fn warm_adoption_is_bind_ready_once_inline_pod_labels_land_before_sandbox_status_advances() {
    let mut warm_opts = opts();
    warm_opts.operation_generation = 1;

    let evaluate = |claim: Value, sandbox: Value, pod: Value, current_opts: &ClaimOpts| {
        runtime_bind_ready(
            &serde_json::from_value(claim).unwrap(),
            &serde_json::from_value(sandbox).unwrap(),
            &serde_json::from_value(pod).unwrap(),
            current_opts,
        )
    };

    let warm_claim = || {
        let mut c = claim(1);
        c["spec"]["warmPoolRef"] = json!({ "name": "cw-pool-500m-1024mi-5gi-01234567" });
        c["status"]["conditions"][0]["status"] = json!("False");
        c["status"]["conditions"][0]["reason"] = json!("SandboxUpdatePending");
        c
    };
    let warm_sandbox = || {
        let mut s = sandbox(1);
        s["metadata"]["generation"] = json!(2);
        s["metadata"]["labels"][crate::sandbox::warm_pool::LAUNCH_TYPE_LABEL] = json!("warm");
        // SandboxReconciler has not bumped observedGeneration from 1 -> 2 yet.
        s["status"]["conditions"][0]["observedGeneration"] = json!(1);
        s
    };

    // Fresh warm-pool adoption with inline Pod labels already landed is
    // bind-ready without waiting for SandboxReconciler's status patch, while
    // runtime_identity_converged still waits for observedGeneration == 2.
    assert!(evaluate(
        warm_claim(),
        warm_sandbox(),
        started_pod(1),
        &warm_opts
    ));
    assert!(!runtime_identity_converged(
        &serde_json::from_value(warm_claim()).unwrap(),
        &serde_json::from_value(warm_sandbox()).unwrap(),
        &serde_json::from_value(started_pod(1)).unwrap(),
        &warm_opts,
    ));

    // Negative proofs: every precondition is required.
    // 1. Non-first generation (restart/recreate/spec drift) must wait on observedGeneration.
    let mut gen2_opts = opts();
    gen2_opts.operation_generation = 2;
    let mut c2 = claim(2);
    c2["spec"]["warmPoolRef"] = json!({ "name": "cw-pool-500m-1024mi-5gi-01234567" });
    let mut s2 = sandbox(2);
    s2["metadata"]["generation"] = json!(3);
    s2["metadata"]["labels"][crate::sandbox::warm_pool::LAUNCH_TYPE_LABEL] = json!("warm");
    s2["status"]["conditions"][0]["observedGeneration"] = json!(2);
    assert!(!evaluate(c2, s2, started_pod(2), &gen2_opts));

    // 2. Claim without warmPoolRef (cold create) or with a non-canonical
    //    warm-pool name must wait on observedGeneration.
    let mut cold_claim = warm_claim();
    cold_claim["spec"]
        .as_object_mut()
        .unwrap()
        .remove("warmPoolRef");
    assert!(!evaluate(
        cold_claim,
        warm_sandbox(),
        started_pod(1),
        &warm_opts
    ));
    let mut non_canonical_pool_claim = warm_claim();
    non_canonical_pool_claim["spec"]["warmPoolRef"] = json!({ "name": "warm-pool-abc123" });
    assert!(!evaluate(
        non_canonical_pool_claim,
        warm_sandbox(),
        started_pod(1),
        &warm_opts
    ));

    // 3. Sandbox without launch-type=warm must wait on observedGeneration.
    let mut cold_sandbox = warm_sandbox();
    cold_sandbox["metadata"]["labels"][crate::sandbox::warm_pool::LAUNCH_TYPE_LABEL] =
        json!("cold");
    assert!(!evaluate(
        warm_claim(),
        cold_sandbox,
        started_pod(1),
        &warm_opts
    ));

    // 4. Suspended Sandbox must be refused.
    let mut suspended = warm_sandbox();
    suspended["spec"]["operatingMode"] = json!("Suspended");
    assert!(!evaluate(
        warm_claim(),
        suspended,
        started_pod(1),
        &warm_opts
    ));

    // 5. Prior Ready condition not True or observedGeneration == 0 must be refused.
    let mut not_ready_sb = warm_sandbox();
    not_ready_sb["status"]["conditions"][0]["status"] = json!("False");
    assert!(!evaluate(
        warm_claim(),
        not_ready_sb,
        started_pod(1),
        &warm_opts
    ));

    let mut zero_obs = warm_sandbox();
    zero_obs["status"]["conditions"][0]["observedGeneration"] = json!(0);
    assert!(!evaluate(
        warm_claim(),
        zero_obs,
        started_pod(1),
        &warm_opts
    ));

    // 6. Pod still missing the environment's identity labels must be refused
    //    (preserves EgressService.Admit NotLabelledForItsBinding).
    let mut unlabelled_pod = started_pod(1);
    unlabelled_pod["metadata"]["labels"]
        .as_object_mut()
        .unwrap()
        .remove(super::super::LABEL_ENV_ID);
    assert!(!evaluate(
        warm_claim(),
        warm_sandbox(),
        unlabelled_pod,
        &warm_opts
    ));
}

#[test]
fn restoring_standard_workspace_is_bind_ready_while_startup_probe_waits_on_rebind() {
    let evaluate = |claim: Value, sandbox: Value, pod: Value| {
        runtime_bind_ready(
            &serde_json::from_value(claim).unwrap(),
            &serde_json::from_value(sandbox).unwrap(),
            &serde_json::from_value(pod).unwrap(),
            &opts(),
        )
    };
    let not_ready = |mut object: Value| {
        object["status"]["conditions"][0]["status"] = json!("False");
        object
    };
    let restoring_pod = || {
        let mut pod = pod(7);
        pod["spec"] = json!({
            "runtimeClassName": "standard",
            "containers": [{
                "name": "workspace",
                "image": "pod-runtime@sha256:1",
                "env": [{ "name": "CODEWIRE_VM_RESTORE_GENERATION", "value": "1" }]
            }]
        });
        pod["status"] = json!({
            "phase": "Running",
            "conditions": [{ "type": "Ready", "status": "False" }],
            "containerStatuses": [{
                "name": "workspace",
                "image": "pod-runtime@sha256:1",
                "imageID": "pod-runtime@sha256:1",
                "ready": false,
                "started": false,
                "restartCount": 0,
                "state": { "running": {} }
            }]
        });
        pod
    };

    // During hibernate restore, pod-runtime withholds daemon/ready until the
    // restored daemon completes BindWorkspace; kubelet keeps started=false
    // while state.running is set with a resolved imageID.
    assert!(evaluate(
        not_ready(claim(7)),
        not_ready(sandbox(7)),
        restoring_pod()
    ));
    assert!(!runtime_identity_converged(
        &serde_json::from_value(not_ready(claim(7))).unwrap(),
        &serde_json::from_value(not_ready(sandbox(7))).unwrap(),
        &serde_json::from_value(restoring_pod()).unwrap(),
        &opts(),
    ));

    type Mutation = (&'static str, fn(&mut Value));
    let refusals: [Mutation; 7] = [
        ("still waiting", |p| {
            p["status"]["containerStatuses"][0]["state"] = json!({ "waiting": {} });
        }),
        ("no imageID", |p| {
            p["status"]["containerStatuses"][0]["imageID"] = json!("");
        }),
        ("cold boot without restore env", |p| {
            p["spec"]["containers"][0]["env"] = json!([]);
        }),
        ("zero restore generation", |p| {
            p["spec"]["containers"][0]["env"][0]["value"] = json!("0");
        }),
        ("non-numeric restore generation", |p| {
            p["spec"]["containers"][0]["env"][0]["value"] = json!("abc");
        }),
        ("valueFrom restore env", |p| {
            p["spec"]["containers"][0]["env"][0] = json!({
                "name": "CODEWIRE_VM_RESTORE_GENERATION",
                "valueFrom": { "fieldRef": { "fieldPath": "metadata.name" } }
            });
        }),
        ("non-standard runtime class", |p| {
            p["spec"]["runtimeClassName"] = json!("kata-clh");
        }),
    ];
    for (label, mutate) in refusals {
        let mut pod = restoring_pod();
        mutate(&mut pod);
        assert!(
            !evaluate(not_ready(claim(7)), not_ready(sandbox(7)), pod),
            "{label}"
        );
    }

    // Non-workspace containers still require started=true even on a restoring Pod.
    let mut with_sidecar = restoring_pod();
    with_sidecar["spec"]["containers"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "name": "dind", "image": "d" }));
    with_sidecar["status"]["containerStatuses"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "name": "dind",
            "image": "d",
            "imageID": "d@sha256:2",
            "ready": false,
            "started": false,
            "restartCount": 0,
            "state": { "running": {} }
        }));
    assert!(!evaluate(
        not_ready(claim(7)),
        not_ready(sandbox(7)),
        with_sidecar
    ));
}

#[tokio::test]
async fn publisher_sends_only_the_validated_conditional_patch() {
    let (client, requests) = client(vec![(StatusCode::OK, claim(6)), (StatusCode::OK, claim(7))]);
    tokio::time::timeout(
        TIMEOUT,
        client.reconcile_claim_runtime_identity(&opts(), CLAIM, CLAIM_UID),
    )
    .await
    .unwrap()
    .unwrap();
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0].0, Method::GET);
    assert_eq!(requests[1].0, Method::PATCH);
    assert!(requests[1].1.ends_with(&format!("/sandboxclaims/{CLAIM}")));
    assert_eq!(
        requests[1].2,
        runtime_claim_identity_patch(&serde_json::from_value(claim(6)).unwrap(), &opts())
            .unwrap()
            .unwrap()
    );
}

#[tokio::test]
async fn publisher_does_not_rebase_a_patch_after_conflict_or_replacement() {
    let conflict = json!({ "apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "Conflict", "message": "synthetic-canary", "code": 409 });
    let (client, requests) = client(vec![
        (StatusCode::OK, claim(6)),
        (StatusCode::CONFLICT, conflict),
    ]);
    let error = tokio::time::timeout(
        TIMEOUT,
        client.reconcile_claim_runtime_identity(&opts(), CLAIM, CLAIM_UID),
    )
    .await
    .unwrap()
    .unwrap_err();
    assert!(!error.to_string().contains("canary"));
    assert_eq!(requests.lock().unwrap().len(), 2);
    let mut replaced = claim(6);
    replaced["metadata"]["uid"] = json!("replacement");
    let (client, requests) = self::client(vec![(StatusCode::OK, replaced)]);
    assert!(
        client
            .reconcile_claim_runtime_identity(&opts(), CLAIM, CLAIM_UID)
            .await
            .is_err()
    );
    assert_eq!(requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn identical_retry_does_not_mutate_the_claim() {
    let (client, requests) = client(vec![(StatusCode::OK, claim(7))]);
    client
        .reconcile_claim_runtime_identity(&opts(), CLAIM, CLAIM_UID)
        .await
        .unwrap();
    assert_eq!(requests.lock().unwrap().len(), 1);
    assert_eq!(requests.lock().unwrap()[0].0, Method::GET);
}

#[tokio::test]
async fn wait_observes_controller_propagation_without_patching_a_pod_or_sandbox() {
    let (client, requests) = client(vec![
        (StatusCode::OK, claim(7)),
        (StatusCode::OK, sandbox(6)),
        (StatusCode::OK, pod(6)),
        (StatusCode::OK, claim(7)),
        (StatusCode::OK, sandbox(7)),
        (StatusCode::OK, pod(7)),
    ]);
    client
        .wait_for_claim_runtime_identity(&opts(), CLAIM, CLAIM_UID, &observation(), TIMEOUT)
        .await
        .unwrap();
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 6);
    assert!(requests.iter().all(|(method, _, _)| method == Method::GET));
    assert!(requests[1].1.ends_with(&format!("/sandboxes/{SANDBOX}")));
    assert!(requests[2].1.ends_with(&format!("/pods/{POD}")));
}

#[tokio::test]
async fn wait_rejects_replaced_uids_or_mismatched_controller_lineage() {
    for case in 0..5 {
        let mut current_claim = claim(7);
        let mut current_sandbox = sandbox(7);
        let mut current_pod = pod(7);
        match case {
            0 => current_claim["metadata"]["uid"] = json!("replacement"),
            1 => current_sandbox["metadata"]["ownerReferences"][0]["uid"] = json!("other-claim"),
            2 => current_pod["metadata"]["uid"] = json!("replacement"),
            3 => current_pod["metadata"]["ownerReferences"][0]["uid"] = json!("other-sandbox"),
            4 => current_sandbox["metadata"]["uid"] = json!("replacement"),
            _ => unreachable!(),
        }
        let mut responses = Vec::new();
        if case == 4 {
            responses.extend([
                (StatusCode::OK, claim(7)),
                (StatusCode::OK, sandbox(6)),
                (StatusCode::OK, pod(6)),
            ]);
        }
        responses.extend([
            (StatusCode::OK, current_claim),
            (StatusCode::OK, current_sandbox),
            (StatusCode::OK, current_pod),
        ]);
        let (client, requests) = client(responses);
        assert!(
            client
                .wait_for_claim_runtime_identity(&opts(), CLAIM, CLAIM_UID, &observation(), TIMEOUT)
                .await
                .is_err()
        );
        assert!(
            requests
                .lock()
                .unwrap()
                .iter()
                .all(|(method, _, _)| method == Method::GET)
        );
    }
}

#[tokio::test]
async fn partial_propagation_wait_is_bounded_and_does_not_mutate() {
    let (client, requests) = client(vec![
        (StatusCode::OK, claim(7)),
        (StatusCode::OK, sandbox(6)),
        (StatusCode::OK, pod(6)),
    ]);
    assert!(
        client
            .wait_for_claim_runtime_identity(
                &opts(),
                CLAIM,
                CLAIM_UID,
                &observation(),
                Duration::from_millis(1)
            )
            .await
            .is_err()
    );
    assert!(
        requests
            .lock()
            .unwrap()
            .iter()
            .all(|(method, _, _)| method == Method::GET)
    );
}

fn unbound_claim() -> Value {
    let mut claim = claim(7);
    claim["status"] = json!({ "conditions": [] });
    claim
}

/// Design §12: the Pod name comes from the bound Sandbox's controller-
/// published annotation, never the Claim's own name.
#[tokio::test]
async fn the_pod_name_follows_the_bound_sandbox_and_never_the_claim_name() {
    let (sandboxes, requests) = client(vec![
        (StatusCode::OK, claim(7)),
        (StatusCode::OK, sandbox(7)),
    ]);
    assert_eq!(sandboxes.get_pod_name("env-test").await.unwrap(), POD);
    assert!(
        requests.lock().unwrap()[1]
            .1
            .ends_with(&format!("/sandboxes/{SANDBOX}"))
    );

    // An unbound Claim has no runtime: no fallback to `sandbox-<env>`.
    let (sandboxes, requests) = client(vec![(StatusCode::OK, unbound_claim())]);
    assert!(sandboxes.get_pod_name("env-test").await.is_err());
    assert!(client_requests_end(&requests, 1));
    let (sandboxes, _) = client(vec![(StatusCode::OK, unbound_claim())]);
    assert!(sandboxes.bound_sandbox_name("env-test").await.is_err());
}

fn client_requests_end(requests: &Recorded, count: usize) -> bool {
    requests.lock().unwrap().len() == count
}

/// Once bound, the current workspace Pod must be the bound incarnation; a
/// replacement under the same name is refused until its own binding exists.
#[tokio::test]
async fn the_current_workspace_pod_is_the_bound_incarnation() {
    let responses = || {
        vec![
            (StatusCode::OK, claim(7)),
            (StatusCode::OK, sandbox(7)),
            (StatusCode::OK, pod(7)),
        ]
    };
    let (sandboxes, _) = client(responses());
    assert_eq!(
        sandboxes
            .current_workspace_pod("env-test", None)
            .await
            .unwrap(),
        WorkspacePodIdentity {
            name: POD.into(),
            uid: POD_UID.into(),
        }
    );
    let (sandboxes, _) = client(responses());
    assert!(
        sandboxes
            .current_workspace_pod("env-test", Some(POD_UID))
            .await
            .is_ok()
    );
    let (sandboxes, _) = client(responses());
    assert!(
        sandboxes
            .current_workspace_pod("env-test", Some("replacement-uid"))
            .await
            .is_err()
    );
    // A Pod the Sandbox does not control is not the workspace.
    let mut foreign = pod(7);
    foreign["metadata"]["ownerReferences"][0]["uid"] = json!("other-sandbox");
    let (sandboxes, _) = client(vec![
        (StatusCode::OK, claim(7)),
        (StatusCode::OK, sandbox(7)),
        (StatusCode::OK, foreign),
    ]);
    assert!(
        sandboxes
            .current_workspace_pod("env-test", None)
            .await
            .is_err()
    );
}

/// The liveness and create probes find the Pod through the bound Sandbox,
/// and report none for an unbound Claim instead of guessing its name.
#[tokio::test]
async fn the_probe_resolves_the_pod_through_the_sandbox_without_a_name_fallback() {
    let (sandboxes, requests) = client(vec![
        (StatusCode::OK, claim(7)),
        (StatusCode::OK, sandbox(7)),
        (StatusCode::OK, pod(7)),
    ]);
    let probe = sandboxes.probe_environment("env-test").await.unwrap();
    assert!(probe.claim_ready && probe.pod_exists);
    assert_eq!(
        (probe.pod_name.as_str(), probe.pod_uid.as_str()),
        (POD, POD_UID)
    );
    assert!(
        requests.lock().unwrap()[2]
            .1
            .ends_with(&format!("/pods/{POD}"))
    );

    let (sandboxes, requests) = client(vec![(StatusCode::OK, unbound_claim())]);
    let probe = sandboxes.probe_environment("env-test").await.unwrap();
    assert!(probe.claim_exists && !probe.pod_exists && probe.pod_name.is_empty());
    assert!(
        client_requests_end(&requests, 1),
        "the probe guessed a Pod name"
    );
}

/// #6790: when the adopted Sandbox name is already known, Claim, Sandbox and
/// Pod are read in parallel in one round trip and still verified live; a stale
/// hint falls back cleanly to the Claim's actual Sandbox.
#[tokio::test]
async fn hinted_bindable_runtime_reads_chain_in_parallel_and_falls_back_on_mismatch() {
    let routed_client = |claim_val: Value, sandbox_val: Value, pod_val: Value| {
        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded = requests.clone();
        let service = Router::new().fallback(move |request: Request<Body>| {
            let recorded = recorded.clone();
            let claim_val = claim_val.clone();
            let sandbox_val = sandbox_val.clone();
            let pod_val = pod_val.clone();
            async move {
                let path = request.uri().path().to_owned();
                recorded.lock().unwrap().push(path.clone());
                let (status, body) = if path.ends_with(&format!("/sandboxclaims/{CLAIM}")) {
                    (StatusCode::OK, claim_val)
                } else if path.ends_with(&format!("/sandboxes/{SANDBOX}")) {
                    (StatusCode::OK, sandbox_val)
                } else if path.ends_with(&format!("/pods/{POD}")) {
                    (StatusCode::OK, pod_val)
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        json!({"kind": "Status", "status": "Failure", "code": 404}),
                    )
                };
                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            }
        });
        (
            SandboxClient::new(Client::new(service, "default"), NS),
            requests,
        )
    };

    // Pod named identically to Sandbox (the warm-pool convention): 3 parallel GETs.
    let mut same_name_sandbox = sandbox(7);
    same_name_sandbox["metadata"]["annotations"]["agents.x-k8s.io/pod-name"] = json!(SANDBOX);
    let mut same_name_pod = pod(7);
    same_name_pod["metadata"]["name"] = json!(SANDBOX);
    same_name_pod["spec"] = json!({"containers": [{"name": "workspace"}]});
    same_name_pod["status"]["containerStatuses"] = json!([{"name": "workspace", "started": true, "imageID": "docker-pullable://ws@sha256:00"}]);

    let requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let recorded = requests.clone();
    let claim_val = claim(7);
    let sb_val = same_name_sandbox.clone();
    let pod_val = same_name_pod.clone();
    let service = Router::new().fallback(move |request: Request<Body>| {
        let recorded = recorded.clone();
        let claim_val = claim_val.clone();
        let sb_val = sb_val.clone();
        let pod_val = pod_val.clone();
        async move {
            let path = request.uri().path().to_owned();
            recorded.lock().unwrap().push(path.clone());
            let body = if path.ends_with(&format!("/sandboxclaims/{CLAIM}")) {
                claim_val
            } else if path.ends_with(&format!("/sandboxes/{SANDBOX}")) {
                sb_val
            } else if path.ends_with(&format!("/pods/{SANDBOX}")) {
                pod_val
            } else {
                panic!("unexpected path {path}");
            };
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });
    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);
    let read = sandboxes
        .read_bindable_runtime_with_hint(&opts(), CLAIM, CLAIM_UID, SANDBOX)
        .await
        .unwrap();
    assert!(read.bind_ready);
    assert_eq!(read.observation.pod.name, SANDBOX);
    assert_eq!(requests.lock().unwrap().len(), 3);

    // Mismatched hint falls back to reading the Claim's actual Sandbox and Pod.
    let mut ready_pod = pod(7);
    ready_pod["spec"] = json!({"containers": [{"name": "workspace"}]});
    ready_pod["status"]["containerStatuses"] = json!([{"name": "workspace", "started": true, "imageID": "docker-pullable://ws@sha256:00"}]);
    let (sandboxes, _) = routed_client(claim(7), sandbox(7), ready_pod);
    let read = sandboxes
        .read_bindable_runtime_with_hint(&opts(), CLAIM, CLAIM_UID, "stale-sandbox")
        .await
        .unwrap();
    assert!(read.bind_ready);
    assert_eq!(read.observation.pod.name, POD);
}

#[tokio::test]
async fn wait_for_claim_runtime_identity_converges_fast_and_refuses_pod_replacement() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let claim_reads = Arc::new(AtomicUsize::new(0));
    let claim_reads_srv = claim_reads.clone();
    let mut same_name_sandbox = sandbox(7);
    same_name_sandbox["metadata"]["annotations"]["agents.x-k8s.io/pod-name"] = json!(SANDBOX);
    let mut same_name_pod = pod(7);
    same_name_pod["metadata"]["name"] = json!(SANDBOX);

    let service = Router::new().fallback(move |request: Request<Body>| {
        let claim_reads = claim_reads_srv.clone();
        let sb_val = same_name_sandbox.clone();
        let pod_val = same_name_pod.clone();
        async move {
            let path = request.uri().path().to_owned();
            let body = if path.ends_with(&format!("/sandboxclaims/{CLAIM}")) {
                let mut c = claim(7);
                if claim_reads.fetch_add(1, Ordering::SeqCst) == 0 {
                    c["status"]["conditions"] = json!([{"type": "Ready", "status": "False"}]);
                }
                c
            } else if path.ends_with(&format!("/sandboxes/{SANDBOX}")) {
                sb_val
            } else if path.ends_with(&format!("/pods/{SANDBOX}")) {
                pod_val
            } else {
                panic!("unexpected path {path}");
            };
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });
    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);
    let expected = RuntimeIdentityObservation::for_test("sandbox-uid", SANDBOX, POD_UID);
    sandboxes
        .wait_for_claim_runtime_identity(
            &opts(),
            CLAIM,
            CLAIM_UID,
            &expected,
            Duration::from_secs(30),
        )
        .await
        .expect("converges once Claim Ready=True lands");
    assert_eq!(claim_reads.load(Ordering::SeqCst), 2);

    // Replacing the Pod UID must still be refused immediately.
    let mut replaced_pod = pod(7);
    replaced_pod["metadata"]["name"] = json!(SANDBOX);
    replaced_pod["metadata"]["uid"] = json!("pod-uid-replaced");
    let mut same_sb = sandbox(7);
    same_sb["metadata"]["annotations"]["agents.x-k8s.io/pod-name"] = json!(SANDBOX);
    let claim_ok = claim(7);
    let replaced_service = Router::new().fallback(move |request: Request<Body>| {
        let claim_ok = claim_ok.clone();
        let same_sb = same_sb.clone();
        let replaced_pod = replaced_pod.clone();
        async move {
            let path = request.uri().path().to_owned();
            let body = if path.ends_with(&format!("/sandboxclaims/{CLAIM}")) {
                claim_ok
            } else if path.ends_with(&format!("/sandboxes/{SANDBOX}")) {
                same_sb
            } else if path.ends_with(&format!("/pods/{SANDBOX}")) {
                replaced_pod
            } else {
                panic!("unexpected path {path}");
            };
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });
    let replaced_client = SandboxClient::new(Client::new(replaced_service, "default"), NS);
    let err = replaced_client
        .wait_for_claim_runtime_identity(
            &opts(),
            CLAIM,
            CLAIM_UID,
            &expected,
            Duration::from_secs(30),
        )
        .await
        .expect_err("replaced Pod UID must be refused");
    assert!(err.to_string().contains("replaced"), "{err:#}");
}

#[tokio::test]
async fn probe_environment_reads_same_name_and_custom_pod_name() {
    let mut custom_pod = pod(7);
    custom_pod["status"]["podIP"] = json!("10.244.0.42");
    let claim_val = claim(7);
    let sb_val = sandbox(7);
    let service = Router::new().fallback(move |request: Request<Body>| {
        let claim_val = claim_val.clone();
        let sb_val = sb_val.clone();
        let custom_pod = custom_pod.clone();
        async move {
            let path = request.uri().path().to_owned();
            let (status, body) = if path.ends_with(&format!("/sandboxclaims/{CLAIM}")) {
                (StatusCode::OK, claim_val)
            } else if path.ends_with(&format!("/sandboxes/{SANDBOX}")) {
                (StatusCode::OK, sb_val)
            } else if path.ends_with(&format!("/pods/{POD}")) {
                (StatusCode::OK, custom_pod)
            } else {
                (
                    StatusCode::NOT_FOUND,
                    json!({"kind": "Status", "status": "Failure", "code": 404}),
                )
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });
    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);
    let probe = sandboxes.probe_environment("env-test").await.unwrap();
    assert!(probe.claim_exists && probe.claim_ready && probe.pod_exists);
    assert_eq!(probe.pod_name, POD);
    assert_eq!(probe.pod_uid, POD_UID);
    assert_eq!(probe.pod_ip, "10.244.0.42");
}

#[tokio::test]
async fn ensure_access_stack_creates_first_and_updates_on_conflict() {
    let methods = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let recorded = methods.clone();
    let existing = Arc::new(Mutex::new(std::collections::HashSet::<String>::new()));
    let existing_srv = existing.clone();
    let service = Router::new().fallback(move |request: Request<Body>| {
        let recorded = recorded.clone();
        let existing = existing_srv.clone();
        async move {
            let method = request.method().clone();
            let path = request.uri().path().to_owned();
            recorded
                .lock()
                .unwrap()
                .push((method.to_string(), path.clone()));
            let body_bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                .await
                .unwrap_or_default();
            let (status, body) = match method {
                Method::POST => {
                    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
                    let name = parsed["metadata"]["name"].as_str().unwrap().to_owned();
                    let key = format!("{path}/{name}");
                    let mut set = existing.lock().unwrap();
                    if set.insert(key) {
                        (StatusCode::CREATED, parsed)
                    } else {
                        (
                            StatusCode::CONFLICT,
                            json!({"kind": "Status", "status": "Failure", "reason": "AlreadyExists", "code": 409}),
                        )
                    }
                }
                Method::GET => {
                    let name = path.rsplit('/').next().unwrap();
                    let kind = if path.contains("/services/") {
                        "Service"
                    } else {
                        "NetworkPolicy"
                    };
                    (
                        StatusCode::OK,
                        json!({"apiVersion": "v1", "kind": kind, "metadata": {"name": name, "namespace": NS, "resourceVersion": "5"}, "spec": {}}),
                    )
                }
                Method::PUT => {
                    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
                    (StatusCode::OK, parsed)
                }
                Method::DELETE => (StatusCode::NOT_FOUND, json!({"kind": "Status", "code": 404})),
                _ => (StatusCode::METHOD_NOT_ALLOWED, json!({})),
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });
    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);
    let template_opts = crate::sandbox::template::TemplateOpts {
        environment_id: "env-test".into(),
        ..Default::default()
    };

    // First call: fresh creation uses POST directly (no GET before POST).
    sandboxes.ensure_access_stack(&template_opts).await.unwrap();
    {
        let ops = methods.lock().unwrap();
        assert!(
            ops.iter().all(|(m, _)| m != "GET"),
            "fresh ensure_access_stack should not GET before POST: {ops:?}"
        );
        assert!(
            ops.iter()
                .any(|(m, p)| m == "POST" && p.ends_with("/services"))
        );
        assert!(
            ops.iter()
                .any(|(m, p)| m == "POST" && p.ends_with("/networkpolicies"))
        );
    }

    // Second call: 409 Conflict falls back cleanly to GET + PUT update.
    methods.lock().unwrap().clear();
    sandboxes.ensure_access_stack(&template_opts).await.unwrap();
    {
        let ops = methods.lock().unwrap();
        assert!(
            ops.iter().any(|(m, _)| m == "GET"),
            "conflict fallback must GET: {ops:?}"
        );
        assert!(
            ops.iter().any(|(m, _)| m == "PUT"),
            "conflict fallback must PUT: {ops:?}"
        );
    }
}

#[tokio::test]
async fn ensure_access_stack_preserves_existing_direct_udp_port_on_conflict() {
    let existing_service_name = crate::sandbox::template::direct_udp_service_name("env-test");
    let existing_service_name_srv = existing_service_name.clone();
    let updated_ports = Arc::new(Mutex::new(Vec::<i64>::new()));
    let updated_ports_srv = Arc::clone(&updated_ports);

    let service = Router::new().fallback(move |request: Request<Body>| {
        let existing_service_name = existing_service_name_srv.clone();
        let updated_ports = Arc::clone(&updated_ports_srv);
        async move {
            let method = request.method().clone();
            let path = request.uri().path().to_owned();
            let body_bytes = to_bytes(request.into_body(), 1024 * 1024)
                .await
                .unwrap_or_default();
            let (status, body) = match method {
                Method::POST => {
                    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
                    let name = parsed["metadata"]["name"].as_str().unwrap_or("");
                    if name == existing_service_name {
                        (
                            StatusCode::CONFLICT,
                            json!({"kind": "Status", "status": "Failure", "reason": "AlreadyExists", "code": 409}),
                        )
                    } else {
                        (StatusCode::CREATED, parsed)
                    }
                }
                Method::GET if path.ends_with(&format!("/services/{existing_service_name}")) => (
                    StatusCode::OK,
                    json!({
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": {
                            "name": existing_service_name,
                            "namespace": NS,
                            "resourceVersion": "9",
                            "labels": {
                                "codewire.sh/runtime-network": "direct-udp"
                            },
                            "annotations": {
                                "lbipam.cilium.io/ips": "203.0.113.36"
                            }
                        },
                        "spec": {
                            "type": "LoadBalancer",
                            "clusterIP": "10.96.0.42",
                            "ports": [{
                                "name": "tailnet-udp",
                                "protocol": "UDP",
                                "port": 41700,
                                "targetPort": i64::from(codewire_daemon_proto::WORKSPACE_TAILNET_UDP_PORT)
                            }]
                        }
                    }),
                ),
                Method::PUT if path.ends_with(&format!("/services/{existing_service_name}")) => {
                    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
                    if let Some(port) = parsed.pointer("/spec/ports/0/port").and_then(Value::as_i64)
                    {
                        updated_ports.lock().unwrap().push(port);
                    }
                    (StatusCode::OK, parsed)
                }
                _ => (StatusCode::OK, json!({})),
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });

    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);
    let template_opts = crate::sandbox::template::TemplateOpts {
        environment_id: "env-test".into(),
        organization_id: "org-test".into(),
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD.into(),
        direct_udp_lb_enabled: true,
        direct_udp_lb_ip: "203.0.113.36".into(),
        // Simulate a retry or concurrent create whose WarmPoolCache chose a different port.
        direct_udp_lb_port: 52888,
        direct_udp_lb_class: "io.cilium/l2-announcer".into(),
        direct_udp_lb_sharing_key: "codewire-direct-udp".into(),
        ..Default::default()
    };

    sandboxes.ensure_access_stack(&template_opts).await.unwrap();
    assert_eq!(
        *updated_ports.lock().unwrap(),
        vec![41700],
        "conflict update on an existing direct-UDP Service must keep its already-allocated port"
    );
}

#[tokio::test]
async fn ensure_access_stack_updates_direct_udp_port_when_lb_ip_changes() {
    let existing_service_name = crate::sandbox::template::direct_udp_service_name("env-test");
    let existing_service_name_srv = existing_service_name.clone();
    let updated_ports = Arc::new(Mutex::new(Vec::<i64>::new()));
    let updated_ports_srv = Arc::clone(&updated_ports);

    let service = Router::new().fallback(move |request: Request<Body>| {
        let existing_service_name = existing_service_name_srv.clone();
        let updated_ports = Arc::clone(&updated_ports_srv);
        async move {
            let method = request.method().clone();
            let path = request.uri().path().to_owned();
            let body_bytes = to_bytes(request.into_body(), 1024 * 1024)
                .await
                .unwrap_or_default();
            let (status, body) = match method {
                Method::POST => {
                    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
                    if parsed["metadata"]["name"].as_str() == Some(existing_service_name.as_str()) {
                        (
                            StatusCode::CONFLICT,
                            json!({"kind": "Status", "status": "Failure", "reason": "AlreadyExists", "code": 409}),
                        )
                    } else {
                        (StatusCode::CREATED, parsed)
                    }
                }
                Method::GET if path.ends_with(&format!("/services/{existing_service_name}")) => (
                    StatusCode::OK,
                    json!({
                        "apiVersion": "v1",
                        "kind": "Service",
                        "metadata": {
                            "name": existing_service_name,
                            "namespace": NS,
                            "resourceVersion": "9",
                            "labels": {
                                "codewire.sh/runtime-network": "direct-udp"
                            },
                            "annotations": {
                                "lbipam.cilium.io/ips": "203.0.113.36"
                            }
                        },
                        "spec": {
                            "type": "LoadBalancer",
                            "clusterIP": "10.96.0.42",
                            "ports": [{
                                "name": "tailnet-udp",
                                "protocol": "UDP",
                                "port": 41700,
                                "targetPort": i64::from(codewire_daemon_proto::WORKSPACE_TAILNET_UDP_PORT)
                            }]
                        }
                    }),
                ),
                Method::PUT if path.ends_with(&format!("/services/{existing_service_name}")) => {
                    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
                    if let Some(port) = parsed.pointer("/spec/ports/0/port").and_then(Value::as_i64)
                    {
                        updated_ports.lock().unwrap().push(port);
                    }
                    (StatusCode::OK, parsed)
                }
                _ => (StatusCode::OK, json!({})),
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });

    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);
    let template_opts = crate::sandbox::template::TemplateOpts {
        environment_id: "env-test".into(),
        organization_id: "org-test".into(),
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD.into(),
        direct_udp_lb_enabled: true,
        direct_udp_lb_ip: "203.0.113.99".into(),
        direct_udp_lb_port: 52888,
        direct_udp_lb_class: "io.cilium/l2-announcer".into(),
        direct_udp_lb_sharing_key: "codewire-direct-udp".into(),
        ..Default::default()
    };

    sandboxes.ensure_access_stack(&template_opts).await.unwrap();
    assert_eq!(
        *updated_ports.lock().unwrap(),
        vec![52888],
        "when the configured LoadBalancer IP changes, the newly rendered port must be applied"
    );
}

#[tokio::test]
async fn wait_for_claim_runtime_identity_reads_chain_in_one_parallel_rtt() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight_srv = in_flight.clone();
    let max_in_flight_srv = max_in_flight.clone();
    let mut same_name_sandbox = sandbox(7);
    same_name_sandbox["metadata"]["annotations"]["agents.x-k8s.io/pod-name"] = json!(SANDBOX);
    let mut same_name_pod = pod(7);
    same_name_pod["metadata"]["name"] = json!(SANDBOX);
    let claim_val = claim(7);

    let service = Router::new().fallback(move |request: Request<Body>| {
        let in_flight = in_flight_srv.clone();
        let max_in_flight = max_in_flight_srv.clone();
        let claim_val = claim_val.clone();
        let sb_val = same_name_sandbox.clone();
        let pod_val = same_name_pod.clone();
        async move {
            let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            max_in_flight.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(40)).await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            let path = request.uri().path().to_owned();
            let body = if path.ends_with(&format!("/sandboxclaims/{CLAIM}")) {
                claim_val
            } else if path.ends_with(&format!("/sandboxes/{SANDBOX}")) {
                sb_val
            } else if path.ends_with(&format!("/pods/{SANDBOX}")) {
                pod_val
            } else {
                panic!("unexpected path {path}");
            };
            Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });
    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);
    let expected = RuntimeIdentityObservation::for_test("sandbox-uid", SANDBOX, POD_UID);
    let started = std::time::Instant::now();
    sandboxes
        .wait_for_claim_runtime_identity_parallel(
            &opts(),
            CLAIM,
            CLAIM_UID,
            &expected,
            Duration::from_secs(5),
        )
        .await
        .expect("parallel chain verification converges");
    let elapsed = started.elapsed();
    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        3,
        "Claim, Sandbox, and Pod GETs must run in parallel"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "3 parallel 40 ms GETs should finish promptly without stalling, took {elapsed:?}"
    );
}

#[tokio::test]
async fn probe_environment_with_hint_reads_in_one_parallel_rtt_and_falls_back_on_mismatch() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let in_flight_srv = in_flight.clone();
    let max_in_flight_srv = max_in_flight.clone();
    let mut same_name_sandbox = sandbox(7);
    same_name_sandbox["metadata"]["annotations"]["agents.x-k8s.io/pod-name"] = json!(SANDBOX);
    same_name_sandbox["metadata"]["labels"][crate::sandbox::warm_pool::LAUNCH_TYPE_LABEL] =
        json!("warm");
    let mut same_name_pod = pod(7);
    same_name_pod["metadata"]["name"] = json!(SANDBOX);
    same_name_pod["status"]["podIP"] = json!("10.244.0.99");
    let claim_val = claim(7);

    let service = Router::new().fallback(move |request: Request<Body>| {
        let in_flight = in_flight_srv.clone();
        let max_in_flight = max_in_flight_srv.clone();
        let claim_val = claim_val.clone();
        let sb_val = same_name_sandbox.clone();
        let pod_val = same_name_pod.clone();
        async move {
            let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            max_in_flight.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(40)).await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
            let path = request.uri().path().to_owned();
            let (status, body) = if path.ends_with(&format!("/sandboxclaims/{CLAIM}")) {
                (StatusCode::OK, claim_val)
            } else if path.ends_with(&format!("/sandboxes/{SANDBOX}")) {
                (StatusCode::OK, sb_val)
            } else if path.ends_with(&format!("/pods/{SANDBOX}")) {
                (StatusCode::OK, pod_val)
            } else {
                (
                    StatusCode::NOT_FOUND,
                    json!({"kind": "Status", "status": "Failure", "code": 404}),
                )
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });
    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);

    let started = std::time::Instant::now();
    let probe = sandboxes
        .probe_environment_with_hint("env-test", SANDBOX)
        .await
        .expect("hinted probe succeeds");
    let elapsed = started.elapsed();
    assert!(probe.claim_exists && probe.claim_ready && probe.pod_exists);
    assert_eq!(probe.pod_name, SANDBOX);
    assert_eq!(probe.pod_uid, POD_UID);
    assert_eq!(probe.pod_ip, "10.244.0.99");
    assert_eq!(probe.launch_type, "warm");
    assert_eq!(
        max_in_flight.load(Ordering::SeqCst),
        3,
        "hinted probe must issue Claim, Sandbox, and Pod GETs in parallel"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "hinted probe should finish promptly without stalling, took {elapsed:?}"
    );

    // A stale/wrong hint falls back cleanly to live Sandbox + Pod reads.
    let fallback = sandboxes
        .probe_environment_with_hint("env-test", "stale-sandbox-name")
        .await
        .expect("mismatched hint falls back cleanly");
    assert!(fallback.claim_exists && fallback.pod_exists);
    assert_eq!(fallback.pod_name, SANDBOX);
    assert_eq!(fallback.pod_uid, POD_UID);
}

#[tokio::test]
async fn probe_environment_with_hint_probes_direct_warm_pod_in_single_pod_get() {
    let direct_pod_name = format!(
        "{}1000m-1024mi-120gi-abc",
        crate::sandbox::direct_pool::DIRECT_SLOT_PREFIX
    );
    let paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let paths_srv = Arc::clone(&paths);
    let direct_pod = json!({
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": direct_pod_name,
            "namespace": NS,
            "uid": POD_UID,
            "labels": {
                crate::sandbox::LABEL_ENV_ID: "env-direct",
                crate::sandbox::LABEL_TYPE: "workspace",
                crate::sandbox::DIRECT_WARM_POOL_LABEL: "true",
            }
        },
        "spec": {
            "serviceAccountName": codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT
        },
        "status": {
            "phase": "Running",
            "podIP": "10.244.0.77",
            "conditions": [{"type": "Ready", "status": "True"}]
        }
    });

    let pod_name_srv = direct_pod_name.clone();
    let service = Router::new().fallback(move |request: Request<Body>| {
        let paths = Arc::clone(&paths_srv);
        let pod_val = direct_pod.clone();
        let pod_name = pod_name_srv.clone();
        async move {
            let path = request.uri().path().to_owned();
            paths.lock().unwrap().push(path.clone());
            let (status, body) = if path.ends_with(&format!("/pods/{pod_name}")) {
                (StatusCode::OK, pod_val)
            } else {
                (
                    StatusCode::NOT_FOUND,
                    json!({"kind": "Status", "status": "Failure", "code": 404}),
                )
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });
    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);

    let probe = sandboxes
        .probe_environment_with_hint("env-direct", &direct_pod_name)
        .await
        .expect("direct warm pod probe succeeds");
    assert!(probe.pod_exists && probe.claim_ready);
    assert_eq!(probe.pod_name, direct_pod_name);
    assert_eq!(probe.pod_uid, POD_UID);
    assert_eq!(probe.pod_ip, "10.244.0.77");
    let recorded = paths.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![format!("/api/v1/namespaces/{NS}/pods/{direct_pod_name}")],
        "direct warm-Pod probe must issue only one Pod GET and zero SandboxClaim/Sandbox GETs"
    );
}

#[tokio::test]
async fn ensure_access_stack_overlaps_direct_udp_lookup_with_daemon_service_and_policy() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));
    let created = Arc::new(Mutex::new(Vec::<String>::new()));
    let in_flight_srv = in_flight.clone();
    let max_in_flight_srv = max_in_flight.clone();
    let created_srv = created.clone();

    let service = Router::new().fallback(move |request: Request<Body>| {
        let in_flight = in_flight_srv.clone();
        let max_in_flight = max_in_flight_srv.clone();
        let created = created_srv.clone();
        async move {
            let current = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            max_in_flight.fetch_max(current, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(40)).await;
            in_flight.fetch_sub(1, Ordering::SeqCst);

            let method = request.method().clone();
            let path = request.uri().path().to_owned();
            let body_bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                .await
                .unwrap_or_default();
            let (status, body) = match method {
                Method::GET if path.ends_with("/services") => (
                    StatusCode::OK,
                    json!({"apiVersion": "v1", "kind": "ServiceList", "items": []}),
                ),
                Method::GET => (
                    StatusCode::NOT_FOUND,
                    json!({"kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404}),
                ),
                Method::POST => {
                    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
                    let name = parsed["metadata"]["name"].as_str().unwrap().to_owned();
                    created.lock().unwrap().push(name);
                    (StatusCode::CREATED, parsed)
                }
                _ => (StatusCode::METHOD_NOT_ALLOWED, json!({})),
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });
    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);
    let template_opts = crate::sandbox::template::TemplateOpts {
        environment_id: "env-test".into(),
        direct_udp_lb_enabled: true,
        direct_udp_lb_ip: "203.0.113.10".into(),
        direct_udp_lb_port_start: 32000,
        direct_udp_lb_port_end: 32100,
        ..Default::default()
    };

    let started = std::time::Instant::now();
    sandboxes.ensure_access_stack(&template_opts).await.unwrap();
    let elapsed = started.elapsed();

    assert!(
        max_in_flight.load(Ordering::SeqCst) >= 4,
        "direct-UDP GET+LIST must overlap with daemon Service and NetworkPolicy POSTs (max_in_flight={})",
        max_in_flight.load(Ordering::SeqCst)
    );
    // 2 waves of 40 ms (parallel GET+LIST+daemon_svc+netpol, then direct_udp POST)
    // vs 3+ serial waves (120+ ms) before.
    assert!(
        elapsed < Duration::from_secs(2),
        "parallelized ensure_access_stack should finish promptly without stalling, took {elapsed:?}"
    );
    let mut names = created.lock().unwrap().clone();
    names.sort();
    assert_eq!(
        names.len(),
        3,
        "must create all 3 access objects: {names:?}"
    );
}

#[tokio::test]
async fn current_workspace_pod_resolves_staged_restore_claim_when_canonical_pod_is_scaled_down() {
    let canonical_name = claim_name("env-test");
    let staged_name = crate::sandbox::restore_claim_name("env-test", 1);

    let canonical_claim = claim(7);
    let mut staged_claim = claim(7);
    staged_claim["metadata"]["name"] = json!(staged_name);
    staged_claim["metadata"]["uid"] = json!("staged-claim-uid");
    staged_claim["status"]["sandbox"]["name"] = json!(staged_name);

    let mut staged_sb = sandbox(7);
    staged_sb["metadata"]["name"] = json!(staged_name);
    staged_sb["metadata"]["uid"] = json!("staged-sb-uid");
    staged_sb["metadata"]["annotations"] = json!({"agents.x-k8s.io/pod-name": staged_name});

    let mut staged_pod = pod(7);
    staged_pod["metadata"]["name"] = json!(staged_name);
    staged_pod["metadata"]["uid"] = json!("staged-pod-uid");
    staged_pod["metadata"]["ownerReferences"][0]["name"] = json!(staged_name);
    staged_pod["metadata"]["ownerReferences"][0]["uid"] = json!("staged-sb-uid");

    let canonical_path = format!(
        "/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/{NS}/sandboxclaims/{canonical_name}"
    );
    let list_path =
        format!("/apis/extensions.agents.x-k8s.io/v1beta1/namespaces/{NS}/sandboxclaims");
    let staged_sb_path =
        format!("/apis/agents.x-k8s.io/v1beta1/namespaces/{NS}/sandboxes/{staged_name}");
    let staged_pod_path = format!("/api/v1/namespaces/{NS}/pods/{staged_name}");

    let service = Router::new().fallback(move |request: Request<Body>| {
        let canonical = canonical_claim.clone();
        let staged = staged_claim.clone();
        let staged_sb = staged_sb.clone();
        let staged_pod = staged_pod.clone();
        let canonical_path = canonical_path.clone();
        let list_path = list_path.clone();
        let staged_sb_path = staged_sb_path.clone();
        let staged_pod_path = staged_pod_path.clone();
        async move {
            let path = request.uri().path().to_owned();
            let (status, body) = if path == canonical_path {
                (StatusCode::OK, canonical)
            } else if path == list_path {
                (
                    StatusCode::OK,
                    json!({
                        "apiVersion": "extensions.agents.x-k8s.io/v1beta1",
                        "kind": "SandboxClaimList",
                        "items": [canonical, staged],
                    }),
                )
            } else if path == staged_sb_path {
                (StatusCode::OK, staged_sb)
            } else if path == staged_pod_path {
                (StatusCode::OK, staged_pod)
            } else {
                (
                    StatusCode::NOT_FOUND,
                    json!({"kind": "Status", "status": "Failure", "reason": "NotFound", "code": 404}),
                )
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });

    let sandboxes = SandboxClient::new(Client::new(service, "default"), NS);
    let resolved = sandboxes
        .current_workspace_pod_object("env-test")
        .await
        .unwrap();
    assert_eq!(
        resolved.metadata.name.as_deref(),
        Some(staged_name.as_str())
    );
    assert_eq!(resolved.metadata.uid.as_deref(), Some("staged-pod-uid"));
}
