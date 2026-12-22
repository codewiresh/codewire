//! Exercise cleanup without a successful creation-time template lookup.

use super::*;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, Response, StatusCode};
use serde_json::json;
use std::sync::{Arc, Mutex};

type Objects = BTreeMap<(String, String), Value>;

fn fixture(
    list_failure: bool,
    retain_owned: bool,
    replace_owned: bool,
) -> (SandboxClient, Arc<Mutex<Objects>>) {
    let mut initial = BTreeMap::new();
    for (plural, kind) in [
        ("sandboxtemplates", "SandboxTemplate"),
        ("sandboxwarmpools", "SandboxWarmPool"),
    ] {
        for environment in ["env-test", "env-foreign"] {
            let name = format!("{plural}-{environment}");
            initial.insert((plural.into(), name.clone()), json!({
                "apiVersion": super::super::EXTENSIONS_API_VERSION, "kind": kind,
                "metadata": {"name":name, "namespace":"dev-sandboxes", "uid":format!("uid-{name}"),
                    "labels":{LABEL_ENV_ID:environment}}
            }));
        }
    }
    let objects = Arc::new(Mutex::new(initial));
    let stored = objects.clone();
    let service = Router::new().fallback(move |request: Request<Body>| {
        let stored = stored.clone();
        async move {
            let uri = request.uri().clone();
            let method = request.method().clone();
            let bytes = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
            let body: Value = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap() };
            let path: Vec<_> = uri.path().split('/').filter(|part| !part.is_empty()).collect();
            assert!(path.contains(&"dev-sandboxes"), "cleanup escaped its namespace");
            let list = method == Method::GET && uri.query().is_some();
            let mut objects = stored.lock().unwrap();
            let (status, body) = if method == Method::POST {
                // Create: the fallback stores the object under its plural.
                let key = (path[path.len()-1].to_owned(), body["metadata"]["name"].as_str().unwrap().to_owned());
                match objects.entry(key) {
                    std::collections::btree_map::Entry::Occupied(_) => (StatusCode::CONFLICT, json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"AlreadyExists","code":409})),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(body.clone());
                        (StatusCode::CREATED, body)
                    }
                }
            } else if list {
                let plural = *path.last().unwrap();
                if plural == "sandboxwarmpools" {
                    assert!(uri.query().unwrap().contains("labelSelector=codewire.sh%2Fenvironment-id%3Denv-test"));
                }
                // Identity-free templates carry no label: templates are
                // listed whole, and cleanup selects its own.
                if plural == "sandboxtemplates" {
                    assert!(!uri.query().unwrap().contains("labelSelector"));
                }
                if list_failure && plural == "sandboxtemplates" {
                    (StatusCode::FORBIDDEN, json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"Forbidden","code":403}))
                } else {
                    // PVCs and templates are listed unfiltered: cleanup matches them itself.
                    let items: Vec<_> = objects.iter().filter(|((resource, _), value)| resource == plural && (matches!(plural, "persistentvolumeclaims" | "sandboxtemplates") || value["metadata"]["labels"][LABEL_ENV_ID] == "env-test")).map(|(_, value)| value.clone()).collect();
                    (StatusCode::OK, json!({"apiVersion":"v1","kind":"List","metadata":{},"items":items}))
                }
            } else {
                let key = (path[path.len()-2].to_owned(), path[path.len()-1].to_owned());
                if method == Method::DELETE && objects.contains_key(&key) {
                    assert!(!key.1.ends_with("env-foreign"), "cleanup selected a foreign environment");
                    if replace_owned {
                        let replacement = objects.get_mut(&key).unwrap();
                        replacement["metadata"]["uid"] = "foreign-replacement-uid".into();
                        replacement["metadata"]["labels"][LABEL_ENV_ID] = "env-foreign".into();
                    }
                    if body.pointer("/preconditions/uid").is_some_and(|uid| uid != &objects[&key]["metadata"]["uid"]) {
                        (StatusCode::CONFLICT, json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"Conflict","code":409}))
                    } else {
                        if !retain_owned { objects.remove(&key); }
                        (StatusCode::OK, json!({"apiVersion":"v1","kind":"Status","status":"Success","code":200}))
                    }
                } else if let Some(value) = objects.get(&key) {
                    (StatusCode::OK, value.clone())
                } else {
                    (StatusCode::NOT_FOUND, json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404}))
                }
            };
            Response::builder().status(status).header("content-type", "application/json").body(Body::from(body.to_string())).unwrap()
        }
    });
    (
        SandboxClient::new(Client::new(service, "default"), "dev-sandboxes"),
        objects,
    )
}

#[tokio::test]
async fn cleanup_without_template_hint_discovers_owned_objects_and_preserves_foreign_objects() {
    let (client, objects) = fixture(false, false, false);
    let before = client
        .environment_residue("env-test", "", None, false)
        .await
        .unwrap();
    assert_eq!(
        before.resources,
        [
            "SandboxTemplate/sandboxtemplates-env-test",
            "SandboxWarmPool/sandboxwarmpools-env-test"
        ]
    );
    client
        .delete_environment_resources("env-test", "", None, false, Duration::from_secs(1))
        .await
        .unwrap();
    assert!(
        client
            .environment_residue("env-test", "", None, false)
            .await
            .unwrap()
            .is_empty()
    );
    let retained = objects.lock().unwrap();
    assert_eq!(retained.len(), 2);
    assert!(
        retained
            .keys()
            .all(|(_, name)| name.ends_with("env-foreign"))
    );
}

#[tokio::test]
async fn cleanup_discovery_failure_and_retained_objects_cannot_prove_absence() {
    let (client, _) = fixture(true, false, false);
    assert!(
        client
            .environment_residue("env-test", "", None, false)
            .await
            .is_err()
    );
    assert!(
        client
            .delete_environment_resources("env-test", "", None, false, Duration::from_millis(1))
            .await
            .is_err()
    );
    let (client, _) = fixture(false, true, false);
    let error = client
        .delete_environment_resources("env-test", "", None, false, Duration::from_millis(1))
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("timeout waiting for environment")
    );
}

#[tokio::test]
async fn cleanup_uid_fence_preserves_a_foreign_replacement() {
    let (client, objects) = fixture(false, false, true);
    assert!(
        client
            .delete_environment_resources("env-test", "", None, false, Duration::from_secs(1))
            .await
            .is_err()
    );
    let objects = objects.lock().unwrap();
    assert_eq!(objects.len(), 4);
    assert!(
        objects
            .values()
            .any(|value| value["metadata"]["uid"] == "foreign-replacement-uid")
    );
}

#[tokio::test]
async fn cleanup_name_hint_cannot_adopt_a_foreign_template() {
    let (client, objects) = fixture(false, false, false);
    assert!(
        client
            .environment_residue("env-test", "", Some("sandboxtemplates-env-foreign"), false)
            .await
            .is_err()
    );
    assert_eq!(objects.lock().unwrap().len(), 4);
}

fn insert_template(objects: &Arc<Mutex<Objects>>, name: &str) {
    objects.lock().unwrap().insert(
        ("sandboxtemplates".into(), name.into()),
        json!({"apiVersion": super::super::EXTENSIONS_API_VERSION, "kind": "SandboxTemplate",
            "metadata": {"name": name, "namespace": "dev-sandboxes", "uid": format!("uid-{name}")}}),
    );
}

/// #2831: destroy removes the environment's identity-free template (no
/// environment label) by its own name, even when the hint derived from the
/// preset's current image names another template, as after the preset's
/// image changed, or there is no hint, as after its configuration was
/// removed. Templates of other environments and shared pool templates stay,
/// and destroying again, with the template gone, succeeds.
#[tokio::test]
async fn destroy_removes_the_identity_free_template_whatever_its_preset_now_names() {
    for hint in [None, Some("codewire-workspace-sha256-0ce0c5eb-env-test")] {
        let (client, objects) = fixture(false, false, false);
        for name in [
            "workspace-env-test",
            "workspace-env-foreign",
            "cw-pool-500m-1024mi-5gi-0a1b2c3d",
        ] {
            insert_template(&objects, name);
        }
        let residue = client
            .environment_residue("env-test", "", hint, false)
            .await
            .unwrap();
        assert!(
            residue
                .resources
                .contains(&"SandboxTemplate/workspace-env-test".to_owned())
        );
        for _ in 0..2 {
            client
                .delete_environment_resources("env-test", "", hint, false, Duration::from_secs(1))
                .await
                .unwrap();
        }
        assert!(
            client
                .environment_residue("env-test", "", hint, false)
                .await
                .unwrap()
                .is_empty()
        );
        let remaining = objects.lock().unwrap();
        let templates: Vec<&str> = remaining
            .keys()
            .filter(|(resource, _)| resource == "sandboxtemplates")
            .map(|(_, name)| name.as_str())
            .collect();
        assert_eq!(
            templates,
            [
                "cw-pool-500m-1024mi-5gi-0a1b2c3d",
                "sandboxtemplates-env-foreign",
                "workspace-env-foreign"
            ]
        );
    }
}

/// Design §12: destroy's storage proof also counts the recorded workspace PVC
/// UID, so a restore-born PVC the fork has not adopted yet (no owner, no
/// environment label, only the tracking label) is deleted and proven gone. A
/// PVC with another UID is never selected by the recorded UID.
#[tokio::test]
async fn destroy_proves_the_recorded_workspace_pvc_gone_even_before_adoption() {
    let (client, objects) = fixture(false, false, false);
    for (name, uid) in [
        ("workspace-restored", "9d8c7b6a-2222-4f5e-8d4c-3b2a1f0e9d8c"),
        (
            "workspace-unrelated",
            "3f2b1c0d-1111-4a2b-8c3d-4e5f6a7b8c9d",
        ),
    ] {
        objects.lock().unwrap().insert(
            ("persistentvolumeclaims".into(), name.into()),
            json!({"apiVersion":"v1","kind":"PersistentVolumeClaim",
                "metadata":{"name":name,"namespace":"dev-sandboxes","uid":uid,
                    "labels":{"agents.x-k8s.io/sandbox-name-hash":"d0258436"}}}),
        );
    }
    let recorded = Some("9d8c7b6a-2222-4f5e-8d4c-3b2a1f0e9d8c");
    let unscoped = client
        .environment_residue("env-test", "", None, false)
        .await
        .unwrap();
    assert!(
        !unscoped
            .resources
            .iter()
            .any(|resource| resource.starts_with("PersistentVolumeClaim/"))
    );
    let residue = client
        .environment_residue_with_recorded_storage("env-test", "", None, false, recorded)
        .await
        .unwrap();
    assert!(
        residue
            .resources
            .contains(&"PersistentVolumeClaim/workspace-restored".to_owned())
    );
    assert!(
        !residue
            .resources
            .contains(&"PersistentVolumeClaim/workspace-unrelated".to_owned())
    );
    client
        .delete_environment_resources_with_recorded_storage(
            "env-test",
            "",
            None,
            false,
            recorded,
            Duration::from_secs(1),
        )
        .await
        .unwrap();
    let remaining = objects.lock().unwrap();
    assert!(
        !remaining.contains_key(&("persistentvolumeclaims".into(), "workspace-restored".into()))
    );
    assert!(remaining.contains_key(&(
        "persistentvolumeclaims".into(),
        "workspace-unrelated".into()
    )));
}

fn insert_bridge(objects: &Arc<Mutex<Objects>>, environment: &str) {
    let name = warm_member_daemon_bridge_name(environment);
    objects.lock().unwrap().insert(
        ("networkpolicies".into(), name.clone()),
        json!({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy",
            "metadata":{"name":name,"namespace":"dev-sandboxes","uid":format!("uid-{name}"),
                "labels":{LABEL_ENV_ID:environment}}}),
    );
}

fn has_bridge(objects: &Arc<Mutex<Objects>>, environment: &str) -> bool {
    objects.lock().unwrap().contains_key(&(
        "networkpolicies".into(),
        warm_member_daemon_bridge_name(environment),
    ))
}

/// Program #2238 C6 (#2434): both bridge halves are environment residue and
/// leave with the gateway stack, which stop, destroy and every cleanup path
/// delete; a cold re-claim deletes them by name. Another environment's
/// bridge is never touched.
#[tokio::test]
async fn warm_member_bridge_is_residue_and_leaves_with_the_access_stack() {
    let (client, objects) = fixture(false, false, false);
    insert_bridge(&objects, "env-test");
    insert_bridge(&objects, "env-foreign");
    let residue = client
        .environment_residue("env-test", "", None, false)
        .await
        .unwrap();
    assert!(
        residue
            .resources
            .contains(&"NetworkPolicy/cw-daemon-warm-env-test".to_owned()),
        "the bridge is not residue: {:?}",
        residue.resources
    );
    client.delete_access_stack("env-test").await.unwrap();
    assert!(!has_bridge(&objects, "env-test"));
    assert!(has_bridge(&objects, "env-foreign"));

    insert_bridge(&objects, "env-test");
    client.delete_warm_member_bridge("env-test").await.unwrap();
    assert!(!has_bridge(&objects, "env-test"));
    // NotFound is success.
    client.delete_warm_member_bridge("env-test").await.unwrap();

    insert_bridge(&objects, "env-test");
    client
        .delete_environment_resources("env-test", "", None, false, Duration::from_secs(1))
        .await
        .unwrap();
    assert!(!has_bridge(&objects, "env-test"));
    assert!(has_bridge(&objects, "env-foreign"));
}

/// #7140: While waiting for Terminating Pods to exit across retry ticks,
/// `delete_environment_resources_with_recorded_storage` checks each already-
/// absent (404) Service and NetworkPolicy once instead of re-polling it on
/// every 250ms tick, and switches from full `LIST pods` to targeted `GET` on
/// the terminating Pod once upstream controllers are proven absent. An object
/// still present on tick 1 is re-checked until it returns 404, and standalone
/// `environment_residue` still performs live GETs.
#[tokio::test]
async fn delete_environment_resources_skips_repolling_access_objects_already_proven_absent() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ENV_ID: &str = "env-teardown-poll";
    const POD_NAME: &str = "cw-dpool-terminating-1";
    let daemon_svc = workspace_daemon_service_name(ENV_ID);
    let direct_udp_svc = direct_udp_service_name(ENV_ID);
    let daemon_np = workspace_daemon_network_policy_name(ENV_ID);
    let warm_np = warm_member_daemon_bridge_name(ENV_ID);

    let pod_list_ticks = Arc::new(AtomicUsize::new(0));
    let get_counts: Arc<Mutex<BTreeMap<(String, String), usize>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let pod_list_ticks_srv = Arc::clone(&pod_list_ticks);
    let get_counts_srv = Arc::clone(&get_counts);
    let direct_udp_svc_srv = direct_udp_svc.clone();

    let service = Router::new().fallback(move |request: Request<Body>| {
        let pod_list_ticks = Arc::clone(&pod_list_ticks_srv);
        let get_counts = Arc::clone(&get_counts_srv);
        let direct_udp_svc = direct_udp_svc_srv.clone();
        async move {
            let uri = request.uri().clone();
            let method = request.method().clone();
            let path: Vec<_> = uri.path().split('/').filter(|p| !p.is_empty()).collect();
            let is_list = method == Method::GET && uri.query().is_some();
            let (status, body) = if method == Method::DELETE {
                (
                    StatusCode::NOT_FOUND,
                    json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404}),
                )
            } else if is_list {
                let plural = *path.last().unwrap();
                if plural == "pods" {
                    // Phase 1 delete sweep = list 0, Tick 1 full residue scan = list 1.
                    // Subsequent ticks poll `GET pods/<POD_NAME>` directly; standalone
                    // `environment_residue` at the end sees list >= 2 -> empty.
                    let tick = pod_list_ticks.fetch_add(1, Ordering::SeqCst);
                    let items = if tick <= 1 {
                        vec![json!({
                            "apiVersion": "v1",
                            "kind": "Pod",
                            "metadata": {
                                "name": POD_NAME,
                                "namespace": "dev-sandboxes",
                                "uid": "pod-uid-1",
                                "labels": {LABEL_ENV_ID: ENV_ID}
                            }
                        })]
                    } else {
                        vec![]
                    };
                    (
                        StatusCode::OK,
                        json!({"apiVersion":"v1","kind":"List","metadata":{},"items":items}),
                    )
                } else {
                    (
                        StatusCode::OK,
                        json!({"apiVersion":"v1","kind":"List","metadata":{},"items":[]}),
                    )
                }
            } else {
                let resource = path[path.len() - 2].to_owned();
                let name = path[path.len() - 1].to_owned();
                let count = {
                    let mut map = get_counts.lock().unwrap();
                    let entry = map.entry((resource.clone(), name.clone())).or_insert(0);
                    *entry += 1;
                    *entry
                };
                // Simulate direct-UDP Service still terminating on its first GET
                // (tick 1), then returning 404 on tick 2 so tick 3 skips it.
                // Simulate Pod still terminating on targeted GET #1 (tick 2),
                // then returning 404 on targeted GET #2 (tick 3).
                if resource == "services" && name == direct_udp_svc && count == 1 {
                    (
                        StatusCode::OK,
                        json!({"apiVersion":"v1","kind":"Service","metadata":{"name":name,"namespace":"dev-sandboxes"}}),
                    )
                } else if resource == "pods" && name == POD_NAME && count == 1 {
                    (
                        StatusCode::OK,
                        json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":"dev-sandboxes","uid":"pod-uid-1"}}),
                    )
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404}),
                    )
                }
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });

    let client = SandboxClient::new(Client::new(service, "default"), "dev-sandboxes");
    client
        .delete_environment_resources_with_recorded_storage(
            ENV_ID,
            "",
            None,
            false,
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    // 1 initial delete-sweep LIST + 1 tick-1 LIST = 2 total LIST pods
    // (ticks 2 and 3 use targeted GET pods/<POD_NAME> instead of LIST).
    assert_eq!(pod_list_ticks.load(Ordering::SeqCst), 2);
    {
        let counts = get_counts.lock().unwrap();
        // Targeted Pod GET ran on tick 2 (200) and tick 3 (404).
        assert_eq!(counts.get(&("pods".into(), POD_NAME.into())), Some(&2));
        // Absent on tick 1 -> proven absent and NEVER re-polled on ticks 2 or 3.
        assert_eq!(
            counts.get(&("services".into(), daemon_svc.clone())),
            Some(&1)
        );
        assert_eq!(
            counts.get(&("networkpolicies".into(), daemon_np.clone())),
            Some(&1)
        );
        assert_eq!(
            counts.get(&("networkpolicies".into(), warm_np.clone())),
            Some(&1)
        );
        // Present on tick 1 (200), absent on tick 2 (404), skipped on tick 3.
        assert_eq!(
            counts.get(&("services".into(), direct_udp_svc.clone())),
            Some(&2)
        );
    }

    // Standalone `environment_residue` still performs fresh live GETs for all 4.
    let residue = client
        .environment_residue(ENV_ID, "", None, false)
        .await
        .unwrap();
    assert!(residue.is_empty());
    let counts = get_counts.lock().unwrap();
    assert_eq!(counts.get(&("services".into(), daemon_svc)), Some(&2));
    assert_eq!(counts.get(&("services".into(), direct_udp_svc)), Some(&3));
    assert_eq!(counts.get(&("networkpolicies".into(), daemon_np)), Some(&2));
    assert_eq!(counts.get(&("networkpolicies".into(), warm_np)), Some(&2));
}

/// #7140: Direct warm-Pod teardown has no `Sandbox` CRD or `SandboxClaim` and
/// waits several seconds for its Terminating Pod + PVC (`pvc-protection`) to
/// exit. Prove that absent CRDs and full namespace LISTs (`sandboxes`,
/// `sandboxclaims`, `pods`, `persistentvolumeclaims`, `sandboxtemplates`,
/// `sandboxwarmpools`) are NEVER re-polled after tick 1; ticks 2..N poll only
/// the terminating Pod via point GET, then the terminating PVC via point GET
/// once the Pod exits.
#[tokio::test]
async fn delete_environment_resources_eliminates_redundant_sandbox_and_list_polling_for_direct_warm_pods()
 {
    const ENV_ID: &str = "env-direct-teardown";
    const SLOT_NAME: &str = "cw-dpool-1000m-1024mi-120gi-abcd";
    const PVC_NAME: &str = "cw-dpool-1000m-1024mi-120gi-abcd-workspace";

    let list_counts: Arc<Mutex<BTreeMap<String, usize>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let get_counts: Arc<Mutex<BTreeMap<(String, String), usize>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let list_counts_srv = Arc::clone(&list_counts);
    let get_counts_srv = Arc::clone(&get_counts);

    let service = Router::new().fallback(move |request: Request<Body>| {
        let list_counts = Arc::clone(&list_counts_srv);
        let get_counts = Arc::clone(&get_counts_srv);
        async move {
            let uri = request.uri().clone();
            let method = request.method().clone();
            let path: Vec<_> = uri.path().split('/').filter(|p| !p.is_empty()).collect();
            let is_list = method == Method::GET && uri.query().is_some();
            let (status, body) = if method == Method::DELETE {
                (
                    StatusCode::NOT_FOUND,
                    json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404}),
                )
            } else if is_list {
                let plural = (*path.last().unwrap()).to_owned();
                let count = {
                    let mut map = list_counts.lock().unwrap();
                    let entry = map.entry(plural.clone()).or_insert(0);
                    *entry += 1;
                    *entry
                };
                let items = match plural.as_str() {
                    // Present on Phase 1 (count=1) and Tick 1 (count=2); absent if queried later.
                    "pods" if count <= 2 => vec![json!({
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "metadata": {
                            "name": SLOT_NAME,
                            "namespace": "dev-sandboxes",
                            "uid": "direct-pod-uid",
                            "labels": {LABEL_ENV_ID: ENV_ID}
                        }
                    })],
                    "persistentvolumeclaims" if count <= 2 => vec![json!({
                        "apiVersion": "v1",
                        "kind": "PersistentVolumeClaim",
                        "metadata": {
                            "name": PVC_NAME,
                            "namespace": "dev-sandboxes",
                            "uid": "direct-pvc-uid"
                        }
                    })],
                    _ => vec![],
                };
                (
                    StatusCode::OK,
                    json!({"apiVersion":"v1","kind":"List","metadata":{},"items":items}),
                )
            } else {
                let resource = path[path.len() - 2].to_owned();
                let name = path[path.len() - 1].to_owned();
                let count = {
                    let mut map = get_counts.lock().unwrap();
                    let entry = map.entry((resource.clone(), name.clone())).or_insert(0);
                    *entry += 1;
                    *entry
                };
                if resource == "pods" && name == SLOT_NAME && count <= 2 {
                    // Terminating across ticks 2 and 3; gone on tick 4 (count=3).
                    (
                        StatusCode::OK,
                        json!({"apiVersion":"v1","kind":"Pod","metadata":{"name":name,"namespace":"dev-sandboxes","uid":"direct-pod-uid"}}),
                    )
                } else if resource == "persistentvolumeclaims" && name == PVC_NAME && count == 1 {
                    // Still finalizing on tick 4 after Pod exits; gone on tick 5 (count=2).
                    (
                        StatusCode::OK,
                        json!({"apiVersion":"v1","kind":"PersistentVolumeClaim","metadata":{"name":name,"namespace":"dev-sandboxes","uid":"direct-pvc-uid"}}),
                    )
                } else {
                    (
                        StatusCode::NOT_FOUND,
                        json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404}),
                    )
                }
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });

    let client = SandboxClient::new(Client::new(service, "default"), "dev-sandboxes");
    client
        .delete_environment_resources_with_recorded_storage(
            ENV_ID,
            SLOT_NAME,
            None,
            false,
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    let lists = list_counts.lock().unwrap();
    let gets = get_counts.lock().unwrap();
    // Every LIST runs exactly twice (Phase 1 delete sweep + Tick 1 residue scan),
    // never re-polled on ticks 2, 3, 4, or 5.
    for resource in [
        "sandboxclaims",
        "sandboxes",
        "pods",
        "persistentvolumeclaims",
        "sandboxtemplates",
        "sandboxwarmpools",
    ] {
        assert_eq!(
            lists.get(resource),
            Some(&2),
            "expected exactly 2 LIST calls for {resource}, got {:?}",
            lists.get(resource)
        );
    }
    // Direct warm-Pod has no Sandbox CRD or SandboxClaim: checked once in Phase 1
    // and once on Tick 1, never re-polled on ticks 2..5.
    assert_eq!(
        gets.get(&("sandboxes".into(), SLOT_NAME.into())),
        Some(&2),
        "absent Sandbox CRD must not be re-polled after tick 1"
    );
    assert_eq!(
        gets.get(&("sandboxclaims".into(), claim_name(ENV_ID))),
        Some(&2),
        "absent SandboxClaim must not be re-polled after tick 1"
    );
    // Terminating Pod polled directly via GET on ticks 2 (200), 3 (200), 4 (404).
    assert_eq!(gets.get(&("pods".into(), SLOT_NAME.into())), Some(&3));
    // Terminating PVC deferred while Pod was terminating (ticks 2..3), then polled
    // directly via GET on tick 4 (200) and tick 5 (404).
    assert_eq!(
        gets.get(&("persistentvolumeclaims".into(), PVC_NAME.into())),
        Some(&2)
    );
}

/// #7140: Teardown must NEVER switch Pods/PVCs to targeted polling while an
/// upstream `Sandbox` CRD still exists, and confidential storage teardown must
/// still run a live `LIST persistentvolumes` after PVCs exit and wait until
/// the backing PV is gone.
#[tokio::test]
async fn delete_environment_resources_keeps_full_scanning_until_controllers_exit_and_proves_confidential_pvs()
 {
    const ENV_ID: &str = "env-conf-teardown";
    let sb_name = claim_name(ENV_ID);
    let pvc_name = format!("workspace-{sb_name}");

    let list_counts: Arc<Mutex<BTreeMap<String, usize>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let get_counts: Arc<Mutex<BTreeMap<(String, String), usize>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let list_counts_srv = Arc::clone(&list_counts);
    let get_counts_srv = Arc::clone(&get_counts);
    let sb_name_srv = sb_name.clone();
    let pvc_name_srv = pvc_name.clone();

    let service = Router::new().fallback(move |request: Request<Body>| {
        let list_counts = Arc::clone(&list_counts_srv);
        let get_counts = Arc::clone(&get_counts_srv);
        let sb_name = sb_name_srv.clone();
        let pvc_name = pvc_name_srv.clone();
        async move {
            let uri = request.uri().clone();
            let method = request.method().clone();
            let path: Vec<_> = uri.path().split('/').filter(|p| !p.is_empty()).collect();
            let is_list = method == Method::GET && uri.query().is_some();
            let (status, body) = if method == Method::DELETE {
                (
                    StatusCode::NOT_FOUND,
                    json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404}),
                )
            } else if is_list {
                let plural = (*path.last().unwrap()).to_owned();
                let count = {
                    let mut map = list_counts.lock().unwrap();
                    let entry = map.entry(plural.clone()).or_insert(0);
                    *entry += 1;
                    *entry
                };
                let items = match plural.as_str() {
                    // Sandbox still present on Phase 1 (1) and Tick 1 (2); gone on Tick 2 (3).
                    "sandboxes" if count <= 2 => vec![json!({
                        "apiVersion": "agents.x-k8s.io/v1beta1",
                        "kind": "Sandbox",
                        "metadata": {
                            "name": sb_name,
                            "namespace": "dev-sandboxes",
                            "labels": {LABEL_ENV_ID: ENV_ID}
                        }
                    })],
                    // PVC present on Phase 1 (1), Tick 1 (2), and Tick 2 (3, when Sandbox exits).
                    "persistentvolumeclaims" if count <= 3 => vec![json!({
                        "apiVersion": "v1",
                        "kind": "PersistentVolumeClaim",
                        "metadata": {
                            "name": pvc_name,
                            "namespace": "dev-sandboxes",
                            "labels": {LABEL_ENV_ID: ENV_ID}
                        }
                    })],
                    // Confidential PV still bound on first post-PVC check (1), gone on check (2).
                    "persistentvolumes" if count == 1 => vec![json!({
                        "apiVersion": "v1",
                        "kind": "PersistentVolume",
                        "metadata": {"name": "pv-conf-1"},
                        "spec": {
                            "claimRef": {
                                "namespace": "dev-sandboxes",
                                "name": pvc_name
                            }
                        }
                    })],
                    _ => vec![],
                };
                (
                    StatusCode::OK,
                    json!({"apiVersion":"v1","kind":"List","metadata":{},"items":items}),
                )
            } else {
                let resource = path[path.len() - 2].to_owned();
                let name = path[path.len() - 1].to_owned();
                let count = {
                    let mut map = get_counts.lock().unwrap();
                    let entry = map.entry((resource.clone(), name.clone())).or_insert(0);
                    *entry += 1;
                    *entry
                };
                // Targeted PVC GET on tick 3 returns 404 immediately.
                let _ = count;
                (
                    StatusCode::NOT_FOUND,
                    json!({"apiVersion":"v1","kind":"Status","status":"Failure","reason":"NotFound","code":404}),
                )
            };
            Response::builder()
                .status(status)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    });

    let client = SandboxClient::new(Client::new(service, "default"), "dev-sandboxes");
    client
        .delete_environment_resources_with_recorded_storage(
            ENV_ID,
            &sb_name,
            None,
            true,
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    let lists = list_counts.lock().unwrap();
    let gets = get_counts.lock().unwrap();
    // Phase 1 (1) + Tick 1 (2, Sandbox still present) + Tick 2 (3, Sandbox gone).
    assert_eq!(lists.get("sandboxes"), Some(&3));
    // Pods and PVCs stayed in full-scan mode across Tick 1 and Tick 2 until Sandbox exited.
    assert_eq!(lists.get("pods"), Some(&3));
    assert_eq!(lists.get("persistentvolumeclaims"), Some(&3));
    // Tick 3 verified the tracked PVC gone via point GET (no 4th LIST pvc).
    assert_eq!(
        gets.get(&("persistentvolumeclaims".into(), pvc_name)),
        Some(&1)
    );
    // Confidential PVs were skipped while PVC was still present, then checked twice
    // after PVC exited (tick 3 found PV, tick 4 proved PV gone).
    assert_eq!(lists.get("persistentvolumes"), Some(&2));
}

/// #7399: a claimed direct warm-pool Pod (`cw-dpool-...`) with no Sandbox CR
/// and no `known_sandbox_name` hint must still have both its Pod and its
/// `<slot>-workspace` PVC deleted and proven absent.
#[tokio::test]
async fn delete_environment_resources_deletes_direct_warm_pod_and_workspace_pvc_without_known_name()
{
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ENV_ID: &str = "env-direct-no-hint";
    const SLOT_NAME: &str = "cw-dpool-2000m-8192mi-120gi-d6e5ee70-168511d7";
    const PVC_NAME: &str = "cw-dpool-2000m-8192mi-120gi-d6e5ee70-168511d7-workspace";

    let deleted: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let deleted_srv = Arc::clone(&deleted);
    let pod_deleted = Arc::new(AtomicUsize::new(0));
    let pvc_deleted = Arc::new(AtomicUsize::new(0));
    let pod_deleted_srv = Arc::clone(&pod_deleted);
    let pvc_deleted_srv = Arc::clone(&pvc_deleted);

    let service = Router::new().fallback(move |req: Request<Body>| {
        let deleted = Arc::clone(&deleted_srv);
        let pod_deleted = Arc::clone(&pod_deleted_srv);
        let pvc_deleted = Arc::clone(&pvc_deleted_srv);
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            let (status, body) = match method {
                Method::DELETE => {
                    let resource = segments
                        .get(segments.len().saturating_sub(2))
                        .copied()
                        .unwrap_or("")
                        .to_string();
                    let name = segments.last().copied().unwrap_or("").to_string();
                    if resource == "pods" && name == SLOT_NAME {
                        pod_deleted.fetch_add(1, Ordering::SeqCst);
                    }
                    if resource == "persistentvolumeclaims" && name == PVC_NAME {
                        pvc_deleted.fetch_add(1, Ordering::SeqCst);
                    }
                    deleted.lock().unwrap().push((resource, name));
                    (
                        StatusCode::OK,
                        json!({ "apiVersion": "v1", "kind": "Status", "status": "Success" }),
                    )
                }
                Method::GET => {
                    let tail = segments.last().copied().unwrap_or("");
                    let parent = segments
                        .get(segments.len().saturating_sub(2))
                        .copied()
                        .unwrap_or("");
                    match (parent, tail) {
                        (_, "pods") => {
                            if pod_deleted.load(Ordering::SeqCst) == 0 {
                                (
                                    StatusCode::OK,
                                    json!({
                                        "apiVersion": "v1",
                                        "kind": "PodList",
                                        "items": [{
                                            "metadata": {
                                                "name": SLOT_NAME,
                                                "uid": "pod-uid-7399",
                                                "labels": {
                                                    "codewire.sh/environment-id": ENV_ID,
                                                    "codewire.sh/direct-warm-pool": "cw-pool-2000m-8192mi-120gi-d6e5ee70"
                                                }
                                            }
                                        }]
                                    }),
                                )
                            } else {
                                (
                                    StatusCode::OK,
                                    json!({ "apiVersion": "v1", "kind": "PodList", "items": [] }),
                                )
                            }
                        }
                        (_, "persistentvolumeclaims") => {
                            if pvc_deleted.load(Ordering::SeqCst) == 0 {
                                // Unlabeled warm-pool PVC matched solely via `<slot>-workspace`.
                                (
                                    StatusCode::OK,
                                    json!({
                                        "apiVersion": "v1",
                                        "kind": "PersistentVolumeClaimList",
                                        "items": [{
                                            "metadata": {
                                                "name": PVC_NAME,
                                                "uid": "pvc-uid-7399"
                                            }
                                        }]
                                    }),
                                )
                            } else {
                                (
                                    StatusCode::OK,
                                    json!({
                                        "apiVersion": "v1",
                                        "kind": "PersistentVolumeClaimList",
                                        "items": []
                                    }),
                                )
                            }
                        }
                        (
                            _,
                            "sandboxclaims"
                            | "sandboxes"
                            | "sandboxtemplates"
                            | "sandboxwarmpools"
                            | "services"
                            | "networkpolicies"
                            | "secrets",
                        ) => (StatusCode::OK, json!({ "items": [] })),
                        _ => (
                            StatusCode::NOT_FOUND,
                            json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404
                            }),
                        ),
                    }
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

    let client = SandboxClient::new(Client::new(service, "default"), "dev-sandboxes");
    client
        .delete_environment_resources_with_recorded_storage(
            ENV_ID,
            "",
            None,
            false,
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    let deleted = deleted.lock().unwrap();
    assert!(
        deleted.contains(&("pods".into(), SLOT_NAME.into())),
        "expected direct warm-pool Pod to be deleted, got {deleted:?}"
    );
    assert!(
        deleted.contains(&("persistentvolumeclaims".into(), PVC_NAME.into())),
        "expected direct warm-pool workspace PVC to be deleted, got {deleted:?}"
    );
}

#[tokio::test]
async fn delete_environment_resources_waits_for_unlabeled_direct_warm_pvc_after_pod_vanishes() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    const ENV_ID: &str = "ec0e5802-4bf3-4372-a877-2daba7436af1";
    const SLOT_NAME: &str = "cw-dpool-2000m-8192mi-120gi-d6e5ee70-9b9f883d";
    const PVC_NAME: &str = "cw-dpool-2000m-8192mi-120gi-d6e5ee70-9b9f883d-workspace";

    let pod_deleted = Arc::new(AtomicUsize::new(0));
    let pvc_deleted = Arc::new(AtomicUsize::new(0));
    let pvc_checks_after_delete = Arc::new(AtomicUsize::new(0));
    let deleted = Arc::new(Mutex::new(Vec::<(String, String)>::new()));

    let pod_deleted_srv = Arc::clone(&pod_deleted);
    let pvc_deleted_srv = Arc::clone(&pvc_deleted);
    let pvc_checks_srv = Arc::clone(&pvc_checks_after_delete);
    let deleted_srv = Arc::clone(&deleted);

    let service = Router::new().fallback(move |req: Request<Body>| {
        let pod_deleted = Arc::clone(&pod_deleted_srv);
        let pvc_deleted = Arc::clone(&pvc_deleted_srv);
        let pvc_checks = Arc::clone(&pvc_checks_srv);
        let deleted = Arc::clone(&deleted_srv);
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            let (status, body) = match method {
                Method::DELETE => {
                    let resource = segments
                        .get(segments.len().saturating_sub(2))
                        .copied()
                        .unwrap_or("")
                        .to_string();
                    let name = segments.last().copied().unwrap_or("").to_string();
                    if resource == "pods" && name == SLOT_NAME {
                        pod_deleted.fetch_add(1, Ordering::SeqCst);
                    }
                    if resource == "persistentvolumeclaims" && name == PVC_NAME {
                        pvc_deleted.fetch_add(1, Ordering::SeqCst);
                    }
                    deleted.lock().unwrap().push((resource, name));
                    (
                        StatusCode::OK,
                        json!({ "apiVersion": "v1", "kind": "Status", "status": "Success" }),
                    )
                }
                Method::GET => {
                    let tail = segments.last().copied().unwrap_or("");
                    let parent = segments
                        .get(segments.len().saturating_sub(2))
                        .copied()
                        .unwrap_or("");
                    match (parent, tail) {
                        (_, "pods") => {
                            // Pod vanishes immediately once deleted.
                            if pod_deleted.load(Ordering::SeqCst) == 0 {
                                (
                                    StatusCode::OK,
                                    json!({
                                        "apiVersion": "v1",
                                        "kind": "PodList",
                                        "items": [{
                                            "metadata": {
                                                "name": SLOT_NAME,
                                                "uid": "pod-uid-7399-fast",
                                                "labels": {
                                                    "codewire.sh/environment-id": ENV_ID,
                                                    "codewire.sh/direct-warm-pool": "cw-pool-2000m-8192mi-120gi-d6e5ee70"
                                                }
                                            }
                                        }]
                                    }),
                                )
                            } else {
                                (
                                    StatusCode::OK,
                                    json!({ "apiVersion": "v1", "kind": "PodList", "items": [] }),
                                )
                            }
                        }
                        (_, "persistentvolumeclaims") => {
                            let still_present = if pvc_deleted.load(Ordering::SeqCst) == 0 {
                                true
                            } else {
                                // Stay Terminating for 2 residue polls after DELETE.
                                pvc_checks.fetch_add(1, Ordering::SeqCst) < 2
                            };
                            if still_present {
                                (
                                    StatusCode::OK,
                                    json!({
                                        "apiVersion": "v1",
                                        "kind": "PersistentVolumeClaimList",
                                        "items": [{
                                            "metadata": {
                                                "name": PVC_NAME,
                                                "uid": "pvc-uid-7399-slow"
                                            }
                                        }]
                                    }),
                                )
                            } else {
                                (
                                    StatusCode::OK,
                                    json!({
                                        "apiVersion": "v1",
                                        "kind": "PersistentVolumeClaimList",
                                        "items": []
                                    }),
                                )
                            }
                        }
                        ("persistentvolumeclaims", PVC_NAME) => {
                            let still_present = if pvc_deleted.load(Ordering::SeqCst) == 0 {
                                true
                            } else {
                                pvc_checks.fetch_add(1, Ordering::SeqCst) < 2
                            };
                            if still_present {
                                (
                                    StatusCode::OK,
                                    json!({
                                        "apiVersion": "v1",
                                        "kind": "PersistentVolumeClaim",
                                        "metadata": {
                                            "name": PVC_NAME,
                                            "uid": "pvc-uid-7399-slow"
                                        }
                                    }),
                                )
                            } else {
                                (
                                    StatusCode::NOT_FOUND,
                                    json!({
                                        "kind": "Status",
                                        "apiVersion": "v1",
                                        "status": "Failure",
                                        "reason": "NotFound",
                                        "code": 404
                                    }),
                                )
                            }
                        }
                        (
                            _,
                            "sandboxclaims"
                            | "sandboxes"
                            | "sandboxtemplates"
                            | "sandboxwarmpools"
                            | "services"
                            | "networkpolicies"
                            | "secrets",
                        ) => (StatusCode::OK, json!({ "items": [] })),
                        _ => (
                            StatusCode::NOT_FOUND,
                            json!({
                                "kind": "Status",
                                "apiVersion": "v1",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404
                            }),
                        ),
                    }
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

    let client = SandboxClient::new(Client::new(service, "default"), "dev-sandboxes");
    client
        .delete_environment_resources_with_recorded_storage(
            ENV_ID,
            "",
            None,
            false,
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    let deleted = deleted.lock().unwrap();
    assert!(
        deleted.contains(&("pods".into(), SLOT_NAME.into())),
        "expected direct warm-pool Pod to be deleted, got {deleted:?}"
    );
    assert!(
        deleted.contains(&("persistentvolumeclaims".into(), PVC_NAME.into())),
        "expected direct warm-pool workspace PVC to be deleted, got {deleted:?}"
    );
    assert!(
        pvc_checks_after_delete.load(Ordering::SeqCst) >= 3,
        "residue loop must keep polling the unlabeled <slot>-workspace PVC until it returns 404, even after the Pod vanishes"
    );
}

#[tokio::test]
async fn delete_environment_resources_defers_pvc_delete_until_pod_is_absent() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const ENV_ID: &str = "env-defer-pvc";
    const SLOT_NAME: &str = "cw-dpool-1000m-1024mi-120gi-defer";
    const PVC_NAME: &str = "cw-dpool-1000m-1024mi-120gi-defer-workspace";

    let pod_get_count = Arc::new(AtomicUsize::new(0));
    let pod_gone = Arc::new(AtomicBool::new(false));
    let pvc_deleted_while_pod_present = Arc::new(AtomicBool::new(false));
    let pvc_deleted = Arc::new(AtomicBool::new(false));

    let pod_get_count_srv = Arc::clone(&pod_get_count);
    let pod_gone_srv = Arc::clone(&pod_gone);
    let pvc_deleted_while_pod_present_srv = Arc::clone(&pvc_deleted_while_pod_present);
    let pvc_deleted_srv = Arc::clone(&pvc_deleted);

    let service = Router::new().fallback(move |req: Request<Body>| {
        let pod_get_count = Arc::clone(&pod_get_count_srv);
        let pod_gone = Arc::clone(&pod_gone_srv);
        let pvc_deleted_while_pod_present = Arc::clone(&pvc_deleted_while_pod_present_srv);
        let pvc_deleted = Arc::clone(&pvc_deleted_srv);
        async move {
            let method = req.method().clone();
            let path = req.uri().path().to_string();
            let is_list = method == Method::GET && req.uri().query().is_some();
            let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
            let (status, body) = match method {
                Method::DELETE => {
                    let resource = segments
                        .get(segments.len().saturating_sub(2))
                        .copied()
                        .unwrap_or("");
                    let name = segments.last().copied().unwrap_or("");
                    if resource == "persistentvolumeclaims" && name == PVC_NAME {
                        if !pod_gone.load(Ordering::SeqCst) {
                            pvc_deleted_while_pod_present.store(true, Ordering::SeqCst);
                        }
                        pvc_deleted.store(true, Ordering::SeqCst);
                    }
                    (
                        StatusCode::OK,
                        json!({ "apiVersion": "v1", "kind": "Status", "status": "Success" }),
                    )
                }
                Method::GET if is_list => {
                    let plural = segments.last().copied().unwrap_or("");
                    match plural {
                        "pods" => {
                            if !pod_gone.load(Ordering::SeqCst) {
                                (
                                    StatusCode::OK,
                                    json!({
                                        "apiVersion": "v1",
                                        "kind": "PodList",
                                        "items": [{
                                            "metadata": {
                                                "name": SLOT_NAME,
                                                "uid": "pod-uid-defer",
                                                "labels": { LABEL_ENV_ID: ENV_ID }
                                            }
                                        }]
                                    }),
                                )
                            } else {
                                (
                                    StatusCode::OK,
                                    json!({ "apiVersion": "v1", "kind": "PodList", "items": [] }),
                                )
                            }
                        }
                        "persistentvolumeclaims" => {
                            if !pvc_deleted.load(Ordering::SeqCst) {
                                (
                                    StatusCode::OK,
                                    json!({
                                        "apiVersion": "v1",
                                        "kind": "PersistentVolumeClaimList",
                                        "items": [{
                                            "metadata": {
                                                "name": PVC_NAME,
                                                "uid": "pvc-uid-defer"
                                            }
                                        }]
                                    }),
                                )
                            } else {
                                (
                                    StatusCode::OK,
                                    json!({
                                        "apiVersion": "v1",
                                        "kind": "PersistentVolumeClaimList",
                                        "items": []
                                    }),
                                )
                            }
                        }
                        _ => (StatusCode::OK, json!({ "items": [] })),
                    }
                }
                Method::GET => {
                    let resource = segments
                        .get(segments.len().saturating_sub(2))
                        .copied()
                        .unwrap_or("");
                    let name = segments.last().copied().unwrap_or("");
                    if resource == "pods" && name == SLOT_NAME {
                        let count = pod_get_count.fetch_add(1, Ordering::SeqCst) + 1;
                        if count < 2 {
                            (
                                StatusCode::OK,
                                json!({
                                    "apiVersion": "v1",
                                    "kind": "Pod",
                                    "metadata": { "name": SLOT_NAME, "uid": "pod-uid-defer" }
                                }),
                            )
                        } else {
                            pod_gone.store(true, Ordering::SeqCst);
                            (
                                StatusCode::NOT_FOUND,
                                json!({ "kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404 }),
                            )
                        }
                    } else if resource == "persistentvolumeclaims"
                        && name == PVC_NAME
                        && !pvc_deleted.load(Ordering::SeqCst)
                    {
                        (
                            StatusCode::OK,
                            json!({
                                "apiVersion": "v1",
                                "kind": "PersistentVolumeClaim",
                                "metadata": { "name": PVC_NAME, "uid": "pvc-uid-defer" }
                            }),
                        )
                    } else {
                        (
                            StatusCode::NOT_FOUND,
                            json!({ "kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404 }),
                        )
                    }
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

    let client = SandboxClient::new(Client::new(service, "default"), "dev-sandboxes");
    client
        .delete_environment_resources_with_recorded_storage(
            ENV_ID,
            "",
            None,
            false,
            None,
            Duration::from_secs(5),
        )
        .await
        .unwrap();

    assert!(
        pvc_deleted.load(Ordering::SeqCst),
        "PVC must be deleted once the Pod disappears"
    );
    assert!(
        !pvc_deleted_while_pod_present.load(Ordering::SeqCst),
        "PVC delete must not be issued while the workspace Pod is still present"
    );
}
