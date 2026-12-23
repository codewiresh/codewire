use super::*;

const NS: &str = "sandboxes";

#[test]
fn direct_udp_port_cache_reserves_unique_ports_and_releases_single_env_on_delete() {
    let cache = WarmPoolCache::default();
    assert_eq!(
        cache.reserve_direct_udp_port(NS, "203.0.113.10", "env-a", 41000, 41002),
        None
    );

    cache.store_direct_udp_ports(NS, "203.0.113.10", BTreeSet::from([41001]), Instant::now());

    let p1 = cache
        .reserve_direct_udp_port(NS, "203.0.113.10", "env-a", 41000, 41002)
        .expect("first free port");
    let p2 = cache
        .reserve_direct_udp_port(NS, "203.0.113.10", "env-b", 41000, 41002)
        .expect("second free port");
    assert_ne!(p1, 41001);
    assert_ne!(p2, 41001);
    assert_ne!(p1, p2);
    // Range exhausted returns None so caller falls back to live LIST.
    assert_eq!(
        cache.reserve_direct_udp_port(NS, "203.0.113.10", "env-c", 41000, 41002),
        None
    );

    // Deleting one environment releases only its port while keeping the
    // namespace cache warm so concurrent creates do not re-LIST Services.
    cache.release_direct_udp_port(NS, "env-a");
    let p3 = cache
        .reserve_direct_udp_port(NS, "203.0.113.10", "env-c", 41000, 41002)
        .expect("released port should be immediately reusable");
    assert_eq!(p3, p1);
    assert_ne!(p3, p2);
    assert_ne!(p3, 41001);
}

#[test]
fn concurrent_direct_udp_refresh_preserves_in_flight_reservations_and_env_mappings() {
    let cache = WarmPoolCache::default();
    let ip = "203.0.113.10";
    cache.store_direct_udp_ports(NS, ip, BTreeSet::new(), Instant::now());

    // env-persisted and env-gone were both reserved before T0.
    let p_persisted = cache
        .reserve_direct_udp_port(NS, ip, "env-persisted", 41000, 41002)
        .expect("reserve persisted");
    let p_gone = cache
        .reserve_direct_udp_port(NS, ip, "env-gone", 41000, 41002)
        .expect("reserve gone");
    assert_ne!(p_persisted, p_gone);

    // Refresh LIST starts at T0 (strictly after pre-T0 reservations);
    // env-inflight reserves the third port at T1 >= T0 while its POST
    // Service is still in flight (absent from T0 LIST).
    std::thread::sleep(Duration::from_millis(2));
    let list_started = Instant::now();
    let p_inflight = cache
        .reserve_direct_udp_port(NS, ip, "env-inflight", 41000, 41002)
        .expect("reserve in-flight");
    assert_ne!(p_inflight, p_persisted);
    assert_ne!(p_inflight, p_gone);

    // T0 snapshot observed only p_persisted (p_gone was deleted externally,
    // and p_inflight had not been created on K8s yet at T0).
    cache.store_direct_udp_ports(NS, ip, BTreeSet::from([p_persisted]), list_started);

    // A new create must get p_gone (reclaimed), never p_persisted or p_inflight.
    let p_new = cache
        .reserve_direct_udp_port(NS, ip, "env-new", 41000, 41002)
        .expect("reclaimed port available");
    assert_eq!(p_new, p_gone);
    assert_eq!(
        cache.reserve_direct_udp_port(NS, ip, "env-overflow", 41000, 41002),
        None,
        "in-flight and persisted ports must both remain reserved after merge"
    );

    // Both pre-refresh (env-persisted) and in-flight (env-inflight) env_ports
    // mappings survived the merge so delete_access releases their ports cleanly.
    cache.release_direct_udp_port(NS, "env-persisted");
    assert_eq!(
        cache.reserve_direct_udp_port(NS, ip, "env-after-persisted", 41000, 41002),
        Some(p_persisted)
    );
    cache.release_direct_udp_port(NS, "env-inflight");
    assert_eq!(
        cache.reserve_direct_udp_port(NS, ip, "env-after-inflight", 41000, 41002),
        Some(p_inflight)
    );
}

#[tokio::test]
async fn direct_udp_port_refresh_coalesces_concurrent_cold_burst_to_one_list() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let cache = Arc::new(WarmPoolCache::default());
    let list_calls = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for idx in 0..20 {
        let cache = Arc::clone(&cache);
        let list_calls = Arc::clone(&list_calls);
        handles.push(tokio::spawn(async move {
            let opts = TemplateOpts {
                environment_id: format!("env-{idx}"),
                direct_udp_lb_enabled: true,
                direct_udp_lb_ip: "203.0.113.10".to_owned(),
                direct_udp_lb_port_start: 41000,
                direct_udp_lb_port_end: 41100,
                ..Default::default()
            };
            resolve_create_access_opts_with(&cache, NS, opts, |_| {
                let list_calls = Arc::clone(&list_calls);
                async move {
                    list_calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(15)).await;
                    Ok(BTreeSet::from([41000]))
                }
            })
            .await
            .unwrap()
            .direct_udp_lb_port
        }));
    }
    let mut allocated = BTreeSet::new();
    for handle in handles {
        let port = handle.await.unwrap();
        assert!((41001..=41100).contains(&port));
        assert!(allocated.insert(port), "duplicate port {port} allocated");
    }
    assert_eq!(allocated.len(), 20);
    assert_eq!(
        list_calls.load(Ordering::SeqCst),
        1,
        "concurrent cold burst must coalesce into a single LIST Services call"
    );
}

#[tokio::test]
async fn direct_warm_claimed_policy_verification_coalesces_and_fails_closed_on_drift() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let opts = TemplateOpts {
        server_namespace: "dev".to_owned(),
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD.to_owned(),
        direct_udp_lb_enabled: true,
        direct_udp_lb_ip: "203.0.113.10".to_owned(),
        ..Default::default()
    };
    let mut policy_opts = opts.clone();
    policy_opts.direct_udp_lb_port = 1;
    let exact = attestation::rendered_network_policy(render_direct_warm_claimed_network_policy(
        &policy_opts,
    ))
    .unwrap();

    // Concurrent cold burst coalesces to a single GET and returns true on exact match.
    let cache = Arc::new(WarmPoolCache::default());
    let fetches = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..16 {
        let cache = Arc::clone(&cache);
        let fetches = Arc::clone(&fetches);
        let opts = opts.clone();
        let exact = exact.clone();
        handles.push(tokio::spawn(async move {
            direct_warm_claimed_policy_current_with(&cache, NS, &opts, || {
                let fetches = Arc::clone(&fetches);
                async move {
                    fetches.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok(Some(exact))
                }
            })
            .await
        }));
    }
    for handle in handles {
        assert!(handle.await.unwrap());
    }
    assert_eq!(fetches.load(Ordering::SeqCst), 1);

    // Absent policy (404) returns false so per-env cw-daemon-net-<env> is still created.
    let absent_cache = Arc::new(WarmPoolCache::default());
    assert!(
        !direct_warm_claimed_policy_current_with(&absent_cache, NS, &opts, || async { Ok(None) })
            .await
    );

    // Drifted policy returns false (fail safe).
    let drifted_cache = Arc::new(WarmPoolCache::default());
    let drifted = NetworkPolicyFacts {
        spec: serde_json::json!({
            "podSelector": {
                "matchExpressions": [
                    { "key": crate::sandbox::DIRECT_WARM_POOL_LABEL, "operator": "Exists" },
                    { "key": crate::sandbox::LABEL_ENV_ID, "operator": "Exists" }
                ]
            },
            "policyTypes": ["Ingress", "Egress"],
            "egress": [{}]
        }),
    };
    assert!(
        !direct_warm_claimed_policy_current_with(&drifted_cache, NS, &opts, || async {
            Ok(Some(drifted))
        })
        .await
    );
}

#[test]
fn direct_udp_endpoint_cache_records_valid_static_ip_and_clears_on_release() {
    let cache = WarmPoolCache::default();
    let env_id = "1d214e0a-9808-49f9-9a69-9615faf820f7";

    let disabled = TemplateOpts {
        environment_id: env_id.to_owned(),
        direct_udp_lb_enabled: false,
        direct_udp_lb_ip: "203.0.113.10".to_owned(),
        direct_udp_lb_port: 41001,
        ..Default::default()
    };
    cache.record_direct_udp_endpoint(NS, &disabled);
    assert_eq!(cache.cached_direct_udp_endpoint(NS, env_id), None);

    let zero_port = TemplateOpts {
        direct_udp_lb_enabled: true,
        direct_udp_lb_port: 0,
        ..disabled.clone()
    };
    cache.record_direct_udp_endpoint(NS, &zero_port);
    assert_eq!(cache.cached_direct_udp_endpoint(NS, env_id), None);

    let v4 = TemplateOpts {
        direct_udp_lb_enabled: true,
        direct_udp_lb_ip: "203.0.113.10".to_owned(),
        direct_udp_lb_port: 41001,
        ..disabled.clone()
    };
    cache.record_direct_udp_endpoint(NS, &v4);
    assert_eq!(
        cache.cached_direct_udp_endpoint(NS, env_id).as_deref(),
        Some("203.0.113.10:41001")
    );

    cache.release_direct_udp_port(NS, env_id);
    assert_eq!(cache.cached_direct_udp_endpoint(NS, env_id), None);

    let v6 = TemplateOpts {
        direct_udp_lb_enabled: true,
        direct_udp_lb_ip: "2001:db8::10".to_owned(),
        direct_udp_lb_port: 41002,
        ..disabled
    };
    cache.record_direct_udp_endpoint(NS, &v6);
    assert_eq!(
        cache.cached_direct_udp_endpoint(NS, env_id).as_deref(),
        Some("[2001:db8::10]:41002")
    );
}

#[tokio::test]
async fn ensure_daemon_service_for_create_defers_when_claimed_policy_exact_and_falls_back_otherwise()
 {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request, Response, StatusCode};
    use std::sync::Mutex;

    use crate::runtime::kubernetes::KubernetesDriver;
    use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
    use crate::runtime::{
        DeferredDaemonServiceOp, Isolation, Placement, PostBindAccess, RenderingIdentity,
        RenderingIntent, RuntimeAccess as _, WorkspaceShape,
    };
    use crate::sandbox::template::workspace_daemon_service_name;

    let env_id = "1d214e0a-9808-49f9-9a69-9615faf820f7";
    let intent = RenderingIntent {
        image: "registry.example/workspace:v1".into(),
        template_base: String::new(),
        isolation: Isolation::Standard,
        dedicated_cpu: false,
        systemd_workspace: false,
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_COMMODITY.into(),
        standard_storage_layout: Default::default(),
        systemd_opted_in: false,
        prewarm_browser: false,
        shape: WorkspaceShape {
            cpu_millicores: 1000,
            memory_mib: 1024,
            disk_gib: 120,
        },
        identity: RenderingIdentity {
            environment_id: env_id.into(),
            organization_id: "org-1".into(),
            operation_generation: 1,
            projection_selection_sha256: None,
            earlier_projection_selection_sha256: Vec::new(),
            managed_credential_clients: codewire_access::ManagedCredentialClients::default(),
            source_snapshot_id: None,
            source_capture_kind: None,
            vm_restore_generation: None,
            confidential_storage_manifest_uri: String::new(),
        },
    };
    let render_cfg = KubernetesRenderConfig {
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_COMMODITY.into(),
        server_namespace: "dev".into(),
        workspace_binding_url: "https://binding.dev.svc.cluster.local:8443".into(),
        network_policy_management: "Managed".into(),
        ..Default::default()
    };
    let expected_opts = render_cfg.environment(&intent).unwrap();
    let exact_claimed = render_direct_warm_claimed_network_policy(&expected_opts);

    let make_driver = |claimed_policy: Option<serde_json::Value>| {
        let mutations = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let mutations_srv = Arc::clone(&mutations);
        let service = Router::new().fallback(move |request: Request<Body>| {
            let mutations = Arc::clone(&mutations_srv);
            let claimed_policy = claimed_policy.clone();
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_owned();
                if method == Method::GET
                    && path.ends_with(&format!(
                        "/networkpolicies/{}",
                        crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY
                    ))
                {
                    return match claimed_policy {
                        Some(doc) => Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(doc.to_string()))
                            .unwrap(),
                        None => Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "Status",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                })
                                .to_string(),
                            ))
                            .unwrap(),
                    };
                }
                let body_bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let doc: serde_json::Value =
                    serde_json::from_slice(&body_bytes).unwrap_or_default();
                let name = doc
                    .pointer("/metadata/name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| path.rsplit('/').next().unwrap_or("").to_owned());
                mutations.lock().unwrap().push((method.to_string(), name));
                let resp_body = if method == Method::DELETE {
                    serde_json::json!({"apiVersion": "v1", "kind": "Status", "status": "Success"})
                } else if path.contains("/services") {
                    serde_json::json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "ok"}})
                } else {
                    serde_json::json!({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "ok"}})
                };
                Response::builder()
                    .status(if method == Method::POST {
                        StatusCode::CREATED
                    } else {
                        StatusCode::OK
                    })
                    .header("content-type", "application/json")
                    .body(Body::from(resp_body.to_string()))
                    .unwrap()
            }
        });
        let driver = KubernetesDriver::new(kube::Client::new(service, NS), render_cfg.clone());
        (driver, mutations)
    };

    let placement = Placement::new(NS);

    // Exact cw-direct-warm-claimed -> zero K8s writes on hot path, returns DaemonServiceDeferred.
    let (driver_exact, mutations_exact) = make_driver(Some(exact_claimed));
    let outcome = driver_exact
        .ensure_daemon_service_for_create(&placement, &intent)
        .await
        .unwrap();
    assert_eq!(outcome, PostBindAccess::DaemonServiceDeferred);
    assert!(
        mutations_exact.lock().unwrap().is_empty(),
        "verified cw-direct-warm-claimed must issue zero synchronous post-bind K8s writes"
    );

    // Background Ensure creates cw-daemon-<env>, and Delete removes it cleanly.
    driver_exact
        .apply_deferred_daemon_service(&placement, &intent, DeferredDaemonServiceOp::Ensure)
        .await
        .unwrap();
    driver_exact
        .apply_deferred_daemon_service(&placement, &intent, DeferredDaemonServiceOp::Delete)
        .await
        .unwrap();
    assert_eq!(
        *mutations_exact.lock().unwrap(),
        vec![
            ("POST".to_owned(), workspace_daemon_service_name(env_id)),
            ("DELETE".to_owned(), workspace_daemon_service_name(env_id)),
        ]
    );

    // Absent cw-direct-warm-claimed -> fail closed, creates both cw-daemon-<env> and cw-daemon-net-<env> synchronously.
    let (driver_absent, mutations_absent) = make_driver(None);
    let outcome_absent = driver_absent
        .ensure_daemon_service_for_create(&placement, &intent)
        .await
        .unwrap();
    assert_eq!(outcome_absent, PostBindAccess::Complete);
    let absent_ops: std::collections::BTreeSet<_> =
        mutations_absent.lock().unwrap().iter().cloned().collect();
    assert_eq!(
        absent_ops,
        std::collections::BTreeSet::from([
            ("POST".to_owned(), workspace_daemon_service_name(env_id)),
            (
                "POST".to_owned(),
                crate::sandbox::template::workspace_daemon_network_policy_name(env_id),
            ),
        ])
    );
}

#[tokio::test]
async fn ensure_placement_namespace_verification_coalesces_burst_and_retries_after_error() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let cache = Arc::new(WarmPoolCache::default());
    let calls = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::new();
    for _ in 0..32 {
        let cache = Arc::clone(&cache);
        let calls = Arc::clone(&calls);
        handles.push(tokio::spawn(async move {
            ensure_namespace_verified_with(&cache, NS, || {
                let calls = Arc::clone(&calls);
                async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    Ok(())
                }
            })
            .await
        }));
    }
    for handle in handles {
        handle.await.unwrap().unwrap();
    }
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "concurrent cold burst must coalesce into a single Namespace verification"
    );

    // A different namespace is verified independently.
    ensure_namespace_verified_with(&cache, "other-sandboxes", || {
        let calls = Arc::clone(&calls);
        async move {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    })
    .await
    .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    // Failures must not populate the verified cache, so the next caller retries live.
    let err_cache = WarmPoolCache::default();
    let err_calls = AtomicUsize::new(0);
    let err = ensure_namespace_verified_with(&err_cache, NS, || async {
        err_calls.fetch_add(1, Ordering::SeqCst);
        anyhow::bail!("apiserver transient failure")
    })
    .await;
    assert!(err.is_err());
    assert!(!err_cache.namespace_verified(NS));

    ensure_namespace_verified_with(&err_cache, NS, || async {
        err_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
    .await
    .unwrap();
    assert_eq!(err_calls.load(Ordering::SeqCst), 2);
    assert!(err_cache.namespace_verified(NS));
}

#[tokio::test]
async fn ensure_pre_bind_access_for_create_defers_direct_udp_in_broker_standard_only() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request, Response, StatusCode};
    use std::sync::Mutex;

    use crate::egress::own_mode::HostedEgress;
    use crate::runtime::kubernetes::KubernetesDriver;
    use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
    use crate::runtime::{
        DeferredDaemonServiceOp, Isolation, Placement, PreBindAccess, RenderingIdentity,
        RenderingIntent, RuntimeAccess as _, RuntimeAttestation as _, WorkspaceShape,
    };
    use crate::sandbox::template::{
        GatewayPeer, HostedEgressTemplate, RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_STANDARD,
        StandardRuntime, direct_udp_service_name,
    };

    crate::egress::gateway_check::assume_verified();
    let workspace_image = "registry.example.invalid/codewire/workspace@sha256:5555555555555555555555555555555555555555555555555555555555555555";
    let standard_runtime = StandardRuntime::parse(
        "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        &format!(
            "registry.example.invalid/codewire/disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
             3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a 4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b {workspace_image}"
        ),
    )
    .unwrap()
    .unwrap();

    let env_id = "2e314e0a-9808-49f9-9a69-9615faf820f8";
    let intent = RenderingIntent {
        image: workspace_image.into(),
        template_base: String::new(),
        isolation: Isolation::Standard,
        dedicated_cpu: false,
        systemd_workspace: false,
        runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
        standard_storage_layout: Default::default(),
        systemd_opted_in: false,
        prewarm_browser: false,
        shape: WorkspaceShape {
            cpu_millicores: 1000,
            memory_mib: 1024,
            disk_gib: 120,
        },
        identity: RenderingIdentity {
            environment_id: env_id.into(),
            organization_id: "org-1".into(),
            operation_generation: 1,
            projection_selection_sha256: None,
            earlier_projection_selection_sha256: Vec::new(),
            managed_credential_clients: codewire_access::ManagedCredentialClients::default(),
            source_snapshot_id: None,
            source_capture_kind: None,
            vm_restore_generation: None,
            confidential_storage_manifest_uri: String::new(),
        },
    };
    let make_driver = |broker: bool, fail_post: bool| {
        let profile = if broker {
            RUNTIME_PROFILE_STANDARD
        } else {
            RUNTIME_PROFILE_COMMODITY
        };
        let mutations = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let service_gets = Arc::new(AtomicUsize::new(0));
        let fail_post_flag = Arc::new(AtomicBool::new(fail_post));
        let mutations_srv = Arc::clone(&mutations);
        let gets_srv = Arc::clone(&service_gets);
        let fail_srv = Arc::clone(&fail_post_flag);
        let service = Router::new().fallback(move |request: Request<Body>| {
            let mutations = Arc::clone(&mutations_srv);
            let gets = Arc::clone(&gets_srv);
            let fail = Arc::clone(&fail_srv);
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_owned();
                if method == Method::GET && path.ends_with("/services") {
                    let list = serde_json::json!({
                        "apiVersion": "v1",
                        "kind": "ServiceList",
                        "items": []
                    });
                    return Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Body::from(list.to_string()))
                        .unwrap();
                }
                if method == Method::GET && path.contains("/services/") {
                    gets.fetch_add(1, Ordering::SeqCst);
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404
                            })
                            .to_string(),
                        ))
                        .unwrap();
                }
                let body_bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let doc: serde_json::Value =
                    serde_json::from_slice(&body_bytes).unwrap_or_default();
                let name = doc
                    .pointer("/metadata/name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| path.rsplit('/').next().unwrap_or("").to_owned());
                if method == Method::POST && fail.load(Ordering::SeqCst) {
                    return Response::builder()
                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Failure",
                                "reason": "InternalError",
                                "code": 500
                            })
                            .to_string(),
                        ))
                        .unwrap();
                }
                mutations.lock().unwrap().push((method.to_string(), name));
                let resp_body = if method == Method::DELETE {
                    serde_json::json!({"apiVersion": "v1", "kind": "Status", "status": "Success"})
                } else {
                    serde_json::json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "ok"}})
                };
                Response::builder()
                    .status(if method == Method::POST {
                        StatusCode::CREATED
                    } else {
                        StatusCode::OK
                    })
                    .header("content-type", "application/json")
                    .body(Body::from(resp_body.to_string()))
                    .unwrap()
            }
        });
        let render_cfg = KubernetesRenderConfig {
            runtime_profile: profile.into(),
            standard_runtime: broker.then(|| standard_runtime.clone()),
            server_namespace: "dev".into(),
            workspace_binding_url: "https://binding.dev.svc.cluster.local:8443".into(),
            direct_udp_lb_enabled: true,
            direct_udp_lb_ip: "203.0.113.10".into(),
            direct_udp_lb_port_start: 41000,
            direct_udp_lb_port_end: 41999,
            hosted_egress: if broker {
                HostedEgress::on(HostedEgressTemplate {
                    stream_addr: "10.0.0.1:8089".into(),
                    binding_addr: "10.0.0.4:8087".into(),
                    fence_revision: "4".into(),
                    gateway: GatewayPeer {
                        namespace: "envoy-gateway-system".into(),
                        gateway_name: "egress".into(),
                        gateway_namespace: "dev".into(),
                        port: 443,
                    },
                    derp_tls_port: 443,
                    gateway_addr: "10.0.0.2:443".into(),
                    derp_addr: "derp.example.invalid=10.0.0.3:443".into(),
                    cluster_dns_ip: "10.96.0.10".into(),
                    udp_relay_peers: Vec::new(),
                    oci_mirror_addr: None,
                })
            } else {
                HostedEgress::default()
            },
            ..Default::default()
        };
        let driver = KubernetesDriver::new(kube::Client::new(service, NS), render_cfg);
        (driver, mutations, service_gets)
    };

    let placement = Placement::new(NS);
    let expected_svc = direct_udp_service_name(env_id);

    // 1. Broker-mode standard defers cw-tailnet-udp-<env> with zero synchronous K8s writes.
    let (driver_broker, mutations_broker, gets_broker) = make_driver(true, false);
    let outcome = driver_broker
        .ensure_pre_bind_access_for_create(&placement, &intent)
        .await
        .unwrap();
    assert_eq!(outcome, PreBindAccess::DirectUdpDeferred);
    assert!(
        mutations_broker.lock().unwrap().is_empty(),
        "broker-mode standard must issue zero synchronous pre-bind K8s writes"
    );
    assert!(driver_broker.direct_udp_endpoint_deferred(&placement, env_id));

    // Initial BindWorkspace skips wasted 404 GET Service while deferred-pending.
    assert!(
        driver_broker
            .direct_udp_endpoints(&placement, env_id)
            .await
            .is_empty()
    );
    assert_eq!(gets_broker.load(Ordering::SeqCst), 0);

    // Deferred background Ensure creates cw-tailnet-udp-<env> and populates Confirmed endpoint.
    driver_broker
        .apply_deferred_direct_udp_service(&placement, &intent, DeferredDaemonServiceOp::Ensure)
        .await
        .unwrap();
    assert!(!driver_broker.direct_udp_endpoint_deferred(&placement, env_id));
    let endpoints = driver_broker.direct_udp_endpoints(&placement, env_id).await;
    assert_eq!(endpoints.len(), 1);
    assert!(endpoints[0].starts_with("203.0.113.10:41"));
    assert_eq!(
        gets_broker.load(Ordering::SeqCst),
        0,
        "confirmed endpoint must be served from WarmPoolCache without GET Service"
    );

    // Deferred Delete removes cw-tailnet-udp-<env> and clears the cached endpoint.
    driver_broker
        .apply_deferred_direct_udp_service(&placement, &intent, DeferredDaemonServiceOp::Delete)
        .await
        .unwrap();
    assert_eq!(
        *mutations_broker.lock().unwrap(),
        vec![
            ("POST".to_owned(), expected_svc.clone()),
            ("DELETE".to_owned(), expected_svc.clone()),
        ]
    );
    assert!(
        driver_broker
            .direct_udp_endpoints(&placement, env_id)
            .await
            .is_empty()
    );
    assert_eq!(
        gets_broker.load(Ordering::SeqCst),
        1,
        "after Delete, endpoint lookup must read live again"
    );

    // 2. Failed deferred Ensure clears deferred-pending so RefreshAccess reads live.
    let (driver_fail, _, gets_fail) = make_driver(true, true);
    assert_eq!(
        driver_fail
            .ensure_pre_bind_access_for_create(&placement, &intent)
            .await
            .unwrap(),
        PreBindAccess::DirectUdpDeferred
    );
    assert!(
        driver_fail
            .apply_deferred_direct_udp_service(&placement, &intent, DeferredDaemonServiceOp::Ensure)
            .await
            .is_err()
    );
    assert!(!driver_fail.direct_udp_endpoint_deferred(&placement, env_id));
    assert!(
        driver_fail
            .direct_udp_endpoints(&placement, env_id)
            .await
            .is_empty()
    );
    assert_eq!(gets_fail.load(Ordering::SeqCst), 1);

    // 3. Non-broker mode keeps synchronous pre-bind cw-tailnet-udp-<env> creation.
    let mut non_broker_intent = intent.clone();
    non_broker_intent.runtime_profile = RUNTIME_PROFILE_COMMODITY.into();
    let (driver_non_broker, mutations_non_broker, _) = make_driver(false, false);
    assert_eq!(
        driver_non_broker
            .ensure_pre_bind_access_for_create(&placement, &non_broker_intent)
            .await
            .unwrap(),
        PreBindAccess::Complete
    );
    assert_eq!(
        *mutations_non_broker.lock().unwrap(),
        vec![("POST".to_owned(), expected_svc)]
    );
}

#[tokio::test]
async fn direct_warm_claimed_policy_current_covers_gvisor_and_confidential_and_fails_closed_on_drift()
 {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::sandbox::template::{
        RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_GVISOR,
        RUNTIME_PROFILE_STANDARD, render_claimed_network_policy,
    };

    for profile in [
        RUNTIME_PROFILE_STANDARD,
        RUNTIME_PROFILE_COMMODITY,
        RUNTIME_PROFILE_GVISOR,
        RUNTIME_PROFILE_CONFIDENTIAL,
    ] {
        let opts = TemplateOpts {
            runtime_profile: profile.into(),
            network_policy_management: "Managed".into(),
            ..Default::default()
        };
        assert!(
            direct_warm_claimed_covers_profile(&opts),
            "expected direct_warm_claimed_covers_profile for {profile}"
        );
    }

    for profile in [RUNTIME_PROFILE_GVISOR, RUNTIME_PROFILE_CONFIDENTIAL] {
        let cache = Arc::new(WarmPoolCache::default());
        let fetches = Arc::new(AtomicUsize::new(0));
        let opts = TemplateOpts {
            runtime_profile: profile.into(),
            network_policy_management: "Managed".into(),
            ..Default::default()
        };
        // Wrong policy spec (standard cw-direct-warm-claimed instead of gvisor/confidential) fails closed.
        let wrong = NetworkPolicyFacts {
            spec: render_direct_warm_claimed_network_policy(&opts)["spec"].clone(),
        };
        let current_wrong = direct_warm_claimed_policy_current_with(&cache, NS, &opts, || {
            let fetches = Arc::clone(&fetches);
            async move {
                fetches.fetch_add(1, Ordering::SeqCst);
                Ok(Some(wrong))
            }
        })
        .await;
        assert!(
            !current_wrong,
            "{profile} must fail closed when live policy does not match its exact profile policy"
        );
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        // Exact profile-specific claimed policy (cw-direct-warm-claimed-gvisor / cw-confidential-claimed) passes.
        let fresh_cache = Arc::new(WarmPoolCache::default());
        let exact =
            attestation::rendered_network_policy(render_claimed_network_policy(&opts)).unwrap();
        let current_exact =
            direct_warm_claimed_policy_current_with(&fresh_cache, NS, &opts, || async move {
                Ok(Some(exact))
            })
            .await;
        assert!(
            current_exact,
            "{profile} must skip per-env cw-daemon-net-<env> when its exact shared claimed policy is present"
        );
    }
}

#[tokio::test]
async fn ensure_direct_access_skips_per_env_network_policy_when_claimed_policy_is_current() {
    use axum::Router;
    use axum::body::Body;
    use axum::http::{Method, Request, Response, StatusCode};

    use crate::egress::own_mode::HostedEgress;
    use crate::runtime::kubernetes::KubernetesDriver;
    use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
    use crate::runtime::{
        Isolation, Placement, RenderingIdentity, RenderingIntent, RuntimeAccess, WorkspaceShape,
    };
    use crate::sandbox::template::{
        GatewayPeer, HostedEgressTemplate, KbsPeer, RUNTIME_PROFILE_CONFIDENTIAL,
        RUNTIME_PROFILE_GVISOR, RUNTIME_PROFILE_STANDARD, StandardRuntime,
        workspace_daemon_network_policy_name, workspace_daemon_service_name,
    };

    crate::egress::gateway_check::assume_verified();
    let workspace_image = "registry.example.invalid/codewire/workspace@sha256:5555555555555555555555555555555555555555555555555555555555555555";
    let env_id = "c2c44f5c-3669-40c5-a52f-2cf4c806a305";
    let make_intent = |profile: &str| RenderingIntent {
        image: workspace_image.into(),
        template_base: String::new(),
        isolation: if profile == RUNTIME_PROFILE_CONFIDENTIAL {
            Isolation::Confidential
        } else {
            Isolation::Standard
        },
        dedicated_cpu: false,
        systemd_workspace: false,
        runtime_profile: profile.into(),
        standard_storage_layout: Default::default(),
        systemd_opted_in: false,
        prewarm_browser: false,
        shape: WorkspaceShape {
            cpu_millicores: 1000,
            memory_mib: 1024,
            disk_gib: 120,
        },
        identity: RenderingIdentity {
            environment_id: env_id.into(),
            organization_id: "org-test".into(),
            operation_generation: 1,
            projection_selection_sha256: None,
            earlier_projection_selection_sha256: Vec::new(),
            managed_credential_clients: codewire_access::ManagedCredentialClients::default(),
            source_snapshot_id: None,
            source_capture_kind: None,
            vm_restore_generation: None,
            confidential_storage_manifest_uri: String::new(),
        },
    };

    let pem = "-----BEGIN CERTIFICATE-----\nroots\n-----END CERTIFICATE-----\n";
    let standard_runtime = StandardRuntime::parse(
        "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
        &format!(
            "registry.example.invalid/codewire/disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
             3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a 4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b {workspace_image}"
        ),
    )
    .unwrap()
    .unwrap();
    let render_cfg = KubernetesRenderConfig {
        runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
        standard_runtime: Some(standard_runtime),
        server_namespace: "prod".into(),
        workspace_binding_url: "https://binding.prod.svc.cluster.local:8443".into(),
        network_policy_management: "Managed".into(),
        confidential_workspace_storage_class: "confidential".into(),
        confidential_cw_runtime_catalog_sha256: Some("7".repeat(64)),
        confidential_binding_roots_pem: pem.into(),
        kata_coco_kbs_url: "https://10.44.0.45:8080".into(),
        kata_coco_kbs_ca_pem: pem.into(),
        kata_coco_kbs_peer: Some(
            KbsPeer::parse("codewire-trustee:app.kubernetes.io/name=codewire-trustee-kbs")
                .expect("valid kbs peer"),
        ),
        hosted_egress: HostedEgress::on(HostedEgressTemplate {
            stream_addr: "10.0.0.1:8089".into(),
            binding_addr: "10.0.0.4:8087".into(),
            fence_revision: "4".into(),
            gateway: GatewayPeer {
                namespace: "envoy-gateway-system".into(),
                gateway_name: "egress".into(),
                gateway_namespace: "prod".into(),
                port: 443,
            },
            derp_tls_port: 443,
            gateway_addr: "10.0.0.2:443".into(),
            derp_addr: "derp.example.invalid=10.0.0.3:443".into(),
            cluster_dns_ip: "10.96.0.10".into(),
            udp_relay_peers: Vec::new(),
            oci_mirror_addr: None,
        }),
        ..Default::default()
    };
    let standard_intent = make_intent(RUNTIME_PROFILE_STANDARD);
    let expected_opts = render_cfg.environment(&standard_intent).unwrap();
    let exact_claimed = render_direct_warm_claimed_network_policy(&expected_opts);
    let drifted_claimed = serde_json::json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": { "name": crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY },
        "spec": {
            "podSelector": {
                "matchExpressions": [
                    { "key": crate::sandbox::DIRECT_WARM_POOL_LABEL, "operator": "Exists" },
                    { "key": crate::sandbox::LABEL_ENV_ID, "operator": "Exists" }
                ]
            },
            "policyTypes": ["Ingress", "Egress"],
            "egress": [{}]
        }
    });

    let make_driver = |claimed_policy: Option<serde_json::Value>| {
        let mutations = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
        let mutations_srv = Arc::clone(&mutations);
        let service = Router::new().fallback(move |request: Request<Body>| {
            let mutations = Arc::clone(&mutations_srv);
            let claimed_policy = claimed_policy.clone();
            async move {
                let method = request.method().clone();
                let path = request.uri().path().to_owned();
                if method == Method::GET
                    && path.ends_with(&format!(
                        "/networkpolicies/{}",
                        crate::sandbox::DIRECT_WARM_CLAIMED_NETWORK_POLICY
                    ))
                {
                    return match claimed_policy {
                        Some(doc) => Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Body::from(doc.to_string()))
                            .unwrap(),
                        None => Response::builder()
                            .status(StatusCode::NOT_FOUND)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                serde_json::json!({
                                    "apiVersion": "v1",
                                    "kind": "Status",
                                    "status": "Failure",
                                    "reason": "NotFound",
                                    "code": 404
                                })
                                .to_string(),
                            ))
                            .unwrap(),
                    };
                }
                if method == Method::GET {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .header("content-type", "application/json")
                        .body(Body::from(
                            serde_json::json!({
                                "apiVersion": "v1",
                                "kind": "Status",
                                "status": "Failure",
                                "reason": "NotFound",
                                "code": 404
                            })
                            .to_string(),
                        ))
                        .unwrap();
                }
                let body_bytes = axum::body::to_bytes(request.into_body(), 1024 * 1024)
                    .await
                    .unwrap();
                let doc: serde_json::Value =
                    serde_json::from_slice(&body_bytes).unwrap_or_default();
                let name = doc
                    .pointer("/metadata/name")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .unwrap_or_else(|| path.rsplit('/').next().unwrap_or("").to_owned());
                mutations.lock().unwrap().push((method.to_string(), name));
                let resp_body = if method == Method::DELETE {
                    serde_json::json!({"apiVersion": "v1", "kind": "Status", "status": "Success"})
                } else if path.contains("/services") {
                    serde_json::json!({"apiVersion": "v1", "kind": "Service", "metadata": {"name": "ok"}})
                } else {
                    serde_json::json!({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": {"name": "ok"}})
                };
                Response::builder()
                    .status(if method == Method::POST {
                        StatusCode::CREATED
                    } else {
                        StatusCode::OK
                    })
                    .header("content-type", "application/json")
                    .body(Body::from(resp_body.to_string()))
                    .unwrap()
            }
        });
        let driver = KubernetesDriver::new(kube::Client::new(service, NS), render_cfg.clone());
        (driver, mutations)
    };

    let placement = Placement::new(NS);
    let daemon_svc = workspace_daemon_service_name(env_id);
    let daemon_np = workspace_daemon_network_policy_name(env_id);

    // 1. Standard direct Pod with exact cw-direct-warm-claimed -> skips cw-daemon-net-<env>.
    let (driver_exact, mutations_exact) = make_driver(Some(exact_claimed.clone()));
    driver_exact
        .ensure_direct_access(&placement, &standard_intent)
        .await
        .unwrap();
    let exact_posts: std::collections::BTreeSet<_> = mutations_exact
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| m == "POST")
        .cloned()
        .collect();
    assert_eq!(
        exact_posts,
        std::collections::BTreeSet::from([("POST".to_owned(), daemon_svc.clone())]),
        "verified cw-direct-warm-claimed must skip per-environment cw-daemon-net-<env>"
    );

    // 2. Absent cw-direct-warm-claimed -> fails closed and creates cw-daemon-net-<env>.
    let (driver_absent, mutations_absent) = make_driver(None);
    driver_absent
        .ensure_direct_access(&placement, &standard_intent)
        .await
        .unwrap();
    let absent_posts: std::collections::BTreeSet<_> = mutations_absent
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| m == "POST")
        .cloned()
        .collect();
    assert_eq!(
        absent_posts,
        std::collections::BTreeSet::from([
            ("POST".to_owned(), daemon_svc.clone()),
            ("POST".to_owned(), daemon_np.clone()),
        ])
    );

    // 3. Drifted cw-direct-warm-claimed -> fails closed and creates cw-daemon-net-<env>.
    let (driver_drifted, mutations_drifted) = make_driver(Some(drifted_claimed));
    driver_drifted
        .ensure_direct_access(&placement, &standard_intent)
        .await
        .unwrap();
    let drifted_posts: std::collections::BTreeSet<_> = mutations_drifted
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| m == "POST")
        .cloned()
        .collect();
    assert_eq!(
        drifted_posts,
        std::collections::BTreeSet::from([
            ("POST".to_owned(), daemon_svc.clone()),
            ("POST".to_owned(), daemon_np.clone()),
        ])
    );

    // 4. gVisor and confidential direct Pods fail closed when only standard cw-direct-warm-claimed exists.
    for profile in [RUNTIME_PROFILE_GVISOR, RUNTIME_PROFILE_CONFIDENTIAL] {
        let (driver_profile, mutations_profile) = make_driver(Some(exact_claimed.clone()));
        driver_profile
            .ensure_direct_access(&placement, &make_intent(profile))
            .await
            .unwrap();
        let posts: std::collections::BTreeSet<_> = mutations_profile
            .lock()
            .unwrap()
            .iter()
            .filter(|(m, _)| m == "POST")
            .cloned()
            .collect();
        assert_eq!(
            posts,
            std::collections::BTreeSet::from([
                ("POST".to_owned(), daemon_svc.clone()),
                ("POST".to_owned(), daemon_np.clone()),
            ]),
            "{profile} direct Pod must fail closed when its profile-specific claimed policy is absent"
        );
    }

    // 5. Ordinary ensure_access (non-direct SandboxClaim path) still creates cw-daemon-net-<env>.
    let (driver_non_direct, mutations_non_direct) = make_driver(Some(exact_claimed));
    driver_non_direct
        .ensure_access(&placement, &standard_intent)
        .await
        .unwrap();
    let non_direct_posts: std::collections::BTreeSet<_> = mutations_non_direct
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, _)| m == "POST")
        .cloned()
        .collect();
    assert_eq!(
        non_direct_posts,
        std::collections::BTreeSet::from([
            ("POST".to_owned(), daemon_svc),
            ("POST".to_owned(), daemon_np),
        ])
    );
}
