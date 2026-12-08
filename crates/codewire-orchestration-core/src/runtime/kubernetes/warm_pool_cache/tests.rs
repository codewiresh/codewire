use super::*;

const NS: &str = "sandboxes";
const POOL: &str = "cw-pool-a";

fn member(uid: &str) -> CachedMember {
    CachedMember {
        sandbox_uid: uid.to_owned(),
        pvc: WorkspacePvc::VolumeLess,
        verified_at: Instant::now(),
    }
}

#[test]
fn a_slot_is_reserved_once_per_cached_member() {
    let cache = WarmPoolCache::default();
    cache.store(
        NS,
        POOL,
        "r1",
        true,
        HashMap::from([("m1".to_owned(), member("u1"))]),
    );
    assert!(cache.reserve_slot(NS, POOL, "r1"));
    assert!(!cache.reserve_slot(NS, POOL, "r1"));
}

#[test]
fn another_revision_or_an_unclaimable_pool_reserves_nothing() {
    let cache = WarmPoolCache::default();
    cache.store(
        NS,
        POOL,
        "r1",
        true,
        HashMap::from([("m1".to_owned(), member("u1"))]),
    );
    assert!(!cache.reserve_slot(NS, POOL, "r2"));
    assert!(!cache.claimable(NS, POOL, "r2"));
    cache.store(NS, POOL, "r1", false, HashMap::new());
    assert!(!cache.reserve_slot(NS, POOL, "r1"));
    assert!(!cache.claimable(NS, POOL, "r1"));
}

#[test]
fn a_consumed_member_is_gone() {
    let cache = WarmPoolCache::default();
    cache.store(
        NS,
        POOL,
        "r1",
        true,
        HashMap::from([("m1".to_owned(), member("u1"))]),
    );
    assert!(cache.member(NS, POOL, "m1").is_some());
    cache.consume(NS, POOL, "m1");
    assert!(cache.member(NS, POOL, "m1").is_none());
    assert!(!cache.reserve_slot(NS, POOL, "r1"));
}

#[test]
fn direct_udp_port_cache_reserves_unique_ports_and_releases_single_env_on_delete() {
    let cache = WarmPoolCache::default();
    // Cold cache returns None and signals refresh needed.
    assert!(cache.direct_udp_ports_need_refresh(NS, "203.0.113.10"));
    assert_eq!(
        cache.reserve_direct_udp_port(NS, "203.0.113.10", "env-a", 41000, 41002),
        None
    );

    cache.store_direct_udp_ports(NS, "203.0.113.10", BTreeSet::from([41001]), Instant::now());
    assert!(!cache.direct_udp_ports_need_refresh(NS, "203.0.113.10"));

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
    assert!(!cache.direct_udp_ports_need_refresh(NS, "203.0.113.10"));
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
        systemd_opted_in: false,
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
