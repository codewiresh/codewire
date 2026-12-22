use codewire_protected_store::secret_envelope::{
    DEK_BYTES, DekContext, SecretCoordinates, decrypt_secret,
};

use super::*;

#[test]
fn plan_eligibility_matrix_enforces_max_ultra_unlimited_and_subscription_precedence() {
    let base = OrgOtelPlanFacts {
        is_active: true,
        sub_plan: None,
        sub_status: None,
        billing_plan: "free",
        billing_status: "none",
        billing_exempt: false,
        rate_card: "standard",
        plan_monthly_price_cents: None,
    };

    // Free, payg, and pro are ineligible.
    for (plan, status, cents) in [
        ("free", "none", None),
        ("payg", "active", Some(0)),
        ("pro", "active", Some(4_000)),
        ("pro", "trialing", Some(4_000)),
        ("custom-99", "active", Some(9_999)),
    ] {
        let got = classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
            billing_plan: plan,
            billing_status: status,
            plan_monthly_price_cents: cents,
            ..base
        });
        assert!(!got.eligible, "expected {plan}/{status} to be ineligible");
    }

    // Plans priced at $100/mo (10_000 cents) and up with active/trialing/past_due are eligible.
    for (plan, cents) in [
        ("max", Some(10_000)),
        ("ultra", Some(50_000)),
        ("team", Some(10_000)),
        ("max", None),
        ("ultra", None),
    ] {
        for status in ["active", "trialing", "past_due"] {
            let got = classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
                billing_plan: plan,
                billing_status: status,
                plan_monthly_price_cents: cents,
                ..base
            });
            assert!(got.eligible, "expected {plan}/{status} to be eligible");
            assert_eq!(got.current_plan_key, plan);
        }
        // Canceled / unpaid are ineligible.
        for status in ["canceled", "unpaid", "incomplete"] {
            let got = classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
                billing_plan: plan,
                billing_status: status,
                plan_monthly_price_cents: cents,
                ..base
            });
            assert!(!got.eligible, "expected {plan}/{status} to be ineligible");
        }
    }

    // rate_card = 'unlimited' and billing_exempt = true are eligible.
    let unlimited = classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
        rate_card: "unlimited",
        ..base
    });
    assert!(unlimited.eligible);
    assert_eq!(unlimited.current_plan_key, "unlimited");

    let exempt = classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
        billing_exempt: true,
        ..base
    });
    assert!(exempt.eligible);
    assert_eq!(exempt.current_plan_key, "ultra");

    // org_subscriptions overrides stale organizations.billing_plan in both directions.
    let sub_downgraded = classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
        sub_plan: Some("pro"),
        sub_status: Some("active"),
        billing_plan: "ultra",
        billing_status: "active",
        ..base
    });
    assert!(!sub_downgraded.eligible);
    assert_eq!(sub_downgraded.current_plan_key, "pro");

    let sub_upgraded = classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
        sub_plan: Some("max"),
        sub_status: Some("active"),
        billing_plan: "payg",
        billing_status: "active",
        ..base
    });
    assert!(sub_upgraded.eligible);
    assert_eq!(sub_upgraded.current_plan_key, "max");

    // Inactive org is never eligible even on unlimited/billing_exempt.
    let inactive = classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
        is_active: false,
        rate_card: "unlimited",
        billing_exempt: true,
        ..base
    });
    assert!(!inactive.eligible);
}

#[test]
fn endpoint_url_validation_canonicalizes_valid_urls_and_refuses_unsafe_targets() {
    let reserved = vec![
        "codewire.sh".to_owned(),
        "*.codewire-dev.sh".to_owned(),
        "cwpreview.sh".to_owned(),
    ];

    assert_eq!(
        validate_and_canonicalize_endpoint_url("https://otlp.datadoghq.com/", &reserved).unwrap(),
        "https://otlp.datadoghq.com"
    );
    assert_eq!(
        validate_and_canonicalize_endpoint_url(
            "https://OTLP-Gateway.Grafana.Net:4318/otlp/",
            &reserved
        )
        .unwrap(),
        "https://otlp-gateway.grafana.net:4318/otlp"
    );
    assert_eq!(
        validate_and_canonicalize_endpoint_url("https://1.1.1.1/otlp", &reserved).unwrap(),
        "https://1.1.1.1/otlp"
    );

    // Non-HTTPS refused.
    assert_eq!(
        validate_and_canonicalize_endpoint_url("http://otlp.datadoghq.com", &reserved),
        Err(OrgOtelValidationError::EndpointNotHttps)
    );
    // Userinfo, query, fragment refused.
    for url in [
        "https://user:pass@otlp.datadoghq.com",
        "https://otlp.datadoghq.com?key=secret",
        "https://otlp.datadoghq.com#frag",
    ] {
        assert_eq!(
            validate_and_canonicalize_endpoint_url(url, &reserved),
            Err(OrgOtelValidationError::EndpointDisallowedComponents),
            "expected disallowed components error for {url}"
        );
    }
    // Signal suffixes refused.
    for url in [
        "https://otlp.datadoghq.com/v1/metrics",
        "https://otlp.datadoghq.com/otlp/v1/traces/",
        "https://otlp.datadoghq.com/V1/LOGS",
    ] {
        assert_eq!(
            validate_and_canonicalize_endpoint_url(url, &reserved),
            Err(OrgOtelValidationError::EndpointHasSignalSuffix),
            "expected signal suffix error for {url}"
        );
    }
    // Protected, cluster, reserved, and private IP hosts refused.
    for url in [
        "https://localhost:4318",
        "https://collector.local",
        "https://metadata.google.internal",
        "https://otel.monitoring.svc",
        "https://otel.monitoring.svc.cluster.local",
        "https://api.codewire.sh",
        "https://dev.codewire-dev.sh",
        "https://127.0.0.1:4318",
        "https://10.0.0.10:4318",
        "https://169.254.169.254",
        "https://100.64.0.1",
        "https://[::1]:4318",
        "https://[fd7a:115c:a1e0::1]:4318",
    ] {
        assert_eq!(
            validate_and_canonicalize_endpoint_url(url, &reserved),
            Err(OrgOtelValidationError::EndpointHostBlocked),
            "expected blocked host error for {url}"
        );
    }
}

#[test]
fn header_validation_accepts_vendor_headers_and_refuses_forbidden_or_injected_ones() {
    assert_eq!(
        validate_header_name("DD-API-KEY").unwrap(),
        ("DD-API-KEY".to_owned(), "dd-api-key".to_owned())
    );
    assert_eq!(
        validate_header_name("Authorization").unwrap(),
        ("Authorization".to_owned(), "authorization".to_owned())
    );
    assert_eq!(
        validate_header_name("x-honeycomb-team").unwrap(),
        ("x-honeycomb-team".to_owned(), "x-honeycomb-team".to_owned())
    );

    for forbidden in [
        "Host",
        "Content-Length",
        "Content-Type",
        "Transfer-Encoding",
        "Connection",
        "Cookie",
        "Set-Cookie",
        "Proxy-Authorization",
        "X-Forwarded-For",
        "Forwarded",
        "traceparent",
        "tracestate",
        "User-Agent",
    ] {
        assert!(
            matches!(
                validate_header_name(forbidden),
                Err(OrgOtelValidationError::ForbiddenHeaderName(_))
            ),
            "expected {forbidden} to be forbidden"
        );
    }

    for invalid in ["", "Bad Header", "X-Bad:Colon", &"a".repeat(129)] {
        assert_eq!(
            validate_header_name(invalid),
            Err(OrgOtelValidationError::InvalidHeaderName),
            "expected {invalid:?} to be invalid"
        );
    }

    assert!(validate_header_value("Bearer synthetic-token-123").is_ok());
    assert!(validate_header_value(&"v".repeat(MAX_HEADER_VALUE_BYTES)).is_ok());
    for bad_value in [
        "",
        "line1\r\nInjected: yes",
        "line1\nline2",
        "null\0byte",
        &"v".repeat(MAX_HEADER_VALUE_BYTES + 1),
    ] {
        assert_eq!(
            validate_header_value(bad_value),
            Err(OrgOtelValidationError::InvalidHeaderValue)
        );
    }
}

#[test]
fn encrypted_header_round_trips_and_blocks_cross_org_cross_header_and_cross_domain_transplants() {
    let dek = [0x42_u8; DEK_BYTES];
    let plaintext = b"synthetic-datadog-api-key-0123456789";

    let envelope = encrypt_org_otel_header(&dek, "org-alpha", "dd-api-key", plaintext).unwrap();
    let decrypted = decrypt_org_otel_header(&dek, "org-alpha", "dd-api-key", &envelope).unwrap();
    assert_eq!(decrypted.as_slice(), plaintext);

    // Cross-org transplant fails authentication.
    assert!(decrypt_org_otel_header(&dek, "org-beta", "dd-api-key", &envelope).is_err());

    // Cross-header-name transplant fails authentication.
    assert!(decrypt_org_otel_header(&dek, "org-alpha", "authorization", &envelope).is_err());

    // Cross-domain transplant into tenant_secrets (/org-secrets/{org_id}) fails authentication.
    let org_secrets_context = DekContext::from_secret_path("/org-secrets/org-alpha").unwrap();
    let org_secrets_coords = SecretCoordinates {
        context: &org_secrets_context,
        path: "/org-secrets/org-alpha",
        key: "dd-api-key",
    };
    assert!(decrypt_secret(&dek, &org_secrets_coords, &envelope).is_err());
}

#[test]
fn otlp_test_payloads_encode_valid_protobuf_with_required_resource_attributes() {
    use prost::Message;

    let ctx = otlp_wire::OtelResourceContext {
        org_id: "org-123".to_owned(),
        org_slug: "acme".to_owned(),
        deployment_env: "dev".to_owned(),
    };
    let now_nanos = 1_735_000_000_000_000_000_u64;

    let metrics_bytes = otlp_wire::encode_test_metrics(&ctx, now_nanos);
    let metrics_req = otlp_wire::ExportMetricsServiceRequest::decode(metrics_bytes.as_slice())
        .expect("decode metrics");
    assert_eq!(metrics_req.resource_metrics.len(), 1);
    let attrs = &metrics_req.resource_metrics[0]
        .resource
        .as_ref()
        .expect("resource")
        .attributes;
    assert!(attrs.iter().any(|kv| kv.key == "service.name"));
    assert!(attrs.iter().any(|kv| kv.key == "service.namespace"));
    assert!(attrs.iter().any(|kv| kv.key == "codewire.org.id"));
    assert!(attrs.iter().any(|kv| kv.key == "codewire.org.slug"));
    assert!(
        attrs
            .iter()
            .any(|kv| kv.key == "deployment.environment.name")
    );
    assert_eq!(
        metrics_req.resource_metrics[0].scope_metrics[0].metrics[0].name,
        "codewire.otel.test"
    );

    let traces_bytes = otlp_wire::encode_test_traces(&ctx, now_nanos);
    let traces_req = otlp_wire::ExportTraceServiceRequest::decode(traces_bytes.as_slice())
        .expect("decode traces");
    assert_eq!(
        traces_req.resource_spans[0].scope_spans[0].spans[0].name,
        "codewire.otel.test"
    );

    let logs_bytes = otlp_wire::encode_test_logs(&ctx, now_nanos);
    let logs_req =
        otlp_wire::ExportLogsServiceRequest::decode(logs_bytes.as_slice()).expect("decode logs");
    assert_eq!(logs_req.resource_logs[0].scope_logs[0].log_records.len(), 1);
}

#[tokio::test]
async fn ssrf_dns_resolver_blocks_private_special_use_and_mixed_records() {
    use std::future::Future;
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::pin::Pin;
    use std::sync::Arc;

    struct StaticLookup(Vec<IpAddr>);
    impl transport::DnsLookup for StaticLookup {
        fn lookup(
            &self,
            _host: String,
        ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'static>> {
            let ips = self.0.clone();
            Box::pin(async move { Ok(ips) })
        }
    }

    let public_ip = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
    let resolver = transport::SsrfSafeDnsResolver::with_lookup(
        vec!["codewire.sh".to_owned()],
        Arc::new(StaticLookup(vec![public_ip])),
    );
    let resolved = resolver
        .resolve_and_validate("otlp.vendor.com")
        .await
        .expect("public IP allowed");
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].ip(), public_ip);

    // Reserved/cluster hostnames blocked even if DNS would return a public IP.
    for blocked_host in [
        "localhost",
        "collector.internal",
        "otel.svc.cluster.local",
        "api.codewire.sh",
    ] {
        let err = resolver
            .resolve_and_validate(blocked_host)
            .await
            .expect_err("blocked hostname must fail");
        assert!(err.to_string().contains("ssrf_blocked"));
    }

    // Every special-use/private/metadata/Tailscale IP must be blocked,
    // including fail-closed mixed-record responses alongside a public IP.
    let forbidden_ips = [
        IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
        IpAddr::V6("fd00::1".parse().unwrap()),
        IpAddr::V6("fe80::1".parse().unwrap()),
        IpAddr::V6("::ffff:127.0.0.1".parse().unwrap()),
    ];
    for forbidden in forbidden_ips {
        let mixed = transport::SsrfSafeDnsResolver::with_lookup(
            vec![],
            Arc::new(StaticLookup(vec![public_ip, forbidden])),
        );
        let err = mixed
            .resolve_and_validate("mixed.vendor.com")
            .await
            .expect_err("mixed public + forbidden IP must fail closed");
        assert!(
            err.to_string().contains("ssrf_blocked"),
            "expected ssrf_blocked for {forbidden}, got {err}"
        );
    }
}

#[tokio::test]
async fn otel_http_client_refuses_redirects_never_echoes_error_bodies_and_sends_custom_headers() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use axum::Router;
    use axum::http::{HeaderMap, StatusCode, Uri};
    use axum::response::IntoResponse;
    use tokio::net::TcpListener;
    use zeroize::Zeroizing;

    let redirect_target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_clone = Arc::clone(&redirect_target_hits);
    let captured_api_key = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_clone = Arc::clone(&captured_api_key);

    let app = Router::new().fallback(move |uri: Uri, headers: HeaderMap| {
        let captured = Arc::clone(&captured_clone);
        let hits = Arc::clone(&target_hits_clone);
        async move {
            match uri.path() {
                "/ok/v1/metrics" => {
                    if let Some(val) = headers.get("dd-api-key").and_then(|v| v.to_str().ok()) {
                        *captured.lock().unwrap() = val.to_owned();
                    }
                    StatusCode::OK.into_response()
                }
                "/redirect/v1/metrics" => (
                    StatusCode::FOUND,
                    [("location", "/private-target/v1/metrics")],
                )
                    .into_response(),
                "/private-target/v1/metrics" => {
                    hits.fetch_add(1, Ordering::SeqCst);
                    StatusCode::OK.into_response()
                }
                "/fail/v1/metrics" => (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "internal-secret-backend-body-must-never-echo",
                )
                    .into_response(),
                _ => StatusCode::NOT_FOUND.into_response(),
            }
        }
    });

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = transport::OtelHttpClient::new_for_loopback_test(Duration::from_secs(2)).unwrap();
    let headers = vec![(
        "DD-API-KEY".to_owned(),
        Zeroizing::new("synthetic-dd-key-123".to_owned()),
    )];

    // 1. 200 OK succeeds and forwards custom header.
    let ok_outcome = client
        .send_signal(
            &format!("http://{addr}/ok"),
            transport::OtelSignal::Metrics,
            &headers,
            vec![1, 2, 3],
        )
        .await;
    assert!(ok_outcome.ok);
    assert_eq!(ok_outcome.http_status, Some(200));
    assert_eq!(
        captured_api_key.lock().unwrap().as_str(),
        "synthetic-dd-key-123"
    );

    // 2. 302 redirect is refused without following redirect or leaking headers.
    let redirect_outcome = client
        .send_signal(
            &format!("http://{addr}/redirect"),
            transport::OtelSignal::Metrics,
            &headers,
            vec![1, 2, 3],
        )
        .await;
    assert!(!redirect_outcome.ok);
    assert_eq!(
        redirect_outcome.error_code,
        Some(transport::OtelDeliveryErrorCode::HttpRedirectRefused)
    );
    assert_eq!(redirect_target_hits.load(Ordering::SeqCst), 0);

    // 3. 503 returns closed-enum summary and never echoes customer response body.
    let fail_outcome = client
        .send_signal(
            &format!("http://{addr}/fail"),
            transport::OtelSignal::Metrics,
            &headers,
            vec![1, 2, 3],
        )
        .await;
    assert!(!fail_outcome.ok);
    assert_eq!(
        fail_outcome.error_code,
        Some(transport::OtelDeliveryErrorCode::Http5xx)
    );
    assert!(
        !fail_outcome
            .error_summary
            .contains("internal-secret-backend-body")
    );

    server.abort();
}

#[test]
fn circuit_breaker_opens_after_five_failures_backs_off_exponentially_and_resets_on_success() {
    use time::{Duration, OffsetDateTime};

    let t0 = OffsetDateTime::now_utc();
    let mut breaker = exporter::CircuitBreakerState::default();
    assert!(breaker.should_attempt(t0));

    for i in 1..=4 {
        breaker.record_failure(t0);
        assert_eq!(breaker.consecutive_failures, i);
        assert!(breaker.circuit_open_until.is_none());
        assert!(breaker.should_attempt(t0));
    }

    // 5th failure opens circuit for 30 s.
    breaker.record_failure(t0);
    assert_eq!(breaker.consecutive_failures, 5);
    assert_eq!(breaker.circuit_open_until, Some(t0 + Duration::seconds(30)));
    assert!(!breaker.should_attempt(t0 + Duration::seconds(29)));
    assert!(breaker.should_attempt(t0 + Duration::seconds(30)));

    // 6th failure -> 60 s.
    breaker.record_failure(t0);
    assert_eq!(breaker.circuit_open_until, Some(t0 + Duration::seconds(60)));

    // Caps at 15 minutes (900 s).
    for _ in 0..10 {
        breaker.record_failure(t0);
    }
    assert_eq!(
        breaker.circuit_open_until,
        Some(t0 + Duration::seconds(900))
    );

    // Success resets state completely.
    breaker.record_success();
    assert_eq!(breaker.consecutive_failures, 0);
    assert!(breaker.circuit_open_until.is_none());
    assert!(breaker.should_attempt(t0));
}

#[test]
fn test_connection_rate_limiter_enforces_ten_per_minute_per_org() {
    use std::time::{Duration, Instant};

    let limiter = service::OrgOtelTestRateLimiter::default();
    let t0 = Instant::now();
    for _ in 0..10 {
        assert!(limiter.check_and_record("org-a", t0));
    }
    assert!(!limiter.check_and_record("org-a", t0 + Duration::from_secs(5)));
    // Independent per org.
    assert!(limiter.check_and_record("org-b", t0 + Duration::from_secs(5)));
    // Resets once the 60 s window elapses.
    assert!(limiter.check_and_record("org-a", t0 + Duration::from_secs(61)));
}

#[tokio::test]
async fn batcher_handle_drops_newest_non_blocking_when_bounded_queue_is_full() {
    use std::time::Duration;

    let client =
        transport::OtelHttpClient::new_for_loopback_test(Duration::from_millis(50)).unwrap();
    let mut cfg = exporter::OrgOtelBatcherConfig::new(
        "http://127.0.0.1:9".to_owned(),
        vec![],
        otlp_wire::OtelResourceContext {
            org_id: "org-q".to_owned(),
            org_slug: "org-q".to_owned(),
            deployment_env: "test".to_owned(),
        },
    );
    cfg.queue_capacity = 2;
    cfg.flush_interval = Duration::from_secs(60);
    cfg.max_items = 100;

    let handle = exporter::spawn_org_otel_batcher(client, cfg, Default::default(), |_, _, _| {});
    let mut dropped = 0;
    for i in 0..20 {
        let ok = handle.try_enqueue(exporter::OrgOtelBatchItem::Log {
            item: otlp_wire::LogRecord {
                time_unix_nano: i,
                observed_time_unix_nano: i,
                severity_number: 9,
                severity_text: "INFO".to_owned(),
                body: None,
                attributes: vec![],
            },
            approx_bytes: 32,
        });
        if !ok {
            dropped += 1;
        }
    }
    assert!(dropped > 0, "expected bounded queue to drop newest items");
    assert_eq!(handle.dropped_count(), dropped);
}
