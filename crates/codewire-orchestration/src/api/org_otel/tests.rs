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
    };

    // Free, payg, and pro are ineligible.
    for (plan, status) in [
        ("free", "none"),
        ("payg", "active"),
        ("pro", "active"),
        ("pro", "trialing"),
    ] {
        let got = classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
            billing_plan: plan,
            billing_status: status,
            ..base
        });
        assert!(!got.eligible, "expected {plan}/{status} to be ineligible");
    }

    // Max and Ultra with active/trialing/past_due are eligible.
    for plan in ["max", "ultra"] {
        for status in ["active", "trialing", "past_due"] {
            let got = classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
                billing_plan: plan,
                billing_status: status,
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
