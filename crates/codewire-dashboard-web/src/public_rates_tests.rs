use crate::public_rates::*;
use codewire_proto::codewire::console::v1::{GetPublicRatesResponse, PublicPlanDefinition};

/// The pricing page from a dashboard whose billing answers
/// `GetPublicRates` with `answer`, or with 503 when it is `None`.
async fn pricing_page(answer: Option<GetPublicRatesResponse>) -> String {
    use axum::{Router, http::header, response::IntoResponse as _, routing::any};
    use buffa::Message as _;

    async fn serve(router: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (origin, task)
    }

    let billing = Router::new().fallback(any(move |request: axum::extract::Request| {
        let answer = answer.clone();
        async move {
            match answer {
                Some(rates) if request.uri().path().ends_with("/GetPublicRates") => (
                    [(header::CONTENT_TYPE, "application/proto")],
                    rates.encode_to_vec(),
                )
                    .into_response(),
                _ => axum::http::StatusCode::SERVICE_UNAVAILABLE.into_response(),
            }
        }
    }));
    let (billing_origin, billing_task) = serve(billing).await;
    let mut config = crate::test_support::unreachable_config();
    config.billing_origin = billing_origin.parse().unwrap();
    let (dashboard, dashboard_task) = serve(crate::app(config)).await;
    let html = reqwest::Client::builder()
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap()
        .get(format!("{dashboard}/pricing"))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    dashboard_task.abort();
    billing_task.abort();
    html
}

#[tokio::test]
async fn the_pricing_page_shows_billings_rates_or_none() {
    let html = pricing_page(Some(GetPublicRatesResponse {
        cpu_nano_eur_per_vcpu_hour: 50_000_000,
        memory_nano_eur_per_gib_hour: 14_100_000,
        disk_nano_eur_per_gib_hour: 87_000,
        snapshot_storage_nano_eur_per_gib_hour: 109_589,
        gvisor_compute_multiplier_bps: 6_000,
        plans: vec![
            PublicPlanDefinition {
                plan_key: "payg".into(),
                display_name: "Pay as you go".into(),
                max_concurrent_sandboxes: Some(10),
                max_vcpu: 8,
                max_memory_gib: 16,
                max_disk_gib: 120,
                max_team_members: Some(1),
                ..Default::default()
            },
            PublicPlanDefinition {
                plan_key: "pro".into(),
                display_name: "Pro".into(),
                monthly_price_cents: 4_000,
                included_compute_nano_usd: 100_000_000_000,
                max_concurrent_sandboxes: Some(75),
                max_vcpu: 12,
                max_memory_gib: 24,
                max_disk_gib: 160,
                max_team_members: Some(8),
                max_creates_per_minute: 180,
                max_creates_per_hour: 1_800,
                max_starts_per_minute: 150,
                ..Default::default()
            },
        ],
        ..Default::default()
    }))
    .await;
    assert!(html.contains(r#"data-rate-cpu="0.05""#));
    assert!(html.contains(r#"data-rate-memory="0.0141""#));
    assert!(html.contains(r#"data-rate-disk="0.000087""#));
    assert!(html.contains("$0.05 per vCPU-hour"));
    assert!(html.contains("$0.08 / GiB-mo"));
    assert!(html.contains("First 10 GiB/month free per organization"));
    assert!(!html.to_ascii_lowercase().contains("nano-dollar"));
    assert!(!html.to_ascii_lowercase().contains("nano-usd"));
    assert!(html.contains(r#"data-pricing-cost="total">$0.2232</output>"#));
    assert!(html.contains("Up to 75 concurrent sandboxes"));
    assert!(html.contains("Up to 180 creates/min · 1,800/hr"));
    assert!(html.contains("Up to 360 creates/min · 4,500/hr"));
    assert!(html.contains("Up to 720 creates/min · 15,000/hr"));
    assert!(html.contains("20 / min · 200 / hr"));
    assert!(html.contains("180 / min · 1,800 / hr"));
    assert!(html.contains("150 / min"));
    assert!(html.contains("360 / min · 4,500 / hr"));
    assert!(html.contains("720 / min · 15,000 / hr"));
    assert!(html.contains("Up to 12 vCPU · 24 GB RAM · 160 GB disk"));
    assert!(html.contains("Up to 8 teammates"));
    assert!(!html.contains("Prices can’t be shown right now."));

    let html = pricing_page(None).await;
    assert!(html.contains("<p class=\"statement-sub\">Prices can’t be shown right now.</p>"));
    for price in ["data-pricing-estimator", "per vCPU-hour", "$0."] {
        assert!(!html.contains(price), "{price}");
    }
}

#[tokio::test]
async fn every_plan_level_on_pricing_lists_zero_data_retention() {
    use askama::Template as _;

    let html = pricing_page(Some(GetPublicRatesResponse {
        cpu_nano_eur_per_vcpu_hour: 43_800_000,
        memory_nano_eur_per_gib_hour: 14_100_000,
        disk_nano_eur_per_gib_hour: 87_000,
        gvisor_compute_multiplier_bps: 5_000,
        ..Default::default()
    }))
    .await;

    let plan_markers = [
        "plan-local-title",
        "plan-payg-title",
        "plan-pro-title",
        "plan-max-title",
        "plan-ultra-title",
        "plan-custom-title",
    ];
    for (idx, marker) in plan_markers.iter().enumerate() {
        let start = html
            .find(marker)
            .unwrap_or_else(|| panic!("missing plan marker {marker}"));
        let end = plan_markers
            .get(idx + 1)
            .and_then(|next| html[start..].find(next).map(|off| start + off))
            .or_else(|| html[start..].find(r#"id="compare""#).map(|off| start + off))
            .unwrap_or(html.len());
        let card = &html[start..end];
        assert!(
            card.contains("<li>Zero data retention</li>"),
            "plan card {marker} must list Zero data retention"
        );
    }

    let compare_start = html
        .find(r#"id="compare""#)
        .expect("missing compare section");
    let compare_html = &html[compare_start..];
    let zdr_row_start = compare_html
        .find("<th scope=\"row\">Zero data retention")
        .expect("compare table must include Zero data retention row");
    let zdr_row_end = compare_html[zdr_row_start..]
        .find("</tr>")
        .expect("unclosed Zero data retention row");
    let zdr_row = &compare_html[zdr_row_start..zdr_row_start + zdr_row_end];
    assert_eq!(
        zdr_row.matches(">Included<").count(),
        6,
        "Zero data retention must be included on all 6 plan columns"
    );

    for (lang, expected) in [
        (crate::i18n::Locale::En, "Zero data retention"),
        (crate::i18n::Locale::Ja, "ゼロデータ保持"),
        (crate::i18n::Locale::ZhCn, "零数据留存"),
    ] {
        let rendered = crate::templates::PricingTemplate {
            public_origin: "https://codewire.sh".into(),
            signup_credit: None,
            rates: Some(fixture_rates()),
            i18n: crate::i18n::I18n::new(lang),
            csrf_token: Default::default(),
        }
        .render()
        .unwrap();
        assert_eq!(
            rendered.matches(&format!("<li>{expected}</li>")).count(),
            6,
            "locale {lang:?} must render {expected} on all 6 plan cards"
        );
    }
}
