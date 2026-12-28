//! `codewire-billing` — entry point.
//!
//! Loads service config, connects Postgres, mounts the catalog routes
//! (see [`codewire_billing::routes`]), and serves on the configured port
//! (defaults to 8081 — see `ServiceConfig::from_env("billing")`).

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context as _;
use codewire_billing::checkout_sessions::FrontendOrigin;
use codewire_billing::email::EmailClient;
use codewire_billing::routes::BillingState;
use codewire_billing::stripe_client::StripeHandle;
use codewire_server_core::ServiceConfig;
use codewire_server_core::auth::AuthState;

/// Where `/metrics` is served on its own (#4901, as the IdP's #4546).
/// Prometheus runs on host networking, which no NetworkPolicy peer can name,
/// so the port it scrapes admits any source and serves nothing but metrics,
/// while the API port admits only the edge and the dashboard.
const METRICS_ADDR_ENV: &str = "BILLING_METRICS_ADDR";
const DEFAULT_METRICS_ADDR: &str = "0.0.0.0:8083";

fn metrics_addr(value: Option<&str>) -> anyhow::Result<SocketAddr> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_METRICS_ADDR)
        .parse()
        .with_context(|| {
            format!("{METRICS_ADDR_ENV} must be a socket address such as {DEFAULT_METRICS_ADDR}")
        })
}

const DEFAULT_BILLING_LOOPS: &[&str] = &[
    "env-usage-metering",
    "credit-metering",
    "cache-storage-metering",
    "stripe-delivery-check",
];

fn billing_loops_from_env() -> Vec<String> {
    billing_loops_from(std::env::var("BILLING_LOOPS").ok().as_deref())
}

fn billing_loops_from(value: Option<&str>) -> Vec<String> {
    value.map(parse_loop_list).unwrap_or_else(|| {
        DEFAULT_BILLING_LOOPS
            .iter()
            .map(|s| s.to_string())
            .collect()
    })
}

fn parse_loop_list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = ServiceConfig::from_env("billing")?;
    let tracing_guard = codewire_server_core::obs::init_with_traces(&cfg)?;
    // The card-testing alert must see the first refusal (#4750), and the
    // forged-probe refusal alert must see the first probe after a restart
    // (#5348).
    codewire_server_core::rate_limit::expose_limits(&[
        &codewire_server_core::rate_limit::CARD_SETUP_ORGANIZATION,
        &codewire_server_core::rate_limit::CARD_SETUP_USER,
        &codewire_server_core::rate_limit::CARD_SETUP_ADDRESS,
    ]);
    codewire_billing::stripe_delivery_check::expose_metrics();
    codewire_billing::credit::expose_metrics();

    codewire_server_core::migrate::ensure_schema_logged(&cfg.database_url).await?;
    let pool = codewire_server_core::db::connect_published(&cfg.database_url, "main").await?;
    let auth = AuthState { pool: pool.clone() };
    // The dashboard's origin: checkout's redirects and the billing emails'
    // links both use it.
    let frontend_origin = FrontendOrigin::parse(
        &std::env::var("FRONTEND_URL").unwrap_or_else(|_| "http://localhost:5173".to_string()),
    )?;
    let email = EmailClient::from_env(frontend_origin.clone()).await?;
    let worker_email = email.clone();

    codewire_billing::stripe_client::check_test_key_requirement(
        std::env::var(codewire_billing::stripe_client::REQUIRE_TEST_KEY_ENV)
            .ok()
            .as_deref(),
        std::env::var("STRIPE_SECRET_KEY").ok().as_deref(),
    )
    .map_err(anyhow::Error::msg)?;
    let credit_enforcement =
        codewire_server_core::credit_enforcement::CreditEnforcement::from_env()?;
    let receipts = codewire_billing::receipts::ReceiptSender::from_env()?;
    let operator_email = codewire_email::parse_operator_email(
        std::env::var(codewire_email::OPERATOR_EMAIL_ENV)
            .ok()
            .as_deref(),
    )?;
    let google_ads = codewire_billing::google_ads::GoogleAdsClient::from_env()?;
    let umami = codewire_billing::umami::UmamiClient::from_env(&frontend_origin.origin_str())?;

    let state = BillingState {
        pool: pool.clone(),
        // Stripe configuration is required for a billing deployment. Keep the
        // existing handle fail-closed for a deployment misconfiguration; it is
        // not a BillingCatalogService wire outcome.
        stripe: StripeHandle::from_env(),
        email: email.clone(),
        credit_enforcement,
        receipts,
        frontend_origin,
        operator_email,
        card_setup_address_key: codewire_billing::cards::CardSetupAddressKey::derive(
            &cfg.session_secret,
        )?,
        google_ads,
        umami,
    };

    // Every replica checks billing's own Stripe webhook endpoint at startup
    // and hourly. A mismatch reports degraded; it never fails readiness.
    codewire_billing::stripe_endpoint_check::spawn(
        state.stripe.clone(),
        codewire_billing::stripe_endpoint_check::webhook_url(
            std::env::var("STRIPE_WEBHOOK_URL").ok().as_deref(),
            &state.frontend_origin,
        ),
    );

    // Leader-gated billing loops: usage, credit, and cache storage metering,
    // and the webhook delivery check. BILLING_LOOPS remains an explicit
    // override for focused diagnostics; unset means the Rust-owned production
    // set.
    let loops = billing_loops_from_env();
    if !loops.is_empty() {
        let cache_index_pool =
            match std::env::var(codewire_billing::cache_storage::CACHE_INDEX_DATABASE_URL_ENV)
                .ok()
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
            {
                Some(cache_url) => Some(
                    codewire_server_core::db::connect_published(&cache_url, "cache_index").await?,
                ),
                None => None,
            };
        let deps = Arc::new(codewire_billing::metering::MeteringDeps {
            pool: pool.clone(),
            cache_index_pool,
            stripe: Arc::new(StripeHandle::from_env()),
            email: Arc::new(email),
            credit_enforcement,
            database_url: cfg.database_url.clone(),
            webhook_self_url: format!(
                "http://127.0.0.1:{}/api/webhooks/stripe",
                cfg.bind_addr.port()
            ),
        });
        codewire_billing::metering::start_loops(deps, &loops);
    }

    // Native NVMe Postgres orchestration_jobs billing worker (D3B Phase 4, #8840):
    // always runs so org/account deletion billing phases work with zero Temporal
    // dependency when CODEWIRE_TEMPORAL_DISABLED=1 and stay backward-compatible
    // when Temporal is enabled.
    let _billing_jobs_handle = codewire_billing::deletion_jobs::spawn_billing_jobs_worker(
        pool.clone(),
        StripeHandle::from_env(),
        worker_email.clone(),
    );

    // Temporal billing worker (#38): runs OrgTeardownWorkflow on the
    // codewire-billing queue so org deletion can cancel Stripe
    // subscriptions cross-service. Skipped when CODEWIRE_TEMPORAL_DISABLED=1.
    if codewire_billing::deletion_jobs::temporal_disabled() {
        tracing::info!(
            "Temporal disabled (CODEWIRE_TEMPORAL_DISABLED=1); billing deletion jobs running on NVMe Postgres orchestration_jobs"
        );
    } else {
        match std::env::var("TEMPORAL_HOST_PORT") {
            Ok(host_port) if !host_port.is_empty() => {
                let namespace =
                    std::env::var("TEMPORAL_NAMESPACE").unwrap_or_else(|_| "default".to_string());
                codewire_billing::temporal::spawn_org_teardown_worker(
                    pool.clone(),
                    StripeHandle::from_env(),
                    worker_email,
                    host_port,
                    namespace,
                );
            }
            _ => {
                tracing::info!("TEMPORAL_HOST_PORT unset; org-teardown worker disabled");
            }
        }
    }

    let app = codewire_billing::connect::mount(
        codewire_billing::routes::api_builder().with_health_and_db(pool.clone()),
        state.clone(),
        auth.clone(),
    )
    // Connect conformance probe (doc 03 D8) — no-op unless
    // CONNECT_TESTING_SURFACE=1 (dev-stack/CI/kind only).
    .with_connect_testing_surface(auth.clone())
    .with_routes(codewire_billing::router(state))
    .into_router();

    let metrics_bind = metrics_addr(std::env::var(METRICS_ADDR_ENV).ok().as_deref())?;
    let metrics = codewire_server_core::metrics::router("codewire-billing");
    let served = tokio::try_join!(
        codewire_server_core::serve(app, cfg.bind_addr),
        codewire_server_core::serve(metrics, metrics_bind),
    )
    .map(|_| ());
    // Flush queued spans before the process exits.
    tracing_guard.shutdown().await;
    served
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The metrics port is open to every source, so it serves `/metrics` and
    /// nothing else: no Connect API, no health, no webhook (#4901).
    #[tokio::test]
    async fn the_metrics_port_serves_only_metrics() {
        // Every series billing exposes from startup, the card caps' and
        // forged-probe refusal counter included.
        codewire_server_core::rate_limit::expose_limits(&[
            &codewire_server_core::rate_limit::CARD_SETUP_ORGANIZATION,
            &codewire_server_core::rate_limit::CARD_SETUP_USER,
            &codewire_server_core::rate_limit::CARD_SETUP_ADDRESS,
        ]);
        codewire_billing::stripe_delivery_check::expose_metrics();
        codewire_billing::credit::expose_metrics();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let metrics = codewire_server_core::metrics::router("codewire-billing");
        let server = tokio::spawn(async move { axum::serve(listener, metrics).await.unwrap() });
        let client = reqwest::Client::new();
        for (method, path, expected) in [
            (reqwest::Method::GET, "/metrics", 200),
            (
                reqwest::Method::POST,
                "/codewire.console.v1.BillingService/BeginCardSetup",
                404,
            ),
            (reqwest::Method::POST, "/api/webhooks/stripe", 404),
            (reqwest::Method::GET, "/healthz", 404),
        ] {
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                client
                    .request(method, format!("http://{address}{path}"))
                    .send(),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(response.status().as_u16(), expected, "{path}");
            if path == "/metrics" {
                // No series names an organization, user, address, customer,
                // card or Stripe object: a refusal is labelled by its limit.
                let body = response.text().await.unwrap();
                assert!(body.contains("limit=\"card_setup_address\""), "{body}");
                assert!(
                    body.contains(
                        codewire_billing::stripe_delivery_check::FORGED_PROBE_REFUSALS_METRIC
                    ),
                    "{body}"
                );
                assert!(
                    body.contains(codewire_billing::credit::BILLED_SANDBOX_SECONDS_METRIC)
                        && body.contains("runtime_tier=\"gvisor\""),
                    "{body}"
                );
                assert!(
                    body.contains(codewire_billing::credit::USAGE_DRAWN_NANO_EUR_METRIC),
                    "{body}"
                );
                for line in body.lines().filter(|line| !line.starts_with('#')) {
                    let Some((_, labels)) = line.split_once('{') else {
                        continue;
                    };
                    let labels = labels.split_once('}').unwrap().0;
                    for label in labels.split(',').filter(|label| !label.is_empty()) {
                        let name = label.split_once('=').unwrap().0;
                        assert!(
                            ["limit", "runtime_tier", "service"].contains(&name),
                            "{name} in {line}"
                        );
                    }
                }
            }
        }
        server.abort();
    }

    #[test]
    fn metrics_listen_on_their_own_port_unless_set() {
        assert_eq!(metrics_addr(None).unwrap(), "0.0.0.0:8083".parse().unwrap());
        assert_eq!(
            metrics_addr(Some(" ")).unwrap(),
            "0.0.0.0:8083".parse().unwrap()
        );
        assert_eq!(
            metrics_addr(Some("127.0.0.1:9100")).unwrap(),
            "127.0.0.1:9100".parse().unwrap()
        );
        assert!(metrics_addr(Some("8083")).is_err());
    }

    #[test]
    fn billing_loops_default_to_rust_owned_set() {
        assert_eq!(
            billing_loops_from(None),
            vec![
                "env-usage-metering",
                "credit-metering",
                "cache-storage-metering",
                "stripe-delivery-check"
            ]
        );
    }

    #[test]
    fn billing_loops_empty_override_disables_loops() {
        assert!(billing_loops_from(Some("")).is_empty());
    }

    #[test]
    fn billing_loops_parse_trimmed_override() {
        assert_eq!(
            billing_loops_from(Some(" env-usage-metering, credit-metering ,, ")),
            vec!["env-usage-metering", "credit-metering"]
        );
    }
}
