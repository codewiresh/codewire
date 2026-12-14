//! Server-side Umami revenue attribution for settled Stripe invoices.
//!
//! When `CODEWIRE_ANALYTICS_ORIGIN` and `CODEWIRE_ANALYTICS_WEBSITE_ID` are
//! configured and a Stripe `invoice.paid` webhook settles a positive charge,
//! billing posts a single `stripe-invoice-paid` event to Umami's `/api/send`
//! collect endpoint with `data.revenue` (major currency units) and
//! `data.currency` (uppercase ISO-4217). Umami v3 records that payload in its
//! `revenue` table and associates it with the organization owner's immutable
//! account identifier (`id`, matching the `umami.identify(userId)` value sent
//! on signed-in dashboard pages). Never blocks or fails the Stripe webhook.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use serde::Serialize;
use sqlx::PgPool;
use url::Url;

const ENV_ANALYTICS_ORIGIN: &str = "CODEWIRE_ANALYTICS_ORIGIN";
const ENV_ANALYTICS_WEBSITE_ID: &str = "CODEWIRE_ANALYTICS_WEBSITE_ID";
const EVENT_NAME: &str = "stripe-invoice-paid";
const BILLING_ROUTE: &str = "/:slug/billing/";
const PAGE_TITLE: &str = "Codewire";
// Non-bot, non-default User-Agent so Cloudflare Browser Integrity Check and
// Umami's `isbot` filter both accept server-side revenue events.
const USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) CodewireBilling/1.0";

/// Validated Umami revenue collection configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UmamiConfig {
    pub origin: String,
    pub website_id: String,
    pub hostname: String,
}

struct Inner {
    config: UmamiConfig,
    http: reqwest::Client,
}

/// Shareable handle to the Umami `/api/send` revenue client.
#[derive(Clone)]
pub struct UmamiClient {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for UmamiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UmamiClient")
            .field("config", &self.inner.config)
            .finish()
    }
}

/// A settled paid Stripe invoice eligible for Umami revenue attribution.
#[derive(Clone, Debug)]
pub(crate) struct RevenueEvent {
    pub stripe_invoice_id: String,
    pub organization_id: String,
    pub amount_cents: i64,
    pub currency: String,
    pub kind: String,
}

#[derive(Serialize)]
struct CollectRequest<'a> {
    #[serde(rename = "type")]
    event_type: &'static str,
    payload: CollectPayload<'a>,
}

#[derive(Serialize)]
struct CollectPayload<'a> {
    website: &'a str,
    hostname: &'a str,
    url: &'static str,
    title: &'static str,
    name: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<&'a str>,
    data: RevenueData<'a>,
}

#[derive(Serialize)]
struct RevenueData<'a> {
    revenue: f64,
    currency: String,
    kind: &'a str,
}

impl UmamiClient {
    /// Builds a client from `CODEWIRE_ANALYTICS_ORIGIN` and
    /// `CODEWIRE_ANALYTICS_WEBSITE_ID`. Returns `Ok(None)` when neither is set;
    /// refuses to start on partial or invalid configuration.
    pub fn from_env(frontend_origin: &str) -> anyhow::Result<Option<Self>> {
        let config = parse_env_values(
            optional_env(ENV_ANALYTICS_ORIGIN)?,
            optional_env(ENV_ANALYTICS_WEBSITE_ID)?,
            frontend_origin,
        )?;
        config.map(Self::new).transpose()
    }

    /// Builds a client from an explicit [`UmamiConfig`].
    pub fn new(config: UmamiConfig) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(USER_AGENT)
            .build()
            .context("build Umami HTTP client")?;
        Ok(Self {
            inner: Arc::new(Inner { config, http }),
        })
    }

    /// Sends one revenue event to `{origin}/api/send`.
    pub(crate) async fn send_revenue(
        &self,
        owner_user_id: Option<&str>,
        event: &RevenueEvent,
    ) -> anyhow::Result<()> {
        let cfg = &self.inner.config;
        let endpoint = format!("{}/api/send", cfg.origin.trim_end_matches('/'));
        let revenue = ((event.amount_cents as f64) / 100.0 * 100.0).round() / 100.0;
        let currency = event.currency.trim().to_ascii_uppercase();
        if currency.is_empty() {
            bail!("revenue currency must not be empty");
        }
        let body = CollectRequest {
            event_type: "event",
            payload: CollectPayload {
                website: &cfg.website_id,
                hostname: &cfg.hostname,
                url: BILLING_ROUTE,
                title: PAGE_TITLE,
                name: EVENT_NAME,
                id: owner_user_id.filter(|id| !id.is_empty()),
                data: RevenueData {
                    revenue,
                    currency,
                    kind: &event.kind,
                },
            },
        };

        let response = self
            .inner
            .http
            .post(&endpoint)
            .json(&body)
            .send()
            .await
            .context("send Umami revenue event")?;
        let status = response.status();
        if !status.is_success() {
            bail!("Umami /api/send returned HTTP {}", status.as_u16());
        }
        Ok(())
    }
}

/// Spawns a background revenue event for a paid Stripe invoice when Umami is
/// configured. Never blocks or fails the caller.
pub(crate) fn notify(pool: &PgPool, client: Option<&UmamiClient>, event: RevenueEvent) {
    let Some(client) = client else {
        return;
    };
    if event.amount_cents <= 0
        || event.stripe_invoice_id.is_empty()
        || event.organization_id.is_empty()
    {
        return;
    }
    let pool = pool.clone();
    let client = client.clone();
    tokio::spawn(async move {
        if let Err(error) = lookup_and_send(&pool, &client, &event).await {
            tracing::warn!(
                %error,
                invoice_id = %event.stripe_invoice_id,
                organization_id = %event.organization_id,
                "Umami revenue attribution send failed"
            );
        }
    });
}

async fn lookup_and_send(
    pool: &PgPool,
    client: &UmamiClient,
    event: &RevenueEvent,
) -> anyhow::Result<()> {
    let owner_user_id: Option<String> = sqlx::query_scalar(
        r#"SELECT user_id
           FROM org_members
           WHERE org_id = $1 AND role = 'owner'
           ORDER BY created_at ASC
           LIMIT 1"#,
    )
    .bind(&event.organization_id)
    .fetch_optional(pool)
    .await
    .context("look up organization owner for Umami revenue")?;

    client.send_revenue(owner_user_id.as_deref(), event).await
}

/// Classifies a paid Stripe invoice for Umami revenue metadata.
pub(crate) fn invoice_revenue_kind(
    metadata: Option<&std::collections::HashMap<String, String>>,
    has_subscription: bool,
) -> String {
    if let Some(kind) = metadata
        .and_then(|m| m.get("kind"))
        .map(|s| s.trim())
        .filter(|s| matches!(*s, "credit_top_up" | "credit_checkout"))
    {
        return kind.to_owned();
    }
    if has_subscription {
        "plan_subscription".to_owned()
    } else {
        "invoice".to_owned()
    }
}

fn optional_env(name: &str) -> anyhow::Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) => {
            let trimmed = value.trim().to_owned();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed))
            }
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => bail!("{name} must be valid UTF-8"),
    }
}

fn parse_env_values(
    origin: Option<String>,
    website_id: Option<String>,
    frontend_origin: &str,
) -> anyhow::Result<Option<UmamiConfig>> {
    let (origin, website_id) = match (origin, website_id) {
        (Some(origin), Some(website_id)) => (origin, website_id),
        (None, None) => return Ok(None),
        _ => bail!(
            "{ENV_ANALYTICS_ORIGIN} and {ENV_ANALYTICS_WEBSITE_ID} must be set together or not at all"
        ),
    };

    let parsed_origin = Url::parse(&origin)
        .with_context(|| format!("{ENV_ANALYTICS_ORIGIN} must be a valid URL"))?;
    let is_https = parsed_origin.scheme() == "https";
    let is_loopback_http = parsed_origin.scheme() == "http"
        && matches!(parsed_origin.host_str(), Some("127.0.0.1" | "localhost"));
    if (!is_https && !is_loopback_http)
        || parsed_origin.path() != "/"
        || parsed_origin.query().is_some()
        || parsed_origin.fragment().is_some()
        || !parsed_origin.username().is_empty()
        || parsed_origin.password().is_some()
    {
        bail!("{ENV_ANALYTICS_ORIGIN} must be an https:// origin with no path, query, or fragment");
    }

    if uuid::Uuid::parse_str(&website_id).is_err() {
        bail!("{ENV_ANALYTICS_WEBSITE_ID} must be a valid UUID");
    }

    let frontend = Url::parse(frontend_origin)
        .context("FRONTEND_URL must be a valid URL for Umami revenue attribution")?;
    let hostname = frontend
        .host_str()
        .filter(|h| !h.is_empty())
        .context("FRONTEND_URL has no host for Umami revenue attribution")?
        .to_owned();

    Ok(Some(UmamiConfig {
        origin: origin.trim_end_matches('/').to_owned(),
        website_id,
        hostname,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
    use serde_json::Value;
    use std::sync::Mutex;

    #[test]
    fn unset_env_disables_umami() {
        assert_eq!(
            parse_env_values(None, None, "https://codewire.sh").unwrap(),
            None
        );
    }

    #[test]
    fn partial_env_fails_closed() {
        let err = parse_env_values(
            Some("https://umami.codewire.sh".into()),
            None,
            "https://codewire.sh",
        )
        .unwrap_err();
        assert!(err.to_string().contains("set together"));
    }

    #[test]
    fn rejects_non_https_and_invalid_uuid() {
        assert!(
            parse_env_values(
                Some("http://umami.codewire.sh".into()),
                Some("044a637c-dad7-4d02-a92e-ebb3993d964e".into()),
                "https://codewire.sh",
            )
            .is_err()
        );
        assert!(
            parse_env_values(
                Some("https://umami.codewire.sh".into()),
                Some("not-a-uuid".into()),
                "https://codewire.sh",
            )
            .is_err()
        );
    }

    #[test]
    fn parses_valid_config_and_hostname() {
        let cfg = parse_env_values(
            Some("https://umami.codewire.sh".into()),
            Some("044a637c-dad7-4d02-a92e-ebb3993d964e".into()),
            "https://codewire.sh",
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.origin, "https://umami.codewire.sh");
        assert_eq!(cfg.website_id, "044a637c-dad7-4d02-a92e-ebb3993d964e");
        assert_eq!(cfg.hostname, "codewire.sh");
    }

    #[tokio::test]
    async fn send_revenue_posts_expected_umami_v3_payload() {
        #[derive(Default)]
        struct Capture {
            ua: Option<String>,
            body: Option<Value>,
        }
        let capture = Arc::new(Mutex::new(Capture::default()));
        let app =
            Router::new()
                .route(
                    "/api/send",
                    post(
                        |State(cap): State<Arc<Mutex<Capture>>>,
                         headers: HeaderMap,
                         body: String| async move {
                            let body: Value =
                                serde_json::from_str(&body).expect("valid json payload");
                            let mut guard = cap.lock().unwrap();
                            guard.ua = headers
                                .get(axum::http::header::USER_AGENT)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            guard.body = Some(body);
                            Json(serde_json::json!({"ok": true}))
                        },
                    ),
                )
                .with_state(capture.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let cfg = parse_env_values(
            Some(format!("http://127.0.0.1:{}", addr.port())),
            Some("044a637c-dad7-4d02-a92e-ebb3993d964e".into()),
            "https://codewire.sh",
        )
        .unwrap()
        .unwrap();
        let client = UmamiClient::new(cfg).unwrap();
        client
            .send_revenue(
                Some("user-123"),
                &RevenueEvent {
                    stripe_invoice_id: "in_test_1".into(),
                    organization_id: "org-1".into(),
                    amount_cents: 4995,
                    currency: "usd".into(),
                    kind: "plan_subscription".into(),
                },
            )
            .await
            .unwrap();

        server.abort();
        let guard = capture.lock().unwrap();
        assert_eq!(guard.ua.as_deref(), Some(USER_AGENT));
        let body = guard.body.as_ref().expect("captured body");
        assert_eq!(body["type"], "event");
        assert_eq!(
            body["payload"]["website"],
            "044a637c-dad7-4d02-a92e-ebb3993d964e"
        );
        assert_eq!(body["payload"]["hostname"], "codewire.sh");
        assert_eq!(body["payload"]["url"], "/:slug/billing/");
        assert_eq!(body["payload"]["name"], "stripe-invoice-paid");
        assert_eq!(body["payload"]["id"], "user-123");
        assert_eq!(body["payload"]["data"]["revenue"], 49.95);
        assert_eq!(body["payload"]["data"]["currency"], "USD");
        assert_eq!(body["payload"]["data"]["kind"], "plan_subscription");
    }
}
