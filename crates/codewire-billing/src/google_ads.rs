//! Server-side Google Ads Offline Click Conversions (`UploadClickConversions`).
//!
//! When a paying organization's owner arrived via a Google Ads click
//! (`gclid`, `gbraid`, or `wbraid`, captured first-party in `user_ad_clicks` at
//! sign-up) and a Stripe `invoice.paid` webhook settles a positive charge,
//! billing uploads the conversion server-side with zero third-party browser
//! scripts. Every upload is deduplicated by `stripe_invoice_id` both in
//! `google_ads_conversions` and via Google Ads' `orderId`, runs in a background
//! task, and never fails or delays the Stripe webhook.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use chrono::{DateTime, Utc};
use codewire_server_core::ad_click::{AdClick, AdClickKind};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use tokio::sync::Mutex;

const DEFAULT_API_ORIGIN: &str = "https://googleads.googleapis.com";
const DEFAULT_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_ADS_API_VERSION: &str = "v19";
const TOKEN_EXPIRY_MARGIN: Duration = Duration::from_secs(60);

const ENV_CUSTOMER_ID: &str = "CODEWIRE_GOOGLE_ADS_CUSTOMER_ID";
const ENV_CONVERSION_ACTION_ID: &str = "CODEWIRE_GOOGLE_ADS_CONVERSION_ACTION_ID";
const ENV_DEVELOPER_TOKEN: &str = "CODEWIRE_GOOGLE_ADS_DEVELOPER_TOKEN";
const ENV_CLIENT_ID: &str = "CODEWIRE_GOOGLE_ADS_CLIENT_ID";
const ENV_CLIENT_SECRET: &str = "CODEWIRE_GOOGLE_ADS_CLIENT_SECRET";
const ENV_REFRESH_TOKEN: &str = "CODEWIRE_GOOGLE_ADS_REFRESH_TOKEN";
const ENV_LOGIN_CUSTOMER_ID: &str = "CODEWIRE_GOOGLE_ADS_LOGIN_CUSTOMER_ID";

/// Validated Google Ads API configuration. Secret fields are redacted in
/// `Debug`.
#[derive(Clone)]
pub struct GoogleAdsConfig {
    pub customer_id: String,
    pub conversion_action_id: String,
    pub developer_token: String,
    pub client_id: String,
    pub client_secret: String,
    pub refresh_token: String,
    pub login_customer_id: Option<String>,
    pub api_origin: String,
    pub token_url: String,
}

impl fmt::Debug for GoogleAdsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleAdsConfig")
            .field("customer_id", &self.customer_id)
            .field("conversion_action_id", &self.conversion_action_id)
            .field("developer_token", &"[REDACTED]")
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("login_customer_id", &self.login_customer_id)
            .field("api_origin", &self.api_origin)
            .field("token_url", &self.token_url)
            .finish()
    }
}

struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

struct Inner {
    config: GoogleAdsConfig,
    http: reqwest::Client,
    token: Mutex<Option<CachedToken>>,
}

/// Shareable handle to the Google Ads Offline Conversions API client.
#[derive(Clone)]
pub struct GoogleAdsClient {
    inner: Arc<Inner>,
}

impl fmt::Debug for GoogleAdsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleAdsClient")
            .field("config", &self.inner.config)
            .finish()
    }
}

/// A settled paid Stripe invoice eligible for Google Ads conversion upload.
#[derive(Clone, Debug)]
pub(crate) struct PurchaseConversion {
    pub stripe_invoice_id: String,
    pub organization_id: String,
    pub amount_cents: i64,
    pub currency: String,
    pub at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct OAuthTokenResponse {
    access_token: String,
    #[serde(default = "default_expires_in")]
    expires_in: u64,
}

fn default_expires_in() -> u64 {
    3600
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct UploadClickConversionsRequest<'a> {
    conversions: [ClickConversionPayload<'a>; 1],
    partial_failure: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ClickConversionPayload<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    gclid: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    gbraid: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    wbraid: Option<&'a str>,
    conversion_action: String,
    conversion_date_time: String,
    conversion_value: f64,
    currency_code: String,
    order_id: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct UploadClickConversionsResponse {
    #[serde(default)]
    partial_failure_error: Option<PartialFailureError>,
}

#[derive(Deserialize)]
struct PartialFailureError {
    #[serde(default)]
    code: i32,
    #[serde(default)]
    message: String,
}

impl GoogleAdsClient {
    /// Builds a client from `CODEWIRE_GOOGLE_ADS_*` environment variables.
    /// Returns `Ok(None)` when none are set; refuses to start on partial
    /// configuration.
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        let config = parse_env_values(
            optional_env(ENV_CUSTOMER_ID)?,
            optional_env(ENV_CONVERSION_ACTION_ID)?,
            optional_env(ENV_DEVELOPER_TOKEN)?,
            optional_env(ENV_CLIENT_ID)?,
            optional_env(ENV_CLIENT_SECRET)?,
            optional_env(ENV_REFRESH_TOKEN)?,
            optional_env(ENV_LOGIN_CUSTOMER_ID)?,
        )?;
        config.map(Self::new).transpose()
    }

    /// Builds a client from an explicit [`GoogleAdsConfig`].
    pub fn new(config: GoogleAdsConfig) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .context("build Google Ads HTTP client")?;
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                http,
                token: Mutex::new(None),
            }),
        })
    }

    async fn access_token(&self) -> anyhow::Result<String> {
        let now = Instant::now();
        {
            let guard = self.inner.token.lock().await;
            if let Some(cached) = guard.as_ref()
                && cached.expires_at > now
            {
                return Ok(cached.access_token.clone());
            }
        }
        let cfg = &self.inner.config;
        let response = self
            .inner
            .http
            .post(&cfg.token_url)
            .form(&[
                ("grant_type", "refresh_token"),
                ("client_id", cfg.client_id.as_str()),
                ("client_secret", cfg.client_secret.as_str()),
                ("refresh_token", cfg.refresh_token.as_str()),
            ])
            .send()
            .await
            .context("request Google OAuth access token")?;
        let status = response.status();
        if !status.is_success() {
            bail!(
                "Google OAuth token endpoint returned HTTP {}",
                status.as_u16()
            );
        }
        let body: OAuthTokenResponse = response
            .json()
            .await
            .context("parse Google OAuth token response")?;
        if body.access_token.is_empty() {
            bail!("Google OAuth token response returned empty access_token");
        }
        let ttl = Duration::from_secs(body.expires_in).saturating_sub(TOKEN_EXPIRY_MARGIN);
        let mut guard = self.inner.token.lock().await;
        *guard = Some(CachedToken {
            access_token: body.access_token.clone(),
            expires_at: Instant::now() + ttl,
        });
        Ok(body.access_token)
    }

    /// Uploads a single click conversion to Google Ads
    /// `ConversionUploadService.UploadClickConversions`.
    pub(crate) async fn upload_click_conversion(
        &self,
        click: &AdClick,
        purchase: &PurchaseConversion,
    ) -> anyhow::Result<()> {
        let token = self.access_token().await?;
        let cfg = &self.inner.config;
        let url = format!(
            "{}/{GOOGLE_ADS_API_VERSION}/customers/{}:uploadClickConversions",
            cfg.api_origin.trim_end_matches('/'),
            cfg.customer_id
        );
        let payload = UploadClickConversionsRequest {
            conversions: [ClickConversionPayload {
                gclid: (click.kind == AdClickKind::Gclid).then_some(click.id.as_str()),
                gbraid: (click.kind == AdClickKind::Gbraid).then_some(click.id.as_str()),
                wbraid: (click.kind == AdClickKind::Wbraid).then_some(click.id.as_str()),
                conversion_action: format!(
                    "customers/{}/conversionActions/{}",
                    cfg.customer_id, cfg.conversion_action_id
                ),
                conversion_date_time: format_google_ads_datetime(purchase.at),
                conversion_value: (purchase.amount_cents as f64) / 100.0,
                currency_code: purchase.currency.trim().to_ascii_uppercase(),
                order_id: &purchase.stripe_invoice_id,
            }],
            partial_failure: true,
        };

        let mut request = self
            .inner
            .http
            .post(&url)
            .bearer_auth(token)
            .header("developer-token", &cfg.developer_token)
            .json(&payload);
        if let Some(login_id) = cfg.login_customer_id.as_deref() {
            request = request.header("login-customer-id", login_id);
        }

        let response = request
            .send()
            .await
            .context("send Google Ads UploadClickConversions request")?;
        let status = response.status();
        let text = response
            .text()
            .await
            .context("read Google Ads UploadClickConversions response")?;
        if !status.is_success() {
            let summary: String = text.chars().take(240).collect();
            bail!(
                "Google Ads UploadClickConversions returned HTTP {}: {}",
                status.as_u16(),
                summary
            );
        }
        let parsed: UploadClickConversionsResponse = serde_json::from_str(&text)
            .context("parse Google Ads UploadClickConversions response")?;
        if let Some(err) = parsed.partial_failure_error {
            bail!(
                "Google Ads UploadClickConversions partial failure (code {}): {}",
                err.code,
                err.message
            );
        }
        Ok(())
    }
}

/// Spawns a background upload for a paid Stripe invoice when Google Ads is
/// configured. Never blocks or fails the caller.
pub(crate) fn notify(
    pool: &PgPool,
    client: Option<&GoogleAdsClient>,
    purchase: PurchaseConversion,
) {
    let Some(client) = client else {
        return;
    };
    if purchase.amount_cents <= 0
        || purchase.stripe_invoice_id.is_empty()
        || purchase.organization_id.is_empty()
    {
        return;
    }
    let pool = pool.clone();
    let client = client.clone();
    tokio::spawn(async move {
        if let Err(error) = record_and_upload(&pool, &client, &purchase).await {
            tracing::warn!(
                %error,
                invoice_id = %purchase.stripe_invoice_id,
                organization_id = %purchase.organization_id,
                "Google Ads purchase conversion upload failed"
            );
        }
    });
}

async fn record_and_upload(
    pool: &PgPool,
    client: &GoogleAdsClient,
    purchase: &PurchaseConversion,
) -> anyhow::Result<()> {
    let click_row: Option<(String, String)> = sqlx::query_as(
        r#"SELECT c.click_kind, c.click_id
           FROM org_members m
           JOIN user_ad_clicks c ON c.user_id = m.user_id
           WHERE m.org_id = $1 AND m.role = 'owner'
           ORDER BY m.created_at ASC
           LIMIT 1"#,
    )
    .bind(&purchase.organization_id)
    .fetch_optional(pool)
    .await
    .context("look up organization owner ad click")?;

    let Some((kind_raw, click_id)) = click_row else {
        return Ok(());
    };
    let Some(kind) = AdClickKind::parse(&kind_raw) else {
        return Ok(());
    };
    let click = AdClick { kind, id: click_id };

    // Claim this invoice once so Stripe webhook redeliveries never double-send.
    let claimed: Option<String> = sqlx::query_scalar(
        r#"INSERT INTO google_ads_conversions
               (stripe_invoice_id, organization_id, click_kind, click_id, amount_cents, currency, status)
           VALUES ($1, $2, $3, $4, $5, $6, 'pending')
           ON CONFLICT (stripe_invoice_id) DO NOTHING
           RETURNING stripe_invoice_id"#,
    )
    .bind(&purchase.stripe_invoice_id)
    .bind(&purchase.organization_id)
    .bind(click.kind.as_str())
    .bind(&click.id)
    .bind(purchase.amount_cents)
    .bind(purchase.currency.trim().to_ascii_uppercase())
    .fetch_optional(pool)
    .await
    .context("claim google_ads_conversions row")?;

    if claimed.is_none() {
        return Ok(());
    }

    match client.upload_click_conversion(&click, purchase).await {
        Ok(()) => {
            sqlx::query(
                r#"UPDATE google_ads_conversions
                   SET status = 'sent',
                       attempts = attempts + 1,
                       last_error = NULL,
                       sent_at = NOW(),
                       updated_at = NOW()
                   WHERE stripe_invoice_id = $1"#,
            )
            .bind(&purchase.stripe_invoice_id)
            .execute(pool)
            .await
            .context("mark google_ads_conversions row sent")?;
            Ok(())
        }
        Err(error) => {
            let message: String = error.to_string().chars().take(500).collect();
            let _ = sqlx::query(
                r#"UPDATE google_ads_conversions
                   SET status = 'failed',
                       attempts = attempts + 1,
                       last_error = $2,
                       updated_at = NOW()
                   WHERE stripe_invoice_id = $1"#,
            )
            .bind(&purchase.stripe_invoice_id)
            .bind(&message)
            .execute(pool)
            .await;
            Err(error)
        }
    }
}

fn format_google_ads_datetime(at: DateTime<Utc>) -> String {
    at.format("%Y-%m-%d %H:%M:%S+00:00").to_string()
}

fn optional_env(name: &str) -> anyhow::Result<Option<String>> {
    match std::env::var(name) {
        Ok(value) if value.trim().is_empty() => Ok(None),
        Ok(value) => Ok(Some(value.trim().to_owned())),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => bail!("{name} must be valid UTF-8"),
    }
}

fn normalize_digits(name: &str, raw: &str, max_len: usize) -> anyhow::Result<String> {
    let digits: String = raw.chars().filter(|&c| c != '-').collect();
    if digits.is_empty() || digits.len() > max_len || !digits.chars().all(|c| c.is_ascii_digit()) {
        bail!("{name} must contain only digits (optional dashes)");
    }
    Ok(digits)
}

fn parse_env_values(
    customer_id: Option<String>,
    conversion_action_id: Option<String>,
    developer_token: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    refresh_token: Option<String>,
    login_customer_id: Option<String>,
) -> anyhow::Result<Option<GoogleAdsConfig>> {
    let required = [
        (ENV_CUSTOMER_ID, customer_id.is_some()),
        (ENV_CONVERSION_ACTION_ID, conversion_action_id.is_some()),
        (ENV_DEVELOPER_TOKEN, developer_token.is_some()),
        (ENV_CLIENT_ID, client_id.is_some()),
        (ENV_CLIENT_SECRET, client_secret.is_some()),
        (ENV_REFRESH_TOKEN, refresh_token.is_some()),
    ];
    let present = required.iter().filter(|(_, set)| *set).count();
    if present == 0 && login_customer_id.is_none() {
        return Ok(None);
    }
    let (
        Some(customer_id),
        Some(conversion_action_id),
        Some(developer_token),
        Some(client_id),
        Some(client_secret),
        Some(refresh_token),
    ) = (
        customer_id,
        conversion_action_id,
        developer_token,
        client_id,
        client_secret,
        refresh_token,
    )
    else {
        let missing: Vec<&str> = required
            .iter()
            .filter(|(_, set)| !*set)
            .map(|(name, _)| *name)
            .collect();
        bail!(
            "partial Google Ads configuration; missing: {}",
            missing.join(", ")
        );
    };
    let customer_id = normalize_digits(ENV_CUSTOMER_ID, &customer_id, 20)?;
    let conversion_action_id =
        normalize_digits(ENV_CONVERSION_ACTION_ID, &conversion_action_id, 32)?;
    let login_customer_id = login_customer_id
        .as_deref()
        .map(|value| normalize_digits(ENV_LOGIN_CUSTOMER_ID, value, 20))
        .transpose()?;

    Ok(Some(GoogleAdsConfig {
        customer_id,
        conversion_action_id,
        developer_token,
        client_id,
        client_secret,
        refresh_token,
        login_customer_id,
        api_origin: DEFAULT_API_ORIGIN.to_owned(),
        token_url: DEFAULT_TOKEN_URL.to_owned(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, extract::State, http::HeaderMap, routing::post};
    use std::sync::Mutex as StdMutex;

    #[test]
    fn all_or_nothing_env_validation() {
        assert!(
            parse_env_values(None, None, None, None, None, None, None)
                .unwrap()
                .is_none()
        );
        assert!(
            parse_env_values(
                Some("123-456-7890".into()),
                None,
                None,
                None,
                None,
                None,
                None
            )
            .is_err()
        );
        let cfg = parse_env_values(
            Some("123-456-7890".into()),
            Some("987654321".into()),
            Some("dev-tok".into()),
            Some("client-id".into()),
            Some("client-sec".into()),
            Some("refresh-tok".into()),
            Some("111-222-3333".into()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.customer_id, "1234567890");
        assert_eq!(cfg.conversion_action_id, "987654321");
        assert_eq!(cfg.login_customer_id.as_deref(), Some("1112223333"));
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("dev-tok"));
        assert!(!debug.contains("client-sec"));
        assert!(!debug.contains("refresh-tok"));
    }

    #[tokio::test]
    async fn uploads_click_conversion_and_caches_oauth_token() {
        #[derive(Default)]
        struct Capture {
            token_calls: usize,
            uploads: Vec<(String, Option<String>, serde_json::Value)>,
        }
        let capture = Arc::new(StdMutex::new(Capture::default()));
        let app = Router::new()
            .route(
                "/token",
                post(|State(cap): State<Arc<StdMutex<Capture>>>| async move {
                    cap.lock().unwrap().token_calls += 1;
                    Json(serde_json::json!({
                        "access_token": "ya29.test-token",
                        "expires_in": 3600
                    }))
                }),
            )
            .route(
                "/v19/customers/1234567890:uploadClickConversions",
                post(
                    |State(cap): State<Arc<StdMutex<Capture>>>,
                     headers: HeaderMap,
                     body: String| async move {
                        let body: serde_json::Value =
                            serde_json::from_str(&body).expect("valid json payload");
                        let dev = headers
                            .get("developer-token")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default()
                            .to_owned();
                        let login = headers
                            .get("login-customer-id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        cap.lock().unwrap().uploads.push((dev, login, body));
                        Json(serde_json::json!({ "results": [{}] }))
                    },
                ),
            )
            .with_state(capture.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = GoogleAdsClient::new(GoogleAdsConfig {
            customer_id: "1234567890".into(),
            conversion_action_id: "555666".into(),
            developer_token: "secret-dev-token".into(),
            client_id: "cid".into(),
            client_secret: "csec".into(),
            refresh_token: "rtok".into(),
            login_customer_id: Some("999000".into()),
            api_origin: origin.clone(),
            token_url: format!("{origin}/token"),
        })
        .unwrap();

        let purchase = PurchaseConversion {
            stripe_invoice_id: "in_test_001".into(),
            organization_id: "org_1".into(),
            amount_cents: 2550,
            currency: "eur".into(),
            at: DateTime::parse_from_rfc3339("2026-12-10T16:35:27Z")
                .unwrap()
                .with_timezone(&Utc),
        };
        let click = AdClick {
            kind: AdClickKind::Gclid,
            id: "CjwKCAiA_test".into(),
        };
        client
            .upload_click_conversion(&click, &purchase)
            .await
            .unwrap();
        client
            .upload_click_conversion(
                &AdClick {
                    kind: AdClickKind::Gbraid,
                    id: "0AAAAAD_test".into(),
                },
                &purchase,
            )
            .await
            .unwrap();

        let guard = capture.lock().unwrap();
        assert_eq!(guard.token_calls, 1, "access token should be cached");
        assert_eq!(guard.uploads.len(), 2);
        assert_eq!(guard.uploads[0].0, "secret-dev-token");
        assert_eq!(guard.uploads[0].1.as_deref(), Some("999000"));
        let first = &guard.uploads[0].2["conversions"][0];
        assert_eq!(first["gclid"], "CjwKCAiA_test");
        assert!(first.get("gbraid").is_none());
        assert_eq!(
            first["conversionAction"],
            "customers/1234567890/conversionActions/555666"
        );
        assert_eq!(first["conversionDateTime"], "2026-12-10 16:35:27+00:00");
        assert_eq!(first["conversionValue"], 25.5);
        assert_eq!(first["currencyCode"], "EUR");
        assert_eq!(first["orderId"], "in_test_001");
        let second = &guard.uploads[1].2["conversions"][0];
        assert_eq!(second["gbraid"], "0AAAAAD_test");
        assert!(second.get("gclid").is_none());

        server.abort();
    }

    #[tokio::test]
    async fn surfaces_partial_failure_errors() {
        let app = Router::new()
            .route(
                "/token",
                post(|| async {
                    Json(serde_json::json!({ "access_token": "tok", "expires_in": 3600 }))
                }),
            )
            .route(
                "/v19/customers/1234567890:uploadClickConversions",
                post(|| async {
                    Json(serde_json::json!({
                        "partialFailureError": { "code": 3, "message": "EXPIRED_EVENT" }
                    }))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let client = GoogleAdsClient::new(GoogleAdsConfig {
            customer_id: "1234567890".into(),
            conversion_action_id: "555666".into(),
            developer_token: "tok".into(),
            client_id: "cid".into(),
            client_secret: "csec".into(),
            refresh_token: "rtok".into(),
            login_customer_id: None,
            api_origin: origin.clone(),
            token_url: format!("{origin}/token"),
        })
        .unwrap();

        let err = client
            .upload_click_conversion(
                &AdClick {
                    kind: AdClickKind::Wbraid,
                    id: "ClMKCAiA_test".into(),
                },
                &PurchaseConversion {
                    stripe_invoice_id: "in_test_002".into(),
                    organization_id: "org_1".into(),
                    amount_cents: 1000,
                    currency: "eur".into(),
                    at: Utc::now(),
                },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("EXPIRED_EVENT"), "{err}");
        server.abort();
    }
}
