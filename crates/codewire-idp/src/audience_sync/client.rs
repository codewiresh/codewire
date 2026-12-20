//! HTTP client and wire contract for the Liminal CMS audience sync API.
//!
//! Contract:
//! - `PUT /api/v1/newsletters/{public_id}/subscribers/sync`
//! - `DELETE /api/v1/newsletters/{public_id}/subscribers/sync`
//! - `GET /api/v1/newsletters/{public_id}/unsubscribes?since=<rfc3339>&cursor=<token>`
//!
//! Authenticated with `Authorization: Bearer <LIMINAL_API_KEY>` (or
//! `<LIMINAL_SYNC_API_KEY>` override), reusing the existing Liminal site/blog
//! API key (`lim_sk_…`) or a newsletter key.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::header;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

pub const ORIGIN_ENV: &str = "LIMINAL_ORIGIN";
pub const SYNC_ORIGIN_ENV: &str = "LIMINAL_SYNC_ORIGIN";
pub const API_KEY_ENV: &str = "LIMINAL_API_KEY";
pub const SYNC_API_KEY_ENV: &str = "LIMINAL_SYNC_API_KEY";
pub const NEWSLETTER_ID_ENV: &str = "LIMINAL_NEWSLETTER_ID";
pub const RECONCILE_INTERVAL_ENV: &str = "LIMINAL_SYNC_RECONCILE_INTERVAL_SECS";

pub const DEFAULT_RECONCILE_INTERVAL: Duration = Duration::from_secs(86_400);
pub const MAX_BATCH_SIZE: usize = 500;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Error)]
pub enum AudienceSyncError {
    #[error("audience sync configuration invalid: {0}")]
    Config(String),
    #[error("liminal sync request failed: {0}")]
    Transport(String),
    #[error("liminal sync rejected request with HTTP {status}: {detail}")]
    HttpStatus { status: u16, detail: String },
    #[error("liminal sync returned invalid JSON: {0}")]
    Decode(String),
    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),
}

impl AudienceSyncError {
    pub fn safe_reason(&self) -> String {
        let raw = match self {
            Self::Config(msg) => format!("config:{msg}"),
            Self::Transport(msg) => format!("transport:{msg}"),
            Self::HttpStatus { status, .. } => format!("http:{status}"),
            Self::Decode(msg) => format!("decode:{msg}"),
            Self::Database(_) => "database".to_owned(),
        };
        raw.chars()
            .filter(|c| !c.is_control())
            .take(240)
            .collect::<String>()
    }
}

#[derive(Clone)]
pub struct AudienceSyncConfig {
    pub origin: String,
    api_key: Zeroizing<String>,
    pub newsletter_id: String,
    pub reconcile_interval: Duration,
}

impl fmt::Debug for AudienceSyncConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AudienceSyncConfig")
            .field("origin", &self.origin)
            .field("api_key", &"[redacted]")
            .field("newsletter_id", &self.newsletter_id)
            .field("reconcile_interval", &self.reconcile_interval)
            .finish()
    }
}

impl AudienceSyncConfig {
    pub fn new(
        origin: impl Into<String>,
        api_key: impl Into<String>,
        newsletter_id: impl Into<String>,
        reconcile_interval: Duration,
    ) -> Result<Self, AudienceSyncError> {
        let origin = validate_origin(&origin.into())?;
        let api_key = validate_api_key(api_key.into())?;
        let newsletter_id = validate_newsletter_id(&newsletter_id.into())?;
        if reconcile_interval.is_zero() {
            return Err(AudienceSyncError::Config(format!(
                "{RECONCILE_INTERVAL_ENV} must be greater than 0"
            )));
        }
        Ok(Self {
            origin,
            api_key,
            newsletter_id,
            reconcile_interval,
        })
    }

    pub fn from_env() -> Result<Option<Self>, AudienceSyncError> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    pub(crate) fn from_lookup<F>(lookup: F) -> Result<Option<Self>, AudienceSyncError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let sync_origin = lookup(SYNC_ORIGIN_ENV).filter(|v| !v.trim().is_empty());
        let sync_api_key = lookup(SYNC_API_KEY_ENV).filter(|v| !v.trim().is_empty());
        let origin = sync_origin
            .clone()
            .or_else(|| lookup(ORIGIN_ENV).filter(|v| !v.trim().is_empty()));
        let api_key = sync_api_key
            .clone()
            .or_else(|| lookup(API_KEY_ENV).filter(|v| !v.trim().is_empty()));
        let newsletter_id = lookup(NEWSLETTER_ID_ENV).filter(|v| !v.trim().is_empty());
        let reconcile_raw = lookup(RECONCILE_INTERVAL_ENV).filter(|v| !v.trim().is_empty());

        if newsletter_id.is_none() && sync_origin.is_none() && sync_api_key.is_none() {
            return Ok(None);
        }

        match (origin, api_key, newsletter_id) {
            (Some(origin), Some(api_key), Some(newsletter_id)) => {
                let reconcile_interval = match reconcile_raw {
                    Some(raw) => {
                        let secs: u64 = raw.trim().parse().map_err(|_| {
                            AudienceSyncError::Config(format!(
                                "{RECONCILE_INTERVAL_ENV} must be a positive integer number of seconds"
                            ))
                        })?;
                        Duration::from_secs(secs)
                    }
                    None => DEFAULT_RECONCILE_INTERVAL,
                };
                Ok(Some(Self::new(
                    origin,
                    api_key,
                    newsletter_id,
                    reconcile_interval,
                )?))
            }
            _ => Err(AudienceSyncError::Config(format!(
                "{ORIGIN_ENV} (or {SYNC_ORIGIN_ENV}), {API_KEY_ENV} (or {SYNC_API_KEY_ENV}), and {NEWSLETTER_ID_ENV} must all be set together when audience sync is enabled"
            ))),
        }
    }

    fn bearer_header(&self) -> Result<header::HeaderValue, AudienceSyncError> {
        header::HeaderValue::from_str(&format!("Bearer {}", self.api_key.as_str())).map_err(|_| {
            AudienceSyncError::Config(format!("{API_KEY_ENV} contains invalid header bytes"))
        })
    }
}

fn validate_origin(raw: &str) -> Result<String, AudienceSyncError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = Url::parse(trimmed)
        .map_err(|_| AudienceSyncError::Config(format!("{ORIGIN_ENV} must be a valid URL")))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| AudienceSyncError::Config(format!("{ORIGIN_ENV} must include a host")))?;
    let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
        return Err(AudienceSyncError::Config(format!(
            "{ORIGIN_ENV} must use https (http is allowed only for loopback)"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(AudienceSyncError::Config(format!(
            "{ORIGIN_ENV} must not include credentials"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(AudienceSyncError::Config(format!(
            "{ORIGIN_ENV} must not include a query or fragment"
        )));
    }
    Ok(trimmed.to_owned())
}

fn validate_api_key(raw: String) -> Result<Zeroizing<String>, AudienceSyncError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(AudienceSyncError::Config(format!(
            "{API_KEY_ENV} must be a single non-empty token"
        )));
    }
    Ok(Zeroizing::new(trimmed.to_owned()))
}

fn validate_newsletter_id(raw: &str) -> Result<String, AudienceSyncError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(AudienceSyncError::Config(format!(
            "{NEWSLETTER_ID_ENV} must contain only ASCII letters, digits, '-' or '_'"
        )));
    }
    Ok(trimmed.to_owned())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncSubscriber {
    pub email: String,
    pub external_id: String,
    pub confirmed_at: DateTime<Utc>,
    pub consent_version: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct SyncUpsertResult {
    #[serde(default)]
    pub upserted: u64,
    #[serde(default)]
    pub skipped_unsubscribed: u64,
    #[serde(default)]
    pub skipped_suppressed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsubscribeReason {
    Unsubscribe,
    Bounce,
    Complaint,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct UnsubscribeEvent {
    pub email: String,
    pub reason: UnsubscribeReason,
    pub occurred_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct UnsubscribePage {
    #[serde(default, alias = "data", alias = "items", alias = "unsubscribes")]
    pub events: Vec<UnsubscribeEvent>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

#[derive(Serialize)]
struct UpsertRequest<'a> {
    subscribers: &'a [SyncSubscriber],
}

#[derive(Serialize)]
struct RemoveRequest<'a> {
    emails: &'a [String],
}

#[async_trait]
pub trait LiminalSyncClient: Send + Sync {
    async fn upsert_subscribers(
        &self,
        subscribers: &[SyncSubscriber],
    ) -> Result<SyncUpsertResult, AudienceSyncError>;

    async fn remove_subscribers(&self, emails: &[String]) -> Result<(), AudienceSyncError>;

    async fn fetch_unsubscribes(
        &self,
        since: Option<DateTime<Utc>>,
        cursor: Option<&str>,
    ) -> Result<UnsubscribePage, AudienceSyncError>;
}

pub struct HttpLiminalSyncClient {
    http: reqwest::Client,
    config: AudienceSyncConfig,
}

impl HttpLiminalSyncClient {
    pub fn new(config: AudienceSyncConfig) -> Result<Self, AudienceSyncError> {
        let http = reqwest::Client::builder()
            // Never follow redirects that could forward the sync API key elsewhere.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(HTTP_TIMEOUT)
            .build()
            .map_err(|error| AudienceSyncError::Transport(error.to_string()))?;
        Ok(Self { http, config })
    }

    fn subscribers_sync_url(&self) -> String {
        format!(
            "{}/api/v1/newsletters/{}/subscribers/sync",
            self.config.origin, self.config.newsletter_id
        )
    }

    fn unsubscribes_url(
        &self,
        since: Option<DateTime<Utc>>,
        cursor: Option<&str>,
    ) -> Result<Url, AudienceSyncError> {
        let base = format!(
            "{}/api/v1/newsletters/{}/unsubscribes",
            self.config.origin, self.config.newsletter_id
        );
        let mut url =
            Url::parse(&base).map_err(|error| AudienceSyncError::Config(error.to_string()))?;
        {
            let mut pairs = url.query_pairs_mut();
            if let Some(since) = since {
                pairs.append_pair("since", &since.to_rfc3339());
            }
            if let Some(cursor) = cursor.filter(|c| !c.is_empty()) {
                pairs.append_pair("cursor", cursor);
            }
        }
        Ok(url)
    }
}

#[async_trait]
impl LiminalSyncClient for HttpLiminalSyncClient {
    async fn upsert_subscribers(
        &self,
        subscribers: &[SyncSubscriber],
    ) -> Result<SyncUpsertResult, AudienceSyncError> {
        if subscribers.is_empty() {
            return Ok(SyncUpsertResult::default());
        }
        let auth = self.config.bearer_header()?;
        let url = self.subscribers_sync_url();
        let mut total = SyncUpsertResult::default();
        for chunk in subscribers.chunks(MAX_BATCH_SIZE) {
            let response = self
                .http
                .put(&url)
                .header(header::AUTHORIZATION, auth.clone())
                .json(&UpsertRequest { subscribers: chunk })
                .send()
                .await
                .map_err(|error| AudienceSyncError::Transport(error.to_string()))?;
            let status = response.status();
            if !status.is_success() {
                let detail = response.text().await.unwrap_or_default();
                return Err(AudienceSyncError::HttpStatus {
                    status: status.as_u16(),
                    detail: detail.chars().take(200).collect(),
                });
            }
            let body = response
                .json::<SyncUpsertResult>()
                .await
                .map_err(|error| AudienceSyncError::Decode(error.to_string()))?;
            total.upserted = total.upserted.saturating_add(body.upserted);
            total.skipped_unsubscribed = total
                .skipped_unsubscribed
                .saturating_add(body.skipped_unsubscribed);
            total.skipped_suppressed = total
                .skipped_suppressed
                .saturating_add(body.skipped_suppressed);
        }
        Ok(total)
    }

    async fn remove_subscribers(&self, emails: &[String]) -> Result<(), AudienceSyncError> {
        if emails.is_empty() {
            return Ok(());
        }
        let auth = self.config.bearer_header()?;
        let url = self.subscribers_sync_url();
        for chunk in emails.chunks(MAX_BATCH_SIZE) {
            let response = self
                .http
                .delete(&url)
                .header(header::AUTHORIZATION, auth.clone())
                .json(&RemoveRequest { emails: chunk })
                .send()
                .await
                .map_err(|error| AudienceSyncError::Transport(error.to_string()))?;
            let status = response.status();
            if !status.is_success() {
                let detail = response.text().await.unwrap_or_default();
                return Err(AudienceSyncError::HttpStatus {
                    status: status.as_u16(),
                    detail: detail.chars().take(200).collect(),
                });
            }
        }
        Ok(())
    }

    async fn fetch_unsubscribes(
        &self,
        since: Option<DateTime<Utc>>,
        cursor: Option<&str>,
    ) -> Result<UnsubscribePage, AudienceSyncError> {
        let auth = self.config.bearer_header()?;
        let url = self.unsubscribes_url(since, cursor)?;
        let response = self
            .http
            .get(url)
            .header(header::AUTHORIZATION, auth)
            .send()
            .await
            .map_err(|error| AudienceSyncError::Transport(error.to_string()))?;
        let status = response.status();
        if !status.is_success() {
            let detail = response.text().await.unwrap_or_default();
            return Err(AudienceSyncError::HttpStatus {
                status: status.as_u16(),
                detail: detail.chars().take(200).collect(),
            });
        }
        response
            .json::<UnsubscribePage>()
            .await
            .map_err(|error| AudienceSyncError::Decode(error.to_string()))
    }
}
