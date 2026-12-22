//! Server-side Google Ads Offline Click Conversions (`UploadClickConversions`,
//! API v26) for dashboard events:
//! - `book_demo` (visitor clicked a Book a demo CTA)
//! - `create_account` (visitor completed email or OAuth sign-up)
//! - `copy_install_prompt` (visitor clicked Copy install prompt)
//!
//! Zero third-party browser scripts: visitors arriving with `gclid`, `gbraid`,
//! or `wbraid` carry only the first-party `cw_ad_click` cookie, and conversions
//! are uploaded server-side using Google OAuth2 credentials tied to the Google
//! Cloud project (developer tokens were sunset by Google in Sept 2026). Each
//! event's conversion action ID is optional so unconfigured actions are cleanly
//! skipped without blocking startup.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context as _, bail};
use codewire_server_core::ad_click::{AdClick, AdClickKind};
use serde::{Deserialize, Serialize};
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::Mutex;

pub(crate) const LOG_TARGET: (&str, tracing::Level) = (module_path!(), tracing::Level::INFO);

const DEFAULT_API_ORIGIN: &str = "https://googleads.googleapis.com";
const DEFAULT_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const GOOGLE_ADS_API_VERSION: &str = "v26";
const TOKEN_EXPIRY_MARGIN: Duration = Duration::from_secs(60);

pub(crate) const ENV_CUSTOMER_ID: &str = "CODEWIRE_GOOGLE_ADS_CUSTOMER_ID";
pub(crate) const ENV_CLIENT_ID: &str = "CODEWIRE_GOOGLE_ADS_CLIENT_ID";
pub(crate) const ENV_CLIENT_SECRET: &str = "CODEWIRE_GOOGLE_ADS_CLIENT_SECRET";
pub(crate) const ENV_REFRESH_TOKEN: &str = "CODEWIRE_GOOGLE_ADS_REFRESH_TOKEN";
pub(crate) const ENV_BOOK_DEMO_ACTION_ID: &str = "CODEWIRE_GOOGLE_ADS_BOOK_DEMO_ACTION_ID";
pub(crate) const ENV_SIGNUP_ACTION_ID: &str = "CODEWIRE_GOOGLE_ADS_SIGNUP_ACTION_ID";
pub(crate) const ENV_COPY_INSTALL_PROMPT_ACTION_ID: &str =
    "CODEWIRE_GOOGLE_ADS_COPY_INSTALL_PROMPT_ACTION_ID";

/// Dashboard-side Google Ads conversion events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConversionEvent {
    BookDemo,
    CreateAccount,
    CopyInstallPrompt,
}

impl ConversionEvent {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::BookDemo => "book_demo",
            Self::CreateAccount => "create_account",
            Self::CopyInstallPrompt => "copy_install_prompt",
        }
    }

    pub(crate) fn parse_browser_event(raw: &str) -> Option<Self> {
        match raw.trim() {
            "book_demo" => Some(Self::BookDemo),
            "copy_install_prompt" => Some(Self::CopyInstallPrompt),
            _ => None,
        }
    }
}

/// Validated Google Ads API v26 authentication configuration.
/// Secret fields are redacted in `Debug`.
#[derive(Clone)]
pub(crate) struct GoogleAdsAuthConfig {
    pub(crate) customer_id: String,
    pub(crate) client_id: String,
    pub(crate) client_secret: String,
    pub(crate) refresh_token: String,
    pub(crate) api_origin: String,
    pub(crate) token_url: String,
}

impl fmt::Debug for GoogleAdsAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoogleAdsAuthConfig")
            .field("customer_id", &self.customer_id)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[REDACTED]")
            .field("refresh_token", &"[REDACTED]")
            .field("api_origin", &self.api_origin)
            .field("token_url", &self.token_url)
            .finish()
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct DashboardGoogleAdsActions {
    pub(crate) book_demo: Option<String>,
    pub(crate) create_account: Option<String>,
    pub(crate) copy_install_prompt: Option<String>,
}

impl DashboardGoogleAdsActions {
    fn action_id(&self, event: ConversionEvent) -> Option<&str> {
        match event {
            ConversionEvent::BookDemo => self.book_demo.as_deref(),
            ConversionEvent::CreateAccount => self.create_account.as_deref(),
            ConversionEvent::CopyInstallPrompt => self.copy_install_prompt.as_deref(),
        }
    }

    fn is_empty(&self) -> bool {
        self.book_demo.is_none()
            && self.create_account.is_none()
            && self.copy_install_prompt.is_none()
    }
}

struct CachedToken {
    access_token: String,
    expires_at: Instant,
}

struct Inner {
    auth: GoogleAdsAuthConfig,
    actions: DashboardGoogleAdsActions,
    http: reqwest::Client,
    token: Mutex<Option<CachedToken>>,
}

#[derive(Clone)]
pub(crate) struct DashboardGoogleAdsClient {
    inner: Arc<Inner>,
}

impl fmt::Debug for DashboardGoogleAdsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DashboardGoogleAdsClient")
            .field("auth", &self.inner.auth)
            .field("actions", &self.inner.actions)
            .finish()
    }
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
    #[serde(skip_serializing_if = "Option::is_none")]
    order_id: Option<&'a str>,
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

impl DashboardGoogleAdsClient {
    pub(crate) fn from_env() -> anyhow::Result<Option<Self>> {
        let auth = parse_auth_env_values(
            optional_env(ENV_CUSTOMER_ID)?,
            optional_env(ENV_CLIENT_ID)?,
            optional_env(ENV_CLIENT_SECRET)?,
            optional_env(ENV_REFRESH_TOKEN)?,
        )?;
        let actions = parse_action_env_values(
            optional_env(ENV_BOOK_DEMO_ACTION_ID)?,
            optional_env(ENV_SIGNUP_ACTION_ID)?,
            optional_env(ENV_COPY_INSTALL_PROMPT_ACTION_ID)?,
        )?;
        let Some(auth) = auth else {
            return Ok(None);
        };
        if actions.is_empty() {
            return Ok(None);
        }
        Self::new(auth, actions).map(Some)
    }

    pub(crate) fn new(
        auth: GoogleAdsAuthConfig,
        actions: DashboardGoogleAdsActions,
    ) -> anyhow::Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("build Google Ads HTTP client")?;
        Ok(Self {
            inner: Arc::new(Inner {
                auth,
                actions,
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
        let cfg = &self.inner.auth;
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

    async fn upload_click_conversion(
        &self,
        action_id: &str,
        click: &AdClick,
        at: OffsetDateTime,
        order_id: Option<&str>,
    ) -> anyhow::Result<()> {
        let token = self.access_token().await?;
        let cfg = &self.inner.auth;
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
                    cfg.customer_id, action_id
                ),
                conversion_date_time: at
                    .to_offset(UtcOffset::UTC)
                    .format(time::macros::format_description!(
                        "[year]-[month]-[day] [hour]:[minute]:[second]+00:00"
                    ))
                    .unwrap_or_default(),
                order_id: order_id.filter(|o| !o.is_empty()),
            }],
            partial_failure: true,
        };

        let response = self
            .inner
            .http
            .post(&url)
            .bearer_auth(token)
            .json(&payload)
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

    /// Spawns a background Google Ads conversion upload when an action ID is
    /// configured for `event`. Never blocks or fails the caller.
    pub(crate) fn notify(&self, event: ConversionEvent, click: AdClick, order_id: Option<String>) {
        let Some(action_id) = self.inner.actions.action_id(event).map(str::to_owned) else {
            return;
        };
        let client = self.clone();
        let at = OffsetDateTime::now_utc();
        tokio::spawn(async move {
            match client
                .upload_click_conversion(&action_id, &click, at, order_id.as_deref())
                .await
            {
                Ok(()) => {
                    tracing::info!(
                        event = event.as_str(),
                        click_kind = click.kind.as_str(),
                        "Google Ads conversion uploaded"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        event = event.as_str(),
                        click_kind = click.kind.as_str(),
                        "Google Ads conversion upload failed"
                    );
                }
            }
        });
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

fn normalize_customer_id(name: &str, raw: &str) -> anyhow::Result<String> {
    let digits: String = raw.chars().filter(|c| *c != '-').collect();
    if digits.len() != 10 || !digits.chars().all(|c| c.is_ascii_digit()) {
        bail!("{name} must be a 10-digit Google Ads customer ID (dashes allowed)");
    }
    Ok(digits)
}

fn validate_action_id(name: &str, raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.chars().all(|c| c.is_ascii_digit()) {
        bail!("{name} must be a numeric Google Ads conversion action ID");
    }
    Ok(trimmed.to_owned())
}

fn parse_auth_env_values(
    customer_id: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    refresh_token: Option<String>,
) -> anyhow::Result<Option<GoogleAdsAuthConfig>> {
    let required = [
        (ENV_CUSTOMER_ID, customer_id.is_some()),
        (ENV_CLIENT_ID, client_id.is_some()),
        (ENV_CLIENT_SECRET, client_secret.is_some()),
        (ENV_REFRESH_TOKEN, refresh_token.is_some()),
    ];
    let present = required.iter().filter(|(_, set)| *set).count();
    if present == 0 {
        return Ok(None);
    }
    if present != required.len() {
        let missing: Vec<&str> = required
            .iter()
            .filter_map(|(name, set)| (!*set).then_some(*name))
            .collect();
        bail!(
            "incomplete Google Ads configuration; missing {}",
            missing.join(", ")
        );
    }

    let (Some(customer_id), Some(client_id), Some(client_secret), Some(refresh_token)) =
        (customer_id, client_id, client_secret, refresh_token)
    else {
        unreachable!("checked present == required.len()");
    };

    Ok(Some(GoogleAdsAuthConfig {
        customer_id: normalize_customer_id(ENV_CUSTOMER_ID, &customer_id)?,
        client_id,
        client_secret,
        refresh_token,
        api_origin: DEFAULT_API_ORIGIN.to_owned(),
        token_url: DEFAULT_TOKEN_URL.to_owned(),
    }))
}

pub(crate) fn parse_action_env_values(
    book_demo: Option<String>,
    create_account: Option<String>,
    copy_install_prompt: Option<String>,
) -> anyhow::Result<DashboardGoogleAdsActions> {
    Ok(DashboardGoogleAdsActions {
        book_demo: book_demo
            .map(|v| validate_action_id(ENV_BOOK_DEMO_ACTION_ID, &v))
            .transpose()?,
        create_account: create_account
            .map(|v| validate_action_id(ENV_SIGNUP_ACTION_ID, &v))
            .transpose()?,
        copy_install_prompt: copy_install_prompt
            .map(|v| validate_action_id(ENV_COPY_INSTALL_PROMPT_ACTION_ID, &v))
            .transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_event_parser_allows_only_public_click_events() {
        assert_eq!(
            ConversionEvent::parse_browser_event("book_demo"),
            Some(ConversionEvent::BookDemo)
        );
        assert_eq!(
            ConversionEvent::parse_browser_event("copy_install_prompt"),
            Some(ConversionEvent::CopyInstallPrompt)
        );
        assert_eq!(ConversionEvent::parse_browser_event("create_account"), None);
        assert_eq!(ConversionEvent::parse_browser_event("unknown"), None);
    }

    #[test]
    fn action_ids_are_independently_optional_and_numeric() {
        let parsed = parse_action_env_values(Some("111".into()), None, Some("333".into())).unwrap();
        assert_eq!(parsed.action_id(ConversionEvent::BookDemo), Some("111"));
        assert_eq!(parsed.action_id(ConversionEvent::CreateAccount), None);
        assert_eq!(
            parsed.action_id(ConversionEvent::CopyInstallPrompt),
            Some("333")
        );

        let err = parse_action_env_values(Some("not-digits".into()), None, None).unwrap_err();
        assert!(err.to_string().contains(ENV_BOOK_DEMO_ACTION_ID));
    }

    #[test]
    fn auth_env_validation_and_debug_redaction() {
        assert!(
            parse_auth_env_values(None, None, None, None)
                .unwrap()
                .is_none()
        );
        let err = parse_auth_env_values(Some("123-456-7890".into()), None, None, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains(ENV_CLIENT_ID));
        assert!(err.contains(ENV_REFRESH_TOKEN));

        let cfg = parse_auth_env_values(
            Some("123-456-7890".into()),
            Some("client-id".into()),
            Some("secret-val".into()),
            Some("refresh-val".into()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.customer_id, "1234567890");
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("secret-val"));
        assert!(!debug.contains("refresh-val"));
    }
}
