//! Keyless AWS Bedrock SPIFFE/OIDC federation via AWS STS
//! `AssumeRoleWithWebIdentity` (Phase 2).
//!
//! Exchanged short-lived STS credentials live strictly in [`EpochAwsStsStore`],
//! owned directly by [`crate::runtime::FrontDoorSession`] — never process-wide,
//! never persistent, zeroized on drop, and gated by per-request lease and
//! revocation checks.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_access::{
    BEDROCK_OIDC_DEFAULT_SESSION_DURATION_SECONDS, BEDROCK_OIDC_MAX_SESSION_DURATION_SECONDS,
    CredentialId, bedrock_sts_host, validate_aws_role_arn, validate_bedrock_session_duration,
};
use futures::StreamExt as _;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::Instant;
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::bedrock::BedrockMaterial;
use crate::runtime::{BrokerUpstreamRequest, BrokerUpstreamTransport};
use crate::{BrokerUpstreamError, CredentialBrokerError};

/// Refresh cached STS credentials when fewer than 120 seconds remain before
/// their STS expiry (minimum STS session duration is 900 seconds).
pub(crate) const STS_REFRESH_MARGIN: Duration = Duration::from_secs(120);

/// Upper bound on STS XML response size read from AWS STS.
const MAX_STS_RESPONSE_BYTES: usize = 64 * 1024;

/// Upper bound on compact JWS web-identity token length sent to AWS STS.
const MAX_WEB_IDENTITY_TOKEN_BYTES: usize = 16 * 1024;

/// Upper bound on distinct credentials cached per front-door epoch.
const MAX_EPOCH_STS_ENTRIES: usize = 64;

fn default_session_duration() -> u32 {
    BEDROCK_OIDC_DEFAULT_SESSION_DURATION_SECONDS
}

/// Stored configuration for a keyless AWS Bedrock OIDC credential
/// (`CredentialAuthKind::AwsWebIdentity`). Contains zero static secrets.
#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct BedrockWebIdentityMaterial {
    pub role_arn: String,
    #[serde(default = "default_session_duration")]
    pub session_duration_seconds: u32,
}

impl BedrockWebIdentityMaterial {
    pub fn validate(&self) -> Result<(), CredentialBrokerError> {
        validate_aws_role_arn(&self.role_arn)
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
        validate_bedrock_session_duration(self.session_duration_seconds)
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
        Ok(())
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, CredentialBrokerError> {
        let material: Self = serde_json::from_slice(bytes)
            .map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)?;
        material.validate()?;
        Ok(material)
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>, CredentialBrokerError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| CredentialBrokerError::InvalidCredentialMaterial)
    }
}

/// Errors returned by [`exchange_assume_role_with_web_identity`]. Closed and
/// never carries raw JWTs, AWS secrets, or upstream response bodies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StsExchangeError {
    InvalidInput,
    Upstream(BrokerUpstreamError),
    Rejected,
    InvalidResponse,
}

struct CachedStsEntry {
    revocation_generation: u64,
    region: &'static str,
    role_arn: String,
    material: BedrockMaterial,
    expires_at: Instant,
}

type CredentialSlot = Arc<AsyncMutex<Option<CachedStsEntry>>>;

/// Per-epoch in-memory cache of short-lived AWS STS credentials exchanged via
/// `AssumeRoleWithWebIdentity`.
///
/// Owned directly by [`crate::runtime::FrontDoorSession`]: never process-wide,
/// never persistent, zeroized on drop, with single-flight per-credential
/// refresh and immediate invalidation on revocation or lease failure.
#[derive(Default)]
pub(crate) struct EpochAwsStsStore {
    slots: Mutex<HashMap<CredentialId, CredentialSlot>>,
}

impl fmt::Debug for EpochAwsStsStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("EpochAwsStsStore")
            .field("cached_credentials", &count)
            .finish_non_exhaustive()
    }
}

impl EpochAwsStsStore {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn slot_for(&self, credential_id: &CredentialId) -> CredentialSlot {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = slots.get(credential_id) {
            return Arc::clone(slot);
        }
        if slots.len() >= MAX_EPOCH_STS_ENTRIES {
            slots.clear();
        }
        let slot = Arc::new(AsyncMutex::new(None));
        slots.insert(credential_id.clone(), Arc::clone(&slot));
        slot
    }

    /// Return fresh cached STS credentials for `(credential_id, revocation_generation, region, role_arn)`
    /// or run `refresh` under a per-credential single-flight lock when absent,
    /// mismatched, or within [`STS_REFRESH_MARGIN`] of expiry.
    pub(crate) async fn get_or_refresh<E, F, Fut>(
        &self,
        credential_id: &CredentialId,
        revocation_generation: u64,
        region: &'static str,
        role_arn: &str,
        now: Instant,
        refresh: F,
    ) -> Result<BedrockMaterial, E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<(BedrockMaterial, Instant), E>>,
    {
        let slot = self.slot_for(credential_id);
        let mut guard = slot.lock().await;
        if let Some(entry) = guard.as_ref()
            && entry.revocation_generation == revocation_generation
            && entry.region == region
            && entry.role_arn == role_arn
            && entry
                .expires_at
                .checked_duration_since(now)
                .is_some_and(|remaining| remaining >= STS_REFRESH_MARGIN)
        {
            return Ok(entry.material.clone_for_signing());
        }
        // Drop any stale or mismatched entry before refreshing so its secret
        // fields are zeroized immediately.
        *guard = None;
        let (material, expires_at) = refresh().await?;
        let signing_copy = material.clone_for_signing();
        *guard = Some(CachedStsEntry {
            revocation_generation,
            region,
            role_arn: role_arn.to_owned(),
            material,
            expires_at,
        });
        Ok(signing_copy)
    }

    /// Immediately purge and zeroize any cached STS credentials for `credential_id`.
    pub(crate) fn evict_credential(&self, credential_id: &CredentialId) {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.remove(credential_id);
    }

    /// Immediately purge and zeroize all cached STS credentials in this epoch
    /// (e.g. when a Bedrock lease fails due to revocation or denial).
    pub(crate) fn clear(&self) {
        let mut slots = self.slots.lock().unwrap_or_else(PoisonError::into_inner);
        slots.clear();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.slots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// Exchange a proxy-only OIDC JWT for short-lived AWS STS credentials via
/// `POST https://sts.<region>.amazonaws.com/` (`Action=AssumeRoleWithWebIdentity`).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn exchange_assume_role_with_web_identity(
    upstream: &dyn BrokerUpstreamTransport,
    region: &'static str,
    role_arn: &str,
    role_session_name: &str,
    web_identity_token: &str,
    duration_seconds: u32,
    now_wall: SystemTime,
    now_instant: Instant,
) -> Result<(BedrockMaterial, Instant), StsExchangeError> {
    let sts_host = bedrock_sts_host(region).ok_or(StsExchangeError::InvalidInput)?;
    validate_aws_role_arn(role_arn).map_err(|_| StsExchangeError::InvalidInput)?;
    validate_bedrock_session_duration(duration_seconds)
        .map_err(|_| StsExchangeError::InvalidInput)?;
    if !valid_role_session_name(role_session_name)
        || web_identity_token.is_empty()
        || web_identity_token.len() > MAX_WEB_IDENTITY_TOKEN_BYTES
        || !web_identity_token.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(StsExchangeError::InvalidInput);
    }

    let target =
        Url::parse(&format!("https://{sts_host}/")).map_err(|_| StsExchangeError::InvalidInput)?;
    let form_body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRoleWithWebIdentity")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", role_arn)
        .append_pair("RoleSessionName", role_session_name)
        .append_pair("WebIdentityToken", web_identity_token)
        .append_pair("DurationSeconds", &duration_seconds.to_string())
        .finish();

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert(
        http::header::ACCEPT,
        HeaderValue::from_static("application/xml"),
    );
    headers.insert(
        http::header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );

    let response = upstream
        .execute(BrokerUpstreamRequest::new(
            Method::POST,
            target,
            headers,
            form_body.into_bytes(),
        ))
        .await
        .map_err(StsExchangeError::Upstream)?;

    let (status, _resp_headers, mut body_stream) = response.into_parts();
    let mut raw = Vec::new();
    while let Some(chunk) = body_stream.next().await {
        let chunk = chunk.map_err(StsExchangeError::Upstream)?;
        if raw.len().saturating_add(chunk.len()) > MAX_STS_RESPONSE_BYTES {
            return Err(StsExchangeError::InvalidResponse);
        }
        raw.extend_from_slice(&chunk);
    }
    if status != StatusCode::OK {
        return Err(StsExchangeError::Rejected);
    }

    parse_sts_web_identity_xml(&raw, now_wall, now_instant)
}

fn valid_role_session_name(name: &str) -> bool {
    (2..=64).contains(&name.len())
        && name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'=' | b',' | b'.' | b'@' | b'-')
        })
}

/// Parse an AWS STS `AssumeRoleWithWebIdentityResponse` XML document into
/// validated temporary [`BedrockMaterial`] and a monotonic expiry [`Instant`].
pub(crate) fn parse_sts_web_identity_xml(
    raw: &[u8],
    now_wall: SystemTime,
    now_instant: Instant,
) -> Result<(BedrockMaterial, Instant), StsExchangeError> {
    let text = std::str::from_utf8(raw).map_err(|_| StsExchangeError::InvalidResponse)?;
    let creds_block =
        extract_single_xml_element(text, "Credentials").ok_or(StsExchangeError::InvalidResponse)?;
    let access_key_id = xml_unescape(
        extract_single_xml_element(creds_block, "AccessKeyId")
            .ok_or(StsExchangeError::InvalidResponse)?
            .trim(),
    )
    .ok_or(StsExchangeError::InvalidResponse)?;
    let secret_access_key = xml_unescape(
        extract_single_xml_element(creds_block, "SecretAccessKey")
            .ok_or(StsExchangeError::InvalidResponse)?
            .trim(),
    )
    .ok_or(StsExchangeError::InvalidResponse)?;
    let session_token = xml_unescape(
        extract_single_xml_element(creds_block, "SessionToken")
            .ok_or(StsExchangeError::InvalidResponse)?
            .trim(),
    )
    .ok_or(StsExchangeError::InvalidResponse)?;
    let expiration_str = xml_unescape(
        extract_single_xml_element(creds_block, "Expiration")
            .ok_or(StsExchangeError::InvalidResponse)?
            .trim(),
    )
    .ok_or(StsExchangeError::InvalidResponse)?;

    let expiration_unix =
        parse_rfc3339_utc(&expiration_str).ok_or(StsExchangeError::InvalidResponse)?;
    let expiration_wall = UNIX_EPOCH
        .checked_add(Duration::from_secs(expiration_unix))
        .ok_or(StsExchangeError::InvalidResponse)?;
    let ttl = expiration_wall
        .duration_since(now_wall)
        .map_err(|_| StsExchangeError::InvalidResponse)?;
    if ttl.is_zero() {
        return Err(StsExchangeError::InvalidResponse);
    }
    let clamped_ttl = ttl.min(Duration::from_secs(u64::from(
        BEDROCK_OIDC_MAX_SESSION_DURATION_SECONDS,
    )));

    let material = BedrockMaterial {
        access_key_id,
        secret_access_key,
        session_token: Some(session_token),
    };
    material
        .validate()
        .map_err(|_| StsExchangeError::InvalidResponse)?;
    Ok((material, now_instant + clamped_ttl))
}

fn extract_single_xml_element<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let rest = &xml[start..];
    let end = rest.find(&close)?;
    // Refuse duplicate tags to prevent XML smuggling.
    if rest[end + close.len()..].contains(&open) {
        return None;
    }
    Some(&rest[..end])
}

fn xml_unescape(input: &str) -> Option<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        let semi = after.find(';')?;
        match &after[..semi] {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            _ => return None,
        }
        rest = &after[semi + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// Parse an RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) into Unix
/// seconds. Rejects non-UTC offsets or out-of-range calendar fields.
fn parse_rfc3339_utc(input: &str) -> Option<u64> {
    let trimmed = input.strip_suffix('Z')?;
    let (date, time_part) = trimmed.split_once('T')?;
    let mut date_parts = date.split('-');
    let year: i64 = date_parts.next()?.parse().ok()?;
    let month: u32 = date_parts.next()?.parse().ok()?;
    let day: u32 = date_parts.next()?.parse().ok()?;
    if date_parts.next().is_some() || !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }
    let hms = match time_part.split_once('.') {
        Some((hms, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            hms
        }
        None => time_part,
    };
    let mut time_parts = hms.split(':');
    let hour: u64 = time_parts.next()?.parse().ok()?;
    let minute: u64 = time_parts.next()?.parse().ok()?;
    let second: u64 = time_parts.next()?.parse().ok()?;
    if time_parts.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let days = days_from_civil(year, month, day);
    if days < 0 {
        return None;
    }
    u64::try_from(days)
        .ok()?
        .checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use bytes::Bytes;
    use futures::stream;

    use super::*;
    use crate::runtime::BrokerUpstreamResponse;

    struct MockStsTransport {
        status: StatusCode,
        body: Vec<u8>,
        calls: Arc<AtomicUsize>,
        seen_url: Arc<Mutex<Option<String>>>,
        seen_body: Arc<Mutex<Option<String>>>,
    }

    #[async_trait]
    impl BrokerUpstreamTransport for MockStsTransport {
        async fn execute(
            &self,
            request: BrokerUpstreamRequest,
        ) -> Result<BrokerUpstreamResponse, BrokerUpstreamError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let (_method, target, _headers, body) = request.into_parts();
            *self.seen_url.lock().unwrap() = Some(target.to_string());
            *self.seen_body.lock().unwrap() = Some(String::from_utf8_lossy(&body).into_owned());
            let payload = Bytes::from(self.body.clone());
            Ok(BrokerUpstreamResponse::new(
                self.status,
                HeaderMap::new(),
                Box::pin(stream::once(async move { Ok(payload) })),
            ))
        }
    }

    fn sample_sts_xml(expiration: &str) -> Vec<u8> {
        format!(
            r#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <Credentials>
      <AccessKeyId>ASIAIOSFODNN7EXAMPLE</AccessKeyId>
      <SecretAccessKey>wJalrXUtnFEMI/K7MDENG/bPxRfiCY&amp;EXAMPLEKEY</SecretAccessKey>
      <SessionToken>FwoGZXIvYXdzEBYaDExampleSessionToken1234567890==</SessionToken>
      <Expiration>{expiration}</Expiration>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>"#
        )
        .into_bytes()
    }

    #[test]
    fn validates_web_identity_material_roundtrip() {
        let ok = BedrockWebIdentityMaterial {
            role_arn: "arn:aws:iam::123456789012:role/codewire-bedrock".into(),
            session_duration_seconds: 1800,
        };
        let bytes = ok.to_json_bytes().unwrap();
        let parsed = BedrockWebIdentityMaterial::from_json_bytes(&bytes).unwrap();
        assert_eq!(parsed.role_arn, ok.role_arn);
        assert_eq!(parsed.session_duration_seconds, 1800);

        // Default duration applies when omitted.
        let defaulted = BedrockWebIdentityMaterial::from_json_bytes(
            br#"{"role_arn":"arn:aws:iam::123456789012:role/codewire-bedrock"}"#,
        )
        .unwrap();
        assert_eq!(defaulted.session_duration_seconds, 900);

        // Invalid role ARN or out-of-range duration fails closed.
        assert!(
            BedrockWebIdentityMaterial::from_json_bytes(
                br#"{"role_arn":"arn:aws-us-gov:iam::123456789012:role/bad","session_duration_seconds":900}"#
            )
            .is_err()
        );
        assert!(
            BedrockWebIdentityMaterial::from_json_bytes(
                br#"{"role_arn":"arn:aws:iam::123456789012:role/ok","session_duration_seconds":300}"#
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn exchanges_web_identity_jwt_against_pinned_regional_sts_endpoint() {
        let calls = Arc::new(AtomicUsize::new(0));
        let seen_url = Arc::new(Mutex::new(None));
        let seen_body = Arc::new(Mutex::new(None));
        let transport = MockStsTransport {
            status: StatusCode::OK,
            body: sample_sts_xml("2026-12-30T12:15:00Z"),
            calls: Arc::clone(&calls),
            seen_url: Arc::clone(&seen_url),
            seen_body: Arc::clone(&seen_body),
        };
        // 2026-12-30T12:00:00Z
        let now_wall =
            UNIX_EPOCH + Duration::from_secs(parse_rfc3339_utc("2026-12-30T12:00:00Z").unwrap());
        let now_instant = Instant::now();

        let (material, expires_at) = exchange_assume_role_with_web_identity(
            &transport,
            "us-west-2",
            "arn:aws:iam::123456789012:role/codewire-bedrock",
            "cw-env-123",
            "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig",
            900,
            now_wall,
            now_instant,
        )
        .await
        .unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            seen_url.lock().unwrap().as_deref(),
            Some("https://sts.us-west-2.amazonaws.com/")
        );
        let body = seen_body.lock().unwrap().clone().unwrap();
        assert!(body.contains("Action=AssumeRoleWithWebIdentity"));
        assert!(body.contains("Version=2011-06-15"));
        assert!(body.contains("RoleSessionName=cw-env-123"));
        assert!(body.contains("DurationSeconds=900"));
        assert_eq!(material.access_key_id, "ASIAIOSFODNN7EXAMPLE");
        assert_eq!(
            material.secret_access_key,
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCY&EXAMPLEKEY"
        );
        assert_eq!(
            material.session_token.as_deref(),
            Some("FwoGZXIvYXdzEBYaDExampleSessionToken1234567890==")
        );
        assert_eq!(
            expires_at.duration_since(now_instant),
            Duration::from_secs(900)
        );
    }

    #[tokio::test]
    async fn rejects_sts_error_status_expired_creds_and_invalid_inputs() {
        let now_wall =
            UNIX_EPOCH + Duration::from_secs(parse_rfc3339_utc("2026-12-30T12:00:00Z").unwrap());
        let now_instant = Instant::now();

        let forbidden = MockStsTransport {
            status: StatusCode::FORBIDDEN,
            body:
                b"<ErrorResponse><Error><Code>InvalidIdentityToken</Code></Error></ErrorResponse>"
                    .to_vec(),
            calls: Arc::new(AtomicUsize::new(0)),
            seen_url: Arc::new(Mutex::new(None)),
            seen_body: Arc::new(Mutex::new(None)),
        };
        assert_eq!(
            exchange_assume_role_with_web_identity(
                &forbidden,
                "us-east-1",
                "arn:aws:iam::123456789012:role/codewire-bedrock",
                "cw-env-1",
                "header.payload.sig",
                900,
                now_wall,
                now_instant,
            )
            .await
            .err(),
            Some(StsExchangeError::Rejected)
        );

        let expired = MockStsTransport {
            status: StatusCode::OK,
            body: sample_sts_xml("2026-12-30T11:59:59Z"),
            calls: Arc::new(AtomicUsize::new(0)),
            seen_url: Arc::new(Mutex::new(None)),
            seen_body: Arc::new(Mutex::new(None)),
        };
        assert_eq!(
            exchange_assume_role_with_web_identity(
                &expired,
                "us-east-1",
                "arn:aws:iam::123456789012:role/codewire-bedrock",
                "cw-env-1",
                "header.payload.sig",
                900,
                now_wall,
                now_instant,
            )
            .await
            .err(),
            Some(StsExchangeError::InvalidResponse)
        );

        // Unlisted region or bad role ARN fails before touching transport.
        let calls = Arc::new(AtomicUsize::new(0));
        let unused = MockStsTransport {
            status: StatusCode::OK,
            body: Vec::new(),
            calls: Arc::clone(&calls),
            seen_url: Arc::new(Mutex::new(None)),
            seen_body: Arc::new(Mutex::new(None)),
        };
        assert_eq!(
            exchange_assume_role_with_web_identity(
                &unused,
                "us-gov-west-1",
                "arn:aws:iam::123456789012:role/codewire-bedrock",
                "cw-env-1",
                "header.payload.sig",
                900,
                now_wall,
                now_instant,
            )
            .await
            .err(),
            Some(StsExchangeError::InvalidInput)
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn epoch_sts_store_caches_refreshes_before_expiry_and_evicts_on_revocation() {
        let store = EpochAwsStsStore::new();
        let cred_id = CredentialId::parse("cred-bedrock-oidc-1").unwrap();
        let role_arn = "arn:aws:iam::123456789012:role/codewire-bedrock";
        let start = Instant::now();
        let refreshes = Arc::new(AtomicUsize::new(0));

        let make_refresh =
            |akid: &'static str, ttl_secs: u64, at: Instant, counter: Arc<AtomicUsize>| {
                move || async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Ok::<_, ()>((
                        BedrockMaterial {
                            access_key_id: akid.into(),
                            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
                            session_token: Some("session-token-value-1234567890".into()),
                        },
                        at + Duration::from_secs(ttl_secs),
                    ))
                }
            };

        // 1. Cold miss -> calls refresh.
        let m1 = store
            .get_or_refresh(
                &cred_id,
                1,
                "us-east-1",
                role_arn,
                start,
                make_refresh("ASIA1111111111111111", 900, start, Arc::clone(&refreshes)),
            )
            .await
            .unwrap();
        assert_eq!(m1.access_key_id, "ASIA1111111111111111");
        assert_eq!(refreshes.load(Ordering::SeqCst), 1);

        // 2. Warm hit with >= 120s remaining -> reuses cache without refresh.
        let m2 = store
            .get_or_refresh(
                &cred_id,
                1,
                "us-east-1",
                role_arn,
                start + Duration::from_secs(700),
                make_refresh("ASIA2222222222222222", 900, start, Arc::clone(&refreshes)),
            )
            .await
            .unwrap();
        assert_eq!(m2.access_key_id, "ASIA1111111111111111");
        assert_eq!(refreshes.load(Ordering::SeqCst), 1);

        // 3. Within 120s refresh margin -> refreshes proactively.
        let near_expiry = start + Duration::from_secs(785);
        let m3 = store
            .get_or_refresh(
                &cred_id,
                1,
                "us-east-1",
                role_arn,
                near_expiry,
                make_refresh(
                    "ASIA3333333333333333",
                    900,
                    near_expiry,
                    Arc::clone(&refreshes),
                ),
            )
            .await
            .unwrap();
        assert_eq!(m3.access_key_id, "ASIA3333333333333333");
        assert_eq!(refreshes.load(Ordering::SeqCst), 2);

        // 4. Revocation generation bump -> invalidates and refreshes.
        let m4 = store
            .get_or_refresh(
                &cred_id,
                2,
                "us-east-1",
                role_arn,
                near_expiry + Duration::from_secs(10),
                make_refresh(
                    "ASIA4444444444444444",
                    900,
                    near_expiry + Duration::from_secs(10),
                    Arc::clone(&refreshes),
                ),
            )
            .await
            .unwrap();
        assert_eq!(m4.access_key_id, "ASIA4444444444444444");
        assert_eq!(refreshes.load(Ordering::SeqCst), 3);

        // 5. Explicit eviction removes entry immediately.
        assert_eq!(store.len(), 1);
        store.evict_credential(&cred_id);
        assert_eq!(store.len(), 0);
    }

    #[tokio::test]
    async fn single_flight_concurrent_sts_refresh_calls_exchange_once() {
        let store = Arc::new(EpochAwsStsStore::new());
        let cred_id = CredentialId::parse("cred-bedrock-concurrent").unwrap();
        let role_arn = "arn:aws:iam::123456789012:role/codewire-bedrock";
        let start = Instant::now();
        let refreshes = Arc::new(AtomicUsize::new(0));

        let mut tasks = Vec::new();
        for _ in 0..8 {
            let store = Arc::clone(&store);
            let cred_id = cred_id.clone();
            let refreshes = Arc::clone(&refreshes);
            tasks.push(tokio::spawn(async move {
                store
                    .get_or_refresh(&cred_id, 1, "us-east-1", role_arn, start, || async move {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        refreshes.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, ()>((
                            BedrockMaterial {
                                access_key_id: "ASIACONCURRENT123456".into(),
                                secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
                                    .into(),
                                session_token: Some("concurrent-session-token-1234567890".into()),
                            },
                            start + Duration::from_secs(900),
                        ))
                    })
                    .await
                    .unwrap()
            }));
        }
        for task in tasks {
            let mat = task.await.unwrap();
            assert_eq!(mat.access_key_id, "ASIACONCURRENT123456");
        }
        assert_eq!(refreshes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn rfc3339_utc_parser_handles_fractional_seconds_leap_years_and_rejects_bad_dates() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc("2024-02-29T23:59:59.123456Z"),
            Some(1_709_251_199)
        );
        for bad in [
            "2023-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-12-30T24:00:00Z",
            "2026-12-30T12:00:00+00:00",
            "2026-12-30T12:00:00.Z",
            "not-a-timestamp",
        ] {
            assert_eq!(parse_rfc3339_utc(bad), None, "expected None for {bad:?}");
        }
    }
}
