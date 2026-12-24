//! Organization-level OpenTelemetry (OTLP/HTTP) export primitives (`SPEC.md` §12, `#7761`).
//!
//! Slice 1 establishes the plan-eligibility gate, canonical endpoint/header
//! validation, and domain-separated OpenBao `tenant_secret_deks` header
//! envelope encryption used by the Slice 2 Connect-RPC handlers and Slice 3
//! per-org exporter pipeline.

pub mod exporter;
pub mod metal_telemetry;
pub mod metal_telemetry_loop;
pub mod otlp_wire;
pub mod service;
pub mod transport;

pub use service::OrgOtelTestRateLimiter;

use std::net::IpAddr;

use codewire_egress_policy::{canonicalize_hostname, classify_address, classify_protected_name};
use codewire_protected_store::secret_envelope::{
    DEK_BYTES, DekContext, EncryptedTenantSecret, SecretCoordinates, SecretEnvelopeError,
    decrypt_secret, encrypt_secret,
};
use codewire_server_core::error::{AppError, AppResult};
use sqlx::PgPool;
use thiserror::Error;
use url::{Host, Url};
use zeroize::Zeroizing;

/// Maximum length of a canonical OTLP/HTTP base endpoint URL.
pub const MAX_ENDPOINT_URL_LEN: usize = 512;
/// Maximum number of custom HTTP headers stored per organization.
pub const MAX_ORG_OTEL_HEADERS: usize = 16;
/// Maximum byte length of a custom HTTP header name.
pub const MAX_HEADER_NAME_BYTES: usize = 128;
/// Maximum byte length of a custom HTTP header value (matches `org_otel_headers` ciphertext cap).
pub const MAX_HEADER_VALUE_BYTES: usize = 4096;

/// Domain-separated path prefix inside AES-256-GCM AAD so `org_otel_headers`
/// ciphertexts cannot be transplanted into `tenant_secrets` (`/org-secrets/{org_id}`).
pub const ORG_OTEL_HEADERS_PATH_PREFIX: &str = "/org-otel-headers";

/// Minimum monthly plan price in USD cents ($100/month) required for
/// organization-level OpenTelemetry export (`#8418`).
pub const ORG_OTEL_MIN_MONTHLY_PRICE_CENTS: i32 = 10_000;

/// Authoritative plan eligibility for organization-level OpenTelemetry export.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrgOtelPlanEligibility {
    pub eligible: bool,
    pub current_plan_key: String,
}

/// Raw database facts used to classify organization OTel plan eligibility.
#[derive(Clone, Copy, Debug)]
pub struct OrgOtelPlanFacts<'a> {
    pub is_active: bool,
    pub sub_plan: Option<&'a str>,
    pub sub_status: Option<&'a str>,
    pub billing_plan: &'a str,
    pub billing_status: &'a str,
    pub billing_exempt: bool,
    pub rate_card: &'a str,
    /// Monthly price in USD cents from `billing_plan_definitions` for the active plan, when known.
    pub plan_monthly_price_cents: Option<i32>,
}

/// Classifies plan eligibility from Postgres facts without live Stripe calls.
///
/// Eligible plans are those priced at [`ORG_OTEL_MIN_MONTHLY_PRICE_CENTS`]
/// ($100/month) and above (currently `max` at $100/mo and `ultra` at $500/mo),
/// `rate_card = 'unlimited'`, or `billing_exempt = true` on active
/// organizations. When an `org_subscriptions` row exists it is authoritative
/// over `organizations.billing_plan`.
pub fn classify_org_otel_plan_eligibility(facts: OrgOtelPlanFacts<'_>) -> OrgOtelPlanEligibility {
    let rate_card = facts.rate_card.trim();
    let (active_plan, active_status) = match (facts.sub_plan, facts.sub_status) {
        (Some(plan), Some(status)) => (plan.trim(), status.trim()),
        _ => (facts.billing_plan.trim(), facts.billing_status.trim()),
    };

    let current_plan_key = if rate_card == "unlimited" {
        "unlimited".to_owned()
    } else if facts.billing_exempt {
        "ultra".to_owned()
    } else if is_active_subscription_status(active_status) && !active_plan.is_empty() {
        active_plan.to_owned()
    } else {
        "free".to_owned()
    };

    if !facts.is_active {
        return OrgOtelPlanEligibility {
            eligible: false,
            current_plan_key,
        };
    }

    let plan_meets_price_floor = match facts.plan_monthly_price_cents {
        Some(cents) => cents >= ORG_OTEL_MIN_MONTHLY_PRICE_CENTS,
        None => matches!(active_plan, "max" | "ultra"),
    };
    let eligible = rate_card == "unlimited"
        || facts.billing_exempt
        || (plan_meets_price_floor && is_active_subscription_status(active_status));

    OrgOtelPlanEligibility {
        eligible,
        current_plan_key,
    }
}

fn is_active_subscription_status(status: &str) -> bool {
    matches!(status, "active" | "trialing" | "past_due")
}

#[derive(Debug, sqlx::FromRow)]
struct OrgOtelPlanRow {
    is_active: bool,
    sub_plan: Option<String>,
    sub_status: Option<String>,
    billing_plan: String,
    billing_status: String,
    billing_exempt: bool,
    rate_card: String,
    plan_monthly_price_cents: Option<i32>,
}

/// Resolves whether an active organization is eligible for OpenTelemetry export.
pub async fn resolve_org_otel_plan_eligibility(
    pool: &PgPool,
    org_id: &str,
) -> AppResult<OrgOtelPlanEligibility> {
    let row: Option<OrgOtelPlanRow> = sqlx::query_as(
        r#"SELECT (o.deletion_state = 'active') AS is_active,
                  os.plan AS sub_plan,
                  os.status AS sub_status,
                  o.billing_plan,
                  o.billing_status,
                  o.billing_exempt,
                  o.rate_card,
                  bpd.monthly_price_cents AS plan_monthly_price_cents
             FROM organizations o
             LEFT JOIN org_subscriptions os ON os.org_id = o.id
             LEFT JOIN billing_plan_definitions bpd
               ON bpd.plan_key = CASE
                   WHEN os.plan IS NOT NULL AND os.status IS NOT NULL THEN os.plan
                   ELSE o.billing_plan
               END
            WHERE o.id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(AppError::from)?;

    Ok(match row {
        Some(row) => classify_org_otel_plan_eligibility(OrgOtelPlanFacts {
            is_active: row.is_active,
            sub_plan: row.sub_plan.as_deref(),
            sub_status: row.sub_status.as_deref(),
            billing_plan: &row.billing_plan,
            billing_status: &row.billing_status,
            billing_exempt: row.billing_exempt,
            rate_card: &row.rate_card,
            plan_monthly_price_cents: row.plan_monthly_price_cents,
        }),
        None => OrgOtelPlanEligibility {
            eligible: false,
            current_plan_key: "free".to_owned(),
        },
    })
}

/// Validation errors for OTLP endpoint URLs and custom HTTP headers.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum OrgOtelValidationError {
    #[error("endpoint_url must be a valid HTTPS URL")]
    InvalidEndpointUrl,
    #[error("endpoint_url must not exceed {MAX_ENDPOINT_URL_LEN} characters")]
    EndpointUrlTooLong,
    #[error("endpoint_url must use https://")]
    EndpointNotHttps,
    #[error("endpoint_url must not include credentials, query parameters, or fragments")]
    EndpointDisallowedComponents,
    #[error(
        "endpoint_url must be the base OTLP URL without a trailing /v1/metrics, /v1/traces, or /v1/logs suffix"
    )]
    EndpointHasSignalSuffix,
    #[error("endpoint_url host is not permitted for outbound OpenTelemetry export")]
    EndpointHostBlocked,
    #[error("header name must be 1..={MAX_HEADER_NAME_BYTES} valid RFC 9110 token characters")]
    InvalidHeaderName,
    #[error("header '{0}' is reserved and cannot be configured as a custom OTLP header")]
    ForbiddenHeaderName(String),
    #[error("header value must be 1..={MAX_HEADER_VALUE_BYTES} printable ASCII bytes")]
    InvalidHeaderValue,
    #[error("at most {MAX_ORG_OTEL_HEADERS} custom headers may be configured")]
    TooManyHeaders,
}

/// Validates and canonicalizes an OTLP/HTTP base endpoint URL.
///
/// Enforces `https://`, forbids userinfo/query/fragment and trailing signal
/// suffixes (`/v1/{metrics,traces,logs}`), blocks protected/cluster/reserved
/// hostnames and non-public IP literals, and strips any trailing slash.
pub fn validate_and_canonicalize_endpoint_url(
    raw: &str,
    reserved_hosts: &[String],
) -> Result<String, OrgOtelValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OrgOtelValidationError::InvalidEndpointUrl);
    }
    if trimmed.len() > MAX_ENDPOINT_URL_LEN {
        return Err(OrgOtelValidationError::EndpointUrlTooLong);
    }

    let parsed = Url::parse(trimmed).map_err(|_| OrgOtelValidationError::InvalidEndpointUrl)?;
    if parsed.scheme() != "https" {
        return Err(OrgOtelValidationError::EndpointNotHttps);
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(OrgOtelValidationError::EndpointDisallowedComponents);
    }

    let host_str = match parsed.host() {
        Some(Host::Domain(domain)) => {
            let canonical = canonicalize_hostname(domain)
                .map_err(|_| OrgOtelValidationError::InvalidEndpointUrl)?;
            if is_blocked_hostname(&canonical, reserved_hosts) {
                return Err(OrgOtelValidationError::EndpointHostBlocked);
            }
            canonical
        }
        Some(Host::Ipv4(ip)) => {
            if classify_address(IpAddr::V4(ip)).is_some() {
                return Err(OrgOtelValidationError::EndpointHostBlocked);
            }
            ip.to_string()
        }
        Some(Host::Ipv6(ip)) => {
            if classify_address(IpAddr::V6(ip)).is_some() {
                return Err(OrgOtelValidationError::EndpointHostBlocked);
            }
            format!("[{ip}]")
        }
        None => return Err(OrgOtelValidationError::InvalidEndpointUrl),
    };

    let normalized_path = parsed.path().trim_end_matches('/');
    let lower_path = normalized_path.to_ascii_lowercase();
    if lower_path.ends_with("/v1/metrics")
        || lower_path.ends_with("/v1/traces")
        || lower_path.ends_with("/v1/logs")
    {
        return Err(OrgOtelValidationError::EndpointHasSignalSuffix);
    }

    let mut canonical = String::with_capacity(trimmed.len());
    canonical.push_str("https://");
    canonical.push_str(&host_str);
    if let Some(port) = parsed.port() {
        canonical.push(':');
        canonical.push_str(&port.to_string());
    }
    if !normalized_path.is_empty() {
        canonical.push_str(normalized_path);
    }

    if canonical.len() > MAX_ENDPOINT_URL_LEN {
        return Err(OrgOtelValidationError::EndpointUrlTooLong);
    }
    Ok(canonical)
}

pub(crate) fn is_blocked_hostname(canonical: &str, reserved_hosts: &[String]) -> bool {
    if classify_protected_name(canonical).is_some() {
        return true;
    }
    if matches_domain_or_subdomain(canonical, "svc")
        || matches_domain_or_subdomain(canonical, "cluster.local")
    {
        return true;
    }
    reserved_hosts.iter().any(|reserved| {
        let candidate = reserved
            .trim()
            .trim_start_matches("*.")
            .trim_end_matches('.')
            .to_ascii_lowercase();
        !candidate.is_empty() && matches_domain_or_subdomain(canonical, &candidate)
    })
}

fn matches_domain_or_subdomain(host: &str, suffix: &str) -> bool {
    host == suffix
        || (host.len() > suffix.len()
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.')
}

/// Validates a custom OTLP HTTP header name and returns `(display_name, lower_name)`.
pub fn validate_header_name(raw: &str) -> Result<(String, String), OrgOtelValidationError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_HEADER_NAME_BYTES
        || !trimmed.bytes().all(is_rfc9110_tchar)
    {
        return Err(OrgOtelValidationError::InvalidHeaderName);
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_forbidden_header_name(&lower) {
        return Err(OrgOtelValidationError::ForbiddenHeaderName(lower));
    }
    Ok((trimmed.to_owned(), lower))
}

fn is_rfc9110_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_forbidden_header_name(lower: &str) -> bool {
    matches!(
        lower,
        "host"
            | "content-length"
            | "content-type"
            | "content-encoding"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "upgrade"
            | "te"
            | "trailer"
            | "cookie"
            | "set-cookie"
            | "user-agent"
            | "expect"
            | "forwarded"
            | "traceparent"
            | "tracestate"
    ) || lower.starts_with("proxy-")
        || lower.starts_with("x-forwarded-")
}

/// Validates a custom OTLP HTTP header value (`1..=4096` visible ASCII/HTAB bytes).
pub fn validate_header_value(raw: &str) -> Result<(), OrgOtelValidationError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HEADER_VALUE_BYTES {
        return Err(OrgOtelValidationError::InvalidHeaderValue);
    }
    if !bytes
        .iter()
        .all(|&b| b == b'\t' || (0x20..=0x7E).contains(&b))
    {
        return Err(OrgOtelValidationError::InvalidHeaderValue);
    }
    Ok(())
}

/// Returns the domain-separated AAD path for one organization's OTLP headers.
pub fn org_otel_header_path(org_id: &str) -> String {
    format!("{ORG_OTEL_HEADERS_PATH_PREFIX}/{org_id}")
}

/// Encrypts one custom OTLP header value under the organization's `tenant_secret_deks`
/// AES-256-GCM key with domain-separated AAD (`/org-otel-headers/{org_id}`).
pub fn encrypt_org_otel_header(
    dek: &[u8; DEK_BYTES],
    org_id: &str,
    header_name_lower: &str,
    plaintext: &[u8],
) -> Result<EncryptedTenantSecret, SecretEnvelopeError> {
    let path = org_otel_header_path(org_id);
    let context = DekContext::from_secret_path(&path)?;
    let coordinates = SecretCoordinates {
        context: &context,
        path: &path,
        key: header_name_lower,
    };
    encrypt_secret(dek, &coordinates, plaintext)
}

/// Decrypts one custom OTLP header value into a `Zeroizing<Vec<u8>>` buffer.
pub fn decrypt_org_otel_header(
    dek: &[u8; DEK_BYTES],
    org_id: &str,
    header_name_lower: &str,
    envelope: &EncryptedTenantSecret,
) -> Result<Zeroizing<Vec<u8>>, SecretEnvelopeError> {
    let path = org_otel_header_path(org_id);
    let context = DekContext::from_secret_path(&path)?;
    let coordinates = SecretCoordinates {
        context: &context,
        path: &path,
        key: header_name_lower,
    };
    decrypt_secret(dek, &coordinates, envelope)
}

#[cfg(test)]
mod database_tests;
#[cfg(test)]
mod tests;
