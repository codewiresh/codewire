//! Audit logging for refused API-key calls at the Connect auth layer (#5688;
//! `docs/dev/AUTH-POLICY.md`, "API key permissions and expiry").
//!
//! Each refused call writes `api_key.refused` at most once a minute per key
//! and method via the shared `rate_limit` window, naming the key id,
//! organization id, method, and missing permission (or refusal reason) —
//! never the key value or prefix.

use std::time::Duration;

use serde_json::json;
use sqlx::PgPool;

use crate::auth::ApiKeyPermission;
use crate::rate_limit;

/// Default upper bound on recording a refusal audit row so a slow database
/// never stalls a 403 refusal response.
pub(in crate::connect) const DEFAULT_AUDIT_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum length of a recorded method path in `audit_logs.metadata`, bounding
/// storage for arbitrary unclassified paths.
const MAX_RECORDED_METHOD_BYTES: usize = 256;

/// Why the Connect auth layer refused an API key a method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::connect) enum KeyRefusalReason {
    /// The method requires a permission the key does not hold.
    MissingPermission(ApiKeyPermission),
    /// No API key may call this method; a sign-in is required.
    NeverKey,
    /// The mount or method requires global-admin authority, which no API key holds.
    AdminOnly,
    /// The method is missing from the API-key method table.
    Unclassified,
}

impl KeyRefusalReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::MissingPermission(_) => "missing_permission",
            Self::NeverKey => "never_key",
            Self::AdminOnly => "admin_only",
            Self::Unclassified => "unclassified",
        }
    }

    fn missing_permission(self) -> Option<&'static str> {
        match self {
            Self::MissingPermission(permission) => Some(permission.as_str()),
            Self::NeverKey | Self::AdminOnly | Self::Unclassified => None,
        }
    }
}

/// Structured details for an `api_key.refused` audit row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::connect) struct ApiKeyRefusal {
    pub(in crate::connect) key_id: String,
    pub(in crate::connect) org_id: Option<String>,
    pub(in crate::connect) user_id: String,
    pub(in crate::connect) method: String,
    /// Whether `method` belongs to a finite, known method set (classified in
    /// `method_classes` or explicitly listed in `admin_methods`). Unclassified
    /// or arbitrary paths share one bucket per key so a caller cannot flood
    /// `rate_limit` or `audit_logs` by inventing distinct paths.
    pub(in crate::connect) known_method: bool,
    pub(in crate::connect) reason: KeyRefusalReason,
}

impl ApiKeyRefusal {
    fn rate_limit_subject(&self) -> String {
        let bucket = if self.known_method {
            self.method.as_str()
        } else {
            match self.reason {
                KeyRefusalReason::AdminOnly => "<admin>",
                _ => "<unclassified>",
            }
        };
        format!("{}:{bucket}", self.key_id)
    }

    fn metadata(&self) -> serde_json::Value {
        json!({
            "api_key_id": self.key_id,
            "org_id": self.org_id,
            "method": bounded_method(&self.method),
            "missing_permission": self.reason.missing_permission(),
            "reason": self.reason.as_str(),
        })
    }
}

fn bounded_method(method: &str) -> &str {
    if method.len() <= MAX_RECORDED_METHOD_BYTES {
        return method;
    }
    let mut end = MAX_RECORDED_METHOD_BYTES;
    while !method.is_char_boundary(end) {
        end -= 1;
    }
    &method[..end]
}

/// Records `api_key.refused` in `audit_logs`, throttled to at most one row per
/// minute per key and method via [`rate_limit::API_KEY_REFUSED_AUDIT`].
///
/// Errors and timeouts are logged and swallowed: audit recording never alters
/// the 403 refusal returned to the caller.
pub(in crate::connect) async fn record_api_key_refused(
    pool: &PgPool,
    refusal: &ApiKeyRefusal,
    timeout: Duration,
) {
    let outcome = tokio::time::timeout(timeout, async {
        let mut connection = pool.acquire().await?;
        let subject = refusal.rate_limit_subject();
        let decision = rate_limit::take_fixed(
            &mut connection,
            &rate_limit::API_KEY_REFUSED_AUDIT,
            &subject,
        )
        .await?;
        if !decision.allowed {
            return Ok::<(), sqlx::Error>(());
        }
        sqlx::query(
            "INSERT INTO audit_logs \
                 (id, timestamp, action, user_id, ip_address, user_agent, metadata, severity) \
             VALUES (gen_random_uuid()::text, NOW(), 'api_key.refused', $1, '', '', $2, 'warn')",
        )
        .bind(&refusal.user_id)
        .bind(refusal.metadata())
        .execute(&mut *connection)
        .await?;
        Ok(())
    })
    .await;

    match outcome {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            tracing::error!(
                %error,
                api_key_id = %refusal.key_id,
                reason = refusal.reason.as_str(),
                "failed to record api_key.refused audit event"
            );
        }
        Err(_) => {
            tracing::error!(
                api_key_id = %refusal.key_id,
                reason = refusal.reason.as_str(),
                "timed out recording api_key.refused audit event"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(method: &str, known_method: bool, reason: KeyRefusalReason) -> ApiKeyRefusal {
        ApiKeyRefusal {
            key_id: "ak_synthetic".into(),
            org_id: Some("org_synthetic".into()),
            user_id: "u_synthetic".into(),
            method: method.into(),
            known_method,
            reason,
        }
    }

    #[test]
    fn classified_refusals_bucket_by_key_and_method_and_name_missing_permission() {
        let refusal = sample(
            "/codewire.v1.EnvironmentService/DeleteEnvironment",
            true,
            KeyRefusalReason::MissingPermission(ApiKeyPermission::DeleteEnvironments),
        );
        assert_eq!(
            refusal.rate_limit_subject(),
            "ak_synthetic:/codewire.v1.EnvironmentService/DeleteEnvironment"
        );
        assert_eq!(
            refusal.metadata(),
            json!({
                "api_key_id": "ak_synthetic",
                "org_id": "org_synthetic",
                "method": "/codewire.v1.EnvironmentService/DeleteEnvironment",
                "missing_permission": "delete:environments",
                "reason": "missing_permission",
            })
        );
    }

    #[test]
    fn never_key_and_unclassified_refusals_omit_missing_permission_and_bound_buckets() {
        let never = sample(
            "/codewire.v1.ApiKeyService/CreateApiKey",
            true,
            KeyRefusalReason::NeverKey,
        );
        assert_eq!(
            never.rate_limit_subject(),
            "ak_synthetic:/codewire.v1.ApiKeyService/CreateApiKey"
        );
        assert_eq!(never.metadata()["missing_permission"], json!(null));
        assert_eq!(never.metadata()["reason"], json!("never_key"));

        let bogus_a = sample(
            "/codewire.v1.NoSuchService/Alpha",
            false,
            KeyRefusalReason::Unclassified,
        );
        let bogus_b = sample(
            "/codewire.v1.NoSuchService/Beta",
            false,
            KeyRefusalReason::Unclassified,
        );
        assert_eq!(bogus_a.rate_limit_subject(), "ak_synthetic:<unclassified>");
        assert_eq!(bogus_b.rate_limit_subject(), bogus_a.rate_limit_subject());

        let admin = sample(
            "/codewire.admin.v1.AdminService/ListUsers",
            false,
            KeyRefusalReason::AdminOnly,
        );
        assert_eq!(admin.rate_limit_subject(), "ak_synthetic:<admin>");
        assert_eq!(admin.metadata()["reason"], json!("admin_only"));
    }

    #[test]
    fn overly_long_method_paths_are_truncated_at_utf8_boundaries() {
        let long_path = format!("/codewire.v1.Fake/{}", "é".repeat(200));
        let refusal = sample(&long_path, false, KeyRefusalReason::Unclassified);
        let recorded = refusal.metadata()["method"].as_str().unwrap().to_owned();
        assert!(recorded.len() <= MAX_RECORDED_METHOD_BYTES);
        assert!(recorded.starts_with("/codewire.v1.Fake/"));
    }
}
