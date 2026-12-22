//! Audit-log writers for API-key lifecycle events (#5688;
//! `docs/dev/AUTH-POLICY.md`, "API key permissions and expiry").
//!
//! Each writer executes on the caller's transaction connection so the
//! mutation and its audit row commit or roll back together. No row ever
//! records a key's secret value, hash, or prefix.

use serde_json::json;
use sqlx::PgConnection;
use time::PrimitiveDateTime;

/// Lifecycle mutation audited for an existing API key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyLifecycleEvent {
    Disabled,
    Enabled,
    Deleted,
}

impl KeyLifecycleEvent {
    fn action(self) -> &'static str {
        match self {
            Self::Disabled => "api_key.disabled",
            Self::Enabled => "api_key.enabled",
            Self::Deleted => "api_key.deleted",
        }
    }
}

fn created_metadata(
    key_id: &str,
    org_id: &str,
    permissions: &[&str],
    expires_at: Option<PrimitiveDateTime>,
) -> serde_json::Value {
    json!({
        "api_key_id": key_id,
        "org_id": org_id,
        "permissions": permissions,
        "expires_at": expires_at.map(codewire_orchestration_core::time_util::format_primitive_utc_rfc3339),
    })
}

fn lifecycle_metadata(key_id: &str, org_id: &str, reason: Option<&str>) -> serde_json::Value {
    match reason {
        Some(reason) => json!({
            "api_key_id": key_id,
            "org_id": org_id,
            "reason": reason,
        }),
        None => json!({
            "api_key_id": key_id,
            "org_id": org_id,
        }),
    }
}

/// Records `api_key.created` inside the creating transaction.
pub(crate) async fn record_created(
    conn: &mut PgConnection,
    actor_user_id: &str,
    key_id: &str,
    org_id: &str,
    permissions: &[&str],
    expires_at: Option<PrimitiveDateTime>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO audit_logs \
             (id, timestamp, action, user_id, ip_address, user_agent, metadata, severity) \
         VALUES (gen_random_uuid()::text, NOW(), 'api_key.created', $1, '', '', $2, 'info')",
    )
    .bind(actor_user_id)
    .bind(created_metadata(key_id, org_id, permissions, expires_at))
    .execute(conn)
    .await?;
    Ok(())
}

/// Records `api_key.disabled`, `api_key.enabled`, or `api_key.deleted` with
/// the acting user and the key's owner inside the mutating transaction.
pub(crate) async fn record_lifecycle(
    conn: &mut PgConnection,
    event: KeyLifecycleEvent,
    actor_user_id: &str,
    key_owner_user_id: &str,
    key_id: &str,
    org_id: &str,
    reason: Option<&str>,
) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO audit_logs \
             (id, timestamp, action, user_id, target_user_id, ip_address, user_agent, metadata, severity) \
         VALUES (gen_random_uuid()::text, NOW(), $1, $2, $3, '', '', $4, 'info')",
    )
    .bind(event.action())
    .bind(actor_user_id)
    .bind(key_owner_user_id)
    .bind(lifecycle_metadata(key_id, org_id, reason))
    .execute(conn)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_metadata_records_id_org_permissions_and_utc_expiry() {
        let expires = codewire_orchestration_core::time_util::parse_primitive_iso_or_space(
            "2027-01-15T08:30:00",
        )
        .unwrap();
        let meta = created_metadata(
            "ak_1",
            "org_1",
            &["write:environments", "manage:hosts"],
            Some(expires),
        );
        assert_eq!(meta["api_key_id"], json!("ak_1"));
        assert_eq!(meta["org_id"], json!("org_1"));
        assert_eq!(
            meta["permissions"],
            json!(["write:environments", "manage:hosts"])
        );
        assert_eq!(meta["expires_at"], json!("2027-01-15T08:30:00Z"));
        assert!(meta.get("key").is_none());
        assert!(meta.get("key_prefix").is_none());

        let never = created_metadata("ak_2", "org_1", &[], None);
        assert_eq!(never["permissions"], json!([]));
        assert_eq!(never["expires_at"], json!(null));
    }

    #[test]
    fn lifecycle_events_use_expected_actions_and_optional_reason() {
        assert_eq!(KeyLifecycleEvent::Disabled.action(), "api_key.disabled");
        assert_eq!(KeyLifecycleEvent::Enabled.action(), "api_key.enabled");
        assert_eq!(KeyLifecycleEvent::Deleted.action(), "api_key.deleted");

        assert_eq!(
            lifecycle_metadata("ak_1", "org_1", None),
            json!({"api_key_id": "ak_1", "org_id": "org_1"})
        );
        assert_eq!(
            lifecycle_metadata("ak_1", "org_1", Some("membership_ended")),
            json!({"api_key_id": "ak_1", "org_id": "org_1", "reason": "membership_ended"})
        );
    }
}
