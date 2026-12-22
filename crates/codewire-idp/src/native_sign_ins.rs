//! Shared native OAuth sign-in inventory and per-sign-in revocation queries.
//!
//! Both the cookie-only account routes (`auth_session::native_sign_in_inventory`)
//! and the audited global-admin routes (`sign_in_admin`) operate on the same
//! `sign_in_id`-grouped view of `oidc_access_tokens`, `oidc_refresh_tokens`,
//! and `oidc_user_tokens` (`docs/dev/AUTH-POLICY.md`, "Native sign-in inventory
//! and revocation").
//!
//! Deleting live access and user tokens fires the database revocation triggers
//! (`credential_revocations`), ending admitted streams within seconds without
//! touching the account's other sign-ins or browser sessions.

use codewire_server_core::AppError;
use serde::{Serialize, Serializer};
use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;

use crate::auth_session::{database_unavailable, unavailable, valid_id};

pub(crate) const PAGE_SIZE: usize = 50;

/// Capability-free metadata for one active native OAuth sign-in.
/// Never carries a token value, digest, IP address, or raw User-Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, sqlx::FromRow)]
pub(crate) struct NativeSignInMetadata {
    pub(crate) id: String,
    pub(crate) client_id: String,
    pub(crate) client_name: Option<String>,
    #[serde(serialize_with = "utc_time")]
    pub(crate) created_at: OffsetDateTime,
    #[serde(serialize_with = "utc_time")]
    pub(crate) last_used_at: OffsetDateTime,
    #[serde(serialize_with = "optional_utc_time")]
    pub(crate) expires_at: Option<OffsetDateTime>,
    pub(crate) active_user_tokens: i64,
}

/// Counts of live tokens deleted when one native sign-in is ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RevokedNativeSignIn {
    pub(crate) client_id: String,
    pub(crate) access_tokens_revoked: i64,
    pub(crate) refresh_tokens_revoked: i64,
    pub(crate) user_tokens_revoked: i64,
}

pub(crate) fn utc_time<S: Serializer>(
    time: &OffsetDateTime,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&crate::time_util::format_rfc3339_secs(*time))
}

pub(crate) fn optional_utc_time<S: Serializer>(
    time: &Option<OffsetDateTime>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    match time {
        Some(time) => utc_time(time, serializer),
        None => serializer.serialize_none(),
    }
}

/// Lists one page of active native sign-ins for `user_id`, ordered by
/// `sign_in_id COLLATE "C"` with keyset pagination.
pub(crate) async fn list_native_sign_ins_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    cursor: Option<&str>,
) -> Result<(Vec<NativeSignInMetadata>, Option<String>), AppError> {
    let mut sign_ins: Vec<NativeSignInMetadata> = sqlx::query_as(
        r#"
        WITH live_tokens AS (
            SELECT
                sign_in_id,
                client_id,
                created_at,
                created_at AS last_used_at,
                expires_at,
                false AS is_user_token,
                false AS never_expires
            FROM oidc_access_tokens
            WHERE user_id = $1
              AND sign_in_id IS NOT NULL
              AND expires_at > clock_timestamp()
            UNION ALL
            SELECT
                sign_in_id,
                client_id,
                LEAST(auth_time, created_at) AS created_at,
                created_at AS last_used_at,
                expires_at,
                false AS is_user_token,
                (expires_at IS NULL) AS never_expires
            FROM oidc_refresh_tokens
            WHERE user_id = $1
              AND sign_in_id IS NOT NULL
              AND (expires_at IS NULL OR expires_at > clock_timestamp())
            UNION ALL
            SELECT
                sign_in_id,
                client_id,
                created_at,
                COALESCE(last_used_at, created_at) AS last_used_at,
                expires_at,
                true AS is_user_token,
                (expires_at IS NULL) AS never_expires
            FROM oidc_user_tokens
            WHERE user_id = $1
              AND sign_in_id IS NOT NULL
              AND (expires_at IS NULL OR expires_at > clock_timestamp())
        ),
        grouped AS (
            SELECT
                sign_in_id AS id,
                MIN(client_id) AS client_id,
                MIN(created_at) AS created_at,
                MAX(last_used_at) AS last_used_at,
                CASE
                    WHEN BOOL_OR(never_expires) THEN NULL
                    ELSE MAX(expires_at)
                END AS expires_at,
                COUNT(*) FILTER (WHERE is_user_token) AS active_user_tokens
            FROM live_tokens
            WHERE ($2::text IS NULL OR sign_in_id COLLATE "C" > $2 COLLATE "C")
            GROUP BY sign_in_id
        )
        SELECT
            g.id,
            g.client_id,
            c.name AS client_name,
            g.created_at,
            g.last_used_at,
            g.expires_at,
            g.active_user_tokens
        FROM grouped g
        LEFT JOIN oidc_clients c ON c.id = g.client_id
        ORDER BY g.id COLLATE "C"
        LIMIT $3
        "#,
    )
    .bind(user_id)
    .bind(cursor)
    .bind((PAGE_SIZE + 1) as i64)
    .fetch_all(&mut **tx)
    .await
    .map_err(database_unavailable("list native sign-ins"))?;

    if sign_ins.iter().any(|sign_in| !valid_id(&sign_in.id)) {
        return Err(unavailable());
    }

    let next_cursor = if sign_ins.len() > PAGE_SIZE {
        sign_ins.truncate(PAGE_SIZE);
        sign_ins.last().map(|sign_in| sign_in.id.clone())
    } else {
        None
    };

    Ok((sign_ins, next_cursor))
}

/// Deletes every access, refresh, and user token belonging to `(user_id,
/// sign_in_id)` inside the caller's transaction. Returns `None` if no live
/// token existed for that sign-in so foreign, expired, and absent targets are
/// indistinguishable.
pub(crate) async fn revoke_native_sign_in_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    sign_in_id: &str,
) -> Result<Option<RevokedNativeSignIn>, AppError> {
    let (access_live, access_client): (i64, Option<String>) = sqlx::query_as(
        r#"
        WITH deleted AS (
            DELETE FROM oidc_access_tokens
            WHERE user_id = $1 AND sign_in_id = $2
            RETURNING client_id, (expires_at > clock_timestamp()) AS live
        )
        SELECT COUNT(*) FILTER (WHERE live), MIN(client_id) FILTER (WHERE live)
        FROM deleted
        "#,
    )
    .bind(user_id)
    .bind(sign_in_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(database_unavailable("delete sign-in access tokens"))?;

    let (refresh_live, refresh_client): (i64, Option<String>) = sqlx::query_as(
        r#"
        WITH deleted AS (
            DELETE FROM oidc_refresh_tokens
            WHERE user_id = $1 AND sign_in_id = $2
            RETURNING client_id, (expires_at IS NULL OR expires_at > clock_timestamp()) AS live
        )
        SELECT COUNT(*) FILTER (WHERE live), MIN(client_id) FILTER (WHERE live)
        FROM deleted
        "#,
    )
    .bind(user_id)
    .bind(sign_in_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(database_unavailable("delete sign-in refresh tokens"))?;

    let (user_live, user_client): (i64, Option<String>) = sqlx::query_as(
        r#"
        WITH deleted AS (
            DELETE FROM oidc_user_tokens
            WHERE user_id = $1 AND sign_in_id = $2
            RETURNING client_id, (expires_at IS NULL OR expires_at > clock_timestamp()) AS live
        )
        SELECT COUNT(*) FILTER (WHERE live), MIN(client_id) FILTER (WHERE live)
        FROM deleted
        "#,
    )
    .bind(user_id)
    .bind(sign_in_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(database_unavailable("delete sign-in user tokens"))?;

    if access_live + refresh_live + user_live == 0 {
        return Ok(None);
    }

    let client_id = access_client
        .or(refresh_client)
        .or(user_client)
        .ok_or_else(unavailable)?;

    Ok(Some(RevokedNativeSignIn {
        client_id,
        access_tokens_revoked: access_live,
        refresh_tokens_revoked: refresh_live,
        user_tokens_revoked: user_live,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_serializes_without_capabilities_or_client_metadata() {
        let created = OffsetDateTime::parse(
            "2026-12-18T01:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let last_used = OffsetDateTime::parse(
            "2026-12-18T02:30:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let expires = OffsetDateTime::parse(
            "2027-03-18T02:30:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap();
        let value = serde_json::to_value(NativeSignInMetadata {
            id: "0123456789abcdef0123456789abcdef".into(),
            client_id: "codewire-cli".into(),
            client_name: Some("Codewire CLI".into()),
            created_at: created,
            last_used_at: last_used,
            expires_at: Some(expires),
            active_user_tokens: 2,
        })
        .unwrap();
        let object = value.as_object().unwrap();
        assert_eq!(object.len(), 7);
        assert_eq!(value["id"], "0123456789abcdef0123456789abcdef");
        assert_eq!(value["client_id"], "codewire-cli");
        assert_eq!(value["client_name"], "Codewire CLI");
        assert_eq!(value["created_at"], "2026-12-18T01:00:00Z");
        assert_eq!(value["last_used_at"], "2026-12-18T02:30:00Z");
        assert_eq!(value["expires_at"], "2027-03-18T02:30:00Z");
        assert_eq!(value["active_user_tokens"], 2);
        for forbidden in ["token", "token_hash", "ip_address", "user_agent"] {
            assert!(value.get(forbidden).is_none());
        }
    }
}
