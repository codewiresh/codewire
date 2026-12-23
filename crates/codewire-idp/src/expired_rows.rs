//! Removal of expired OIDC rows as new ones are written.
//!
//! Authorization requests and device authorizations are created before
//! anyone signs in, so each new row first removes a bounded batch of expired
//! ones; the tables then hold about one lifetime's worth of rows at any
//! rate. Rows another writer is removing are skipped, not waited for. Tokens
//! are minted only for a signed-in user, so issuing one removes that user's
//! expired tokens through the per-user index, and storing a refresh token
//! also removes a batch of expired records of consumed ones.
//!
//! OAuth round-trip rows are removed by the IdP's periodic sweep instead
//! ([`crate::oauth::sweep_expired_states`]): a sign-in start writes nothing, so
//! no write is frequent enough to carry the removal.

use sqlx::{PgExecutor, PgPool};

/// Expired rows one write may remove. Each write adds one row, so removing
/// up to this many keeps the expired backlog from growing.
const BATCH: i64 = 100;

pub(crate) async fn auth_requests(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        DELETE FROM oidc_auth_requests
        WHERE ctid IN (
            SELECT ctid FROM oidc_auth_requests
            WHERE expires_at <= NOW()
            LIMIT $1
            FOR UPDATE SKIP LOCKED
        )
        "#,
    )
    .bind(BATCH)
    .execute(pool)
    .await
    .map(|_| ())
}

pub(crate) async fn device_authorizations(pool: &PgPool) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        DELETE FROM oidc_device_authorizations
        WHERE ctid IN (
            SELECT ctid FROM oidc_device_authorizations
            WHERE expires_at <= NOW()
            LIMIT $1
            FOR UPDATE SKIP LOCKED
        )
        "#,
    )
    .bind(BATCH)
    .execute(pool)
    .await
    .map(|_| ())
}

pub(crate) async fn access_tokens<'e>(
    executor: impl PgExecutor<'e>,
    user_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM oidc_access_tokens WHERE user_id = $1 AND expires_at <= NOW()")
        .bind(user_id)
        .execute(executor)
        .await
        .map(|_| ())
}

pub(crate) async fn refresh_tokens<'e>(
    executor: impl PgExecutor<'e>,
    user_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM oidc_refresh_tokens WHERE user_id = $1 AND expires_at <= NOW()")
        .bind(user_id)
        .execute(executor)
        .await
        .map(|_| ())
}

pub(crate) async fn consumed_refresh_tokens<'e>(
    executor: impl PgExecutor<'e>,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        r#"
        DELETE FROM oidc_consumed_refresh_tokens
        WHERE ctid IN (
            SELECT ctid FROM oidc_consumed_refresh_tokens
            WHERE expires_at <= NOW()
            LIMIT $1
            FOR UPDATE SKIP LOCKED
        )
        "#,
    )
    .bind(BATCH)
    .execute(executor)
    .await
    .map(|_| ())
}

/// Remove one batch of expired `oauth_states` rows: `true` when the batch was
/// full, so more may remain.
pub(crate) async fn oauth_states(pool: &PgPool) -> Result<bool, sqlx::Error> {
    let removed = sqlx::query(
        r#"
        DELETE FROM oauth_states
        WHERE ctid IN (
            SELECT ctid FROM oauth_states
            WHERE expires_at <= NOW()
            LIMIT $1
            FOR UPDATE SKIP LOCKED
        )
        "#,
    )
    .bind(BATCH)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(i64::try_from(removed).is_ok_and(|removed| removed >= BATCH))
}

/// Remove one batch of unused dynamically registered `mcp_dcr_*` clients older
/// than `grace_secs` that hold no active/unexpired tokens or in-flight auth
/// requests. Returns `(removed, batch_was_full)`.
pub(crate) async fn unused_dcr_clients(
    pool: &PgPool,
    grace_secs: i64,
) -> Result<(u64, bool), sqlx::Error> {
    let removed = sqlx::query(
        r#"
        DELETE FROM oidc_clients
        WHERE ctid IN (
            SELECT c.ctid
            FROM oidc_clients c
            WHERE c.id LIKE 'mcp\_dcr\_%' ESCAPE '\'
              AND NOT c.disabled
              AND c.created_at <= NOW() - make_interval(secs => $1)
              AND NOT EXISTS (
                  SELECT 1 FROM oidc_access_tokens t
                  WHERE t.client_id = c.id AND t.expires_at > NOW()
              )
              AND NOT EXISTS (
                  SELECT 1 FROM oidc_refresh_tokens t
                  WHERE t.client_id = c.id
                    AND (t.expires_at IS NULL OR t.expires_at > NOW())
              )
              AND NOT EXISTS (
                  SELECT 1 FROM oidc_user_tokens t
                  WHERE t.client_id = c.id
                    AND (t.expires_at IS NULL OR t.expires_at > NOW())
              )
              AND NOT EXISTS (
                  SELECT 1 FROM oidc_auth_requests r
                  WHERE r.client_id = c.id AND r.expires_at > NOW()
              )
              AND NOT EXISTS (
                  SELECT 1 FROM oidc_device_authorizations d
                  WHERE d.client_id = c.id AND d.expires_at > NOW()
              )
            LIMIT $2
            FOR UPDATE SKIP LOCKED
        )
        "#,
    )
    .bind(grace_secs.max(0))
    .bind(BATCH)
    .execute(pool)
    .await?
    .rows_affected();
    let full = i64::try_from(removed).is_ok_and(|removed| removed >= BATCH);
    Ok((removed, full))
}
