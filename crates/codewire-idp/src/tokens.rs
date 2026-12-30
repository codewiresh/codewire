//! [`TokenStore`] over the Codewire token tables.
//!
//! The library's generic code→grant / access→grant / refresh→grant model is
//! mapped onto the existing schema:
//!
//! - **authorization codes** reuse `oidc_auth_requests`. The raw code is
//!   returned once; only its digest is stored, and `consume_code` is an atomic
//!   `DELETE … RETURNING` by digest.
//! - **refresh tokens** live in `oidc_refresh_tokens`; `rotate_refresh`
//!   atomically deletes the presented token for its `client_id`, records its
//!   digest in `oidc_consumed_refresh_tokens`, and inserts the replacement
//!   access/refresh tokens in a single transaction. A rotated token presented
//!   again within [`DEFAULT_REFRESH_REUSE_GRACE_WINDOW`] is refused without
//!   revoking the client's tokens so concurrent refreshes do not log users out;
//!   past the grace window, reuse revocation (when enabled) revokes that
//!   user's tokens for the client. Each outcome is counted in
//!   `crate::refresh_metrics`. `get_refresh` reads non-destructively.
//! - **access tokens** are the source of truth in `oidc_access_tokens`
//!   (carrying scopes + client for userinfo/introspection). Product API
//!   auth resolves flavor-2 bearers against the same table
//!   (`codewire_server_core::auth::authenticate`); access tokens are never
//!   mirrored into `sessions` and keep the fixed expiry issued here.
//!
//! Access and refresh tokens are **hashed at rest**: durable rows store
//! only the SHA-256 hex digest ([`hash_oauth_token`]) of the raw opaque
//! token, so plaintext credentials never persist. The raw value exists
//! only in memory and in the one-time token response; every lookup hashes
//! the presented token first. `revoke` clears both tables by digest, then
//! every other token of the same sign-in (`sign_in_id`, #5688).

use crate::refresh_metrics::{RefreshOutcome, refresh_grant};
use async_trait::async_trait;
use codewire_oidc::{
    AccessGrant, AuthCodeGrant, RefreshGrant, RefreshRotation, Scopes, StoreError, StoreResult,
    Subject, TokenStore,
};
use codewire_server_core::auth::hash_oauth_token;
use rand::RngCore;
use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;
use time::OffsetDateTime;

/// How long a consumed refresh token that never expires is remembered: the
/// native clients' refresh lifetime.
const CONSUMED_WITHOUT_EXPIRY: &str = "2160 hours";

/// Grace window after a refresh token is rotated during which a concurrent
/// replay from the same client is refused without triggering reuse revocation.
pub const DEFAULT_REFRESH_REUSE_GRACE_WINDOW: Duration = Duration::from_secs(20);

/// `TokenStore` backed by Postgres.
#[derive(Clone)]
pub struct PgTokenStore {
    pool: PgPool,
    revoke_reused: bool,
    reuse_grace_window: Duration,
}

impl PgTokenStore {
    /// Wrap a connection pool.
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            revoke_reused: false,
            reuse_grace_window: DEFAULT_REFRESH_REUSE_GRACE_WINDOW,
        }
    }

    /// Whether a rotated refresh token presented again (past the concurrent
    /// refresh grace window) revokes the user's tokens for its client, rather
    /// than only being refused and logged.
    pub fn with_reuse_revocation(mut self, revoke: bool) -> Self {
        self.revoke_reused = revoke;
        self
    }

    /// Override the concurrent-refresh grace window before a replayed refresh
    /// token triggers reuse revocation.
    pub fn with_reuse_grace_window(mut self, window: Duration) -> Self {
        self.reuse_grace_window = window;
        self
    }

    async fn consume_refresh_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        token_hash: &str,
        client_id: &str,
    ) -> StoreResult<Option<RefreshGrant>> {
        // Rotation: atomic single-use delete-and-return of a still-valid token
        // scoped to `client_id` so a mismatched client never consumes it.
        #[allow(clippy::type_complexity)]
        let row: Option<(
            String,
            String,
            Vec<String>,
            Option<OffsetDateTime>,
            Option<String>,
        )> = sqlx::query_as(
            r#"
            DELETE FROM oidc_refresh_tokens AS token
            USING users AS user_account
            WHERE token.token_hash = $1
              AND token.client_id = $2
              AND (token.expires_at IS NULL OR token.expires_at > NOW())
              AND token.user_id = user_account.id
              AND user_account.enabled
            RETURNING token.client_id, token.user_id, token.scopes, token.expires_at,
                      token.sign_in_id
            "#,
        )
        .bind(token_hash)
        .bind(client_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(StoreError::new)?;

        let Some((client_id, user_id, scopes, expires_at, sign_in)) = row else {
            return Ok(None);
        };

        // Remembered until the token would have expired; one with no
        // expiry, as long as the native clients' refresh lifetime.
        sqlx::query(
            r#"
            INSERT INTO oidc_consumed_refresh_tokens
                (token_hash, client_id, user_id, expires_at)
            VALUES ($1, $2, $3, COALESCE($4, NOW() + $5::interval))
            ON CONFLICT (token_hash) DO NOTHING
            "#,
        )
        .bind(token_hash)
        .bind(&client_id)
        .bind(&user_id)
        .bind(expires_at)
        .bind(CONSUMED_WITHOUT_EXPIRY)
        .execute(&mut **tx)
        .await
        .map_err(StoreError::new)?;

        Ok(Some(RefreshGrant {
            subject: Subject(user_id),
            client_id,
            scopes: Scopes(scopes),
            sign_in,
        }))
    }

    async fn handle_consumed_refresh_replay_in_tx(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        token_hash: &str,
        client_id: &str,
    ) -> StoreResult<Option<(String, RefreshOutcome)>> {
        // Not a live token for this client. If it was rotated before for this
        // client, refuse it; past the concurrent-refresh grace window, revoke
        // the user's tokens for that client when reuse revocation is enabled
        // (RFC 9700 section 4.14.2).
        let grace_secs = i64::try_from(self.reuse_grace_window.as_secs()).unwrap_or(i64::MAX);
        let rotated: Option<(String, String, i64, bool)> = sqlx::query_as(
            "SELECT client_id, user_id, \
                    EXTRACT(EPOCH FROM NOW() - consumed_at)::bigint, \
                    (NOW() - consumed_at) < ($3::bigint * interval '1 second') \
             FROM oidc_consumed_refresh_tokens \
             WHERE token_hash = $1 \
               AND client_id = $2 \
               AND expires_at > NOW()",
        )
        .bind(token_hash)
        .bind(client_id)
        .bind(grace_secs)
        .fetch_optional(&mut **tx)
        .await
        .map_err(StoreError::new)?;

        let Some((client_id, user_id, rotated_secs_ago, within_grace)) = rotated else {
            return Ok(None);
        };

        let should_revoke = self.revoke_reused && !within_grace;
        if should_revoke {
            // The grant's own revocation ends streams its access tokens
            // admitted even where those tokens have since expired
            // (AUTH-POLICY "Account access revocation", #3586).
            for statement in [
                "DELETE FROM oidc_refresh_tokens WHERE user_id = $1 AND client_id = $2",
                "DELETE FROM oidc_access_tokens WHERE user_id = $1 AND client_id = $2",
                "SELECT codewire_revoke_oauth_grant($1, $2)",
            ] {
                sqlx::query(statement)
                    .bind(&user_id)
                    .bind(&client_id)
                    .execute(&mut **tx)
                    .await
                    .map_err(StoreError::new)?;
            }
            // Every user token of the user, whichever sign-in made it
            // (#5688): the holder of a copied refresh token may have
            // exchanged an access token it got.
            sqlx::query("DELETE FROM oidc_user_tokens WHERE user_id = $1")
                .bind(&user_id)
                .execute(&mut **tx)
                .await
                .map_err(StoreError::new)?;
        }
        tracing::warn!(
            %user_id,
            %client_id,
            rotated_secs_ago,
            within_grace,
            revoked = should_revoke,
            "a rotated refresh token was presented again"
        );
        let outcome = if should_revoke {
            RefreshOutcome::Revoked
        } else {
            RefreshOutcome::Replayed
        };
        Ok(Some((client_id, outcome)))
    }
}

/// 16 random bytes, lowercase hex — for synthetic row ids (sessions, refresh).
fn hex_id() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let mut s = String::with_capacity(32);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn epoch(t: OffsetDateTime) -> i64 {
    t.unix_timestamp()
}

#[async_trait]
impl TokenStore for PgTokenStore {
    async fn store_code(
        &self,
        code: &str,
        grant: AuthCodeGrant,
        expires_in_secs: u64,
    ) -> StoreResult<()> {
        let auth_time = grant
            .auth_time
            .and_then(|s| OffsetDateTime::from_unix_timestamp(s).ok());
        let code_hash = hash_oauth_token(code);
        let id = hex_id();
        sqlx::query(
            r#"
            INSERT INTO oidc_auth_requests
                (id, client_id, scopes, redirect_uri, response_type,
                 code_challenge, nonce, user_id, auth_time, code_hash, done, expires_at)
            VALUES ($1, $2, $3, $4, 'code', $5, $6, $7, $8, $9, true,
                    NOW() + ($10::bigint * interval '1 second'))
            "#,
        )
        .bind(id)
        .bind(&grant.client_id)
        .bind(&grant.scopes.0)
        .bind(&grant.redirect_uri)
        .bind(&grant.code_challenge)
        .bind(&grant.nonce)
        .bind(&grant.subject.0)
        .bind(auth_time)
        .bind(code_hash)
        .bind(expires_in_secs as i64)
        .execute(&self.pool)
        .await
        .map_err(StoreError::new)?;
        Ok(())
    }

    async fn consume_code(&self, code: &str) -> StoreResult<Option<AuthCodeGrant>> {
        // Atomic single-use: delete-and-return the still-valid code row.
        let code_hash = hash_oauth_token(code);
        let row: Option<(
            String,
            String,
            Option<String>,
            Vec<String>,
            Option<String>,
            Option<String>,
            Option<OffsetDateTime>,
        )> = sqlx::query_as(
            r#"
                DELETE FROM oidc_auth_requests AS request
                USING users AS user_account
                WHERE request.code_hash = $1
                  AND request.expires_at > NOW()
                  AND request.user_id = user_account.id
                  AND user_account.enabled
                RETURNING request.client_id, request.redirect_uri,
                          request.user_id, request.scopes,
                          request.code_challenge, request.nonce,
                          request.auth_time
                "#,
        )
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::new)?;

        Ok(row.and_then(
            |(client_id, redirect_uri, user_id, scopes, code_challenge, nonce, auth_time)| {
                // A code with no bound user is not a valid grant.
                let subject = Subject(user_id?);
                Some(AuthCodeGrant {
                    client_id,
                    redirect_uri,
                    subject,
                    scopes: Scopes(scopes),
                    code_challenge,
                    nonce,
                    auth_time: auth_time.map(epoch),
                })
            },
        ))
    }

    async fn store_access(
        &self,
        token: &str,
        grant: AccessGrant,
        expires_in_secs: u64,
    ) -> StoreResult<()> {
        // Source of truth: scopes + client for userinfo/introspection and
        // for product-API bearer validation. Hashed at rest; the raw token
        // leaves this function only in the one-time token response. No
        // session mirror: access tokens keep this fixed expiry and never
        // ride the `sessions` sliding window.
        crate::expired_rows::access_tokens(&self.pool, &grant.subject.0)
            .await
            .map_err(StoreError::new)?;
        sqlx::query(
            r#"
            INSERT INTO oidc_access_tokens
                (token_hash, client_id, user_id, scopes, expires_at, sign_in_id)
            VALUES ($1, $2, $3, $4, NOW() + ($5::bigint * interval '1 second'), $6)
            "#,
        )
        .bind(hash_oauth_token(token))
        .bind(&grant.client_id)
        .bind(&grant.subject.0)
        .bind(&grant.scopes.0)
        .bind(expires_in_secs as i64)
        .bind(&grant.sign_in)
        .execute(&self.pool)
        .await
        .map_err(StoreError::new)?;
        Ok(())
    }

    async fn get_access(&self, token: &str) -> StoreResult<Option<AccessGrant>> {
        let row: Option<(String, String, Vec<String>, Option<String>)> = sqlx::query_as(
            r#"
            SELECT token.client_id, token.user_id, token.scopes, token.sign_in_id
            FROM oidc_access_tokens AS token
            JOIN users AS user_account ON user_account.id = token.user_id
            JOIN oidc_clients AS client ON client.id = token.client_id
            WHERE token.token_hash = $1
              AND token.expires_at > NOW()
              AND user_account.enabled
              AND NOT client.disabled
            "#,
        )
        .bind(hash_oauth_token(token))
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::new)?;
        Ok(
            row.map(|(client_id, user_id, scopes, sign_in)| AccessGrant {
                subject: Subject(user_id),
                client_id,
                scopes: Scopes(scopes),
                sign_in,
            }),
        )
    }

    async fn store_refresh(
        &self,
        token: &str,
        grant: RefreshGrant,
        expires_in_secs: u64,
    ) -> StoreResult<()> {
        crate::expired_rows::refresh_tokens(&self.pool, &grant.subject.0)
            .await
            .map_err(StoreError::new)?;
        crate::expired_rows::consumed_refresh_tokens(&self.pool)
            .await
            .map_err(StoreError::new)?;
        sqlx::query(
            r#"
            INSERT INTO oidc_refresh_tokens
                (id, token_hash, client_id, user_id, scopes, auth_time, expires_at, sign_in_id)
            VALUES ($1, $2, $3, $4, $5, NOW(),
                    NOW() + ($6::bigint * interval '1 second'), $7)
            "#,
        )
        .bind(hex_id())
        .bind(hash_oauth_token(token))
        .bind(&grant.client_id)
        .bind(&grant.subject.0)
        .bind(&grant.scopes.0)
        .bind(expires_in_secs as i64)
        .bind(&grant.sign_in)
        .execute(&self.pool)
        .await
        .map_err(StoreError::new)?;
        Ok(())
    }

    async fn consume_refresh(
        &self,
        token: &str,
        client_id: &str,
    ) -> StoreResult<Option<RefreshGrant>> {
        let token_hash = hash_oauth_token(token);
        let mut tx = self.pool.begin().await.map_err(StoreError::new)?;
        if let Some(grant) = self
            .consume_refresh_in_tx(&mut tx, &token_hash, client_id)
            .await?
        {
            tx.commit().await.map_err(StoreError::new)?;
            refresh_grant(RefreshOutcome::Rotated, &grant.client_id);
            return Ok(Some(grant));
        }
        let replayed = self
            .handle_consumed_refresh_replay_in_tx(&mut tx, &token_hash, client_id)
            .await?;
        tx.commit().await.map_err(StoreError::new)?;
        if let Some((client_id, outcome)) = replayed {
            refresh_grant(outcome, &client_id);
        }
        Ok(None)
    }

    async fn rotate_refresh(
        &self,
        refresh_token: &str,
        client_id: &str,
        rotation: RefreshRotation,
    ) -> StoreResult<bool> {
        let token_hash = hash_oauth_token(refresh_token);
        let mut tx = self.pool.begin().await.map_err(StoreError::new)?;
        if self
            .consume_refresh_in_tx(&mut tx, &token_hash, client_id)
            .await?
            .is_none()
        {
            let replayed = self
                .handle_consumed_refresh_replay_in_tx(&mut tx, &token_hash, client_id)
                .await?;
            tx.commit().await.map_err(StoreError::new)?;
            if let Some((client_id, outcome)) = replayed {
                refresh_grant(outcome, &client_id);
            }
            return Ok(false);
        }

        crate::expired_rows::access_tokens(&mut *tx, &rotation.access_grant.subject.0)
            .await
            .map_err(StoreError::new)?;
        sqlx::query(
            r#"
            INSERT INTO oidc_access_tokens
                (token_hash, client_id, user_id, scopes, expires_at, sign_in_id)
            VALUES ($1, $2, $3, $4, NOW() + ($5::bigint * interval '1 second'), $6)
            "#,
        )
        .bind(hash_oauth_token(&rotation.access_token))
        .bind(&rotation.access_grant.client_id)
        .bind(&rotation.access_grant.subject.0)
        .bind(&rotation.access_grant.scopes.0)
        .bind(rotation.access_expires_in_secs as i64)
        .bind(&rotation.access_grant.sign_in)
        .execute(&mut *tx)
        .await
        .map_err(StoreError::new)?;

        if let Some(refresh) = rotation.refresh {
            crate::expired_rows::refresh_tokens(&mut *tx, &refresh.grant.subject.0)
                .await
                .map_err(StoreError::new)?;
            crate::expired_rows::consumed_refresh_tokens(&mut *tx)
                .await
                .map_err(StoreError::new)?;
            sqlx::query(
                r#"
                INSERT INTO oidc_refresh_tokens
                    (id, token_hash, client_id, user_id, scopes, auth_time, expires_at, sign_in_id)
                VALUES ($1, $2, $3, $4, $5, NOW(),
                        NOW() + ($6::bigint * interval '1 second'), $7)
                "#,
            )
            .bind(hex_id())
            .bind(hash_oauth_token(&refresh.token))
            .bind(&refresh.grant.client_id)
            .bind(&refresh.grant.subject.0)
            .bind(&refresh.grant.scopes.0)
            .bind(refresh.expires_in_secs as i64)
            .bind(&refresh.grant.sign_in)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::new)?;
        }

        tx.commit().await.map_err(StoreError::new)?;
        refresh_grant(RefreshOutcome::Rotated, client_id);
        Ok(true)
    }

    async fn get_refresh(&self, token: &str) -> StoreResult<Option<RefreshGrant>> {
        let row: Option<(String, String, Vec<String>, Option<String>)> = sqlx::query_as(
            r#"
            SELECT token.client_id, token.user_id, token.scopes, token.sign_in_id
            FROM oidc_refresh_tokens AS token
            JOIN users AS user_account ON user_account.id = token.user_id
            WHERE token.token_hash = $1
              AND (token.expires_at IS NULL OR token.expires_at > NOW())
              AND user_account.enabled
            "#,
        )
        .bind(hash_oauth_token(token))
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::new)?;
        Ok(
            row.map(|(client_id, user_id, scopes, sign_in)| RefreshGrant {
                subject: Subject(user_id),
                client_id,
                scopes: Scopes(scopes),
                sign_in,
            }),
        )
    }

    async fn revoke(&self, token: &str) -> StoreResult<()> {
        // The token could be an access token or a refresh token; clear
        // both by digest (no-op if absent), then every other token of the
        // sign-in it belonged to, so `cw logout` ends the whole sign-in
        // (#5688). A token from before sign-ins were kept ends alone. One
        // transaction, so the delete triggers fence the sign-in's streams
        // together. Sessions are untouched — OAuth tokens never live there.
        let hash = hash_oauth_token(token);
        let mut tx = self.pool.begin().await.map_err(StoreError::new)?;
        let mut sign_ins: Vec<String> = Vec::new();
        // A user token presented here ends alone; only the sign-in's own
        // tokens end the sign-in.
        sqlx::query("DELETE FROM oidc_user_tokens WHERE token_hash = $1")
            .bind(&hash)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::new)?;
        for sql in [
            "DELETE FROM oidc_access_tokens WHERE token_hash = $1 RETURNING sign_in_id",
            "DELETE FROM oidc_refresh_tokens WHERE token_hash = $1 RETURNING sign_in_id",
        ] {
            let ended: Option<Option<String>> = sqlx::query_scalar(sql)
                .bind(&hash)
                .fetch_optional(&mut *tx)
                .await
                .map_err(StoreError::new)?;
            sign_ins.extend(ended.flatten());
        }
        sign_ins.dedup();
        for sign_in in &sign_ins {
            for sql in [
                "DELETE FROM oidc_access_tokens WHERE sign_in_id = $1",
                "DELETE FROM oidc_refresh_tokens WHERE sign_in_id = $1",
                "DELETE FROM oidc_user_tokens WHERE sign_in_id = $1",
            ] {
                sqlx::query(sql)
                    .bind(sign_in)
                    .execute(&mut *tx)
                    .await
                    .map_err(StoreError::new)?;
            }
        }
        tx.commit().await.map_err(StoreError::new)?;
        Ok(())
    }
}
