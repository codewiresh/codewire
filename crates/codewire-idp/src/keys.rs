//! [`KeyStore`] over the `jwks` table.
//!
//! Signing-capable rows contain a versioned AES-GCM or OpenBao Transit
//! envelope. Retired rows are public-only; the final schema has no raw
//! private-JWK column. Unwrapped signing seeds are cached in RAM keyed by
//! `(kid, kek_id, ciphertext)` so `active_signer()` incurs zero per-token
//! OpenBao RTT on the hot path and tolerates brief OpenBao blips.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use codewire_oidc::{KeyStore, PublicJwk, SigningKey, StoreError, StoreResult};
use codewire_server_core::migrate::application_migrator;
use ed25519_dalek::SigningKey as Ed25519SigningKey;
use sqlx::migrate::Migrate;
use sqlx::{FromRow, PgConnection, PgPool, Postgres, Transaction};
use zeroize::Zeroizing;

use crate::jwk;
use crate::jwk_envelope::{FORMAT_V2, JwkEnvelope, SigningKeyEnvelopeProvider};

const DEFAULT_SIGNER_CACHE_TTL: Duration = Duration::from_secs(300);
const DEFAULT_SIGNER_CACHE_STALE_GRACE: Duration = Duration::from_secs(900);
const MAX_CACHED_SIGNERS: usize = 16;

// "cwidpsig". This is distinct from the long-lived orchestration and billing
// leader locks; it serializes only the empty-registry create-or-adopt
// transaction so every IDP replica starts with the same active signer.
const ACTIVE_SIGNER_ADVISORY_LOCK_ID: i64 = 0x6377_6964_7073_6967;

/// Value-blind result of one transactional signing-envelope rewrap.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SigningKekRewrapReport {
    pub active_kek_id: String,
    pub total: usize,
    pub signing: usize,
    pub rewrapped: usize,
    pub already_active: usize,
    pub public_only: usize,
}

#[derive(FromRow)]
struct JwkRow {
    id: String,
    public_key: String,
    private_key_ciphertext: Option<Vec<u8>>,
    private_key_nonce: Option<Vec<u8>>,
    private_key_kek_id: Option<String>,
    private_key_format: Option<i16>,
}

enum EnvelopeState {
    Complete(JwkEnvelope),
    Partial,
    PublicOnly,
}

impl JwkRow {
    fn envelope_state(&self) -> EnvelopeState {
        match (
            &self.private_key_ciphertext,
            &self.private_key_nonce,
            &self.private_key_kek_id,
            self.private_key_format,
        ) {
            (Some(ciphertext), Some(nonce), Some(kek_id), Some(format)) => {
                EnvelopeState::Complete(JwkEnvelope {
                    ciphertext: ciphertext.clone(),
                    nonce: nonce.clone(),
                    kek_id: kek_id.clone(),
                    format,
                })
            }
            (None, None, None, None) => EnvelopeState::PublicOnly,
            _ => EnvelopeState::Partial,
        }
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
struct SignerCacheKey {
    kid: String,
    kek_id: String,
    ciphertext: Vec<u8>,
}

struct CachedSigner {
    secret_key: Zeroizing<[u8; 32]>,
    public_key: [u8; 32],
    cached_at: Instant,
}

/// `KeyStore` backed by the `jwks` Postgres table.
#[derive(Clone)]
pub struct PgKeyStore {
    pool: PgPool,
    provider: SigningKeyEnvelopeProvider,
    signer_cache: Arc<RwLock<HashMap<SignerCacheKey, CachedSigner>>>,
    cache_ttl: Duration,
    cache_stale_grace: Duration,
}

impl PgKeyStore {
    /// Wrap a connection pool and the idp-only signing KEK provider (local
    /// keyring or OpenBao Transit with optional dual-read fallback).
    pub fn new(pool: PgPool, provider: impl Into<SigningKeyEnvelopeProvider>) -> Self {
        Self {
            pool,
            provider: provider.into(),
            signer_cache: Arc::new(RwLock::new(HashMap::new())),
            cache_ttl: DEFAULT_SIGNER_CACHE_TTL,
            cache_stale_grace: DEFAULT_SIGNER_CACHE_STALE_GRACE,
        }
    }

    /// Override the RAM signer cache TTL and transient-blip stale grace window.
    pub fn with_cache_policy(mut self, ttl: Duration, stale_grace: Duration) -> Self {
        self.cache_ttl = ttl;
        self.cache_stale_grace = stale_grace;
        self
    }

    /// Authenticate and atomically rewrap every signing-capable JWK row under
    /// the configured active KEK.
    ///
    /// The operator path is deliberately migration-free. It locks both the
    /// existing SQLx ledger and JWK table, requires the accepted final schema
    /// and immutable migration history, and rolls back every update when any
    /// row is partial, corrupt, or references an unavailable KEK.
    pub async fn rewrap_signing_envelopes(&self) -> StoreResult<SigningKekRewrapReport> {
        let mut transaction = self
            .pool
            .begin()
            .await
            .map_err(|_| rewrap_failure("transaction-begin"))?;

        let required_tables: bool = sqlx::query_scalar(
            "SELECT to_regclass('public._sqlx_migrations') IS NOT NULL \
                    AND to_regclass('public.jwks') IS NOT NULL",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(|_| rewrap_failure("schema-probe"))?;
        if !required_tables {
            return Err(rewrap_failure("required-schema-absent"));
        }

        // SHARE blocks migration ledger writers. SHARE ROW EXCLUSIVE blocks
        // INSERT/UPDATE/DELETE on jwks for the complete read-transform-write
        // transaction while still allowing ordinary public reads.
        sqlx::query("LOCK TABLE _sqlx_migrations IN SHARE MODE")
            .execute(&mut *transaction)
            .await
            .map_err(|_| rewrap_failure("migration-ledger-lock"))?;
        sqlx::query("LOCK TABLE jwks IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *transaction)
            .await
            .map_err(|_| rewrap_failure("jwk-table-lock"))?;

        validate_current_migration_ledger(&mut transaction).await?;
        let final_schema = has_final_jwk_schema(&mut transaction).await?;
        if !final_schema {
            return Err(rewrap_failure("final-jwk-schema-required"));
        }

        let rows = sqlx::query_as::<_, JwkRow>(
            "SELECT id, public_key, private_key_ciphertext, \
                    private_key_nonce, private_key_kek_id, private_key_format \
             FROM jwks ORDER BY created_at, id",
        )
        .fetch_all(&mut *transaction)
        .await
        .map_err(|_| rewrap_failure("row-read"))?;

        let mut report = SigningKekRewrapReport {
            active_kek_id: self.provider.active_id().to_owned(),
            total: rows.len(),
            signing: 0,
            rewrapped: 0,
            already_active: 0,
            public_only: 0,
        };

        for row in rows {
            let envelope = match row.envelope_state() {
                EnvelopeState::PublicOnly => {
                    report.public_only += 1;
                    continue;
                }
                EnvelopeState::Partial => return Err(rewrap_failure("partial-envelope")),
                EnvelopeState::Complete(envelope) => envelope,
            };
            report.signing += 1;

            let public = jwk::parse_public_key(&row.id, &row.public_key)
                .map(|key| key.public_key)
                .map_err(|_| rewrap_failure("public-jwk-invalid"))?;
            let replacement = match self.provider.rewrap(&row.id, &public, &envelope).await {
                Ok(Some(replacement)) => replacement,
                Ok(None) => {
                    report.already_active += 1;
                    continue;
                }
                Err(_) => return Err(rewrap_failure("envelope-invalid")),
            };

            let updated = sqlx::query(
                "UPDATE jwks \
                    SET private_key_ciphertext = $1, private_key_nonce = $2, \
                        private_key_kek_id = $3, private_key_format = $4 \
                  WHERE id = $5",
            )
            .bind(&replacement.ciphertext)
            .bind(&replacement.nonce)
            .bind(&replacement.kek_id)
            .bind(replacement.format)
            .bind(&row.id)
            .execute(&mut *transaction)
            .await
            .map_err(|_| rewrap_failure("row-update"))?;
            if updated.rows_affected() != 1 {
                return Err(rewrap_failure("row-update-count"));
            }
            report.rewrapped += 1;
        }

        let non_active: i64 = if self.provider.is_transit() {
            sqlx::query_scalar(
                "SELECT count(*) FROM jwks \
                  WHERE num_nonnulls( \
                            private_key_ciphertext, private_key_nonce, \
                            private_key_kek_id, private_key_format \
                        ) = 4 \
                    AND (private_key_format IS DISTINCT FROM $1 \
                         OR private_key_kek_id NOT LIKE 'transit:v%')",
            )
            .bind(FORMAT_V2)
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| rewrap_failure("active-kek-assertion"))?
        } else {
            sqlx::query_scalar(
                "SELECT count(*) FROM jwks \
                  WHERE num_nonnulls( \
                            private_key_ciphertext, private_key_nonce, \
                            private_key_kek_id, private_key_format \
                        ) = 4 \
                    AND private_key_kek_id IS DISTINCT FROM $1",
            )
            .bind(self.provider.active_id())
            .fetch_one(&mut *transaction)
            .await
            .map_err(|_| rewrap_failure("active-kek-assertion"))?
        };
        if non_active != 0 {
            return Err(rewrap_failure("non-active-envelope-remains"));
        }

        transaction
            .commit()
            .await
            .map_err(|_| rewrap_failure("transaction-commit"))?;
        Ok(report)
    }

    /// Authenticate every signing-capable row before the replica becomes
    /// ready, warming the RAM signer cache. Public-only history is left
    /// untouched and remains publishable without a KEK read.
    pub async fn validate_envelopes(&self) -> StoreResult<usize> {
        self.provider
            .verify_authority()
            .await
            .map_err(StoreError::new)?;
        let rows = sqlx::query_as::<_, JwkRow>(
            "SELECT id, public_key, private_key_ciphertext, \
                    private_key_nonce, private_key_kek_id, private_key_format \
             FROM jwks ORDER BY created_at",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::new)?;

        let mut validated = 0;
        for row in rows {
            match row.envelope_state() {
                EnvelopeState::PublicOnly => continue,
                EnvelopeState::Partial => {
                    return Err(row_failure("partial-envelope", &row.id, None, None));
                }
                EnvelopeState::Complete(envelope) => {
                    self.decrypt_row(&row, &envelope).await?;
                    validated += 1;
                }
            }
        }
        Ok(validated)
    }

    /// Generate a fresh Ed25519 key, persist only its public JWK and encrypted
    /// seed, and return it. The caller holds the active-signer transaction
    /// lock; the conflict adoption remains a fail-closed boundary for an
    /// externally inserted winner.
    async fn generate_and_store(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
    ) -> StoreResult<SigningKey> {
        use rand::RngCore;

        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *seed);
        let signer = Ed25519SigningKey::from_bytes(&seed);
        let secret = signer.to_bytes().to_vec();
        let public = signer.verifying_key().to_bytes();
        let kid = format!(
            "codewire-{}",
            time::OffsetDateTime::now_utc().unix_timestamp()
        );
        let public_json = jwk::encode_public_key(&kid, &public)
            .map_err(|_| row_failure("jwk-encoding", &kid, None, None))?;
        let envelope = self
            .provider
            .encrypt(&kid, &public, &secret)
            .await
            .map_err(StoreError::new)?;

        let inserted = sqlx::query(
            "INSERT INTO jwks \
                (id, public_key, private_key_ciphertext, \
                 private_key_nonce, private_key_kek_id, private_key_format, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, NOW()) \
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&kid)
        .bind(&public_json)
        .bind(&envelope.ciphertext)
        .bind(&envelope.nonce)
        .bind(&envelope.kek_id)
        .bind(envelope.format)
        .execute(&mut **transaction)
        .await
        .map_err(StoreError::new)?;

        if inserted.rows_affected() > 0 {
            self.cache_insert(&kid, &envelope, seed, public);
            return Ok(SigningKey {
                kid,
                secret_key: secret,
                public_key: public.to_vec(),
            });
        }

        // The winner's exact id is authoritative. A non-envelope winner is a
        // terminal compatibility violation; never replace it silently.
        let row = self
            .row_by_id(transaction, &kid)
            .await?
            .ok_or_else(|| row_failure("insert-winner-missing", &kid, None, None))?;
        self.signer_from_row(row).await
    }

    async fn row_by_id(
        &self,
        transaction: &mut Transaction<'_, Postgres>,
        kid: &str,
    ) -> StoreResult<Option<JwkRow>> {
        sqlx::query_as::<_, JwkRow>(
            "SELECT id, public_key, private_key_ciphertext, \
                    private_key_nonce, private_key_kek_id, private_key_format \
             FROM jwks WHERE id = $1",
        )
        .bind(kid)
        .fetch_optional(&mut **transaction)
        .await
        .map_err(StoreError::new)
    }

    async fn signer_from_row(&self, row: JwkRow) -> StoreResult<SigningKey> {
        match row.envelope_state() {
            EnvelopeState::Complete(envelope) => self.decrypt_row(&row, &envelope).await,
            EnvelopeState::Partial => Err(row_failure("partial-envelope", &row.id, None, None)),
            EnvelopeState::PublicOnly => {
                Err(row_failure("public-only-active-row", &row.id, None, None))
            }
        }
    }

    fn public_bytes(&self, row: &JwkRow) -> StoreResult<[u8; 32]> {
        let bytes = jwk::parse_public_key(&row.id, &row.public_key)
            .map(|key| key.public_key)
            .map_err(|_| row_failure("public-jwk-invalid", &row.id, None, None))?;
        bytes
            .as_slice()
            .try_into()
            .map_err(|_| row_failure("public-jwk-invalid", &row.id, None, None))
    }

    fn cache_lookup(
        &self,
        key: &SignerCacheKey,
        expected_public: &[u8; 32],
        max_age: Duration,
    ) -> Option<SigningKey> {
        let guard = self.signer_cache.read().ok()?;
        let entry = guard.get(key)?;
        if entry.public_key == *expected_public && entry.cached_at.elapsed() <= max_age {
            Some(SigningKey {
                kid: key.kid.clone(),
                secret_key: entry.secret_key.to_vec(),
                public_key: entry.public_key.to_vec(),
            })
        } else {
            None
        }
    }

    fn cache_insert(
        &self,
        kid: &str,
        envelope: &JwkEnvelope,
        seed: Zeroizing<[u8; 32]>,
        public_key: [u8; 32],
    ) {
        let Ok(mut guard) = self.signer_cache.write() else {
            return;
        };
        if guard.len() >= MAX_CACHED_SIGNERS {
            let grace = self.cache_stale_grace;
            guard.retain(|_, entry| entry.cached_at.elapsed() <= grace);
            if guard.len() >= MAX_CACHED_SIGNERS {
                guard.clear();
            }
        }
        guard.insert(
            SignerCacheKey {
                kid: kid.to_owned(),
                kek_id: envelope.kek_id.clone(),
                ciphertext: envelope.ciphertext.clone(),
            },
            CachedSigner {
                secret_key: seed,
                public_key,
                cached_at: Instant::now(),
            },
        );
    }

    async fn decrypt_row(&self, row: &JwkRow, envelope: &JwkEnvelope) -> StoreResult<SigningKey> {
        let public = self.public_bytes(row)?;
        let cache_key = SignerCacheKey {
            kid: row.id.clone(),
            kek_id: envelope.kek_id.clone(),
            ciphertext: envelope.ciphertext.clone(),
        };
        if let Some(cached) = self.cache_lookup(&cache_key, &public, self.cache_ttl) {
            return Ok(cached);
        }
        match self.provider.decrypt(&row.id, &public, envelope).await {
            Ok(seed) => {
                let signer = SigningKey {
                    kid: row.id.clone(),
                    secret_key: seed.to_vec(),
                    public_key: public.to_vec(),
                };
                self.cache_insert(&row.id, envelope, seed, public);
                Ok(signer)
            }
            Err(error) => {
                if error.is_transient_unavailable()
                    && let Some(stale) =
                        self.cache_lookup(&cache_key, &public, self.cache_stale_grace)
                {
                    tracing::warn!(
                        failure_class = error.failure_class(),
                        kid = %row.id,
                        kek_id = %envelope.kek_id,
                        "serving cached IdP signer during transient OpenBao blip"
                    );
                    return Ok(stale);
                }
                Err(StoreError::new(error))
            }
        }
    }
}

#[async_trait]
impl KeyStore for PgKeyStore {
    async fn active_signer(&self) -> StoreResult<SigningKey> {
        // The usual issuance path is a single read and must not serialize
        // every token mint behind first-key initialization.
        let row = sqlx::query_as::<_, JwkRow>(
            "SELECT id, public_key, private_key_ciphertext, \
                    private_key_nonce, private_key_kek_id, private_key_format \
             FROM jwks \
             WHERE private_key_ciphertext IS NOT NULL \
                OR private_key_nonce IS NOT NULL \
                OR private_key_kek_id IS NOT NULL \
                OR private_key_format IS NOT NULL \
             ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await
        .map_err(StoreError::new)?;
        if let Some(row) = row {
            return self.signer_from_row(row).await;
        }

        // A first signer needs a single durable winner. Re-check under the
        // transaction-scoped lock because another replica may have completed
        // initialization after the lock-free read above.
        let mut transaction = self.pool.begin().await.map_err(StoreError::new)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(ACTIVE_SIGNER_ADVISORY_LOCK_ID)
            .execute(&mut *transaction)
            .await
            .map_err(StoreError::new)?;
        let row = sqlx::query_as::<_, JwkRow>(
            "SELECT id, public_key, private_key_ciphertext, \
                    private_key_nonce, private_key_kek_id, private_key_format \
             FROM jwks \
             WHERE private_key_ciphertext IS NOT NULL \
                OR private_key_nonce IS NOT NULL \
                OR private_key_kek_id IS NOT NULL \
                OR private_key_format IS NOT NULL \
             ORDER BY created_at DESC LIMIT 1",
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(StoreError::new)?;
        let signer = match row {
            Some(row) => self.signer_from_row(row).await,
            None => {
                let registry_nonempty: bool =
                    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM jwks)")
                        .fetch_one(&mut *transaction)
                        .await
                        .map_err(StoreError::new)?;
                if registry_nonempty {
                    // The transaction lock means an existing registry with
                    // no signing envelope is conclusively public-only. Never
                    // manufacture a replacement key for that state.
                    Err(row_failure("no-signing-capable-row", "<none>", None, None))
                } else {
                    self.generate_and_store(&mut transaction).await
                }
            }
        }?;
        transaction.commit().await.map_err(StoreError::new)?;
        Ok(signer)
    }

    async fn public_jwks(&self) -> StoreResult<Vec<PublicJwk>> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT id, public_key FROM jwks ORDER BY created_at DESC")
                .fetch_all(&self.pool)
                .await
                .map_err(StoreError::new)?;
        // Preserve the existing publication posture: a malformed historical
        // public row is skipped, and private/envelope columns are never read.
        Ok(rows
            .iter()
            .filter_map(|(kid, value)| jwk::parse_public_key(kid, value).ok())
            .collect())
    }
}

fn row_failure(
    class: &'static str,
    kid: &str,
    kek_id: Option<&str>,
    format: Option<i16>,
) -> StoreError {
    let mut message = format!("jwk-envelope failure_class={class} kid={kid:?}");
    if let Some(kek_id) = kek_id {
        message.push_str(&format!(" kek_id={kek_id:?}"));
    }
    if let Some(format) = format {
        message.push_str(&format!(" format={format}"));
    }
    StoreError::new(message)
}

fn rewrap_failure(class: &'static str) -> StoreError {
    StoreError::new(format!("jwk-rewrap failure_class={class}"))
}

async fn validate_current_migration_ledger(conn: &mut PgConnection) -> StoreResult<()> {
    let migrator = application_migrator();
    if Migrate::dirty_version(&mut *conn, &migrator.table_name)
        .await
        .map_err(|_| rewrap_failure("migration-ledger-invalid"))?
        .is_some()
    {
        return Err(rewrap_failure("migration-ledger-invalid"));
    }
    let applied = Migrate::list_applied_migrations(&mut *conn, &migrator.table_name)
        .await
        .map_err(|_| rewrap_failure("migration-ledger-invalid"))?;
    let embedded_max = migrator
        .iter()
        .map(|migration| migration.version)
        .max()
        .ok_or_else(|| rewrap_failure("embedded-migrations-absent"))?;

    if applied.iter().any(|migration| {
        migration.version <= embedded_max && !migrator.version_exists(migration.version)
    }) {
        return Err(rewrap_failure("migration-ledger-invalid"));
    }
    for migration in migrator
        .iter()
        .filter(|migration| !migration.migration_type.is_down_migration())
    {
        let Some(applied_migration) = applied
            .iter()
            .find(|applied| applied.version == migration.version)
        else {
            return Err(rewrap_failure("migration-ledger-invalid"));
        };
        if migration.checksum != applied_migration.checksum {
            return Err(rewrap_failure("migration-ledger-invalid"));
        }
    }
    Ok(())
}

async fn has_final_jwk_schema(conn: &mut PgConnection) -> StoreResult<bool> {
    sqlx::query_scalar(
        r#"
        SELECT
            to_regclass('public.jwks') IS NOT NULL
            AND NOT EXISTS (
                SELECT 1
                  FROM information_schema.columns
                 WHERE table_schema = 'public'
                   AND table_name = 'jwks'
                   AND column_name = 'private_key'
            )
            AND EXISTS (
                SELECT 1
                  FROM information_schema.columns
                 WHERE table_schema = 'public'
                   AND table_name = 'jwks'
                   AND column_name = 'private_key_ciphertext'
                   AND data_type = 'bytea'
                   AND is_nullable = 'YES'
            )
            AND EXISTS (
                SELECT 1
                  FROM information_schema.columns
                 WHERE table_schema = 'public'
                   AND table_name = 'jwks'
                   AND column_name = 'private_key_nonce'
                   AND data_type = 'bytea'
                   AND is_nullable = 'YES'
            )
            AND EXISTS (
                SELECT 1
                  FROM information_schema.columns
                 WHERE table_schema = 'public'
                   AND table_name = 'jwks'
                   AND column_name = 'private_key_kek_id'
                   AND data_type = 'text'
                   AND is_nullable = 'YES'
            )
            AND EXISTS (
                SELECT 1
                  FROM information_schema.columns
                 WHERE table_schema = 'public'
                   AND table_name = 'jwks'
                   AND column_name = 'private_key_format'
                   AND data_type = 'smallint'
                   AND is_nullable = 'YES'
            )
            AND EXISTS (
                SELECT 1
                  FROM pg_constraint AS constraint_row
                  JOIN pg_class AS table_row
                    ON table_row.oid = constraint_row.conrelid
                  JOIN pg_namespace AS namespace_row
                    ON namespace_row.oid = table_row.relnamespace
                 WHERE namespace_row.nspname = 'public'
                   AND table_row.relname = 'jwks'
                   AND constraint_row.conname = 'jwks_private_key_envelope_shape_check'
                   AND constraint_row.contype = 'c'
                   AND constraint_row.convalidated
                   AND NOT constraint_row.condeferrable
                   AND NOT constraint_row.condeferred
                   AND NOT constraint_row.connoinherit
                   AND pg_get_constraintdef(constraint_row.oid, true) =
                       'CHECK (num_nonnulls(private_key_ciphertext, private_key_nonce, private_key_kek_id, private_key_format) = ANY (ARRAY[0, 4]))'
            )
        "#,
    )
    .fetch_one(conn)
    .await
    .map_err(|_| rewrap_failure("schema-validation"))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};

    use base64::Engine as _;

    use super::*;
    use crate::jwk_envelope::{EnvelopeError, TransitEnvelopeClient};

    struct CountingTransit {
        decrypt_calls: AtomicU64,
        fail_class: Mutex<Option<&'static str>>,
    }

    impl CountingTransit {
        fn new() -> Self {
            Self {
                decrypt_calls: AtomicU64::new(0),
                fail_class: Mutex::new(None),
            }
        }
    }

    #[async_trait]
    impl TransitEnvelopeClient for CountingTransit {
        async fn verify_authority(&self) -> Result<(), EnvelopeError> {
            Ok(())
        }

        async fn encrypt(
            &self,
            plaintext: &[u8; 32],
            context_b64: &str,
        ) -> Result<String, EnvelopeError> {
            let mut combined = Vec::from(plaintext.as_slice());
            combined.extend_from_slice(context_b64.as_bytes());
            Ok(format!(
                "vault:v1:{}",
                base64::engine::general_purpose::STANDARD.encode(combined)
            ))
        }

        async fn decrypt(
            &self,
            ciphertext: &str,
            context_b64: &str,
        ) -> Result<Zeroizing<[u8; 32]>, EnvelopeError> {
            self.decrypt_calls.fetch_add(1, Ordering::Relaxed);
            if let Some(class) = *self.fail_class.lock().unwrap() {
                return Err(EnvelopeError::keyring(class, None));
            }
            let payload = ciphertext
                .split_once(':')
                .and_then(|(_, rest)| rest.split_once(':'))
                .map(|(_, body)| body)
                .ok_or_else(|| EnvelopeError::keyring("invalid-openbao-ciphertext", None))?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(payload)
                .map_err(|_| EnvelopeError::keyring("openbao-decrypt-rejected", None))?;
            if decoded.len() < 32 || &decoded[32..] != context_b64.as_bytes() {
                return Err(EnvelopeError::keyring("openbao-decrypt-rejected", None));
            }
            let seed: [u8; 32] = decoded[..32].try_into().unwrap();
            Ok(Zeroizing::new(seed))
        }

        async fn rewrap(
            &self,
            ciphertext: &str,
            context_b64: &str,
        ) -> Result<String, EnvelopeError> {
            let seed = self.decrypt(ciphertext, context_b64).await?;
            self.encrypt(&seed, context_b64).await
        }
    }

    #[tokio::test]
    async fn signer_cache_avoids_hot_path_rtt_invalidates_on_rotation_and_tolerates_blips() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://127.0.0.1:1/unused")
            .unwrap();
        let transit = Arc::new(CountingTransit::new());
        let provider = SigningKeyEnvelopeProvider::transit(transit.clone(), None);
        let store = PgKeyStore::new(pool, provider.clone())
            .with_cache_policy(Duration::from_millis(60), Duration::from_secs(5));

        let seed = [42u8; 32];
        let public = Ed25519SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let public_json = jwk::encode_public_key("codewire-cache-1", &public).unwrap();
        let envelope = provider
            .encrypt("codewire-cache-1", &public, &seed)
            .await
            .unwrap();
        let row = JwkRow {
            id: "codewire-cache-1".into(),
            public_key: public_json,
            private_key_ciphertext: Some(envelope.ciphertext.clone()),
            private_key_nonce: Some(envelope.nonce.clone()),
            private_key_kek_id: Some(envelope.kek_id.clone()),
            private_key_format: Some(envelope.format),
        };

        // First decrypt misses cache and hits Transit once.
        let first = store.decrypt_row(&row, &envelope).await.unwrap();
        assert_eq!(first.secret_key, seed);
        assert_eq!(transit.decrypt_calls.load(Ordering::Relaxed), 1);

        // Subsequent hot-path decrypts hit RAM cache with zero Transit RTT.
        for _ in 0..5 {
            let cached = store.decrypt_row(&row, &envelope).await.unwrap();
            assert_eq!(cached.secret_key, seed);
        }
        assert_eq!(transit.decrypt_calls.load(Ordering::Relaxed), 1);

        // Wait past short TTL, then simulate a transient OpenBao blip: cached
        // signer is still served within the stale grace window.
        tokio::time::sleep(Duration::from_millis(80)).await;
        *transit.fail_class.lock().unwrap() = Some("openbao-decrypt-unavailable");
        let during_blip = store.decrypt_row(&row, &envelope).await.unwrap();
        assert_eq!(during_blip.secret_key, seed);
        assert_eq!(transit.decrypt_calls.load(Ordering::Relaxed), 2);

        // Non-transient rejection fails closed even within the grace window.
        *transit.fail_class.lock().unwrap() = Some("openbao-decrypt-rejected");
        assert!(store.decrypt_row(&row, &envelope).await.is_err());

        // Clear fault and rotate to a new key: cache key misses and unwraps new key.
        *transit.fail_class.lock().unwrap() = None;
        let seed2 = [99u8; 32];
        let public2 = Ed25519SigningKey::from_bytes(&seed2)
            .verifying_key()
            .to_bytes();
        let public_json2 = jwk::encode_public_key("codewire-cache-2", &public2).unwrap();
        let envelope2 = provider
            .encrypt("codewire-cache-2", &public2, &seed2)
            .await
            .unwrap();
        let row2 = JwkRow {
            id: "codewire-cache-2".into(),
            public_key: public_json2,
            private_key_ciphertext: Some(envelope2.ciphertext.clone()),
            private_key_nonce: Some(envelope2.nonce.clone()),
            private_key_kek_id: Some(envelope2.kek_id.clone()),
            private_key_format: Some(envelope2.format),
        };
        let rotated = store.decrypt_row(&row2, &envelope2).await.unwrap();
        assert_eq!(rotated.secret_key, seed2);
    }
}
