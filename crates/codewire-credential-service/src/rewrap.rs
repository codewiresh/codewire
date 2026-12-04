//! Value-blind batch KEK rewrap across all PostgreSQL credential and
//! application envelope tables (#7042).
//!
//! Each row's wrapped DEK is sent only to `KekProvider::rewrap` (OpenBao
//! Transit `/rewrap`). Ciphertext and nonce bytes are never read, DEKs are
//! never unwrapped, and plaintext secret material never enters memory. Every
//! update is an atomic per-row compare-and-swap (CAS) so concurrent live
//! writers are never clobbered.

use std::cmp::Ordering;

use codewire_protected_store::secret_envelope::{
    DekContext, KekProvider, KekProviderKind, TenantSecretScope, WRAPPED_DEK_FORMAT_V1, WrappedDek,
};
use serde::Serialize;
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

/// The single Transit key name used across both credential and application
/// OpenBao Transit mounts.
pub const EXPECTED_TRANSIT_KEY_NAME: &str = "tenant-dek";

const MAX_BINARY_WRAPPED_DEK_BYTES: usize = 65_536;
const MIN_TEXT_WRAPPED_DEK_BYTES: usize = 12;
const MAX_TEXT_WRAPPED_DEK_BYTES: usize = 4_096;

/// Closed, value-blind failure classes for batch KEK rewrap. Never carries
/// tenant IDs, credential IDs, SQL text, URLs, ciphertexts, or wrapped DEKs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RewrapError {
    #[error("credential-kek-rewrap failure_class=required-schema-absent")]
    RequiredSchemaAbsent,
    #[error("credential-kek-rewrap failure_class=credential-authority-unavailable")]
    CredentialAuthorityUnavailable,
    #[error("credential-kek-rewrap failure_class=application-authority-unavailable")]
    ApplicationAuthorityUnavailable,
    #[error("credential-kek-rewrap failure_class=database-query-failed")]
    DatabaseQueryFailed,
    #[error("credential-kek-rewrap failure_class=rewrap-incomplete")]
    Incomplete,
}

impl RewrapError {
    pub fn failure_class(self) -> &'static str {
        match self {
            Self::RequiredSchemaAbsent => "required-schema-absent",
            Self::CredentialAuthorityUnavailable => "credential-authority-unavailable",
            Self::ApplicationAuthorityUnavailable => "application-authority-unavailable",
            Self::DatabaseQueryFailed => "database-query-failed",
            Self::Incomplete => "rewrap-incomplete",
        }
    }
}

/// Strictly value-blind per-table counts from one batch KEK rewrap pass.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TableRewrapCounts {
    pub scanned: usize,
    pub rewrapped: usize,
    pub already_current: usize,
    pub skipped_non_matching: usize,
    pub skipped_in_flight: usize,
    pub skipped_concurrent: usize,
    pub failed: usize,
}

impl TableRewrapCounts {
    pub fn skipped(&self) -> usize {
        self.already_current
            + self.skipped_non_matching
            + self.skipped_in_flight
            + self.skipped_concurrent
    }

    fn add_assign(&mut self, other: &Self) {
        self.scanned += other.scanned;
        self.rewrapped += other.rewrapped;
        self.already_current += other.already_current;
        self.skipped_non_matching += other.skipped_non_matching;
        self.skipped_in_flight += other.skipped_in_flight;
        self.skipped_concurrent += other.skipped_concurrent;
        self.failed += other.failed;
    }

    fn serializable(&self) -> SerializableTableCounts {
        SerializableTableCounts {
            scanned: self.scanned,
            rewrapped: self.rewrapped,
            skipped: self.skipped(),
            already_current: self.already_current,
            skipped_non_matching: self.skipped_non_matching,
            skipped_in_flight: self.skipped_in_flight,
            skipped_concurrent: self.skipped_concurrent,
            failed: self.failed,
        }
    }
}

#[derive(Serialize)]
struct SerializableTableCounts {
    scanned: usize,
    rewrapped: usize,
    skipped: usize,
    already_current: usize,
    skipped_non_matching: usize,
    skipped_in_flight: usize,
    skipped_concurrent: usize,
    failed: usize,
}

/// Strictly value-blind report across all credential and application KEK
/// envelope tables. Contains only static table names and integer counts.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct KekRewrapReport {
    pub platform_credential_material: TableRewrapCounts,
    pub platform_credential_refresh_material: TableRewrapCounts,
    pub platform_placeholder_keys: TableRewrapCounts,
    pub platform_local_placeholder_roots: TableRewrapCounts,
    pub platform_interception_cas: TableRewrapCounts,
    pub tenant_secret_deks: TableRewrapCounts,
    pub tenant_secret_kek_canary: TableRewrapCounts,
}

impl KekRewrapReport {
    pub fn totals(&self) -> TableRewrapCounts {
        let mut total = TableRewrapCounts::default();
        for counts in [
            &self.platform_credential_material,
            &self.platform_credential_refresh_material,
            &self.platform_placeholder_keys,
            &self.platform_local_placeholder_roots,
            &self.platform_interception_cas,
            &self.tenant_secret_deks,
            &self.tenant_secret_kek_canary,
        ] {
            total.add_assign(counts);
        }
        total
    }

    /// Render a single-line, strictly value-blind JSON summary report.
    pub fn format_json(&self) -> String {
        #[derive(Serialize)]
        struct Tables {
            platform_credential_material: SerializableTableCounts,
            platform_credential_refresh_material: SerializableTableCounts,
            platform_placeholder_keys: SerializableTableCounts,
            platform_local_placeholder_roots: SerializableTableCounts,
            platform_interception_cas: SerializableTableCounts,
            tenant_secret_deks: SerializableTableCounts,
            tenant_secret_kek_canary: SerializableTableCounts,
        }
        #[derive(Serialize)]
        struct Payload {
            event: &'static str,
            totals: SerializableTableCounts,
            tables: Tables,
        }

        let payload = Payload {
            event: "credential-kek-rewrap",
            totals: self.totals().serializable(),
            tables: Tables {
                platform_credential_material: self.platform_credential_material.serializable(),
                platform_credential_refresh_material: self
                    .platform_credential_refresh_material
                    .serializable(),
                platform_placeholder_keys: self.platform_placeholder_keys.serializable(),
                platform_local_placeholder_roots: self
                    .platform_local_placeholder_roots
                    .serializable(),
                platform_interception_cas: self.platform_interception_cas.serializable(),
                tenant_secret_deks: self.tenant_secret_deks.serializable(),
                tenant_secret_kek_canary: self.tenant_secret_kek_canary.serializable(),
            },
        };
        serde_json::to_string(&payload).expect("static value-blind counts serialize to JSON")
    }
}

/// Rewrap every KEK-sealed credential and application envelope in PostgreSQL
/// using each authority's dedicated `KekProvider::rewrap` endpoint.
///
/// The two authorities remain strictly separated: credential tables use only
/// `credential_provider`, and application-secret tables use only
/// `application_provider`. Every row update uses optimistic CAS and never
/// holds a table lock across OpenBao calls.
pub async fn rewrap_all_envelopes(
    pool: &PgPool,
    credential_provider: &dyn KekProvider,
    application_provider: &dyn KekProvider,
) -> Result<KekRewrapReport, RewrapError> {
    verify_required_tables(pool).await?;

    let _credential_authority = credential_provider
        .authority_id()
        .await
        .map_err(|_| RewrapError::CredentialAuthorityUnavailable)?;
    let application_authority = application_provider
        .authority_id()
        .await
        .map_err(|_| RewrapError::ApplicationAuthorityUnavailable)?;

    let report = KekRewrapReport {
        platform_credential_material: rewrap_credential_material(pool, credential_provider).await?,
        platform_credential_refresh_material: rewrap_refresh_material(pool, credential_provider)
            .await?,
        platform_placeholder_keys: rewrap_placeholder_keys(pool, credential_provider).await?,
        platform_local_placeholder_roots: rewrap_local_placeholder_roots(pool, credential_provider)
            .await?,
        platform_interception_cas: rewrap_interception_cas(pool, credential_provider).await?,
        tenant_secret_deks: rewrap_tenant_secret_deks(pool, application_provider).await?,
        tenant_secret_kek_canary: rewrap_tenant_secret_canary(
            pool,
            application_provider,
            application_authority.as_deref(),
        )
        .await?,
    };

    Ok(report)
}

async fn verify_required_tables(pool: &PgPool) -> Result<(), RewrapError> {
    let present: bool = sqlx::query_scalar(
        "SELECT to_regclass('public.platform_credentials') IS NOT NULL \
            AND to_regclass('public.platform_credential_material') IS NOT NULL \
            AND to_regclass('public.platform_credential_refresh_attempts') IS NOT NULL \
            AND to_regclass('public.platform_credential_refresh_material') IS NOT NULL \
            AND to_regclass('public.environments') IS NOT NULL \
            AND to_regclass('public.platform_placeholder_keys') IS NOT NULL \
            AND to_regclass('public.platform_local_placeholder_roots') IS NOT NULL \
            AND to_regclass('public.platform_interception_cas') IS NOT NULL \
            AND to_regclass('public.tenant_secret_deks') IS NOT NULL \
            AND to_regclass('public.tenant_secret_kek_canary') IS NOT NULL",
    )
    .fetch_one(pool)
    .await
    .map_err(|_| RewrapError::DatabaseQueryFailed)?;

    if !present {
        return Err(RewrapError::RequiredSchemaAbsent);
    }
    Ok(())
}

enum RewrapCandidate {
    Ready(WrappedDek),
    SkippedNonMatching,
    Corrupt,
}

enum RewrapRowOutcome {
    Rewrapped(WrappedDek),
    AlreadyCurrent,
    SkippedNonMatching,
    Failed,
}

struct PersistedWrapped<'a> {
    provider_name: &'a str,
    key_name: &'a str,
    key_version: i64,
    wrapped_dek: &'a [u8],
    wrapped_format: i16,
}

fn prepare_wrapped(
    persisted: &PersistedWrapped<'_>,
    expected_provider: KekProviderKind,
    max_len: usize,
) -> RewrapCandidate {
    let Some(persisted_provider) = KekProviderKind::from_persisted(persisted.provider_name) else {
        return RewrapCandidate::Corrupt;
    };
    if persisted_provider != expected_provider || persisted.key_name != EXPECTED_TRANSIT_KEY_NAME {
        return RewrapCandidate::SkippedNonMatching;
    }
    let Ok(version) = u32::try_from(persisted.key_version) else {
        return RewrapCandidate::Corrupt;
    };
    if version == 0
        || persisted.wrapped_format != WRAPPED_DEK_FORMAT_V1
        || persisted.wrapped_dek.is_empty()
        || persisted.wrapped_dek.len() > max_len
    {
        return RewrapCandidate::Corrupt;
    }
    RewrapCandidate::Ready(WrappedDek {
        provider: persisted_provider,
        key_name: persisted.key_name.to_owned(),
        key_version: version,
        ciphertext: persisted.wrapped_dek.to_vec(),
        nonce: None,
        format: persisted.wrapped_format,
    })
}

async fn rewrap_one(
    provider: &dyn KekProvider,
    context: &DekContext,
    persisted: &PersistedWrapped<'_>,
    max_len: usize,
) -> RewrapRowOutcome {
    let wrapped = match prepare_wrapped(persisted, provider.kind(), max_len) {
        RewrapCandidate::Ready(wrapped) => wrapped,
        RewrapCandidate::SkippedNonMatching => return RewrapRowOutcome::SkippedNonMatching,
        RewrapCandidate::Corrupt => return RewrapRowOutcome::Failed,
    };

    let Ok(rewrapped) = provider.rewrap(context, &wrapped).await else {
        return RewrapRowOutcome::Failed;
    };

    if rewrapped.provider != provider.kind()
        || rewrapped.key_name != wrapped.key_name
        || rewrapped.format != WRAPPED_DEK_FORMAT_V1
        || rewrapped.nonce.is_some()
        || rewrapped.ciphertext.is_empty()
        || rewrapped.ciphertext.len() > max_len
    {
        return RewrapRowOutcome::Failed;
    }

    match rewrapped.key_version.cmp(&wrapped.key_version) {
        Ordering::Greater => RewrapRowOutcome::Rewrapped(rewrapped),
        Ordering::Equal => RewrapRowOutcome::AlreadyCurrent,
        // Never allow a KEK provider to downgrade a wrapped DEK to an older version.
        Ordering::Less => RewrapRowOutcome::Failed,
    }
}

fn owner_context(user_id: Option<String>, organization_id: Option<String>) -> Option<DekContext> {
    match (user_id, organization_id) {
        (Some(scope_id), None) => Some(DekContext {
            scope: TenantSecretScope::User,
            scope_id,
        }),
        (None, Some(scope_id)) => Some(DekContext {
            scope: TenantSecretScope::Organization,
            scope_id,
        }),
        _ => None,
    }
}

fn record_cas_result(counts: &mut TableRewrapCounts, result: Result<u64, sqlx::Error>) {
    match result {
        Ok(1) => counts.rewrapped += 1,
        Ok(0) => counts.skipped_concurrent += 1,
        Ok(_) | Err(_) => counts.failed += 1,
    }
}

#[derive(FromRow)]
struct CredentialMaterialRow {
    credential_id: String,
    material_generation: i64,
    kek_provider: String,
    key_name: String,
    key_version: i64,
    wrapped_dek: Vec<u8>,
    wrapped_format: i16,
    user_id: Option<String>,
    organization_id: Option<String>,
}

async fn rewrap_credential_material(
    pool: &PgPool,
    provider: &dyn KekProvider,
) -> Result<TableRewrapCounts, RewrapError> {
    let rows: Vec<CredentialMaterialRow> = sqlx::query_as(
        "SELECT m.credential_id, m.material_generation, m.kek_provider, m.key_name, \
                m.key_version, m.wrapped_dek, m.wrapped_format, c.user_id, c.organization_id \
           FROM public.platform_credential_material AS m \
           JOIN public.platform_credentials AS c ON c.id = m.credential_id \
          ORDER BY m.credential_id",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| RewrapError::DatabaseQueryFailed)?;

    let mut counts = TableRewrapCounts {
        scanned: rows.len(),
        ..TableRewrapCounts::default()
    };
    for row in rows {
        let Some(context) = owner_context(row.user_id, row.organization_id) else {
            counts.failed += 1;
            continue;
        };
        match rewrap_one(
            provider,
            &context,
            &PersistedWrapped {
                provider_name: &row.kek_provider,
                key_name: &row.key_name,
                key_version: row.key_version,
                wrapped_dek: &row.wrapped_dek,
                wrapped_format: row.wrapped_format,
            },
            MAX_BINARY_WRAPPED_DEK_BYTES,
        )
        .await
        {
            RewrapRowOutcome::Rewrapped(rewrapped) => {
                let updated = sqlx::query(
                    "UPDATE public.platform_credential_material \
                        SET key_version = $1, wrapped_dek = $2, wrapped_format = $3 \
                      WHERE credential_id = $4 \
                        AND material_generation = $5 \
                        AND kek_provider = $6 \
                        AND key_name = $7 \
                        AND key_version = $8 \
                        AND wrapped_dek = $9 \
                        AND wrapped_format = $10",
                )
                .bind(i64::from(rewrapped.key_version))
                .bind(&rewrapped.ciphertext)
                .bind(rewrapped.format)
                .bind(&row.credential_id)
                .bind(row.material_generation)
                .bind(&row.kek_provider)
                .bind(&row.key_name)
                .bind(row.key_version)
                .bind(&row.wrapped_dek)
                .bind(row.wrapped_format)
                .execute(pool)
                .await
                .map(|result| result.rows_affected());
                record_cas_result(&mut counts, updated);
            }
            RewrapRowOutcome::AlreadyCurrent => counts.already_current += 1,
            RewrapRowOutcome::SkippedNonMatching => counts.skipped_non_matching += 1,
            RewrapRowOutcome::Failed => counts.failed += 1,
        }
    }
    Ok(counts)
}

#[derive(FromRow)]
struct RefreshMaterialRow {
    attempt_id: Uuid,
    kek_provider: String,
    key_name: String,
    key_version: i64,
    wrapped_dek: Vec<u8>,
    wrapped_format: i16,
    is_staged: bool,
    user_id: Option<String>,
    organization_id: Option<String>,
}

async fn rewrap_refresh_material(
    pool: &PgPool,
    provider: &dyn KekProvider,
) -> Result<TableRewrapCounts, RewrapError> {
    let rows: Vec<RefreshMaterialRow> = sqlx::query_as(
        "SELECT rm.attempt_id, rm.kek_provider, rm.key_name, rm.key_version, \
                rm.wrapped_dek, rm.wrapped_format, \
                (rm.ciphertext IS NOT NULL) AS is_staged, \
                c.user_id, c.organization_id \
           FROM public.platform_credential_refresh_material AS rm \
           JOIN public.platform_credential_refresh_attempts AS a \
             ON a.attempt_id = rm.attempt_id \
           JOIN public.platform_credentials AS c \
             ON c.id = a.credential_id \
          ORDER BY rm.attempt_id",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| RewrapError::DatabaseQueryFailed)?;

    let mut counts = TableRewrapCounts {
        scanned: rows.len(),
        ..TableRewrapCounts::default()
    };
    for row in rows {
        // Reserved/started attempts bind their in-memory wrapped DEK until
        // `stage_oauth_refresh` matches it; never mutate them in flight.
        if !row.is_staged {
            counts.skipped_in_flight += 1;
            continue;
        }
        let Some(context) = owner_context(row.user_id, row.organization_id) else {
            counts.failed += 1;
            continue;
        };
        match rewrap_one(
            provider,
            &context,
            &PersistedWrapped {
                provider_name: &row.kek_provider,
                key_name: &row.key_name,
                key_version: row.key_version,
                wrapped_dek: &row.wrapped_dek,
                wrapped_format: row.wrapped_format,
            },
            MAX_BINARY_WRAPPED_DEK_BYTES,
        )
        .await
        {
            RewrapRowOutcome::Rewrapped(rewrapped) => {
                let updated = sqlx::query(
                    "UPDATE public.platform_credential_refresh_material \
                        SET key_version = $1, wrapped_dek = $2, wrapped_format = $3 \
                      WHERE attempt_id = $4 \
                        AND ciphertext IS NOT NULL \
                        AND kek_provider = $5 \
                        AND key_name = $6 \
                        AND key_version = $7 \
                        AND wrapped_dek = $8 \
                        AND wrapped_format = $9",
                )
                .bind(i64::from(rewrapped.key_version))
                .bind(&rewrapped.ciphertext)
                .bind(rewrapped.format)
                .bind(row.attempt_id)
                .bind(&row.kek_provider)
                .bind(&row.key_name)
                .bind(row.key_version)
                .bind(&row.wrapped_dek)
                .bind(row.wrapped_format)
                .execute(pool)
                .await
                .map(|result| result.rows_affected());
                record_cas_result(&mut counts, updated);
            }
            RewrapRowOutcome::AlreadyCurrent => counts.already_current += 1,
            RewrapRowOutcome::SkippedNonMatching => counts.skipped_non_matching += 1,
            RewrapRowOutcome::Failed => counts.failed += 1,
        }
    }
    Ok(counts)
}

#[derive(FromRow)]
struct PlaceholderKeyRow {
    environment_id: String,
    org_id: String,
    kek_provider: String,
    key_name: String,
    key_version: i64,
    wrapped_dek: Vec<u8>,
    wrapped_format: i16,
}

async fn rewrap_placeholder_keys(
    pool: &PgPool,
    provider: &dyn KekProvider,
) -> Result<TableRewrapCounts, RewrapError> {
    let rows: Vec<PlaceholderKeyRow> = sqlx::query_as(
        "SELECT pk.environment_id, e.org_id, pk.kek_provider, pk.key_name, \
                pk.key_version, pk.wrapped_dek, pk.wrapped_format \
           FROM public.platform_placeholder_keys AS pk \
           JOIN public.environments AS e ON e.id = pk.environment_id \
          ORDER BY pk.environment_id",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| RewrapError::DatabaseQueryFailed)?;

    let mut counts = TableRewrapCounts {
        scanned: rows.len(),
        ..TableRewrapCounts::default()
    };
    for row in rows {
        let context = DekContext {
            scope: TenantSecretScope::Organization,
            scope_id: row.org_id,
        };
        match rewrap_one(
            provider,
            &context,
            &PersistedWrapped {
                provider_name: &row.kek_provider,
                key_name: &row.key_name,
                key_version: row.key_version,
                wrapped_dek: &row.wrapped_dek,
                wrapped_format: row.wrapped_format,
            },
            MAX_BINARY_WRAPPED_DEK_BYTES,
        )
        .await
        {
            RewrapRowOutcome::Rewrapped(rewrapped) => {
                let updated = sqlx::query(
                    "UPDATE public.platform_placeholder_keys \
                        SET key_version = $1, wrapped_dek = $2, wrapped_format = $3 \
                      WHERE environment_id = $4 \
                        AND kek_provider = $5 \
                        AND key_name = $6 \
                        AND key_version = $7 \
                        AND wrapped_dek = $8 \
                        AND wrapped_format = $9",
                )
                .bind(i64::from(rewrapped.key_version))
                .bind(&rewrapped.ciphertext)
                .bind(rewrapped.format)
                .bind(&row.environment_id)
                .bind(&row.kek_provider)
                .bind(&row.key_name)
                .bind(row.key_version)
                .bind(&row.wrapped_dek)
                .bind(row.wrapped_format)
                .execute(pool)
                .await
                .map(|result| result.rows_affected());
                record_cas_result(&mut counts, updated);
            }
            RewrapRowOutcome::AlreadyCurrent => counts.already_current += 1,
            RewrapRowOutcome::SkippedNonMatching => counts.skipped_non_matching += 1,
            RewrapRowOutcome::Failed => counts.failed += 1,
        }
    }
    Ok(counts)
}

#[derive(FromRow)]
struct LocalPlaceholderRootRow {
    user_id: String,
    kek_provider: String,
    key_name: String,
    key_version: i64,
    wrapped_dek: Vec<u8>,
    wrapped_format: i16,
}

async fn rewrap_local_placeholder_roots(
    pool: &PgPool,
    provider: &dyn KekProvider,
) -> Result<TableRewrapCounts, RewrapError> {
    let rows: Vec<LocalPlaceholderRootRow> = sqlx::query_as(
        "SELECT user_id, kek_provider, key_name, key_version, wrapped_dek, wrapped_format \
           FROM public.platform_local_placeholder_roots \
          ORDER BY user_id",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| RewrapError::DatabaseQueryFailed)?;

    let mut counts = TableRewrapCounts {
        scanned: rows.len(),
        ..TableRewrapCounts::default()
    };
    for row in rows {
        let context = DekContext {
            scope: TenantSecretScope::User,
            scope_id: row.user_id.clone(),
        };
        match rewrap_one(
            provider,
            &context,
            &PersistedWrapped {
                provider_name: &row.kek_provider,
                key_name: &row.key_name,
                key_version: row.key_version,
                wrapped_dek: &row.wrapped_dek,
                wrapped_format: row.wrapped_format,
            },
            MAX_BINARY_WRAPPED_DEK_BYTES,
        )
        .await
        {
            RewrapRowOutcome::Rewrapped(rewrapped) => {
                let updated = sqlx::query(
                    "UPDATE public.platform_local_placeholder_roots \
                        SET key_version = $1, wrapped_dek = $2, wrapped_format = $3 \
                      WHERE user_id = $4 \
                        AND kek_provider = $5 \
                        AND key_name = $6 \
                        AND key_version = $7 \
                        AND wrapped_dek = $8 \
                        AND wrapped_format = $9",
                )
                .bind(i64::from(rewrapped.key_version))
                .bind(&rewrapped.ciphertext)
                .bind(rewrapped.format)
                .bind(&row.user_id)
                .bind(&row.kek_provider)
                .bind(&row.key_name)
                .bind(row.key_version)
                .bind(&row.wrapped_dek)
                .bind(row.wrapped_format)
                .execute(pool)
                .await
                .map(|result| result.rows_affected());
                record_cas_result(&mut counts, updated);
            }
            RewrapRowOutcome::AlreadyCurrent => counts.already_current += 1,
            RewrapRowOutcome::SkippedNonMatching => counts.skipped_non_matching += 1,
            RewrapRowOutcome::Failed => counts.failed += 1,
        }
    }
    Ok(counts)
}

#[derive(FromRow)]
struct InterceptionCaRow {
    pod_uid: String,
    key_pod_uid: Option<String>,
    kek_provider: String,
    key_name: String,
    key_version: i64,
    wrapped_dek: Vec<u8>,
    wrapped_format: i16,
}

async fn rewrap_interception_cas(
    pool: &PgPool,
    provider: &dyn KekProvider,
) -> Result<TableRewrapCounts, RewrapError> {
    let rows: Vec<InterceptionCaRow> = sqlx::query_as(
        "SELECT pod_uid, key_pod_uid, kek_provider, key_name, key_version, \
                wrapped_dek, wrapped_format \
           FROM public.platform_interception_cas \
          ORDER BY pod_uid",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| RewrapError::DatabaseQueryFailed)?;

    let mut counts = TableRewrapCounts {
        scanned: rows.len(),
        ..TableRewrapCounts::default()
    };
    for row in rows {
        let key_pod_uid = row.key_pod_uid.as_deref().unwrap_or(&row.pod_uid);
        let Ok(context) = DekContext::interception_ca(key_pod_uid) else {
            counts.failed += 1;
            continue;
        };
        match rewrap_one(
            provider,
            &context,
            &PersistedWrapped {
                provider_name: &row.kek_provider,
                key_name: &row.key_name,
                key_version: row.key_version,
                wrapped_dek: &row.wrapped_dek,
                wrapped_format: row.wrapped_format,
            },
            MAX_BINARY_WRAPPED_DEK_BYTES,
        )
        .await
        {
            RewrapRowOutcome::Rewrapped(rewrapped) => {
                let updated = sqlx::query(
                    "UPDATE public.platform_interception_cas \
                        SET key_version = $1, wrapped_dek = $2, wrapped_format = $3 \
                      WHERE pod_uid = $4 \
                        AND kek_provider = $5 \
                        AND key_name = $6 \
                        AND key_version = $7 \
                        AND wrapped_dek = $8 \
                        AND wrapped_format = $9",
                )
                .bind(i64::from(rewrapped.key_version))
                .bind(&rewrapped.ciphertext)
                .bind(rewrapped.format)
                .bind(&row.pod_uid)
                .bind(&row.kek_provider)
                .bind(&row.key_name)
                .bind(row.key_version)
                .bind(&row.wrapped_dek)
                .bind(row.wrapped_format)
                .execute(pool)
                .await
                .map(|result| result.rows_affected());
                record_cas_result(&mut counts, updated);
            }
            RewrapRowOutcome::AlreadyCurrent => counts.already_current += 1,
            RewrapRowOutcome::SkippedNonMatching => counts.skipped_non_matching += 1,
            RewrapRowOutcome::Failed => counts.failed += 1,
        }
    }
    Ok(counts)
}

#[derive(FromRow)]
struct TenantSecretDekRow {
    dek_id: String,
    scope: String,
    scope_id: String,
    provider: String,
    key_name: String,
    key_version: i64,
    wrapped_dek: String,
    format: i16,
    revision: i64,
}

fn wrapped_text(rewrapped: &WrappedDek) -> Option<String> {
    let text = String::from_utf8(rewrapped.ciphertext.clone()).ok()?;
    if text.len() < MIN_TEXT_WRAPPED_DEK_BYTES || text.len() > MAX_TEXT_WRAPPED_DEK_BYTES {
        return None;
    }
    Some(text)
}

async fn rewrap_tenant_secret_deks(
    pool: &PgPool,
    provider: &dyn KekProvider,
) -> Result<TableRewrapCounts, RewrapError> {
    let rows: Vec<TenantSecretDekRow> = sqlx::query_as(
        "SELECT dek_id, scope, scope_id, provider, key_name, key_version, \
                wrapped_dek, format, revision \
           FROM public.tenant_secret_deks \
          ORDER BY dek_id",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| RewrapError::DatabaseQueryFailed)?;

    let mut counts = TableRewrapCounts {
        scanned: rows.len(),
        ..TableRewrapCounts::default()
    };
    for row in rows {
        let scope = match row.scope.as_str() {
            "org" => TenantSecretScope::Organization,
            "user" => TenantSecretScope::User,
            _ => {
                counts.failed += 1;
                continue;
            }
        };
        let context = DekContext {
            scope,
            scope_id: row.scope_id,
        };
        match rewrap_one(
            provider,
            &context,
            &PersistedWrapped {
                provider_name: &row.provider,
                key_name: &row.key_name,
                key_version: row.key_version,
                wrapped_dek: row.wrapped_dek.as_bytes(),
                wrapped_format: row.format,
            },
            MAX_TEXT_WRAPPED_DEK_BYTES,
        )
        .await
        {
            RewrapRowOutcome::Rewrapped(rewrapped) => {
                let Some(next_wrapped) = wrapped_text(&rewrapped) else {
                    counts.failed += 1;
                    continue;
                };
                let updated = sqlx::query(
                    "UPDATE public.tenant_secret_deks \
                        SET key_version = $1, wrapped_dek = $2, format = $3, \
                            revision = revision + 1, updated_at = now() \
                      WHERE dek_id = $4 \
                        AND provider = $5 \
                        AND key_name = $6 \
                        AND key_version = $7 \
                        AND wrapped_dek = $8 \
                        AND format = $9 \
                        AND revision = $10",
                )
                .bind(i64::from(rewrapped.key_version))
                .bind(&next_wrapped)
                .bind(rewrapped.format)
                .bind(&row.dek_id)
                .bind(&row.provider)
                .bind(&row.key_name)
                .bind(row.key_version)
                .bind(&row.wrapped_dek)
                .bind(row.format)
                .bind(row.revision)
                .execute(pool)
                .await
                .map(|result| result.rows_affected());
                record_cas_result(&mut counts, updated);
            }
            RewrapRowOutcome::AlreadyCurrent => counts.already_current += 1,
            RewrapRowOutcome::SkippedNonMatching => counts.skipped_non_matching += 1,
            RewrapRowOutcome::Failed => counts.failed += 1,
        }
    }
    Ok(counts)
}

#[derive(FromRow)]
struct TenantSecretCanaryRow {
    provider: String,
    key_name: String,
    key_version: i64,
    wrapped_dek: String,
    format: i16,
    expected_authority_id: String,
}

async fn rewrap_tenant_secret_canary(
    pool: &PgPool,
    provider: &dyn KekProvider,
    application_authority_id: Option<&str>,
) -> Result<TableRewrapCounts, RewrapError> {
    let rows: Vec<TenantSecretCanaryRow> = sqlx::query_as(
        "SELECT provider, key_name, key_version, wrapped_dek, format, expected_authority_id \
           FROM public.tenant_secret_kek_canary \
          WHERE singleton = true",
    )
    .fetch_all(pool)
    .await
    .map_err(|_| RewrapError::DatabaseQueryFailed)?;

    let mut counts = TableRewrapCounts {
        scanned: rows.len(),
        ..TableRewrapCounts::default()
    };
    let context = DekContext::canary();
    for row in rows {
        match KekProviderKind::from_persisted(&row.provider) {
            Some(kind) if kind != provider.kind() => {
                counts.skipped_non_matching += 1;
                continue;
            }
            None => {
                counts.failed += 1;
                continue;
            }
            Some(_) => {}
        }
        if row.key_name != EXPECTED_TRANSIT_KEY_NAME {
            counts.skipped_non_matching += 1;
            continue;
        }
        if let Some(actual) = application_authority_id
            && row.expected_authority_id != actual
        {
            counts.failed += 1;
            continue;
        }
        match rewrap_one(
            provider,
            &context,
            &PersistedWrapped {
                provider_name: &row.provider,
                key_name: &row.key_name,
                key_version: row.key_version,
                wrapped_dek: row.wrapped_dek.as_bytes(),
                wrapped_format: row.format,
            },
            MAX_TEXT_WRAPPED_DEK_BYTES,
        )
        .await
        {
            RewrapRowOutcome::Rewrapped(rewrapped) => {
                let Some(next_wrapped) = wrapped_text(&rewrapped) else {
                    counts.failed += 1;
                    continue;
                };
                let updated = sqlx::query(
                    "UPDATE public.tenant_secret_kek_canary \
                        SET key_version = $1, wrapped_dek = $2, format = $3, \
                            updated_at = now() \
                      WHERE singleton = true \
                        AND provider = $4 \
                        AND key_name = $5 \
                        AND key_version = $6 \
                        AND wrapped_dek = $7 \
                        AND format = $8",
                )
                .bind(i64::from(rewrapped.key_version))
                .bind(&next_wrapped)
                .bind(rewrapped.format)
                .bind(&row.provider)
                .bind(&row.key_name)
                .bind(row.key_version)
                .bind(&row.wrapped_dek)
                .bind(row.format)
                .execute(pool)
                .await
                .map(|result| result.rows_affected());
                record_cas_result(&mut counts, updated);
            }
            RewrapRowOutcome::AlreadyCurrent => counts.already_current += 1,
            RewrapRowOutcome::SkippedNonMatching => counts.skipped_non_matching += 1,
            RewrapRowOutcome::Failed => counts.failed += 1,
        }
    }
    Ok(counts)
}

#[cfg(test)]
mod tests;
