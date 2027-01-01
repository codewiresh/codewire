//! Core domain logic for Codewire Artifacts (`docs/dev/ARTIFACTS.md`, #8074).
//!
//! Security boundaries:
//! - Every operation checks `organizations.artifacts_enabled = TRUE` on the
//!   server against the owning `org_id` (never a client-chosen switcher).
//! - In-sandbox uploads (`PublishCaller::Sandbox`) derive `org_id`,
//!   `creator_user_id`, and `source_environment_id` strictly from the verified
//!   `SandboxPrincipal` and never trust client-supplied identity fields.
//! - Unauthorized reads/downloads/sends return a uniform `NotFound` so callers
//!   cannot probe artifact existence, owning organization, or org-gate state.

pub mod classify;
#[cfg(test)]
mod database_tests;
pub mod storage;

use std::sync::Arc;

use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org::user_org_role;
use codewire_server_core::sandbox_api_token::SandboxPrincipal;
use codewire_server_core::{AppError, AppResult};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use time::OffsetDateTime;

use crate::api::ApiState;
use crate::api::environment_daemon::environment_daemon_bridge_client_core;
use crate::api::organizations::resolve_create_organization;
use crate::worker::loops::Leadership;

use self::classify::{
    ArtifactRenderKind, ArtifactVisibility, DEFAULT_COMPLETION_MEMORY_BUDGET_BYTES,
    DEFAULT_ORG_QUOTA_BYTES, MAX_ARTIFACT_BYTES, MAX_CHUNK_BYTES, MAX_CONCURRENT_ORG_UPLOADS,
    classify_content, sanitize_filename, sanitize_publisher_label, sanitize_title,
    validate_destination_path,
};
use self::storage::ArtifactStore;

const DAEMON_WRITE_CHUNK_BYTES: usize = 64 * 1024;
const DEFAULT_LIST_LIMIT: i64 = 100;
const MAX_LIST_LIMIT: i64 = 200;
const COMPLETION_MEMORY_UNIT_BYTES: usize = 64 * 1024;
const COMPLETION_MEMORY_ACQUIRE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Global byte-budget semaphore bounding concurrent in-memory artifact
/// reassembly across `complete_upload_core` calls on one orchestration
/// replica.
pub struct ArtifactCompletionMemoryLimiter {
    budget_bytes: usize,
    max_permits: u32,
    acquire_timeout: std::time::Duration,
    semaphore: Arc<tokio::sync::Semaphore>,
}

impl Default for ArtifactCompletionMemoryLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_COMPLETION_MEMORY_BUDGET_BYTES)
    }
}

impl ArtifactCompletionMemoryLimiter {
    pub fn new(budget_bytes: usize) -> Self {
        Self::with_timeout(budget_bytes, COMPLETION_MEMORY_ACQUIRE_TIMEOUT)
    }

    pub fn with_timeout(budget_bytes: usize, acquire_timeout: std::time::Duration) -> Self {
        let budget = budget_bytes.max(COMPLETION_MEMORY_UNIT_BYTES);
        let max_permits = u32::try_from(budget.div_ceil(COMPLETION_MEMORY_UNIT_BYTES))
            .unwrap_or(u32::MAX)
            .max(1);
        Self {
            budget_bytes: budget,
            max_permits,
            acquire_timeout,
            semaphore: Arc::new(tokio::sync::Semaphore::new(max_permits as usize)),
        }
    }

    pub fn budget_bytes(&self) -> usize {
        self.budget_bytes
    }

    fn permits_for_bytes(&self, bytes: usize) -> u32 {
        if bytes == 0 {
            return 0;
        }
        u32::try_from(bytes.div_ceil(COMPLETION_MEMORY_UNIT_BYTES))
            .unwrap_or(self.max_permits)
            .clamp(1, self.max_permits)
    }

    pub async fn acquire(
        &self,
        bytes: usize,
    ) -> AppResult<Option<tokio::sync::OwnedSemaphorePermit>> {
        let permits = self.permits_for_bytes(bytes);
        if permits == 0 {
            return Ok(None);
        }
        let permit = tokio::time::timeout(
            self.acquire_timeout,
            Arc::clone(&self.semaphore).acquire_many_owned(permits),
        )
        .await
        .map_err(|_| AppError::Coded {
            status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
            code: "artifact_completion_busy",
            detail: "artifact completion memory budget is currently saturated; retry shortly"
                .into(),
        })?
        .map_err(|_| AppError::InternalMsg("artifact completion limiter closed".into()))?;
        Ok(Some(permit))
    }
}

#[derive(Clone, Debug)]
pub enum PublishCaller {
    User(AuthUser),
    Sandbox(SandboxPrincipal),
}

impl PublishCaller {
    fn user_id(&self) -> &str {
        match self {
            Self::User(user) => &user.user_id,
            Self::Sandbox(sandbox) => &sandbox.creator_user_id,
        }
    }
}

#[derive(Clone, Debug)]
pub struct BeginUploadInput {
    pub org_id: String,
    pub artifact_id: String,
    pub filename: String,
    pub title: String,
    pub expected_size_bytes: i64,
    pub publisher_label: String,
    pub session_id: String,
}

#[derive(Clone, Debug)]
pub struct BeginUploadOutput {
    pub upload_id: String,
    pub artifact_id: String,
    pub version_number: i32,
    pub max_chunk_bytes: i32,
}

#[derive(Clone, Debug)]
pub struct ArtifactSummaryRecord {
    pub id: String,
    pub org_id: String,
    pub creator_user_id: String,
    pub creator_display_name: String,
    pub title: String,
    pub visibility: ArtifactVisibility,
    pub latest_version: i32,
    pub latest_filename: String,
    pub latest_content_type: String,
    pub latest_render_kind: ArtifactRenderKind,
    pub latest_size_bytes: i64,
    pub latest_publisher_label: String,
    pub source_environment_id: String,
    pub source_environment_name: String,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

#[derive(Clone, Debug)]
pub struct ArtifactVersionRecord {
    pub id: String,
    pub artifact_id: String,
    pub version_number: i32,
    pub filename: String,
    pub content_type: String,
    pub render_kind: ArtifactRenderKind,
    pub size_bytes: i64,
    pub sha256: String,
    pub object_key: String,
    pub source_environment_id: String,
    pub source_environment_name: String,
    pub source_session_id: String,
    pub publisher_label: String,
    pub created_by_user_id: String,
    pub created_by_display_name: String,
    pub created_at: OffsetDateTime,
    pub committed_at: OffsetDateTime,
}

impl ArtifactVersionRecord {
    pub fn viewer_path(&self) -> String {
        format!("/a/{}/{}", self.artifact_id, self.version_number)
    }
}

#[derive(Clone, Debug)]
pub struct CompleteUploadOutput {
    pub artifact: ArtifactSummaryRecord,
    pub version: ArtifactVersionRecord,
    pub viewer_path: String,
    pub viewer_url: String,
}

#[derive(Clone, Debug)]
pub struct GetVersionOutput {
    pub artifact: ArtifactSummaryRecord,
    pub version: ArtifactVersionRecord,
    pub versions: Vec<ArtifactVersionRecord>,
    pub can_share: bool,
    pub org_name: String,
    pub org_slug: String,
}

#[derive(Clone, Debug)]
pub struct DownloadVersionOutput {
    pub version: ArtifactVersionRecord,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct SendToSandboxOutput {
    pub target_environment_id: String,
    pub destination_path: String,
    pub bytes_written: i64,
    pub sha256: String,
}

fn require_store(store: Option<&Arc<dyn ArtifactStore>>) -> AppResult<&Arc<dyn ArtifactStore>> {
    store.ok_or_else(|| AppError::Coded {
        status: axum::http::StatusCode::PRECONDITION_FAILED,
        code: "artifacts_storage_unconfigured",
        detail: "artifact object storage is not configured on this deployment".into(),
    })
}

fn part_object_key(object_key: &str, part_index: usize) -> String {
    format!("{object_key}.part.{part_index:04}")
}

fn hex_sha256(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

async fn require_org_artifacts_enabled(pool: &PgPool, org_id: &str) -> AppResult<()> {
    let enabled: Option<bool> = sqlx::query_scalar(
        "SELECT artifacts_enabled FROM organizations \
         WHERE id = $1 AND deletion_state = 'active' AND suspended_at IS NULL",
    )
    .bind(org_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to read organization gate");
        AppError::InternalMsg("failed to verify organization artifacts gate".into())
    })?;
    if enabled != Some(true) {
        return Err(AppError::Coded {
            status: axum::http::StatusCode::FORBIDDEN,
            code: "artifacts_disabled",
            detail: "Artifacts is not enabled for this organization".into(),
        });
    }
    Ok(())
}

async fn verify_session_for_environment(
    pool: &PgPool,
    environment_id: &str,
    session_id: &str,
) -> AppResult<Option<String>> {
    let trimmed = session_id.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM environment_sessions WHERE id = $1 AND environment_id = $2)",
    )
    .bind(trimmed)
    .bind(environment_id)
    .fetch_one(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to verify session provenance");
        AppError::InternalMsg("failed to verify session provenance".into())
    })?;
    Ok(exists.then(|| trimmed.to_owned()))
}

async fn lock_org_artifact_quota(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: &str,
) -> AppResult<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('artifacts-quota:' || $1, 0))")
        .bind(org_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "artifacts: failed to acquire org quota advisory lock");
            AppError::InternalMsg("failed to serialize organization artifact quota".into())
        })?;
    Ok(())
}

async fn org_artifact_quota_usage(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: &str,
) -> AppResult<(i64, i64)> {
    let row = sqlx::query(
        r#"SELECT
               COALESCE(SUM(
                   CASE
                       WHEN state = 'uploading' THEN GREATEST(size_bytes, expected_size_bytes)
                       ELSE size_bytes
                   END
               ), 0)::bigint AS reserved_bytes,
               COUNT(*) FILTER (WHERE state = 'uploading')::bigint AS active_uploads
           FROM artifact_versions
           WHERE org_id = $1 AND state IN ('committed', 'uploading')"#,
    )
    .bind(org_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to calculate org storage usage");
        AppError::InternalMsg("failed to check organization artifact quota".into())
    })?;
    let reserved_bytes: i64 = row.try_get("reserved_bytes").map_err(AppError::from)?;
    let active_uploads: i64 = row.try_get("active_uploads").map_err(AppError::from)?;
    Ok((reserved_bytes, active_uploads))
}

pub async fn begin_upload_core(
    pool: &PgPool,
    store: Option<&Arc<dyn ArtifactStore>>,
    caller: &PublishCaller,
    input: BeginUploadInput,
) -> AppResult<BeginUploadOutput> {
    let _ = require_store(store)?;
    let filename = sanitize_filename(&input.filename)?;
    let title = sanitize_title(&input.title, &filename)?;
    let publisher_label = sanitize_publisher_label(&input.publisher_label)?;

    if input.expected_size_bytes < 0 || input.expected_size_bytes > MAX_ARTIFACT_BYTES {
        return Err(AppError::BadRequest(
            format!("artifact size must be between 0 and {MAX_ARTIFACT_BYTES} bytes").into(),
        ));
    }

    let (org_id, creator_user_id, source_env_id, source_env_name, verified_session_id) =
        match caller {
            PublishCaller::Sandbox(sandbox) => {
                require_org_artifacts_enabled(pool, &sandbox.org_id).await?;
                let env_name: Option<String> = sqlx::query_scalar(
                    "SELECT name FROM environments WHERE id = $1 AND org_id = $2",
                )
                .bind(&sandbox.environment_id)
                .bind(&sandbox.org_id)
                .fetch_optional(pool)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "artifacts: failed to read source environment name");
                    AppError::InternalMsg("failed to read source environment".into())
                })?;
                let session_id = verify_session_for_environment(
                    pool,
                    &sandbox.environment_id,
                    &input.session_id,
                )
                .await?;
                (
                    sandbox.org_id.clone(),
                    sandbox.creator_user_id.clone(),
                    Some(sandbox.environment_id.clone()),
                    env_name,
                    session_id,
                )
            }
            PublishCaller::User(user) => {
                let org_id = resolve_create_organization(pool, user, &input.org_id).await?;
                require_org_artifacts_enabled(pool, &org_id).await?;
                (org_id, user.user_id.clone(), None, None, None)
            }
        };

    let mut tx = pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to start upload transaction");
        AppError::InternalMsg("failed to begin artifact upload".into())
    })?;

    // Serialize quota admission and active-upload capping per organization
    // before locking any artifact row so concurrent reservations cannot race.
    lock_org_artifact_quota(&mut tx, &org_id).await?;
    let (reserved_bytes, active_uploads) = org_artifact_quota_usage(&mut tx, &org_id).await?;
    if active_uploads >= MAX_CONCURRENT_ORG_UPLOADS {
        return Err(AppError::Coded {
            status: axum::http::StatusCode::TOO_MANY_REQUESTS,
            code: "artifact_concurrent_uploads_exceeded",
            detail: format!(
                "organization already has {MAX_CONCURRENT_ORG_UPLOADS} concurrent artifact uploads in progress"
            )
            .into(),
        });
    }
    if reserved_bytes.saturating_add(input.expected_size_bytes) > DEFAULT_ORG_QUOTA_BYTES {
        return Err(AppError::Coded {
            status: axum::http::StatusCode::INSUFFICIENT_STORAGE,
            code: "artifact_quota_exceeded",
            detail: "organization artifact storage quota exceeded".into(),
        });
    }

    let existing_id = input.artifact_id.trim();
    let (artifact_id, version_number) = if existing_id.is_empty() {
        let new_artifact_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            r#"INSERT INTO artifacts (id, org_id, creator_user_id, title, visibility, latest_version)
               VALUES ($1, $2, $3, $4, 'private', 0)"#,
        )
        .bind(&new_artifact_id)
        .bind(&org_id)
        .bind(&creator_user_id)
        .bind(&title)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "artifacts: failed to insert artifact row");
            AppError::InternalMsg("failed to create artifact".into())
        })?;
        (new_artifact_id, 1_i32)
    } else {
        let row = sqlx::query(
            "SELECT org_id, creator_user_id FROM artifacts \
             WHERE id = $1 AND deleted_at IS NULL FOR UPDATE",
        )
        .bind(existing_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "artifacts: failed to lock existing artifact");
            AppError::InternalMsg("failed to lock artifact".into())
        })?;
        let Some(row) = row else {
            return Err(AppError::NotFound("artifact not found".into()));
        };
        let row_org_id: String = row.try_get("org_id").map_err(AppError::from)?;
        let row_creator_id: String = row.try_get("creator_user_id").map_err(AppError::from)?;
        if row_org_id != org_id || row_creator_id != creator_user_id {
            return Err(AppError::NotFound("artifact not found".into()));
        }
        // A SandboxPrincipal may only append versions to or retitle artifacts
        // exclusively produced by its own environment.
        if let PublishCaller::Sandbox(sandbox) = caller {
            let owned_by_sandbox: bool = sqlx::query_scalar(
                "SELECT COUNT(*) > 0 \
                        AND BOOL_AND(source_environment_id IS NOT NULL AND source_environment_id = $2) \
                 FROM artifact_versions \
                 WHERE artifact_id = $1",
            )
            .bind(existing_id)
            .bind(&sandbox.environment_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "artifacts: failed to verify sandbox artifact ownership");
                AppError::InternalMsg("failed to verify artifact ownership".into())
            })?;
            if !owned_by_sandbox {
                return Err(AppError::NotFound("artifact not found".into()));
            }
        }
        let next_version: i32 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(version_number), 0) + 1 FROM artifact_versions WHERE artifact_id = $1",
        )
        .bind(existing_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "artifacts: failed to compute next version");
            AppError::InternalMsg("failed to allocate artifact version".into())
        })?;
        if !input.title.trim().is_empty() {
            sqlx::query("UPDATE artifacts SET title = $2, updated_at = NOW() WHERE id = $1")
                .bind(existing_id)
                .bind(&title)
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "artifacts: failed to update artifact title");
                    AppError::InternalMsg("failed to update artifact".into())
                })?;
        }
        (existing_id.to_owned(), next_version)
    };

    let upload_id = uuid::Uuid::new_v4().to_string();
    let object_key = format!("orgs/{org_id}/artifacts/{artifact_id}/v{version_number}/{upload_id}");

    sqlx::query(
        r#"INSERT INTO artifact_versions (
               id, artifact_id, org_id, version_number, state, filename,
               content_type, render_kind, size_bytes, expected_size_bytes, sha256, object_key,
               source_environment_id, source_environment_name, source_session_id,
               publisher_label, created_by_user_id
           )
           VALUES (
               $1, $2, $3, $4, 'uploading', $5,
               'application/octet-stream', 'download', 0, $6, '', $7,
               $8, $9, $10,
               $11, $12
           )"#,
    )
    .bind(&upload_id)
    .bind(&artifact_id)
    .bind(&org_id)
    .bind(version_number)
    .bind(&filename)
    .bind(input.expected_size_bytes)
    .bind(&object_key)
    .bind(&source_env_id)
    .bind(&source_env_name)
    .bind(&verified_session_id)
    .bind(&publisher_label)
    .bind(&creator_user_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to insert artifact_versions row");
        AppError::InternalMsg("failed to begin artifact version".into())
    })?;

    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to commit begin_upload");
        AppError::InternalMsg("failed to commit artifact upload reservation".into())
    })?;

    Ok(BeginUploadOutput {
        upload_id,
        artifact_id,
        version_number,
        max_chunk_bytes: MAX_CHUNK_BYTES as i32,
    })
}

async fn authorize_upload_version_caller(
    pool: &PgPool,
    caller: &PublishCaller,
    org_id: &str,
    owner_user_id: &str,
    source_environment_id: Option<&str>,
) -> AppResult<()> {
    if owner_user_id != caller.user_id() {
        return Err(AppError::NotFound("artifact upload not found".into()));
    }
    match caller {
        PublishCaller::Sandbox(sandbox) => {
            if sandbox.org_id != org_id
                || source_environment_id != Some(sandbox.environment_id.as_str())
            {
                return Err(AppError::NotFound("artifact upload not found".into()));
            }
        }
        PublishCaller::User(user) => {
            user_org_role(pool, user, org_id)
                .await?
                .ok_or_else(|| AppError::NotFound("artifact upload not found".into()))?;
        }
    }
    Ok(())
}

pub async fn upload_chunk_core(
    pool: &PgPool,
    store: Option<&Arc<dyn ArtifactStore>>,
    caller: &PublishCaller,
    upload_id: &str,
    offset: i64,
    data: Vec<u8>,
) -> AppResult<i64> {
    let store = require_store(store)?;
    if data.is_empty() || data.len() > MAX_CHUNK_BYTES {
        return Err(AppError::BadRequest(
            format!("chunk size must be between 1 and {MAX_CHUNK_BYTES} bytes").into(),
        ));
    }
    if offset < 0 || !(offset as usize).is_multiple_of(MAX_CHUNK_BYTES) {
        return Err(AppError::BadRequest(
            format!("chunk offset must be a non-negative multiple of {MAX_CHUNK_BYTES}").into(),
        ));
    }

    let row = sqlx::query(
        "SELECT org_id, created_by_user_id, source_environment_id, state, size_bytes, \
                expected_size_bytes, object_key \
         FROM artifact_versions WHERE id = $1",
    )
    .bind(upload_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to load upload row");
        AppError::InternalMsg("failed to load artifact upload".into())
    })?;
    let Some(row) = row else {
        return Err(AppError::NotFound("artifact upload not found".into()));
    };

    let org_id: String = row.try_get("org_id").map_err(AppError::from)?;
    let owner_user_id: String = row.try_get("created_by_user_id").map_err(AppError::from)?;
    let source_environment_id: Option<String> = row
        .try_get("source_environment_id")
        .map_err(AppError::from)?;
    let state: String = row.try_get("state").map_err(AppError::from)?;
    let current_size: i64 = row.try_get("size_bytes").map_err(AppError::from)?;
    let expected_size_bytes: i64 = row.try_get("expected_size_bytes").map_err(AppError::from)?;
    let object_key: String = row.try_get("object_key").map_err(AppError::from)?;

    authorize_upload_version_caller(
        pool,
        caller,
        &org_id,
        &owner_user_id,
        source_environment_id.as_deref(),
    )
    .await?;
    require_org_artifacts_enabled(pool, &org_id).await?;

    if state != "uploading" {
        return Err(AppError::BadRequest("artifact upload is not active".into()));
    }
    if offset != current_size {
        return Err(AppError::BadRequest(
            format!("expected chunk offset {current_size}, got {offset}").into(),
        ));
    }
    let new_size = current_size
        .checked_add(data.len() as i64)
        .ok_or_else(|| AppError::BadRequest("artifact size overflow".into()))?;
    if new_size > MAX_ARTIFACT_BYTES {
        return Err(AppError::BadRequest(
            format!("artifact exceeds maximum size of {MAX_ARTIFACT_BYTES} bytes").into(),
        ));
    }
    if new_size > expected_size_bytes {
        return Err(AppError::BadRequest(
            format!(
                "uploaded bytes ({new_size}) exceed declared expected_size_bytes ({expected_size_bytes})"
            )
            .into(),
        ));
    }

    let part_index = (offset as usize) / MAX_CHUNK_BYTES;
    let part_key = part_object_key(&object_key, part_index);
    store.put_object(&part_key, data).await.map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to write chunk to object store");
        AppError::InternalMsg("failed to store artifact chunk".into())
    })?;

    let updated = sqlx::query(
        "UPDATE artifact_versions SET size_bytes = $2 \
         WHERE id = $1 AND state = 'uploading' AND size_bytes = $3 AND $2 <= expected_size_bytes",
    )
    .bind(upload_id)
    .bind(new_size)
    .bind(current_size)
    .execute(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to advance uploaded byte count");
        AppError::InternalMsg("failed to record artifact chunk".into())
    })?;
    if updated.rows_affected() != 1 {
        return Err(AppError::BadRequest(
            "concurrent upload modification detected; retry upload".into(),
        ));
    }
    Ok(new_size)
}

pub async fn complete_upload_core(
    pool: &PgPool,
    store: Option<&Arc<dyn ArtifactStore>>,
    completion_limiter: &ArtifactCompletionMemoryLimiter,
    frontend_url: &str,
    caller: &PublishCaller,
    upload_id: &str,
    expected_sha256: &str,
) -> AppResult<CompleteUploadOutput> {
    let store = require_store(store)?;
    let expected_sha256 = expected_sha256.trim().to_ascii_lowercase();
    if !valid_sha256_hex(&expected_sha256) {
        return Err(AppError::BadRequest(
            "expected_sha256 must be a 64-character lowercase hex SHA-256 digest".into(),
        ));
    }

    let row = sqlx::query(
        "SELECT artifact_id, org_id, version_number, state, filename, size_bytes, \
                expected_size_bytes, object_key, created_by_user_id, source_environment_id \
         FROM artifact_versions WHERE id = $1",
    )
    .bind(upload_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to load upload for completion");
        AppError::InternalMsg("failed to load artifact upload".into())
    })?;
    let Some(row) = row else {
        return Err(AppError::NotFound("artifact upload not found".into()));
    };

    let artifact_id: String = row.try_get("artifact_id").map_err(AppError::from)?;
    let org_id: String = row.try_get("org_id").map_err(AppError::from)?;
    let version_number: i32 = row.try_get("version_number").map_err(AppError::from)?;
    let state: String = row.try_get("state").map_err(AppError::from)?;
    let filename: String = row.try_get("filename").map_err(AppError::from)?;
    let size_bytes: i64 = row.try_get("size_bytes").map_err(AppError::from)?;
    let expected_size_bytes: i64 = row.try_get("expected_size_bytes").map_err(AppError::from)?;
    let object_key: String = row.try_get("object_key").map_err(AppError::from)?;
    let owner_user_id: String = row.try_get("created_by_user_id").map_err(AppError::from)?;
    let source_environment_id: Option<String> = row
        .try_get("source_environment_id")
        .map_err(AppError::from)?;

    authorize_upload_version_caller(
        pool,
        caller,
        &org_id,
        &owner_user_id,
        source_environment_id.as_deref(),
    )
    .await?;
    require_org_artifacts_enabled(pool, &org_id).await?;

    if state != "uploading" {
        return Err(AppError::BadRequest("artifact upload is not active".into()));
    }
    if size_bytes != expected_size_bytes {
        return Err(AppError::BadRequest(
            format!(
                "uploaded size ({size_bytes} bytes) does not match declared expected_size_bytes ({expected_size_bytes} bytes)"
            )
            .into(),
        ));
    }

    let part_count = if size_bytes == 0 {
        0
    } else {
        (size_bytes as usize).div_ceil(MAX_CHUNK_BYTES)
    };

    // Hold a byte-budget permit across staged-part reads, reassembly, and
    // final PUT so concurrent completions cannot OOM this replica.
    let (actual_sha256, content_type, render_kind) = {
        let _memory_permit = completion_limiter.acquire(size_bytes as usize).await?;
        let assembled = if part_count == 0 {
            Vec::new()
        } else if part_count == 1 {
            let part_key = part_object_key(&object_key, 0);
            store
                .get_object(&part_key)
                .await
                .map_err(|e| {
                    tracing::error!(error = %e, "artifacts: failed to read staged part");
                    AppError::InternalMsg("failed to read staged artifact part".into())
                })?
                .ok_or_else(|| {
                    AppError::BadRequest("missing staged artifact chunk; restart upload".into())
                })?
        } else {
            let mut buf = Vec::with_capacity(size_bytes as usize);
            for idx in 0..part_count {
                let part_key = part_object_key(&object_key, idx);
                let Some(chunk) = store.get_object(&part_key).await.map_err(|e| {
                    tracing::error!(error = %e, "artifacts: failed to read staged part");
                    AppError::InternalMsg("failed to read staged artifact part".into())
                })?
                else {
                    return Err(AppError::BadRequest(
                        "missing staged artifact chunk; restart upload".into(),
                    ));
                };
                buf.extend_from_slice(&chunk);
            }
            buf
        };

        if assembled.len() as i64 != size_bytes {
            return Err(AppError::BadRequest(
                "uploaded byte length mismatch; restart upload".into(),
            ));
        }

        let actual_sha256 = hex_sha256(&assembled);
        if actual_sha256 != expected_sha256 {
            return Err(AppError::BadRequest(
                format!("SHA-256 mismatch: expected {expected_sha256}, computed {actual_sha256}")
                    .into(),
            ));
        }

        let (content_type, render_kind) = classify_content(&filename, &assembled);

        // Durable write to final object_key before committing the DB row.
        store
            .put_object(&object_key, assembled)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "artifacts: failed to write final object");
                AppError::InternalMsg("failed to persist artifact bytes".into())
            })?;

        (actual_sha256, content_type, render_kind)
    };

    let mut tx = pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to start commit tx");
        AppError::InternalMsg("failed to commit artifact version".into())
    })?;

    // Acquire the org quota advisory lock before locking version/artifact rows
    // (same lock order as begin_upload_core) and re-verify size and org quota.
    lock_org_artifact_quota(&mut tx, &org_id).await?;

    let locked = sqlx::query(
        "SELECT state, size_bytes, expected_size_bytes \
         FROM artifact_versions WHERE id = $1 FOR UPDATE",
    )
    .bind(upload_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to lock version row for commit");
        AppError::InternalMsg("failed to commit artifact version".into())
    })?;
    let Some(locked) = locked else {
        return Err(AppError::NotFound("artifact upload not found".into()));
    };
    let tx_state: String = locked.try_get("state").map_err(AppError::from)?;
    let tx_size_bytes: i64 = locked.try_get("size_bytes").map_err(AppError::from)?;
    let tx_expected_size_bytes: i64 = locked
        .try_get("expected_size_bytes")
        .map_err(AppError::from)?;
    if tx_state != "uploading" {
        return Err(AppError::BadRequest(
            "artifact upload is no longer active".into(),
        ));
    }
    if tx_size_bytes != tx_expected_size_bytes || tx_size_bytes != size_bytes {
        let _ = tx.rollback().await;
        let _ = store.delete_object(&object_key).await;
        return Err(AppError::BadRequest(
            "uploaded size does not match declared expected_size_bytes".into(),
        ));
    }

    let (reserved_bytes, _) = org_artifact_quota_usage(&mut tx, &org_id).await?;
    if reserved_bytes > DEFAULT_ORG_QUOTA_BYTES {
        let _ = tx.rollback().await;
        let _ = store.delete_object(&object_key).await;
        return Err(AppError::Coded {
            status: axum::http::StatusCode::INSUFFICIENT_STORAGE,
            code: "artifact_quota_exceeded",
            detail: "organization artifact storage quota exceeded".into(),
        });
    }

    let updated = sqlx::query(
        r#"UPDATE artifact_versions
           SET state = 'committed',
               content_type = $2,
               render_kind = $3,
               sha256 = $4,
               committed_at = NOW()
           WHERE id = $1 AND state = 'uploading' AND size_bytes = expected_size_bytes"#,
    )
    .bind(upload_id)
    .bind(content_type)
    .bind(render_kind.as_db())
    .bind(&actual_sha256)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to commit version row");
        AppError::InternalMsg("failed to commit artifact version".into())
    })?;
    if updated.rows_affected() != 1 {
        return Err(AppError::BadRequest(
            "artifact upload is no longer active".into(),
        ));
    }

    sqlx::query(
        r#"UPDATE artifacts
           SET latest_version = GREATEST(latest_version, $2),
               updated_at = NOW()
           WHERE id = $1"#,
    )
    .bind(&artifact_id)
    .bind(version_number)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to update latest_version");
        AppError::InternalMsg("failed to update artifact latest version".into())
    })?;

    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to commit complete_upload tx");
        AppError::InternalMsg("failed to commit artifact".into())
    })?;

    // Best-effort cleanup of staged part objects.
    for idx in 0..part_count {
        let part_key = part_object_key(&object_key, idx);
        if let Err(e) = store.delete_object(&part_key).await {
            tracing::warn!(error = %e, part_key = %part_key, "artifacts: failed to delete staged part");
        }
    }

    let artifact = load_artifact_summary(pool, &artifact_id).await?;
    let version = load_committed_version(pool, &artifact_id, version_number).await?;
    let viewer_path = version.viewer_path();
    let viewer_url = if frontend_url.trim().is_empty() {
        viewer_path.clone()
    } else {
        format!("{}{}", frontend_url.trim_end_matches('/'), viewer_path)
    };

    Ok(CompleteUploadOutput {
        artifact,
        version,
        viewer_path,
        viewer_url,
    })
}

pub async fn abort_upload_core(
    pool: &PgPool,
    store: Option<&Arc<dyn ArtifactStore>>,
    caller: &PublishCaller,
    upload_id: &str,
) -> AppResult<()> {
    let row = sqlx::query(
        "SELECT org_id, created_by_user_id, source_environment_id, state, size_bytes, object_key \
         FROM artifact_versions WHERE id = $1",
    )
    .bind(upload_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to load upload for abort");
        AppError::InternalMsg("failed to load artifact upload".into())
    })?;
    let Some(row) = row else {
        return Ok(());
    };
    let org_id: String = row.try_get("org_id").map_err(AppError::from)?;
    let owner_user_id: String = row.try_get("created_by_user_id").map_err(AppError::from)?;
    let source_environment_id: Option<String> = row
        .try_get("source_environment_id")
        .map_err(AppError::from)?;
    let state: String = row.try_get("state").map_err(AppError::from)?;
    let size_bytes: i64 = row.try_get("size_bytes").map_err(AppError::from)?;
    let object_key: String = row.try_get("object_key").map_err(AppError::from)?;

    authorize_upload_version_caller(
        pool,
        caller,
        &org_id,
        &owner_user_id,
        source_environment_id.as_deref(),
    )
    .await?;
    if state != "uploading" {
        return Ok(());
    }

    sqlx::query(
        "UPDATE artifact_versions SET state = 'aborted' WHERE id = $1 AND state = 'uploading'",
    )
    .bind(upload_id)
    .execute(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to mark upload aborted");
        AppError::InternalMsg("failed to abort artifact upload".into())
    })?;

    if let Some(store) = store {
        let part_count = (size_bytes.max(0) as usize).div_ceil(MAX_CHUNK_BYTES);
        for idx in 0..part_count {
            let _ = store
                .delete_object(&part_object_key(&object_key, idx))
                .await;
        }
        let _ = store.delete_object(&object_key).await;
    }
    Ok(())
}

struct AuthorizedArtifact {
    summary: ArtifactSummaryRecord,
    org_name: String,
    org_slug: String,
    can_share: bool,
}

/// Live authorization check for reading, downloading, or handing off an
/// artifact. Returns a uniform `NotFound` for every denial reason (nonexistent
/// artifact, disabled org gate, non-member, or unshared `private` artifact).
async fn authorize_artifact_read(
    pool: &PgPool,
    user: &AuthUser,
    artifact_id: &str,
) -> AppResult<AuthorizedArtifact> {
    let row = sqlx::query(
        r#"SELECT a.id, a.org_id, a.creator_user_id, a.title, a.visibility,
                  a.latest_version, a.created_at, a.updated_at,
                  o.artifacts_enabled, o.name AS org_name, o.slug AS org_slug,
                  o.deletion_state, o.suspended_at
           FROM artifacts a
           INNER JOIN organizations o ON o.id = a.org_id
           WHERE a.id = $1 AND a.deleted_at IS NULL AND a.latest_version > 0"#,
    )
    .bind(artifact_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to load artifact for read");
        AppError::InternalMsg("failed to load artifact".into())
    })?;
    let Some(row) = row else {
        return Err(AppError::NotFound("artifact not found".into()));
    };

    let org_id: String = row.try_get("org_id").map_err(AppError::from)?;
    let artifacts_enabled: bool = row.try_get("artifacts_enabled").map_err(AppError::from)?;
    let deletion_state: String = row.try_get("deletion_state").map_err(AppError::from)?;
    let suspended_at: Option<time::PrimitiveDateTime> =
        row.try_get("suspended_at").map_err(AppError::from)?;
    if !artifacts_enabled || deletion_state != "active" || suspended_at.is_some() {
        return Err(AppError::NotFound("artifact not found".into()));
    }

    let Some(role) = user_org_role(pool, user, &org_id).await? else {
        return Err(AppError::NotFound("artifact not found".into()));
    };

    let creator_user_id: String = row.try_get("creator_user_id").map_err(AppError::from)?;
    let visibility_raw: String = row.try_get("visibility").map_err(AppError::from)?;
    let visibility = ArtifactVisibility::from_db(&visibility_raw)
        .ok_or_else(|| AppError::InternalMsg("invalid artifact visibility".into()))?;

    let is_creator = creator_user_id == user.user_id;
    let is_org_admin = matches!(role.as_str(), "owner" | "admin");
    if visibility == ArtifactVisibility::Private && !is_creator {
        return Err(AppError::NotFound("artifact not found".into()));
    }

    let summary = load_artifact_summary(pool, artifact_id).await?;
    let org_name: String = row.try_get("org_name").map_err(AppError::from)?;
    let org_slug: String = row.try_get("org_slug").map_err(AppError::from)?;
    Ok(AuthorizedArtifact {
        summary,
        org_name,
        org_slug,
        can_share: is_creator || is_org_admin,
    })
}

pub async fn get_version_core(
    pool: &PgPool,
    user: &AuthUser,
    artifact_id: &str,
    version_number: i32,
) -> AppResult<GetVersionOutput> {
    let authz = authorize_artifact_read(pool, user, artifact_id).await?;
    let versions = load_committed_versions(pool, artifact_id).await?;
    if versions.is_empty() {
        return Err(AppError::NotFound("artifact not found".into()));
    }
    let target_version = if version_number <= 0 {
        authz.summary.latest_version
    } else {
        version_number
    };
    let version = versions
        .iter()
        .find(|v| v.version_number == target_version)
        .cloned()
        .ok_or_else(|| AppError::NotFound("artifact version not found".into()))?;

    Ok(GetVersionOutput {
        artifact: authz.summary,
        version,
        versions,
        can_share: authz.can_share,
        org_name: authz.org_name,
        org_slug: authz.org_slug,
    })
}

pub async fn download_version_core(
    pool: &PgPool,
    store: Option<&Arc<dyn ArtifactStore>>,
    user: &AuthUser,
    artifact_id: &str,
    version_number: i32,
) -> AppResult<DownloadVersionOutput> {
    let store = require_store(store)?;
    let info = get_version_core(pool, user, artifact_id, version_number).await?;
    let Some(bytes) = store
        .get_object(&info.version.object_key)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "artifacts: failed to read object from store");
            AppError::InternalMsg("failed to read artifact bytes".into())
        })?
    else {
        return Err(AppError::NotFound("artifact bytes not found".into()));
    };
    Ok(DownloadVersionOutput {
        version: info.version,
        bytes,
    })
}

pub async fn list_artifacts_core(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    source_environment_id: &str,
    limit: i32,
) -> AppResult<Vec<ArtifactSummaryRecord>> {
    let resolved_org = resolve_create_organization(pool, user, org_id).await?;
    require_org_artifacts_enabled(pool, &resolved_org).await?;

    let limit = if limit <= 0 {
        DEFAULT_LIST_LIMIT
    } else {
        i64::from(limit).min(MAX_LIST_LIMIT)
    };
    let source_env = source_environment_id.trim();

    let rows = sqlx::query(
        r#"SELECT a.id, a.org_id, a.creator_user_id,
                  COALESCE(NULLIF(u.name, ''), u.email, a.creator_user_id) AS creator_display_name,
                  a.title, a.visibility, a.latest_version, a.created_at, a.updated_at,
                  v.filename, v.content_type, v.render_kind, v.size_bytes,
                  v.publisher_label,
                  COALESCE(v.source_environment_id, '') AS source_environment_id,
                  COALESCE(v.source_environment_name, '') AS source_environment_name
           FROM artifacts a
           INNER JOIN artifact_versions v
             ON v.artifact_id = a.id
            AND v.version_number = a.latest_version
            AND v.state = 'committed'
           LEFT JOIN users u ON u.id = a.creator_user_id
           WHERE a.org_id = $1
             AND a.deleted_at IS NULL
             AND a.latest_version > 0
             AND (a.visibility = 'org_members' OR a.creator_user_id = $2)
             AND ($3 = '' OR EXISTS (
                 SELECT 1 FROM artifact_versions sv
                 WHERE sv.artifact_id = a.id
                   AND sv.state = 'committed'
                   AND sv.source_environment_id = $3
             ))
           ORDER BY a.updated_at DESC
           LIMIT $4"#,
    )
    .bind(&resolved_org)
    .bind(&user.user_id)
    .bind(source_env)
    .bind(limit)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to list artifacts");
        AppError::InternalMsg("failed to list artifacts".into())
    })?;

    rows.into_iter().map(row_to_summary).collect()
}

pub async fn update_visibility_core(
    pool: &PgPool,
    user: &AuthUser,
    artifact_id: &str,
    visibility: ArtifactVisibility,
) -> AppResult<ArtifactSummaryRecord> {
    let authz = authorize_artifact_read(pool, user, artifact_id).await?;
    let is_creator = authz.summary.creator_user_id == user.user_id;
    // Creator can switch between private and org_members; org owners/admins
    // can also revoke org_members back to private.
    let allowed = is_creator || (authz.can_share && visibility == ArtifactVisibility::Private);
    if !allowed {
        return Err(AppError::Coded {
            status: axum::http::StatusCode::FORBIDDEN,
            code: "artifact_share_forbidden",
            detail: "only the artifact creator may change sharing visibility".into(),
        });
    }

    sqlx::query("UPDATE artifacts SET visibility = $2, updated_at = NOW() WHERE id = $1")
        .bind(artifact_id)
        .bind(visibility.as_db())
        .execute(pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "artifacts: failed to update visibility");
            AppError::InternalMsg("failed to update artifact visibility".into())
        })?;

    load_artifact_summary(pool, artifact_id).await
}

pub async fn delete_artifact_core(
    state: &ApiState,
    user: &AuthUser,
    artifact_id: &str,
) -> AppResult<()> {
    let authz = authorize_artifact_read(&state.pool, user, artifact_id).await?;
    let is_creator = authz.summary.creator_user_id == user.user_id;
    if !is_creator && !authz.can_share {
        return Err(AppError::Coded {
            status: axum::http::StatusCode::FORBIDDEN,
            code: "artifact_delete_forbidden",
            detail: "only the artifact creator or an organization admin may delete this artifact"
                .into(),
        });
    }

    let keys: Vec<String> = sqlx::query_scalar(
        "SELECT storage_key FROM artifact_versions WHERE artifact_id = $1 AND storage_key <> ''",
    )
    .bind(artifact_id)
    .fetch_all(&state.pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to query version keys for delete");
        AppError::InternalMsg("failed to delete artifact".into())
    })?;

    sqlx::query("DELETE FROM artifacts WHERE id = $1")
        .bind(artifact_id)
        .execute(&state.pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "artifacts: failed to delete artifact row");
            AppError::InternalMsg("failed to delete artifact".into())
        })?;

    if let Some(store) = state.artifact_store.as_ref() {
        for key in keys {
            if let Err(e) = store.delete_object(&key).await {
                tracing::warn!(error = %e, storage_key = %key, "artifacts: failed to delete backing object");
            }
        }
    }

    Ok(())
}

pub async fn send_to_sandbox_core(
    state: &ApiState,
    user: &AuthUser,
    artifact_id: &str,
    version_number: i32,
    target_environment_id: &str,
    destination_path: &str,
) -> AppResult<SendToSandboxOutput> {
    let target_env_id = target_environment_id.trim();
    if target_env_id.is_empty() {
        return Err(AppError::BadRequest(
            "target_environment_id is required".into(),
        ));
    }

    let download = download_version_core(
        &state.pool,
        state.artifact_store.as_ref(),
        user,
        artifact_id,
        version_number,
    )
    .await?;
    let destination = validate_destination_path(destination_path, &download.version.filename)?;

    let target_org_id: Option<String> =
        sqlx::query_scalar("SELECT org_id FROM environments WHERE id = $1 AND deleted_at IS NULL")
            .bind(target_env_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "artifacts: failed to look up target environment");
                AppError::InternalMsg("failed to resolve target environment".into())
            })?;
    let Some(target_org_id) = target_org_id else {
        return Err(AppError::NotFound("target environment not found".into()));
    };

    let daemon =
        environment_daemon_bridge_client_core(state, user, &target_org_id, target_env_id).await?;

    let staging_path = format!(
        "{destination}.cw-artifact-tmp-{}",
        uuid::Uuid::new_v4().simple()
    );
    daemon
        .open_file(daemon_v1::OpenFileRequest {
            path: staging_path.clone(),
            options: Some(daemon_v1::FileOpenOptions {
                write: true,
                create: true,
                truncate: true,
                exclusive: true,
                ..Default::default()
            }),
            perm: 0o644,
        })
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "artifacts: daemon open_file failed");
            AppError::InternalMsg("failed to open destination file in target Sandbox".into())
        })?;

    let mut offset: i64 = 0;
    for chunk in download.bytes.chunks(DAEMON_WRITE_CHUNK_BYTES) {
        if let Err(e) = daemon
            .write_file(daemon_v1::WriteRequest {
                path: staging_path.clone(),
                offset,
                data: chunk.to_vec(),
            })
            .await
        {
            let _ = daemon
                .remove(daemon_v1::RemoveRequest {
                    path: staging_path,
                    recursive: false,
                    dir: false,
                })
                .await;
            tracing::error!(error = %e, "artifacts: daemon write_file failed");
            return Err(AppError::InternalMsg(
                "failed to stream artifact bytes to target Sandbox".into(),
            ));
        }
        offset += chunk.len() as i64;
    }

    if let Err(e) = daemon
        .rename(daemon_v1::RenameRequest {
            old_path: staging_path.clone(),
            new_path: destination.clone(),
        })
        .await
    {
        let _ = daemon
            .remove(daemon_v1::RemoveRequest {
                path: staging_path,
                recursive: false,
                dir: false,
            })
            .await;
        tracing::error!(error = %e, "artifacts: daemon rename failed");
        return Err(AppError::InternalMsg(
            "failed to commit artifact file in target Sandbox".into(),
        ));
    }

    Ok(SendToSandboxOutput {
        target_environment_id: target_env_id.to_owned(),
        destination_path: destination,
        bytes_written: offset,
        sha256: download.version.sha256,
    })
}

/// Aborts `uploading` rows older than `max_age_seconds` after all of their
/// staged objects have been removed from object storage.
///
/// If any `delete_object` call fails (e.g. during an R2 outage), the row is
/// left in `'uploading'` so a later sweep retries once object storage recovers
/// instead of permanently orphaning blobs in R2.
pub async fn cleanup_stale_uploads_core(
    pool: &PgPool,
    store: &Arc<dyn ArtifactStore>,
    max_age_seconds: i64,
) -> AppResult<usize> {
    let rows = sqlx::query(
        r#"SELECT id, size_bytes, object_key
           FROM artifact_versions
           WHERE state = 'uploading'
             AND created_at < NOW() - make_interval(secs => $1)
           ORDER BY created_at ASC
           LIMIT 200"#,
    )
    .bind(max_age_seconds as f64)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to query stale uploads");
        AppError::InternalMsg("failed to query stale artifact uploads".into())
    })?;

    let mut cleaned = 0usize;
    for row in rows {
        let id: String = row.try_get("id").map_err(AppError::from)?;
        let size_bytes: i64 = row.try_get("size_bytes").map_err(AppError::from)?;
        let object_key: String = row.try_get("object_key").map_err(AppError::from)?;
        let part_count = (size_bytes.max(0) as usize).div_ceil(MAX_CHUNK_BYTES);
        let mut all_deleted = true;
        for idx in 0..part_count {
            let part_key = part_object_key(&object_key, idx);
            if let Err(error) = store.delete_object(&part_key).await {
                tracing::warn!(
                    version_id = %id,
                    object_key = %part_key,
                    error = %error,
                    "artifacts: failed to delete stale upload part; deferring abort"
                );
                all_deleted = false;
                break;
            }
        }
        if all_deleted && let Err(error) = store.delete_object(&object_key).await {
            tracing::warn!(
                version_id = %id,
                object_key = %object_key,
                error = %error,
                "artifacts: failed to delete stale upload object; deferring abort"
            );
            all_deleted = false;
        }
        if !all_deleted {
            continue;
        }
        let updated = sqlx::query(
            "UPDATE artifact_versions SET state = 'aborted' WHERE id = $1 AND state = 'uploading'",
        )
        .bind(&id)
        .execute(pool)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "artifacts: failed to abort stale upload");
            AppError::InternalMsg("failed to abort stale upload".into())
        })?;
        if updated.rows_affected() == 1 {
            cleaned += 1;
        }
    }
    Ok(cleaned)
}

/// Runs one stale-upload sweep pass only while this replica holds leadership.
///
/// Returns `Ok(None)` when another replica leads (or leadership has stepped
/// down), and `Ok(Some(cleaned))` after a leader-owned sweep finishes.
pub async fn cleanup_stale_uploads_if_leader(
    pool: &PgPool,
    store: &Arc<dyn ArtifactStore>,
    leadership: &Arc<Leadership>,
    max_age_seconds: i64,
) -> AppResult<Option<usize>> {
    let Some(_pass) = leadership.pass() else {
        return Ok(None);
    };
    cleanup_stale_uploads_core(pool, store, max_age_seconds)
        .await
        .map(Some)
}

async fn load_artifact_summary(
    pool: &PgPool,
    artifact_id: &str,
) -> AppResult<ArtifactSummaryRecord> {
    let row = sqlx::query(
        r#"SELECT a.id, a.org_id, a.creator_user_id,
                  COALESCE(NULLIF(u.name, ''), u.email, a.creator_user_id) AS creator_display_name,
                  a.title, a.visibility, a.latest_version, a.created_at, a.updated_at,
                  v.filename, v.content_type, v.render_kind, v.size_bytes,
                  v.publisher_label,
                  COALESCE(v.source_environment_id, '') AS source_environment_id,
                  COALESCE(v.source_environment_name, '') AS source_environment_name
           FROM artifacts a
           INNER JOIN artifact_versions v
             ON v.artifact_id = a.id
            AND v.version_number = a.latest_version
            AND v.state = 'committed'
           LEFT JOIN users u ON u.id = a.creator_user_id
           WHERE a.id = $1 AND a.deleted_at IS NULL"#,
    )
    .bind(artifact_id)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to load artifact summary");
        AppError::InternalMsg("failed to load artifact summary".into())
    })?
    .ok_or_else(|| AppError::NotFound("artifact not found".into()))?;

    row_to_summary(row)
}

async fn load_committed_version(
    pool: &PgPool,
    artifact_id: &str,
    version_number: i32,
) -> AppResult<ArtifactVersionRecord> {
    let row = sqlx::query(
        r#"SELECT v.id, v.artifact_id, v.version_number, v.filename, v.content_type,
                  v.render_kind, v.size_bytes, v.sha256, v.object_key,
                  COALESCE(v.source_environment_id, '') AS source_environment_id,
                  COALESCE(v.source_environment_name, '') AS source_environment_name,
                  COALESCE(v.source_session_id, '') AS source_session_id,
                  v.publisher_label, v.created_by_user_id,
                  COALESCE(NULLIF(u.name, ''), u.email, v.created_by_user_id) AS created_by_display_name,
                  v.created_at, v.committed_at
           FROM artifact_versions v
           LEFT JOIN users u ON u.id = v.created_by_user_id
           WHERE v.artifact_id = $1
             AND v.version_number = $2
             AND v.state = 'committed'"#,
    )
    .bind(artifact_id)
    .bind(version_number)
    .fetch_optional(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to load committed version");
        AppError::InternalMsg("failed to load artifact version".into())
    })?
    .ok_or_else(|| AppError::NotFound("artifact version not found".into()))?;

    row_to_version(row)
}

async fn load_committed_versions(
    pool: &PgPool,
    artifact_id: &str,
) -> AppResult<Vec<ArtifactVersionRecord>> {
    let rows = sqlx::query(
        r#"SELECT v.id, v.artifact_id, v.version_number, v.filename, v.content_type,
                  v.render_kind, v.size_bytes, v.sha256, v.object_key,
                  COALESCE(v.source_environment_id, '') AS source_environment_id,
                  COALESCE(v.source_environment_name, '') AS source_environment_name,
                  COALESCE(v.source_session_id, '') AS source_session_id,
                  v.publisher_label, v.created_by_user_id,
                  COALESCE(NULLIF(u.name, ''), u.email, v.created_by_user_id) AS created_by_display_name,
                  v.created_at, v.committed_at
           FROM artifact_versions v
           LEFT JOIN users u ON u.id = v.created_by_user_id
           WHERE v.artifact_id = $1 AND v.state = 'committed'
           ORDER BY v.version_number DESC"#,
    )
    .bind(artifact_id)
    .fetch_all(pool)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "artifacts: failed to load committed versions");
        AppError::InternalMsg("failed to load artifact versions".into())
    })?;

    rows.into_iter().map(row_to_version).collect()
}

fn row_to_summary(row: sqlx::postgres::PgRow) -> AppResult<ArtifactSummaryRecord> {
    let visibility_raw: String = row.try_get("visibility").map_err(AppError::from)?;
    let visibility = ArtifactVisibility::from_db(&visibility_raw)
        .ok_or_else(|| AppError::InternalMsg("invalid artifact visibility".into()))?;
    let render_kind_raw: String = row.try_get("render_kind").map_err(AppError::from)?;
    let latest_render_kind = ArtifactRenderKind::from_db(&render_kind_raw)
        .ok_or_else(|| AppError::InternalMsg("invalid artifact render_kind".into()))?;
    Ok(ArtifactSummaryRecord {
        id: row.try_get("id").map_err(AppError::from)?,
        org_id: row.try_get("org_id").map_err(AppError::from)?,
        creator_user_id: row.try_get("creator_user_id").map_err(AppError::from)?,
        creator_display_name: row
            .try_get("creator_display_name")
            .map_err(AppError::from)?,
        title: row.try_get("title").map_err(AppError::from)?,
        visibility,
        latest_version: row.try_get("latest_version").map_err(AppError::from)?,
        latest_filename: row.try_get("filename").map_err(AppError::from)?,
        latest_content_type: row.try_get("content_type").map_err(AppError::from)?,
        latest_render_kind,
        latest_size_bytes: row.try_get("size_bytes").map_err(AppError::from)?,
        latest_publisher_label: row.try_get("publisher_label").map_err(AppError::from)?,
        source_environment_id: row
            .try_get("source_environment_id")
            .map_err(AppError::from)?,
        source_environment_name: row
            .try_get("source_environment_name")
            .map_err(AppError::from)?,
        created_at: row.try_get("created_at").map_err(AppError::from)?,
        updated_at: row.try_get("updated_at").map_err(AppError::from)?,
    })
}

fn row_to_version(row: sqlx::postgres::PgRow) -> AppResult<ArtifactVersionRecord> {
    let render_kind_raw: String = row.try_get("render_kind").map_err(AppError::from)?;
    let render_kind = ArtifactRenderKind::from_db(&render_kind_raw)
        .ok_or_else(|| AppError::InternalMsg("invalid artifact render_kind".into()))?;
    let committed_at: Option<OffsetDateTime> =
        row.try_get("committed_at").map_err(AppError::from)?;
    let created_at: OffsetDateTime = row.try_get("created_at").map_err(AppError::from)?;
    Ok(ArtifactVersionRecord {
        id: row.try_get("id").map_err(AppError::from)?,
        artifact_id: row.try_get("artifact_id").map_err(AppError::from)?,
        version_number: row.try_get("version_number").map_err(AppError::from)?,
        filename: row.try_get("filename").map_err(AppError::from)?,
        content_type: row.try_get("content_type").map_err(AppError::from)?,
        render_kind,
        size_bytes: row.try_get("size_bytes").map_err(AppError::from)?,
        sha256: row.try_get("sha256").map_err(AppError::from)?,
        object_key: row.try_get("object_key").map_err(AppError::from)?,
        source_environment_id: row
            .try_get("source_environment_id")
            .map_err(AppError::from)?,
        source_environment_name: row
            .try_get("source_environment_name")
            .map_err(AppError::from)?,
        source_session_id: row.try_get("source_session_id").map_err(AppError::from)?,
        publisher_label: row.try_get("publisher_label").map_err(AppError::from)?,
        created_by_user_id: row.try_get("created_by_user_id").map_err(AppError::from)?,
        created_by_display_name: row
            .try_get("created_by_display_name")
            .map_err(AppError::from)?,
        created_at,
        committed_at: committed_at.unwrap_or(created_at),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn artifacts_callers_bypass_org_selector_l1_cache() {
        // Production code in artifacts::* must stay on live resolve_create_organization
        // and never route through CreateEnvironment's OrgSelectorL1Cache.
        let prod_source = include_str!("mod.rs")
            .split("\n#[cfg(test)]")
            .next()
            .unwrap_or("");
        for forbidden in [
            "resolve_create_organization_for_environment_create",
            "OrgSelectorL1Cache",
            "global_org_selector_l1_cache",
        ] {
            assert!(
                !prod_source.contains(forbidden),
                "artifacts/mod.rs must not reference {forbidden}"
            );
        }

        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(std::time::Duration::from_millis(200))
            .connect_lazy("postgres://synthetic@127.0.0.1:1/synthetic")
            .unwrap();
        let user = AuthUser {
            user_id: "user-1".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let store: Arc<dyn ArtifactStore> = Arc::new(storage::InMemoryArtifactStore::default());

        let list_err = list_artifacts_core(&pool, &user, "acme", "", 10)
            .await
            .unwrap_err();
        assert!(
            matches!(
                list_err,
                AppError::InternalMsg(ref msg) if msg == "failed to list organizations"
            ),
            "list_artifacts_core should perform a live org_members lookup, got {list_err:?}"
        );

        let upload_err = begin_upload_core(
            &pool,
            Some(&store),
            &PublishCaller::User(user),
            BeginUploadInput {
                org_id: "acme".into(),
                artifact_id: String::new(),
                filename: "report.txt".into(),
                title: "Report".into(),
                expected_size_bytes: 16,
                publisher_label: String::new(),
                session_id: String::new(),
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                upload_err,
                AppError::InternalMsg(ref msg) if msg == "failed to list organizations"
            ),
            "begin_upload_core should perform a live org_members lookup, got {upload_err:?}"
        );
    }
}
