//! Hosted local-to-cloud environment archive import logic
//! (`docs/journeys/local-vm-export.md`).
//!
//! Enforces admission bounds (compressed cap, owner D4 destination disk cap,
//! entry cap, confidential/snapshot exclusivity, org concurrency cap), tracks
//! resumable part progress in `environment_imports`, and restricts every read
//! and mutation to the import's authenticated creator in the target
//! organization.

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};
use sha2::{Digest as _, Sha256};
use sqlx::{FromRow, PgPool};
use time::{Duration, OffsetDateTime};

use super::ApiState;
use super::environments::{coded, require_org_member};

/// Default hard cap on compressed archive size (20 GiB).
pub const MAX_IMPORT_COMPRESSED_BYTES: u64 = 20 * 1024 * 1024 * 1024;
/// Maximum part payload per `UploadImportPart` call (32 MiB, below Cloudflare's
/// 100 MiB request-body limit).
pub const MAX_IMPORT_PART_BYTES: usize = 32 * 1024 * 1024;
/// Hard cap on tar entries per import.
pub const MAX_IMPORT_ENTRIES: u32 = 500_000;
/// Maximum active imports per organization (shares concurrency budget concept
/// with `MAX_CAPTURING_PER_ORG`).
pub const MAX_ACTIVE_IMPORTS_PER_ORG: i64 = 4;
/// Idle expiry window extended on each received part (30 minutes).
pub const IMPORT_IDLE_TIMEOUT_SECONDS: i64 = 30 * 60;

const GIB: u64 = 1024 * 1024 * 1024;

#[derive(Clone, Debug, FromRow)]
pub struct EnvironmentImportRow {
    pub environment_id: String,
    pub org_id: String,
    pub created_by: String,
    pub state: String,
    pub archive_sha256: String,
    pub compressed_bytes: i64,
    pub uncompressed_bytes: i64,
    pub received_bytes: i64,
    pub entry_count: i32,
    pub include_home: bool,
    pub source_arch: String,
    pub failure_code: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

/// Normalized, validated import admission parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedImportSpec {
    pub archive_sha256: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub entry_count: u32,
    pub include_home: bool,
    pub source_arch: String,
}

/// Validate `EnvironmentImportSpec` against destination disk size, isolation
/// tier, and snapshot exclusivity before provisioning any Sandbox.
#[allow(clippy::too_many_arguments)]
pub fn validate_import_spec(
    archive_sha256: &str,
    compressed_bytes: u64,
    uncompressed_bytes: u64,
    entry_count: u32,
    include_home: bool,
    source_arch: &str,
    disk_gb: u64,
    isolation_tier: &str,
    has_source_snapshot: bool,
) -> AppResult<ValidatedImportSpec> {
    if isolation_tier == "confidential" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "import_unsupported_isolation",
            "importing a local VM archive into a confidential Sandbox is not supported",
        ));
    }
    if has_source_snapshot {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "import_snapshot_conflict",
            "import_spec cannot be combined with source_snapshot_id",
        ));
    }
    if !is_valid_sha256_hex(archive_sha256) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_archive_sha256",
            "archive_sha256 must be 64 lowercase hexadecimal characters",
        ));
    }
    if compressed_bytes == 0 || compressed_bytes > MAX_IMPORT_COMPRESSED_BYTES {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_compressed_bytes",
            "compressed_bytes must be between 1 byte and 20 GiB",
        ));
    }
    if uncompressed_bytes == 0 {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_uncompressed_bytes",
            "uncompressed_bytes must be greater than zero",
        ));
    }
    if entry_count > MAX_IMPORT_ENTRIES {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "entry_limit_exceeded",
            "entry_count exceeds maximum of 500,000 entries",
        ));
    }

    // Owner decision D4: cap uncompressed archive at floor(disk_gb * 0.85), and
    // ensure compressed staging + uncompressed extraction fit within 92% of
    // destination disk capacity so hydration never hits ENOSPC.
    let disk_bytes = disk_gb.saturating_mul(GIB);
    let max_uncompressed = (disk_bytes / 100).saturating_mul(85);
    if uncompressed_bytes > max_uncompressed {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "archive_exceeds_disk",
            "uncompressed archive exceeds 85% of destination disk size; increase --disk",
        ));
    }
    let max_combined = (disk_bytes / 100).saturating_mul(92);
    if compressed_bytes.saturating_add(uncompressed_bytes) > max_combined {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "archive_exceeds_staging_headroom",
            "compressed + uncompressed archive exceeds destination disk headroom; increase --disk",
        ));
    }

    let arch = source_arch.trim();
    if arch.len() > 32
        || !arch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_source_arch",
            "source_arch contains invalid characters",
        ));
    }

    Ok(ValidatedImportSpec {
        archive_sha256: archive_sha256.to_owned(),
        compressed_bytes,
        uncompressed_bytes,
        entry_count,
        include_home,
        source_arch: arch.to_owned(),
    })
}

fn not_found() -> AppError {
    coded(
        StatusCode::NOT_FOUND,
        "import_not_found",
        "environment import not found",
    )
}

/// Insert a new import record under an org-scoped advisory lock enforcing
/// `MAX_ACTIVE_IMPORTS_PER_ORG`.
pub async fn insert_import_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: &str,
    user_id: &str,
    environment_id: &str,
    spec: &ValidatedImportSpec,
) -> AppResult<EnvironmentImportRow> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('environment_imports:' || $1, 0))")
        .bind(org_id)
        .execute(&mut **tx)
        .await?;

    let active: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM environment_imports
          WHERE org_id = $1 AND state IN ('provisioning', 'uploading', 'hydrating')",
    )
    .bind(org_id)
    .fetch_one(&mut **tx)
    .await?;
    if active >= MAX_ACTIVE_IMPORTS_PER_ORG {
        return Err(coded(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_imports",
            "this organization has too many imports in progress; try again shortly",
        ));
    }

    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(IMPORT_IDLE_TIMEOUT_SECONDS);
    let row = sqlx::query_as::<_, EnvironmentImportRow>(
        "INSERT INTO environment_imports
             (environment_id, org_id, created_by, state, archive_sha256,
              compressed_bytes, uncompressed_bytes, entry_count, include_home,
              source_arch, expires_at)
         VALUES ($1, $2, $3, 'provisioning', $4, $5, $6, $7, $8, $9, $10)
         RETURNING environment_id, org_id, created_by, state, archive_sha256,
                   compressed_bytes, uncompressed_bytes, received_bytes, entry_count,
                   include_home, source_arch, failure_code, created_at, updated_at, expires_at",
    )
    .bind(environment_id)
    .bind(org_id)
    .bind(user_id)
    .bind(&spec.archive_sha256)
    .bind(i64::try_from(spec.compressed_bytes).unwrap_or(i64::MAX))
    .bind(i64::try_from(spec.uncompressed_bytes).unwrap_or(i64::MAX))
    .bind(i32::try_from(spec.entry_count).unwrap_or(i32::MAX))
    .bind(spec.include_home)
    .bind(&spec.source_arch)
    .bind(expires_at)
    .fetch_one(&mut **tx)
    .await?;
    Ok(row)
}

/// Read the creator's import status for `environment_id`.
pub async fn get_import_status_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<EnvironmentImportRow> {
    require_org_member(&state.pool, user, org_id).await?;
    fetch_creator_import(&state.pool, org_id, &user.user_id, environment_id).await
}

/// Validate and record one ordered archive part upload for `environment_id`.
pub async fn upload_import_part_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    offset: u64,
    part_sha256: &str,
    data: &[u8],
) -> AppResult<EnvironmentImportRow> {
    require_org_member(&state.pool, user, org_id).await?;
    if data.is_empty() || data.len() > MAX_IMPORT_PART_BYTES {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_part_size",
            "import part must be between 1 byte and 32 MiB",
        ));
    }
    verify_part_sha256(part_sha256, data)?;

    let mut tx = state.pool.begin().await?;
    let row = sqlx::query_as::<_, EnvironmentImportRow>(
        "SELECT environment_id, org_id, created_by, state, archive_sha256,
                compressed_bytes, uncompressed_bytes, received_bytes, entry_count,
                include_home, source_arch, failure_code, created_at, updated_at, expires_at
           FROM environment_imports
          WHERE environment_id = $1 AND org_id = $2 AND created_by = $3
          FOR UPDATE",
    )
    .bind(environment_id)
    .bind(org_id)
    .bind(&user.user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;

    if !matches!(row.state.as_str(), "provisioning" | "uploading") {
        return Err(coded(
            StatusCode::CONFLICT,
            "import_not_uploading",
            "environment import is not accepting archive parts",
        ));
    }
    let current = u64::try_from(row.received_bytes).unwrap_or(0);
    if offset != current {
        return Err(coded(
            StatusCode::CONFLICT,
            "import_offset_mismatch",
            "part offset does not match received_bytes",
        ));
    }
    let total = u64::try_from(row.compressed_bytes).unwrap_or(0);
    let next = current.saturating_add(data.len() as u64);
    if next > total {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "import_size_exceeded",
            "uploaded bytes exceed declared compressed_bytes",
        ));
    }

    let next_i64 = i64::try_from(next).unwrap_or(i64::MAX);
    let expires_at = OffsetDateTime::now_utc() + Duration::seconds(IMPORT_IDLE_TIMEOUT_SECONDS);
    let updated = sqlx::query_as::<_, EnvironmentImportRow>(
        "UPDATE environment_imports
            SET state = 'uploading',
                received_bytes = $4,
                updated_at = now(),
                expires_at = $5
          WHERE environment_id = $1 AND org_id = $2 AND created_by = $3
          RETURNING environment_id, org_id, created_by, state, archive_sha256,
                    compressed_bytes, uncompressed_bytes, received_bytes, entry_count,
                    include_home, source_arch, failure_code, created_at, updated_at, expires_at",
    )
    .bind(environment_id)
    .bind(org_id)
    .bind(&user.user_id)
    .bind(next_i64)
    .bind(expires_at)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(updated)
}

/// Transition a fully uploaded import into `hydrating` (idempotent when
/// already `hydrating` or `completed`).
pub async fn complete_import_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<EnvironmentImportRow> {
    require_org_member(&state.pool, user, org_id).await?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query_as::<_, EnvironmentImportRow>(
        "SELECT environment_id, org_id, created_by, state, archive_sha256,
                compressed_bytes, uncompressed_bytes, received_bytes, entry_count,
                include_home, source_arch, failure_code, created_at, updated_at, expires_at
           FROM environment_imports
          WHERE environment_id = $1 AND org_id = $2 AND created_by = $3
          FOR UPDATE",
    )
    .bind(environment_id)
    .bind(org_id)
    .bind(&user.user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;

    if matches!(row.state.as_str(), "hydrating" | "completed") {
        tx.commit().await?;
        return Ok(row);
    }
    if row.state != "uploading" {
        return Err(coded(
            StatusCode::CONFLICT,
            "import_not_ready_to_complete",
            "environment import is not in uploading state",
        ));
    }
    if row.received_bytes != row.compressed_bytes {
        return Err(coded(
            StatusCode::CONFLICT,
            "import_incomplete",
            "cannot complete import before all compressed bytes have been uploaded",
        ));
    }

    let updated = sqlx::query_as::<_, EnvironmentImportRow>(
        "UPDATE environment_imports
            SET state = 'hydrating',
                updated_at = now()
          WHERE environment_id = $1 AND org_id = $2 AND created_by = $3
          RETURNING environment_id, org_id, created_by, state, archive_sha256,
                    compressed_bytes, uncompressed_bytes, received_bytes, entry_count,
                    include_home, source_arch, failure_code, created_at, updated_at, expires_at",
    )
    .bind(environment_id)
    .bind(org_id)
    .bind(&user.user_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(updated)
}

/// Abort an active import (idempotent when already `aborted`).
pub async fn abort_import_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
) -> AppResult<EnvironmentImportRow> {
    require_org_member(&state.pool, user, org_id).await?;
    let mut tx = state.pool.begin().await?;
    let row = sqlx::query_as::<_, EnvironmentImportRow>(
        "SELECT environment_id, org_id, created_by, state, archive_sha256,
                compressed_bytes, uncompressed_bytes, received_bytes, entry_count,
                include_home, source_arch, failure_code, created_at, updated_at, expires_at
           FROM environment_imports
          WHERE environment_id = $1 AND org_id = $2 AND created_by = $3
          FOR UPDATE",
    )
    .bind(environment_id)
    .bind(org_id)
    .bind(&user.user_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(not_found)?;

    if row.state == "aborted" {
        tx.commit().await?;
        return Ok(row);
    }
    if matches!(row.state.as_str(), "completed" | "failed") {
        return Err(coded(
            StatusCode::CONFLICT,
            "import_already_terminal",
            "environment import has already finished",
        ));
    }

    let updated = sqlx::query_as::<_, EnvironmentImportRow>(
        "UPDATE environment_imports
            SET state = 'aborted',
                updated_at = now()
          WHERE environment_id = $1 AND org_id = $2 AND created_by = $3
          RETURNING environment_id, org_id, created_by, state, archive_sha256,
                    compressed_bytes, uncompressed_bytes, received_bytes, entry_count,
                    include_home, source_arch, failure_code, created_at, updated_at, expires_at",
    )
    .bind(environment_id)
    .bind(org_id)
    .bind(&user.user_id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(updated)
}

async fn fetch_creator_import(
    pool: &PgPool,
    org_id: &str,
    user_id: &str,
    environment_id: &str,
) -> AppResult<EnvironmentImportRow> {
    sqlx::query_as::<_, EnvironmentImportRow>(
        "SELECT environment_id, org_id, created_by, state, archive_sha256,
                compressed_bytes, uncompressed_bytes, received_bytes, entry_count,
                include_home, source_arch, failure_code, created_at, updated_at, expires_at
           FROM environment_imports
          WHERE environment_id = $1 AND org_id = $2 AND created_by = $3",
    )
    .bind(environment_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(not_found)
}

fn is_valid_sha256_hex(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn verify_part_sha256(expected_hex: &str, data: &[u8]) -> AppResult<()> {
    if !is_valid_sha256_hex(expected_hex) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_part_sha256",
            "part_sha256 must be 64 lowercase hexadecimal characters",
        ));
    }
    let actual_digest: [u8; 32] = Sha256::digest(data).into();
    let mut expected = [0_u8; 32];
    let bytes = expected_hex.as_bytes();
    for (idx, slot) in expected.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[idx * 2]);
        let lo = hex_nibble(bytes[idx * 2 + 1]);
        *slot = (hi << 4) | lo;
    }
    let diff = actual_digest
        .iter()
        .zip(expected.iter())
        .fold(0_u8, |acc, (a, b)| acc | (a ^ b));
    if diff != 0 {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "part_sha256_mismatch",
            "part_sha256 does not match uploaded bytes",
        ));
    }
    Ok(())
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_import_spec_enforces_d4_disk_cap_and_exclusivity() {
        let sha = "a".repeat(64);
        // Valid 1 GiB compressed + 10 GiB uncompressed on 20 GiB disk.
        let valid = validate_import_spec(
            &sha,
            GIB,
            10 * GIB,
            10_000,
            true,
            "x86_64",
            20,
            "standard",
            false,
        )
        .unwrap();
        assert_eq!(valid.source_arch, "x86_64");

        // Confidential isolation is refused.
        assert!(
            validate_import_spec(
                &sha,
                GIB,
                2 * GIB,
                100,
                false,
                "x86_64",
                20,
                "confidential",
                false
            )
            .is_err()
        );

        // Snapshot conflict is refused.
        assert!(
            validate_import_spec(
                &sha,
                GIB,
                2 * GIB,
                100,
                false,
                "x86_64",
                20,
                "standard",
                true
            )
            .is_err()
        );

        // D4 cap: 18 GiB uncompressed on 20 GiB disk (> 85% = 17 GiB) is refused.
        assert!(
            validate_import_spec(
                &sha,
                GIB,
                18 * GIB,
                100,
                false,
                "x86_64",
                20,
                "standard",
                false
            )
            .is_err()
        );

        // Combined staging headroom: 5 GiB compressed + 15 GiB uncompressed on 20 GiB disk (> 92%).
        assert!(
            validate_import_spec(
                &sha,
                5 * GIB,
                15 * GIB,
                100,
                false,
                "x86_64",
                20,
                "standard",
                false
            )
            .is_err()
        );

        // Entry cap > 500,000 is refused.
        assert!(
            validate_import_spec(
                &sha,
                GIB,
                2 * GIB,
                MAX_IMPORT_ENTRIES + 1,
                false,
                "x86_64",
                20,
                "standard",
                false
            )
            .is_err()
        );

        // Bad SHA-256 is refused.
        assert!(
            validate_import_spec(
                "not-hex",
                GIB,
                2 * GIB,
                100,
                false,
                "x86_64",
                20,
                "standard",
                false
            )
            .is_err()
        );
    }

    #[test]
    fn verify_part_sha256_accepts_exact_digest_and_rejects_mismatch() {
        let payload = b"compressed-zstd-chunk";
        let digest = format!("{:x}", Sha256::digest(payload));
        verify_part_sha256(&digest, payload).unwrap();
        assert!(verify_part_sha256(&"0".repeat(64), payload).is_err());
        assert!(verify_part_sha256("UPPERCASE", payload).is_err());
    }
}
