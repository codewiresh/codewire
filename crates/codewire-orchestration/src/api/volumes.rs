//! Persistent block volume lifecycle (`VolumeService`) and atomic
//! single-writer (`RWO`) environment attachment locking.

use std::collections::BTreeSet;
use std::time::Duration;

use axum::http::StatusCode;
use codewire_orchestration_core::volumes::{
    BYTES_PER_GIB, DEFAULT_VOLUME_SIZE_GIB, HostedVolumeMount, MAX_VOLUME_MOUNTS,
    MAX_VOLUME_SIZE_GIB, VOLUME_DISK_SERIALS, valid_volume_name, validate_volume_mounts,
    volume_quota_for_plan,
};
use codewire_server_core::auth::AuthUser;
use codewire_server_core::credit_enforcement::CreditEnforcement;
use codewire_server_core::{AppError, AppResult};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use time::OffsetDateTime;

use super::ApiState;
use super::environments::{
    check_credit_in, check_not_suspended_in, coded, coded_owned, is_unlimited_rate_card,
    require_org_member,
};
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;

/// One volume mount requested on `CreateEnvironment` or returned on `Environment`.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EnvironmentVolumeMountInput {
    pub volume_id: String,
    pub mount_path: String,
    #[serde(default)]
    pub read_only: bool,
}

/// Inputs for `VolumeService.CreateVolume`.
#[derive(Clone, Debug)]
pub struct CreateVolumeInput {
    pub name: String,
    pub size_gib: Option<u32>,
    pub region: Option<String>,
    pub source_volume_id: Option<String>,
}

/// Authoritative volume row joined with its currently attached environment (if any).
#[derive(Clone, Debug, FromRow)]
pub struct VolumeRow {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub size_gib: i32,
    pub region: String,
    pub isolation_tier: String,
    pub state: String,
    pub home_node: Option<String>,
    pub source_volume_id: Option<String>,
    pub attached_environment_id: Option<String>,
    pub created_at: OffsetDateTime,
    pub last_attached_at: Option<OffsetDateTime>,
}

impl VolumeRow {
    pub fn size_bytes(&self) -> i64 {
        i64::from(self.size_gib).saturating_mul(BYTES_PER_GIB)
    }
}

#[derive(FromRow)]
struct LockedVolumeRow {
    id: String,
    size_gib: i32,
    region: String,
    isolation_tier: String,
    state: String,
    home_node: Option<String>,
}

fn volume_not_found() -> AppError {
    coded(
        StatusCode::NOT_FOUND,
        "volume_not_found",
        "volume not found",
    )
}

async fn resolve_volume_id_in(
    tx: &mut Transaction<'_, Postgres>,
    org_id: &str,
    id_or_name: &str,
) -> AppResult<String> {
    let trimmed = id_or_name.trim();
    if trimmed.is_empty() {
        return Err(volume_not_found());
    }
    let found: Option<String> = sqlx::query_scalar(
        r#"SELECT id FROM volumes
           WHERE org_id = $1
             AND deleted_at IS NULL
             AND (id = $2 OR name = $2)
           LIMIT 1"#,
    )
    .bind(org_id)
    .bind(trimmed)
    .fetch_optional(&mut **tx)
    .await?;
    found.ok_or_else(volume_not_found)
}

#[cfg(test)]
async fn fetch_volume_row_by_id(
    pool: &PgPool,
    org_id: &str,
    volume_id: &str,
) -> AppResult<VolumeRow> {
    let row: Option<VolumeRow> = sqlx::query_as(
        r#"SELECT v.id,
                  v.org_id,
                  v.name,
                  v.size_gib,
                  v.region,
                  v.isolation_tier,
                  v.state,
                  v.home_node,
                  v.source_volume_id,
                  va.environment_id AS attached_environment_id,
                  v.created_at,
                  v.last_attached_at
           FROM volumes v
           LEFT JOIN volume_attachments va
                  ON va.volume_id = v.id
                 AND va.state IN ('attaching', 'attached', 'detaching')
           WHERE v.org_id = $1
             AND v.id = $2
             AND v.deleted_at IS NULL"#,
    )
    .bind(org_id)
    .bind(volume_id)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(volume_not_found)
}

pub(crate) async fn create_volume_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    input: CreateVolumeInput,
) -> AppResult<VolumeRow> {
    require_org_member(&state.pool, user, org_id).await?;
    let default_region = state.regions.default_entry().id.clone();
    let region_override = match input
        .region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let resolved = state.regions.resolve(Some(raw)).map_err(|err| {
                coded_owned(StatusCode::BAD_REQUEST, "invalid_region", err.to_string())
            })?;
            Some(resolved.id.clone())
        }
        None => None,
    };

    let (row, fork_request) = create_volume_in_db(
        &state.pool,
        state.credit_enforcement,
        &user.user_id,
        org_id,
        &default_region,
        CreateVolumeInput {
            region: region_override,
            ..input
        },
    )
    .await?;

    // If forking from a volume already materialized on a worker node, perform
    // the O(1) CoW clone (XFS FICLONE or dm-thin snapshot) right away.
    if let Some((home_node, source_volume_id)) = fork_request
        && let Some(runtime) = state.runtime.as_deref()
        && runtime.has_metal_driver()
    {
        let ensure_req = codewire_orchestration_core::volumes::EnsureVolumeRequest {
            volume_id: row.id.clone(),
            organization_id: org_id.to_owned(),
            size_gib: u32::try_from(row.size_gib.max(1)).unwrap_or(1),
            source_volume_id: Some(source_volume_id),
        };
        if let Err(err) = runtime
            .ensure_metal_volume(Some(&home_node), ensure_req)
            .await
        {
            // Roll back the Postgres row so a failed fork never leaves a
            // dangling metadata record.
            let _ = sqlx::query(
                "UPDATE volumes SET state = 'deleting', deleted_at = now(), updated_at = now() WHERE id = $1",
            )
            .bind(&row.id)
            .execute(&state.pool)
            .await;
            return Err(coded_owned(
                StatusCode::BAD_GATEWAY,
                "volume_fork_failed",
                format!("failed to fork volume on worker {home_node}: {err:#}"),
            ));
        }
    }

    Ok(row)
}

async fn create_volume_in_db(
    pool: &PgPool,
    credit_enforcement: CreditEnforcement,
    user_id: &str,
    org_id: &str,
    default_region: &str,
    input: CreateVolumeInput,
) -> AppResult<(VolumeRow, Option<(String, String)>)> {
    let name = input.name.trim();
    if !valid_volume_name(name) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_volume_name",
            "volume name must be 1..=128 ASCII characters starting with a letter or digit (letters, digits, '.', '_', '-')",
        ));
    }

    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('volumes:' || $1, 0))")
        .bind(org_id)
        .execute(&mut *tx)
        .await?;

    check_not_suspended_in(&mut tx, org_id).await?;
    if credit_enforcement.is_on() {
        check_credit_in(&mut tx, org_id).await?;
    }

    let (rate_card, plan_key): (Option<String>, Option<String>) = sqlx::query_as(
        r#"SELECT o.rate_card,
                  (SELECT s.plan
                     FROM org_subscriptions s
                    WHERE s.org_id = o.id
                      AND s.status IN ('active', 'trialing', 'past_due')
                    ORDER BY s.updated_at DESC NULLS LAST
                    LIMIT 1)
           FROM organizations o
           WHERE o.id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or((None, None));
    let unlimited = is_unlimited_rate_card(rate_card.as_deref());

    let (source_id, source_size_gib, source_region, source_home_node) = if let Some(raw_src) = input
        .source_volume_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let resolved_src_id = resolve_volume_id_in(&mut tx, org_id, raw_src).await?;
        let src: LockedVolumeRow = sqlx::query_as(
            r#"SELECT id, size_gib, region, isolation_tier, state, home_node
                   FROM volumes
                   WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
                   FOR SHARE"#,
        )
        .bind(&resolved_src_id)
        .bind(org_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(volume_not_found)?;
        if src.state == "deleting" || src.state == "error" {
            return Err(coded(
                StatusCode::CONFLICT,
                "volume_not_forkable",
                "source volume cannot be forked in its current state",
            ));
        }
        if src.isolation_tier != "standard" {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "confidential_volumes_not_supported",
                "confidential volumes cannot be forked in this release",
            ));
        }
        (
            Some(src.id),
            Some(src.size_gib),
            Some(src.region),
            src.home_node,
        )
    } else {
        (None, None, None, None)
    };

    let size_gib: i32 = match input.size_gib {
        Some(requested) => {
            let requested_i32 = i32::try_from(requested).unwrap_or(i32::MAX);
            if !(1..=MAX_VOLUME_SIZE_GIB).contains(&requested_i32) {
                return Err(coded_owned(
                    StatusCode::BAD_REQUEST,
                    "invalid_volume_size",
                    format!("size_gib must be between 1 and {MAX_VOLUME_SIZE_GIB}"),
                ));
            }
            if let Some(src_gib) = source_size_gib
                && requested_i32 < src_gib
            {
                return Err(coded_owned(
                    StatusCode::BAD_REQUEST,
                    "invalid_volume_size",
                    format!(
                        "forked volume size_gib ({requested_i32}) cannot be smaller than source volume ({src_gib})"
                    ),
                ));
            }
            requested_i32
        }
        None => source_size_gib.unwrap_or(DEFAULT_VOLUME_SIZE_GIB),
    };

    let region = match (input.region.as_deref(), source_region.as_deref()) {
        (Some(req), Some(src)) if req != src => {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "volume_region_mismatch",
                "forked volume must be created in the same region as its source volume",
            ));
        }
        (Some(req), _) => req.to_owned(),
        (None, Some(src)) => src.to_owned(),
        (None, None) => default_region.to_owned(),
    };

    if !unlimited {
        let quota = volume_quota_for_plan(plan_key.as_deref());
        let (held_count, held_gib): (i64, i64) = sqlx::query_as(
            r#"SELECT count(*), COALESCE(SUM(size_gib), 0)::bigint
               FROM volumes
               WHERE org_id = $1 AND deleted_at IS NULL AND state <> 'deleting'"#,
        )
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await?;
        if held_count >= quota.max_volumes {
            return Err(coded_owned(
                StatusCode::CONFLICT,
                "volume_limit_reached",
                format!(
                    "organization volume limit reached ({held_count}/{})",
                    quota.max_volumes
                ),
            ));
        }
        if held_gib.saturating_add(i64::from(size_gib)) > quota.max_total_gib {
            return Err(coded_owned(
                StatusCode::CONFLICT,
                "volume_storage_quota_exceeded",
                format!(
                    "organization volume storage quota exceeded ({} + {size_gib} GiB > {} GiB)",
                    held_gib, quota.max_total_gib
                ),
            ));
        }
    }

    let inserted: Result<VolumeRow, sqlx::Error> = sqlx::query_as(
        r#"INSERT INTO volumes
               (org_id, created_by, name, size_gib, region, isolation_tier, state,
                home_node, source_volume_id)
           VALUES ($1, $2, $3, $4, $5, 'standard', 'available', $6, $7)
           RETURNING id,
                     org_id,
                     name,
                     size_gib,
                     region,
                     isolation_tier,
                     state,
                     home_node,
                     source_volume_id,
                     NULL::text AS attached_environment_id,
                     created_at,
                     last_attached_at"#,
    )
    .bind(org_id)
    .bind(user_id)
    .bind(name)
    .bind(size_gib)
    .bind(&region)
    .bind(&source_home_node)
    .bind(&source_id)
    .fetch_one(&mut *tx)
    .await;

    let row = match inserted {
        Ok(row) => row,
        Err(sqlx::Error::Database(db_err))
            if db_err.code().as_deref() == Some("23505")
                && db_err.constraint() == Some("volumes_org_name_active_uidx") =>
        {
            return Err(coded(
                StatusCode::CONFLICT,
                "volume_name_taken",
                "a volume with that name already exists in this organization",
            ));
        }
        Err(err) => return Err(err.into()),
    };

    tx.commit().await?;
    let fork_request = match (source_home_node, source_id) {
        (Some(node), Some(src)) => Some((node, src)),
        _ => None,
    };
    Ok((row, fork_request))
}

pub(crate) async fn get_volume_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    volume_id_or_name: &str,
) -> AppResult<VolumeRow> {
    require_org_member(&state.pool, user, org_id).await?;
    get_volume_in_db(&state.pool, org_id, volume_id_or_name).await
}

async fn get_volume_in_db(
    pool: &PgPool,
    org_id: &str,
    volume_id_or_name: &str,
) -> AppResult<VolumeRow> {
    let trimmed = volume_id_or_name.trim();
    if trimmed.is_empty() {
        return Err(volume_not_found());
    }
    let row: Option<VolumeRow> = sqlx::query_as(
        r#"SELECT v.id,
                  v.org_id,
                  v.name,
                  v.size_gib,
                  v.region,
                  v.isolation_tier,
                  v.state,
                  v.home_node,
                  v.source_volume_id,
                  va.environment_id AS attached_environment_id,
                  v.created_at,
                  v.last_attached_at
           FROM volumes v
           LEFT JOIN volume_attachments va
                  ON va.volume_id = v.id
                 AND va.state IN ('attaching', 'attached', 'detaching')
           WHERE v.org_id = $1
             AND v.deleted_at IS NULL
             AND (v.id = $2 OR v.name = $2)
           LIMIT 1"#,
    )
    .bind(org_id)
    .bind(trimmed)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(volume_not_found)
}

pub(crate) async fn list_volumes_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    region: Option<&str>,
    limit: Option<u32>,
) -> AppResult<Vec<VolumeRow>> {
    require_org_member(&state.pool, user, org_id).await?;
    list_volumes_in_db(&state.pool, org_id, region, limit).await
}

async fn list_volumes_in_db(
    pool: &PgPool,
    org_id: &str,
    region: Option<&str>,
    limit: Option<u32>,
) -> AppResult<Vec<VolumeRow>> {
    let region_filter = region.map(str::trim).filter(|s| !s.is_empty());
    let limit_i64 = limit.map(|v| i64::from(v.clamp(1, 500))).unwrap_or(500);
    let rows: Vec<VolumeRow> = sqlx::query_as(
        r#"SELECT v.id,
                  v.org_id,
                  v.name,
                  v.size_gib,
                  v.region,
                  v.isolation_tier,
                  v.state,
                  v.home_node,
                  v.source_volume_id,
                  va.environment_id AS attached_environment_id,
                  v.created_at,
                  v.last_attached_at
           FROM volumes v
           LEFT JOIN volume_attachments va
                  ON va.volume_id = v.id
                 AND va.state IN ('attaching', 'attached', 'detaching')
           WHERE v.org_id = $1
             AND v.deleted_at IS NULL
             AND ($2::text IS NULL OR v.region = $2)
           ORDER BY v.created_at DESC, v.id DESC
           LIMIT $3"#,
    )
    .bind(org_id)
    .bind(region_filter)
    .bind(limit_i64)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Bounded server-side settle budget when a caller attaches or deletes a
/// volume whose previous environment is mid-teardown (`detaching` or
/// `destroying`/`stopping`), so sequential remounts after `DeleteEnvironment`
/// succeed cleanly without surfacing a transient `volume_detaching` conflict.
pub(crate) const VOLUME_DETACH_SETTLE_TIMEOUT: Duration = Duration::from_secs(15);
const VOLUME_DETACH_POLL_INITIAL: Duration = Duration::from_millis(50);
const VOLUME_DETACH_POLL_MAX: Duration = Duration::from_millis(250);

/// Returns `true` when `err` is the transient `volume_detaching` conflict.
pub(crate) fn is_volume_detaching_error(err: &AppError) -> bool {
    matches!(
        err,
        AppError::Coded {
            code: "volume_detaching",
            ..
        } | AppError::CodedWithMetadata {
            code: "volume_detaching",
            ..
        }
    )
}

fn attachment_is_transient_teardown(attachment_state: &str, env_state: &str) -> bool {
    attachment_state == "detaching"
        || matches!(
            env_state,
            "destroying" | "stopping" | "destroyed" | "stopped"
        )
}

/// Waits up to `timeout` for any requested volumes currently mid-detach (or
/// still attached to a `destroying`/`stopping` environment whose async teardown
/// has not yet released the lease) to settle before entering the atomic attach
/// or delete transaction.
///
/// Returns immediately if any volume is attached to a live environment so
/// concurrent-mount conflicts still fail fast without waiting.
pub(crate) async fn wait_for_volumes_detach_settle(
    pool: &PgPool,
    org_id: &str,
    volume_refs: &[&str],
    timeout: Duration,
) -> AppResult<()> {
    if volume_refs.is_empty() || timeout.is_zero() {
        return Ok(());
    }

    let mut canonical_ids = Vec::with_capacity(volume_refs.len());
    let mut seen = BTreeSet::new();
    for raw in volume_refs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let resolved: Option<String> = sqlx::query_scalar(
            r#"SELECT id
               FROM volumes
               WHERE org_id = $1
                 AND deleted_at IS NULL
                 AND (id = $2 OR name = $2)
               LIMIT 1"#,
        )
        .bind(org_id)
        .bind(trimmed)
        .fetch_optional(pool)
        .await?;
        if let Some(id) = resolved
            && seen.insert(id.clone())
        {
            canonical_ids.push(id);
        }
    }
    if canonical_ids.is_empty() {
        return Ok(());
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut poll = VOLUME_DETACH_POLL_INITIAL;

    loop {
        let active: Vec<(String, String)> = sqlx::query_as(
            r#"SELECT va.state, COALESCE(e.state, '')
               FROM volume_attachments va
               LEFT JOIN environments e ON e.id = va.environment_id
               WHERE va.volume_id = ANY($1)
                 AND va.state IN ('attaching', 'attached', 'detaching')"#,
        )
        .bind(&canonical_ids)
        .fetch_all(pool)
        .await?;

        if active.is_empty() {
            return Ok(());
        }
        // Fail fast when any requested volume is held by a live environment.
        if active
            .iter()
            .any(|(att_state, env_state)| !attachment_is_transient_teardown(att_state, env_state))
        {
            return Ok(());
        }

        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Ok(());
        }
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(poll.min(remaining)).await;
        poll = (poll * 2).min(VOLUME_DETACH_POLL_MAX);
    }
}

pub(crate) async fn delete_volume_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    volume_id_or_name: &str,
) -> AppResult<()> {
    require_org_member(&state.pool, user, org_id).await?;
    let settle_deadline = tokio::time::Instant::now() + VOLUME_DETACH_SETTLE_TIMEOUT;
    wait_for_volumes_detach_settle(
        &state.pool,
        org_id,
        &[volume_id_or_name],
        VOLUME_DETACH_SETTLE_TIMEOUT,
    )
    .await?;
    let (volume_id, home_node) = loop {
        match delete_volume_in_db(&state.pool, org_id, volume_id_or_name).await {
            Ok(deleted) => break deleted,
            Err(err) if is_volume_detaching_error(&err) => {
                let remaining =
                    settle_deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(err);
                }
                wait_for_volumes_detach_settle(
                    &state.pool,
                    org_id,
                    &[volume_id_or_name],
                    remaining,
                )
                .await?;
            }
            Err(err) => return Err(err),
        }
    };

    if let Some(node_name) = home_node
        && let Some(runtime) = state.runtime.as_deref()
        && runtime.has_metal_driver()
        && let Err(err) = runtime.delete_metal_volume(&node_name, &volume_id).await
    {
        tracing::warn!(
            volume_id = %volume_id,
            node_name = %node_name,
            error = %format!("{err:#}"),
            "failed deleting local volume file on metal worker after DB tombstone"
        );
    }

    Ok(())
}

async fn delete_volume_in_db(
    pool: &PgPool,
    org_id: &str,
    volume_id_or_name: &str,
) -> AppResult<(String, Option<String>)> {
    let mut tx = pool.begin().await?;
    let volume_id = resolve_volume_id_in(&mut tx, org_id, volume_id_or_name).await?;

    let locked: LockedVolumeRow = sqlx::query_as(
        r#"SELECT id, size_gib, region, isolation_tier, state, home_node
           FROM volumes
           WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
           FOR UPDATE"#,
    )
    .bind(&volume_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(volume_not_found)?;

    let active_attachment: Option<(String, String)> = sqlx::query_as(
        r#"SELECT environment_id, state
           FROM volume_attachments
           WHERE volume_id = $1
             AND state IN ('attaching', 'attached', 'detaching')
           LIMIT 1"#,
    )
    .bind(&volume_id)
    .fetch_optional(&mut *tx)
    .await?;

    if let Some((env_id, att_state)) = active_attachment {
        if att_state == "detaching" {
            return Err(coded_owned(
                StatusCode::CONFLICT,
                "volume_detaching",
                format!("volume is currently detaching from environment {env_id}; retry shortly"),
            ));
        }
        return Err(coded_owned(
            StatusCode::CONFLICT,
            "volume_in_use",
            format!(
                "volume is currently attached to environment {env_id}; destroy or stop it first"
            ),
        ));
    }

    sqlx::query(
        r#"UPDATE volumes
           SET state = 'deleting',
               deleted_at = now(),
               updated_at = now()
           WHERE id = $1"#,
    )
    .bind(&volume_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok((locked.id, locked.home_node))
}

/// Validates requested volume mounts before any environment row is created.
pub(crate) fn validate_create_environment_volumes(
    mounts: &[EnvironmentVolumeMountInput],
    isolation_tier: &str,
    runtime_profile: &str,
) -> AppResult<()> {
    if mounts.is_empty() {
        return Ok(());
    }
    if isolation_tier == "confidential" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "confidential_volumes_not_supported",
            "persistent volumes are not supported on confidential SEV-SNP sandboxes",
        ));
    }
    if runtime_profile != RUNTIME_PROFILE_METAL_V2 {
        return Err(coded(
            StatusCode::PRECONDITION_FAILED,
            "volumes_require_metal_v2",
            "persistent volumes require the metal-v2 runtime",
        ));
    }
    if mounts.len() > MAX_VOLUME_MOUNTS {
        return Err(coded_owned(
            StatusCode::BAD_REQUEST,
            "too_many_volumes",
            format!("at most {MAX_VOLUME_MOUNTS} volumes may be attached to one sandbox"),
        ));
    }
    let mut seen_refs = BTreeSet::new();
    let mut hosted = Vec::with_capacity(mounts.len());
    for (idx, mount) in mounts.iter().enumerate() {
        let vol_ref = mount.volume_id.trim();
        if vol_ref.is_empty() {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_volume_mount",
                "volume_id must not be empty",
            ));
        }
        if !seen_refs.insert(vol_ref.to_owned()) {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "duplicate_volume_mount",
                "the same volume cannot be attached more than once to one sandbox",
            ));
        }
        hosted.push(HostedVolumeMount {
            serial: VOLUME_DISK_SERIALS[idx].to_owned(),
            mount_path: mount.mount_path.clone(),
            read_only: mount.read_only,
        });
    }
    validate_volume_mounts(&hosted).map_err(|err| {
        coded_owned(
            StatusCode::BAD_REQUEST,
            "invalid_volume_mount_path",
            err.to_string(),
        )
    })?;
    Ok(())
}

/// Atomically locks every requested persistent volume inside `tx` (sorted by
/// canonical volume ID to prevent deadlocks), enforces single-writer (`RWO`)
/// locking and node/region invariants, and inserts `volume_attachments` rows.
pub(crate) async fn attach_volumes_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    org_id: &str,
    environment_id: &str,
    region: &str,
    isolation_tier: &str,
    runtime_profile: &str,
    mounts: &[EnvironmentVolumeMountInput],
) -> AppResult<Vec<EnvironmentVolumeMountInput>> {
    validate_create_environment_volumes(mounts, isolation_tier, runtime_profile)?;
    if mounts.is_empty() {
        return Ok(Vec::new());
    }

    // Resolve names -> canonical UUIDs and reject duplicate canonical IDs.
    let mut resolved = Vec::with_capacity(mounts.len());
    let mut canonical_ids = BTreeSet::new();
    for (idx, mount) in mounts.iter().enumerate() {
        let volume_id = resolve_volume_id_in(tx, org_id, &mount.volume_id).await?;
        if !canonical_ids.insert(volume_id.clone()) {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "duplicate_volume_mount",
                "the same volume cannot be attached more than once to one sandbox",
            ));
        }
        resolved.push((idx, volume_id, mount));
    }

    // Lock rows in canonical sorted volume_id order so concurrent multi-volume
    // attaches can never deadlock.
    let mut sorted_ids: Vec<String> = canonical_ids.into_iter().collect();
    sorted_ids.sort();

    let mut common_home_node: Option<String> = None;
    for volume_id in &sorted_ids {
        let vol: LockedVolumeRow = sqlx::query_as(
            r#"SELECT id, size_gib, region, isolation_tier, state, home_node
               FROM volumes
               WHERE id = $1 AND org_id = $2 AND deleted_at IS NULL
               FOR UPDATE"#,
        )
        .bind(volume_id)
        .bind(org_id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(volume_not_found)?;

        if vol.region != region {
            return Err(coded_owned(
                StatusCode::BAD_REQUEST,
                "volume_region_mismatch",
                format!(
                    "volume {} is in region {:?}, cannot attach to sandbox in region {:?}",
                    vol.id, vol.region, region
                ),
            ));
        }
        if vol.isolation_tier != "standard" {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "confidential_volumes_not_supported",
                "confidential volumes cannot be attached in this release",
            ));
        }
        if vol.state == "deleting" || vol.state == "error" {
            return Err(coded(
                StatusCode::CONFLICT,
                "volume_unavailable",
                "volume is not available for attachment",
            ));
        }

        let active: Option<(String, String)> = sqlx::query_as(
            r#"SELECT environment_id, state
               FROM volume_attachments
               WHERE volume_id = $1
                 AND state IN ('attaching', 'attached', 'detaching')
               LIMIT 1"#,
        )
        .bind(&vol.id)
        .fetch_optional(&mut **tx)
        .await?;
        if let Some((held_env_id, att_state)) = active {
            if att_state == "detaching" {
                return Err(coded_owned(
                    StatusCode::CONFLICT,
                    "volume_detaching",
                    format!(
                        "volume {} is currently detaching from environment {held_env_id}; retry shortly",
                        vol.id
                    ),
                ));
            }
            return Err(coded_owned(
                StatusCode::CONFLICT,
                "volume_already_attached",
                format!(
                    "volume {} is already attached to running environment {held_env_id}",
                    vol.id
                ),
            ));
        }

        if let Some(node) = vol.home_node {
            if let Some(existing) = common_home_node.as_deref()
                && existing != node
            {
                return Err(coded_owned(
                    StatusCode::CONFLICT,
                    "volume_node_mismatch",
                    format!(
                        "cannot attach volumes stored on different nodes ({existing} vs {node}) to one sandbox"
                    ),
                ));
            }
            common_home_node = Some(node);
        }
    }

    let mut attached_mounts = Vec::with_capacity(resolved.len());
    for (idx, volume_id, mount) in resolved {
        let serial = VOLUME_DISK_SERIALS[idx];
        let epoch: i64 = sqlx::query_scalar(
            r#"UPDATE volumes
               SET attachment_epoch = attachment_epoch + 1,
                   state = 'attached',
                   last_attached_at = now(),
                   updated_at = now()
               WHERE id = $1
               RETURNING attachment_epoch"#,
        )
        .bind(&volume_id)
        .fetch_one(&mut **tx)
        .await?;

        let insert_res = sqlx::query(
            r#"INSERT INTO volume_attachments
                   (volume_id, environment_id, mount_path, read_only, serial,
                    node_name, attachment_epoch, state)
               VALUES ($1, $2, $3, $4, $5, $6, $7, 'attaching')"#,
        )
        .bind(&volume_id)
        .bind(environment_id)
        .bind(&mount.mount_path)
        .bind(mount.read_only)
        .bind(serial)
        .bind(&common_home_node)
        .bind(epoch)
        .execute(&mut **tx)
        .await;

        match insert_res {
            Ok(_) => {}
            Err(sqlx::Error::Database(db_err))
                if db_err.code().as_deref() == Some("23505")
                    && db_err.constraint() == Some("volume_attachments_single_active_uidx") =>
            {
                return Err(coded(
                    StatusCode::CONFLICT,
                    "volume_already_attached",
                    "volume is already attached to another environment",
                ));
            }
            Err(err) => return Err(err.into()),
        }

        attached_mounts.push(EnvironmentVolumeMountInput {
            volume_id,
            mount_path: mount.mount_path.clone(),
            read_only: mount.read_only,
        });
    }

    Ok(attached_mounts)
}

/// Loads active persistent volume mounts for one environment (for `Environment` responses).
pub(crate) async fn list_environment_volumes(
    pool: &PgPool,
    environment_id: &str,
) -> AppResult<Vec<EnvironmentVolumeMountInput>> {
    let rows: Vec<(String, String, bool)> = sqlx::query_as(
        r#"SELECT volume_id, mount_path, read_only
           FROM volume_attachments
           WHERE environment_id = $1
             AND state IN ('attaching', 'attached', 'detaching')
           ORDER BY serial ASC"#,
    )
    .bind(environment_id)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(volume_id, mount_path, read_only)| EnvironmentVolumeMountInput {
                volume_id,
                mount_path,
                read_only,
            },
        )
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn err_code(err: &AppError) -> Option<&'static str> {
        match err {
            AppError::Coded { code, .. } | AppError::CodedWithMetadata { code, .. } => Some(*code),
            _ => None,
        }
    }

    #[test]
    fn create_validation_fails_closed_on_confidential_non_metal_and_bad_paths() {
        let mount = EnvironmentVolumeMountInput {
            volume_id: "vol-1".into(),
            mount_path: "/mnt/data".into(),
            read_only: false,
        };
        assert_eq!(
            err_code(
                &validate_create_environment_volumes(
                    std::slice::from_ref(&mount),
                    "confidential",
                    RUNTIME_PROFILE_METAL_V2
                )
                .unwrap_err()
            ),
            Some("confidential_volumes_not_supported")
        );
        assert_eq!(
            err_code(
                &validate_create_environment_volumes(
                    std::slice::from_ref(&mount),
                    "standard",
                    "standard"
                )
                .unwrap_err()
            ),
            Some("volumes_require_metal_v2")
        );
        assert!(
            validate_create_environment_volumes(
                std::slice::from_ref(&mount),
                "standard",
                RUNTIME_PROFILE_METAL_V2
            )
            .is_ok()
        );
        let bad_path = EnvironmentVolumeMountInput {
            volume_id: "vol-1".into(),
            mount_path: "/etc/shadow".into(),
            read_only: false,
        };
        assert_eq!(
            err_code(
                &validate_create_environment_volumes(
                    &[bad_path],
                    "standard",
                    RUNTIME_PROFILE_METAL_V2
                )
                .unwrap_err()
            ),
            Some("invalid_volume_mount_path")
        );
    }
}

#[cfg(test)]
mod database_tests {
    use super::*;
    use crate::test_database_support::TestDatabase;
    use codewire_orchestration_core::volumes::{
        mark_environment_volumes_detaching, record_attached_volumes_node,
        release_environment_volumes,
    };

    fn err_code(err: &AppError) -> Option<&'static str> {
        match err {
            AppError::Coded { code, .. } | AppError::CodedWithMetadata { code, .. } => Some(*code),
            _ => None,
        }
    }

    async fn insert_stub_env(pool: &PgPool, org_id: &str, user_id: &str, name: &str) -> String {
        sqlx::query_scalar(
            r#"INSERT INTO environments
                   (id, org_id, created_by, name, type, state, desired_state,
                    cpu_millicores, memory_mb, disk_gb, isolation_tier,
                    runtime_profile, region, cell_id, project_spec)
               VALUES ($1, $2, $3, $4, 'sandbox', 'running', 'started',
                       1000, 1024, 20, 'standard',
                       'metal-v2', 'eu', 'eu-1', '{}'::jsonb)
               RETURNING id"#,
        )
        .bind(format!("env-{name}"))
        .bind(org_id)
        .bind(user_id)
        .bind(name)
        .fetch_one(pool)
        .await
        .expect("insert stub env")
    }

    #[tokio::test]
    #[ignore = "requires isolated TEST_DATABASE_URL"]
    async fn db_volume_crud_name_lookup_and_cross_org_isolation() -> anyhow::Result<()> {
        let db = TestDatabase::create().await?;
        let result = async {
            let pool = &db.pool;
            let org_a = "vol-crud-org-a";
            let org_b = "vol-crud-org-b";
            let user_a = "vol-crud-user-a";
            db.user(user_a).await?;
            db.organization(org_a).await?;
            db.organization(org_b).await?;

            let (vol, fork) = create_volume_in_db(
                pool,
                CreditEnforcement::Off,
                user_a,
                org_a,
                "eu",
                CreateVolumeInput {
                    name: "shared-data".into(),
                    size_gib: Some(25),
                    region: None,
                    source_volume_id: None,
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            assert!(fork.is_none());
            assert_eq!(vol.size_gib, 25);
            assert_eq!(vol.size_bytes(), 25 * BYTES_PER_GIB);
            assert_eq!(vol.region, "eu");
            assert_eq!(vol.state, "available");

            // Duplicate active name in same org fails closed.
            let dup = create_volume_in_db(
                pool,
                CreditEnforcement::Off,
                user_a,
                org_a,
                "eu",
                CreateVolumeInput {
                    name: "shared-data".into(),
                    size_gib: None,
                    region: None,
                    source_volume_id: None,
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err_code(&dup), Some("volume_name_taken"));

            // Lookup by ID and by name works in org_a, rejected in org_b.
            assert_eq!(
                get_volume_in_db(pool, org_a, &vol.id).await.unwrap().id,
                vol.id
            );
            assert_eq!(
                get_volume_in_db(pool, org_a, "shared-data")
                    .await
                    .unwrap()
                    .id,
                vol.id
            );
            assert_eq!(
                err_code(&get_volume_in_db(pool, org_b, &vol.id).await.unwrap_err()),
                Some("volume_not_found")
            );
            assert_eq!(
                list_volumes_in_db(pool, org_a, None, None)
                    .await
                    .unwrap()
                    .len(),
                1
            );
            assert!(
                list_volumes_in_db(pool, org_b, None, None)
                    .await
                    .unwrap()
                    .is_empty()
            );

            delete_volume_in_db(pool, org_a, "shared-data")
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            assert_eq!(
                err_code(&get_volume_in_db(pool, org_a, &vol.id).await.unwrap_err()),
                Some("volume_not_found")
            );
            Ok(())
        }
        .await;
        db.finish(result).await
    }

    #[tokio::test]
    #[ignore = "requires isolated TEST_DATABASE_URL"]
    async fn db_volume_single_writer_lock_detaching_and_delete_protection() -> anyhow::Result<()> {
        let db = TestDatabase::create().await?;
        let result = async {
            let pool = &db.pool;
            let org_id = "vol-rwo-org";
            let user_id = "vol-rwo-user";
            db.user(user_id).await?;
            db.organization(org_id).await?;
            let env1 = insert_stub_env(pool, org_id, user_id, "sbx-1").await;
            let env2 = insert_stub_env(pool, org_id, user_id, "sbx-2").await;

            let (vol, _) = create_volume_in_db(
                pool,
                CreditEnforcement::Off,
                user_id,
                org_id,
                "eu",
                CreateVolumeInput {
                    name: "rwo-vol".into(),
                    size_gib: Some(10),
                    region: None,
                    source_volume_id: None,
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

            // Attach to env1.
            let mount = EnvironmentVolumeMountInput {
                volume_id: vol.name.clone(),
                mount_path: "/mnt/bench-volume".into(),
                read_only: false,
            };
            let mut tx = pool.begin().await?;
            let attached = attach_volumes_in_tx(
                &mut tx,
                org_id,
                &env1,
                "eu",
                "standard",
                RUNTIME_PROFILE_METAL_V2,
                std::slice::from_ref(&mount),
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            tx.commit().await?;
            assert_eq!(attached.len(), 1);
            assert_eq!(attached[0].volume_id, vol.id);

            record_attached_volumes_node(pool, &env1, "cw-eu-1").await?;
            let loaded = fetch_volume_row_by_id(pool, org_id, &vol.id)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            assert_eq!(loaded.state, "attached");
            assert_eq!(
                loaded.attached_environment_id.as_deref(),
                Some(env1.as_str())
            );
            assert_eq!(loaded.home_node.as_deref(), Some("cw-eu-1"));

            // Second concurrent sandbox attach is refused with volume_already_attached.
            let mut tx2 = pool.begin().await?;
            let err = attach_volumes_in_tx(
                &mut tx2,
                org_id,
                &env2,
                "eu",
                "standard",
                RUNTIME_PROFILE_METAL_V2,
                std::slice::from_ref(&mount),
            )
            .await
            .unwrap_err();
            assert_eq!(err_code(&err), Some("volume_already_attached"));
            drop(tx2);

            // Delete while attached is refused with volume_in_use.
            assert_eq!(
                err_code(
                    &delete_volume_in_db(pool, org_id, &vol.id)
                        .await
                        .unwrap_err()
                ),
                Some("volume_in_use")
            );

            // Transition to detaching -> attach and delete both return retryable volume_detaching.
            mark_environment_volumes_detaching(pool, &env1).await?;
            let mut tx3 = pool.begin().await?;
            let detaching_err = attach_volumes_in_tx(
                &mut tx3,
                org_id,
                &env2,
                "eu",
                "standard",
                RUNTIME_PROFILE_METAL_V2,
                std::slice::from_ref(&mount),
            )
            .await
            .unwrap_err();
            assert_eq!(err_code(&detaching_err), Some("volume_detaching"));
            drop(tx3);
            assert_eq!(
                err_code(
                    &delete_volume_in_db(pool, org_id, &vol.id)
                        .await
                        .unwrap_err()
                ),
                Some("volume_detaching")
            );

            // Release env1 -> env2 can reattach cleanly, then release & delete.
            release_environment_volumes(pool, &env1).await?;
            let mut tx4 = pool.begin().await?;
            attach_volumes_in_tx(
                &mut tx4,
                org_id,
                &env2,
                "eu",
                "standard",
                RUNTIME_PROFILE_METAL_V2,
                std::slice::from_ref(&mount),
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            tx4.commit().await?;
            assert_eq!(
                list_environment_volumes(pool, &env2).await.unwrap().len(),
                1
            );

            release_environment_volumes(pool, &env2).await?;
            delete_volume_in_db(pool, org_id, &vol.id)
                .await
                .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            Ok(())
        }
        .await;
        db.finish(result).await
    }

    #[tokio::test]
    #[ignore = "requires isolated TEST_DATABASE_URL"]
    async fn db_volume_quota_enforcement_and_cow_fork_metadata() -> anyhow::Result<()> {
        let db = TestDatabase::create().await?;
        let result = async {
            let pool = &db.pool;
            let org_id = "vol-quota-org";
            let user_id = "vol-quota-user";
            db.user(user_id).await?;
            db.organization(org_id).await?;

            // Default org (no paid plan) gets 200 GiB aggregate cap.
            let (v1, _) = create_volume_in_db(
                pool,
                CreditEnforcement::Off,
                user_id,
                org_id,
                "eu",
                CreateVolumeInput {
                    name: "big-base".into(),
                    size_gib: Some(150),
                    region: None,
                    source_volume_id: None,
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;

            // Exceeding 200 GiB fails closed with volume_storage_quota_exceeded.
            let quota_err = create_volume_in_db(
                pool,
                CreditEnforcement::Off,
                user_id,
                org_id,
                "eu",
                CreateVolumeInput {
                    name: "too-big".into(),
                    size_gib: Some(60),
                    region: None,
                    source_volume_id: None,
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err_code(&quota_err), Some("volume_storage_quota_exceeded"));

            // Forking from v1 on unlimited rate card inherits size, region, and home_node.
            sqlx::query("UPDATE organizations SET rate_card = 'unlimited' WHERE id = $1")
                .bind(org_id)
                .execute(pool)
                .await?;
            sqlx::query("UPDATE volumes SET home_node = 'cw-eu-2' WHERE id = $1")
                .bind(&v1.id)
                .execute(pool)
                .await?;

            let (forked, fork_req) = create_volume_in_db(
                pool,
                CreditEnforcement::Off,
                user_id,
                org_id,
                "eu",
                CreateVolumeInput {
                    name: "big-fork".into(),
                    size_gib: None,
                    region: None,
                    source_volume_id: Some("big-base".into()),
                },
            )
            .await
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
            assert_eq!(forked.size_gib, 150);
            assert_eq!(forked.source_volume_id.as_deref(), Some(v1.id.as_str()));
            assert_eq!(forked.home_node.as_deref(), Some("cw-eu-2"));
            assert_eq!(fork_req, Some(("cw-eu-2".to_owned(), v1.id)));
            Ok(())
        }
        .await;
        db.finish(result).await
    }

    #[test]
    fn transient_teardown_classifier_waits_for_detaching_and_fails_fast_for_running() {
        assert!(attachment_is_transient_teardown("detaching", "running"));
        assert!(attachment_is_transient_teardown("detaching", "destroying"));
        assert!(attachment_is_transient_teardown("attached", "destroying"));
        assert!(attachment_is_transient_teardown("attached", "stopping"));
        assert!(attachment_is_transient_teardown("attaching", "destroying"));
        assert!(!attachment_is_transient_teardown("attached", "running"));
        assert!(!attachment_is_transient_teardown("attaching", "creating"));
        assert!(!attachment_is_transient_teardown("attached", "starting"));
        assert!(is_volume_detaching_error(&coded(
            StatusCode::CONFLICT,
            "volume_detaching",
            "detaching",
        )));
        assert!(!is_volume_detaching_error(&coded(
            StatusCode::CONFLICT,
            "volume_already_attached",
            "attached",
        )));
    }
}
