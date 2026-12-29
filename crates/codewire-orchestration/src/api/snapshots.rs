//! Hosted disk snapshots (#3046 H1): the shared logic behind `SnapshotService`.
//!
//! A snapshot is private to its creator: every read and delete matches on the
//! organization and the authenticated user. Capture and deletion run in Temporal
//! workflows; this only records the request and starts them.

use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::credit_enforcement::CreditEnforcement;
use codewire_server_core::org_deletion::{
    OrganizationRuntimeMutationError, run_environment_runtime_mutation,
    run_organization_runtime_mutation,
};
use codewire_server_core::{AppError, AppResult};
use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;

use super::ApiState;
use super::environments::{
    EnvSummary, check_credit_in, check_not_suspended_in, coded, fetch_env_summary,
    is_unlimited_rate_card, require_environment_access, require_org_member,
    take_org_user_rate_limit,
};
use crate::sandbox::template::{RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD};
use codewire_server_core::rate_limit;

const MAX_NAME_CHARS: usize = 128;
/// Captures running at once in one organization across snapshots, checkpoints,
/// and live forks. Each is a Kata VM and a restored volume on a shared thin pool.
pub(crate) const MAX_CAPTURING_PER_ORG: i64 = 4;
/// Active snapshots (`capturing` or `ready`) one organization may hold.
/// Failed and deleting snapshots are excluded, and organizations on
/// `rate_card = 'unlimited'` bypass this cap. A safety bound while nothing
/// bills for them: the owner's "no quota" (Q7, #3046) is for billed storage,
/// so this goes with the billing meter (H4). Production runs without H4 under
/// this bound (owner, 2026-11-12, #4370).
const MAX_SNAPSHOTS_PER_ORG: i64 = 32;

fn snapshot_quota_exceeded(held: i64, unlimited: bool) -> bool {
    !unlimited && held >= MAX_SNAPSHOTS_PER_ORG
}
const COLUMNS: &str = "id, org_id, source_environment_id, name, state, failure_code, size_bytes, \
                       live_checkpoint_record, region, cell_id, created_at, last_used_at";

#[derive(Clone, Debug, FromRow)]
pub struct SnapshotRow {
    pub id: String,
    pub org_id: String,
    pub source_environment_id: String,
    pub name: String,
    pub state: String,
    pub failure_code: Option<String>,
    pub size_bytes: Option<i64>,
    pub live_checkpoint_record: Option<serde_json::Value>,
    pub region: String,
    pub cell_id: String,
    pub created_at: OffsetDateTime,
    pub last_used_at: OffsetDateTime,
}

/// A name is one visible token, so a command line and a later `--snapshot` can
/// carry it. Mirrors what `cw snapshot create` accepts locally.
pub(crate) fn valid_snapshot_name(name: &str) -> bool {
    let mut characters = name.chars();
    let starts = characters.next().is_some_and(|c| c.is_ascii_alphanumeric());
    starts
        && name.chars().count() <= MAX_NAME_CHARS
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn not_found() -> AppError {
    coded(
        StatusCode::NOT_FOUND,
        "snapshot_not_found",
        "snapshot not found",
    )
}

/// Count captures currently in flight for `org_id` across snapshots,
/// checkpoints, and live forks so all three share one concurrency budget.
pub(crate) async fn count_org_capturing_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: &str,
) -> AppResult<i64> {
    let count: i64 = sqlx::query_scalar(
        "SELECT
             (SELECT count(*) FROM hosted_snapshots
               WHERE org_id = $1 AND state = 'capturing')
           + (SELECT count(*) FROM environment_checkpoints
               WHERE org_id = $1 AND state = 'capturing')
           + (SELECT count(*) FROM environment_fork_captures
               WHERE org_id = $1 AND state = 'capturing')",
    )
    .bind(org_id)
    .fetch_one(&mut **tx)
    .await?;
    Ok(count)
}

/// Insert the row, refusing a name the creator already uses.
async fn insert_snapshot(
    pool: &PgPool,
    credit_enforcement: CreditEnforcement,
    user_id: &str,
    org_id: &str,
    environment_id: &str,
    name: &str,
) -> AppResult<SnapshotRow> {
    // One writer per organization at a time, so two creates can't both pass the
    // bounds. The lock ends with the transaction.
    let mut tx = pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('hosted_snapshots:' || $1, 0))")
        .bind(org_id)
        .execute(&mut *tx)
        .await?;
    // No credit, no capture, as creates and starts are refused (#3381): "if they
    // don't have any balance we can't do any snapshots" (owner, 2026-11-12, #4370).
    // A fork from a snapshot is a create, refused by the create's own check.
    // A suspended organization captures nothing either (#3297).
    check_not_suspended_in(&mut tx, org_id).await?;
    if credit_enforcement.is_on() {
        check_credit_in(&mut tx, org_id).await?;
    }
    let rate_card: Option<String> =
        sqlx::query_scalar("SELECT rate_card FROM organizations WHERE id = $1")
            .bind(org_id)
            .fetch_optional(&mut *tx)
            .await?;
    let unlimited = is_unlimited_rate_card(rate_card.as_deref());
    let capturing = count_org_capturing_in(&mut tx, org_id).await?;
    let held: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM hosted_snapshots \
          WHERE org_id = $1 AND state NOT IN ('deleting', 'failed')",
    )
    .bind(org_id)
    .fetch_one(&mut *tx)
    .await?;
    if capturing >= MAX_CAPTURING_PER_ORG {
        return Err(coded(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_captures",
            "this organization has too many snapshots being captured; try again shortly",
        ));
    }
    if snapshot_quota_exceeded(held, unlimited) {
        return Err(coded(
            StatusCode::CONFLICT,
            "snapshot_limit_reached",
            "this organization holds the most snapshots it can; remove one first",
        ));
    }
    let inserted = sqlx::query_as::<_, SnapshotRow>(sqlx::AssertSqlSafe(format!(
        "INSERT INTO hosted_snapshots
             (org_id, created_by, source_environment_id, name, idle_stop_seconds,
              idle_suspend_seconds, idle_hibernate_seconds, region, cell_id, storage_layout,
              source_image)
         -- The source's idle stop, suspend, hibernate, immutable (region, cell_id),
         -- workspace storage_layout, and pinned image as they are now
         -- (#3384, #5529, #6647, #7668, #8023, #9028).
         VALUES ($1, $2, $3, $4,
                 (SELECT idle_stop_seconds FROM environments WHERE id = $3),
                 (SELECT idle_suspend_seconds FROM environments WHERE id = $3),
                 (SELECT idle_hibernate_seconds FROM environments WHERE id = $3),
                 COALESCE((SELECT region FROM environments WHERE id = $3), 'eu'),
                 COALESCE((SELECT cell_id FROM environments WHERE id = $3), 'eu-1'),
                 COALESCE((SELECT storage_layout FROM environments WHERE id = $3), 'filesystem'),
                 (SELECT NULLIF(BTRIM(COALESCE(project_spec->>'image', '')), '')
                    FROM environments WHERE id = $3))
         ON CONFLICT (org_id, created_by, name) DO NOTHING
         RETURNING {COLUMNS}"
    )))
    .bind(org_id)
    .bind(user_id)
    .bind(environment_id)
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    inserted.ok_or_else(|| {
        coded(
            StatusCode::CONFLICT,
            "snapshot_name_taken",
            "you already have a snapshot with this name",
        )
    })
}

/// Only an environment's creator may capture it, for now. A snapshot is a durable
/// private copy of the environment's home and the logins in it, kept by whoever
/// took it, and the owner's reason for clearing only current token files assumes
/// the snapshotter owns those credentials. An organization admin, who may otherwise
/// manage the environment, may not. Whether to widen this is the owner's call.
async fn require_environment_creator(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    environment_id: &str,
) -> AppResult<()> {
    let creator: Option<Option<String>> =
        sqlx::query_scalar("SELECT created_by FROM environments WHERE id = $1 AND org_id = $2")
            .bind(environment_id)
            .bind(org_id)
            .fetch_optional(pool)
            .await?;
    if creator.flatten().as_deref() == Some(user_id) {
        return Ok(());
    }
    Err(coded(
        StatusCode::FORBIDDEN,
        "access_denied",
        "only the environment's creator can snapshot it",
    ))
}

fn is_live_snapshot_profile(profile: &str) -> bool {
    matches!(profile, RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2)
}

/// Whether `env` may have a hosted disk snapshot captured (#3046, #7116, #8549,
/// `docs/journeys/snapshots-and-forks.md` `snap-capture` and `snap-capture-live`).
/// Stopped non-confidential Sandboxes and running `standard`/`metal-v2`
/// Sandboxes (active or VM-paused) are eligible.
fn check_snapshot_source(env: &EnvSummary) -> AppResult<()> {
    if env.isolation_tier == "confidential" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "snapshots_unavailable",
            "confidential environments do not support snapshots",
        ));
    }
    if env.state == "stopped"
        || (env.state == "running" && is_live_snapshot_profile(&env.runtime_profile))
    {
        return Ok(());
    }
    let detail = if is_live_snapshot_profile(&env.runtime_profile) {
        "environment must be running or stopped to snapshot it"
    } else {
        "environment must be stopped to snapshot it"
    };
    Err(coded(StatusCode::BAD_REQUEST, "invalid_state", detail))
}

/// The create API's span: the snapshot id is recorded once the row exists.
/// Result of admitting and dispatching a hosted disk snapshot capture (#9012).
pub struct CreateSnapshotOutcome {
    pub snapshot: SnapshotRow,
    pub operation_id: Option<String>,
}

#[tracing::instrument(
    level = "debug",
    name = "create_snapshot",
    skip_all,
    fields(environment_id = %environment_id, snapshot_id = tracing::field::Empty)
)]
pub async fn create_snapshot_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    name: &str,
) -> AppResult<CreateSnapshotOutcome> {
    require_org_member(&state.pool, user, org_id).await?;
    require_environment_access(
        &state.pool,
        user,
        environment_id,
        org_id,
        "owner",
        "only the environment's creator can snapshot it",
    )
    .await?;
    require_environment_creator(&state.pool, &user.user_id, org_id, environment_id).await?;
    let env = fetch_env_summary(&state.pool, org_id, environment_id).await?;
    if state.sandbox_cfg.volume_snapshot_class.is_empty()
        && env.runtime_profile != RUNTIME_PROFILE_METAL_V2
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "snapshots_unavailable",
            "this deployment does not offer hosted snapshots",
        ));
    }
    if !valid_snapshot_name(name) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_snapshot_name",
            "a snapshot name starts with a letter or digit and holds at most 128 letters, \
             digits, dots, underscores and hyphens",
        ));
    }
    take_org_user_rate_limit(
        &state.pool,
        org_id,
        &rate_limit::SNAPSHOT_CREATE,
        &user.user_id,
        "snapshot creates",
    )
    .await?;
    check_snapshot_source(&env)?;

    let dispatch_ambiguous = AtomicBool::new(false);
    let owned_state = state.clone();
    let owned_user = user.clone();
    let owned_org_id = org_id.to_owned();
    let owned_environment_id = environment_id.to_owned();
    let owned_name = name.to_owned();
    let owned_runtime_profile = env.runtime_profile.clone();
    let owned_isolation_tier = env.isolation_tier.clone();
    run_environment_runtime_mutation(&state.pool, org_id, environment_id, async move {
        let result: AppResult<CreateSnapshotOutcome> = async {
            let t_total = std::time::Instant::now();
            let t_insert = std::time::Instant::now();
            let row = insert_snapshot(
                &owned_state.pool,
                owned_state.credit_enforcement,
                &owned_user.user_id,
                &owned_org_id,
                &owned_environment_id,
                &owned_name,
            )
            .await?;
            let insert_ms = u64::try_from(t_insert.elapsed().as_millis()).unwrap_or(u64::MAX);
            tracing::Span::current().record("snapshot_id", row.id.as_str());
            // D3A/D3B inline-first local CoW capture on metal-v2; fall back to
            // durable Postgres `orchestration_jobs` (zero Temporal).
            if row.cell_id == owned_state.local_cell_id.as_str()
                && let Some(wctx) = owned_state.inline_worker.as_deref()
            {
                let t_inline = std::time::Instant::now();
                let outcome = Box::pin(
                    crate::worker::metal_inline_ops::capture_local_snapshot_core(
                        wctx,
                        &owned_org_id,
                        &owned_runtime_profile,
                        &owned_isolation_tier,
                        &row.id,
                        crate::worker::metal_inline_ops::INLINE_CAPTURE_TIMEOUT,
                    ),
                )
                .await;
                let inline_capture_ms =
                    u64::try_from(t_inline.elapsed().as_millis()).unwrap_or(u64::MAX);
                if outcome == crate::worker::metal_inline_ops::InlineCaptureOutcome::Completed {
                    let t_readback = std::time::Instant::now();
                    let final_row = creators_snapshot(
                        &owned_state.pool,
                        &owned_user.user_id,
                        &owned_org_id,
                        &row.id,
                    )
                    .await
                    .unwrap_or(row);
                    let readback_ms =
                        u64::try_from(t_readback.elapsed().as_millis()).unwrap_or(u64::MAX);
                    tracing::info!(
                        environment_id = %owned_environment_id,
                        insert_ms,
                        inline_capture_ms,
                        readback_ms,
                        total_ms = u64::try_from(t_total.elapsed().as_millis()).unwrap_or(u64::MAX),
                        "create_snapshot_core: inline metal-v2 capture settled"
                    );
                    return Ok(CreateSnapshotOutcome {
                        snapshot: final_row,
                        operation_id: None,
                    });
                }
            }
            // Enqueue durable `orchestration_jobs` capture (single-flight + pg_notify).
            let job_req = crate::worker::jobs::EnqueueJobRequest::new(
                crate::worker::jobs::JobKind::SnapshotCapture,
                &row.id,
            )
            .with_environment_id(&owned_environment_id);
            let op_id = match crate::worker::jobs::store::enqueue_job_returning_id(
                &owned_state.pool,
                &job_req,
            )
            .await
            {
                Ok(op_id) => op_id,
                Err(err) => {
                    tracing::error!(
                        snapshot_id = %row.id,
                        error = %err,
                        "failed to enqueue orchestration_jobs snapshot_capture"
                    );
                    dispatch_ambiguous.store(true, Ordering::Release);
                    return Err(coded(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "failed to start the snapshot",
                    ));
                }
            };
            Ok(CreateSnapshotOutcome {
                snapshot: row,
                operation_id: Some(op_id),
            })
        }
        .await;
        match result {
            Ok(row) => Ok(row),
            Err(error) if dispatch_ambiguous.load(Ordering::Acquire) => {
                Err(OrganizationRuntimeMutationError::ambiguous(error))
            }
            Err(error) => Err(error.into()),
        }
    })
    .await
}

async fn creators_snapshots(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
) -> AppResult<Vec<SnapshotRow>> {
    Ok(
        sqlx::query_as::<_, SnapshotRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM hosted_snapshots
          WHERE org_id = $1 AND created_by = $2
          ORDER BY created_at DESC, id"
        )))
        .bind(org_id)
        .bind(user_id)
        .fetch_all(pool)
        .await?,
    )
}

async fn creators_snapshot(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    snapshot_id: &str,
) -> AppResult<SnapshotRow> {
    sqlx::query_as::<_, SnapshotRow>(sqlx::AssertSqlSafe(format!(
        "SELECT {COLUMNS} FROM hosted_snapshots
          WHERE id = $1 AND org_id = $2 AND created_by = $3"
    )))
    .bind(snapshot_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await?
    .ok_or_else(not_found)
}

/// Mark a snapshot for deletion, including a capture still in progress so
/// stuck or abandoned captures can be cleaned up. The `FOR UPDATE` row lock
/// serializes with any capture create in flight (`FOR SHARE` /
/// `FOR NO KEY UPDATE`) and with an environment being created from the
/// snapshot, whose volume may not exist yet to hold it in place.
async fn mark_deleting(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    snapshot_id: &str,
) -> AppResult<SnapshotRow> {
    let mut transaction = pool.begin().await?;
    sqlx::query_scalar::<_, String>(
        "SELECT id FROM hosted_snapshots
          WHERE id = $1 AND org_id = $2 AND created_by = $3
            AND state IN ('capturing', 'ready', 'failed', 'deleting')
          FOR UPDATE",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(&mut *transaction)
    .await?
    .ok_or_else(not_found)?;
    let in_use: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM environments
                         WHERE source_snapshot_id = $1
                           AND state IN ('pending', 'creating'))",
    )
    .bind(snapshot_id)
    .fetch_one(&mut *transaction)
    .await?;
    if in_use {
        return Err(coded(
            StatusCode::CONFLICT,
            "snapshot_in_use",
            "an environment is being created from this snapshot; try again when it has started",
        ));
    }
    let row = sqlx::query_as::<_, SnapshotRow>(sqlx::AssertSqlSafe(format!(
        "UPDATE hosted_snapshots SET state = 'deleting', updated_at = now()
          WHERE id = $1
          RETURNING {COLUMNS}"
    )))
    .bind(snapshot_id)
    .fetch_one(&mut *transaction)
    .await?;
    // Atomic transactional outbox (D3B): commit state='deleting' + durable job
    // enqueue + pg_notify in 1 Postgres TX, eliminating dispatch_ambiguous.
    let job_req = crate::worker::jobs::EnqueueJobRequest::new(
        crate::worker::jobs::JobKind::SnapshotDelete,
        &row.id,
    )
    .with_environment_id(&row.source_environment_id);
    crate::worker::jobs::store::enqueue_job_in_tx(&mut transaction, &job_req).await?;
    transaction.commit().await?;
    Ok(row)
}

pub async fn list_snapshots_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<Vec<SnapshotRow>> {
    require_org_member(&state.pool, user, org_id).await?;
    creators_snapshots(&state.pool, &user.user_id, org_id).await
}

pub async fn get_snapshot_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    snapshot_id: &str,
) -> AppResult<SnapshotRow> {
    require_org_member(&state.pool, user, org_id).await?;
    creators_snapshot(&state.pool, &user.user_id, org_id, snapshot_id).await
}

async fn update_snapshot_name(
    pool: &PgPool,
    user_id: &str,
    org_id: &str,
    snapshot_id: &str,
    name: &str,
) -> AppResult<SnapshotRow> {
    let updated = sqlx::query_as::<_, SnapshotRow>(sqlx::AssertSqlSafe(format!(
        "UPDATE hosted_snapshots
            SET name = $1, updated_at = now()
          WHERE id = $2 AND org_id = $3 AND created_by = $4
            AND state <> 'deleting'
          RETURNING {COLUMNS}"
    )))
    .bind(name)
    .bind(snapshot_id)
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(pool)
    .await
    .map_err(|error| match &error {
        sqlx::Error::Database(database)
            if database.constraint() == Some("hosted_snapshots_creator_name_key")
                || database.code().as_deref() == Some("23505") =>
        {
            coded(
                StatusCode::CONFLICT,
                "snapshot_name_taken",
                "you already have a snapshot with this name",
            )
        }
        _ => AppError::from(error),
    })?;
    updated.ok_or_else(not_found)
}

#[tracing::instrument(
    level = "debug",
    name = "rename_snapshot",
    skip_all,
    fields(snapshot_id = %snapshot_id)
)]
pub async fn rename_snapshot_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    snapshot_id: &str,
    name: &str,
) -> AppResult<SnapshotRow> {
    require_org_member(&state.pool, user, org_id).await?;
    if !valid_snapshot_name(name) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_snapshot_name",
            "a snapshot name starts with a letter or digit and holds at most 128 letters, \
             digits, dots, underscores and hyphens",
        ));
    }
    let current = creators_snapshot(&state.pool, &user.user_id, org_id, snapshot_id).await?;
    if current.state == "deleting" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "this snapshot is being deleted",
        ));
    }
    if current.name == name {
        return Ok(current);
    }
    update_snapshot_name(&state.pool, &user.user_id, org_id, snapshot_id, name).await
}

/// Mark the snapshot for deletion and start its workflow.
#[tracing::instrument(
    level = "debug",
    name = "delete_snapshot",
    skip_all,
    fields(snapshot_id = %snapshot_id)
)]
pub async fn delete_snapshot_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    snapshot_id: &str,
) -> AppResult<SnapshotRow> {
    let _current = get_snapshot_core(state, user, org_id, snapshot_id).await?;

    let owned_state = state.clone();
    let owned_user_id = user.user_id.clone();
    let owned_org_id = org_id.to_owned();
    let owned_snapshot_id = snapshot_id.to_owned();
    run_organization_runtime_mutation(&state.pool, org_id, async move {
        mark_deleting(
            &owned_state.pool,
            &owned_user_id,
            &owned_org_id,
            &owned_snapshot_id,
        )
        .await
        .map_err(Into::into)
    })
    .await
}

#[cfg(test)]
mod tests {
    use sqlx::postgres::PgPoolOptions;

    use super::*;

    async fn seed(pool: &PgPool) -> (String, String, String) {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let creator = format!("user_snapshot_creator_{suffix}");
        let other = format!("user_snapshot_other_{suffix}");
        let org = format!("org-snapshot-{suffix}");
        for user in [&creator, &other] {
            sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
                .bind(user)
                .bind(format!("{user}@example.test"))
                .execute(pool)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $1, $1, $2)",
        )
        .bind(&org)
        .bind(&creator)
        .execute(pool)
        .await
        .unwrap();
        (creator, other, org)
    }

    fn is_code(error: AppError, want: &str) -> bool {
        matches!(error, AppError::Coded { code, .. } if code == want)
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_only_its_creator_starts_from_a_ready_snapshot_that_fits() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let (creator, other, org) = seed(&pool).await;
        let admit = |user: String, id: String, disk: i32| {
            let pool = pool.clone();
            let org = org.clone();
            async move {
                let mut transaction = pool.begin().await.unwrap();
                let result = crate::api::create::admit_source_snapshot(
                    &mut transaction,
                    &org,
                    &user,
                    &id,
                    disk,
                    None,
                    None,
                )
                .await;
                transaction.commit().await.unwrap();
                if result.is_ok() {
                    crate::api::create::touch_source_snapshot_last_used(&pool, &org, &id).await;
                }
                result
            }
        };
        let row = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env-gone",
            "source",
        )
        .await
        .unwrap();
        assert!(is_code(
            admit(creator.clone(), row.id.clone(), 80)
                .await
                .unwrap_err(),
            "snapshot_not_ready"
        ));
        sqlx::query(
            "UPDATE hosted_snapshots
                SET state = 'ready', size_bytes = $2,
                    last_used_at = now() - interval '1 day'
              WHERE id = $1",
        )
        .bind(&row.id)
        .bind(80_i64 << 30)
        .execute(&pool)
        .await
        .unwrap();

        assert!(is_code(
            admit(other.clone(), row.id.clone(), 80).await.unwrap_err(),
            "snapshot_not_found"
        ));
        assert!(is_code(
            admit(creator.clone(), "no-such-snapshot".into(), 80)
                .await
                .unwrap_err(),
            "snapshot_not_found"
        ));
        assert!(is_code(
            admit(creator.clone(), row.id.clone(), 79)
                .await
                .unwrap_err(),
            "snapshot_disk_too_small"
        ));
        let used = || async {
            sqlx::query_scalar::<_, bool>(
                "SELECT last_used_at > now() - interval '1 minute'
                   FROM hosted_snapshots WHERE id = $1",
            )
            .bind(&row.id)
            .fetch_one(&pool)
            .await
            .unwrap()
        };
        assert!(!used().await, "a refused create is not a use");
        admit(creator.clone(), row.id.clone(), 80).await.unwrap();
        assert!(used().await, "a create counts as a use");

        // While an environment is being created from it, its volume may not
        // exist yet to hold the snapshot, so it can't be deleted.
        let environment = format!("env-fork-{}", uuid::Uuid::new_v4().simple());
        const PROJECT_SPEC: &str = r#"{"schema_version":1,"working_directory":"/workspace"}"#;
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, slug, project_spec)
             VALUES ($1, $2, 'Fork test', $1, $3::jsonb)",
        )
        .bind(&environment)
        .bind(&org)
        .bind(PROJECT_SPEC)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environments
               (id, org_id, created_by, type, preset_id, project_spec, state, source_snapshot_id)
             VALUES ($1, $2, $3, 'sandbox', $1, $4::jsonb, 'creating', $5)",
        )
        .bind(&environment)
        .bind(&org)
        .bind(&creator)
        .bind(PROJECT_SPEC)
        .bind(&row.id)
        .execute(&pool)
        .await
        .unwrap();
        assert!(is_code(
            mark_deleting(&pool, &creator, &org, &row.id)
                .await
                .unwrap_err(),
            "snapshot_in_use"
        ));
        assert_eq!(
            creators_snapshot(&pool, &creator, &org, &row.id)
                .await
                .unwrap()
                .state,
            "ready"
        );
        sqlx::query("UPDATE environments SET state = 'running' WHERE id = $1")
            .bind(&environment)
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            mark_deleting(&pool, &creator, &org, &row.id)
                .await
                .unwrap()
                .state,
            "deleting"
        );
        assert!(is_code(
            admit(creator.clone(), row.id.clone(), 80)
                .await
                .unwrap_err(),
            "snapshot_not_ready"
        ));
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_concurrent_snapshot_forks_do_not_deadlock_and_update_last_used_at() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(8)
            .connect(&database_url)
            .await
            .unwrap();
        let (creator, _, org) = seed(&pool).await;
        let row = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env-fanout-source",
            "fanout-source",
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE hosted_snapshots
                SET state = 'ready', size_bytes = $2,
                    last_used_at = now() - interval '1 day'
              WHERE id = $1",
        )
        .bind(&row.id)
        .bind(80_i64 << 30)
        .execute(&pool)
        .await
        .unwrap();

        const FANOUT: usize = 5;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(FANOUT));
        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..FANOUT {
            let pool = pool.clone();
            let org = org.clone();
            let creator = creator.clone();
            let snapshot_id = row.id.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            tasks.spawn(async move {
                let mut transaction = pool.begin().await?;
                crate::api::create::admit_source_snapshot(
                    &mut transaction,
                    &org,
                    &creator,
                    &snapshot_id,
                    80,
                    None,
                    None,
                )
                .await?;
                // All 5 transactions hold FOR SHARE on the same snapshot row
                // simultaneously; an in-transaction UPDATE would upgrade to
                // FOR NO KEY UPDATE and deadlock.
                tokio::time::timeout(std::time::Duration::from_secs(10), barrier.wait())
                    .await
                    .expect(
                        "concurrent admit_source_snapshot transactions must not block each other",
                    );
                transaction.commit().await?;
                crate::api::create::touch_source_snapshot_last_used(&pool, &org, &snapshot_id)
                    .await;
                Ok::<(), AppError>(())
            });
        }

        let mut completed = 0usize;
        while let Some(joined) = tasks.join_next().await {
            joined
                .expect("fork task must not panic")
                .expect("concurrent snapshot fork must not deadlock or fail");
            completed += 1;
        }
        assert_eq!(completed, FANOUT);

        let used: bool = sqlx::query_scalar(
            "SELECT last_used_at > now() - interval '1 minute'
               FROM hosted_snapshots WHERE id = $1",
        )
        .bind(&row.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(used, "post-commit touch must update last_used_at");
    }

    /// #3381, #4370: where credit is enforced, an organization with none can't
    /// capture and keeps no row; credit admits the capture. Where it isn't, nothing
    /// is checked.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_a_capture_needs_credit_where_credit_is_enforced() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let (creator, _, org) = seed(&pool).await;

        let refused = insert_snapshot(&pool, CreditEnforcement::On, &creator, &org, "env", "broke")
            .await
            .unwrap_err();
        assert!(
            matches!(
                refused,
                AppError::Coded {
                    status: StatusCode::PAYMENT_REQUIRED,
                    code: "credit_exhausted",
                    ..
                }
            ),
            "{refused:?}"
        );
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM hosted_snapshots WHERE org_id = $1")
                .bind(&org)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(rows, 0, "a refused capture keeps no row");

        insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env",
            "unenforced",
        )
        .await
        .expect("without enforcement a capture is not checked");

        sqlx::query(
            "INSERT INTO billing_credit_ledger \
             (organization_id, entry_kind, amount_nano_eur, idempotency_key, actor_user_id, reason) \
             VALUES ($1, 'adjustment', 1000000000, $2, 'test', 'test credit')",
        )
        .bind(&org)
        .bind(format!("snapshot-credit-{org}"))
        .execute(&pool)
        .await
        .unwrap();
        insert_snapshot(
            &pool,
            CreditEnforcement::On,
            &creator,
            &org,
            "env",
            "funded",
        )
        .await
        .expect("credit admits the capture");
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_a_snapshot_is_private_to_its_creator_and_a_capture_cannot_be_deleted() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let (creator, other, org) = seed(&pool).await;

        let row = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env-gone",
            "one",
        )
        .await
        .unwrap();
        assert_eq!(row.state, "capturing");
        assert!(row.size_bytes.is_none());

        // Taken for this creator, and free for another member.
        let taken = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env-gone",
            "one",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            taken,
            AppError::Coded {
                code: "snapshot_name_taken",
                ..
            }
        ));
        let others = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &other,
            &org,
            "env-other",
            "one",
        )
        .await
        .unwrap();

        // Another member of the organization neither sees nor deletes it.
        let listed = creators_snapshots(&pool, &creator, &org).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, row.id);
        for result in [
            creators_snapshot(&pool, &other, &org, &row.id).await,
            mark_deleting(&pool, &other, &org, &row.id).await,
            creators_snapshot(&pool, &creator, "another-org", &row.id).await,
        ] {
            assert!(matches!(
                result.unwrap_err(),
                AppError::Coded {
                    code: "snapshot_not_found",
                    ..
                }
            ));
        }

        // Bounds: at most four captures at once, then a full organization.
        let mut extra = Vec::new();
        for index in 0..2 {
            let row = insert_snapshot(
                &pool,
                CreditEnforcement::Off,
                &creator,
                &org,
                "env",
                &format!("busy-{index}"),
            )
            .await
            .unwrap();
            extra.push(row.id);
        }
        // `row`, `others` and these two are the bound's four captures.
        let refused = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env",
            "fifth",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            refused,
            AppError::Coded {
                code: "too_many_captures",
                ..
            }
        ));
        sqlx::query("UPDATE hosted_snapshots SET state = 'ready' WHERE id = ANY($1)")
            .bind(&extra)
            .execute(&pool)
            .await
            .unwrap();
        for index in 0..MAX_SNAPSHOTS_PER_ORG - 4 {
            sqlx::query(
                "INSERT INTO hosted_snapshots
                   (org_id, created_by, source_environment_id, name, state)
                 VALUES ($1, $2, 'env', $3, 'ready')",
            )
            .bind(&org)
            .bind(&creator)
            .bind(format!("full-{index}"))
            .execute(&pool)
            .await
            .unwrap();
        }
        let refused = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env",
            "one-too-many",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            refused,
            AppError::Coded {
                code: "snapshot_limit_reached",
                ..
            }
        ));
        sqlx::query(
            "DELETE FROM hosted_snapshots
              WHERE org_id = $1 AND (name LIKE 'full-%' OR name LIKE 'busy-%')",
        )
        .bind(&org)
        .execute(&pool)
        .await
        .unwrap();

        // Only the environment's creator may capture it: not another member,
        // and not for an environment of another organization.
        let environment = format!("env-snapshot-{}", uuid::Uuid::new_v4().simple());
        const PROJECT_SPEC: &str = r#"{"schema_version":1,"working_directory":"/workspace"}"#;
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, slug, project_spec)
             VALUES ($1, $2, 'Snapshot test', $1, $3::jsonb)",
        )
        .bind(&environment)
        .bind(&org)
        .bind(PROJECT_SPEC)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, preset_id, project_spec)
             VALUES ($1, $2, $3, 'sandbox', $1, $4::jsonb)",
        )
        .bind(&environment)
        .bind(&org)
        .bind(&creator)
        .bind(PROJECT_SPEC)
        .execute(&pool)
        .await
        .unwrap();
        require_environment_creator(&pool, &creator, &org, &environment)
            .await
            .unwrap();
        for (user, in_org) in [(&other, org.as_str()), (&creator, "another-org")] {
            assert!(matches!(
                require_environment_creator(&pool, user, in_org, &environment)
                    .await
                    .unwrap_err(),
                AppError::Coded {
                    code: "access_denied",
                    ..
                }
            ));
        }
        sqlx::query("DELETE FROM environments WHERE id = $1")
            .bind(&environment)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_presets WHERE id = $1")
            .bind(&environment)
            .execute(&pool)
            .await
            .unwrap();

        // A capture in progress can be canceled/abandoned into `deleting` by
        // its creator.
        let canceled_capture = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env-gone",
            "cancel-capturing",
        )
        .await
        .unwrap();
        assert_eq!(canceled_capture.state, "capturing");
        let canceled = mark_deleting(&pool, &creator, &org, &canceled_capture.id)
            .await
            .unwrap();
        assert_eq!(canceled.state, "deleting");
        sqlx::query("DELETE FROM hosted_snapshots WHERE id = $1")
            .bind(&canceled_capture.id)
            .execute(&pool)
            .await
            .unwrap();

        sqlx::query("UPDATE hosted_snapshots SET state = 'ready' WHERE id = $1")
            .bind(&row.id)
            .execute(&pool)
            .await
            .unwrap();
        let renamed = update_snapshot_name(&pool, &creator, &org, &row.id, "renamed-one")
            .await
            .unwrap();
        assert_eq!(renamed.name, "renamed-one");
        // Another creator cannot rename this snapshot.
        assert!(is_code(
            update_snapshot_name(&pool, &other, &org, &row.id, "hijacked")
                .await
                .unwrap_err(),
            "snapshot_not_found"
        ));
        let second = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env-gone",
            "second-name",
        )
        .await
        .unwrap();
        // Renaming onto an existing name owned by the same creator is refused.
        assert!(is_code(
            update_snapshot_name(&pool, &creator, &org, &row.id, "second-name")
                .await
                .unwrap_err(),
            "snapshot_name_taken"
        ));
        sqlx::query("DELETE FROM hosted_snapshots WHERE id = $1")
            .bind(&second.id)
            .execute(&pool)
            .await
            .unwrap();

        let deleting = mark_deleting(&pool, &creator, &org, &row.id).await.unwrap();
        assert_eq!(deleting.state, "deleting");
        // A deleting snapshot cannot be renamed.
        assert!(is_code(
            update_snapshot_name(&pool, &creator, &org, &row.id, "too-late")
                .await
                .unwrap_err(),
            "snapshot_not_found"
        ));
        // A retried delete finds it again and starts the same workflow.
        mark_deleting(&pool, &creator, &org, &row.id).await.unwrap();

        sqlx::query("DELETE FROM hosted_snapshots WHERE id = ANY($1)")
            .bind(vec![row.id, others.id])
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = ANY($1)")
            .bind(vec![creator, other])
            .execute(&pool)
            .await
            .unwrap();
    }

    #[test]
    fn snapshot_names_are_one_visible_token() {
        for valid in ["good-toolchain", "a", "v1.2_rc-3", &"x".repeat(128)] {
            assert!(valid_snapshot_name(valid), "{valid}");
        }
        for invalid in [
            "",
            "-leading",
            ".hidden",
            "has space",
            "new\nline",
            "slash/name",
            "é",
            &"x".repeat(129),
        ] {
            assert!(!valid_snapshot_name(invalid), "{invalid:?}");
        }
    }

    #[test]
    fn snapshot_source_allows_stopped_and_running_standard_only() {
        let env = |state: &str, isolation_tier: &str, runtime_profile: &str| EnvSummary {
            id: "env-1".to_owned(),
            state: state.to_owned(),
            protected: false,
            env_type: "sandbox".to_owned(),
            cpu_millicores: 2000,
            memory_mb: 4096,
            isolation_tier: isolation_tier.to_owned(),
            systemd_workspace: false,
            runtime_profile: runtime_profile.to_owned(),
            image: String::new(),
            region: "eu".to_owned(),
            cell_id: "eu-1".to_owned(),
        };

        for (state, tier, profile) in [
            ("stopped", "standard", "standard"),
            ("stopped", "standard", "commodity"),
            ("stopped", "standard", "runc"),
            ("running", "standard", "standard"),
        ] {
            check_snapshot_source(&env(state, tier, profile)).unwrap_or_else(|err| {
                panic!("expected ok for ({state}, {tier}, {profile}): {err:?}")
            });
        }

        for (state, profile) in [
            ("stopped", "confidential"),
            ("running", "standard"),
            ("running", "confidential"),
        ] {
            assert!(is_code(
                check_snapshot_source(&env(state, "confidential", profile)).unwrap_err(),
                "snapshots_unavailable"
            ));
        }

        for (state, profile, expected_msg) in [
            ("running", "commodity", "must be stopped"),
            ("running", "runc", "must be stopped"),
            ("running", "", "must be stopped"),
            ("creating", "standard", "must be running or stopped"),
            ("stopping", "standard", "must be running or stopped"),
            ("error", "standard", "must be running or stopped"),
            ("destroyed", "standard", "must be running or stopped"),
        ] {
            let err = check_snapshot_source(&env(state, "standard", profile)).unwrap_err();
            assert!(
                matches!(
                    &err,
                    AppError::Coded {
                        status: StatusCode::BAD_REQUEST,
                        code: "invalid_state",
                        detail,
                    } if detail.contains(expected_msg)
                ),
                "({state}, {profile}): {err:?}"
            );
        }
    }

    #[test]
    fn checkpoint_source_allows_running_standard_only() {
        use crate::api::checkpoints::check_checkpoint_source;

        let env = |state: &str, isolation_tier: &str, runtime_profile: &str| EnvSummary {
            id: "env-1".to_owned(),
            state: state.to_owned(),
            protected: false,
            env_type: "sandbox".to_owned(),
            cpu_millicores: 2000,
            memory_mb: 4096,
            isolation_tier: isolation_tier.to_owned(),
            systemd_workspace: false,
            runtime_profile: runtime_profile.to_owned(),
            image: String::new(),
            region: "eu".to_owned(),
            cell_id: "eu-1".to_owned(),
        };

        check_checkpoint_source(&env("running", "standard", "standard")).unwrap();

        assert!(is_code(
            check_checkpoint_source(&env("running", "confidential", "standard")).unwrap_err(),
            "checkpoints_unavailable"
        ));
        assert!(is_code(
            check_checkpoint_source(&env("running", "standard", "commodity")).unwrap_err(),
            "checkpoints_unavailable"
        ));
        let stopped = check_checkpoint_source(&env("stopped", "standard", "standard")).unwrap_err();
        assert!(
            matches!(
                &stopped,
                AppError::Coded {
                    status: StatusCode::BAD_REQUEST,
                    code: "invalid_state",
                    detail,
                } if detail.contains("create a snapshot instead")
            ),
            "stopped error: {stopped:?}"
        );
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_checkpoints_enforce_caps_shared_capture_budget_scoping_and_restore_fence() {
        use crate::api::checkpoints::{
            MAX_CHECKPOINTS_PER_ENVIRONMENT, creators_checkpoint, creators_checkpoints,
            insert_checkpoint, mark_deleting as mark_checkpoint_deleting,
        };

        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let (creator, other, org) = seed(&pool).await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let env_a = format!("env-ckpt-a-{suffix}");
        let env_b = format!("env-ckpt-b-{suffix}");
        const PROJECT_SPEC: &str = r#"{"schema_version":1,"working_directory":"/workspace"}"#;
        for env_id in [&env_a, &env_b] {
            sqlx::query(
                "INSERT INTO environment_presets (id, org_id, name, slug, project_spec)
                 VALUES ($1, $2, 'Ckpt test', $1, $3::jsonb)",
            )
            .bind(env_id)
            .bind(&org)
            .bind(PROJECT_SPEC)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO environments (id, org_id, created_by, type, preset_id, project_spec)
                 VALUES ($1, $2, $3, 'sandbox', $1, $4::jsonb)",
            )
            .bind(env_id)
            .bind(&org)
            .bind(&creator)
            .bind(PROJECT_SPEC)
            .execute(&pool)
            .await
            .unwrap();
        }

        // 1. Unique name per Sandbox; same name succeeds on a second Sandbox.
        let first = insert_checkpoint(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            &env_a,
            "before-refactor",
        )
        .await
        .unwrap();
        assert!(is_code(
            insert_checkpoint(
                &pool,
                CreditEnforcement::Off,
                &creator,
                &org,
                &env_a,
                "before-refactor",
            )
            .await
            .unwrap_err(),
            "checkpoint_name_taken"
        ));
        let other_env_same_name = insert_checkpoint(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            &env_b,
            "before-refactor",
        )
        .await
        .unwrap();

        // Creator-private scoping: `other` sees neither list nor get.
        assert_eq!(
            creators_checkpoints(&pool, &creator, &org, &env_a)
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            creators_checkpoints(&pool, &other, &org, &env_a)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(is_code(
            creators_checkpoint(&pool, &other, &org, &env_a, &first.id)
                .await
                .unwrap_err(),
            "checkpoint_not_found"
        ));

        // 2. Shared 4-concurrent-captures/org budget across snapshots + checkpoints + forks.
        // We already have 2 capturing checkpoints (`first`, `other_env_same_name`).
        // Add 1 capturing snapshot and 1 capturing fork capture -> 4 total.
        let snap = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            &env_a,
            "shared-budget-snap",
        )
        .await
        .unwrap();
        let fork_id = format!("fork-{suffix}");
        sqlx::query(
            "INSERT INTO environment_fork_captures
               (id, org_id, source_environment_id, target_environment_id, created_by, state)
             VALUES ($1, $2, $3, $4, $5, 'capturing')",
        )
        .bind(&fork_id)
        .bind(&org)
        .bind(&env_a)
        .bind(&env_b)
        .bind(&creator)
        .execute(&pool)
        .await
        .unwrap();
        assert!(is_code(
            insert_checkpoint(
                &pool,
                CreditEnforcement::Off,
                &creator,
                &org,
                &env_a,
                "over-budget-ckpt",
            )
            .await
            .unwrap_err(),
            "too_many_captures"
        ));
        assert!(is_code(
            insert_snapshot(
                &pool,
                CreditEnforcement::Off,
                &creator,
                &org,
                &env_a,
                "over-budget-snap",
            )
            .await
            .unwrap_err(),
            "too_many_captures"
        ));

        // Settle the 4 captures so we can test per-Sandbox cap (10) and restore fencing.
        sqlx::query("UPDATE environment_checkpoints SET state = 'ready' WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE hosted_snapshots SET state = 'ready' WHERE id = $1")
            .bind(&snap.id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_fork_captures WHERE id = $1")
            .bind(&fork_id)
            .execute(&pool)
            .await
            .unwrap();

        // 3. Per-Sandbox 10-checkpoint limit (`first` is #1 on `env_a`).
        for idx in 2..=MAX_CHECKPOINTS_PER_ENVIRONMENT {
            let row = insert_checkpoint(
                &pool,
                CreditEnforcement::Off,
                &creator,
                &org,
                &env_a,
                &format!("cp-{idx}"),
            )
            .await
            .unwrap();
            sqlx::query("UPDATE environment_checkpoints SET state = 'ready' WHERE id = $1")
                .bind(&row.id)
                .execute(&pool)
                .await
                .unwrap();
        }
        assert!(is_code(
            insert_checkpoint(
                &pool,
                CreditEnforcement::Off,
                &creator,
                &org,
                &env_a,
                "cp-11",
            )
            .await
            .unwrap_err(),
            "checkpoint_limit_reached"
        ));

        // 4. Active restore fences both new captures (`restore_in_progress`) and
        //    deletion of the target checkpoint (`checkpoint_in_use`).
        let restore_id = format!("restore-{suffix}");
        sqlx::query(
            "INSERT INTO environment_restore_operations
               (id, environment_id, org_id, checkpoint_id, requested_by, state,
                previous_state, operation_generation)
             VALUES ($1, $2, $3, $4, $5, 'staging', 'running', 1)",
        )
        .bind(&restore_id)
        .bind(&env_b)
        .bind(&org)
        .bind(&other_env_same_name.id)
        .bind(&creator)
        .execute(&pool)
        .await
        .unwrap();
        assert!(is_code(
            insert_checkpoint(
                &pool,
                CreditEnforcement::Off,
                &creator,
                &org,
                &env_b,
                "blocked-by-restore",
            )
            .await
            .unwrap_err(),
            "restore_in_progress"
        ));
        assert!(is_code(
            mark_checkpoint_deleting(&pool, &creator, &org, &env_b, &other_env_same_name.id)
                .await
                .unwrap_err(),
            "checkpoint_in_use"
        ));

        // Once the restore completes, deleting the checkpoint succeeds.
        sqlx::query(
            "UPDATE environment_restore_operations SET state = 'succeeded', completed_at = now()
              WHERE id = $1",
        )
        .bind(&restore_id)
        .execute(&pool)
        .await
        .unwrap();
        let deleting =
            mark_checkpoint_deleting(&pool, &creator, &org, &env_b, &other_env_same_name.id)
                .await
                .unwrap();
        assert_eq!(deleting.state, "deleting");

        // Clean up in FK order.
        sqlx::query("DELETE FROM environment_checkpoints WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM hosted_snapshots WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environments WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_presets WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = ANY($1)")
            .bind(vec![creator, other])
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_checkpoint_restore_admission_enforces_confirmation_compatibility_and_fencing() {
        use crate::api::checkpoints::{
            admit_checkpoint_restore, creators_restore_operation, insert_checkpoint,
        };
        use crate::sandbox::runtime_config::WorkspaceDiskConfig;
        use crate::sandbox::template::StandardRuntime;
        use codewire_orchestration_core::snapshot_records::LiveCheckpointMetadata;

        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let (creator, other, org) = seed(&pool).await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let env_id = format!("env-restore-{suffix}");
        let digest_a = format!("sha256:{}", "a".repeat(64));
        let digest_b = format!("sha256:{}", "b".repeat(64));
        let ws_img = format!("registry.example/ws@sha256:{}", "1".repeat(64));
        let disk_img = format!("registry.example/disk@sha256:{}", "2".repeat(64));
        let root_hash = "c".repeat(64);
        let salt = "d".repeat(32);
        let std_rt_a = StandardRuntime::from_config(
            &format!("registry.example/pod-runtime@{digest_a}"),
            &[WorkspaceDiskConfig {
                workspace_image: ws_img.clone(),
                disk_image: disk_img.clone(),
                verity_root_hash: root_hash.clone(),
                verity_salt: salt.clone(),
                dm_verity_root_hash: None,
                dm_verity_data_blocks: None,
            }],
        )
        .unwrap();
        let std_rt_b = StandardRuntime::from_config(
            &format!("registry.example/pod-runtime@{digest_b}"),
            &[WorkspaceDiskConfig {
                workspace_image: ws_img.clone(),
                disk_image: disk_img,
                verity_root_hash: root_hash.clone(),
                verity_salt: salt.clone(),
                dm_verity_root_hash: None,
                dm_verity_data_blocks: None,
            }],
        )
        .unwrap();
        let project_spec = serde_json::json!({
            "schema_version": 1,
            "working_directory": "/workspace",
            "image": ws_img,
        });
        sqlx::query(
            "INSERT INTO environment_presets (id, org_id, name, slug, project_spec)
             VALUES ($1, $2, 'Restore test', $1, $3::jsonb)",
        )
        .bind(&env_id)
        .bind(&org)
        .bind(&project_spec)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environments
               (id, org_id, created_by, type, preset_id, project_spec,
                state, desired_state, isolation_tier, runtime_profile,
                cpu_millicores, memory_mb, disk_gb, environment_operation_generation)
             VALUES ($1, $2, $3, 'sandbox', $1, $4::jsonb,
                     'running', 'started', 'standard', 'standard',
                     2000, 4096, 20, 3)",
        )
        .bind(&env_id)
        .bind(&org)
        .bind(&creator)
        .bind(&project_spec)
        .execute(&pool)
        .await
        .unwrap();
        let old_pvc_uid = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO sandbox_environment_backend
               (environment_id, namespace, sandbox_claim_name, sandbox_claim_uid,
                pod_name, workspace_pvc_name, workspace_pvc_uid, setup_complete)
             VALUES ($1, 'sandboxes', $2, 'claim-uid-old', $2, 'pvc-old', $3, true)",
        )
        .bind(&env_id)
        .bind(format!("sandbox-{env_id}"))
        .bind(&old_pvc_uid)
        .execute(&pool)
        .await
        .unwrap();

        let ckpt = insert_checkpoint(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            &env_id,
            "before-migration",
        )
        .await
        .unwrap();
        let meta = LiveCheckpointMetadata {
            restore_generation: 5,
            vmm_sha256: "e".repeat(64),
            runtime_image_digest: digest_a,
            image_disk_id: root_hash,
            build_id: salt,
            config_sha256: "f".repeat(64),
            state_sha256: "9".repeat(64),
            memory_bytes: 2_147_483_648,
            vcpu_count: 2,
            memory_mib: 4096,
            disk_gib: 20,
            at_unix_ms: 1_764_249_000_000,
            ca_cert_sha256: None,
        }
        .to_metadata_json();
        sqlx::query(
            "UPDATE environment_checkpoints
                SET state = 'ready', live_checkpoint_record = $2
              WHERE id = $1",
        )
        .bind(&ckpt.id)
        .bind(&meta)
        .execute(&pool)
        .await
        .unwrap();

        // 1. Confirmation required.
        assert!(is_code(
            admit_checkpoint_restore(
                &pool,
                CreditEnforcement::Off,
                Some(&std_rt_a),
                &creator,
                &org,
                &env_id,
                &ckpt.id,
                false,
                false,
            )
            .await
            .unwrap_err(),
            "confirmation_required"
        ));

        // 2. Runtime digest mismatch refuses BEFORE stopping/mutating the Sandbox.
        assert!(is_code(
            admit_checkpoint_restore(
                &pool,
                CreditEnforcement::Off,
                Some(&std_rt_b),
                &creator,
                &org,
                &env_id,
                &ckpt.id,
                true,
                false,
            )
            .await
            .unwrap_err(),
            "checkpoint_not_live_restorable"
        ));
        let state_after_refusal: String =
            sqlx::query_scalar("SELECT state FROM environments WHERE id = $1")
                .bind(&env_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(state_after_refusal, "running");

        // 2b. Deleting Sandbox and active fork capture are both refused before state mutation.
        sqlx::query("UPDATE environments SET deletion_requested_at = now() WHERE id = $1")
            .bind(&env_id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(is_code(
            admit_checkpoint_restore(
                &pool,
                CreditEnforcement::Off,
                Some(&std_rt_a),
                &creator,
                &org,
                &env_id,
                &ckpt.id,
                true,
                false,
            )
            .await
            .unwrap_err(),
            "invalid_state"
        ));
        sqlx::query("UPDATE environments SET deletion_requested_at = NULL WHERE id = $1")
            .bind(&env_id)
            .execute(&pool)
            .await
            .unwrap();

        let fork_cap_id = format!("forkcap-{}", uuid::Uuid::new_v4().simple());
        sqlx::query(
            "INSERT INTO environment_fork_captures
               (id, org_id, source_environment_id, created_by, state)
             VALUES ($1, $2, $3, $4, 'capturing')",
        )
        .bind(&fork_cap_id)
        .bind(&org)
        .bind(&env_id)
        .bind(&creator)
        .execute(&pool)
        .await
        .unwrap();
        assert!(is_code(
            admit_checkpoint_restore(
                &pool,
                CreditEnforcement::Off,
                Some(&std_rt_a),
                &creator,
                &org,
                &env_id,
                &ckpt.id,
                true,
                false,
            )
            .await
            .unwrap_err(),
            "checkpoint_in_progress"
        ));
        sqlx::query("DELETE FROM environment_fork_captures WHERE id = $1")
            .bind(&fork_cap_id)
            .execute(&pool)
            .await
            .unwrap();

        // Seed an active generation claim at generation 3 so we prove
        // `admit_checkpoint_restore` preserves `ActivityAuthority` rather than
        // stranding the running `EnvironmentWorkflow` with `AuthorityLost`.
        let claim_run = format!("inline-create-done:{env_id}");
        sqlx::query(
            "INSERT INTO environment_operation_generation_claims
                 (environment_id, generation, workflow_run_id, scheduled_at_unix_nanos)
             VALUES ($1, 3, $2, 100)",
        )
        .bind(&env_id)
        .bind(&claim_run)
        .execute(&pool)
        .await
        .unwrap();

        // 3. Matching runtime admits restore, snapshots previous_backend, keeps
        //    environments.environment_operation_generation at 3 (owned by
        //    ActivityAuthority), assigns monotonic restore incarnation 1, and
        //    sets state = 'restoring'.
        let op = admit_checkpoint_restore(
            &pool,
            CreditEnforcement::Off,
            Some(&std_rt_a),
            &creator,
            &org,
            &env_id,
            &ckpt.id,
            true,
            false,
        )
        .await
        .unwrap();
        assert_eq!(op.state, "pending");
        assert_eq!(op.previous_state, "running");
        let op_incarnation: i64 = sqlx::query_scalar(
            "SELECT operation_generation FROM environment_restore_operations WHERE id = $1",
        )
        .bind(&op.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(op_incarnation, 1);
        let (env_state, op_gen): (String, i64) = sqlx::query_as(
            "SELECT state, environment_operation_generation FROM environments WHERE id = $1",
        )
        .bind(&env_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!((env_state.as_str(), op_gen), ("restoring", 3));

        // Prove a Temporal `EnvironmentWorkflow` taking over from an inline
        // warm create can claim generation 3 and capture `"started"` authority
        // immediately after restore admission (regression for #6819 Dev walk).
        let taken_gen = crate::worker::activity_authority::ActivityAuthority::claim_after_holder(
            &pool,
            &env_id,
            "wf-run-restore-1",
            200,
            |_holder| async {
                Ok(Some(
                    temporalio_common::protos::temporal::api::enums::v1::WorkflowExecutionStatus::Completed,
                ))
            },
        )
        .await
        .unwrap();
        assert_eq!(taken_gen, 3);
        let auth = crate::worker::activity_authority::ActivityAuthority::capture_required(
            &pool, &env_id, "started", taken_gen,
        )
        .await
        .unwrap();
        auth.ensure_for_states(&["restoring"]).await.unwrap();

        // Creator-scoped restore operation read.
        assert_eq!(
            creators_restore_operation(&pool, &creator, &org, &env_id, &op.id)
                .await
                .unwrap()
                .id,
            op.id
        );
        assert!(is_code(
            creators_restore_operation(&pool, &other, &org, &env_id, &op.id)
                .await
                .unwrap_err(),
            "restore_operation_not_found"
        ));

        // 4. Concurrent restore while already restoring is refused.
        assert!(is_code(
            admit_checkpoint_restore(
                &pool,
                CreditEnforcement::Off,
                Some(&std_rt_a),
                &creator,
                &org,
                &env_id,
                &ckpt.id,
                true,
                false,
            )
            .await
            .unwrap_err(),
            "invalid_state"
        ));

        // 5. After the first restore settles, a second restore gets monotonic
        //    incarnation 2 (`sandbox-<env_id>-r2`) while keeping
        //    `environments.environment_operation_generation` at 3.
        sqlx::query("UPDATE environment_restore_operations SET state = 'succeeded', completed_at = now() WHERE id = $1")
            .bind(&op.id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("UPDATE environments SET state = 'running' WHERE id = $1")
            .bind(&env_id)
            .execute(&pool)
            .await
            .unwrap();
        let op2 = admit_checkpoint_restore(
            &pool,
            CreditEnforcement::Off,
            Some(&std_rt_a),
            &creator,
            &org,
            &env_id,
            &ckpt.id,
            true,
            false,
        )
        .await
        .unwrap();
        let op2_incarnation: i64 = sqlx::query_scalar(
            "SELECT operation_generation FROM environment_restore_operations WHERE id = $1",
        )
        .bind(&op2.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(op2_incarnation, 2);
        let env_gen_after_second: i64 = sqlx::query_scalar(
            "SELECT environment_operation_generation FROM environments WHERE id = $1",
        )
        .bind(&env_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(env_gen_after_second, 3);

        // Clean up in FK order.
        sqlx::query("DELETE FROM environment_checkpoints WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM sandbox_environment_backend WHERE environment_id = $1")
            .bind(&env_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environments WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_presets WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = ANY($1)")
            .bind(vec![creator, other])
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_fork_environment_admission_enforces_creator_scoping_no_secret_inheritance_and_fencing()
     {
        use crate::api::forks::{
            ForkEnvironmentBody, admit_fork_environment, validate_fork_project_spec,
        };
        use codewire_project::{PROJECT_SCHEMA_VERSION, ProjectSpec};
        use codewire_server_core::auth::AuthUser;

        let Ok(database_url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let org = format!("fork-org-{}", uuid::Uuid::new_v4());
        let creator = format!("fork-user-a-{}", uuid::Uuid::new_v4());
        let other = format!("fork-user-b-{}", uuid::Uuid::new_v4());
        let source_env_id = uuid::Uuid::new_v4().to_string();
        let ws_img = format!("registry.example/ws@sha256:{}", "5".repeat(64));

        sqlx::query(
            "INSERT INTO users (id, email, name)
             VALUES ($1, $2, 'Creator'), ($3, $4, 'Other')",
        )
        .bind(&creator)
        .bind(format!("{creator}@example.test"))
        .bind(&other)
        .bind(format!("{other}@example.test"))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by)
             VALUES ($1, 'Fork Org', $1, $2)",
        )
        .bind(&org)
        .bind(&creator)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role)
             VALUES ($1, $2, $3, 'owner'), ($4, $2, $5, 'admin')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&org)
        .bind(&creator)
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&other)
        .execute(&pool)
        .await
        .unwrap();
        // Source Sandbox has secrets + credentials on its project_spec; the
        // fork MUST NOT silently inherit either.
        let source_spec = serde_json::json!({
            "schema_version": 1,
            "working_directory": "/workspace",
            "image": ws_img,
            "secrets": { "project": "prod-secrets", "organization": true, "user": true },
            "credentials": { "profile": "personal-profile" },
        });
        sqlx::query(
            "INSERT INTO environments
               (id, org_id, created_by, name, type, state, desired_state, isolation_tier,
                runtime_profile, cpu_millicores, memory_mb, disk_gb, idle_stop_seconds,
                idle_suspend_seconds, idle_hibernate_seconds, project_spec)
             VALUES ($1, $2, $3, 'live-source', 'sandbox', 'running', 'started', 'standard',
                     'standard', 4000, 8192, 40, 3600, 600, 1800, $4)",
        )
        .bind(&source_env_id)
        .bind(&org)
        .bind(&creator)
        .bind(&source_spec)
        .execute(&pool)
        .await
        .unwrap();
        let pod_uid = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO sandbox_workspace_bindings
               (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid,
                operation_generation, managed_credential_clients, credential_scope, interception)
             VALUES ($1, $2, 'sandboxes', $3, $4, $5, 1, '', 'pod', true)",
        )
        .bind(&pod_uid)
        .bind(&source_env_id)
        .bind(format!("sandbox-{source_env_id}"))
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(uuid::Uuid::new_v4().to_string())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sandbox_environment_backend
               (environment_id, namespace, sandbox_claim_name, sandbox_claim_uid, pod_name,
                pod_uid, bound_at)
             VALUES ($1, 'sandboxes', $2, 'claim-uid-1', $2, $3, now())",
        )
        .bind(&source_env_id)
        .bind(format!("sandbox-{source_env_id}"))
        .bind(&pod_uid)
        .execute(&pool)
        .await
        .unwrap();

        let creator_user = AuthUser {
            user_id: creator.clone(),
            org_id: Some(org.clone()),
            is_admin: false,
            via_api_key: false,
        };
        let other_user = AuthUser {
            user_id: other.clone(),
            org_id: Some(org.clone()),
            is_admin: false,
            via_api_key: false,
        };
        let base_req = ForkEnvironmentBody {
            source_environment_id: source_env_id.clone(),
            ..Default::default()
        };

        // 1. ProjectSpec overrides to image/resources are refused.
        let bad_spec = ProjectSpec {
            schema_version: PROJECT_SCHEMA_VERSION,
            image: "ubuntu:latest".into(),
            working_directory: "/workspace".into(),
            ..Default::default()
        };
        assert!(is_code(
            validate_fork_project_spec(Some(&bad_spec), false).unwrap_err(),
            "invalid_fork_override"
        ));

        // 2. Non-creator org admin is refused (creator-private custody).
        assert!(is_code(
            admit_fork_environment(&pool, CreditEnforcement::Off, &other_user, &org, &base_req)
                .await
                .unwrap_err(),
            "access_denied"
        ));

        // 3. Stopped or deleting source is refused.
        sqlx::query("UPDATE environments SET state = 'stopped' WHERE id = $1")
            .bind(&source_env_id)
            .execute(&pool)
            .await
            .unwrap();
        assert!(is_code(
            admit_fork_environment(
                &pool,
                CreditEnforcement::Off,
                &creator_user,
                &org,
                &base_req
            )
            .await
            .unwrap_err(),
            "invalid_state"
        ));
        sqlx::query(
            "UPDATE environments SET state = 'running', deletion_requested_at = now() WHERE id = $1",
        )
        .bind(&source_env_id)
        .execute(&pool)
        .await
        .unwrap();
        assert!(is_code(
            admit_fork_environment(
                &pool,
                CreditEnforcement::Off,
                &creator_user,
                &org,
                &base_req
            )
            .await
            .unwrap_err(),
            "invalid_state"
        ));
        sqlx::query("UPDATE environments SET deletion_requested_at = NULL WHERE id = $1")
            .bind(&source_env_id)
            .execute(&pool)
            .await
            .unwrap();

        // 4. Valid fork admits target Sandbox + capturing environment_fork_captures row,
        //    inherits exact compute/disk/idle timeouts, strips ALL source secrets/credentials,
        //    and leaves hosted_snapshots untouched.
        let (target_env, fork_capture_id, source_name) = admit_fork_environment(
            &pool,
            CreditEnforcement::Off,
            &creator_user,
            &org,
            &base_req,
        )
        .await
        .expect("valid fork must admit");
        assert_eq!(source_name, "live-source");
        assert_eq!(target_env.state, "pending");
        assert_eq!(target_env.cpu_millicores, 4000);
        assert_eq!(target_env.memory_mb, 8192);
        assert_eq!(target_env.disk_gb, 40);
        assert_eq!(target_env.idle_stop_seconds, 3600);
        assert_eq!(target_env.idle_suspend_seconds, 600);
        assert_eq!(target_env.idle_hibernate_seconds, 1800);
        assert!(
            target_env
                .name
                .as_deref()
                .is_some_and(|name| name.starts_with("live-source-fork-"))
        );

        let (stored_snap_id, stored_spec): (Option<String>, serde_json::Value) = sqlx::query_as(
            "SELECT source_snapshot_id, project_spec FROM environments WHERE id = $1",
        )
        .bind(&target_env.id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            stored_snap_id, None,
            "ephemeral fork must keep source_snapshot_id NULL"
        );
        let parsed_spec: ProjectSpec = serde_json::from_value(stored_spec).unwrap();
        assert!(
            parsed_spec.secrets.is_empty(),
            "fork must NEVER inherit source secrets"
        );
        assert!(
            parsed_spec.credentials.is_none(),
            "fork must NEVER inherit source credentials"
        );
        assert_eq!(parsed_spec.image, ws_img);

        let (cap_state, cap_target): (String, Option<String>) = sqlx::query_as(
            "SELECT state, target_environment_id FROM environment_fork_captures WHERE id = $1",
        )
        .bind(&fork_capture_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            (cap_state.as_str(), cap_target.as_deref()),
            ("capturing", Some(target_env.id.as_str()))
        );
        let snap_rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM hosted_snapshots WHERE org_id = $1")
                .bind(&org)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(snap_rows, 0);

        // Clean up in FK order (deleting `environments` cascades `sandbox_workspace_bindings`).
        sqlx::query("DELETE FROM environment_fork_captures WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM sandbox_environment_backend WHERE environment_id = $1")
            .bind(&source_env_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environments WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM org_members WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = ANY($1)")
            .bind(vec![creator, other])
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_fork_admission_allows_plain_metal_v2_and_fails_closed_with_secrets() {
        use crate::api::forks::{ForkEnvironmentBody, admit_fork_environment};
        use codewire_server_core::auth::AuthUser;
        use codewire_server_core::credit_enforcement::CreditEnforcement;

        let Ok(database_url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let org = format!("org-mv2-fork-{suffix}");
        let creator = format!("usr-mv2-fork-{suffix}");
        let source_env_id = uuid::Uuid::new_v4().to_string();
        let ws_img = format!("registry.example/ws@sha256:{}", "6".repeat(64));
        let empty_clients = codewire_access::ManagedCredentialClients::default().encode();

        sqlx::query("INSERT INTO users (id, email, name) VALUES ($1, $2, 'Creator')")
            .bind(&creator)
            .bind(format!("creator-{suffix}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, slug, name, created_by) VALUES ($1, $2, 'MV2 Fork Test', $3)",
        )
        .bind(&org)
        .bind(format!("mv2-fork-{suffix}"))
        .bind(&creator)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')",
        )
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&org)
        .bind(&creator)
        .execute(&pool)
        .await
        .unwrap();

        let source_spec = serde_json::json!({
            "schema_version": 1,
            "working_directory": "/workspace",
            "image": ws_img,
        });
        sqlx::query(
            "INSERT INTO environments
               (id, org_id, created_by, name, type, state, desired_state, isolation_tier,
                runtime_profile, cpu_millicores, memory_mb, disk_gb, idle_stop_seconds,
                idle_suspend_seconds, idle_hibernate_seconds, project_spec)
             VALUES ($1, $2, $3, 'mv2-live-source', 'sandbox', 'running', 'started', 'standard',
                     'metal-v2', 4000, 4096, 120, 3600, 600, 1800, $4)",
        )
        .bind(&source_env_id)
        .bind(&org)
        .bind(&creator)
        .bind(&source_spec)
        .execute(&pool)
        .await
        .unwrap();

        let pod_uid = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO sandbox_workspace_bindings
               (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid,
                operation_generation, managed_credential_clients, credential_scope,
                interception, bound_secrets)
             VALUES ($1, $2, 'metal-v2', $3, $4, $5, 1, $6, 'pod', false, '[]'::jsonb)",
        )
        .bind(&pod_uid)
        .bind(&source_env_id)
        .bind(format!("sandbox-{source_env_id}"))
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&empty_clients)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sandbox_environment_backend
               (environment_id, namespace, sandbox_claim_name, sandbox_claim_uid, pod_name,
                pod_uid, bound_at)
             VALUES ($1, 'metal-v2', $2, 'claim-uid-mv2', $2, $3, now())",
        )
        .bind(&source_env_id)
        .bind(format!("sandbox-{source_env_id}"))
        .bind(&pod_uid)
        .execute(&pool)
        .await
        .unwrap();

        let creator_user = AuthUser {
            user_id: creator.clone(),
            org_id: Some(org.clone()),
            is_admin: false,
            via_api_key: false,
        };
        let req = ForkEnvironmentBody {
            source_environment_id: source_env_id.clone(),
            ..Default::default()
        };

        // 1. Plain non-confidential metal-v2 sandbox with interception=false,
        //    v1:none clients, and bound_secrets=[] admits live fork.
        let (target_env, _fork_capture_id, source_name) =
            admit_fork_environment(&pool, CreditEnforcement::Off, &creator_user, &org, &req)
                .await
                .expect("plain metal-v2 sandbox must admit live fork");
        assert_eq!(source_name, "mv2-live-source");
        assert_eq!(target_env.state, "pending");

        // 2. Non-intercepted metal-v2 sandbox with bound_secrets must fail closed.
        //    Insert a fresh environment and binding because `bound_secrets` is write-once.
        let secret_env_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO environments
               (id, org_id, created_by, name, type, state, desired_state, isolation_tier,
                runtime_profile, cpu_millicores, memory_mb, disk_gb, idle_stop_seconds,
                idle_suspend_seconds, idle_hibernate_seconds, project_spec)
             VALUES ($1, $2, $3, 'mv2-secret-source', 'sandbox', 'running', 'started', 'standard',
                     'metal-v2', 4000, 4096, 120, 3600, 600, 1800, $4)",
        )
        .bind(&secret_env_id)
        .bind(&org)
        .bind(&creator)
        .bind(&source_spec)
        .execute(&pool)
        .await
        .unwrap();
        let secret_pod_uid = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO sandbox_workspace_bindings
               (pod_uid, environment_id, namespace, pod_name, claim_uid, sandbox_uid,
                operation_generation, managed_credential_clients, credential_scope,
                interception, bound_secrets)
             VALUES ($1, $2, 'metal-v2', $3, $4, $5, 1, $6, 'pod', false, '[\"secret-1\"]'::jsonb)",
        )
        .bind(&secret_pod_uid)
        .bind(&secret_env_id)
        .bind(format!("sandbox-{secret_env_id}"))
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(uuid::Uuid::new_v4().to_string())
        .bind(&empty_clients)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO sandbox_environment_backend
               (environment_id, namespace, sandbox_claim_name, sandbox_claim_uid, pod_name,
                pod_uid, bound_at)
             VALUES ($1, 'metal-v2', $2, 'claim-uid-mv2-secret', $2, $3, now())",
        )
        .bind(&secret_env_id)
        .bind(format!("sandbox-{secret_env_id}"))
        .bind(&secret_pod_uid)
        .execute(&pool)
        .await
        .unwrap();
        let secret_req = ForkEnvironmentBody {
            source_environment_id: secret_env_id.clone(),
            ..Default::default()
        };
        let err = admit_fork_environment(
            &pool,
            CreditEnforcement::Off,
            &creator_user,
            &org,
            &secret_req,
        )
        .await
        .expect_err("non-intercepted metal-v2 with bound_secrets must fail closed");
        assert!(format!("{err:?}").contains("forks_unavailable"));

        // Clean up in FK order.
        sqlx::query("DELETE FROM environment_fork_captures WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM sandbox_environment_backend WHERE environment_id = ANY($1)")
            .bind(vec![source_env_id, secret_env_id])
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environments WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM org_members WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&creator)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[test]
    fn snapshot_quota_and_unlimited_rate_card_helpers() {
        assert!(!snapshot_quota_exceeded(MAX_SNAPSHOTS_PER_ORG - 1, false));
        assert!(snapshot_quota_exceeded(MAX_SNAPSHOTS_PER_ORG, false));
        assert!(!snapshot_quota_exceeded(MAX_SNAPSHOTS_PER_ORG, true));
        assert!(!snapshot_quota_exceeded(MAX_SNAPSHOTS_PER_ORG + 100, true));

        assert!(is_unlimited_rate_card(Some("unlimited")));
        assert!(is_unlimited_rate_card(Some(" unlimited ")));
        assert!(!is_unlimited_rate_card(Some("regular")));
        assert!(!is_unlimited_rate_card(Some("discounted")));
        assert!(!is_unlimited_rate_card(None));
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_failed_snapshots_excluded_and_unlimited_rate_card_bypasses_limits() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let (creator, other, org) = seed(&pool).await;

        // 32 failed snapshots do not count toward MAX_SNAPSHOTS_PER_ORG.
        for index in 0..MAX_SNAPSHOTS_PER_ORG {
            sqlx::query(
                "INSERT INTO hosted_snapshots
                   (org_id, created_by, source_environment_id, name, state, failure_code)
                 VALUES ($1, $2, 'env', $3, 'failed', 'capture_failed')",
            )
            .bind(&org)
            .bind(&creator)
            .bind(format!("failed-{index}"))
            .execute(&pool)
            .await
            .unwrap();
        }
        let admitted = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env",
            "after-failed",
        )
        .await
        .unwrap();
        assert_eq!(admitted.state, "capturing");

        // Mark 32 ready snapshots: regular org is blocked at MAX_SNAPSHOTS_PER_ORG.
        sqlx::query("DELETE FROM hosted_snapshots WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        for index in 0..MAX_SNAPSHOTS_PER_ORG {
            sqlx::query(
                "INSERT INTO hosted_snapshots
                   (org_id, created_by, source_environment_id, name, state)
                 VALUES ($1, $2, 'env', $3, 'ready')",
            )
            .bind(&org)
            .bind(&creator)
            .bind(format!("ready-{index}"))
            .execute(&pool)
            .await
            .unwrap();
        }
        let refused = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env",
            "over-limit-regular",
        )
        .await
        .unwrap_err();
        assert!(is_code(refused, "snapshot_limit_reached"));

        // Switching to rate_card = 'unlimited' bypasses both MAX_SNAPSHOTS_PER_ORG
        // and SNAPSHOT_CREATE per-minute rate limiting.
        sqlx::query("UPDATE organizations SET rate_card = 'unlimited' WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        let unlimited_row = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            "env",
            "over-limit-unlimited",
        )
        .await
        .unwrap();
        assert_eq!(unlimited_row.state, "capturing");

        for _ in 0..15 {
            take_org_user_rate_limit(
                &pool,
                &org,
                &rate_limit::SNAPSHOT_CREATE,
                &creator,
                "snapshot creates",
            )
            .await
            .unwrap();
        }

        sqlx::query("DELETE FROM hosted_snapshots WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = ANY($1)")
            .bind(vec![creator, other])
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_insert_snapshot_preserves_source_environment_storage_layout() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        codewire_server_core::migrate::ensure_schema(&database_url)
            .await
            .unwrap();
        let (creator, other, org) = seed(&pool).await;
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let block_env = format!("env-blk-{suffix}");
        let fs_env = format!("env-fs-{suffix}");
        for (env_id, name, layout) in [
            (&block_env, format!("blk-{suffix}"), "block"),
            (&fs_env, format!("fs-{suffix}"), "filesystem"),
        ] {
            sqlx::query(
                "INSERT INTO environments
                     (id, org_id, created_by, type, name, project_spec, storage_layout)
                 VALUES ($1, $2, $3, 'sandbox', $4, '{}'::jsonb, $5)",
            )
            .bind(env_id)
            .bind(&org)
            .bind(&creator)
            .bind(&name)
            .bind(layout)
            .execute(&pool)
            .await
            .unwrap();
        }

        let block_snap = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            &block_env,
            "block-snap",
        )
        .await
        .unwrap();
        let fs_snap = insert_snapshot(
            &pool,
            CreditEnforcement::Off,
            &creator,
            &org,
            &fs_env,
            "fs-snap",
        )
        .await
        .unwrap();

        assert_eq!(
            crate::api::create::source_snapshot::source_snapshot_storage_layout(
                &pool,
                &org,
                &block_snap.id
            )
            .await
            .unwrap(),
            crate::sandbox::template::StandardStorageLayout::Block
        );
        assert_eq!(
            crate::api::create::source_snapshot::source_snapshot_storage_layout(
                &pool,
                &org,
                &fs_snap.id
            )
            .await
            .unwrap(),
            crate::sandbox::template::StandardStorageLayout::Filesystem
        );
        assert_eq!(
            crate::api::create::source_snapshot::source_snapshot_storage_layout(
                &pool,
                &org,
                "missing-snapshot-id"
            )
            .await
            .unwrap(),
            crate::sandbox::template::StandardStorageLayout::Filesystem
        );

        sqlx::query("DELETE FROM hosted_snapshots WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environments WHERE org_id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = ANY($1)")
            .bind(vec![creator, other])
            .execute(&pool)
            .await
            .unwrap();
    }
}
