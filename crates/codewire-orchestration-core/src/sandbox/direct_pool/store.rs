//! PostgreSQL backing store for `warm_pool_slots` (#7060).
//!
//! Slots are keyed by `(shape, runtime_profile, pool_name, pool_revision)` so
//! `standard` and `gvisor` warm pools for the exact same shape coexist cleanly
//! and multi-replica creates lease disjoint slots via `FOR UPDATE SKIP LOCKED`.

use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;

use crate::sandbox::template::StandardStorageLayout;

/// Closed lifecycle state of one row in `public.warm_pool_slots`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectSlotState {
    Warming,
    Ready,
    Leased,
    Draining,
}

impl DirectSlotState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Warming => "warming",
            Self::Ready => "ready",
            Self::Leased => "leased",
            Self::Draining => "draining",
        }
    }

    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw {
            "warming" => Ok(Self::Warming),
            "ready" => Ok(Self::Ready),
            "leased" => Ok(Self::Leased),
            "draining" => Ok(Self::Draining),
            other => anyhow::bail!("unknown warm_pool_slots.state {other:?}"),
        }
    }
}

/// Typed row decoded from `public.warm_pool_slots`.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct WarmPoolSlotRow {
    pub pod_uid: String,
    pub namespace: String,
    pub pod_name: String,
    pub pod_ip: String,
    pub node_name: String,
    pub pool_name: String,
    pub pool_revision: String,
    pub rollout_family: String,
    pub shape: String,
    pub runtime_profile: String,
    pub workspace_pvc_name: String,
    pub workspace_pvc_uid: String,
    pub storage_layout: String,
    pub state: String,
    pub daemon_parked_at: Option<OffsetDateTime>,
    pub leased_environment_id: Option<String>,
}

impl WarmPoolSlotRow {
    pub fn slot_state(&self) -> anyhow::Result<DirectSlotState> {
        DirectSlotState::parse(&self.state)
    }

    pub fn parsed_storage_layout(&self) -> anyhow::Result<StandardStorageLayout> {
        StandardStorageLayout::parse(&self.storage_layout)
            .map_err(|err| anyhow::anyhow!("warm_pool_slots.storage_layout: {err}"))
    }
}

/// Inputs required to record a freshly created direct warm-Pod slot.
pub struct NewWarmPoolSlot<'a> {
    pub pod_uid: &'a str,
    pub namespace: &'a str,
    pub pod_name: &'a str,
    pub pod_ip: &'a str,
    pub node_name: &'a str,
    pub pool_name: &'a str,
    pub pool_revision: &'a str,
    pub rollout_family: &'a str,
    pub shape: &'a str,
    pub runtime_profile: &'a str,
    pub workspace_pvc_name: &'a str,
    pub workspace_pvc_uid: &'a str,
    pub storage_layout: &'a str,
}

/// Insert a newly created Pod + PVC pair in `'warming'` state.
pub async fn insert_warming_slot(pool: &PgPool, slot: &NewWarmPoolSlot<'_>) -> anyhow::Result<()> {
    sqlx::query(
        r#"INSERT INTO warm_pool_slots
               (pod_uid, namespace, pod_name, pod_ip, node_name, pool_name, pool_revision,
                rollout_family, shape, runtime_profile, workspace_pvc_name,
                workspace_pvc_uid, storage_layout, state)
           VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 'warming')
           ON CONFLICT (pod_uid) DO NOTHING"#,
    )
    .bind(slot.pod_uid)
    .bind(slot.namespace)
    .bind(slot.pod_name)
    .bind(slot.pod_ip)
    .bind(slot.node_name)
    .bind(slot.pool_name)
    .bind(slot.pool_revision)
    .bind(slot.rollout_family)
    .bind(slot.shape)
    .bind(slot.runtime_profile)
    .bind(slot.workspace_pvc_name)
    .bind(slot.workspace_pvc_uid)
    .bind(slot.storage_layout)
    .execute(pool)
    .await?;
    Ok(())
}

/// Promote a `'warming'` slot to `'ready'` with its live `pod_ip` and scheduled
/// `node_name` after the full pre-ready attestation gate has succeeded. Returns
/// `true` when the row transitioned from `'warming'` to `'ready'`.
pub async fn promote_slot_ready(
    pool: &PgPool,
    pod_uid: &str,
    pod_ip: &str,
    node_name: &str,
) -> anyhow::Result<bool> {
    let rows = sqlx::query(
        r#"UPDATE warm_pool_slots
              SET state = 'ready',
                  pod_ip = $2,
                  node_name = COALESCE(NULLIF($3, ''), node_name),
                  updated_at = now()
            WHERE pod_uid = $1 AND state = 'warming'"#,
    )
    .bind(pod_uid)
    .bind(pod_ip)
    .bind(node_name)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(rows == 1)
}

/// Backfill `node_name` on an already-`'ready'` slot whose `node_name` was not
/// yet recorded (e.g. slots created before `0165_org_host_spread_node_name`).
pub async fn backfill_ready_slot_node_name(
    pool: &PgPool,
    pod_uid: &str,
    node_name: &str,
) -> anyhow::Result<bool> {
    if node_name.trim().is_empty() {
        return Ok(false);
    }
    let rows = sqlx::query(
        r#"UPDATE warm_pool_slots
              SET node_name = $2, updated_at = now()
            WHERE pod_uid = $1 AND state = 'ready' AND node_name = ''"#,
    )
    .bind(pod_uid)
    .bind(node_name)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(rows == 1)
}

/// Refresh `daemon_parked_at` when an unclaimed direct warm-Pod daemon parks on
/// `WorkspaceBindingService.BindWorkspace`. Ignored once the slot is terminal.
/// Returns the recorded `daemon_parked_at` timestamp when updated so the caller
/// can fence its disconnect clear against a newer reconnect.
pub async fn record_daemon_parked(
    pool: &PgPool,
    pod_uid: &str,
) -> anyhow::Result<Option<OffsetDateTime>> {
    let parked_at: Option<OffsetDateTime> = sqlx::query_scalar(
        r#"UPDATE warm_pool_slots
              SET daemon_parked_at = now(), updated_at = now()
            WHERE pod_uid = $1 AND state IN ('warming', 'ready')
        RETURNING daemon_parked_at"#,
    )
    .bind(pod_uid)
    .fetch_optional(pool)
    .await?
    .flatten();
    Ok(parked_at)
}

/// Clear `daemon_parked_at` if a parked `BindWorkspace` stream disconnects
/// before the slot is leased. Ignored once the slot is terminal (`'leased'`/`'draining'`),
/// if a newer stream already refreshed `daemon_parked_at` past `parked_at`, or for
/// `standard` slots whose guest daemon intentionally drops `BindWorkspace` after
/// `WARM_IDLE_PAUSE_GRACE` to pause the VM at ~0% CPU until claimed (#5602).
pub async fn clear_daemon_parked(
    pool: &PgPool,
    pod_uid: &str,
    parked_at: Option<OffsetDateTime>,
) -> anyhow::Result<bool> {
    let rows = sqlx::query(
        r#"UPDATE warm_pool_slots
              SET daemon_parked_at = NULL, updated_at = now()
            WHERE pod_uid = $1
              AND state IN ('warming', 'ready')
              AND runtime_profile <> 'standard'
              AND ($2::timestamptz IS NULL OR daemon_parked_at <= $2)"#,
    )
    .bind(pod_uid)
    .bind(parked_at)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(rows == 1)
}

/// Atomically fence a non-terminal slot into `'draining'` before tearing down
/// its Pod and PVC. Returns `true` only if this caller won the transition; if
/// a concurrent create leased the slot first, returns `false` and the caller
/// must NOT delete the Pod or PVC.
pub async fn mark_slot_draining(pool: &PgPool, pod_uid: &str) -> anyhow::Result<bool> {
    let rows = sqlx::query(
        r#"UPDATE warm_pool_slots
              SET state = 'draining', updated_at = now()
            WHERE pod_uid = $1 AND state IN ('warming', 'ready')"#,
    )
    .bind(pod_uid)
    .execute(pool)
    .await?
    .rows_affected();
    Ok(rows == 1)
}

/// Delete a slot row after its Pod and PVC have been proven absent.
pub async fn delete_slot_row(pool: &PgPool, pod_uid: &str) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM warm_pool_slots WHERE pod_uid = $1")
        .bind(pod_uid)
        .execute(pool)
        .await?;
    Ok(())
}

/// List all active/non-leased slots plus draining and orphaned slots for a namespace.
pub async fn list_reconciler_slots(
    pool: &PgPool,
    namespace: &str,
) -> anyhow::Result<Vec<WarmPoolSlotRow>> {
    let rows = sqlx::query_as::<_, WarmPoolSlotRow>(
        r#"SELECT pod_uid, namespace, pod_name, pod_ip, node_name, pool_name, pool_revision,
                  rollout_family, shape, runtime_profile, workspace_pvc_name,
                  workspace_pvc_uid, storage_layout, state, daemon_parked_at,
                  leased_environment_id
             FROM warm_pool_slots
            WHERE namespace = $1
              AND (state IN ('warming', 'ready', 'draining')
                   OR (state = 'leased' AND leased_environment_id IS NULL))
            ORDER BY created_at ASC"#,
    )
    .bind(namespace)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Fast check whether at least one ready, claimable parked slot exists for the
/// exact `(shape, runtime_profile, pool_name, pool_revision)` or, during a
/// routine rollout, a compatible non-empty `rollout_family` or
/// `previous_rollout_family` (#7979).
///
/// Non-`standard` profiles require a live `BindWorkspace` heartbeat within the
/// last 45 seconds. `standard` warm-pool VMs intentionally drop `BindWorkspace`
/// and pause after `WARM_IDLE_PAUSE_GRACE` (#5602), so once `daemon_parked_at`
/// proves the guest booted and reached `BindWorkspace`, the slot stays
/// claimable while `state = 'ready'` and is woken on port 7777 at lease time.
#[allow(clippy::too_many_arguments)]
pub async fn has_ready_parked_slot(
    pool: &PgPool,
    shape: &str,
    runtime_profile: &str,
    pool_name: &str,
    pool_revision: &str,
    rollout_family: &str,
    previous_rollout_family: &str,
) -> anyhow::Result<bool> {
    let exists: bool = sqlx::query_scalar(
        r#"SELECT EXISTS(
               SELECT 1
                 FROM warm_pool_slots
                WHERE shape = $1
                  AND runtime_profile = $2
                  AND (
                      (pool_name = $3 AND pool_revision = $4)
                      OR ($5 <> '' AND rollout_family = $5)
                      OR ($6 <> '' AND rollout_family = $6)
                  )
                  AND state = 'ready'
                  AND (
                      daemon_parked_at > now() - interval '45 seconds'
                      OR (runtime_profile = 'standard' AND daemon_parked_at IS NOT NULL)
                  )
           )"#,
    )
    .bind(shape)
    .bind(runtime_profile)
    .bind(pool_name)
    .bind(pool_revision)
    .bind(rollout_family)
    .bind(previous_rollout_family)
    .fetch_one(pool)
    .await?;
    Ok(exists)
}

/// Atomically lease one ready, parked slot inside the caller's fenced create
/// transaction using `FOR UPDATE SKIP LOCKED`, preferring exact `(pool_name,
/// pool_revision)`, then current `rollout_family`, then nodes with the fewest
/// active creating/starting/running sandboxes for `org_id` (#8536), and
/// falling back to `previous_rollout_family` only when zero newer-family slots
/// are ready (#7979). Returns `None` on pool miss.
#[allow(clippy::too_many_arguments)]
pub async fn lease_ready_slot_in_tx(
    tx: &mut PgConnection,
    shape: &str,
    runtime_profile: &str,
    pool_name: &str,
    pool_revision: &str,
    rollout_family: &str,
    previous_rollout_family: &str,
    env_id: &str,
    org_id: &str,
) -> anyhow::Result<Option<WarmPoolSlotRow>> {
    let slot = sqlx::query_as::<_, WarmPoolSlotRow>(
        r#"WITH org_load AS (
               SELECT b.node_name, COUNT(*)::bigint AS active_count
                 FROM sandbox_environment_backend b
                 JOIN environments e ON e.id = b.environment_id
                WHERE e.org_id = $8
                  AND e.state IN ('creating', 'starting', 'running')
                  AND b.node_name IS NOT NULL
                  AND length(btrim(b.node_name)) > 0
                GROUP BY b.node_name
           ),
           candidate AS (
               SELECT w.pod_uid
                 FROM warm_pool_slots w
                 LEFT JOIN org_load o ON o.node_name = w.node_name
                WHERE w.shape = $1
                  AND w.runtime_profile = $2
                  AND (
                      (w.pool_name = $3 AND w.pool_revision = $4)
                      OR ($5 <> '' AND w.rollout_family = $5)
                      OR ($6 <> '' AND w.rollout_family = $6)
                  )
                  AND w.state = 'ready'
                  AND (
                      w.daemon_parked_at > now() - interval '45 seconds'
                      OR (w.runtime_profile = 'standard' AND w.daemon_parked_at IS NOT NULL)
                  )
                ORDER BY (w.pool_name = $3 AND w.pool_revision = $4) DESC,
                         ($5 <> '' AND w.rollout_family = $5) DESC,
                         COALESCE(o.active_count, 0) ASC,
                         w.daemon_parked_at DESC
                LIMIT 1
                FOR UPDATE OF w SKIP LOCKED
           )
           UPDATE warm_pool_slots AS s
              SET state = 'leased',
                  leased_environment_id = $7,
                  updated_at = now()
             FROM candidate
            WHERE s.pod_uid = candidate.pod_uid
           RETURNING s.pod_uid, s.namespace, s.pod_name, s.pod_ip, s.node_name, s.pool_name,
                     s.pool_revision, s.rollout_family, s.shape, s.runtime_profile,
                     s.workspace_pvc_name, s.workspace_pvc_uid, s.storage_layout,
                     s.state, s.daemon_parked_at, s.leased_environment_id"#,
    )
    .bind(shape)
    .bind(runtime_profile)
    .bind(pool_name)
    .bind(pool_revision)
    .bind(rollout_family)
    .bind(previous_rollout_family)
    .bind(env_id)
    .bind(org_id)
    .fetch_optional(&mut *tx)
    .await?;

    Ok(slot)
}

/// Load the slot row leased to `env_id` inside an existing transaction, if any.
pub async fn load_slot_for_environment_in_tx(
    tx: &mut PgConnection,
    env_id: &str,
) -> anyhow::Result<Option<WarmPoolSlotRow>> {
    let row = sqlx::query_as::<_, WarmPoolSlotRow>(
        r#"SELECT pod_uid, namespace, pod_name, pod_ip, node_name, pool_name, pool_revision,
                  rollout_family, shape, runtime_profile, workspace_pvc_name,
                  workspace_pvc_uid, storage_layout, state, daemon_parked_at,
                  leased_environment_id
             FROM warm_pool_slots
            WHERE leased_environment_id = $1"#,
    )
    .bind(env_id)
    .fetch_optional(&mut *tx)
    .await?;
    Ok(row)
}

/// Load the slot row leased to `env_id`, if any.
pub async fn load_slot_for_environment(
    pool: &PgPool,
    env_id: &str,
) -> anyhow::Result<Option<WarmPoolSlotRow>> {
    let row = sqlx::query_as::<_, WarmPoolSlotRow>(
        r#"SELECT pod_uid, namespace, pod_name, pod_ip, node_name, pool_name, pool_revision,
                  rollout_family, shape, runtime_profile, workspace_pvc_name,
                  workspace_pvc_uid, storage_layout, state, daemon_parked_at,
                  leased_environment_id
             FROM warm_pool_slots
            WHERE leased_environment_id = $1"#,
    )
    .bind(env_id)
    .fetch_optional(pool)
    .await?;
    Ok(row)
}

/// List `leased` slots with a non-null `leased_environment_id` that have not
/// been updated for at least `min_age`, ordered oldest first and bounded to
/// `limit`. Used by the execution-cell partition-safe orphan sweeper (#7669).
pub async fn list_stale_leased_slots(
    pool: &PgPool,
    namespace: &str,
    min_age: std::time::Duration,
    limit: i64,
) -> anyhow::Result<Vec<WarmPoolSlotRow>> {
    let min_age_secs = i64::try_from(min_age.as_secs()).unwrap_or(i64::MAX);
    let rows = sqlx::query_as::<_, WarmPoolSlotRow>(
        r#"SELECT pod_uid, namespace, pod_name, pod_ip, node_name, pool_name, pool_revision,
                  rollout_family, shape, runtime_profile, workspace_pvc_name,
                  workspace_pvc_uid, storage_layout, state, daemon_parked_at,
                  leased_environment_id
             FROM warm_pool_slots
            WHERE namespace = $1
              AND state = 'leased'
              AND leased_environment_id IS NOT NULL
              AND updated_at < now() - make_interval(secs => $2::double precision)
            ORDER BY updated_at ASC
            LIMIT $3"#,
    )
    .bind(namespace)
    .bind(min_age_secs)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// List `leased` slots whose owning environment is already absent or
/// terminally destroyed with external cleanup completed, ordered oldest first
/// and bounded to `limit`. Used only in local control-plane mode where
/// `public.environments` lives in the same database as `warm_pool_slots`.
pub async fn list_destroyed_leased_slots(
    pool: &PgPool,
    namespace: &str,
    limit: i64,
) -> anyhow::Result<Vec<WarmPoolSlotRow>> {
    let rows = sqlx::query_as::<_, WarmPoolSlotRow>(
        r#"SELECT s.pod_uid, s.namespace, s.pod_name, s.pod_ip, s.node_name, s.pool_name,
                  s.pool_revision, s.rollout_family, s.shape, s.runtime_profile,
                  s.workspace_pvc_name, s.workspace_pvc_uid, s.storage_layout,
                  s.state, s.daemon_parked_at, s.leased_environment_id
             FROM warm_pool_slots s
             LEFT JOIN environments e ON e.id = s.leased_environment_id
            WHERE s.namespace = $1
              AND s.state = 'leased'
              AND s.leased_environment_id IS NOT NULL
              AND (
                  e.id IS NULL
                  OR (e.state = 'destroyed' AND e.external_cleanup_completed_at IS NOT NULL)
              )
            ORDER BY s.updated_at ASC
            LIMIT $2"#,
    )
    .bind(namespace)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}
