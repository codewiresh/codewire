//! PostgreSQL backing store for `snapshot_standby_pvcs` (#7140).
//!
//! Short-TTL, zero-RAM copy-on-write pre-cloned `cw-dpool-*-workspace` PVCs
//! strictly scoped to `(org_id, snapshot_id, pool_name, pool_revision)`.
//! Restores atomically lease a `'ready'` (Bound) or in-flight `'warming'`
//! standby PVC via `FOR UPDATE SKIP LOCKED` and attach it 1:1 to `<slot_name>`.

use sqlx::PgPool;
use time::OffsetDateTime;

/// Closed lifecycle state of one row in `public.snapshot_standby_pvcs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotStandbyPvcState {
    Warming,
    Ready,
    Leased,
    Draining,
}

impl SnapshotStandbyPvcState {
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
            other => anyhow::bail!("unknown snapshot_standby_pvcs.state {other:?}"),
        }
    }
}

/// Typed row decoded from `public.snapshot_standby_pvcs`.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct SnapshotStandbyPvcRow {
    pub pvc_uid: String,
    pub namespace: String,
    pub org_id: String,
    pub snapshot_id: String,
    pub pvc_name: String,
    pub slot_name: String,
    pub pool_name: String,
    pub pool_revision: String,
    pub storage_node: String,
    pub size_gib: i32,
    pub state: String,
    pub leased_environment_id: Option<String>,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub snapshot_ready: bool,
}

impl SnapshotStandbyPvcRow {
    pub fn slot_state(&self) -> anyhow::Result<SnapshotStandbyPvcState> {
        SnapshotStandbyPvcState::parse(&self.state)
    }
}

/// Inputs required to record a freshly created standby snapshot PVC.
pub struct NewSnapshotStandbyPvc<'a> {
    pub pvc_uid: &'a str,
    pub namespace: &'a str,
    pub org_id: &'a str,
    pub snapshot_id: &'a str,
    pub pvc_name: &'a str,
    pub slot_name: &'a str,
    pub pool_name: &'a str,
    pub pool_revision: &'a str,
    pub storage_node: &'a str,
    pub size_gib: i32,
    pub ttl_seconds: i64,
}

/// Standby PVC atomically leased to a restoring environment.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct LeasedSnapshotStandbyPvc {
    pub pvc_uid: String,
    pub pvc_name: String,
    pub slot_name: String,
    pub storage_node: String,
    /// `true` if the PVC was already `'ready'` (`Bound`) when leased, `false`
    /// if an in-flight `'warming'` clone was adopted.
    pub was_ready: bool,
}

/// Insert a newly created standby snapshot PVC in `'warming'` state.
pub async fn insert_warming_standby_pvc(
    pool: &PgPool,
    row: &NewSnapshotStandbyPvc<'_>,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"INSERT INTO snapshot_standby_pvcs (
               pvc_uid, namespace, org_id, snapshot_id, pvc_name, slot_name,
               pool_name, pool_revision, storage_node, size_gib, state, expires_at
           )
           VALUES (
               $1, $2, $3, $4, $5, $6,
               $7, $8, $9, $10, 'warming', now() + ($11 * interval '1 second')
           )
           ON CONFLICT (pvc_uid) DO NOTHING"#,
    )
    .bind(row.pvc_uid)
    .bind(row.namespace)
    .bind(row.org_id)
    .bind(row.snapshot_id)
    .bind(row.pvc_name)
    .bind(row.slot_name)
    .bind(row.pool_name)
    .bind(row.pool_revision)
    .bind(row.storage_node)
    .bind(row.size_gib)
    .bind(row.ttl_seconds)
    .execute(pool)
    .await?;
    Ok(())
}

/// Promote a `'warming'` standby PVC to `'ready'` once Kubernetes reports
/// `status.phase == "Bound"`.
pub async fn promote_standby_pvc_ready(pool: &PgPool, pvc_uid: &str) -> anyhow::Result<bool> {
    let result = sqlx::query(
        r#"UPDATE snapshot_standby_pvcs
              SET state = 'ready', updated_at = now()
            WHERE pvc_uid = $1 AND state = 'warming'"#,
    )
    .bind(pvc_uid)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Atomically lease one `'ready'` (preferred) or in-flight `'warming'` standby
/// PVC matching `(namespace, org_id, snapshot_id, pool_name, pool_revision)`
/// for `environment_id`.
#[allow(clippy::too_many_arguments)]
pub async fn lease_standby_pvc(
    pool: &PgPool,
    namespace: &str,
    org_id: &str,
    snapshot_id: &str,
    pool_name: &str,
    pool_revision: &str,
    environment_id: &str,
) -> anyhow::Result<Option<LeasedSnapshotStandbyPvc>> {
    let leased: Option<LeasedSnapshotStandbyPvc> = sqlx::query_as(
        r#"WITH candidate AS (
               SELECT pvc_uid, (state = 'ready') AS was_ready
                 FROM snapshot_standby_pvcs
                WHERE namespace = $1
                  AND org_id = $2
                  AND snapshot_id = $3
                  AND pool_name = $4
                  AND pool_revision = $5
                  AND state IN ('ready', 'warming')
                  AND expires_at > now()
                ORDER BY (state = 'ready') DESC, created_at ASC, pvc_uid ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
           )
           UPDATE snapshot_standby_pvcs AS s
              SET state = 'leased',
                  leased_environment_id = $6,
                  updated_at = now()
             FROM candidate c
            WHERE s.pvc_uid = c.pvc_uid
           RETURNING s.pvc_uid, s.pvc_name, s.slot_name, s.storage_node, c.was_ready"#,
    )
    .bind(namespace)
    .bind(org_id)
    .bind(snapshot_id)
    .bind(pool_name)
    .bind(pool_revision)
    .bind(environment_id)
    .fetch_optional(pool)
    .await?;
    Ok(leased)
}

/// Mark a `'warming'` or `'ready'` standby PVC as `'draining'` so no restore
/// can lease it while the reconciler tears it down.
pub async fn mark_standby_pvc_draining(pool: &PgPool, pvc_uid: &str) -> anyhow::Result<bool> {
    let result = sqlx::query(
        r#"UPDATE snapshot_standby_pvcs
              SET state = 'draining', updated_at = now()
            WHERE pvc_uid = $1 AND state IN ('warming', 'ready')"#,
    )
    .bind(pvc_uid)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Mark all unleased standby PVCs for `snapshot_id` as `'draining'` and return
/// their `(pvc_name, pvc_uid)` pairs for immediate Kubernetes deletion.
pub async fn mark_standby_pvcs_draining_for_snapshot(
    pool: &PgPool,
    namespace: &str,
    snapshot_id: &str,
) -> anyhow::Result<Vec<(String, String)>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        r#"UPDATE snapshot_standby_pvcs
              SET state = 'draining', updated_at = now()
            WHERE namespace = $1
              AND snapshot_id = $2
              AND state IN ('warming', 'ready', 'draining')
           RETURNING pvc_name, pvc_uid"#,
    )
    .bind(namespace)
    .bind(snapshot_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Delete a standby PVC row once its Kubernetes PVC is gone (or on leased handoff failure).
pub async fn delete_standby_pvc_row(pool: &PgPool, pvc_uid: &str) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM snapshot_standby_pvcs WHERE pvc_uid = $1")
        .bind(pvc_uid)
        .execute(pool)
        .await?;
    Ok(())
}

/// Count currently active (`warming` or `ready`) standby PVCs in `namespace`,
/// both globally and for `snapshot_id`.
pub async fn count_active_standby_pvcs(
    pool: &PgPool,
    namespace: &str,
    snapshot_id: &str,
) -> anyhow::Result<(i64, i64)> {
    let (total, for_snapshot): (i64, i64) = sqlx::query_as(
        r#"SELECT COUNT(*) FILTER (WHERE state IN ('warming', 'ready'))::bigint,
                  COUNT(*) FILTER (WHERE snapshot_id = $2 AND state IN ('warming', 'ready'))::bigint
             FROM snapshot_standby_pvcs
            WHERE namespace = $1"#,
    )
    .bind(namespace)
    .bind(snapshot_id)
    .fetch_one(pool)
    .await?;
    Ok((total, for_snapshot))
}

/// Count currently active (`warming` or `ready`) standby PVCs in `namespace`,
/// both globally and for the exact `(snapshot_id, pool_name, pool_revision)`
/// variant so cold-boot (`--profile`) and live-restore variants do not starve
/// each other during staging or replenishment.
pub async fn count_active_standby_pvcs_for_pool(
    pool: &PgPool,
    namespace: &str,
    snapshot_id: &str,
    pool_name: &str,
    pool_revision: &str,
) -> anyhow::Result<(i64, i64)> {
    let (total, for_pool): (i64, i64) = sqlx::query_as(
        r#"SELECT COUNT(*) FILTER (WHERE state IN ('warming', 'ready'))::bigint,
                  COUNT(*) FILTER (
                      WHERE snapshot_id = $2
                        AND pool_name = $3
                        AND pool_revision = $4
                        AND state IN ('warming', 'ready')
                  )::bigint
             FROM snapshot_standby_pvcs
            WHERE namespace = $1"#,
    )
    .bind(namespace)
    .bind(snapshot_id)
    .bind(pool_name)
    .bind(pool_revision)
    .fetch_one(pool)
    .await?;
    Ok((total, for_pool))
}

/// List standby PVC rows in `namespace` that require leader reconciliation:
/// all non-leased rows plus any `'leased'` rows older than 60s that were never
/// recorded on `sandbox_environment_backend` (e.g. crash between lease and
/// commit).
pub async fn list_reconciler_standby_pvcs(
    pool: &PgPool,
    namespace: &str,
) -> anyhow::Result<Vec<SnapshotStandbyPvcRow>> {
    let rows = sqlx::query_as::<_, SnapshotStandbyPvcRow>(
        r#"SELECT s.pvc_uid, s.namespace, s.org_id, s.snapshot_id, s.pvc_name,
                  s.slot_name, s.pool_name, s.pool_revision, s.storage_node,
                  s.size_gib, s.state, s.leased_environment_id, s.created_at,
                  s.updated_at, s.expires_at,
                  COALESCE(h.state IN ('capturing', 'ready'), FALSE) AS snapshot_ready
             FROM snapshot_standby_pvcs s
             LEFT JOIN hosted_snapshots h ON h.id = s.snapshot_id
            WHERE s.namespace = $1
              AND (
                  s.state <> 'leased'
                  OR (
                      s.updated_at <= now() - interval '60 seconds'
                      AND NOT EXISTS (
                          SELECT 1
                            FROM sandbox_environment_backend b
                           WHERE b.workspace_pvc_uid = s.pvc_uid
                      )
                  )
              )
            ORDER BY s.created_at ASC, s.pvc_uid ASC"#,
    )
    .bind(namespace)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Extend `expires_at` on all active (`warming` or `ready`) standby PVCs for
/// `(namespace, org_id, snapshot_id)` so actively used snapshots stay warm
/// across repeated bursts without shortening an existing longer TTL.
pub async fn refresh_standby_pvcs_ttl(
    pool: &PgPool,
    namespace: &str,
    org_id: &str,
    snapshot_id: &str,
    ttl_seconds: i64,
) -> anyhow::Result<u64> {
    let result = sqlx::query(
        r#"UPDATE snapshot_standby_pvcs
              SET expires_at = GREATEST(expires_at, now() + ($4 * interval '1 second')),
                  updated_at = now()
            WHERE namespace = $1
              AND org_id = $2
              AND snapshot_id = $3
              AND state IN ('warming', 'ready')"#,
    )
    .bind(namespace)
    .bind(org_id)
    .bind(snapshot_id)
    .bind(ttl_seconds)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Returns `true` when `hosted_snapshots` still records `snapshot_id` for
/// `org_id` in `'ready'` state, preventing standby replenishment for snapshots
/// that are deleting or deleted.
pub async fn snapshot_is_ready(
    pool: &PgPool,
    org_id: &str,
    snapshot_id: &str,
) -> anyhow::Result<bool> {
    let ready: bool = sqlx::query_scalar(
        r#"SELECT EXISTS(
               SELECT 1
                 FROM hosted_snapshots
                WHERE id = $1
                  AND org_id = $2
                  AND state = 'ready'
           )"#,
    )
    .bind(snapshot_id)
    .bind(org_id)
    .fetch_one(pool)
    .await?;
    Ok(ready)
}

/// Load `hosted_snapshots.storage_node` for a ready snapshot of `org_id`.
pub async fn load_snapshot_storage_node(
    pool: &PgPool,
    org_id: &str,
    snapshot_id: &str,
) -> anyhow::Result<Option<String>> {
    let node: Option<Option<String>> = sqlx::query_scalar(
        "SELECT storage_node FROM hosted_snapshots WHERE id = $1 AND org_id = $2",
    )
    .bind(snapshot_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    Ok(node.flatten().filter(|s| !s.trim().is_empty()))
}
