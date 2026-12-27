//! PostgreSQL backing store for `blank_pvc_slots` (#7414).
//!
//! Pre-provisioned empty workspace PVCs (`cw-bpool-<gib>gi-<8hex>-workspace`)
//! are keyed by `(namespace, storage_class, size_gib)` so direct cold creates
//! (e.g. `oci-pull` custom images and non-pooled cold shapes) can atomically
//! lease an already-`Bound` PVC via `FOR UPDATE SKIP LOCKED` and skip on-demand
//! CSI provisioning latency.

use sqlx::PgPool;
use time::OffsetDateTime;

/// Closed lifecycle state of one row in `public.blank_pvc_slots`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlankPvcState {
    Provisioning,
    Ready,
    Claimed,
    Draining,
}

impl BlankPvcState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provisioning => "provisioning",
            Self::Ready => "ready",
            Self::Claimed => "claimed",
            Self::Draining => "draining",
        }
    }

    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw {
            "provisioning" => Ok(Self::Provisioning),
            "ready" => Ok(Self::Ready),
            "claimed" => Ok(Self::Claimed),
            "draining" => Ok(Self::Draining),
            other => anyhow::bail!("unknown blank_pvc_slots.state {other:?}"),
        }
    }
}

/// Typed row decoded from `public.blank_pvc_slots`.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct BlankPvcSlotRow {
    pub pvc_uid: String,
    pub namespace: String,
    pub pvc_name: String,
    pub storage_class: String,
    pub size_gib: i32,
    pub node_name: String,
    pub state: String,
    pub claimed_environment_id: Option<String>,
    pub claimed_environment_terminal: bool,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
}

impl BlankPvcSlotRow {
    pub fn slot_state(&self) -> anyhow::Result<BlankPvcState> {
        BlankPvcState::parse(&self.state)
    }
}

/// Inputs required to record a freshly created blank PVC slot.
pub struct NewBlankPvcSlot<'a> {
    pub pvc_uid: &'a str,
    pub namespace: &'a str,
    pub pvc_name: &'a str,
    pub storage_class: &'a str,
    pub size_gib: i32,
    pub node_name: &'a str,
}

/// Leased ready blank PVC returned atomically to a direct cold create.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct LeasedBlankPvc {
    pub pvc_uid: String,
    pub pvc_name: String,
    pub node_name: String,
}

/// Insert a newly created blank PVC in `'provisioning'` state.
pub async fn insert_provisioning_pvc(
    pool: &PgPool,
    slot: &NewBlankPvcSlot<'_>,
) -> anyhow::Result<()> {
    sqlx::query(
        r#"INSERT INTO blank_pvc_slots
               (pvc_uid, namespace, pvc_name, storage_class, size_gib, node_name, state)
           VALUES ($1, $2, $3, $4, $5, $6, 'provisioning')
           ON CONFLICT (pvc_uid) DO NOTHING"#,
    )
    .bind(slot.pvc_uid)
    .bind(slot.namespace)
    .bind(slot.pvc_name)
    .bind(slot.storage_class)
    .bind(slot.size_gib)
    .bind(slot.node_name)
    .execute(pool)
    .await?;
    Ok(())
}

/// Promote a `'provisioning'` blank PVC to `'ready'` once Kubernetes reports
/// `status.phase == "Bound"`.
pub async fn promote_blank_pvc_ready(pool: &PgPool, pvc_uid: &str) -> anyhow::Result<bool> {
    let result = sqlx::query(
        r#"UPDATE blank_pvc_slots
              SET state = 'ready', updated_at = now()
            WHERE pvc_uid = $1 AND state = 'provisioning'"#,
    )
    .bind(pvc_uid)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Atomically claim one `'ready'` blank PVC matching `(namespace, storage_class,
/// size_gib)` for `environment_id`, preferring nodes with the fewest active
/// creating/starting/running sandboxes for `org_id` (#8536). Returns `None`
/// when the pool has no ready PVC for that size.
pub async fn lease_ready_blank_pvc(
    pool: &PgPool,
    namespace: &str,
    storage_class: &str,
    size_gib: i32,
    environment_id: &str,
    org_id: &str,
) -> anyhow::Result<Option<LeasedBlankPvc>> {
    let leased: Option<LeasedBlankPvc> = sqlx::query_as(
        r#"WITH org_load AS (
               SELECT b.node_name, COUNT(*)::bigint AS active_count
                 FROM sandbox_environment_backend b
                 JOIN environments e ON e.id = b.environment_id
                WHERE e.org_id = $5
                  AND e.state IN ('creating', 'starting', 'running')
                  AND b.node_name IS NOT NULL
                  AND length(btrim(b.node_name)) > 0
                GROUP BY b.node_name
           ),
           candidate AS (
               SELECT s.pvc_uid
                 FROM blank_pvc_slots s
                 LEFT JOIN org_load o ON o.node_name = s.node_name
                WHERE s.namespace = $1
                  AND s.storage_class = $2
                  AND s.size_gib = $3
                  AND s.state = 'ready'
                ORDER BY COALESCE(o.active_count, 0) ASC,
                         s.created_at ASC,
                         s.pvc_uid ASC
                FOR UPDATE OF s SKIP LOCKED
                LIMIT 1
           )
           UPDATE blank_pvc_slots AS target
              SET state = 'claimed',
                  claimed_environment_id = $4,
                  updated_at = now()
             FROM candidate
            WHERE target.pvc_uid = candidate.pvc_uid
           RETURNING target.pvc_uid, target.pvc_name, target.node_name"#,
    )
    .bind(namespace)
    .bind(storage_class)
    .bind(size_gib)
    .bind(environment_id)
    .bind(org_id)
    .fetch_optional(pool)
    .await?;
    Ok(leased)
}

/// Atomically claim one `'ready'` blank PVC matching `(namespace, storage_class,
/// size_gib)` for a direct warm-pool slot (`cw-dpool-*`), preferring nodes in
/// `preferred_nodes` order (ranked by lowest requested-RAM % / most headroom)
/// and excluding nodes outside `preferred_nodes` when non-empty. Returns `None`
/// when the pool has no ready PVC matching the eligible nodes.
pub async fn lease_ready_blank_pvc_for_warm_slot(
    pool: &PgPool,
    namespace: &str,
    storage_class: &str,
    size_gib: i32,
    slot_name: &str,
    preferred_nodes: &[String],
) -> anyhow::Result<Option<LeasedBlankPvc>> {
    let leased: Option<LeasedBlankPvc> = if preferred_nodes.is_empty() {
        sqlx::query_as(
            r#"UPDATE blank_pvc_slots
                  SET state = 'claimed',
                      claimed_slot_name = $4,
                      updated_at = now()
                WHERE pvc_uid = (
                    SELECT pvc_uid
                      FROM blank_pvc_slots
                     WHERE namespace = $1
                       AND storage_class = $2
                       AND size_gib = $3
                       AND state = 'ready'
                     ORDER BY created_at ASC, pvc_uid ASC
                     FOR UPDATE SKIP LOCKED
                     LIMIT 1
                )
               RETURNING pvc_uid, pvc_name, node_name"#,
        )
        .bind(namespace)
        .bind(storage_class)
        .bind(size_gib)
        .bind(slot_name)
        .fetch_optional(pool)
        .await?
    } else {
        sqlx::query_as(
            r#"UPDATE blank_pvc_slots
                  SET state = 'claimed',
                      claimed_slot_name = $4,
                      updated_at = now()
                WHERE pvc_uid = (
                    SELECT pvc_uid
                      FROM blank_pvc_slots
                     WHERE namespace = $1
                       AND storage_class = $2
                       AND size_gib = $3
                       AND state = 'ready'
                       AND node_name = ANY($5)
                     ORDER BY array_position($5, node_name) ASC,
                              created_at ASC,
                              pvc_uid ASC
                     FOR UPDATE SKIP LOCKED
                     LIMIT 1
                )
               RETURNING pvc_uid, pvc_name, node_name"#,
        )
        .bind(namespace)
        .bind(storage_class)
        .bind(size_gib)
        .bind(slot_name)
        .bind(preferred_nodes)
        .fetch_optional(pool)
        .await?
    };
    Ok(leased)
}

/// Mark a `'provisioning'` or `'ready'` blank PVC as `'draining'` so no create
/// can lease it while the reconciler tears it down.
pub async fn mark_blank_pvc_draining(pool: &PgPool, pvc_uid: &str) -> anyhow::Result<bool> {
    let result = sqlx::query(
        r#"UPDATE blank_pvc_slots
              SET state = 'draining', updated_at = now()
            WHERE pvc_uid = $1 AND state IN ('provisioning', 'ready')"#,
    )
    .bind(pvc_uid)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() == 1)
}

/// Delete a blank PVC slot row once its Kubernetes PVC is gone.
pub async fn delete_blank_pvc_row(pool: &PgPool, pvc_uid: &str) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM blank_pvc_slots WHERE pvc_uid = $1")
        .bind(pvc_uid)
        .execute(pool)
        .await?;
    Ok(())
}

/// List all blank PVC slot rows in `namespace`.
pub async fn list_blank_pvc_slots(
    pool: &PgPool,
    namespace: &str,
) -> anyhow::Result<Vec<BlankPvcSlotRow>> {
    let rows = sqlx::query_as(
        r#"SELECT b.pvc_uid, b.namespace, b.pvc_name, b.storage_class, b.size_gib, b.node_name,
                  b.state, b.claimed_environment_id,
                  COALESCE(e.state IN ('destroyed', 'error'), FALSE) AS claimed_environment_terminal,
                  b.created_at, b.updated_at
             FROM blank_pvc_slots b
             LEFT JOIN environments e ON e.id = b.claimed_environment_id
            WHERE b.namespace = $1
            ORDER BY b.created_at ASC"#,
    )
    .bind(namespace)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// List active `workspace_pvc_uid` values currently bound in
/// `sandbox_environment_backend` or `warm_pool_slots` for `namespace` so
/// orphan sweeps never delete a blank PVC owned by a live environment or
/// warm-pool slot.
pub async fn list_backend_pvc_uids(pool: &PgPool, namespace: &str) -> anyhow::Result<Vec<String>> {
    let rows: Vec<String> = sqlx::query_scalar(
        r#"SELECT workspace_pvc_uid
             FROM sandbox_environment_backend
            WHERE namespace = $1
              AND workspace_pvc_uid IS NOT NULL
              AND length(btrim(workspace_pvc_uid)) > 0
           UNION
           SELECT workspace_pvc_uid
             FROM warm_pool_slots
            WHERE namespace = $1
              AND length(btrim(workspace_pvc_uid)) > 0"#,
    )
    .bind(namespace)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn list_blank_pvc_slots_flags_terminal_and_live_claimed_envs() -> anyhow::Result<()> {
        let base_url = std::env::var("TEST_DATABASE_URL")?;
        let mut parsed = url::Url::parse(&base_url)?;
        let temp_db = format!("cw_bpool_test_{}", uuid::Uuid::new_v4().simple());

        let admin_pool = PgPool::connect(&base_url).await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{temp_db}\""
        )))
        .execute(&admin_pool)
        .await?;
        parsed.set_path(&format!("/{temp_db}"));
        let test_url = parsed.to_string();

        let result = async {
            codewire_server_core::migrate::ensure_schema(&test_url).await?;
            let pool = PgPool::connect(&test_url).await?;

            sqlx::query("INSERT INTO users (id, email) VALUES ('u1', 'u1@example.test')")
                .execute(&pool)
                .await?;
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by) \
                 VALUES ('o1', 'Org 1', 'org-1', 'u1')",
            )
            .execute(&pool)
            .await?;
            sqlx::query(
                "INSERT INTO environments \
                 (id, org_id, created_by, name, type, state, desired_state, project_spec, runtime_profile) \
                 VALUES ('env-live', 'o1', 'u1', 'live', 'sandbox', 'running', 'started', '{}'::jsonb, 'standard'), \
                        ('env-dead', 'o1', 'u1', 'dead', 'sandbox', 'destroyed', 'destroyed', '{}'::jsonb, 'standard')",
            )
            .execute(&pool)
            .await?;

            let uid_live = "11111111-1111-4111-8111-111111111111";
            let uid_dead = "22222222-2222-4222-8222-222222222222";
            for (uid, name, env_id) in [
                (uid_live, "cw-bpool-120gi-11111111-workspace", "env-live"),
                (uid_dead, "cw-bpool-120gi-22222222-workspace", "env-dead"),
            ] {
                insert_provisioning_pvc(
                    &pool,
                    &NewBlankPvcSlot {
                        pvc_uid: uid,
                        namespace: "sandboxes",
                        pvc_name: name,
                        storage_class: "linstor-local",
                        size_gib: 120,
                        node_name: "node-1",
                    },
                )
                .await?;
                assert!(promote_blank_pvc_ready(&pool, uid).await?);
                let leased = lease_ready_blank_pvc(
                    &pool,
                    "sandboxes",
                    "linstor-local",
                    120,
                    env_id,
                    "o1",
                )
                .await?;
                assert_eq!(leased.as_ref().map(|l| l.pvc_uid.as_str()), Some(uid));
            }

            let rows = list_blank_pvc_slots(&pool, "sandboxes").await?;
            let live_row = rows.iter().find(|r| r.pvc_uid == uid_live).expect("live row");
            let dead_row = rows.iter().find(|r| r.pvc_uid == uid_dead).expect("dead row");
            assert_eq!(live_row.claimed_environment_id.as_deref(), Some("env-live"));
            assert!(!live_row.claimed_environment_terminal);
            assert_eq!(dead_row.claimed_environment_id.as_deref(), Some("env-dead"));
            assert!(dead_row.claimed_environment_terminal);

            pool.close().await;
            anyhow::Ok(())
        }
        .await;

        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS \"{temp_db}\" WITH (FORCE)"
        )))
        .execute(&admin_pool)
        .await;
        admin_pool.close().await;
        result
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn lease_ready_blank_pvc_spreads_same_org_across_nodes_and_packs_single_node()
    -> anyhow::Result<()> {
        let base_url = std::env::var("TEST_DATABASE_URL")?;
        let mut parsed = url::Url::parse(&base_url)?;
        let temp_db = format!("cw_bpool_spread_{}", uuid::Uuid::new_v4().simple());

        let admin_pool = PgPool::connect(&base_url).await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{temp_db}\""
        )))
        .execute(&admin_pool)
        .await?;
        parsed.set_path(&format!("/{temp_db}"));
        let test_url = parsed.to_string();

        let result = async {
            codewire_server_core::migrate::ensure_schema(&test_url).await?;
            let pool = PgPool::connect(&test_url).await?;

            sqlx::query("INSERT INTO users (id, email) VALUES ('u1', 'u1@example.test')")
                .execute(&pool)
                .await?;
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by) \
                 VALUES ('org-spread', 'Org Spread', 'org-spread', 'u1')",
            )
            .execute(&pool)
            .await?;

            // Seed 2 older blank PVCs on node-a (FIFO would take both first) and 2 newer on node-b.
            let pvcs = [
                (
                    "11111111-1111-4111-8111-111111111101",
                    "cw-bpool-120gi-11111101-workspace",
                    "node-a",
                ),
                (
                    "11111111-1111-4111-8111-111111111102",
                    "cw-bpool-120gi-11111102-workspace",
                    "node-a",
                ),
                (
                    "11111111-1111-4111-8111-111111111103",
                    "cw-bpool-120gi-11111103-workspace",
                    "node-b",
                ),
                (
                    "11111111-1111-4111-8111-111111111104",
                    "cw-bpool-120gi-11111104-workspace",
                    "node-b",
                ),
            ];
            for (uid, name, node_name) in pvcs {
                insert_provisioning_pvc(
                    &pool,
                    &NewBlankPvcSlot {
                        pvc_uid: uid,
                        namespace: "sandboxes",
                        pvc_name: name,
                        storage_class: "linstor-local",
                        size_gib: 120,
                        node_name,
                    },
                )
                .await?;
                assert!(promote_blank_pvc_ready(&pool, uid).await?);
            }

            let mut leased_nodes = Vec::new();
            for idx in 1..=4 {
                let env_id = format!("env-cold-{idx}");
                sqlx::query(
                    "INSERT INTO environments \
                     (id, org_id, created_by, name, type, state, desired_state, project_spec, runtime_profile) \
                     VALUES ($1, 'org-spread', 'u1', $1, 'sandbox', 'creating', 'started', '{}'::jsonb, 'standard')",
                )
                .bind(&env_id)
                .execute(&pool)
                .await?;

                let leased = lease_ready_blank_pvc(
                    &pool,
                    "sandboxes",
                    "linstor-local",
                    120,
                    &env_id,
                    "org-spread",
                )
                .await?
                .expect("expected blank PVC to lease");

                sqlx::query(
                    "INSERT INTO sandbox_environment_backend (environment_id, namespace, node_name) \
                     VALUES ($1, 'sandboxes', $2)",
                )
                .bind(&env_id)
                .bind(&leased.node_name)
                .execute(&pool)
                .await?;
                leased_nodes.push(leased.node_name);
            }
            assert_eq!(leased_nodes, vec!["node-a", "node-b", "node-a", "node-b"]);

            // Single-node packing: when only node-a has a ready blank PVC, lease still succeeds.
            let extra_uid = "11111111-1111-4111-8111-111111111105";
            insert_provisioning_pvc(
                &pool,
                &NewBlankPvcSlot {
                    pvc_uid: extra_uid,
                    namespace: "sandboxes",
                    pvc_name: "cw-bpool-120gi-11111105-workspace",
                    storage_class: "linstor-local",
                    size_gib: 120,
                    node_name: "node-a",
                },
            )
            .await?;
            assert!(promote_blank_pvc_ready(&pool, extra_uid).await?);
            sqlx::query(
                "INSERT INTO environments \
                 (id, org_id, created_by, name, type, state, desired_state, project_spec, runtime_profile) \
                 VALUES ('env-cold-5', 'org-spread', 'u1', 'env-cold-5', 'sandbox', 'creating', 'started', '{}'::jsonb, 'standard')",
            )
            .execute(&pool)
            .await?;
            let packed = lease_ready_blank_pvc(
                &pool,
                "sandboxes",
                "linstor-local",
                120,
                "env-cold-5",
                "org-spread",
            )
            .await?
            .expect("expected single-node blank PVC to lease");
            assert_eq!(packed.node_name, "node-a");

            pool.close().await;
            anyhow::Ok(())
        }
        .await;

        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS \"{temp_db}\" WITH (FORCE)"
        )))
        .execute(&admin_pool)
        .await;
        admin_pool.close().await;
        result
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn lease_ready_blank_pvc_for_warm_slot_respects_preferred_nodes() -> anyhow::Result<()> {
        let base_url = std::env::var("TEST_DATABASE_URL")?;
        let mut parsed = url::Url::parse(&base_url)?;
        let temp_db = format!("cw_bpool_warm_pref_{}", uuid::Uuid::new_v4().simple());

        let admin_pool = PgPool::connect(&base_url).await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{temp_db}\""
        )))
        .execute(&admin_pool)
        .await?;
        parsed.set_path(&format!("/{temp_db}"));
        let test_url = parsed.to_string();

        let result = async {
            codewire_server_core::migrate::ensure_schema(&test_url).await?;
            let pool = PgPool::connect(&test_url).await?;

            // Insert older PVC on fra-1 first, then newer PVC on fra-2.
            for (uid, name, node) in [
                (
                    "22222222-2222-4222-8222-222222222201",
                    "cw-bpool-120gi-22222201-workspace",
                    "fra-1",
                ),
                (
                    "22222222-2222-4222-8222-222222222202",
                    "cw-bpool-120gi-22222202-workspace",
                    "fra-2",
                ),
            ] {
                insert_provisioning_pvc(
                    &pool,
                    &NewBlankPvcSlot {
                        pvc_uid: uid,
                        namespace: "sandboxes",
                        pvc_name: name,
                        storage_class: "linstor-local",
                        size_gib: 120,
                        node_name: node,
                    },
                )
                .await?;
                assert!(promote_blank_pvc_ready(&pool, uid).await?);
            }

            // Preferring fra-2 over fra-1 must lease fra-2 even though fra-1 is older.
            let first = lease_ready_blank_pvc_for_warm_slot(
                &pool,
                "sandboxes",
                "linstor-local",
                120,
                "cw-dpool-2000m-8192mi-120gi-aaaaaaaa-00000001",
                &["fra-2".to_owned(), "fra-1".to_owned()],
            )
            .await?
            .expect("expected fra-2 blank PVC");
            assert_eq!(first.node_name, "fra-2");

            // Excluding overloaded fra-1 (only fra-2 allowed) returns None once fra-2 is empty.
            let excluded = lease_ready_blank_pvc_for_warm_slot(
                &pool,
                "sandboxes",
                "linstor-local",
                120,
                "cw-dpool-2000m-8192mi-120gi-aaaaaaaa-00000002",
                &["fra-2".to_owned()],
            )
            .await?;
            assert!(excluded.is_none());

            // Empty preferred_nodes falls back to oldest ready PVC (fra-1).
            let fallback = lease_ready_blank_pvc_for_warm_slot(
                &pool,
                "sandboxes",
                "linstor-local",
                120,
                "cw-dpool-2000m-8192mi-120gi-aaaaaaaa-00000003",
                &[],
            )
            .await?
            .expect("expected fallback fra-1 blank PVC");
            assert_eq!(fallback.node_name, "fra-1");

            pool.close().await;
            anyhow::Ok(())
        }
        .await;

        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS \"{temp_db}\" WITH (FORCE)"
        )))
        .execute(&admin_pool)
        .await;
        admin_pool.close().await;
        result
    }
}
