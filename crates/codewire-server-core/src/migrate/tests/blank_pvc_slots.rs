//! Pre-provisioned blank PVC pool slots (0111, #7414): proves canonical
//! UUID/name/size constraints, monotonic terminal-state trigger invariants,
//! FK ON DELETE SET NULL orphan behavior, `FOR UPDATE SKIP LOCKED` multi-replica
//! leasing, trigger function privilege isolation, and clean schema rollback.

use std::collections::HashSet;

use super::*;

const PREV_FINGERPRINT_0110: &str =
    "7787369153e97978cbd08b407c4d7ff05d60a05f92b4cca7782a5586249894b0";

fn through(version: i64) -> sqlx::migrate::Migrator {
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            MIGRATOR
                .iter()
                .filter(|migration| migration.version <= version)
                .cloned()
                .collect(),
        ),
        ..sqlx::migrate::Migrator::DEFAULT
    }
}

async fn seed_org_and_envs(pool: &PgPool, env_ids: &[&str]) -> anyhow::Result<()> {
    sqlx::raw_sql(
        "INSERT INTO users (id, email) VALUES ('bpool-owner', 'bpool@example.test'); \
         INSERT INTO organizations (id, name, slug, created_by) \
           VALUES ('bpool-org', 'BlankPool', 'bpool-org', 'bpool-owner'); \
         INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) \
           VALUES ('bpool-preset', 'bpool-org', 'Preset', 'ready', '{}'::jsonb);",
    )
    .execute(pool)
    .await?;
    for env_id in env_ids {
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, preset_id, project_spec) \
             VALUES ($1, 'bpool-org', 'bpool-owner', 'sandbox', 'bpool-preset', '{}'::jsonb)",
        )
        .bind(env_id)
        .execute(pool)
        .await?;
    }
    Ok(())
}

async fn insert_blank_slot(
    pool: &PgPool,
    pvc_uid: &str,
    pvc_name: &str,
    size_gib: i32,
    node_name: &str,
    state: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO blank_pvc_slots \
           (pvc_uid, namespace, pvc_name, storage_class, size_gib, node_name, state) \
         VALUES ($1, 'dev-sandboxes', $2, 'linstor-local', $3, $4, $5)",
    )
    .bind(pvc_uid)
    .bind(pvc_name)
    .bind(size_gib)
    .bind(node_name)
    .bind(state)
    .execute(pool)
    .await
    .map(|_| ())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn blank_pvc_slots_constraints_trigger_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&db.url)
            .await?;
        through(111).run(&pool).await?;
        seed_org_and_envs(&pool, &["env-b1", "env-b2"]).await?;

        let public_execute: bool = sqlx::query_scalar(
            "SELECT has_function_privilege('public', 'public.codewire_blank_pvc_slot_transition()', 'EXECUTE')",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            !public_execute,
            "PUBLIC must not execute blank PVC slot transition guard"
        );

        // Malformed UUID, invalid PVC name, and non-positive size are rejected.
        anyhow::ensure!(
            insert_blank_slot(
                &pool,
                "not-a-uuid",
                "cw-bpool-151gi-a1b2c3d4-workspace",
                151,
                "node-1",
                "provisioning",
            )
            .await
            .is_err(),
            "non-UUID pvc_uid must be rejected"
        );
        anyhow::ensure!(
            insert_blank_slot(
                &pool,
                "00000000-0000-0000-0000-000000000101",
                "cw-dpool-151gi-a1b2c3d4-workspace",
                151,
                "node-1",
                "provisioning",
            )
            .await
            .is_err(),
            "non-bpool pvc_name must be rejected"
        );
        anyhow::ensure!(
            insert_blank_slot(
                &pool,
                "00000000-0000-0000-0000-000000000102",
                "cw-bpool-151gi-a1b2c3d5-workspace",
                0,
                "node-1",
                "provisioning",
            )
            .await
            .is_err(),
            "non-positive size_gib must be rejected"
        );

        let uid_a = "00000000-0000-0000-0000-000000000111";
        insert_blank_slot(
            &pool,
            uid_a,
            "cw-bpool-151gi-00000001-workspace",
            151,
            "node-1",
            "provisioning",
        )
        .await?;

        // Claim directly from provisioning must fail.
        let claim_from_prov = sqlx::query(
            "UPDATE blank_pvc_slots SET state = 'claimed', claimed_environment_id = 'env-b1' WHERE pvc_uid = $1",
        )
        .bind(uid_a)
        .execute(&pool)
        .await;
        anyhow::ensure!(
            claim_from_prov.is_err(),
            "cannot claim a slot before it is ready"
        );

        // Promote provisioning -> ready.
        sqlx::query("UPDATE blank_pvc_slots SET state = 'ready' WHERE pvc_uid = $1")
            .bind(uid_a)
            .execute(&pool)
            .await?;

        // Regress ready -> provisioning must fail.
        let regress =
            sqlx::query("UPDATE blank_pvc_slots SET state = 'provisioning' WHERE pvc_uid = $1")
                .bind(uid_a)
                .execute(&pool)
                .await;
        anyhow::ensure!(
            regress.is_err(),
            "slot cannot regress from ready to provisioning"
        );

        // Claim ready -> claimed without env id must fail.
        let claim_no_env =
            sqlx::query("UPDATE blank_pvc_slots SET state = 'claimed' WHERE pvc_uid = $1")
                .bind(uid_a)
                .execute(&pool)
                .await;
        anyhow::ensure!(
            claim_no_env.is_err(),
            "claiming a slot requires claimed_environment_id"
        );

        // Claim ready -> claimed with env-b1 succeeds.
        sqlx::query(
            "UPDATE blank_pvc_slots SET state = 'claimed', claimed_environment_id = 'env-b1' WHERE pvc_uid = $1",
        )
        .bind(uid_a)
        .execute(&pool)
        .await?;

        // Claimed is terminal: cannot return to ready or reassign to env-b2.
        let reopen = sqlx::query(
            "UPDATE blank_pvc_slots SET state = 'ready', claimed_environment_id = NULL WHERE pvc_uid = $1",
        )
        .bind(uid_a)
        .execute(&pool)
        .await;
        anyhow::ensure!(reopen.is_err(), "claimed slot cannot return to ready");

        let reassign = sqlx::query(
            "UPDATE blank_pvc_slots SET claimed_environment_id = 'env-b2' WHERE pvc_uid = $1",
        )
        .bind(uid_a)
        .execute(&pool)
        .await;
        anyhow::ensure!(
            reassign.is_err(),
            "claimed slot cannot be reassigned to another environment"
        );

        // Deleting the environment clears claimed_environment_id via ON DELETE SET NULL
        // while keeping state = 'claimed' so the reconciler cleans up the orphaned row.
        sqlx::query("DELETE FROM environments WHERE id = 'env-b1'")
            .execute(&pool)
            .await?;
        let (state, env_id): (String, Option<String>) = sqlx::query_as(
            "SELECT state, claimed_environment_id FROM blank_pvc_slots WHERE pvc_uid = $1",
        )
        .bind(uid_a)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(state == "claimed" && env_id.is_none());

        // Documented rollback restores the exact 0110 schema fingerprint.
        sqlx::raw_sql(
            "DROP TRIGGER IF EXISTS blank_pvc_slots_transition_guard ON public.blank_pvc_slots; \
             DROP FUNCTION IF EXISTS public.codewire_blank_pvc_slot_transition(); \
             DROP TABLE IF EXISTS public.blank_pvc_slots;",
        )
        .execute(&pool)
        .await?;
        let rolled_back: String = sqlx::query_scalar(include_str!(
            "../../../tests/data/application_schema_fingerprint.sql"
        ))
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            rolled_back == PREV_FINGERPRINT_0110,
            "rollback fingerprint mismatch: got {rolled_back}, expected {PREV_FINGERPRINT_0110}"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result?;
    cleanup
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn blank_pvc_slots_skip_locked_leases_disjoint_pvcs() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&db.url)
            .await?;
        through(111).run(&pool).await?;
        seed_org_and_envs(&pool, &["env-c1", "env-c2"]).await?;

        let uid_1 = "00000000-0000-0000-0000-000000000201";
        let uid_2 = "00000000-0000-0000-0000-000000000202";
        insert_blank_slot(
            &pool,
            uid_1,
            "cw-bpool-151gi-0000000a-workspace",
            151,
            "node-1",
            "ready",
        )
        .await?;
        insert_blank_slot(
            &pool,
            uid_2,
            "cw-bpool-151gi-0000000b-workspace",
            151,
            "node-2",
            "ready",
        )
        .await?;

        let lease_sql = "UPDATE blank_pvc_slots \
                            SET state = 'claimed', claimed_environment_id = $1, updated_at = now() \
                          WHERE pvc_uid = ( \
                              SELECT pvc_uid FROM blank_pvc_slots \
                               WHERE namespace = 'dev-sandboxes' \
                                 AND storage_class = 'linstor-local' \
                                 AND size_gib = 151 \
                                 AND state = 'ready' \
                               ORDER BY created_at ASC, pvc_uid ASC \
                               FOR UPDATE SKIP LOCKED \
                               LIMIT 1 \
                          ) \
                          RETURNING pvc_uid";

        let mut tx1 = pool.begin().await?;
        let mut tx2 = pool.begin().await?;
        let leased_1: String = sqlx::query_scalar(lease_sql)
            .bind("env-c1")
            .fetch_one(&mut *tx1)
            .await?;
        let leased_2: String = sqlx::query_scalar(lease_sql)
            .bind("env-c2")
            .fetch_one(&mut *tx2)
            .await?;
        tx1.commit().await?;
        tx2.commit().await?;

        let set: HashSet<&str> = [leased_1.as_str(), leased_2.as_str()].into_iter().collect();
        anyhow::ensure!(
            set.len() == 2,
            "SKIP LOCKED must hand out disjoint PVCs, got {leased_1} and {leased_2}"
        );
        pool.close().await;
        Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result?;
    cleanup
}
