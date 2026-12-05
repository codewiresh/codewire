//! Direct warm-Pod pool slots (0092, #7060): proves canonical UUID/revision
//! constraints, monotonic terminal-state trigger invariants, FK ON DELETE SET
//! NULL orphan behavior, `FOR UPDATE SKIP LOCKED` multi-replica leasing,
//! trigger function privilege isolation, and clean schema rollback.

use std::collections::HashSet;

use super::*;

const PREV_FINGERPRINT_0091: &str =
    "3b5ab3377084347da0634f4560470294ffe2d36c77fc200997d2fde7702e1209";
const REV_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const REV_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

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
        "INSERT INTO users (id, email) VALUES ('dpool-owner', 'dpool@example.test'); \
         INSERT INTO organizations (id, name, slug, created_by) \
           VALUES ('dpool-org', 'DirectPool', 'dpool-org', 'dpool-owner'); \
         INSERT INTO environment_presets (id, org_id, name, build_status, project_spec) \
           VALUES ('dpool-preset', 'dpool-org', 'Preset', 'ready', '{}'::jsonb);",
    )
    .execute(pool)
    .await?;
    for env_id in env_ids {
        sqlx::query(
            "INSERT INTO environments (id, org_id, created_by, type, preset_id, project_spec) \
             VALUES ($1, 'dpool-org', 'dpool-owner', 'sandbox', 'dpool-preset', '{}'::jsonb)",
        )
        .bind(env_id)
        .execute(pool)
        .await?;
    }
    Ok(())
}

async fn insert_slot(
    pool: &PgPool,
    pod_uid: &str,
    pod_name: &str,
    pvc_name: &str,
    pvc_uid: &str,
    state: &str,
) -> Result<(), sqlx::Error> {
    insert_slot_with_profile(
        pool,
        pod_uid,
        pod_name,
        "500m-1024mi-5gi",
        "standard",
        pvc_name,
        pvc_uid,
        state,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn insert_slot_with_profile(
    pool: &PgPool,
    pod_uid: &str,
    pod_name: &str,
    shape: &str,
    runtime_profile: &str,
    pvc_name: &str,
    pvc_uid: &str,
    state: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO warm_pool_slots \
           (pod_uid, namespace, pod_name, pod_ip, pool_name, pool_revision, \
            shape, runtime_profile, workspace_pvc_name, workspace_pvc_uid, state) \
         VALUES ($1, 'dev-sandboxes', $2, '10.244.0.10', 'cw-pool-500m-1024mi-5gi-6b714524', \
                 $3, $4, $5, $6, $7, $8)",
    )
    .bind(pod_uid)
    .bind(pod_name)
    .bind(REV_A)
    .bind(shape)
    .bind(runtime_profile)
    .bind(pvc_name)
    .bind(pvc_uid)
    .bind(state)
    .execute(pool)
    .await
    .map(|_| ())
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn direct_warm_pool_slots_constraints_trigger_and_rollback() -> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&db.url)
            .await?;
        // Through 0092 only, so its rollback restores the exact 0091 schema.
        through(92).run(&pool).await?;
        seed_org_and_envs(&pool, &["env-1", "env-2"]).await?;

        // Trigger function is private to the schema owner, never executable by PUBLIC.
        let public_execute: bool = sqlx::query_scalar(
            "SELECT has_function_privilege('public', 'public.codewire_warm_pool_slot_transition()', 'EXECUTE')",
        )
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(!public_execute, "PUBLIC must not execute slot transition guard");

        // Malformed UUIDs, malformed shapes, and unknown/confidential profiles are rejected.
        let bad_uid = insert_slot(
            &pool,
            "not-a-uuid",
            "cw-dpool-bad",
            "cw-dpool-bad-workspace",
            "00000000-0000-0000-0000-000000000001",
            "warming",
        )
        .await;
        anyhow::ensure!(bad_uid.is_err(), "non-UUID pod_uid must be rejected");
        let bad_shape = insert_slot_with_profile(
            &pool,
            "00000000-0000-0000-0000-000000000099",
            "cw-dpool-badshape",
            "0m-1024mi-5gi",
            "standard",
            "cw-dpool-badshape-workspace",
            "00000000-0000-0000-0000-000000000098",
            "warming",
        )
        .await;
        anyhow::ensure!(bad_shape.is_err(), "invalid shape must be rejected");
        let bad_profile = insert_slot_with_profile(
            &pool,
            "00000000-0000-0000-0000-000000000097",
            "cw-dpool-conf",
            "500m-1024mi-5gi",
            "confidential",
            "cw-dpool-conf-workspace",
            "00000000-0000-0000-0000-000000000096",
            "warming",
        )
        .await;
        anyhow::ensure!(
            bad_profile.is_err(),
            "confidential runtime_profile must be rejected"
        );

        let pod_a = "10000000-0000-0000-0000-000000000001";
        let pvc_a = "20000000-0000-0000-0000-000000000001";
        let pod_b = "10000000-0000-0000-0000-000000000002";
        let pvc_b = "20000000-0000-0000-0000-000000000002";
        insert_slot(
            &pool,
            pod_a,
            "cw-dpool-a",
            "cw-dpool-a-workspace",
            pvc_a,
            "warming",
        )
        .await?;

        // Sharing a PVC UID across two slots is forbidden by UNIQUE(workspace_pvc_uid).
        let dup_pvc = insert_slot(
            &pool,
            pod_b,
            "cw-dpool-b",
            "cw-dpool-b-workspace",
            pvc_a,
            "warming",
        )
        .await;
        anyhow::ensure!(dup_pvc.is_err(), "duplicate workspace_pvc_uid must fail");

        // Cannot lease directly from warming (must pass pre-ready gate first).
        let skip_ready = sqlx::query(
            "UPDATE warm_pool_slots SET state = 'leased', leased_environment_id = 'env-1' \
             WHERE pod_uid = $1",
        )
        .bind(pod_a)
        .execute(&pool)
        .await;
        anyhow::ensure!(skip_ready.is_err(), "warming -> leased must be rejected");

        // warming -> ready + daemon_parked_at update succeeds; ready -> warming fails.
        sqlx::query(
            "UPDATE warm_pool_slots SET state = 'ready', daemon_parked_at = now() \
             WHERE pod_uid = $1",
        )
        .bind(pod_a)
        .execute(&pool)
        .await?;
        let regress = sqlx::query("UPDATE warm_pool_slots SET state = 'warming' WHERE pod_uid = $1")
            .bind(pod_a)
            .execute(&pool)
            .await;
        anyhow::ensure!(regress.is_err(), "ready -> warming must be rejected");

        // Identity columns (e.g. pool_revision, shape, runtime_profile) are immutable.
        let mutate_rev =
            sqlx::query("UPDATE warm_pool_slots SET pool_revision = $2 WHERE pod_uid = $1")
                .bind(pod_a)
                .bind(REV_B)
                .execute(&pool)
                .await;
        anyhow::ensure!(mutate_rev.is_err(), "pool_revision must be immutable");
        let mutate_profile =
            sqlx::query("UPDATE warm_pool_slots SET runtime_profile = 'gvisor' WHERE pod_uid = $1")
                .bind(pod_a)
                .execute(&pool)
                .await;
        anyhow::ensure!(
            mutate_profile.is_err(),
            "runtime_profile must be immutable"
        );
        let mutate_shape = sqlx::query(
            "UPDATE warm_pool_slots SET shape = '1000m-2048mi-10gi' WHERE pod_uid = $1",
        )
        .bind(pod_a)
        .execute(&pool)
        .await;
        anyhow::ensure!(mutate_shape.is_err(), "shape must be immutable");

        // Leasing without leased_environment_id is rejected; with env-1 succeeds.
        let lease_null =
            sqlx::query("UPDATE warm_pool_slots SET state = 'leased' WHERE pod_uid = $1")
                .bind(pod_a)
                .execute(&pool)
                .await;
        anyhow::ensure!(
            lease_null.is_err(),
            "lease without leased_environment_id must fail"
        );
        sqlx::query(
            "UPDATE warm_pool_slots SET state = 'leased', leased_environment_id = 'env-1' \
             WHERE pod_uid = $1",
        )
        .bind(pod_a)
        .execute(&pool)
        .await?;

        // Terminal state ('leased') and leased_environment_id and daemon_parked_at are immutable.
        for bad_sql in [
            "UPDATE warm_pool_slots SET state = 'ready', leased_environment_id = NULL WHERE pod_uid = $1",
            "UPDATE warm_pool_slots SET state = 'draining' WHERE pod_uid = $1",
            "UPDATE warm_pool_slots SET leased_environment_id = 'env-2' WHERE pod_uid = $1",
            "UPDATE warm_pool_slots SET leased_environment_id = NULL WHERE pod_uid = $1",
            "UPDATE warm_pool_slots SET daemon_parked_at = now() WHERE pod_uid = $1",
        ] {
            let res = sqlx::query(bad_sql).bind(pod_a).execute(&pool).await;
            anyhow::ensure!(res.is_err(), "terminal mutation should fail: {bad_sql}");
        }

        // Deleting the leased environment clears leased_environment_id via FK ON DELETE SET NULL
        // while keeping state = 'leased' so the orphan sweep can clean up the Pod and PVC.
        sqlx::query("DELETE FROM environments WHERE id = 'env-1'")
            .execute(&pool)
            .await?;
        let orphan: (String, Option<String>) = sqlx::query_as(
            "SELECT state, leased_environment_id FROM warm_pool_slots WHERE pod_uid = $1",
        )
        .bind(pod_a)
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(orphan == ("leased".to_owned(), None));

        // An orphaned leased slot can never be re-bound to another environment.
        let rebind_err = sqlx::query(
            "UPDATE warm_pool_slots SET leased_environment_id = 'env-2' WHERE pod_uid = $1",
        )
        .bind(pod_a)
        .execute(&pool)
        .await
        .expect_err("re-binding an orphaned leased slot must fail");
        let rebind_code = rebind_err
            .as_database_error()
            .and_then(|err| err.code())
            .map(|code| code.into_owned());
        anyhow::ensure!(
            rebind_code.as_deref() == Some("23514"),
            "expected SQLSTATE 23514 when re-binding orphaned slot, got {rebind_code:?}"
        );

        // Both standard and gvisor slots for the exact same shape coexist and lease disjointly.
        let gvisor_pod = "10000000-0000-0000-0000-000000000003";
        let gvisor_pvc = "20000000-0000-0000-0000-000000000003";
        insert_slot_with_profile(
            &pool,
            gvisor_pod,
            "cw-dpool-gvisor",
            "500m-1024mi-5gi",
            "gvisor",
            "cw-dpool-gvisor-workspace",
            gvisor_pvc,
            "ready",
        )
        .await?;
        let picked: Option<String> = sqlx::query_scalar(
            "SELECT pod_uid FROM warm_pool_slots \
              WHERE shape = '500m-1024mi-5gi' AND runtime_profile = 'gvisor' AND state = 'ready'",
        )
        .fetch_optional(&pool)
        .await?;
        anyhow::ensure!(picked.as_deref() == Some(gvisor_pod));

        // Draining is also terminal.
        insert_slot(
            &pool,
            pod_b,
            "cw-dpool-b",
            "cw-dpool-b-workspace",
            pvc_b,
            "ready",
        )
        .await?;
        sqlx::query("UPDATE warm_pool_slots SET state = 'draining' WHERE pod_uid = $1")
            .bind(pod_b)
            .execute(&pool)
            .await?;
        let un_drain = sqlx::query(
            "UPDATE warm_pool_slots SET state = 'leased', leased_environment_id = 'env-2' \
             WHERE pod_uid = $1",
        )
        .bind(pod_b)
        .execute(&pool)
        .await;
        anyhow::ensure!(un_drain.is_err(), "draining -> leased must fail");

        // Rollback proof: dropping 0092's objects restores the exact 0091 schema fingerprint.
        sqlx::raw_sql(
            "DROP TRIGGER warm_pool_slots_transition_guard ON public.warm_pool_slots; \
             DROP FUNCTION public.codewire_warm_pool_slot_transition(); \
             DROP TABLE public.warm_pool_slots; \
             ALTER TABLE public.sandbox_environment_backend DROP COLUMN workspace_pvc_name;",
        )
        .execute(&pool)
        .await?;
        let rolled_back: String = sqlx::query_scalar(include_str!(
            "../../../tests/data/application_schema_fingerprint.sql"
        ))
        .fetch_one(&pool)
        .await?;
        anyhow::ensure!(
            rolled_back == PREV_FINGERPRINT_0091,
            "rollback fingerprint mismatch: got {rolled_back}, want {PREV_FINGERPRINT_0091}"
        );

        pool.close().await;
        Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result.and(cleanup)
}

#[tokio::test]
#[ignore = "requires TEST_DATABASE_URL"]
async fn direct_warm_pool_slots_skip_locked_leases_disjoint_slots_concurrently()
-> anyhow::Result<()> {
    let db = TestDatabase::create(&std::env::var("TEST_DATABASE_URL")?).await?;
    let result = async {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(&db.url)
            .await?;
        MIGRATOR.run(&pool).await?;
        let envs = [
            "env-c1", "env-c2", "env-c3", "env-c4", "env-c5", "env-c6", "env-c7", "env-c8",
        ];
        seed_org_and_envs(&pool, &envs).await?;

        for i in 1..=4u32 {
            let pod_uid = format!("30000000-0000-0000-0000-00000000000{i}");
            let pvc_uid = format!("40000000-0000-0000-0000-00000000000{i}");
            insert_slot(
                &pool,
                &pod_uid,
                &format!("cw-dpool-c{i}"),
                &format!("cw-dpool-c{i}-workspace"),
                &pvc_uid,
                "ready",
            )
            .await?;
            sqlx::query("UPDATE warm_pool_slots SET daemon_parked_at = now() WHERE pod_uid = $1")
                .bind(&pod_uid)
                .execute(&pool)
                .await?;
        }

        // Prove SKIP LOCKED actually skips a row held open in an uncommitted
        // transaction rather than blocking until it commits.
        let mut holder = pool.begin().await?;
        let held_uid: String = sqlx::query_scalar(
            "SELECT pod_uid FROM warm_pool_slots \
              WHERE shape = '500m-1024mi-5gi' \
                AND runtime_profile = 'standard' \
                AND pool_name = 'cw-pool-500m-1024mi-5gi-6b714524' \
                AND pool_revision = $1 \
                AND state = 'ready' \
                AND daemon_parked_at > now() - interval '45 seconds' \
              ORDER BY daemon_parked_at DESC \
              LIMIT 1 \
              FOR UPDATE SKIP LOCKED",
        )
        .bind(REV_A)
        .fetch_one(&mut *holder)
        .await?;
        let mut skipper = pool.begin().await?;
        let skipped_to: String = sqlx::query_scalar(
            "SELECT pod_uid FROM warm_pool_slots \
              WHERE shape = '500m-1024mi-5gi' \
                AND runtime_profile = 'standard' \
                AND pool_name = 'cw-pool-500m-1024mi-5gi-6b714524' \
                AND pool_revision = $1 \
                AND state = 'ready' \
                AND daemon_parked_at > now() - interval '45 seconds' \
              ORDER BY daemon_parked_at DESC \
              LIMIT 1 \
              FOR UPDATE SKIP LOCKED",
        )
        .bind(REV_A)
        .fetch_one(&mut *skipper)
        .await?;
        anyhow::ensure!(
            skipped_to != held_uid,
            "SKIP LOCKED must skip row held by uncommitted tx"
        );
        skipper.rollback().await?;
        holder.rollback().await?;

        let mut handles = Vec::new();
        for env_id in envs {
            let pool = pool.clone();
            handles.push(tokio::spawn(async move {
                let mut tx = pool.begin().await?;
                let leased: Option<String> = sqlx::query_scalar(
                    "SELECT pod_uid FROM warm_pool_slots \
                      WHERE shape = '500m-1024mi-5gi' \
                        AND runtime_profile = 'standard' \
                        AND pool_name = 'cw-pool-500m-1024mi-5gi-6b714524' \
                        AND pool_revision = $1 \
                        AND state = 'ready' \
                        AND daemon_parked_at > now() - interval '45 seconds' \
                      ORDER BY daemon_parked_at DESC \
                      LIMIT 1 \
                      FOR UPDATE SKIP LOCKED",
                )
                .bind(REV_A)
                .fetch_optional(&mut *tx)
                .await?;
                if let Some(pod_uid) = &leased {
                    sqlx::query(
                        "UPDATE warm_pool_slots \
                            SET state = 'leased', leased_environment_id = $2, updated_at = now() \
                          WHERE pod_uid = $1",
                    )
                    .bind(pod_uid)
                    .bind(env_id)
                    .execute(&mut *tx)
                    .await?;
                }
                tx.commit().await?;
                anyhow::Ok(leased)
            }));
        }

        let mut leased_uids = HashSet::new();
        let mut misses = 0usize;
        for h in handles {
            match h.await?? {
                Some(uid) => {
                    anyhow::ensure!(
                        leased_uids.insert(uid.clone()),
                        "double-leased pod_uid {uid}"
                    );
                }
                None => misses += 1,
            }
        }
        anyhow::ensure!(
            leased_uids.len() == 4,
            "expected 4 leased slots, got {}",
            leased_uids.len()
        );
        anyhow::ensure!(misses == 4, "expected 4 misses, got {misses}");

        pool.close().await;
        Ok(())
    }
    .await;
    let cleanup = db.drop().await;
    result.and(cleanup)
}
