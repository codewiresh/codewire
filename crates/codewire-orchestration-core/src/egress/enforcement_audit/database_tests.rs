//! A Sandbox's audit log hears what cw-egress enforces (#6189): the first
//! report and each change of state or revision record one event, by the
//! platform, under the bound environment; a repeated report records
//! nothing; and the enforcement row is stored either way.

use crate::egress::reports::{Enforcement, FailureCode, record_bind, record_enforcement};
use crate::test_database_support::TestDatabase;

const ORG: &str = "org-reports";
const OWNER: &str = "org-reports-owner";
const ENV: &str = "env-reports";
const NAMESPACE: &str = "dev-sandboxes";
const POD: &str = "0b8f6a52-0f6c-4a59-9f43-1b1f0c3a9e01";
const DIGEST: [u8; 32] = [7; 32];
const OTHER_DIGEST: [u8; 32] = [8; 32];

async fn environment(db: &TestDatabase) -> anyhow::Result<()> {
    db.organization(ORG).await?;
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2) ON CONFLICT (id) DO NOTHING")
        .bind(OWNER)
        .bind(format!("{OWNER}@example.test"))
        .execute(&db.pool)
        .await?;
    sqlx::query(
        "INSERT INTO environment_presets (id, org_id, name, slug, project_spec) \
         VALUES ($1, $2, 'Preset', $1, '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(format!("{ORG}-preset"))
    .bind(ORG)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO environments \
         (id, org_id, created_by, preset_id, type, name, state, desired_state, project_spec) \
         VALUES ($1, $2, $3, $4, 'sandbox', $1, 'running', 'started', \
         '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
    )
    .bind(ENV)
    .bind(ORG)
    .bind(OWNER)
    .bind(format!("{ORG}-preset"))
    .execute(&db.pool)
    .await?;
    Ok(())
}

/// Binds `pod` as the environment's current Pod, as the bind transaction
/// does, including the enforcement row's environment.
async fn bind(db: &TestDatabase, pod: &str) -> anyhow::Result<()> {
    let mut tx = db.pool.begin().await?;
    sqlx::query(
        "UPDATE sandbox_workspace_bindings SET released_at = now() \
         WHERE environment_id = $1 AND released_at IS NULL",
    )
    .bind(ENV)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO sandbox_workspace_bindings \
         (pod_uid,environment_id,namespace,pod_name,claim_uid,sandbox_uid, \
          operation_generation,managed_credential_clients,credential_scope) \
         VALUES ($1,$2,$3,$4,'c0ffee00-e29b-41d4-a716-446655440000', \
         '5a4db0c5-e29b-41d4-a716-446655440000',1,'','pod')",
    )
    .bind(pod)
    .bind(ENV)
    .bind(NAMESPACE)
    .bind(format!("ws-{pod}"))
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        "INSERT INTO sandbox_environment_backend \
         (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid,pod_uid,bound_at) \
         VALUES ($1,$2,$3,'c0ffee00-e29b-41d4-a716-446655440000',$4,now()) \
         ON CONFLICT (environment_id) DO UPDATE SET pod_uid = EXCLUDED.pod_uid, bound_at = now()",
    )
    .bind(ENV)
    .bind(NAMESPACE)
    .bind(format!("claim-{ENV}"))
    .bind(pod)
    .execute(&mut *tx)
    .await?;
    record_bind(&mut tx, pod, ENV).await?;
    tx.commit().await?;
    Ok(())
}

async fn events(db: &TestDatabase) -> anyhow::Result<Vec<(String, String, serde_json::Value)>> {
    Ok(sqlx::query_as(
        "SELECT actor_type, action, detail FROM sandbox_audit_events \
         WHERE environment_id = $1 ORDER BY first_at, id",
    )
    .bind(ENV)
    .fetch_all(&db.pool)
    .await?)
}

#[tokio::test]
#[ignore = "requires checked-in disposable TEST_DATABASE_URL"]
async fn db_each_change_of_what_cw_egress_enforces_is_one_platform_event() -> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        environment(&db).await?;
        bind(&db, POD).await?;
        sqlx::query("SELECT codewire_ensure_sandbox_audit_partitions(now())")
            .execute(&db.pool)
            .await?;
        let enforced = |revision| Enforcement::Enforced {
            revision,
            digest: DIGEST,
        };
        record_enforcement(&db.pool, POD, "node-a", &enforced(0)).await?;
        record_enforcement(&db.pool, POD, "node-a", &enforced(0)).await?;
        record_enforcement(
            &db.pool,
            POD,
            "node-a",
            &Enforcement::FailedClosed {
                detail: FailureCode::SelfCheckFailed,
            },
        )
        .await?;
        record_enforcement(&db.pool, POD, "node-a", &Enforcement::Disconnected).await?;
        let recorded = events(&db).await?;
        anyhow::ensure!(
            recorded
                == [
                    (
                        "platform".to_owned(),
                        "enforcing".to_owned(),
                        serde_json::json!({"policy": "open", "revision": 0}),
                    ),
                    (
                        "platform".to_owned(),
                        "failed_closed".to_owned(),
                        serde_json::json!({"failure_code": "self_check_failed"}),
                    ),
                ],
            "{recorded:?}"
        );
        let state: String =
            sqlx::query_scalar("SELECT state FROM sandbox_egress_enforcement WHERE pod_uid = $1")
                .bind(POD)
                .fetch_one(&db.pool)
                .await?;
        anyhow::ensure!(state == "disconnected", "the row is stored as reported");
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires checked-in disposable TEST_DATABASE_URL"]
async fn db_switching_digest_at_same_revision_records_one_event_and_skips_repeat()
-> anyhow::Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        environment(&db).await?;
        bind(&db, POD).await?;
        sqlx::query("SELECT codewire_ensure_sandbox_audit_partitions(now())")
            .execute(&db.pool)
            .await?;
        let policy_a = Enforcement::Enforced {
            revision: 0,
            digest: DIGEST,
        };
        let policy_b = Enforcement::Enforced {
            revision: 0,
            digest: OTHER_DIGEST,
        };
        record_enforcement(&db.pool, POD, "node-a", &policy_a).await?;
        record_enforcement(&db.pool, POD, "node-a", &policy_b).await?;
        record_enforcement(&db.pool, POD, "node-a", &policy_b).await?;
        let recorded = events(&db).await?;
        anyhow::ensure!(
            recorded.len() == 2
                && recorded.iter().all(|(actor, action, detail)| {
                    actor == "platform"
                        && action == "enforcing"
                        && *detail == serde_json::json!({"policy": "open", "revision": 0})
                }),
            "{recorded:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}
