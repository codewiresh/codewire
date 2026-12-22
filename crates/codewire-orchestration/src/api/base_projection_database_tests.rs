//! API-layer database proofs for environment projections (`ENV_SELECT_COLS` /
//! `scan_environment`), wake dial targets, and secret-project storage deletion.
//!
//! Kept in `api/` so worker/base database tests never depend upward on
//! `crate::api::*`.

use std::sync::Arc;

use anyhow::{Result, ensure};
use codewire_protected_store::secret_envelope::TestKekProvider;
use codewire_server_core::org_deletion::run_organization_tenant_secret_mutation;
use serde_json::to_value;
use sqlx::PgPool;
use uuid::Uuid;

use crate::api::environment_daemon::setup_admits_sessions;
use crate::api::environment_wakes::dial_target;
use crate::api::environments::{ENV_SELECT_COLS, ENV_SELECT_JOINS, Environment, scan_environment};
use crate::api::secret_projects::delete_secret_project_storage;
use crate::environment_mesh::{Attachment, AttachmentReport, insert_attachment, report_attachment};
use crate::lifecycle::{RestartCause, Service};
use crate::test_database_support::TestDatabase;
use crate::worker::secrets::SecretStore;

const CREATOR: &str = "api-proj-creator";
const ORGANIZATION: &str = "api-proj-organization";
const PRESET: &str = "api-proj-preset";
const ENVIRONMENT: &str = "7c41a9e2-5b3d-4f08-9a6e-2d8b1c4f6e94";
const HOST_ENVIRONMENT: &str = "7c41a9e2-5b3d-4f08-9a6e-2d8b1c4f6e95";
const NETWORK: &str = "api-proj-mesh-net";
const POD: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb59";

async fn seed_sandbox(db: &TestDatabase) -> Result<()> {
    db.user(CREATOR).await?;
    db.organization(ORGANIZATION).await?;
    let project = to_value(codewire_project::ProjectSpec::default())?;
    sqlx::query(
        "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
         VALUES ($1,$2,'API projection','api-proj',$3)",
    )
    .bind(PRESET)
    .bind(ORGANIZATION)
    .bind(&project)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO environments(id,org_id,created_by,type,preset_id,state,desired_state,project_spec) \
         VALUES ($1,$2,$3,'sandbox',$4,'running','started',$5)",
    )
    .bind(ENVIRONMENT)
    .bind(ORGANIZATION)
    .bind(CREATOR)
    .bind(PRESET)
    .bind(&project)
    .execute(&db.pool)
    .await?;
    Ok(())
}

async fn read_env(pool: &PgPool, env_id: &str) -> Result<Environment> {
    let row = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT {ENV_SELECT_COLS} FROM environments e {ENV_SELECT_JOINS} WHERE e.id = $1"
    )))
    .bind(env_id)
    .fetch_one(pool)
    .await?;
    Ok(scan_environment(&row)?)
}

/// Where a wake connects comes from the environment's row alone (#5529):
/// its daemon's Service in the namespace the row names, only while it is
/// running and marked.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_a_wakes_target_comes_from_the_row_alone() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed_sandbox(&db).await?;
        let pool = &db.pool;
        sqlx::query(
            "INSERT INTO sandbox_environment_backend(environment_id, namespace) \
             VALUES ($1, 'wake-ns')",
        )
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;
        ensure!(dial_target(pool, ENVIRONMENT).await?.is_none());
        sqlx::query("UPDATE environments SET suspended_at = NOW() WHERE id = $1")
            .bind(ENVIRONMENT)
            .execute(pool)
            .await?;
        let target = dial_target(pool, ENVIRONMENT).await?;
        ensure!(
            target.as_deref()
                == Some(&*format!(
                    "{}.wake-ns.svc.cluster.local:7777",
                    crate::sandbox::template::workspace_daemon_service_name(ENVIRONMENT)
                )),
            "{target:?}"
        );
        // An id with no row, or a stopped Sandbox, has no target.
        ensure!(
            dial_target(pool, "0b5c9e7a-2f1d-4c3b-8a9e-6d5f4e3c2b1a")
                .await?
                .is_none()
        );
        sqlx::query("UPDATE environments SET state = 'stopped' WHERE id = $1")
            .bind(ENVIRONMENT)
            .execute(pool)
            .await?;
        ensure!(dial_target(pool, ENVIRONMENT).await?.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// A failed encrypted path delete must roll back atomically and retain the
/// `secret_projects` discovery row.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_failed_encrypted_delete_retains_project_discovery_row() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let pool = &db.pool;
        db.user(CREATOR).await?;
        db.organization(ORGANIZATION).await?;
        let project_id = format!("project_secret_teardown_{}", Uuid::new_v4().simple());
        sqlx::query(
            "INSERT INTO secret_projects (id, org_id, name) \
             VALUES ($1, $2, 'Teardown test project')",
        )
        .bind(&project_id)
        .bind(ORGANIZATION)
        .execute(pool)
        .await?;

        let path = format!("/projects/{ORGANIZATION}/{project_id}");
        let store = SecretStore::new_for_test(pool.clone(), Arc::new(TestKekProvider));
        store
            .set_secret_at_path(&path, "A_FIRST", "first-value")
            .await?;
        store
            .set_secret_at_path(&path, "Z_FAIL", "second-value")
            .await?;

        let suffix = Uuid::new_v4().simple().to_string();
        let function = format!("reject_tenant_secret_delete_{suffix}");
        let trigger = format!("reject_tenant_secret_delete_trigger_{suffix}");
        let trigger_sql = format!(
            r#"CREATE FUNCTION {function}() RETURNS trigger LANGUAGE plpgsql AS $$
               BEGIN
                 IF OLD.path = '{path}' AND OLD.key = 'Z_FAIL' THEN
                   RAISE EXCEPTION 'injected tenant secret deletion failure';
                 END IF;
                 RETURN OLD;
               END $$;
               CREATE TRIGGER {trigger} BEFORE DELETE ON tenant_secrets
               FOR EACH ROW EXECUTE FUNCTION {function}();"#
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(trigger_sql.as_str()))
            .execute(pool)
            .await?;

        let delete_res = run_organization_tenant_secret_mutation(pool, ORGANIZATION, async {
            delete_secret_project_storage(pool, &store, ORGANIZATION, &project_id).await
        })
        .await;
        ensure!(delete_res.is_err());
        let retained: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM secret_projects WHERE id = $1)")
                .bind(&project_id)
                .fetch_one(pool)
                .await?;
        ensure!(retained);
        let remaining = store.get_secrets_raw_at_path(&path).await?;
        ensure!(
            remaining.len() == 2,
            "a failed encrypted path delete must roll back atomically"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Verifies `ENV_SELECT_COLS` / `ENV_SELECT_JOINS` / `scan_environment` and
/// `setup_admits_sessions` surface restart notices, idle-stop fields, mesh
/// attachment state, and host `setup_complete`.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_api_environment_projection_reads_host_setup_restart_idle_and_mesh() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed_sandbox(&db).await?;
        let pool = &db.pool;
        let svc = Service::for_pool(pool.clone());

        // Idle stop setting and unplanned restart projection (#3384, #5997).
        ensure!(svc.set_idle_stop(ENVIRONMENT, 1800).await?);
        ensure!(
            svc.mark_restarted(ENVIRONMENT, RestartCause::ConfigurationChanged)
                .await?
        );
        let env = read_env(pool, ENVIRONMENT).await?;
        ensure!(env.idle_stop_seconds == 1800);
        ensure!(
            env.restarted_at
                .as_deref()
                .is_some_and(|at| codewire_orchestration_core::time_util::parse_rfc3339_utc(at).is_ok()),
            "{:?}",
            env.restarted_at
        );
        ensure!(env.restart_cause.as_deref() == Some("configuration_changed"));

        // Mesh attachment projection follows the current Pod UID.
        sqlx::query(
            "INSERT INTO sandbox_workspace_bindings \
             (pod_uid,environment_id,namespace,pod_name,claim_uid,sandbox_uid, \
              operation_generation,managed_credential_clients,credential_scope) \
             VALUES ($1,$2,'proj-ns','sandbox-proj','c0ffee00-e29b-41d4-a716-446655440000', \
             '5a4db0c5-e29b-41d4-a716-446655440000',1,'','pod')",
        )
        .bind(POD)
        .bind(ENVIRONMENT)
        .execute(pool)
        .await?;
        sqlx::query(
            "INSERT INTO sandbox_environment_backend \
             (environment_id,namespace,sandbox_claim_name,sandbox_claim_uid,pod_uid,bound_at) \
             VALUES ($1,'proj-ns','claim-proj','c0ffee00-e29b-41d4-a716-446655440000',$2,now())",
        )
        .bind(ENVIRONMENT)
        .bind(POD)
        .execute(pool)
        .await?;
        let mut tx = pool.begin().await?;
        insert_attachment(
            &mut tx,
            ENVIRONMENT,
            &Attachment {
                org_id: ORGANIZATION.into(),
                network_id: NETWORK.into(),
                node_name: "proj-1".into(),
            },
            CREATOR,
        )
        .await?;
        tx.commit().await?;
        let env = read_env(pool, ENVIRONMENT).await?;
        ensure!(env.network.as_deref() == Some(NETWORK));
        ensure!(env.network_state.as_deref() == Some("pending"));
        ensure!(report_attachment(pool, ENVIRONMENT, POD, AttachmentReport::Attached).await?);
        let env = read_env(pool, ENVIRONMENT).await?;
        ensure!(env.network_state.as_deref() == Some("attached"));

        // Host environments have no sandbox backend row and read setup_complete = true (#6397).
        let project = to_value(codewire_project::ProjectSpec::default())?;
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,type,runtime_backend,preset_id,state,desired_state,project_spec) \
             VALUES ($1,$2,$3,'sandbox','host',$4,'running','started',$5)",
        )
        .bind(HOST_ENVIRONMENT)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(PRESET)
        .bind(&project)
        .execute(pool)
        .await?;
        let host_env = read_env(pool, HOST_ENVIRONMENT).await?;
        let admitted = setup_admits_sessions(pool, HOST_ENVIRONMENT).await?;
        ensure!(host_env.setup_complete && admitted);
        Ok(())
    }
    .await;
    db.finish(result).await
}
