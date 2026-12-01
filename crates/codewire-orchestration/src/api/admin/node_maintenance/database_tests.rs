use std::sync::{Arc, Mutex};

use anyhow::{Result, ensure};
use serde_json::to_value;
use sqlx::PgPool;

use super::*;
use crate::test_database_support::TestDatabase;

const TEST_USER: &str = "maint-test-user";
const TEST_ORG: &str = "maint-test-org";
const TEST_PRESET: &str = "maint-test-preset";

async fn seed_standard_sandboxes(db: &TestDatabase, env_ids: &[&str]) -> Result<()> {
    db.user(TEST_USER).await?;
    sqlx::query(
        "UPDATE users SET email = 'owner@example.test', email_verified = true WHERE id = $1",
    )
    .bind(TEST_USER)
    .execute(&db.pool)
    .await?;
    db.organization(TEST_ORG).await?;
    let project = to_value(codewire_project::ProjectSpec::default())?;
    sqlx::query(
        "INSERT INTO environment_presets(id, org_id, name, slug, project_spec) \
         VALUES ($1, $2, 'Maintenance test', 'maint-test', $3)",
    )
    .bind(TEST_PRESET)
    .bind(TEST_ORG)
    .bind(&project)
    .execute(&db.pool)
    .await?;
    for id in env_ids {
        sqlx::query(
            "INSERT INTO environments \
             (id, org_id, created_by, name, type, preset_id, state, desired_state, runtime_profile, project_spec) \
             VALUES ($1, $2, $3, $4, 'sandbox', $5, 'running', 'started', 'standard', $6)",
        )
        .bind(id)
        .bind(TEST_ORG)
        .bind(TEST_USER)
        .bind(id)
        .bind(TEST_PRESET)
        .bind(&project)
        .execute(&db.pool)
        .await?;
    }
    Ok(())
}

async fn mark_env_hibernated(pool: &PgPool, env_id: &str) -> Result<()> {
    sqlx::query(
        "UPDATE environments \
            SET state = 'stopped', \
                desired_state = 'stopped', \
                hibernated_at = NOW(), \
                hibernate_reason = 'maintenance', \
                hibernate_record = '{}'::jsonb \
          WHERE id = $1",
    )
    .bind(env_id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn mark_env_plain_stopped(pool: &PgPool, env_id: &str) -> Result<()> {
    sqlx::query(
        "UPDATE environments \
            SET state = 'stopped', \
                desired_state = 'stopped', \
                hibernated_at = NULL, \
                hibernate_reason = NULL, \
                hibernate_record = NULL \
          WHERE id = $1",
    )
    .bind(env_id)
    .execute(pool)
    .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_prepare_and_status_serialize_hibernations_one_at_a_time() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let env_ids = [
            "00000000-0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-000000000002",
            "00000000-0000-0000-0000-000000000003",
            "00000000-0000-0000-0000-000000000004",
        ];
        seed_standard_sandboxes(&db, &env_ids).await?;

        let triggered = Arc::new(Mutex::new(Vec::<String>::new()));
        let make_trigger = |log: Arc<Mutex<Vec<String>>>| {
            move |env_id: String| {
                let log = Arc::clone(&log);
                async move {
                    log.lock().unwrap().push(env_id);
                    Ok(())
                }
            }
        };

        let initial_pods = NodePodSnapshot {
            claimed_env_ids: env_ids.iter().map(|s| (*s).to_owned()).collect(),
            total_node_pods: 4,
            warm_pool_pods: 0,
        };
        let view = prepare_node_maintenance_with(
            &db.pool,
            TEST_USER,
            "runtime-worker-1",
            5,
            &initial_pods,
            make_trigger(Arc::clone(&triggered)),
        )
        .await?;

        ensure!(view.state == MaintenanceRunState::Preparing);
        ensure!(triggered.lock().unwrap().as_slice() == [env_ids[0]]);
        let phases: Vec<MaintenanceSandboxPhase> = view.sandboxes.iter().map(|s| s.phase).collect();
        ensure!(
            phases
                == [
                    MaintenanceSandboxPhase::Hibernating,
                    MaintenanceSandboxPhase::Pending,
                    MaintenanceSandboxPhase::Pending,
                    MaintenanceSandboxPhase::Pending,
                ],
            "unexpected initial phases: {phases:?}"
        );

        // Pre-maintenance starting emails are queued for all 4 owners up front.
        let queued_emails: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM node_maintenance_emails WHERE run_id = $1 AND kind = 'starting'",
        )
        .bind(view.run_id)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            queued_emails == 4,
            "expected 4 starting emails, got {queued_emails}"
        );

        // Polling while env 1 is still stopping must NOT start env 2.
        let run = load_run_row(&db.pool, view.run_id).await?;
        let still_busy = get_node_maintenance_status_with(
            &db.pool,
            run,
            &initial_pods,
            make_trigger(Arc::clone(&triggered)),
        )
        .await?;
        ensure!(still_busy.state == MaintenanceRunState::Preparing);
        ensure!(triggered.lock().unwrap().as_slice() == [env_ids[0]]);

        // Advance each sandbox one by one as the previous finishes hibernating.
        for idx in 0..env_ids.len() {
            mark_env_hibernated(&db.pool, env_ids[idx]).await?;
            let remaining = i64::try_from(env_ids.len() - idx - 1)?;
            let pods = NodePodSnapshot {
                claimed_env_ids: env_ids[idx + 1..].iter().map(|s| (*s).to_owned()).collect(),
                total_node_pods: remaining,
                warm_pool_pods: 0,
            };
            let run = load_run_row(&db.pool, view.run_id).await?;
            let next = get_node_maintenance_status_with(
                &db.pool,
                run,
                &pods,
                make_trigger(Arc::clone(&triggered)),
            )
            .await?;

            if idx + 1 < env_ids.len() {
                ensure!(next.state == MaintenanceRunState::Preparing);
                ensure!(
                    triggered.lock().unwrap().as_slice() == &env_ids[..=idx + 1],
                    "expected serial triggers up to {}, got {:?}",
                    idx + 1,
                    *triggered.lock().unwrap()
                );
                let in_flight = next
                    .sandboxes
                    .iter()
                    .filter(|s| s.phase == MaintenanceSandboxPhase::Hibernating)
                    .count();
                ensure!(
                    in_flight == 1,
                    "expected exactly 1 in-flight, got {in_flight}"
                );
            } else {
                ensure!(next.state == MaintenanceRunState::Ready);
                ensure!(
                    next.sandboxes
                        .iter()
                        .all(|s| s.phase == MaintenanceSandboxPhase::Hibernated)
                );
                let db_state: String =
                    sqlx::query_scalar("SELECT state FROM node_maintenance_runs WHERE id = $1")
                        .bind(view.run_id)
                        .fetch_one(&db.pool)
                        .await?;
                ensure!(
                    db_state == "ready",
                    "expected persisted ready, got {db_state}"
                );
            }
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_status_fails_closed_when_hibernations_fall_back_to_plain_stop() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let env_ids = [
            "00000000-0000-0000-0000-000000000011",
            "00000000-0000-0000-0000-000000000012",
            "00000000-0000-0000-0000-000000000013",
            "00000000-0000-0000-0000-000000000014",
        ];
        seed_standard_sandboxes(&db, &env_ids).await?;

        let triggered = Arc::new(Mutex::new(Vec::<String>::new()));
        let make_trigger = |log: Arc<Mutex<Vec<String>>>| {
            move |env_id: String| {
                let log = Arc::clone(&log);
                async move {
                    log.lock().unwrap().push(env_id);
                    Ok(())
                }
            }
        };

        let initial_pods = NodePodSnapshot {
            claimed_env_ids: env_ids.iter().map(|s| (*s).to_owned()).collect(),
            total_node_pods: 4,
            warm_pool_pods: 0,
        };
        let view = prepare_node_maintenance_with(
            &db.pool,
            TEST_USER,
            "runtime-worker-1",
            5,
            &initial_pods,
            make_trigger(Arc::clone(&triggered)),
        )
        .await?;

        for idx in 0..env_ids.len() {
            mark_env_plain_stopped(&db.pool, env_ids[idx]).await?;
            let remaining = i64::try_from(env_ids.len() - idx - 1)?;
            let pods = NodePodSnapshot {
                claimed_env_ids: env_ids[idx + 1..].iter().map(|s| (*s).to_owned()).collect(),
                total_node_pods: remaining,
                warm_pool_pods: 0,
            };
            let run = load_run_row(&db.pool, view.run_id).await?;
            let next = get_node_maintenance_status_with(
                &db.pool,
                run,
                &pods,
                make_trigger(Arc::clone(&triggered)),
            )
            .await?;

            if idx + 1 < env_ids.len() {
                ensure!(next.state == MaintenanceRunState::Preparing);
            } else {
                ensure!(
                    next.state == MaintenanceRunState::Failed,
                    "expected Failed when all 4 plain-stopped, got {:?}",
                    next.state
                );
                ensure!(
                    next.sandboxes
                        .iter()
                        .all(|s| s.phase == MaintenanceSandboxPhase::Failed)
                );
                let db_state: String =
                    sqlx::query_scalar("SELECT state FROM node_maintenance_runs WHERE id = $1")
                        .bind(view.run_id)
                        .fetch_one(&db.pool)
                        .await?;
                ensure!(
                    db_state != "ready",
                    "DB state must never transition to ready when failed > 0"
                );
            }
        }
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_partial_failure_fails_closed_and_complete_resumes_only_hibernated() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        let env_ids = [
            "00000000-0000-0000-0000-000000000021",
            "00000000-0000-0000-0000-000000000022",
        ];
        seed_standard_sandboxes(&db, &env_ids).await?;

        let pods_initial = NodePodSnapshot {
            claimed_env_ids: env_ids.iter().map(|s| (*s).to_owned()).collect(),
            total_node_pods: 2,
            warm_pool_pods: 0,
        };
        let view = prepare_node_maintenance_with(
            &db.pool,
            TEST_USER,
            "runtime-worker-1",
            5,
            &pods_initial,
            |_env_id| async { Ok(()) },
        )
        .await?;

        // First sandbox falls back to plain stop; second hibernates cleanly.
        mark_env_plain_stopped(&db.pool, env_ids[0]).await?;
        let run = load_run_row(&db.pool, view.run_id).await?;
        let mid = get_node_maintenance_status_with(
            &db.pool,
            run,
            &NodePodSnapshot {
                claimed_env_ids: vec![env_ids[1].to_owned()],
                total_node_pods: 1,
                warm_pool_pods: 0,
            },
            |_env_id| async { Ok(()) },
        )
        .await?;
        ensure!(mid.state == MaintenanceRunState::Preparing);

        mark_env_hibernated(&db.pool, env_ids[1]).await?;
        let run = load_run_row(&db.pool, view.run_id).await?;
        let done = get_node_maintenance_status_with(
            &db.pool,
            run,
            &NodePodSnapshot::default(),
            |_env_id| async { Ok(()) },
        )
        .await?;
        ensure!(done.state == MaintenanceRunState::Failed);

        // If an operator explicitly accepts the failure and reboots, CompleteNodeMaintenance
        // still auto-resumes the one Sandbox that hibernated cleanly and skips the failed one.
        let resumed = Arc::new(Mutex::new(Vec::<String>::new()));
        let resumed_clone = Arc::clone(&resumed);
        let run = load_run_row(&db.pool, view.run_id).await?;
        let after_complete = complete_node_maintenance_with(
            &db.pool,
            run,
            &NodePodSnapshot::default(),
            move |env_id| {
                let resumed = Arc::clone(&resumed_clone);
                async move {
                    resumed.lock().unwrap().push(env_id);
                    Ok(())
                }
            },
        )
        .await?;
        ensure!(after_complete.state == MaintenanceRunState::Resuming);
        ensure!(resumed.lock().unwrap().as_slice() == [env_ids[1]]);
        Ok(())
    }
    .await;
    db.finish(result).await
}
