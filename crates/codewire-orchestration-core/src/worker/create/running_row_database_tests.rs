//! Disposable-PostgreSQL proof that the runtime a create remembers after its
//! own `mark_running` equals the row the next pass loads (#2238): any field
//! the environment query derives from the state, such as `never_ran`, must
//! follow it, or every create reconciles its runtime a second time.

use anyhow::{Result, ensure};
use serde_json::to_value;

use super::*;

use crate::test_database_support::TestDatabase;

const CREATOR: &str = "running-row-creator";
const ENVIRONMENT: &str = "6d2e9b41-3c7a-4f58-a0e1-8b4c5d7f9a26";
const ORGANIZATION: &str = "running-row-organization";
const PRESET: &str = "running-row-preset";

/// A first-attempt create, as `create_claim` leaves it.
async fn seed_creating(db: &TestDatabase) -> Result<()> {
    db.user(CREATOR).await?;
    db.organization(ORGANIZATION).await?;
    let project = to_value(codewire_project::ProjectSpec::default())?;
    sqlx::query(
        "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
         VALUES ($1,$2,'Running row','running-row',$3)",
    )
    .bind(PRESET)
    .bind(ORGANIZATION)
    .bind(&project)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO environments(id,org_id,created_by,type,preset_id,state,desired_state, \
         project_spec) \
         VALUES ($1,$2,$3,'sandbox',$4,'creating','started',$5)",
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

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_the_runtime_remembered_after_mark_running_equals_the_next_load() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        seed_creating(&db).await?;
        let pool = &db.pool;
        let backend = BackendRow::default();
        let probe = RuntimeProbe::default();
        let creating = load_environment(pool, ENVIRONMENT).await?;
        ensure!(creating.never_ran, "a first-attempt create has never run");
        let mut remembered = ReconciledRuntime::observe(&creating, &backend, &probe);

        // What `mark_running` commits, then records.
        let svc = Service::for_pool(pool.clone());
        svc.transition(ENVIRONMENT, "creating", "running").await?;
        svc.mark_started(ENVIRONMENT).await?;
        remembered.entered_running();

        let running = load_environment(pool, ENVIRONMENT).await?;
        ensure!(
            remembered == ReconciledRuntime::observe(&running, &backend, &probe),
            "the remembered runtime differs from the reloaded row: {:?} against {:?}",
            remembered.environment,
            running
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// `claim_inline_creating` atomically claims generation 1, transitions
/// `pending -> creating`, records the namespace, and emits all three initial
/// logs + journal row; a concurrent second claim is refused with AuthorityLost.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_claim_inline_creating_is_atomic_and_refuses_double_claim() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        db.user(CREATOR).await?;
        db.organization(ORGANIZATION).await?;
        let project = to_value(codewire_project::ProjectSpec::default())?;
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,type,state,desired_state,project_spec) \
             VALUES ($1,$2,$3,'sandbox','pending','started',$4)",
        )
        .bind(ENVIRONMENT)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(&project)
        .execute(&db.pool)
        .await?;

        let (first, second) = tokio::join!(
            ActivityAuthority::claim_inline_creating(
                &db.pool,
                ENVIRONMENT,
                "inline-create-active:a",
                1,
                "dev-sandboxes",
            ),
            ActivityAuthority::claim_inline_creating(
                &db.pool,
                ENVIRONMENT,
                "inline-create-active:b",
                1,
                "dev-sandboxes",
            ),
        );
        ensure!(
            first.is_ok() ^ second.is_ok(),
            "exactly one concurrent inline claim must win: first={first:?} second={second:?}"
        );
        let loser = first.err().or_else(|| second.err()).expect("one loser");
        ensure!(
            crate::worker::activity_authority::is_authority_lost(&loser),
            "double claim must fail with AuthorityLost: {loser:#}"
        );

        let (state, generation): (String, i64) = sqlx::query_as(
            "SELECT state, environment_operation_generation FROM environments WHERE id = $1",
        )
        .bind(ENVIRONMENT)
        .fetch_one(&db.pool)
        .await?;
        ensure!(state == "creating" && generation == 1);

        let namespace: String = sqlx::query_scalar(
            "SELECT namespace FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(ENVIRONMENT)
        .fetch_one(&db.pool)
        .await?;
        ensure!(namespace == "dev-sandboxes");

        let phases: Vec<String> = sqlx::query_scalar(
            "SELECT phase FROM environment_logs WHERE environment_id = $1 ORDER BY phase",
        )
        .bind(ENVIRONMENT)
        .fetch_all(&db.pool)
        .await?;
        ensure!(
            phases == vec!["create_claim", "ensure_namespace", "lifecycle_transition"],
            "unexpected phases: {phases:?}"
        );
        let journal_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM environment_lifecycle_journal \
              WHERE environment_id = $1 AND from_state = 'pending' AND to_state = 'creating'",
        )
        .bind(ENVIRONMENT)
        .fetch_one(&db.pool)
        .await?;
        ensure!(journal_count == 1);
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// `complete_no_op_setup_inline` commits phases 0..2, `setup_complete = true`,
/// TTL `shutdown_at`, and all expected phase logs in one fenced transaction,
/// returning `Ok(None)` when setup already completed or another owner holds the
/// lease.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_complete_no_op_setup_inline_commits_logs_and_refuses_repeat() -> Result<()> {
    use crate::worker::setup_lease::{SetupActivityIdentity, SetupPhaseAuthority};

    let db = TestDatabase::create().await?;
    let result = async {
        db.user(CREATOR).await?;
        db.organization(ORGANIZATION).await?;
        let project = to_value(codewire_project::ProjectSpec::default())?;
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,type,state,desired_state,project_spec) \
             VALUES ($1,$2,$3,'sandbox','pending','started',$4)",
        )
        .bind(ENVIRONMENT)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(&project)
        .execute(&db.pool)
        .await?;
        let authority = ActivityAuthority::claim_inline_creating(
            &db.pool,
            ENVIRONMENT,
            "inline-create-active:setup",
            1,
            "dev-sandboxes",
        )
        .await?;
        sqlx::query("UPDATE environments SET state = 'running' WHERE id = $1")
            .bind(ENVIRONMENT)
            .execute(&db.pool)
            .await?;

        let identity = SetupActivityIdentity::new(1, "inline-warm-setup".into(), 1)?;
        let phase_authority = SetupPhaseAuthority::new(authority, identity)?;
        let first = phase_authority
            .complete_no_op_setup_inline(Some(1800))
            .await?;
        ensure!(first.is_some(), "fresh phase-0 setup must complete inline");

        let (setup_phase, setup_complete): (i32, bool) = sqlx::query_as(
            "SELECT setup_phase, setup_complete FROM sandbox_environment_backend \
              WHERE environment_id = $1",
        )
        .bind(ENVIRONMENT)
        .fetch_one(&db.pool)
        .await?;
        ensure!(setup_phase == 2 && setup_complete);

        let has_shutdown: bool = sqlx::query_scalar(
            "SELECT shutdown_at IS NOT NULL FROM environments WHERE id = $1",
        )
        .bind(ENVIRONMENT)
        .fetch_one(&db.pool)
        .await?;
        ensure!(has_shutdown);

        let completed_phases: Vec<String> = sqlx::query_scalar(
            "SELECT phase || ':' || status FROM environment_logs \
              WHERE environment_id = $1 AND phase IN ('health_check','configure_environment','complete','lifecycle_checkpoint') \
              ORDER BY phase, status",
        )
        .bind(ENVIRONMENT)
        .fetch_all(&db.pool)
        .await?;
        ensure!(
            completed_phases
                == vec![
                    "complete:completed",
                    "configure_environment:completed",
                    "configure_environment:started",
                    "health_check:completed",
                    "health_check:started",
                    "lifecycle_checkpoint:completed",
                ],
            "unexpected setup logs: {completed_phases:?}"
        );

        // Repeat call observes setup_complete = true and returns Ok(None).
        let repeat = phase_authority.complete_no_op_setup_inline(None).await?;
        ensure!(repeat.is_none());
        Ok(())
    }
    .await;
    db.finish(result).await
}
