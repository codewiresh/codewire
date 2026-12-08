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

/// `commit_direct_create_tx3` folds empty no-op setup (`setup_phase = 2`,
/// `setup_complete = true`, TTL `shutdown_at`, logs, and mirrored journal
/// checkpoints) into TX3 when all invariants hold, and leaves setup untouched
/// (`setup_phase = 0`, `setup_complete = false`) when the environment has real
/// setup work or mismatched daemon defaults generation.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_commit_direct_create_tx3_fast_paths_noop_setup_and_defers_real_setup() -> Result<()> {
    use crate::sandbox::direct_pool::{direct_claim_name, store::WarmPoolSlotRow};
    use crate::worker::create::direct_warm::{DirectCreateTx3Input, commit_direct_create_tx3};
    use crate::worker::environment_auth::WorkspaceCredentialScope;
    use crate::worker::workspace_binding::{BindingRecord, write_binding};

    let db = TestDatabase::create().await?;
    let result = async {
        db.user(CREATOR).await?;
        db.organization(ORGANIZATION).await?;

        let seed_bound_direct = |env_id: String,
                                 pod_uid: String,
                                 pvc_uid: String,
                                 spec: codewire_project::ProjectSpec,
                                 ttl: Option<i32>| {
            let pool = db.pool.clone();
            async move {
                sqlx::query(
                    "INSERT INTO environments(id,org_id,created_by,type,state,desired_state,ttl_seconds,project_spec) \
                     VALUES ($1,$2,$3,'sandbox','pending','started',$4,$5)",
                )
                .bind(&env_id)
                .bind(ORGANIZATION)
                .bind(CREATOR)
                .bind(ttl)
                .bind(to_value(&spec)?)
                .execute(&pool)
                .await?;
                let authority = ActivityAuthority::claim_inline_creating(
                    &pool,
                    &env_id,
                    &format!("inline-create-active:{env_id}"),
                    1,
                    "dev-sandboxes",
                )
                .await?;
                let claim_name = direct_claim_name(&env_id);
                // Record TX1 backend anchors before TX2's `write_binding` inserts
                // `sandbox_workspace_bindings` and sets `pod_uid`/`bound_at`.
                sqlx::query(
                    "UPDATE sandbox_environment_backend \
                        SET sandbox_claim_name = $1, sandbox_claim_uid = $2, \
                            pod_name = 'cw-dpool-slot-1', pod_ip = '10.92.0.10', \
                            workspace_pvc_name = 'cw-dpool-slot-1-workspace', \
                            workspace_pvc_uid = $3 \
                      WHERE environment_id = $4",
                )
                .bind(&claim_name)
                .bind(&pod_uid)
                .bind(&pvc_uid)
                .bind(&env_id)
                .execute(&pool)
                .await?;
                let mut tx = pool.begin().await?;
                let record = BindingRecord {
                    environment_id: env_id.clone(),
                    organization_id: ORGANIZATION.to_owned(),
                    pod_uid: pod_uid.clone(),
                    namespace: "dev-sandboxes".to_owned(),
                    pod_name: "cw-dpool-slot-1".to_owned(),
                    claim_uid: pod_uid.clone(),
                    sandbox_uid: pod_uid.clone(),
                    workspace_pvc_uid: Some(pvc_uid.clone()),
                    operation_generation: 1,
                    projection_selection_sha256: None,
                    managed_credential_clients: codewire_access::ManagedCredentialClients::default(
                    )
                    .encode(),
                    credential_scope: WorkspaceCredentialScope::Pod,
                };
                write_binding(&mut tx, &record).await?;
                tx.commit().await?;
                let slot = WarmPoolSlotRow {
                    pod_name: "cw-dpool-slot-1".into(),
                    pod_uid,
                    namespace: "dev-sandboxes".into(),
                    pod_ip: "10.92.0.10".into(),
                    workspace_pvc_name: "cw-dpool-slot-1-workspace".into(),
                    workspace_pvc_uid: pvc_uid,
                    shape: "1000m-1024mi-20gi".into(),
                    runtime_profile: "standard".into(),
                    pool_name: "cw-dpool".into(),
                    pool_revision: "rev-1".into(),
                    state: "leased".into(),
                    daemon_parked_at: None,
                    leased_environment_id: Some(env_id),
                };
                Ok::<_, anyhow::Error>((authority, slot))
            }
        };

        // 1. Empty no-op setup with TTL completes inline in TX3.
        let noop_id = "11111111-1111-4111-8111-111111111111".to_owned();
        let noop_pod_uid = "aaaaaaaa-1111-4111-8111-111111111111".to_owned();
        let (auth_noop, slot_noop) = seed_bound_direct(
            noop_id.clone(),
            noop_pod_uid.clone(),
            "dddddddd-1111-4111-8111-111111111111".into(),
            codewire_project::ProjectSpec::default(),
            Some(1800),
        )
        .await?;
        let handover_noop = commit_direct_create_tx3(
            &auth_noop,
            DirectCreateTx3Input {
                slot: slot_noop,
                proven_pod_uid: noop_pod_uid,
                gateway_meta: None,
                daemon_ready: true,
                defaults_generation: Some(1),
                daemon_msg_meta: None,
                accepted: Some(std::time::Duration::from_millis(350)),
            },
        )
        .await?;
        ensure!(handover_noop.setup_completed());
        let (state, has_shutdown, setup_phase, setup_complete): (String, bool, i32, bool) =
            sqlx::query_as(
                "SELECT e.state, e.shutdown_at IS NOT NULL, b.setup_phase, b.setup_complete \
                   FROM environments e \
                   JOIN sandbox_environment_backend b ON b.environment_id = e.id \
                  WHERE e.id = $1",
            )
            .bind(&noop_id)
            .fetch_one(&db.pool)
            .await?;
        ensure!(state == "running" && has_shutdown && setup_phase == 2 && setup_complete);
        let complete_journal: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM environment_lifecycle_journal \
              WHERE environment_id = $1 AND checkpoint IN ('health_check','configure_environment','complete','shutdown_at')",
        )
        .bind(&noop_id)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            complete_journal == 6,
            "expected 6 setup+ttl journal checkpoints, got {complete_journal}"
        );

        // 2. Real setup (install_command) stays at setup_phase = 0, setup_complete = false.
        let real_id = "22222222-2222-4222-8222-222222222222".to_owned();
        let real_pod_uid = "bbbbbbbb-2222-4222-8222-222222222222".to_owned();
        let real_spec = codewire_project::ProjectSpec {
            install_command: "npm ci".into(),
            ..Default::default()
        };
        let (auth_real, slot_real) = seed_bound_direct(
            real_id.clone(),
            real_pod_uid.clone(),
            "dddddddd-2222-4222-8222-222222222222".into(),
            real_spec,
            Some(1800),
        )
        .await?;
        let handover_real = commit_direct_create_tx3(
            &auth_real,
            DirectCreateTx3Input {
                slot: slot_real,
                proven_pod_uid: real_pod_uid,
                gateway_meta: None,
                daemon_ready: true,
                defaults_generation: Some(1),
                daemon_msg_meta: None,
                accepted: Some(std::time::Duration::from_millis(350)),
            },
        )
        .await?;
        ensure!(!handover_real.setup_completed());
        let (state, setup_phase, setup_complete): (String, i32, bool) = sqlx::query_as(
            "SELECT e.state, b.setup_phase, b.setup_complete \
               FROM environments e \
               JOIN sandbox_environment_backend b ON b.environment_id = e.id \
              WHERE e.id = $1",
        )
        .bind(&real_id)
        .fetch_one(&db.pool)
        .await?;
        ensure!(state == "running" && setup_phase == 0 && !setup_complete);

        // 3. Mismatched defaults_generation refuses TX3 fast path even when setup is empty.
        let mismatch_id = "33333333-3333-4333-8333-333333333333".to_owned();
        let mm_pod_uid = "cccccccc-3333-4333-8333-333333333333".to_owned();
        let (auth_mm, slot_mm) = seed_bound_direct(
            mismatch_id.clone(),
            mm_pod_uid.clone(),
            "dddddddd-3333-4333-8333-333333333333".into(),
            codewire_project::ProjectSpec::default(),
            None,
        )
        .await?;
        let handover_mm = commit_direct_create_tx3(
            &auth_mm,
            DirectCreateTx3Input {
                slot: slot_mm,
                proven_pod_uid: mm_pod_uid,
                gateway_meta: None,
                daemon_ready: true,
                defaults_generation: Some(99),
                daemon_msg_meta: None,
                accepted: None,
            },
        )
        .await?;
        ensure!(!handover_mm.setup_completed());
        let (setup_phase, setup_complete): (i32, bool) = sqlx::query_as(
            "SELECT setup_phase, setup_complete FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(&mismatch_id)
        .fetch_one(&db.pool)
        .await?;
        ensure!(setup_phase == 0 && !setup_complete);

        Ok(())
    }
    .await;
    db.finish(result).await
}
