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
                    node_name: String::new(),
                    workspace_pvc_name: "cw-dpool-slot-1-workspace".into(),
                    workspace_pvc_uid: pvc_uid,
                    storage_layout: "filesystem".into(),
                    shape: "1000m-1024mi-20gi".into(),
                    runtime_profile: "standard".into(),
                    pool_name: "cw-dpool".into(),
                    pool_revision: "rev-1".into(),
                    rollout_family: String::new(),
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
                org_mutation_lease_id: None,
                created_audit_event: None,
            },
        )
        .await?
        .handover;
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
                org_mutation_lease_id: None,
                created_audit_event: None,
            },
        )
        .await?
        .handover;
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
                org_mutation_lease_id: None,
                created_audit_event: None,
            },
        )
        .await?
        .handover;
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

/// Atomic plain direct-warm `insert_environment` + `claim_inline_creating` +
/// `lease_ready_slot_in_tx` in ONE Postgres transaction:
/// 1. Leases a ready parked slot and commits `creating`/generation 1, claim,
///    backend anchors, logs, and journal atomically.
/// 2. Falls back cleanly (`NotLeased`) when no ready slot exists, committing
///    `pending`/generation 0 with zero claim/backend/log/journal rows.
/// 3. Under concurrent contention for 1 slot, `FOR UPDATE SKIP LOCKED` gives
///    the slot to exactly one create and leaves the other cleanly `pending`.
/// 4. Rolling back the transaction returns the slot to `ready` with no leaked
///    `leased_environment_id`.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_atomic_insert_claim_and_lease_direct_slot_and_fallback_when_empty() -> Result<()> {
    use crate::sandbox::direct_pool::store::{
        NewWarmPoolSlot, insert_warming_slot, promote_slot_ready, record_daemon_parked,
    };
    use crate::worker::create::direct_warm::{
        DirectWarmInsertLease, DirectWarmPoolTarget, claim_and_lease_direct_slot_for_target_in_tx,
    };
    use crate::worker::env_data::{EnvironmentRow, PlainInlineEnvironmentInput};
    use crate::worker::workspace_binding::pod_scope_capture;

    let db = TestDatabase::create().await?;
    let result = async {
        db.user(CREATOR).await?;
        db.organization(ORGANIZATION).await?;

        let target = DirectWarmPoolTarget {
            shape: "1000m-1024mi-20gi".into(),
            runtime_profile: "standard".into(),
            pool_name: "cw-dpool-test".into(),
            pool_revision: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            rollout_family: String::new(),
            previous_rollout_family: String::new(),
        };

        let make_row = |env_id: &str| {
            let row = EnvironmentRow::from_plain_inline_create(PlainInlineEnvironmentInput {
                id: env_id.into(),
                org_id: ORGANIZATION.into(),
                created_by: CREATOR.into(),
                preset_id: None,
                env_type: "sandbox".into(),
                state: "pending".into(),
                desired_state: "started".into(),
                cpu_millicores: 1000,
                memory_mb: 1024,
                disk_gb: 20,
                isolation_tier: "standard".into(),
                dedicated_cpu: false,
                systemd_workspace: true,
                runtime_profile: "standard".into(),
                storage_layout: Default::default(),
                systemd_environments_enabled: true,
                nested_kvm_enabled: false,
                ttl_seconds: Some(1800),
                project_spec: codewire_project::ProjectSpec::default(),
            })
            .expect("plain inline row");
            let intent =
                environment_rendering_intent("ghcr.io/codewire/base:v1", "base", &row, 1)?;
            let bootstrap = pod_scope_capture(&row).expect("pod scope capture");
            Ok::<_, anyhow::Error>((row, intent, bootstrap))
        };

        let seed_ready_slot = |pod_uid: &str, pod_name: &str, pod_ip: &str, pvc_uid: &str| {
            let pool = db.pool.clone();
            let target = target.clone();
            let pod_uid = pod_uid.to_owned();
            let pod_name = pod_name.to_owned();
            let pod_ip = pod_ip.to_owned();
            let pvc_uid = pvc_uid.to_owned();
            async move {
                insert_warming_slot(
                    &pool,
                    &NewWarmPoolSlot {
                        pod_uid: &pod_uid,
                        namespace: "dev-sandboxes",
                        pod_name: &pod_name,
                        pod_ip: &pod_ip,
                        node_name: "",
                        pool_name: &target.pool_name,
                        pool_revision: &target.pool_revision,
                        rollout_family: &target.rollout_family,
                        shape: &target.shape,
                        runtime_profile: &target.runtime_profile,
                        workspace_pvc_name: &format!("{pod_name}-workspace"),
                        workspace_pvc_uid: &pvc_uid,
                        storage_layout: "filesystem",
                    },
                )
                .await?;
                promote_slot_ready(&pool, &pod_uid, &pod_ip, "").await?;
                record_daemon_parked(&pool, &pod_uid).await?;
                Ok::<_, anyhow::Error>(())
            }
        };

        // 1. Empty pool -> NotLeased, row commits pending/gen 0 with zero extra rows.
        let env_empty = "44444444-4444-4444-8444-444444444444";
        let (row_empty, intent_empty, boot_empty) = make_row(env_empty)?;
        let mut tx = db.pool.begin().await?;
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,type,state,desired_state,project_spec) \
             VALUES ($1,$2,$3,'sandbox','pending','started',$4)",
        )
        .bind(env_empty)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(to_value(&row_empty.project_spec)?)
        .execute(&mut *tx)
        .await?;
        let lease_empty = claim_and_lease_direct_slot_for_target_in_tx(
            &mut tx,
            &db.pool,
            &row_empty,
            intent_empty,
            boot_empty,
            &target,
        )
        .await?;
        ensure!(matches!(lease_empty, DirectWarmInsertLease::NotLeased));
        tx.commit().await?;

        let (state, generation): (String, i64) = sqlx::query_as(
            "SELECT state, environment_operation_generation FROM environments WHERE id = $1",
        )
        .bind(env_empty)
        .fetch_one(&db.pool)
        .await?;
        ensure!(state == "pending" && generation == 0);
        let claim_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM environment_operation_generation_claims WHERE environment_id = $1",
        )
        .bind(env_empty)
        .fetch_one(&db.pool)
        .await?;
        let backend_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(env_empty)
        .fetch_one(&db.pool)
        .await?;
        let log_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM environment_logs WHERE environment_id = $1",
        )
        .bind(env_empty)
        .fetch_one(&db.pool)
        .await?;
        ensure!(claim_count == 0 && backend_count == 0 && log_count == 0);

        // 2. Seed 1 ready slot, verify rollback leaves slot ready and unleased.
        let slot_uid = "eeee1111-1111-4111-8111-111111111111";
        seed_ready_slot(
            slot_uid,
            "cw-dpool-atomic-1",
            "10.92.0.51",
            "ffff1111-1111-4111-8111-111111111111",
        )
        .await?;
        let env_rb = "55555555-5555-4555-8555-555555555555";
        let (row_rb, intent_rb, boot_rb) = make_row(env_rb)?;
        let mut tx_rb = db.pool.begin().await?;
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,type,state,desired_state,project_spec) \
             VALUES ($1,$2,$3,'sandbox','pending','started',$4)",
        )
        .bind(env_rb)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(to_value(&row_rb.project_spec)?)
        .execute(&mut *tx_rb)
        .await?;
        let leased_rb = claim_and_lease_direct_slot_for_target_in_tx(
            &mut tx_rb, &db.pool, &row_rb, intent_rb, boot_rb, &target,
        )
        .await?;
        ensure!(matches!(leased_rb, DirectWarmInsertLease::Leased(_)));
        tx_rb.rollback().await?;
        let (slot_state, slot_env): (String, Option<String>) = sqlx::query_as(
            "SELECT state, leased_environment_id FROM warm_pool_slots WHERE pod_uid = $1",
        )
        .bind(slot_uid)
        .fetch_one(&db.pool)
        .await?;
        ensure!(slot_state == "ready" && slot_env.is_none());

        // 3. Concurrent contention for the single ready slot: one leases atomically,
        //    the other returns NotLeased and commits pending/gen 0 cleanly.
        let env_a = "66666666-6666-4666-8666-666666666666";
        let env_b = "77777777-7777-4777-8777-777777777777";
        let (row_a, intent_a, boot_a) = make_row(env_a)?;
        let (row_b, intent_b, boot_b) = make_row(env_b)?;

        let mut tx_a = db.pool.begin().await?;
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,type,state,desired_state,project_spec,storage_layout) \
             VALUES ($1,$2,$3,'sandbox','pending','started',$4,'block')",
        )
        .bind(env_a)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(to_value(&row_a.project_spec)?)
        .execute(&mut *tx_a)
        .await?;
        let leased_a = claim_and_lease_direct_slot_for_target_in_tx(
            &mut tx_a, &db.pool, &row_a, intent_a, boot_a, &target,
        )
        .await?;
        let DirectWarmInsertLease::Leased(preleased_a) = leased_a else {
            anyhow::bail!("expected tx_a to lease the ready filesystem slot");
        };
        ensure!(
            preleased_a.row.storage_layout
                == codewire_orchestration_core::sandbox::template::StandardStorageLayout::Filesystem
                && preleased_a.intent.standard_storage_layout
                    == codewire_orchestration_core::sandbox::template::StandardStorageLayout::Filesystem,
            "leasing a filesystem slot must propagate filesystem layout to in-memory row and intent"
        );
        let db_layout_a: String =
            sqlx::query_scalar("SELECT storage_layout FROM environments WHERE id = $1")
                .bind(env_a)
                .fetch_one(&mut *tx_a)
                .await?;
        ensure!(
            db_layout_a == "filesystem",
            "leasing a filesystem slot must atomically overwrite environments.storage_layout from 'block' to 'filesystem'"
        );

        // While tx_a still holds the FOR UPDATE SKIP LOCKED row lock, tx_b runs.
        let mut tx_b = db.pool.begin().await?;
        sqlx::query(
            "INSERT INTO environments(id,org_id,created_by,type,state,desired_state,project_spec) \
             VALUES ($1,$2,$3,'sandbox','pending','started',$4)",
        )
        .bind(env_b)
        .bind(ORGANIZATION)
        .bind(CREATOR)
        .bind(to_value(&row_b.project_spec)?)
        .execute(&mut *tx_b)
        .await?;
        let leased_b = claim_and_lease_direct_slot_for_target_in_tx(
            &mut tx_b, &db.pool, &row_b, intent_b, boot_b, &target,
        )
        .await?;
        ensure!(matches!(leased_b, DirectWarmInsertLease::NotLeased));
        tx_a.commit().await?;
        tx_b.commit().await?;

        // Verify winner (env_a) committed creating/gen 1, claim, backend, 5 logs, 1 journal.
        let (state_a, gen_a): (String, i64) = sqlx::query_as(
            "SELECT state, environment_operation_generation FROM environments WHERE id = $1",
        )
        .bind(env_a)
        .fetch_one(&db.pool)
        .await?;
        ensure!(state_a == "creating" && gen_a == 1);
        let (b_ns, b_pod, b_ip): (String, Option<String>, Option<String>) = sqlx::query_as(
            "SELECT namespace, pod_name, pod_ip FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(env_a)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            b_ns == "dev-sandboxes"
                && b_pod.as_deref() == Some("cw-dpool-atomic-1")
                && b_ip.as_deref() == Some("10.92.0.51")
        );
        let logs_a: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM environment_logs WHERE environment_id = $1",
        )
        .bind(env_a)
        .fetch_one(&db.pool)
        .await?;
        let journal_a: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM environment_lifecycle_journal \
              WHERE environment_id = $1 AND from_state = 'pending' AND to_state = 'creating'",
        )
        .bind(env_a)
        .fetch_one(&db.pool)
        .await?;
        ensure!(logs_a == 5 && journal_a == 1);

        // Verify loser (env_b) committed cleanly as pending/gen 0 for Temporal fallback.
        let (state_b, gen_b): (String, i64) = sqlx::query_as(
            "SELECT state, environment_operation_generation FROM environments WHERE id = $1",
        )
        .bind(env_b)
        .fetch_one(&db.pool)
        .await?;
        ensure!(state_b == "pending" && gen_b == 0);
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// `commit_direct_create_tx3` folds both `inline-create-done:*` claim update
/// and `organization_mutation_leases` release into TX3 ONLY when empty no-op
/// setup completes inline, leaving both active when real setup work remains.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_commit_direct_create_tx3_folds_inline_claim_and_org_lease_release() -> Result<()> {
    use codewire_server_core::org_deletion::{
        OrganizationMutationClass, acquire_organization_mutation_lease,
    };

    use crate::sandbox::direct_pool::{direct_claim_name, store::WarmPoolSlotRow};
    use crate::worker::create::direct_warm::{DirectCreateTx3Input, commit_direct_create_tx3};
    use crate::worker::environment_auth::WorkspaceCredentialScope;
    use crate::worker::workspace_binding::{BindingRecord, write_binding};

    let db = TestDatabase::create().await?;
    let result = async {
        db.user(CREATOR).await?;
        db.organization(ORGANIZATION).await?;
        crate::audit::store::ensure_partitions(&db.pool).await?;

        let seed = |env_id: &str, pod_uid: &str, pvc_uid: &str, spec: codewire_project::ProjectSpec| {
            let pool = db.pool.clone();
            let env_id = env_id.to_owned();
            let pod_uid = pod_uid.to_owned();
            let pvc_uid = pvc_uid.to_owned();
            async move {
                sqlx::query(
                    "INSERT INTO environments(id,org_id,created_by,type,state,desired_state,project_spec) \
                     VALUES ($1,$2,$3,'sandbox','pending','started',$4)",
                )
                .bind(&env_id)
                .bind(ORGANIZATION)
                .bind(CREATOR)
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
                sqlx::query(
                    "UPDATE sandbox_environment_backend \
                        SET sandbox_claim_name = $1, sandbox_claim_uid = $2, \
                            pod_name = 'cw-dpool-tx3-1', pod_ip = '10.92.0.70', \
                            workspace_pvc_name = 'cw-dpool-tx3-1-workspace', \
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
                write_binding(
                    &mut tx,
                    &BindingRecord {
                        environment_id: env_id.clone(),
                        organization_id: ORGANIZATION.to_owned(),
                        pod_uid: pod_uid.clone(),
                        namespace: "dev-sandboxes".to_owned(),
                        pod_name: "cw-dpool-tx3-1".to_owned(),
                        claim_uid: pod_uid.clone(),
                        sandbox_uid: pod_uid.clone(),
                        workspace_pvc_uid: Some(pvc_uid.clone()),
                        operation_generation: 1,
                        projection_selection_sha256: None,
                        managed_credential_clients:
                            codewire_access::ManagedCredentialClients::default().encode(),
                        credential_scope: WorkspaceCredentialScope::Pod,
                    },
                )
                .await?;
                tx.commit().await?;
                let slot = WarmPoolSlotRow {
                    pod_name: "cw-dpool-tx3-1".into(),
                    pod_uid,
                    namespace: "dev-sandboxes".into(),
                    pod_ip: "10.92.0.70".into(),
                    node_name: String::new(),
                    workspace_pvc_name: "cw-dpool-tx3-1-workspace".into(),
                    workspace_pvc_uid: pvc_uid,
                    storage_layout: "filesystem".into(),
                    shape: "1000m-1024mi-20gi".into(),
                    runtime_profile: "standard".into(),
                    pool_name: "cw-dpool".into(),
                    pool_revision: "rev-1".into(),
                    rollout_family: String::new(),
                    state: "leased".into(),
                    daemon_parked_at: None,
                    leased_environment_id: Some(env_id),
                };
                Ok::<_, anyhow::Error>((authority, slot))
            }
        };

        // 1. No-op setup folds BOTH inline-create-done and org mutation lease release into TX3.
        let env_noop = "88888888-8888-4888-8888-888888888888";
        let pod_noop = "aaaa8888-8888-4888-8888-888888888888";
        let (auth_noop, slot_noop) = seed(
            env_noop,
            pod_noop,
            "bbbb8888-8888-4888-8888-888888888888",
            codewire_project::ProjectSpec::default(),
        )
        .await?;
        let lease_noop = acquire_organization_mutation_lease(
            &db.pool,
            ORGANIZATION,
            OrganizationMutationClass::EnvironmentRuntimeDispatch,
        )
        .await?;
        let noop_audit = crate::audit::Event::once(
            ORGANIZATION,
            env_noop,
            crate::audit::Actor::ApiKey {
                id: "key-1".into(),
                name: "ci-runner".into(),
            },
            time::OffsetDateTime::now_utc(),
            crate::audit::What::Lifecycle(crate::audit::Lifecycle::Created {
                preset: None,
                from_snapshot: None,
                forked_from_environment: None,
            }),
        );
        let out_noop = commit_direct_create_tx3(
            &auth_noop,
            DirectCreateTx3Input {
                slot: slot_noop,
                proven_pod_uid: pod_noop.into(),
                gateway_meta: None,
                daemon_ready: true,
                defaults_generation: Some(1),
                daemon_msg_meta: None,
                accepted: None,
                org_mutation_lease_id: Some(lease_noop.id.clone()),
                created_audit_event: Some(noop_audit),
            },
        )
        .await?;
        ensure!(out_noop.handover.setup_completed());
        ensure!(out_noop.handover.inline_claim_marked_done());
        ensure!(out_noop.org_mutation_lease_released);
        ensure!(out_noop.created_audit_recorded);

        let audit_noop: (String, String, Option<String>) = sqlx::query_as(
            "SELECT action, actor_type, actor_label FROM sandbox_audit_events \
              WHERE environment_id = $1",
        )
        .bind(env_noop)
        .fetch_one(&db.pool)
        .await?;
        ensure!(audit_noop == ("created".into(), "api_key".into(), Some("ci-runner".into())));

        let claim_run: String = sqlx::query_scalar(
            "SELECT workflow_run_id FROM environment_operation_generation_claims \
              WHERE environment_id = $1 AND generation = 1",
        )
        .bind(env_noop)
        .fetch_one(&db.pool)
        .await?;
        ensure!(claim_run == format!("inline-create-done:{env_noop}"));
        let lease_state: String = sqlx::query_scalar(
            "SELECT state FROM organization_mutation_leases WHERE id = $1",
        )
        .bind(&lease_noop.id)
        .fetch_one(&db.pool)
        .await?;
        ensure!(lease_state == "released");

        // 2. Real setup MUST leave BOTH inline claim and org mutation lease active.
        let env_real = "99999999-9999-4999-8999-999999999999";
        let pod_real = "aaaa9999-9999-4999-8999-999999999999";
        let (auth_real, slot_real) = seed(
            env_real,
            pod_real,
            "bbbb9999-9999-4999-8999-999999999999",
            codewire_project::ProjectSpec {
                install_command: "npm ci".into(),
                ..Default::default()
            },
        )
        .await?;
        let lease_real = acquire_organization_mutation_lease(
            &db.pool,
            ORGANIZATION,
            OrganizationMutationClass::EnvironmentRuntimeDispatch,
        )
        .await?;
        let real_audit = crate::audit::Event::once(
            ORGANIZATION,
            env_real,
            crate::audit::Actor::ApiKey {
                id: "key-1".into(),
                name: "ci-runner".into(),
            },
            time::OffsetDateTime::now_utc(),
            crate::audit::What::Lifecycle(crate::audit::Lifecycle::Created {
                preset: None,
                from_snapshot: None,
                forked_from_environment: None,
            }),
        );
        let out_real = commit_direct_create_tx3(
            &auth_real,
            DirectCreateTx3Input {
                slot: slot_real,
                proven_pod_uid: pod_real.into(),
                gateway_meta: None,
                daemon_ready: true,
                defaults_generation: Some(1),
                daemon_msg_meta: None,
                accepted: None,
                org_mutation_lease_id: Some(lease_real.id.clone()),
                created_audit_event: Some(real_audit),
            },
        )
        .await?;
        ensure!(!out_real.handover.setup_completed());
        ensure!(out_real.handover.needs_durable_setup());
        ensure!(out_real.handover.inline_claim_marked_done());
        ensure!(!out_real.org_mutation_lease_released);
        ensure!(!out_real.created_audit_recorded);
        let audit_real_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sandbox_audit_events WHERE environment_id = $1",
        )
        .bind(env_real)
        .fetch_one(&db.pool)
        .await?;
        ensure!(audit_real_count == 0);

        let claim_run_real: String = sqlx::query_scalar(
            "SELECT workflow_run_id FROM environment_operation_generation_claims \
              WHERE environment_id = $1 AND generation = 1",
        )
        .bind(env_real)
        .fetch_one(&db.pool)
        .await?;
        ensure!(claim_run_real == format!("inline-create-done:{env_real}"));
        let lease_state_real: String = sqlx::query_scalar(
            "SELECT state FROM organization_mutation_leases WHERE id = $1",
        )
        .bind(&lease_real.id)
        .fetch_one(&db.pool)
        .await?;
        ensure!(lease_state_real == "active");

        // 3. Audit failure inside TX3 savepoint fails soft without aborting TX3.
        let env_soft = "77777777-7777-4777-8777-777777777777";
        let pod_soft = "aaaa7777-7777-4777-8777-777777777777";
        let (auth_soft, slot_soft) = seed(
            env_soft,
            pod_soft,
            "bbbb7777-7777-4777-8777-777777777777",
            codewire_project::ProjectSpec::default(),
        )
        .await?;
        let unpartitioned_time = codewire_orchestration_core::time_util::parse_rfc3339_utc("2099-01-15T00:00:00Z")
            .unwrap()
            ;
        let bad_audit = crate::audit::Event::once(
            ORGANIZATION,
            env_soft,
            crate::audit::Actor::ApiKey {
                id: "key-1".into(),
                name: "ci-runner".into(),
            },
            unpartitioned_time,
            crate::audit::What::Lifecycle(crate::audit::Lifecycle::Created {
                preset: None,
                from_snapshot: None,
                forked_from_environment: None,
            }),
        );
        let out_soft = commit_direct_create_tx3(
            &auth_soft,
            DirectCreateTx3Input {
                slot: slot_soft,
                proven_pod_uid: pod_soft.into(),
                gateway_meta: None,
                daemon_ready: true,
                defaults_generation: Some(1),
                daemon_msg_meta: None,
                accepted: None,
                org_mutation_lease_id: None,
                created_audit_event: Some(bad_audit),
            },
        )
        .await?;
        ensure!(out_soft.handover.setup_completed());
        ensure!(out_soft.handover.inline_claim_marked_done());
        ensure!(!out_soft.created_audit_recorded);
        let soft_state: String =
            sqlx::query_scalar("SELECT state FROM environments WHERE id = $1")
                .bind(env_soft)
                .fetch_one(&db.pool)
                .await?;
        ensure!(soft_state == "running");
        Ok(())
    }
    .await;
    db.finish(result).await
}

async fn seed_pending_metal_inline_env(
    db: &TestDatabase,
    env_id: &str,
) -> Result<ActivityAuthority> {
    const METAL_CREATOR: &str = "metal-inline-host-key-creator";
    const METAL_ORG: &str = "metal-inline-host-key-org";
    const METAL_PRESET: &str = "metal-inline-host-key-preset";
    db.user(METAL_CREATOR).await?;
    db.organization(METAL_ORG).await?;
    let project = to_value(codewire_project::ProjectSpec::default())?;
    sqlx::query(
        "INSERT INTO environment_presets(id,org_id,name,slug,project_spec) \
         VALUES ($1,$2,'Metal inline','metal-inline',$3) \
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(METAL_PRESET)
    .bind(METAL_ORG)
    .bind(&project)
    .execute(&db.pool)
    .await?;
    sqlx::query(
        "INSERT INTO environments \
         (id,org_id,created_by,preset_id,type,state,desired_state,runtime_profile,project_spec) \
         VALUES ($1,$2,$3,$4,'sandbox','pending','started',$5,$6)",
    )
    .bind(env_id)
    .bind(METAL_ORG)
    .bind(METAL_CREATOR)
    .bind(METAL_PRESET)
    .bind(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2)
    .bind(&project)
    .execute(&db.pool)
    .await?;
    ActivityAuthority::claim_inline_creating(
        &db.pool,
        env_id,
        &format!("inline-create-{env_id}"),
        1,
        crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
    )
    .await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_plain_metal_inline_bound_tx3_records_ssh_host_key_and_prunes_released_keys()
-> Result<()> {
    const ENV_PLAIN: &str = "550e8400-e29b-41d4-a716-446655440101";
    const POD_PLAIN: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb01";
    const POD_STALE: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb99";
    const HOST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    const OTHER_HOST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHoVDsBGpvXjHq1Mc3BJ6ANWjUtpnGxFp1yfCaeHRu3T";

    let db = TestDatabase::create().await?;
    let result = async {
        let authority = seed_pending_metal_inline_env(&db, ENV_PLAIN).await?;

        sqlx::query(
            "INSERT INTO sandbox_ssh_host_keys \
             (environment_id, operation_generation, pod_uid, public_key) \
             VALUES ($1, 1, $2, $3)",
        )
        .bind(ENV_PLAIN)
        .bind(POD_STALE)
        .bind(OTHER_HOST_KEY)
        .execute(&db.pool)
        .await?;

        let outcome = super::direct_warm::commit_single_pass_create_tx3(
            &authority,
            super::direct_warm::SinglePassCreateTx3Input {
                target: super::direct_warm::SinglePassCreateTarget {
                    namespace: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
                    claim_name: "cw-metal-plain".to_owned(),
                    claim_uid: POD_PLAIN.to_owned(),
                    pod_name: "cw-metal-plain".to_owned(),
                    pod_uid: POD_PLAIN.to_owned(),
                    pod_ip: "100.96.0.42".to_owned(),
                    node_name: Some("metal-test-node-0".to_owned()),
                },
                prefetched_env: None,
                proven_pod_uid: POD_PLAIN.to_owned(),
                create_claim_meta: None,
                gateway_meta: None,
                daemon_ready: true,
                defaults_generation: Some(1),
                daemon_msg_meta: None,
                accepted: Some(std::time::Duration::from_millis(25)),
                org_mutation_lease_id: None,
                created_audit_event: None,
                deferred_metal_binding: Some(super::direct_warm::DeferredMetalInlineBinding {
                    operation_generation: 1,
                    projection_selection_sha256: None,
                    managed_credential_clients: String::new(),
                    host_public_key_openssh: Some(HOST_KEY.to_owned()),
                    bind_duration_ms: 1,
                }),
                inline_host_key: None,
                require_interception_hosts: None,
            },
        )
        .await?;
        ensure!(outcome.handover.setup_completed());

        let rows: Vec<(String, i64, String)> = sqlx::query_as(
            "SELECT pod_uid, operation_generation, public_key \
               FROM sandbox_ssh_host_keys \
              WHERE environment_id = $1 \
              ORDER BY pod_uid",
        )
        .bind(ENV_PLAIN)
        .fetch_all(&db.pool)
        .await?;
        ensure!(
            rows == vec![(POD_PLAIN.to_owned(), 1, HOST_KEY.to_owned())],
            "expected only the new inline-bound host key, got {rows:?}"
        );

        let recorded =
            crate::workspace_binding::current_host_key_with_pod(&db.pool, ENV_PLAIN).await?;
        ensure!(
            recorded == Some((1, POD_PLAIN.to_owned(), HOST_KEY.to_owned())),
            "expected current_host_key_with_pod to return the recorded inline key, got {recorded:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_credentialed_metal_inline_bound_tx1_records_ssh_host_key_and_is_idempotent()
-> Result<()> {
    const ENV_CRED: &str = "550e8400-e29b-41d4-a716-446655440102";
    const POD_CRED: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb02";
    const HOST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    const OTHER_HOST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHoVDsBGpvXjHq1Mc3BJ6ANWjUtpnGxFp1yfCaeHRu3T";

    let db = TestDatabase::create().await?;
    let result = async {
        let authority = seed_pending_metal_inline_env(&db, ENV_CRED).await?;

        let (_row, _clients) = super::metal_inline::commit_credentialed_inline_tx1(
            &authority,
            ENV_CRED,
            "cw-metal-cred",
            POD_CRED,
            true,
            Some(HOST_KEY),
            std::time::Instant::now(),
        )
        .await?;

        let (pod_uid, generation, public_key): (String, i64, String) = sqlx::query_as(
            "SELECT pod_uid, operation_generation, public_key \
               FROM sandbox_ssh_host_keys \
              WHERE environment_id = $1",
        )
        .bind(ENV_CRED)
        .fetch_one(&db.pool)
        .await?;
        ensure!(pod_uid == POD_CRED);
        ensure!(generation == 1);
        ensure!(public_key == HOST_KEY);

        let interception: bool = sqlx::query_scalar(
            "SELECT interception FROM sandbox_workspace_bindings WHERE pod_uid = $1",
        )
        .bind(POD_CRED)
        .fetch_one(&db.pool)
        .await?;
        ensure!(interception);

        let (_row, _clients) = super::metal_inline::commit_credentialed_inline_tx1(
            &authority,
            ENV_CRED,
            "cw-metal-cred",
            POD_CRED,
            true,
            Some(OTHER_HOST_KEY),
            std::time::Instant::now(),
        )
        .await?;

        let stored_key: String =
            sqlx::query_scalar("SELECT public_key FROM sandbox_ssh_host_keys WHERE pod_uid = $1")
                .bind(POD_CRED)
                .fetch_one(&db.pool)
                .await?;
        ensure!(
            stored_key == HOST_KEY,
            "expected write-once host key to be preserved, got {stored_key}"
        );

        let recorded =
            crate::workspace_binding::current_host_key_with_pod(&db.pool, ENV_CRED).await?;
        ensure!(
            recorded == Some((1, POD_CRED.to_owned(), HOST_KEY.to_owned())),
            "expected current_host_key_with_pod to return the recorded inline key, got {recorded:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_credentialed_metal_inline_precommit_release_and_tx3_host_key() -> Result<()> {
    const ENV_PRE: &str = "550e8400-e29b-41d4-a716-446655440103";
    const POD_PRE_RELEASED: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb03";
    const POD_PRE_ACTIVE: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb04";
    const HOST_KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    let db = TestDatabase::create().await?;
    let result = async {
        let authority = seed_pending_metal_inline_env(&db, ENV_PRE).await?;

        // 1. Pre-commit TX1 without a host key, then release on fallback/error.
        let (_row, _clients) = super::metal_inline::commit_credentialed_inline_tx1(
            &authority,
            ENV_PRE,
            "sandbox-pre",
            POD_PRE_RELEASED,
            true,
            None,
            std::time::Instant::now(),
        )
        .await?;
        super::metal_inline::release_precommitted_credentialed_inline_tx1(
            &db.pool,
            ENV_PRE,
            POD_PRE_RELEASED,
        )
        .await?;

        let released: bool = sqlx::query_scalar(
            "SELECT released_at IS NOT NULL FROM sandbox_workspace_bindings WHERE pod_uid = $1",
        )
        .bind(POD_PRE_RELEASED)
        .fetch_one(&db.pool)
        .await?;
        ensure!(released, "pre-committed binding must be marked released");

        let backend_cleared: bool = sqlx::query_scalar(
            "SELECT pod_uid IS NULL AND bound_at IS NULL \
                AND sandbox_claim_name IS NULL AND sandbox_claim_uid IS NULL \
               FROM sandbox_environment_backend \
              WHERE environment_id = $1 AND namespace = $2",
        )
        .bind(ENV_PRE)
        .bind(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2)
        .fetch_one(&db.pool)
        .await?;
        ensure!(
            backend_cleared,
            "backend pod_uid, bound_at, and claim columns must be cleared on pre-commit release"
        );

        // 2. Pre-commit TX1 without host key, then fold SSH host key into TX3.
        let (_row, _clients) = super::metal_inline::commit_credentialed_inline_tx1(
            &authority,
            ENV_PRE,
            "sandbox-pre",
            POD_PRE_ACTIVE,
            true,
            None,
            std::time::Instant::now(),
        )
        .await?;
        let outcome = super::direct_warm::commit_single_pass_create_tx3(
            &authority,
            super::direct_warm::SinglePassCreateTx3Input {
                target: super::direct_warm::SinglePassCreateTarget {
                    namespace: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
                    claim_name: "sandbox-pre".to_owned(),
                    claim_uid: POD_PRE_ACTIVE.to_owned(),
                    pod_name: "sandbox-pre".to_owned(),
                    pod_uid: POD_PRE_ACTIVE.to_owned(),
                    pod_ip: "100.96.0.43".to_owned(),
                    node_name: Some("metal-test-node-1".to_owned()),
                },
                prefetched_env: None,
                proven_pod_uid: POD_PRE_ACTIVE.to_owned(),
                create_claim_meta: None,
                gateway_meta: None,
                daemon_ready: true,
                defaults_generation: Some(1),
                daemon_msg_meta: None,
                accepted: Some(std::time::Duration::from_millis(25)),
                org_mutation_lease_id: None,
                created_audit_event: None,
                deferred_metal_binding: None,
                inline_host_key: Some(HOST_KEY.to_owned()),
                require_interception_hosts: None,
            },
        )
        .await?;
        ensure!(outcome.handover.setup_completed());

        let recorded =
            crate::workspace_binding::current_host_key_with_pod(&db.pool, ENV_PRE).await?;
        ensure!(
            recorded == Some((1, POD_PRE_ACTIVE.to_owned(), HOST_KEY.to_owned())),
            "expected TX3 to record pre-committed inline host key, got {recorded:?}"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_precommitted_metal_inline_tx1_egress_admission_and_fail_closed_states() -> Result<()> {
    use codewire_orchestration_core::egress::admission::{
        EGRESS_MODE_BROKER, EGRESS_MODE_LABEL, GuestRefusal, Reviewed,
        admit_guest_for_stream_with_binding,
    };
    use codewire_orchestration_core::workspace_binding::store::{BindingStore, PgBindingStore};

    const ENV_ADMIT: &str = "550e8400-e29b-41d4-a716-446655440104";
    const POD_ADMIT: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb05";
    const VM_NAME: &str = "sandbox-pre-admit";
    const NODE_NAME: &str = "metal-node-0";
    const VM_IP: &str = "100.96.0.44";

    let db = TestDatabase::create().await?;
    let result = async {
        let authority = seed_pending_metal_inline_env(&db, ENV_ADMIT).await?;
        let (_row, _clients) = super::metal_inline::commit_credentialed_inline_tx1(
            &authority,
            ENV_ADMIT,
            VM_NAME,
            POD_ADMIT,
            true,
            None,
            std::time::Instant::now(),
        )
        .await?;

        let mut labels = std::collections::BTreeMap::new();
        labels.insert(
            crate::sandbox::RUNTIME_PROFILE_LABEL.to_owned(),
            crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
        );
        labels.insert(crate::sandbox::LABEL_TYPE.to_owned(), "workspace".to_owned());
        labels.insert(EGRESS_MODE_LABEL.to_owned(), EGRESS_MODE_BROKER.to_owned());
        labels.insert(crate::sandbox::LABEL_ENV_ID.to_owned(), ENV_ADMIT.to_owned());
        labels.insert(
            crate::sandbox::LABEL_ORG_ID.to_owned(),
            "metal-inline-host-key-org".to_owned(),
        );
        let facts = codewire_orchestration_core::runtime::MemberFacts {
            name: Some(VM_NAME.to_owned()),
            namespace: Some(crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned()),
            uid: Some(POD_ADMIT.to_owned()),
            terminating: false,
            service_account: Some(codewire_daemon_proto::SANDBOX_SERVICE_ACCOUNT.to_owned()),
            controllers: Vec::new(),
            labels,
            annotations: std::collections::BTreeMap::new(),
            has_spec: true,
            volumes: Vec::new(),
            containers: Vec::new(),
            init_containers: Vec::new(),
            image_ids: Vec::new(),
            ip: VM_IP.to_owned(),
            ips: vec![VM_IP.to_owned()],
            phase: Some("Pending".to_owned()),
            node_name: Some(NODE_NAME.to_owned()),
            spec_json: serde_json::json!({
                "runtimeClassName": crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
                "imageSource": "image-disk",
            }),
        };
        let identity = Reviewed {
            namespace: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
            pod_name: VM_NAME,
            pod_uid: POD_ADMIT,
        };
        let peer: std::net::IpAddr = VM_IP.parse()?;
        let store = PgBindingStore::from_pool(db.pool.clone());

        // 1. Pre-committed TX1 in `creating` + `desired_state = 'started'` is admitted on Attempt #1.
        let live = store
            .live_binding(
                POD_ADMIT,
                crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
                VM_NAME,
            )
            .await
            .map_err(|_| anyhow::anyhow!("live_binding store unavailable"))?;
        ensure!(
            live.is_some(),
            "pre-committed TX1 must be visible to PgBindingStore::live_binding"
        );
        ensure!(
            admit_guest_for_stream_with_binding(
                identity,
                &facts,
                NODE_NAME,
                peer,
                "dev-sandboxes",
                false,
                live.as_ref(),
            )
            .is_ok(),
            "Pending metal-v2 VM with pre-committed TX1 must be admitted on Attempt #1"
        );

        // 2. Stopped, stopping, destroying, errored, desired_state='stopped', and deleting
        //    workspaces all return None from live_binding and fail closed with NotARunningWorkspace.
        for (state, desired_state, deleting) in [
            ("stopped", "stopped", false),
            ("stopping", "stopped", false),
            ("destroying", "destroyed", false),
            ("error", "started", false),
            ("creating", "stopped", false),
            ("creating", "started", true),
        ] {
            sqlx::query(
                "UPDATE environments \
                    SET state = $2, \
                        desired_state = $3, \
                        deletion_requested_at = CASE WHEN $4 THEN now() ELSE NULL END \
                  WHERE id = $1",
            )
            .bind(ENV_ADMIT)
            .bind(state)
            .bind(desired_state)
            .bind(deleting)
            .execute(&db.pool)
            .await?;

            let refused_binding = store
                .live_binding(
                    POD_ADMIT,
                    crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
                    VM_NAME,
                )
                .await
                .map_err(|_| anyhow::anyhow!("live_binding store unavailable"))?;
            ensure!(
                refused_binding.is_none(),
                "expected no live_binding for state={state} desired={desired_state} deleting={deleting}"
            );
            ensure!(
                admit_guest_for_stream_with_binding(
                    identity,
                    &facts,
                    NODE_NAME,
                    peer,
                    "dev-sandboxes",
                    false,
                    refused_binding.as_ref(),
                ) == Err(GuestRefusal::NotARunningWorkspace),
                "expected NotARunningWorkspace for state={state} desired={desired_state} deleting={deleting}"
            );
        }

        // 3. Restore active `creating` state, then roll back TX1 via release helper:
        //    rolled-back binding must also fail closed with NotARunningWorkspace.
        sqlx::query(
            "UPDATE environments \
                SET state = 'creating', desired_state = 'started', deletion_requested_at = NULL \
              WHERE id = $1",
        )
        .bind(ENV_ADMIT)
        .execute(&db.pool)
        .await?;
        super::metal_inline::release_precommitted_credentialed_inline_tx1(
            &db.pool,
            ENV_ADMIT,
            POD_ADMIT,
        )
        .await?;
        let released_binding = store
            .live_binding(
                POD_ADMIT,
                crate::sandbox::template::RUNTIME_PROFILE_METAL_V2,
                VM_NAME,
            )
            .await
            .map_err(|_| anyhow::anyhow!("live_binding store unavailable"))?;
        ensure!(
            released_binding.is_none(),
            "released pre-committed TX1 must not return a live binding"
        );
        ensure!(
            admit_guest_for_stream_with_binding(
                identity,
                &facts,
                NODE_NAME,
                peer,
                "dev-sandboxes",
                false,
                released_binding.as_ref(),
            ) == Err(GuestRefusal::NotARunningWorkspace),
            "rolled-back pre-committed TX1 must return NotARunningWorkspace"
        );
        Ok(())
    }
    .await;
    db.finish(result).await
}

/// Regression proof (#8613): single-statement TX3 with
/// `require_interception_hosts` fails closed (leaving `state = 'creating'`)
/// whenever `ca_given` is false/missing, `bound_routes` is false, or any
/// required front-door host is absent, and transitions `creating -> running`
/// atomically in one statement once all three conditions hold.
#[tokio::test]
#[ignore = "requires isolated TEST_DATABASE_URL"]
async fn db_single_statement_tx3_interception_guard_fails_closed_until_ready() -> Result<()> {
    let db = TestDatabase::create().await?;
    let result = async {
        const ENV_INT: &str = "550e8400-e29b-41d4-a716-446655440105";
        const POD_INT: &str = "44444444-4444-4444-4444-444444444444";
        const HOST_KEY: &str =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
        let authority = seed_pending_metal_inline_env(&db, ENV_INT).await?;
        let (locked_env, _) = super::metal_inline::commit_credentialed_inline_tx1(
            &authority,
            ENV_INT,
            "sandbox-int",
            POD_INT,
            true,
            None,
            std::time::Instant::now(),
        )
        .await?;

        let needed = vec![
            "api.anthropic.com:443".to_owned(),
            "api.github.com:443".to_owned(),
        ];
        let attempt_tx3 = |env: crate::worker::env_data::EnvironmentRow, hosts: Vec<String>| {
            let authority = authority.clone();
            async move {
                super::direct_warm::commit_single_pass_create_tx3(
                    &authority,
                    super::direct_warm::SinglePassCreateTx3Input {
                        target: super::direct_warm::SinglePassCreateTarget {
                            namespace: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
                                .to_owned(),
                            claim_name: "sandbox-int".to_owned(),
                            claim_uid: POD_INT.to_owned(),
                            pod_name: "sandbox-int".to_owned(),
                            pod_uid: POD_INT.to_owned(),
                            pod_ip: "100.96.0.44".to_owned(),
                            node_name: Some("metal-test-node-2".to_owned()),
                        },
                        prefetched_env: Some(env),
                        proven_pod_uid: POD_INT.to_owned(),
                        create_claim_meta: None,
                        gateway_meta: None,
                        daemon_ready: true,
                        defaults_generation: Some(1),
                        daemon_msg_meta: None,
                        accepted: Some(std::time::Duration::from_millis(20)),
                        org_mutation_lease_id: None,
                        created_audit_event: None,
                        deferred_metal_binding: None,
                        inline_host_key: Some(HOST_KEY.to_owned()),
                        require_interception_hosts: Some(hosts),
                    },
                )
                .await
            }
        };

        let assert_still_creating = || async {
            let state: String = sqlx::query_scalar("SELECT state FROM environments WHERE id = $1")
                .bind(ENV_INT)
                .fetch_one(&db.pool)
                .await?;
            ensure!(
                state == "creating",
                "expected fail-closed state='creating', got {state}"
            );
            Ok::<_, anyhow::Error>(())
        };

        // 1. Neither trust nor front-door hosts exist -> InlineInterceptionNotReady, zero mutations.
        let err = match attempt_tx3(locked_env.clone(), needed.clone()).await {
            Ok(_) => anyhow::bail!("expected InlineInterceptionNotReady when trust missing"),
            Err(err) => err,
        };
        ensure!(
            err.is::<super::direct_warm::InlineInterceptionNotReady>(),
            "expected InlineInterceptionNotReady, got {err:#}"
        );
        assert_still_creating().await?;

        // 2. ca_given = true, hosts present, but bound_routes = false -> fail closed.
        sqlx::query(
            "INSERT INTO sandbox_pod_interception_trust (pod_uid, ca_given) VALUES ($1, true)",
        )
        .bind(POD_INT)
        .execute(&db.pool)
        .await?;
        sqlx::query(
            "INSERT INTO sandbox_pod_front_door_hosts (pod_uid, hosts, bound_routes) \
             VALUES ($1, $2, false)",
        )
        .bind(POD_INT)
        .bind(&needed)
        .execute(&db.pool)
        .await?;
        let err = match attempt_tx3(locked_env.clone(), needed.clone()).await {
            Ok(_) => anyhow::bail!("expected InlineInterceptionNotReady when bound_routes=false"),
            Err(err) => err,
        };
        ensure!(err.is::<super::direct_warm::InlineInterceptionNotReady>());
        assert_still_creating().await?;

        // 3. bound_routes = true, but missing one required host -> fail closed.
        sqlx::query(
            "UPDATE sandbox_pod_front_door_hosts \
                SET hosts = ARRAY['api.anthropic.com:443'], bound_routes = true \
              WHERE pod_uid = $1",
        )
        .bind(POD_INT)
        .execute(&db.pool)
        .await?;
        let err = match attempt_tx3(locked_env.clone(), needed.clone()).await {
            Ok(_) => anyhow::bail!("expected InlineInterceptionNotReady when host missing"),
            Err(err) => err,
        };
        ensure!(err.is::<super::direct_warm::InlineInterceptionNotReady>());
        assert_still_creating().await?;

        // 4. All required hosts reported + bound_routes = true + ca_given = true -> commits running!
        sqlx::query(
            "UPDATE sandbox_pod_front_door_hosts SET hosts = $2, bound_routes = true \
              WHERE pod_uid = $1",
        )
        .bind(POD_INT)
        .bind(&[
            "api.anthropic.com:443".to_owned(),
            "api.github.com:443".to_owned(),
            "api.openai.com:443".to_owned(),
        ])
        .execute(&db.pool)
        .await?;
        let outcome = attempt_tx3(locked_env, needed).await?;
        ensure!(outcome.handover.setup_completed());
        let state: String = sqlx::query_scalar("SELECT state FROM environments WHERE id = $1")
            .bind(ENV_INT)
            .fetch_one(&db.pool)
            .await?;
        ensure!(state == "running", "expected state='running', got {state}");
        Ok(())
    }
    .await;
    db.finish(result).await
}
