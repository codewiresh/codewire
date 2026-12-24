use std::sync::{Arc, atomic::AtomicBool};
use std::time::{Duration, Instant};

use super::super::super::activity_authority::{ActivityAuthority, inline_create_active_run_id};
use super::super::super::env_data::EnvironmentRow;
use super::super::super::start_timing::start_profile;
use super::super::super::warm_pool::notify_direct_pool_refill;
use super::super::super::workspace_binding::{CapturedBootstrap, pod_scope_capture};
use super::super::{
    ACCESS_READY_STARTED_MESSAGE, SandboxWorkerCfg, elapsed_meta, environment_rendering_intent,
    observe_create_stage, pool_route, resolve_environment_template_config_in_memory,
    validate_template_metadata,
};
use super::{LeasedDirectSlot, match_direct_warm_pool};
use crate::runtime::RenderingIntent;
use crate::sandbox::direct_pool::{
    direct_claim_name,
    store::{WarmPoolSlotRow, lease_ready_slot_in_tx},
};
use crate::start_metrics::{StartPath, StartStage};

/// Pending `Created` audit event folded into direct-create `TX3` (#7140).
/// Marked recorded only after `tx.commit()` succeeds so callers fall back on
/// timeout, setup handoff, or savepoint failure.
pub struct InlineCreatedAudit {
    pub event: crate::audit::Event,
    recorded: Arc<AtomicBool>,
}

impl InlineCreatedAudit {
    pub fn new(event: crate::audit::Event, recorded: Arc<AtomicBool>) -> Self {
        Self { event, recorded }
    }

    pub(in super::super) fn into_parts(self) -> (crate::audit::Event, Arc<AtomicBool>) {
        (self.event, self.recorded)
    }
}

/// Direct warm-Pod slot and generation-1 inline authority leased atomically
/// inside `insert_environment`'s transaction.
pub struct PreLeasedDirectSlot {
    pub authority: ActivityAuthority,
    pub row: EnvironmentRow,
    pub intent: RenderingIntent,
    pub slot: WarmPoolSlotRow,
    pub initial_bootstrap: CapturedBootstrap,
    pub claim_elapsed: Duration,
    pub accepted_at: Instant,
    pub created_audit: Option<InlineCreatedAudit>,
    /// True when TX1 already inserted `sandbox_workspace_bindings` +
    /// `sandbox_egress_enforcement` + `workspace_bind` log atomically with the
    /// slot lease, allowing the worker to skip TX2 after `PATCH Pod`.
    pub binding_precommitted: bool,
}

impl PreLeasedDirectSlot {
    pub(super) fn into_leased(
        self,
    ) -> (
        ActivityAuthority,
        EnvironmentRow,
        RenderingIntent,
        LeasedDirectSlot,
    ) {
        let org_id = self.row.org_id.clone();
        let leased = LeasedDirectSlot {
            slot: self.slot,
            org_id,
            initial_bootstrap: self.initial_bootstrap,
            already_stamped: false,
            resumed: false,
            accepted_at: Some(self.accepted_at),
            created_audit: self.created_audit,
            binding_precommitted: self.binding_precommitted,
        };
        (self.authority, self.row, self.intent, leased)
    }
}

/// Outcome of attempting an atomic direct-warm claim + slot lease inside
/// `insert_environment`'s transaction.
pub enum DirectWarmInsertLease {
    /// Matched a configured direct warm pool, leased a ready slot via
    /// `FOR UPDATE SKIP LOCKED`, claimed generation 1 (`pending -> creating`),
    /// and wrote backend + initial logs/journal in the caller's transaction.
    Leased(Box<PreLeasedDirectSlot>),
    /// Did not match a configured direct warm pool or no ready slot was
    /// available; the caller's transaction was left untouched (`pending`,
    /// generation 0) so the caller commits normally and hands off to Temporal.
    NotLeased,
}

/// Precomputed direct warm-Pod claim target and metadata prepared in memory
/// before the combined `TX1` insert+slot-lease CTE executes (#7140).
pub struct DirectWarmPreleasePlan {
    pub row: EnvironmentRow,
    pub intent: RenderingIntent,
    pub initial_bootstrap: CapturedBootstrap,
    pub target: super::DirectWarmPoolTarget,
    pub run_id: String,
    pub claim_name: String,
    pub access_ready_started_message: &'static str,
}

impl DirectWarmPreleasePlan {
    /// Builds a [`PreLeasedDirectSlot`] once the combined `TX1` CTE leased
    /// `slot` and inserted the environment directly in `state = 'creating'` at
    /// generation 1.
    pub fn into_preleased(
        mut self,
        pool: &sqlx::PgPool,
        slot: WarmPoolSlotRow,
        started: Instant,
        binding_precommitted: bool,
    ) -> anyhow::Result<PreLeasedDirectSlot> {
        anyhow::ensure!(
            !slot.namespace.trim().is_empty(),
            "leased direct warm-Pod slot missing namespace"
        );
        let leased_layout = slot.parsed_storage_layout()?;
        super::record_rollout_fallback_lease_if_stale(&self.target, &slot, &self.row.id);
        let claim_elapsed = started.elapsed();
        let authority = ActivityAuthority::from_inline_claimed(pool, &self.row.id, &self.run_id, 1);
        self.row.state = "creating".to_owned();
        self.row.storage_layout = leased_layout;
        self.intent.standard_storage_layout = leased_layout;
        Ok(PreLeasedDirectSlot {
            authority,
            row: self.row,
            intent: self.intent,
            slot,
            initial_bootstrap: self.initial_bootstrap,
            claim_elapsed,
            accepted_at: started,
            created_audit: None,
            binding_precommitted,
        })
    }
}

/// Computes direct warm-Pod pool eligibility and claim metadata purely in
/// memory so `insert_environment` can fold `INSERT INTO environments`,
/// `warm_pool_slots` leasing (`FOR UPDATE SKIP LOCKED`), and generation-1
/// claim writes into a single Postgres CTE (#7140).
pub fn prepare_direct_warm_prelease_plan(
    sandbox_cfg: &SandboxWorkerCfg,
    row: EnvironmentRow,
    preset_template_config: Option<&(String, String)>,
) -> Option<DirectWarmPreleasePlan> {
    prepare_direct_warm_prelease_plan_with_preload(sandbox_cfg, row, preset_template_config, false)
}

/// [`prepare_direct_warm_prelease_plan`] with optional `prewarm_browser`
/// (`preload: "browser"`, #7566).
pub fn prepare_direct_warm_prelease_plan_with_preload(
    sandbox_cfg: &SandboxWorkerCfg,
    row: EnvironmentRow,
    preset_template_config: Option<&(String, String)>,
    prewarm_browser: bool,
) -> Option<DirectWarmPreleasePlan> {
    if row.env_type != "sandbox" || !sandbox_cfg.has_warm_pools_configured() {
        return None;
    }
    let (image_ref, template_base) = resolve_environment_template_config_in_memory(
        sandbox_cfg.standard_runtime.as_ref(),
        &row,
        preset_template_config,
    )?;
    let mut intent =
        environment_rendering_intent(&image_ref, &template_base, &row, row.operation_generation)
            .ok()?;
    intent.prewarm_browser = prewarm_browser;
    if validate_template_metadata(&row, &intent).is_err() {
        return None;
    }
    let initial_bootstrap = pod_scope_capture(&row)?;
    let target = match_direct_warm_pool(sandbox_cfg, &row, &image_ref, &intent)?;
    let run_id = inline_create_active_run_id(&row.id);
    let claim_name = direct_claim_name(&row.id);
    Some(DirectWarmPreleasePlan {
        row,
        intent,
        initial_bootstrap,
        target,
        run_id,
        claim_name,
        access_ready_started_message: ACCESS_READY_STARTED_MESSAGE,
    })
}

/// Attempts to collapse `claim_inline_creating` and `lease_ready_slot_in_tx`
/// directly into `insert_environment`'s open Postgres transaction on the plain
/// direct-warm fast path.
///
/// Only mutates `environments`, `environment_operation_generation_claims`,
/// `sandbox_environment_backend`, `environment_logs`, and
/// `environment_lifecycle_journal` after `lease_ready_slot_in_tx` succeeds; on
/// any eligibility or warm-slot miss it returns `Ok(DirectWarmInsertLease::NotLeased)`
/// with zero writes so the row commits cleanly as `pending` at generation 0.
pub async fn try_claim_and_lease_direct_slot_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    pool: &sqlx::PgPool,
    sandbox_cfg: &SandboxWorkerCfg,
    row: &EnvironmentRow,
    preset_template_config: Option<&(String, String)>,
) -> anyhow::Result<DirectWarmInsertLease> {
    try_claim_and_lease_direct_slot_in_tx_with_preload(
        tx,
        pool,
        sandbox_cfg,
        row,
        preset_template_config,
        false,
    )
    .await
}

/// [`try_claim_and_lease_direct_slot_in_tx`] with optional `prewarm_browser`
/// (`preload: "browser"`, #7566).
pub async fn try_claim_and_lease_direct_slot_in_tx_with_preload(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    pool: &sqlx::PgPool,
    sandbox_cfg: &SandboxWorkerCfg,
    row: &EnvironmentRow,
    preset_template_config: Option<&(String, String)>,
    prewarm_browser: bool,
) -> anyhow::Result<DirectWarmInsertLease> {
    if row.env_type != "sandbox" || !sandbox_cfg.has_warm_pools_configured() {
        return Ok(DirectWarmInsertLease::NotLeased);
    }
    let Some((image_ref, template_base)) = resolve_environment_template_config_in_memory(
        sandbox_cfg.standard_runtime.as_ref(),
        row,
        preset_template_config,
    ) else {
        return Ok(DirectWarmInsertLease::NotLeased);
    };
    let Ok(mut intent) =
        environment_rendering_intent(&image_ref, &template_base, row, row.operation_generation)
    else {
        return Ok(DirectWarmInsertLease::NotLeased);
    };
    intent.prewarm_browser = prewarm_browser;
    if validate_template_metadata(row, &intent).is_err() {
        return Ok(DirectWarmInsertLease::NotLeased);
    }
    let Some(initial_bootstrap) = pod_scope_capture(row) else {
        return Ok(DirectWarmInsertLease::NotLeased);
    };
    let Some(target) = match_direct_warm_pool(sandbox_cfg, row, &image_ref, &intent) else {
        return Ok(DirectWarmInsertLease::NotLeased);
    };

    claim_and_lease_direct_slot_for_target_in_tx(tx, pool, row, intent, initial_bootstrap, &target)
        .await
}

/// Core atomic claim + slot lease for a pre-matched [`super::DirectWarmPoolTarget`],
/// shared by [`try_claim_and_lease_direct_slot_in_tx`] and database contract tests.
pub(crate) async fn claim_and_lease_direct_slot_for_target_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    pool: &sqlx::PgPool,
    row: &EnvironmentRow,
    intent: RenderingIntent,
    initial_bootstrap: CapturedBootstrap,
    target: &super::DirectWarmPoolTarget,
) -> anyhow::Result<DirectWarmInsertLease> {
    let started = std::time::Instant::now();
    let Some(slot) = lease_ready_slot_in_tx(
        tx,
        &target.shape,
        &target.runtime_profile,
        &target.pool_name,
        &target.pool_revision,
        &target.rollout_family,
        &target.previous_rollout_family,
        &row.id,
        &row.org_id,
    )
    .await?
    else {
        return Ok(DirectWarmInsertLease::NotLeased);
    };
    super::record_rollout_fallback_lease_if_stale(target, &slot, &row.id);
    anyhow::ensure!(
        !slot.namespace.trim().is_empty(),
        "leased direct warm-Pod slot missing namespace"
    );

    let generation = 1_i64;
    let run_id = inline_create_active_run_id(&row.id);
    let claim_name = direct_claim_name(&row.id);
    let claim_uid = slot.pod_uid.clone();
    let claim_elapsed = started.elapsed();
    let claim_meta = elapsed_meta(claim_elapsed);
    let transition_meta = serde_json::json!({
        "kind": "state_transition",
        "from": "pending",
        "to": "creating",
    });

    let claimed: i64 = sqlx::query_scalar(
        r#"WITH locked AS (
               SELECT id
                 FROM environments
                WHERE id = $1
                  AND environment_operation_generation = 0
                  AND state = 'pending'
                  AND desired_state = 'started'
                  FOR UPDATE
           ),
           env_upd AS (
               UPDATE environments
                  SET environment_operation_generation = $2,
                      state = 'creating',
                      state_changed_at = NOW(),
                      storage_layout = $20
                WHERE id IN (SELECT id FROM locked)
               RETURNING id
           ),
           claim_ins AS (
               INSERT INTO environment_operation_generation_claims
                   (environment_id, workflow_run_id, generation, scheduled_at_unix_nanos)
               SELECT id, $3, $2, 1 FROM env_upd
           ),
           backend_ins AS (
               INSERT INTO sandbox_environment_backend (
                   environment_id, namespace, sandbox_claim_name, sandbox_claim_uid,
                   pod_name, pod_ip, workspace_pvc_name, workspace_pvc_uid, node_name
               )
               SELECT id, $4, $5, $6, $7, $8, $9, $10, NULLIF($21, '') FROM env_upd
               ON CONFLICT (environment_id) DO UPDATE
                  SET namespace = EXCLUDED.namespace,
                      sandbox_claim_name = EXCLUDED.sandbox_claim_name,
                      sandbox_claim_uid = EXCLUDED.sandbox_claim_uid,
                      pod_name = EXCLUDED.pod_name,
                      pod_ip = EXCLUDED.pod_ip,
                      workspace_pvc_name = EXCLUDED.workspace_pvc_name,
                      workspace_pvc_uid = EXCLUDED.workspace_pvc_uid,
                      node_name = EXCLUDED.node_name
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT l.id, e.id, l.phase, l.status, l.message, l.metadata
                 FROM env_upd e
                 CROSS JOIN (VALUES
                     ($11, 'ensure_namespace', 'completed', 'Namespace ready', NULL::jsonb),
                     ($12, 'create_claim', 'started', 'Requesting sandbox', NULL::jsonb),
                     ($13, 'lifecycle_transition', 'completed',
                      'state transition pending -> creating', $14::jsonb),
                     ($15, 'create_claim', 'completed', '', $16::jsonb),
                     ($17, 'access_ready', 'started', $18, NULL::jsonb)
                 ) AS l(id, phase, status, message, metadata)
           ),
           journal_ins AS (
               INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status,
                    from_state, to_state, checkpoint, reason, metadata)
               SELECT $19, e.id, 'transition', 'lifecycle_service', 'lifecycle_transition',
                      'completed', 'pending', 'creating', NULL,
                      'state transition pending -> creating', $14::jsonb
                 FROM env_upd e
           )
           SELECT COUNT(*)::bigint
             FROM (SELECT pg_notify('environment_logs', id) FROM env_upd) AS notified"#,
    )
    .bind(&row.id)
    .bind(generation)
    .bind(&run_id)
    .bind(&slot.namespace)
    .bind(&claim_name)
    .bind(&claim_uid)
    .bind(&slot.pod_name)
    .bind(&slot.pod_ip)
    .bind(&slot.workspace_pvc_name)
    .bind(&slot.workspace_pvc_uid)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&transition_meta)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(claim_meta)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(ACCESS_READY_STARTED_MESSAGE)
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&slot.storage_layout)
    .bind(&slot.node_name)
    .fetch_one(&mut **tx)
    .await?;
    anyhow::ensure!(
        claimed == 1,
        "environment row missing or ineligible during atomic direct warm claim+lease"
    );

    let leased_layout = slot.parsed_storage_layout()?;
    let authority = ActivityAuthority::from_inline_claimed(pool, &row.id, &run_id, generation);
    let mut creating_row = row.clone();
    creating_row.state = "creating".to_owned();
    creating_row.storage_layout = leased_layout;
    let mut intent = intent;
    intent.standard_storage_layout = leased_layout;
    Ok(DirectWarmInsertLease::Leased(Box::new(
        PreLeasedDirectSlot {
            authority,
            row: creating_row,
            intent,
            slot,
            initial_bootstrap,
            claim_elapsed,
            accepted_at: started,
            created_audit: None,
            binding_precommitted: false,
        },
    )))
}

/// Emits the post-commit observability and warm-pool refill signals for an
/// atomically pre-leased direct warm-Pod slot. Call only after the insert
/// transaction has committed.
pub fn record_preleased_direct_slot_committed(
    sandbox_cfg: &SandboxWorkerCfg,
    preleased: &PreLeasedDirectSlot,
) {
    let profile = start_profile(sandbox_cfg, &preleased.row);
    pool_route::record_pool_route();
    notify_direct_pool_refill();
    observe_create_stage(
        StartStage::CreateClaim,
        StartPath::Warm,
        profile,
        preleased.claim_elapsed,
    );
    tracing::info!(
        env = %preleased.row.id,
        slot = %preleased.slot.pod_name,
        pool = %preleased.slot.pool_name,
        "create: leased direct warm-Pod slot"
    );
}
