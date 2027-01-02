//! Inline warm-pool create fast path on `POST /environments` (#6790).
//!
//! When a create matches a configured shared warm pool and the local
//! `WarmPoolCache` holds a fresh pre-attested member, execute the warm claim
//! inline right after `insert_environment` commits rather than waiting on
//! Temporal `SignalWithStart` and worker queue polling. On any cold miss,
//! setup work, timeout, or error, mark the inline generation claim done and
//! hand off cleanly to Temporal, which takes over the same generation without
//! bumping it or replacing the Pod.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, atomic::AtomicBool};
use std::time::Duration;

use codewire_server_core::error::{AppError, AppResult};
use codewire_server_core::org_deletion::OrganizationMutationLeaseHandle;

use crate::api::ApiState;
use crate::api::create::{CreateEnvironmentBody, RecordedRuntime};
use crate::api::environments::{
    ENV_SELECT_COLS, ENV_SELECT_JOINS, Environment, format_time, scan_environment,
    shutdown_deadline_string,
};
use crate::api::network_policies::EnforcementView;
use crate::quota::OrgQuotaState;
use crate::runtime::{Placement, RenderingIntent};
use crate::sandbox::template::RUNTIME_PROFILE_METAL_V2;
use crate::worker::activity_authority::{
    ActivityAuthority, inline_create_active_run_id, is_authority_lost,
};
use crate::worker::create::direct_warm::{
    DirectWarmInsertLease, DirectWarmPoolTarget, DirectWarmPreleasePlan, InlineCreatedAudit,
    PreLeasedDirectSlot, has_ready_direct_slot, match_direct_warm_pool,
    prepare_direct_warm_prelease_plan_with_preload, record_preleased_direct_slot_committed,
    try_claim_and_lease_direct_slot_in_tx_with_preload, try_direct_warm_create,
    try_direct_warm_create_preleased,
};
use crate::worker::create::metal_inline::{
    MetalInlineCreateContext, PrecommittedMetalBinding, try_metal_v2_inline_create,
};
use crate::worker::create::metal_inline_snapshot::{
    MetalInlineSnapshotRestoreContext, try_metal_v2_inline_snapshot_restore,
};
use crate::worker::create::{
    CreateHandover, DirectCreateApiSnapshot, InlineCreateTiming, environment_rendering_intent,
    load_environment_template_config_for_runtime, pool_route,
    resolve_environment_template_config_in_memory,
};
use crate::worker::env_data::{
    EnvironmentRow, PlainInlineEnvironmentInput, load_environment_for_candidate_generation,
};
use crate::worker::setup::{SetupAfterCreate, handle_environment_setup_after_create_inline};
use crate::worker::{JobPayload, WorkerContext};

/// Upper bound for the inline warm-setup tail before handing off to Temporal.
const INLINE_SETUP_TIMEOUT: Duration = Duration::from_secs(5);
/// Direct warm-Pod creates already lease a live pre-attested Pod in TX1; giving
/// them a wider inline budget avoids aborting nearly-finished creates under
/// 100-way burst load and dumping redundant work onto Temporal.
const DIRECT_INLINE_WARM_TIMEOUT: Duration = Duration::from_secs(10);
/// Upper bound for the inline `metal-v2` create fast path before handing off
/// durably to Temporal. Covers warm-standby hits (~0.4 s) and golden-snapshot
/// restores (~1.5 s) while letting cold boots hand off cleanly to Temporal.
const METAL_INLINE_CREATE_TIMEOUT: Duration = Duration::from_secs(5);
/// Upper bound for the inline `metal-v2` local CoW snapshot restore fast path
/// before handing off cleanly to Temporal.
const METAL_INLINE_SNAPSHOT_RESTORE_TIMEOUT: Duration = Duration::from_secs(10);

/// Result of attempting the inline warm-create fast path after
/// `insert_environment`.
#[derive(Debug)]
pub(crate) enum InlineWarmOutcome {
    /// Environment reached `running` and completed its no-setup-work finish
    /// inline; carries the reloaded API row (fetched in parallel with marking
    /// the inline claim done) and, for non-confidential proven runtimes, the
    /// live `SandboxTarget` so `CreateAndExec` skips redundant DB/probe RTTs.
    Completed {
        environment: Option<Box<Environment>>,
        exec_target: Option<Box<crate::api::proxy::SandboxTarget>>,
        timing: Option<InlineCreateTiming>,
    },
    /// Not a warm-pool candidate or no cached warm member available; caller
    /// triggers Temporal as usual.
    NotCandidate,
    /// Create finished inline, but the environment has setup work that
    /// Temporal's durable setup activity must run.
    NeedsSetup { timing: Option<InlineCreateTiming> },
    /// Inline attempt missed warm pool, timed out, or errored; caller triggers
    /// Temporal so it completes or recovers durably.
    FallbackToTemporal,
}

/// Compact hints passed from `create_environment_with_withheld_core` into
/// `try_inline_warm_create` without widening the argument list.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct InlineCreateHints {
    pub(crate) has_volumes: bool,
    pub(crate) pre_inline_control_plane_ms: u64,
}

/// Prepared plain direct-warm context whose sandbox namespace placement has
/// already been verified outside Postgres so `insert_environment` can
/// atomically insert + claim generation 1 + lease a ready slot in one commit.
pub(crate) struct DirectWarmInsertPlan<'a> {
    pub(crate) wctx: &'a WorkerContext,
    pub(crate) preset_template_config: Option<&'a (String, String)>,
    pub(crate) prewarm_browser: bool,
}

/// Prepared non-confidential `metal-v2` context verified outside Postgres so
/// `insert_environment` can atomically insert `environments` (`creating`/gen 1),
/// claim generation 1, insert the `metal-v2` backend row, and (for `--profile`
/// creates) pre-commit the credentialed workspace binding in one commit (#8613).
pub(crate) struct MetalV2InsertPlan {
    pub(crate) has_front_doors: bool,
}

/// Pure eligibility gate for `prepare_metal_v2_insert`, covering both plain
/// (`--no-profile`) and credentialed (`--profile`) non-confidential `metal-v2`
/// sandboxes (#8613).
fn is_metal_v2_fast_insert_eligible(
    body: &CreateEnvironmentBody,
    isolation_tier: &str,
    runtime_profile: &str,
    has_metal_driver: bool,
    org_allowed: bool,
) -> bool {
    runtime_profile == RUNTIME_PROFILE_METAL_V2
        && isolation_tier != "confidential"
        && has_metal_driver
        && org_allowed
        && body.placement_host.is_none()
        && body.source_snapshot_id.is_none()
        && body.project_spec.secrets.is_empty()
        && body.network.is_none()
        && body.network_policy.is_none()
        && body.tailscale.is_none()
}

/// Verifies non-confidential `metal-v2` eligibility (both `--no-profile` and
/// `--profile`) before `insert_environment` opens its Postgres transaction (#8613).
pub(crate) fn prepare_metal_v2_insert(
    state: &ApiState,
    org_id: &str,
    body: &CreateEnvironmentBody,
    isolation_tier: &str,
    runtime_profile: &str,
) -> Option<MetalV2InsertPlan> {
    let wctx = state.inline_worker.as_ref()?;
    let runtime = wctx.runtime.as_deref()?;
    let eligible = is_metal_v2_fast_insert_eligible(
        body,
        isolation_tier,
        runtime_profile,
        runtime.has_metal_driver(),
        runtime.metal_v2_allowed_for_org(org_id),
    );
    eligible.then_some(MetalV2InsertPlan {
        has_front_doors: wctx.front_doors.is_some(),
    })
}

/// Verifies plain direct-warm eligibility and ensures sandbox namespace
/// placement before `insert_environment` opens its Postgres transaction.
pub(crate) async fn prepare_direct_warm_insert<'a>(
    state: &'a ApiState,
    body: &CreateEnvironmentBody,
    preset_template_config: Option<&'a (String, String)>,
) -> Option<DirectWarmInsertPlan<'a>> {
    let wctx = state.inline_worker.as_ref()?;
    if !wctx.sandbox_cfg.has_warm_pools_configured() || wctx.kube.is_none() {
        return None;
    }
    let plain_sandbox = body.placement_host.is_none()
        && body.source_snapshot_id.is_none()
        && !(body.dedicated_cpu
            && wctx.sandbox_cfg.cpu_sharing_ratio
                != crate::sandbox::template::CpuSharingRatio::NONE)
        && body.project_spec.secrets.project.is_empty()
        && body.project_spec.credentials.is_none()
        && body.network.is_none()
        && body.network_policy.is_none()
        && body.tailscale.is_none();
    if !plain_sandbox {
        return None;
    }
    let runtime = wctx.runtime.as_deref()?;
    let placement = Placement::new(&wctx.sandbox_cfg.sandbox_namespace);
    if let Err(error) = runtime.ensure_placement(&placement).await {
        tracing::debug!(error = %error, "atomic direct warm insert skipped: ensure_placement");
        return None;
    }
    Some(DirectWarmInsertPlan {
        wctx,
        preset_template_config,
        prewarm_browser: body.prewarm_browser,
    })
}

/// Attempts the atomic claim + direct warm-Pod slot lease inside
/// `insert_environment`'s open transaction and returns the prefetch state to
/// hand to [`try_inline_warm_create`].
pub(crate) async fn try_prelease_in_insert_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    environment: &mut Environment,
    inline_row: Option<Box<EnvironmentRow>>,
    plan: Option<&DirectWarmInsertPlan<'_>>,
) -> AppResult<Option<Box<InlineWarmPrefetch>>> {
    if let (Some(plan), Some(row)) = (plan, inline_row.as_deref()) {
        return match try_claim_and_lease_direct_slot_in_tx_with_preload(
            tx,
            &plan.wctx.pool,
            &plan.wctx.sandbox_cfg,
            row,
            plan.preset_template_config,
            plan.prewarm_browser,
        )
        .await
        .map_err(AppError::Internal)?
        {
            DirectWarmInsertLease::Leased(preleased) => {
                environment.state = "creating".to_owned();
                environment.operation_generation = 1;
                Ok(Some(Box::new(InlineWarmPrefetch::PreLeasedDirect(
                    preleased,
                ))))
            }
            DirectWarmInsertLease::NotLeased => {
                Ok(Some(Box::new(InlineWarmPrefetch::DirectWarmMissed)))
            }
        };
    }
    Ok(InlineWarmPrefetch::standard(inline_row, None))
}

/// Emits post-commit observability and warm-pool refill signals when
/// `insert_environment` atomically pre-leased a direct warm-Pod slot.
pub(crate) fn record_insert_commit_side_effects(
    plan: Option<&DirectWarmInsertPlan<'_>>,
    prefetch: Option<&InlineWarmPrefetch>,
) {
    if let (Some(plan), Some(InlineWarmPrefetch::PreLeasedDirect(preleased))) = (plan, prefetch) {
        record_preleased_direct_slot_committed(&plan.wctx.sandbox_cfg, preleased);
    }
}

/// In-memory values and/or pre-leased direct warm-Pod state carried from
/// `insert_environment` into `try_inline_warm_create`.
pub(crate) enum InlineWarmPrefetch {
    /// Plain direct-warm create already claimed generation 1 and leased a
    /// ready slot atomically inside `insert_environment`'s commit.
    PreLeasedDirect(Box<PreLeasedDirectSlot>),
    /// Plain direct-warm candidate already checked inside `insert_environment`
    /// and found no ready slot (or no pool match); skip redundant probes.
    DirectWarmMissed,
    /// Non-confidential `metal-v2` create already claimed generation 1,
    /// transitioned `pending -> creating`, inserted its `metal-v2` backend row,
    /// and (for `--profile` creates) pre-committed its workspace binding
    /// atomically inside `insert_environment`'s commit (#8613).
    PreClaimedMetal {
        row: Box<EnvironmentRow>,
        run_id: String,
        preset_template_config: Option<(String, String)>,
        precommitted_binding: Option<PrecommittedMetalBinding>,
        creator_git_identity: Option<Option<(String, String)>>,
    },
    /// Metal V2 local CoW snapshot restore (`source_snapshot_id.is_some()`)
    /// routed into `try_metal_v2_inline_snapshot_restore` (#8839).
    MetalSnapshotRestore {
        preset_template_config: Option<(String, String)>,
    },
    /// Non-preleased prefetch carrying the in-memory candidate row and preset
    /// template config.
    Standard {
        row: Option<Box<EnvironmentRow>>,
        preset_template_config: Option<(String, String)>,
    },
}

impl InlineWarmPrefetch {
    pub(crate) fn standard(
        row: Option<Box<EnvironmentRow>>,
        preset_template_config: Option<(String, String)>,
    ) -> Option<Box<Self>> {
        if row.is_none() && preset_template_config.is_none() {
            None
        } else {
            Some(Box::new(Self::Standard {
                row,
                preset_template_config,
            }))
        }
    }

    pub(crate) fn with_preset_template_config(
        existing: Option<Box<Self>>,
        preset_template_config: Option<(String, String)>,
    ) -> Option<Box<Self>> {
        match existing.map(|b| *b) {
            Some(Self::PreLeasedDirect(preleased)) => {
                Some(Box::new(Self::PreLeasedDirect(preleased)))
            }
            Some(Self::DirectWarmMissed) => Some(Box::new(Self::DirectWarmMissed)),
            Some(Self::PreClaimedMetal {
                row,
                run_id,
                precommitted_binding,
                creator_git_identity,
                ..
            }) => Some(Box::new(Self::PreClaimedMetal {
                row,
                run_id,
                preset_template_config,
                precommitted_binding,
                creator_git_identity,
            })),
            Some(Self::MetalSnapshotRestore { .. }) => Some(Box::new(Self::MetalSnapshotRestore {
                preset_template_config,
            })),
            Some(Self::Standard { row, .. }) => Self::standard(row, preset_template_config),
            None => Self::standard(None, preset_template_config),
        }
    }
}

/// Builds a candidate generation-0 [`EnvironmentRow`] in memory before the
/// combined plain `TX1` insert+lease CTE executes (#7140).
#[allow(clippy::too_many_arguments)]
pub(super) fn build_plain_inline_row_for_insert(
    env_id: &str,
    org_id: &str,
    created_by: &str,
    preset_id: Option<&str>,
    env_type: &str,
    cpu_millicores: i32,
    memory_mb: i32,
    disk_gb: i32,
    isolation_tier: &str,
    dedicated_cpu: bool,
    nested_kvm: bool,
    ttl_seconds: Option<i32>,
    org_state: &OrgQuotaState,
    runtime: &RecordedRuntime,
    project_spec: &codewire_project::ProjectSpec,
) -> Option<Box<EnvironmentRow>> {
    EnvironmentRow::from_plain_inline_create(PlainInlineEnvironmentInput {
        id: env_id.to_owned(),
        org_id: org_id.to_owned(),
        created_by: created_by.to_owned(),
        preset_id: preset_id.map(str::to_owned),
        env_type: env_type.to_owned(),
        state: "pending".to_owned(),
        desired_state: "started".to_owned(),
        cpu_millicores,
        memory_mb,
        disk_gb,
        isolation_tier: isolation_tier.to_owned(),
        dedicated_cpu,
        systemd_workspace: runtime.systemd_workspace,
        runtime_profile: runtime.profile.clone(),
        storage_layout: runtime.storage_layout,
        systemd_environments_enabled: org_state.systemd_environments_enabled(),
        nested_kvm_enabled: nested_kvm && org_state.nested_kvm_enabled(),
        ttl_seconds,
        project_spec: project_spec.clone(),
    })
    .map(Box::new)
}

/// Builds a candidate generation-1 [`EnvironmentRow`] in memory for a
/// credentialed (`--profile`, no secrets) `metal-v2` create using the exact
/// profile revision and credential metadata already locked in `TX1`, skipping
/// a redundant `load_environment_in` round-trip.
#[allow(clippy::too_many_arguments)]
pub(super) fn build_credentialed_inline_row_for_insert(
    env_id: &str,
    org_id: &str,
    created_by: &str,
    preset_id: Option<&str>,
    env_type: &str,
    cpu_millicores: i32,
    memory_mb: i32,
    disk_gb: i32,
    isolation_tier: &str,
    dedicated_cpu: bool,
    nested_kvm: bool,
    ttl_seconds: Option<i32>,
    org_state: &OrgQuotaState,
    runtime: &RecordedRuntime,
    project_spec: &codewire_project::ProjectSpec,
    profile: codewire_orchestration_core::env_data::InlineProfileProjectionInput,
) -> Option<Box<EnvironmentRow>> {
    EnvironmentRow::from_credentialed_inline_create(
        PlainInlineEnvironmentInput {
            id: env_id.to_owned(),
            org_id: org_id.to_owned(),
            created_by: created_by.to_owned(),
            preset_id: preset_id.map(str::to_owned),
            env_type: env_type.to_owned(),
            state: "creating".to_owned(),
            desired_state: "started".to_owned(),
            cpu_millicores,
            memory_mb,
            disk_gb,
            isolation_tier: isolation_tier.to_owned(),
            dedicated_cpu,
            systemd_workspace: runtime.systemd_workspace,
            runtime_profile: runtime.profile.clone(),
            storage_layout: runtime.storage_layout,
            systemd_environments_enabled: org_state.systemd_environments_enabled(),
            nested_kvm_enabled: nested_kvm && org_state.nested_kvm_enabled(),
            ttl_seconds,
            project_spec: project_spec.clone(),
        },
        profile,
    )
    .map(Box::new)
}

/// Resolves a [`DirectWarmPreleasePlan`] in memory for the combined single-CTE
/// plain direct-warm `TX1` insert (#7140).
pub(super) fn prepare_prelease_plan_for_insert(
    inline_row: Option<Box<EnvironmentRow>>,
    plan: Option<&DirectWarmInsertPlan<'_>>,
) -> Option<DirectWarmPreleasePlan> {
    let (plan, row) = (plan?, inline_row?);
    prepare_direct_warm_prelease_plan_with_preload(
        &plan.wctx.sandbox_cfg,
        *row,
        plan.preset_template_config,
        plan.prewarm_browser,
    )
}

/// Builds a candidate generation-1 [`EnvironmentRow`] in memory from the exact
/// row inserted on the plain-create path and the locked organization flags.
pub(super) fn build_plain_inline_row(
    env: &Environment,
    org_state: &OrgQuotaState,
    runtime: &RecordedRuntime,
    project_spec: &codewire_project::ProjectSpec,
) -> Option<Box<EnvironmentRow>> {
    EnvironmentRow::from_plain_inline_create(PlainInlineEnvironmentInput {
        id: env.id.clone(),
        org_id: env.org_id.clone(),
        created_by: env.created_by.clone(),
        preset_id: env.preset_id.clone(),
        env_type: env.env_type.clone(),
        state: env.state.clone(),
        desired_state: env.desired_state.clone(),
        cpu_millicores: env.cpu_millicores,
        memory_mb: env.memory_mb,
        disk_gb: env.disk_gb,
        isolation_tier: env.isolation_tier.clone(),
        dedicated_cpu: env.dedicated_cpu,
        systemd_workspace: runtime.systemd_workspace,
        runtime_profile: runtime.profile.clone(),
        storage_layout: runtime.storage_layout,
        systemd_environments_enabled: org_state.systemd_environments_enabled(),
        nested_kvm_enabled: env.nested_kvm && org_state.nested_kvm_enabled(),
        ttl_seconds: env.ttl_seconds,
        project_spec: project_spec.clone(),
    })
    .map(Box::new)
}

/// Caller-supplied `Created` audit actor that direct-create `TX3` can commit
/// atomically alongside `creating -> running` (#7140).
#[derive(Debug, Clone)]
pub struct PendingCreatedAudit {
    actor: crate::audit::Actor,
    recorded: Arc<AtomicBool>,
}

impl PendingCreatedAudit {
    pub(crate) fn new(actor: crate::audit::Actor) -> (Self, Arc<AtomicBool>) {
        let recorded = Arc::new(AtomicBool::new(false));
        (
            Self {
                actor,
                recorded: Arc::clone(&recorded),
            },
            recorded,
        )
    }

    fn into_inline(self, env: &Environment) -> Option<InlineCreatedAudit> {
        if env.preset_id.is_some() && env.preset_name.is_none() {
            return None;
        }
        let what = crate::audit::What::Lifecycle(crate::audit::Lifecycle::Created {
            preset: env.preset_name.clone(),
            from_snapshot: None,
            forked_from_environment: None,
        });
        let event = crate::audit::Event::once(
            &env.org_id,
            &env.id,
            self.actor,
            time::OffsetDateTime::now_utc(),
            what,
        );
        Some(InlineCreatedAudit::new(event, self.recorded))
    }
}

/// Attempts the inline warm-pool create fast path for a freshly inserted
/// environment. Safe to call on every sandbox create: returns `NotCandidate`
/// in sub-millisecond time whenever no cached pre-attested warm member matches.
///
/// The async work is boxed behind a non-inlined boundary so the large worker
/// state machines never inflate `create_environment_core`'s future or stack
/// frame in unoptimized builds.
/// Whether `env` may use the Kubernetes inline warm-create fast path: only
/// Kubernetes-backed sandboxes (`env.host.is_none()`), never host-placed VMs
/// (#3609).
fn is_inline_warm_eligible_environment(env: &Environment) -> bool {
    env.env_type == "sandbox" && env.host.is_none()
}

/// Pure eligibility gate for the inline `metal-v2` create fast path (#8109).
fn is_inline_metal_v2_eligible(
    env: &Environment,
    runtime_profile: &str,
    has_metal_driver: bool,
    org_allowed: bool,
) -> bool {
    runtime_profile == RUNTIME_PROFILE_METAL_V2
        && is_inline_warm_eligible_environment(env)
        && env.isolation_tier != "confidential"
        && has_metal_driver
        && org_allowed
}

/// Whether `env` may use the inline `metal-v2` create fast path (#8109): a
/// platform-run, non-confidential `metal-v2` sandbox whose organization is
/// opted into `metal-v2` on a worker with a live `MetalDriver`.
fn is_inline_metal_v2_candidate(
    wctx: &WorkerContext,
    env: &Environment,
    runtime_profile: &str,
) -> bool {
    let (has_metal_driver, org_allowed) = wctx
        .runtime
        .as_deref()
        .map(|runtime| {
            (
                runtime.has_metal_driver(),
                runtime.metal_v2_allowed_for_org(&env.org_id),
            )
        })
        .unwrap_or((false, false));
    is_inline_metal_v2_eligible(env, runtime_profile, has_metal_driver, org_allowed)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn try_inline_warm_create(
    state: &ApiState,
    env: &Environment,
    runtime_profile: &str,
    hints: InlineCreateHints,
    prefetch: Option<Box<InlineWarmPrefetch>>,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
    pending_audit: Option<PendingCreatedAudit>,
) -> InlineWarmOutcome {
    let Some(wctx) = state.inline_worker.as_ref() else {
        return InlineWarmOutcome::NotCandidate;
    };
    if is_inline_metal_v2_candidate(wctx, env, runtime_profile) {
        return try_inline_metal_create_boxed(
            wctx,
            env,
            hints,
            prefetch,
            org_mutation_lease,
            pending_audit,
        )
        .await;
    }
    if !is_inline_warm_eligible_environment(env)
        || !wctx.sandbox_cfg.has_warm_pools_configured()
        || wctx.runtime.is_none()
    {
        return InlineWarmOutcome::NotCandidate;
    }
    try_inline_warm_create_boxed(wctx, env, prefetch, org_mutation_lease, pending_audit).await
}

#[inline(never)]
fn try_inline_metal_create_boxed<'a>(
    wctx: &'a WorkerContext,
    env: &'a Environment,
    hints: InlineCreateHints,
    prefetch: Option<Box<InlineWarmPrefetch>>,
    org_mutation_lease: Option<&'a OrganizationMutationLeaseHandle>,
    pending_audit: Option<PendingCreatedAudit>,
) -> Pin<Box<dyn Future<Output = InlineWarmOutcome> + Send + 'a>> {
    Box::pin(try_inline_metal_create_inner(
        wctx,
        env,
        hints,
        prefetch,
        org_mutation_lease,
        pending_audit,
    ))
}

#[inline(never)]
fn start_metal_inline_create<'a>(
    wctx: &'a WorkerContext,
    payload: &'a JobPayload,
    authority: &'a ActivityAuthority,
    inline: MetalInlineCreateContext<'a>,
) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<CreateHandover>>> + Send + 'a>> {
    Box::pin(try_metal_v2_inline_create(wctx, payload, authority, inline))
}

#[inline(never)]
fn start_metal_inline_snapshot_restore<'a>(
    wctx: &'a WorkerContext,
    payload: &'a JobPayload,
    authority: &'a ActivityAuthority,
    inline: MetalInlineSnapshotRestoreContext<'a>,
) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<CreateHandover>>> + Send + 'a>> {
    Box::pin(try_metal_v2_inline_snapshot_restore(
        wctx, payload, authority, inline,
    ))
}

async fn try_inline_metal_create_inner(
    wctx: &WorkerContext,
    env: &Environment,
    hints: InlineCreateHints,
    prefetch: Option<Box<InlineWarmPrefetch>>,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
    pending_audit: Option<PendingCreatedAudit>,
) -> InlineWarmOutcome {
    let accepted_at = std::time::Instant::now();
    let (
        prefetched_row,
        prefetched_template_config,
        preclaimed_run_id,
        precommitted_binding,
        prefetched_creator_git_identity,
        is_snapshot_restore,
    ) = match prefetch.map(|b| *b) {
        Some(InlineWarmPrefetch::PreClaimedMetal {
            row,
            run_id,
            preset_template_config,
            precommitted_binding,
            creator_git_identity,
        }) => (
            Some(*row),
            preset_template_config,
            Some(run_id),
            precommitted_binding,
            creator_git_identity,
            false,
        ),
        Some(InlineWarmPrefetch::MetalSnapshotRestore {
            preset_template_config,
        }) => (None, preset_template_config, None, None, None, true),
        Some(InlineWarmPrefetch::Standard {
            row,
            preset_template_config,
        }) => (
            row.map(|r| *r),
            preset_template_config,
            None,
            None,
            None,
            false,
        ),
        _ => (None, None, None, None, None, false),
    };
    let created_audit = pending_audit.and_then(|pending| pending.into_inline(env));

    let _capture_permit = if is_snapshot_restore {
        match crate::worker::metal_inline_ops::default_inline_metal_limiter().try_acquire_capture()
        {
            Some(permit) => Some(permit),
            None => return InlineWarmOutcome::FallbackToTemporal,
        }
    } else {
        None
    };

    let authority = match preclaimed_run_id {
        Some(run_id) => ActivityAuthority::from_inline_claimed(&wctx.pool, &env.id, &run_id, 1),
        None => {
            let run_id = inline_create_active_run_id(&env.id);
            // Use timestamp 1 so slight clock skew between the API pod and Temporal
            // never causes `claim_taking_over`'s `scheduled_at_unix_nanos < $4` check
            // to reject a `NeedsSetup` / `FallbackToTemporal` handoff with AuthorityLost.
            let Ok(authority) = ActivityAuthority::claim_inline_creating(
                &wctx.pool,
                &env.id,
                &run_id,
                1,
                RUNTIME_PROFILE_METAL_V2,
            )
            .await
            else {
                return InlineWarmOutcome::FallbackToTemporal;
            };
            authority
        }
    };

    let create_payload = JobPayload {
        tenant_id: env.org_id.clone(),
        resource_id: env.id.clone(),
        environment_id: env.id.clone(),
        resource_type: "sandbox".to_owned(),
        action: "environment.create".to_owned(),
        ..Default::default()
    };

    let result = if is_snapshot_restore {
        let inline = MetalInlineSnapshotRestoreContext {
            prefetched_row,
            prefetched_template_config,
            org_mutation_lease,
            created_audit,
            accepted_at,
        };
        tokio::time::timeout(
            METAL_INLINE_SNAPSHOT_RESTORE_TIMEOUT,
            start_metal_inline_snapshot_restore(wctx, &create_payload, &authority, inline),
        )
        .await
    } else {
        let inline = MetalInlineCreateContext {
            prefetched_row,
            prefetched_template_config,
            prefetched_creator_git_identity,
            has_volumes: hints.has_volumes,
            precommitted_binding,
            org_mutation_lease,
            created_audit,
            accepted_at,
            pre_inline_control_plane_ms: hints.pre_inline_control_plane_ms,
        };
        tokio::time::timeout(
            METAL_INLINE_CREATE_TIMEOUT,
            start_metal_inline_create(wctx, &create_payload, &authority, inline),
        )
        .await
    };

    finalize_inline_create_outcome(wctx, env, &authority, result, create_payload).await
}

#[inline(never)]
fn try_inline_warm_create_boxed<'a>(
    wctx: &'a WorkerContext,
    env: &'a Environment,
    prefetch: Option<Box<InlineWarmPrefetch>>,
    org_mutation_lease: Option<&'a OrganizationMutationLeaseHandle>,
    pending_audit: Option<PendingCreatedAudit>,
) -> Pin<Box<dyn Future<Output = InlineWarmOutcome> + Send + 'a>> {
    Box::pin(try_inline_warm_create_inner(
        wctx,
        env,
        prefetch,
        org_mutation_lease,
        pending_audit,
    ))
}

#[inline(never)]
fn start_preleased_direct_inline_create<'a>(
    wctx: &'a WorkerContext,
    preleased: PreLeasedDirectSlot,
    org_mutation_lease: Option<&'a OrganizationMutationLeaseHandle>,
) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<CreateHandover>>> + Send + 'a>> {
    Box::pin(try_direct_warm_create_preleased(
        wctx,
        preleased,
        org_mutation_lease,
    ))
}

#[inline(never)]
fn start_direct_inline_create<'a>(
    wctx: &'a WorkerContext,
    authority: &'a ActivityAuthority,
    env: &'a EnvironmentRow,
    intent: &'a RenderingIntent,
    target: &'a DirectWarmPoolTarget,
) -> Pin<Box<dyn Future<Output = anyhow::Result<Option<CreateHandover>>> + Send + 'a>> {
    Box::pin(try_direct_warm_create(
        wctx,
        authority,
        env,
        intent,
        Some(target),
    ))
}

#[inline(never)]
fn start_inline_setup<'a>(
    wctx: &'a WorkerContext,
    payload: &'a JobPayload,
    authority: &'a ActivityAuthority,
    handover: &'a CreateHandover,
) -> Pin<Box<dyn Future<Output = anyhow::Result<SetupAfterCreate>> + Send + 'a>> {
    Box::pin(handle_environment_setup_after_create_inline(
        wctx, payload, authority, handover,
    ))
}

async fn try_inline_warm_create_inner(
    wctx: &WorkerContext,
    env: &Environment,
    prefetch: Option<Box<InlineWarmPrefetch>>,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
    pending_audit: Option<PendingCreatedAudit>,
) -> InlineWarmOutcome {
    let Some(runtime) = wctx.runtime.as_deref() else {
        return InlineWarmOutcome::NotCandidate;
    };
    let (prefetched_row, prefetched_template_config) = match prefetch.map(|b| *b) {
        Some(InlineWarmPrefetch::PreLeasedDirect(preleased)) => {
            return finish_preleased_direct_inline_create(
                wctx,
                env,
                *preleased,
                org_mutation_lease,
                pending_audit,
            )
            .await;
        }
        Some(InlineWarmPrefetch::DirectWarmMissed) => {
            tracing::debug!(env = %env.id, "inline direct warm create skipped: no ready parked slot in insert tx");
            return InlineWarmOutcome::NotCandidate;
        }
        Some(InlineWarmPrefetch::PreClaimedMetal { .. })
        | Some(InlineWarmPrefetch::MetalSnapshotRestore { .. }) => {
            return InlineWarmOutcome::NotCandidate;
        }
        Some(InlineWarmPrefetch::Standard {
            row,
            preset_template_config,
        }) => (row, preset_template_config),
        None => (None, None),
    };

    // Freshly inserted rows have operation_generation = 0 until
    // ActivityAuthority::claim allocates generation 1 below; evaluate
    // projection selection at generation 1 for the candidate check only.
    let row = match prefetched_row {
        Some(row) => *row,
        None => match load_environment_for_candidate_generation(&wctx.pool, &env.id, 1).await {
            Ok(row) => row,
            Err(error) => {
                tracing::debug!(env = %env.id, error = %error, "inline warm create skipped: load_environment");
                return InlineWarmOutcome::NotCandidate;
            }
        },
    };
    let (image_ref, template_base) = match resolve_environment_template_config_in_memory(
        wctx.sandbox_cfg.standard_runtime.as_ref(),
        &row,
        prefetched_template_config.as_ref(),
    ) {
        Some(cfg) => cfg,
        None => match load_environment_template_config_for_runtime(
            &wctx.pool,
            wctx.sandbox_cfg.standard_runtime.as_ref(),
            &row,
        )
        .await
        {
            Ok(cfg) => cfg,
            Err(error) => {
                tracing::debug!(env = %env.id, error = %error, "inline warm create skipped: template_config");
                return InlineWarmOutcome::NotCandidate;
            }
        },
    };
    let intent = match environment_rendering_intent(
        &image_ref,
        &template_base,
        &row,
        row.operation_generation,
    ) {
        Ok(intent) => intent,
        Err(error) => {
            tracing::debug!(env = %env.id, error = %error, "inline warm create skipped: rendering_intent");
            return InlineWarmOutcome::NotCandidate;
        }
    };
    if let Err(reason) = pool_route::pool_candidate(&wctx.sandbox_cfg, &row, &image_ref, &intent) {
        tracing::debug!(env = %env.id, reason = reason.as_str(), "inline warm create skipped: pool_candidate");
        return InlineWarmOutcome::NotCandidate;
    }
    let placement = Placement::new(&wctx.sandbox_cfg.sandbox_namespace);
    let Some(target) = match_direct_warm_pool(&wctx.sandbox_cfg, &row, &image_ref, &intent) else {
        return InlineWarmOutcome::NotCandidate;
    };
    if !has_ready_direct_slot(&wctx.pool, &target).await {
        tracing::debug!(env = %env.id, "inline direct warm create skipped: no ready parked slot");
        return InlineWarmOutcome::NotCandidate;
    }
    if let Err(error) = runtime.ensure_placement(&placement).await {
        tracing::debug!(env = %env.id, error = %error, "inline warm create skipped: ensure_placement");
        return InlineWarmOutcome::NotCandidate;
    }

    let run_id = inline_create_active_run_id(&env.id);
    // Use timestamp 1 so slight clock skew between the API pod and Temporal
    // never causes `claim_taking_over`'s `scheduled_at_unix_nanos < $4` check
    // to reject a `NeedsSetup` / `FallbackToTemporal` handoff with AuthorityLost.
    let Ok(authority) = ActivityAuthority::claim_inline_creating(
        &wctx.pool,
        &env.id,
        &run_id,
        1,
        &wctx.sandbox_cfg.sandbox_namespace,
    )
    .await
    else {
        return InlineWarmOutcome::FallbackToTemporal;
    };

    let mut row = row;
    row.state = "creating".to_owned();
    let create_payload = JobPayload {
        tenant_id: env.org_id.clone(),
        resource_id: env.id.clone(),
        environment_id: env.id.clone(),
        resource_type: "sandbox".to_owned(),
        action: "environment.create".to_owned(),
        ..Default::default()
    };

    let result = tokio::time::timeout(
        DIRECT_INLINE_WARM_TIMEOUT,
        start_direct_inline_create(wctx, &authority, &row, &intent, &target),
    )
    .await;

    finalize_inline_create_outcome(wctx, env, &authority, result, create_payload).await
}

async fn finish_preleased_direct_inline_create(
    wctx: &WorkerContext,
    env: &Environment,
    mut preleased: PreLeasedDirectSlot,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
    pending_audit: Option<PendingCreatedAudit>,
) -> InlineWarmOutcome {
    preleased.created_audit = pending_audit.and_then(|pending| pending.into_inline(env));
    let authority = preleased.authority.clone();
    let create_payload = JobPayload {
        tenant_id: env.org_id.clone(),
        resource_id: env.id.clone(),
        environment_id: env.id.clone(),
        resource_type: "sandbox".to_owned(),
        action: "environment.create".to_owned(),
        ..Default::default()
    };
    let result = tokio::time::timeout(
        DIRECT_INLINE_WARM_TIMEOUT,
        start_preleased_direct_inline_create(wctx, preleased, org_mutation_lease),
    )
    .await;
    finalize_inline_create_outcome(wctx, env, &authority, result, create_payload).await
}

async fn finalize_inline_create_outcome(
    wctx: &WorkerContext,
    env: &Environment,
    authority: &ActivityAuthority,
    result: Result<anyhow::Result<Option<CreateHandover>>, tokio::time::error::Elapsed>,
    create_payload: JobPayload,
) -> InlineWarmOutcome {
    let mut inline_claim_done_in_tx3 = false;
    let mut tx3_api_snapshot: Option<DirectCreateApiSnapshot> = None;
    let mut inline_exec_target: Option<Box<crate::api::proxy::SandboxTarget>> = None;
    let mut inline_timing: Option<InlineCreateTiming> = None;
    let build_exec_target = |handover: &CreateHandover| {
        if env.isolation_tier == crate::sandbox::template::RUNTIME_PROFILE_CONFIDENTIAL {
            return None;
        }
        handover
            .proven_runtime_target()
            .map(|(namespace, pod_name, pod_ip, pod_uid)| {
                Box::new(crate::api::proxy::SandboxTarget {
                    environment_id: env.id.clone(),
                    namespace: namespace.to_owned(),
                    pod_name: pod_name.to_owned(),
                    pod_ip: pod_ip.to_owned(),
                    isolation_tier: env.isolation_tier.clone(),
                    node_name: String::new(),
                    daemon_binding: Some((
                        pod_uid.to_owned(),
                        crate::worker::environment_auth::WorkspaceCredentialScope::Pod,
                    )),
                })
            })
    };
    let outcome = match result {
        Ok(Ok(Some(handover))) if handover.setup_completed() => {
            inline_claim_done_in_tx3 = handover.inline_claim_marked_done();
            tx3_api_snapshot = handover.api_snapshot().cloned();
            inline_exec_target = build_exec_target(&handover);
            inline_timing = handover.inline_timing();
            InlineWarmOutcome::Completed {
                environment: None,
                exec_target: None,
                timing: inline_timing,
            }
        }
        Ok(Ok(Some(handover))) if handover.needs_durable_setup() => {
            inline_claim_done_in_tx3 = handover.inline_claim_marked_done();
            inline_timing = handover.inline_timing();
            InlineWarmOutcome::NeedsSetup {
                timing: inline_timing,
            }
        }
        Ok(Ok(Some(handover))) => {
            inline_timing = handover.inline_timing();
            let setup_payload = JobPayload {
                action: "environment.setup".to_owned(),
                ..create_payload
            };
            match tokio::time::timeout(
                INLINE_SETUP_TIMEOUT,
                start_inline_setup(wctx, &setup_payload, authority, &handover),
            )
            .await
            {
                Ok(Ok(SetupAfterCreate::Ran)) => {
                    inline_exec_target = build_exec_target(&handover);
                    InlineWarmOutcome::Completed {
                        environment: None,
                        exec_target: None,
                        timing: inline_timing,
                    }
                }
                Ok(Ok(SetupAfterCreate::Deferred)) => InlineWarmOutcome::NeedsSetup {
                    timing: inline_timing,
                },
                Ok(Err(error)) if is_authority_lost(&error) => InlineWarmOutcome::Completed {
                    environment: None,
                    exec_target: None,
                    timing: inline_timing,
                },
                Ok(Err(error)) => {
                    tracing::warn!(env = %env.id, error = %format!("{error:#}"), "inline warm setup failed; falling back to Temporal");
                    InlineWarmOutcome::FallbackToTemporal
                }
                Err(_) => {
                    tracing::warn!(env = %env.id, "inline warm setup timed out; falling back to Temporal");
                    InlineWarmOutcome::FallbackToTemporal
                }
            }
        }
        Ok(Ok(None)) => InlineWarmOutcome::FallbackToTemporal,
        Ok(Err(error)) if is_authority_lost(&error) => InlineWarmOutcome::Completed {
            environment: None,
            exec_target: None,
            timing: None,
        },
        Ok(Err(error)) => {
            tracing::debug!(env = %env.id, error = %format!("{error:#}"), "inline warm create fell back to Temporal");
            InlineWarmOutcome::FallbackToTemporal
        }
        Err(_) => {
            tracing::warn!(env = %env.id, "inline warm create timed out; falling back to Temporal");
            InlineWarmOutcome::FallbackToTemporal
        }
    };

    if matches!(outcome, InlineWarmOutcome::Completed { .. }) {
        if inline_claim_done_in_tx3 {
            if let Some(updated) = tx3_api_snapshot
                .as_ref()
                .filter(|_| env.network.is_none() && env.tailscale.is_none())
                .and_then(|snapshot| apply_tx3_completion_snapshot(env, snapshot))
            {
                return InlineWarmOutcome::Completed {
                    environment: Some(Box::new(updated)),
                    exec_target: inline_exec_target,
                    timing: inline_timing,
                };
            }
            return match crate::api::create::load_api_environment(&wctx.pool, &env.id).await {
                Ok(updated) => InlineWarmOutcome::Completed {
                    environment: updated.map(Box::new),
                    exec_target: inline_exec_target,
                    timing: inline_timing,
                },
                Err(error) => {
                    tracing::warn!(
                        env = %env.id,
                        error = %format!("{error:?}"),
                        "failed to reload environment after inline TX3 completion"
                    );
                    InlineWarmOutcome::Completed {
                        environment: None,
                        exec_target: inline_exec_target,
                        timing: inline_timing,
                    }
                }
            };
        }
        match finish_inline_create_and_load_api_environment(&wctx.pool, authority).await {
            Ok(updated) => {
                return InlineWarmOutcome::Completed {
                    environment: updated.map(Box::new),
                    exec_target: inline_exec_target,
                    timing: inline_timing,
                };
            }
            Err(error) => {
                tracing::warn!(
                    env = %env.id,
                    error = %format!("{error:?}"),
                    "failed to finalize inline warm create and reload environment"
                );
                if let Err(done_error) = authority.mark_inline_create_done().await {
                    tracing::warn!(
                        env = %env.id,
                        error = %format!("{done_error:#}"),
                        "failed to mark inline warm create done"
                    );
                }
                return InlineWarmOutcome::Completed {
                    environment: None,
                    exec_target: inline_exec_target,
                    timing: inline_timing,
                };
            }
        }
    }
    if !inline_claim_done_in_tx3 && let Err(error) = authority.mark_inline_create_done().await {
        tracing::warn!(env = %env.id, error = %format!("{error:#}"), "failed to mark inline warm create done");
    }
    outcome
}

/// Applies the committed TX3 snapshot onto the freshly inserted `Environment`
/// so inline direct-warm creates avoid a redundant post-TX3 11-table
/// `LEFT JOIN` reload (`load_api_environment`) while maintaining exact response
/// field parity (#7140).
pub(super) fn apply_tx3_completion_snapshot(
    env: &Environment,
    snapshot: &DirectCreateApiSnapshot,
) -> Option<Environment> {
    let operation_generation = u64::try_from(snapshot.operation_generation).ok()?;
    let mut updated = env.clone();
    updated.state = "running".to_owned();
    updated.error_reason = None;
    updated.error_code = None;
    updated.state_changed_at = format_time(snapshot.state_changed_at);
    updated.started_at = snapshot.started_at.map(format_time);
    updated.stopped_at = None;
    updated.shutdown_at = shutdown_deadline_string(snapshot.shutdown_at);
    updated.operation_generation = operation_generation;
    updated.setup_phase = snapshot.setup_phase;
    updated.setup_complete = snapshot.setup_complete;
    updated.setup_error = None;
    if let Some(policy) = updated.network_policy.as_mut() {
        match EnforcementView::from_raw(&snapshot.egress_enforcement, &policy.digest) {
            Ok(enforcement) => policy.enforcement = enforcement,
            Err(error) => {
                tracing::error!(%error, "environment network policy selection does not decode");
                updated.network_policy = None;
            }
        }
    }
    Some(updated)
}

/// Marks an active inline warm-create claim done and reloads the published API
/// environment row in one round trip on one connection.
pub(super) async fn finish_inline_create_and_load_api_environment(
    pool: &sqlx::PgPool,
    authority: &ActivityAuthority,
) -> AppResult<Option<Environment>> {
    let Some((generation, active, done)) = authority.inline_create_done_transition() else {
        return crate::api::create::load_api_environment(pool, authority.environment_id()).await;
    };
    let sql = format!(
        r#"WITH claim_done AS (
               UPDATE environment_operation_generation_claims
                  SET workflow_run_id = $4
                WHERE environment_id = $1
                  AND generation = $2
                  AND workflow_run_id = $3
           )
           SELECT {ENV_SELECT_COLS}
             FROM environments e
             {ENV_SELECT_JOINS}
            WHERE e.id = $1"#
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(authority.environment_id())
        .bind(generation)
        .bind(active)
        .bind(&done)
        .fetch_optional(pool)
        .await?;
    Ok(row.as_ref().map(scan_environment).transpose()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size_of_return4<A, B, C, D, R>(_: fn(A, B, C, D) -> R) -> usize {
        std::mem::size_of::<R>()
    }

    fn size_of_return7<A, B, C, D, E, F, G, R>(_: fn(A, B, C, D, E, F, G) -> R) -> usize {
        std::mem::size_of::<R>()
    }

    /// Regression guard: `create_environment_core` and `try_inline_warm_create`
    /// run inside unoptimized test-archive builds on Tokio's 2 MiB worker
    /// stacks, so the inline warm-create worker futures must stay boxed behind
    /// `#[inline(never)]` boundaries instead of inflating the request future.
    #[test]
    fn inline_warm_and_create_futures_stay_bounded_on_the_stack() {
        let create_core_bytes = size_of_return4(crate::api::create::create_environment_core);
        let inline_bytes = size_of_return7(try_inline_warm_create);
        assert!(
            create_core_bytes < 16 * 1024,
            "create_environment_core future grew to {create_core_bytes} bytes"
        );
        assert!(
            inline_bytes < 1024,
            "try_inline_warm_create future grew to {inline_bytes} bytes"
        );
    }

    fn sample_plain_environment() -> Environment {
        Environment {
            id: "env-tx3-1".to_owned(),
            org_id: "org-1".to_owned(),
            created_by: "user-1".to_owned(),
            visibility: crate::api::environments::EnvironmentVisibility::Private,
            desktop_wallpaper: Default::default(),
            cache_scope: None,
            volumes: Vec::new(),
            preset_id: None,
            env_type: "sandbox".to_owned(),
            name: Some("env-abcd".to_owned()),
            state: "creating".to_owned(),
            desired_state: "started".to_owned(),
            wait_stage: None,
            wait_reason: None,
            error_reason: Some("stale-reason".to_owned()),
            error_code: Some("stale-code".to_owned()),
            stop_reason: None,
            idle_stop_seconds: 1800,
            idle_stop_at: None,
            idle_suspend_seconds: 0,
            suspended_at: None,
            idle_hibernate_seconds: 0,
            hibernated_at: None,
            hibernate_reason: None,
            hibernate_fallback_reason: None,
            restarted_at: None,
            restart_cause: None,
            host: None,
            recoverable: false,
            state_changed_at: "2026-12-08T08:00:00Z".to_owned(),
            retry_count: 0,
            setup_phase: 0,
            setup_complete: false,
            operation_generation: 0,
            source_selection: None,
            setup_error: Some("stale-setup-error".to_owned()),
            ttl_seconds: Some(3600),
            shutdown_at: Some("2026-12-08T09:00:00Z".to_owned()),
            cpu_millicores: 1000,
            memory_mb: 1024,
            disk_gb: 120,
            isolation_tier: "standard".to_owned(),
            dedicated_cpu: false,
            nested_kvm: false,
            max_cost_nano_usd: None,
            budget_action: None,
            cumulative_cost_nano_usd: 0,
            budget_exceeded_at: None,
            total_running_seconds: 0,
            created_at: "2026-12-08T08:00:00Z".to_owned(),
            started_at: None,
            stopped_at: Some("2026-12-08T07:59:00Z".to_owned()),
            destroyed_at: None,
            protected: false,
            deletion_requested_at: None,
            deletion_grace_until: None,
            preset_name: None,
            network: None,
            network_state: None,
            network_failure: None,
            network_access: None,
            ports: Vec::new(),
            network_policy: Some(crate::api::network_policies::EnvironmentPolicyView::unselected()),
            tailscale: None,
            labels: Default::default(),
            parent_environment_id: None,
            root_environment_id: None,
            spawn_depth: 0,
            spawn_max_depth: 0,
            spawn_max_children: 0,
            region: "eu".to_owned(),
            cell_id: "eu-1".to_owned(),
            vmm: None,
        }
    }

    #[test]
    fn apply_tx3_completion_snapshot_updates_all_committed_fields_and_enforcement() {
        use crate::api::network_policies::{
            EnforcedRevision, FailedClosedReason, RawEgressEnforcement,
        };
        use codewire_egress_policy::BuiltinPolicy;

        let env = sample_plain_environment();
        let state_changed_at =
            codewire_orchestration_core::time_util::parse_primitive_iso_or_space(
                "2026-12-08T08:01:02",
            )
            .unwrap();
        let started_at = state_changed_at;
        let shutdown_at = codewire_orchestration_core::time_util::parse_primitive_iso_or_space(
            "2026-12-08T09:01:02.123456",
        )
        .unwrap();

        // 1. Fresh bind grace with no enforcement row yet -> Enforcing(None).
        let snap_pending = DirectCreateApiSnapshot {
            state_changed_at,
            started_at: Some(started_at),
            shutdown_at: Some(shutdown_at),
            operation_generation: 1,
            setup_phase: 2,
            setup_complete: true,
            egress_enforcement: RawEgressEnforcement {
                lockdown_refused: Some(false),
                state: None,
                fresh: None,
                bind_pending: true,
                detail: None,
                revision: None,
                digest: None,
                reported_at: None,
            },
        };
        let updated = apply_tx3_completion_snapshot(&env, &snap_pending).unwrap();
        assert_eq!(updated.state, "running");
        assert_eq!(updated.error_reason, None);
        assert_eq!(updated.error_code, None);
        assert_eq!(updated.setup_error, None);
        assert_eq!(updated.stopped_at, None);
        assert_eq!(updated.state_changed_at, "2026-12-08T08:01:02Z");
        assert_eq!(updated.started_at.as_deref(), Some("2026-12-08T08:01:02Z"));
        assert_eq!(
            updated.shutdown_at.as_deref(),
            Some("2026-12-08T09:01:02.123456Z")
        );
        assert_eq!(updated.operation_generation, 1);
        assert_eq!(updated.setup_phase, 2);
        assert!(updated.setup_complete);
        assert_eq!(
            updated.network_policy.as_ref().unwrap().enforcement,
            EnforcementView::Enforcing(None)
        );

        // 2. Fresh matching enforcement report -> Enforced(EnforcedRevision).
        let open_digest = BuiltinPolicy::Open.compile().digest().as_bytes().to_vec();
        let reported_at = started_at.assume_utc();
        let snap_enforced = DirectCreateApiSnapshot {
            egress_enforcement: RawEgressEnforcement {
                lockdown_refused: Some(false),
                state: Some("enforced".to_owned()),
                fresh: Some(true),
                bind_pending: true,
                detail: None,
                revision: Some(0),
                digest: Some(open_digest),
                reported_at: Some(reported_at),
            },
            ..snap_pending.clone()
        };
        let enforced = apply_tx3_completion_snapshot(&env, &snap_enforced).unwrap();
        assert_eq!(
            enforced.network_policy.as_ref().unwrap().enforcement,
            EnforcementView::Enforced(EnforcedRevision {
                revision: 0,
                digest: BuiltinPolicy::Open.digest_hex().to_owned(),
                at: reported_at,
            })
        );

        // 3. Lockdown refusal always takes precedence over bind_pending.
        let snap_refused = DirectCreateApiSnapshot {
            egress_enforcement: RawEgressEnforcement {
                lockdown_refused: Some(true),
                bind_pending: true,
                ..Default::default()
            },
            ..snap_pending.clone()
        };
        let refused = apply_tx3_completion_snapshot(&env, &snap_refused).unwrap();
        assert_eq!(
            refused.network_policy.as_ref().unwrap().enforcement,
            EnforcementView::FailedClosed(FailedClosedReason::LockdownNotApplied)
        );

        // 4. Negative generation fails closed (caller falls back to load_api_environment).
        let mut bad_gen = snap_pending;
        bad_gen.operation_generation = -1;
        assert!(apply_tx3_completion_snapshot(&env, &bad_gen).is_none());
    }

    #[test]
    fn host_placed_environments_are_never_inline_warm_candidates() {
        let mut env = sample_plain_environment();
        assert!(is_inline_warm_eligible_environment(&env));
        env.host = Some(crate::api::environments::EnvironmentHost {
            id: "host-1".to_owned(),
            name: "build-box".to_owned(),
        });
        // Regression guard for #3609: a host-placed environment must never
        // enter the Kubernetes inline warm-create fast path.
        assert!(!is_inline_warm_eligible_environment(&env));
    }

    #[test]
    fn inline_metal_v2_eligibility_gates_profile_host_isolation_driver_and_org() {
        let env = sample_plain_environment();
        assert!(is_inline_metal_v2_eligible(
            &env,
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));
        assert!(!is_inline_metal_v2_eligible(&env, "standard", true, true));
        assert!(!is_inline_metal_v2_eligible(&env, "", true, true));
        assert!(!is_inline_metal_v2_eligible(
            &env,
            RUNTIME_PROFILE_METAL_V2,
            false,
            true
        ));
        assert!(!is_inline_metal_v2_eligible(
            &env,
            RUNTIME_PROFILE_METAL_V2,
            true,
            false
        ));

        let mut confidential = sample_plain_environment();
        confidential.isolation_tier = "confidential".to_owned();
        assert!(!is_inline_metal_v2_eligible(
            &confidential,
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));

        let mut hosted = sample_plain_environment();
        hosted.host = Some(crate::api::environments::EnvironmentHost {
            id: "host-1".to_owned(),
            name: "build-box".to_owned(),
        });
        assert!(!is_inline_metal_v2_eligible(
            &hosted,
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));
    }

    #[test]
    fn metal_v2_fast_insert_eligibility_covers_no_profile_and_profile_and_rejects_ineligible() {
        let plain = CreateEnvironmentBody::default();
        assert!(is_metal_v2_fast_insert_eligible(
            &plain,
            "standard",
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));

        // Credentialed (--profile) non-confidential metal-v2 create is eligible (#8613).
        let mut with_profile = CreateEnvironmentBody::default();
        with_profile.project_spec.credentials = Some(codewire_project::CredentialBinding {
            profile: "default".to_owned(),
        });
        assert!(is_metal_v2_fast_insert_eligible(
            &with_profile,
            "standard",
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));

        // Non-metal-v2, confidential, missing driver, or disallowed org are excluded.
        assert!(!is_metal_v2_fast_insert_eligible(
            &plain, "standard", "standard", true, true
        ));
        assert!(!is_metal_v2_fast_insert_eligible(
            &plain,
            "confidential",
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));
        assert!(!is_metal_v2_fast_insert_eligible(
            &plain,
            "standard",
            RUNTIME_PROFILE_METAL_V2,
            false,
            true
        ));
        assert!(!is_metal_v2_fast_insert_eligible(
            &plain,
            "standard",
            RUNTIME_PROFILE_METAL_V2,
            true,
            false
        ));

        // Snapshot, host placement, secrets, network, network_policy, and tailscale are excluded.
        let mut with_snapshot = plain.clone();
        with_snapshot.source_snapshot_id = Some("snap-1".to_owned());
        assert!(!is_metal_v2_fast_insert_eligible(
            &with_snapshot,
            "standard",
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));

        let mut with_host = plain.clone();
        with_host.placement_host = Some("host-1".to_owned());
        assert!(!is_metal_v2_fast_insert_eligible(
            &with_host,
            "standard",
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));

        let mut with_secrets = with_profile.clone();
        with_secrets.project_spec.secrets.project = "proj-1".to_owned();
        assert!(!is_metal_v2_fast_insert_eligible(
            &with_secrets,
            "standard",
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));

        let mut with_network = plain.clone();
        with_network.network = Some("mesh-1".to_owned());
        assert!(!is_metal_v2_fast_insert_eligible(
            &with_network,
            "standard",
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));

        let mut with_policy = plain;
        with_policy.network_policy = Some("restricted".to_owned());
        assert!(!is_metal_v2_fast_insert_eligible(
            &with_policy,
            "standard",
            RUNTIME_PROFILE_METAL_V2,
            true,
            true
        ));
    }
}
