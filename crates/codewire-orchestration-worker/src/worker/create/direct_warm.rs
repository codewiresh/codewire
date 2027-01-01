//! Direct warm-Pod create fast path (#7060).
//!
//! When `CODEWIRE_DIRECT_WARM_POOL=true`, creates matching a configured
//! `(shape, runtime_profile)` direct warm pool lease a pre-attested, daemon-
//! parked Pod+PVC slot atomically via `FOR UPDATE SKIP LOCKED` in Postgres,
//! stamp the 3 identity labels in parallel with `ensure_access_for_create`
//! (1 K8s RTT), commit the Pod-scoped binding + in-process wakeup, prove SSH
//! access directly on `pod_ip`, and commit `creating -> running` in one pass.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, Patch, PatchParams};
use tokio::sync::{Semaphore, watch};

use super::super::activity_authority::{
    ActivityAuthority, await_external_mutation, is_authority_lost,
};
use super::super::env_data::{BackendRow, EnvironmentRow};
use super::super::env_log::emit_authoritative_environment_log_for_states;
use super::super::environment_auth::WorkspaceCredentialScope;
use super::super::lifecycle::{direct as direct_lifecycle, start_runtime_is_ready};
use super::super::start_timing::{
    duration_ms, record_create_milestone, since_accepted, start_profile, with_since_accepted,
};
use super::super::warm_pool::notify_direct_pool_refill;
use super::super::workspace_binding::{
    BindingRecord, CapturedBootstrap, WriteOutcome,
    fast_bind::{FoldedBindLog, record_bind_log_in_tx},
    pod_scope_capture, pre_wake_leased_standard_pod, wake_bound_standard_pod_until_ready,
    write_binding_with_plain_interception_and_log,
};
use super::{
    ACCESS_READY_STARTED_MESSAGE, CREATE_MUTATION_STATES, CreateHandover, SandboxWorkerCfg,
    duration_meta, elapsed_meta, observe_create_stage, pool_route, record_error,
    validate_template_metadata,
};
use crate::lifecycle::{PgLifecycleStore, Service};
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::kubernetes::warm_pools;
use crate::runtime::{
    BoundPodHint, DeferredDaemonServiceOp, DirectPodAttestationExpectation, Placement,
    PostBindAccess, PreBindAccess, RenderingIntent, RuntimeAccess, RuntimeDriver, RuntimeProbe,
};
use crate::sandbox::client::retry_paced_k8s_mutation;
use crate::sandbox::direct_pool::{
    direct_claim_name, identity_label_json_patch,
    store::{
        WarmPoolSlotRow, has_ready_parked_slot, lease_ready_slot_in_tx,
        load_slot_for_environment_in_tx,
    },
};
use crate::sandbox::host_keys::RecordedHostKeys;
use crate::sandbox::runtime_config::WARM_POOL_PRELOAD_BROWSER;
use crate::sandbox::template::render_sandbox_template;
use crate::sandbox::warm_pool::{
    RolloutFamilyKey, configured_rollout_epoch, pool_revision, pool_rollout_family,
    previous_pool_rollout_family, shape_label,
};
use crate::start_metrics::StartProfile;
use crate::start_metrics::{CreateMilestone, StartPath, StartStage};
use crate::worker::WorkerContext;
use prometheus::{IntCounterVec, Opts, register_int_counter_vec};

static ROLLOUT_FALLBACK_LEASES: OnceLock<IntCounterVec> = OnceLock::new();

pub(crate) fn record_rollout_fallback_lease_if_stale(
    target: &DirectWarmPoolTarget,
    slot: &WarmPoolSlotRow,
    env_id: &str,
) {
    if slot.pool_revision != target.pool_revision {
        ROLLOUT_FALLBACK_LEASES
            .get_or_init(|| {
                register_int_counter_vec!(
                    Opts::new(
                        "codewire_warm_pool_rollout_fallback_leases_total",
                        "Direct warm-Pod leases satisfied by a compatible N-1 rollout_family slot while the new release warms."
                    ),
                    &["shape", "profile"]
                )
                .expect("rollout fallback leases metric registration must be unique")
            })
            .with_label_values(&[&target.shape, &target.runtime_profile])
            .inc();
        tracing::info!(
            env = %env_id,
            slot = %slot.pod_name,
            leased_pool = %slot.pool_name,
            target_pool = %target.pool_name,
            shape = %target.shape,
            profile = %target.runtime_profile,
            "create: leased compatible N-1 rollout warm-Pod slot"
        );
    }
}

mod atomic_lease;
mod tx3;

#[cfg(test)]
pub(super) use atomic_lease::claim_and_lease_direct_slot_for_target_in_tx;
pub use atomic_lease::{
    DirectWarmInsertLease, DirectWarmPreleasePlan, InlineCreatedAudit, PreLeasedDirectSlot,
    prepare_direct_warm_prelease_plan, prepare_direct_warm_prelease_plan_with_preload,
    record_preleased_direct_slot_committed, try_claim_and_lease_direct_slot_in_tx,
    try_claim_and_lease_direct_slot_in_tx_with_preload,
};
pub(super) use tx3::{
    DeferredMetalInlineBinding, DirectCreateTx3Input, DirectCreateTx3Outcome,
    InlineInterceptionNotReady, SinglePassCreateTarget, SinglePassCreateTx3Input,
    commit_direct_create_tx3, commit_single_pass_create_tx3,
};
#[cfg(test)]
use tx3::{DirectCreateCommitEntries, can_fast_path_noop_setup};
use tx3::{DirectDaemonRead, prove_direct_warm_access};

use codewire_server_core::org_deletion::OrganizationMutationLeaseHandle;

/// Resolved direct warm-pool key for one create candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectWarmPoolTarget {
    pub shape: String,
    pub runtime_profile: String,
    pub pool_name: String,
    pub pool_revision: String,
    pub rollout_family: String,
    pub previous_rollout_family: String,
}

/// Match an environment create against the configured direct warm pools
/// (including seeded public OCI image warm-Pod pools from
/// `CODEWIRE_OCI_IMAGE_CACHE_SPEC`), requiring exact rendering-revision
/// equality between the environment's own rendering and the pool's
/// identity-free rendering.
pub fn match_direct_warm_pool(
    cfg: &SandboxWorkerCfg,
    env: &EnvironmentRow,
    image_ref: &str,
    intent: &RenderingIntent,
) -> Option<DirectWarmPoolTarget> {
    if env.runtime_profile == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        || intent.runtime_profile == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
    {
        return None;
    }
    let namespace = cfg.sandbox_namespace.trim();
    if namespace.is_empty() {
        return None;
    }
    let render_cfg = KubernetesRenderConfig::from(cfg);
    match pool_route::pool_candidate(cfg, env, image_ref, intent) {
        Ok(wanted) => {
            let desired = warm_pools::render_pool(&render_cfg, namespace, &wanted).ok()?;
            let own_opts = render_cfg.environment(intent).ok()?;
            let own_rev = pool_revision(&render_sandbox_template(namespace, &own_opts)["spec"]);
            if own_rev != desired.objects.revision {
                return None;
            }
            let runtime_profile = own_opts.runtime_profile_spec().profile;
            let epoch = configured_rollout_epoch();
            let rollout_family = pool_rollout_family(&RolloutFamilyKey {
                shape: wanted.configured.shape,
                runtime_profile: &runtime_profile,
                preload: wanted.prewarm_browser.then_some(WARM_POOL_PRELOAD_BROWSER),
                seeded_image_ref: None,
                security_epoch: &epoch,
            });
            let previous_rollout_family = previous_pool_rollout_family(
                &desired.objects.template["spec"],
                &runtime_profile,
                &epoch,
            );
            Some(DirectWarmPoolTarget {
                shape: shape_label(wanted.configured.shape),
                runtime_profile,
                pool_name: desired.objects.name,
                pool_revision: desired.objects.revision,
                rollout_family,
                previous_rollout_family,
            })
        }
        Err(pool_route::ColdReason::Image) => {
            match_seeded_oci_direct_warm_pool(cfg, &render_cfg, namespace, env, image_ref, intent)
        }
        Err(_) => None,
    }
}

fn match_seeded_oci_direct_warm_pool(
    cfg: &SandboxWorkerCfg,
    render_cfg: &KubernetesRenderConfig,
    namespace: &str,
    env: &EnvironmentRow,
    image_ref: &str,
    intent: &RenderingIntent,
) -> Option<DirectWarmPoolTarget> {
    use crate::sandbox::direct_pool::oci_cache::{
        configured_oci_cache_config, match_seeded_oci_warm_image, primary_standard_oci_warm_shape,
        render_seeded_oci_warm_pool_opts,
    };
    use crate::sandbox::template::RUNTIME_PROFILE_STANDARD;
    use crate::sandbox::warm_pool::ConfiguredShape;

    if env.isolation_tier != RUNTIME_PROFILE_STANDARD
        || env.source_snapshot_id.is_some()
        || intent.identity.source_snapshot_id.is_some()
        || (env.dedicated_cpu
            && cfg.cpu_sharing_ratio != crate::sandbox::template::CpuSharingRatio::NONE)
        || !super::workspace_binding_configured(cfg)
    {
        return None;
    }
    let sr = cfg.standard_runtime.as_ref()?;
    let cache_cfg = configured_oci_cache_config()?;
    let canonical = match_seeded_oci_warm_image(&cache_cfg, image_ref)?;
    if !sr.uses_oci_pull(&canonical) {
        return None;
    }
    let resolved = cfg.configured_warm_pools().ok()??;
    let primary_shape = primary_standard_oci_warm_shape(
        resolved
            .pools
            .iter()
            .map(|entry| (entry.configured, entry.profile.as_deref())),
        cfg.runtime_profile.trim(),
    )?;
    if intent.shape != primary_shape {
        return None;
    }

    let mut own_opts = render_cfg.environment(intent).ok()?;
    if own_opts.runtime_profile_spec().profile != RUNTIME_PROFILE_STANDARD
        || own_opts.workspace_source_snapshot.is_some()
    {
        return None;
    }
    // Canonicalize public OCI image aliases (e.g. `ubuntu:24.04` ->
    // `docker.io/library/ubuntu:24.04`) so they match the seeded pool revision.
    own_opts.image = canonical.clone();

    let pool_opts = render_seeded_oci_warm_pool_opts(render_cfg, primary_shape, &canonical).ok()?;
    let synthetic_wanted = crate::runtime::WantedPool {
        configured: ConfiguredShape {
            shape: primary_shape,
            members: cache_cfg.warm_members,
        },
        profile: Some(RUNTIME_PROFILE_STANDARD.to_owned()),
        prewarm_browser: false,
        allow_unpinned_images: cfg.allow_diagnostic_runtime,
    };
    let desired = warm_pools::render_pool_from(namespace, &pool_opts, &synthetic_wanted).ok()?;
    let own_rev = pool_revision(&render_sandbox_template(namespace, &own_opts)["spec"]);
    if own_rev != desired.objects.revision {
        return None;
    }
    let epoch = configured_rollout_epoch();
    let rollout_family = pool_rollout_family(&RolloutFamilyKey {
        shape: primary_shape,
        runtime_profile: RUNTIME_PROFILE_STANDARD,
        preload: None,
        seeded_image_ref: Some(canonical.as_str()),
        security_epoch: &epoch,
    });
    let previous_rollout_family = previous_pool_rollout_family(
        &desired.objects.template["spec"],
        RUNTIME_PROFILE_STANDARD,
        &epoch,
    );
    Some(DirectWarmPoolTarget {
        shape: shape_label(primary_shape),
        runtime_profile: RUNTIME_PROFILE_STANDARD.to_owned(),
        pool_name: desired.objects.name,
        pool_revision: desired.objects.revision,
        rollout_family,
        previous_rollout_family,
    })
}

/// Fast DB existence check before entering the inline direct warm-create path.
pub async fn has_ready_direct_slot(pool: &sqlx::PgPool, target: &DirectWarmPoolTarget) -> bool {
    has_ready_parked_slot(
        pool,
        &target.shape,
        &target.runtime_profile,
        &target.pool_name,
        &target.pool_revision,
        &target.rollout_family,
        &target.previous_rollout_family,
    )
    .await
    .unwrap_or(false)
}

/// Returns the first configured active `preload: "browser"` direct warm pool's
/// shape and rendered target (#7566), or `None` when none is configured.
pub fn configured_browser_prewarm_pool(
    cfg: &SandboxWorkerCfg,
) -> Option<(
    crate::sandbox::warm_pool::WorkspaceShape,
    DirectWarmPoolTarget,
)> {
    let namespace = cfg.sandbox_namespace.trim();
    if namespace.is_empty() {
        return None;
    }
    let resolved = cfg.configured_warm_pools().ok()??;
    let entry = resolved
        .pools
        .into_iter()
        .find(|entry| entry.prewarm_browser && entry.configured.members > 0)?;
    let wanted = crate::runtime::WantedPool {
        configured: entry.configured,
        profile: entry.profile,
        prewarm_browser: true,
        allow_unpinned_images: cfg.allow_diagnostic_runtime,
    };
    let render_cfg = KubernetesRenderConfig::from(cfg);
    let desired = warm_pools::render_pool(&render_cfg, namespace, &wanted).ok()?;
    let epoch = configured_rollout_epoch();
    let rollout_family = pool_rollout_family(&RolloutFamilyKey {
        shape: wanted.configured.shape,
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD,
        preload: Some(WARM_POOL_PRELOAD_BROWSER),
        seeded_image_ref: None,
        security_epoch: &epoch,
    });
    let previous_rollout_family = previous_pool_rollout_family(
        &desired.objects.template["spec"],
        crate::sandbox::template::RUNTIME_PROFILE_STANDARD,
        &epoch,
    );
    let target = DirectWarmPoolTarget {
        shape: shape_label(wanted.configured.shape),
        runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD.to_owned(),
        pool_name: desired.objects.name,
        pool_revision: desired.objects.revision,
        rollout_family,
        previous_rollout_family,
    };
    Some((wanted.configured.shape, target))
}

/// Attempt to satisfy a create from a direct warm-Pod pool (or idempotently
/// resume an already-leased direct warm-Pod slot on retry).
///
/// Returns:
/// - `Ok(Some(CreateHandover))` when a direct slot was leased, patched, bound,
///   proven access-ready, and transitioned `creating -> running`.
/// - `Ok(None)` on a clean pool miss BEFORE any slot was leased (safe to fall
///   back to cold `SandboxClaim` or Temporal).
/// - `Err(error)` on any failure AFTER a slot was leased (the caller records
///   error / cleans up; the slot is never leaked or returned to the pool).
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %env.id))]
pub async fn try_direct_warm_create(
    ctx: &WorkerContext,
    authority: &ActivityAuthority,
    env: &EnvironmentRow,
    intent: &RenderingIntent,
    target: Option<&DirectWarmPoolTarget>,
) -> anyhow::Result<Option<CreateHandover>> {
    let Some(kube) = ctx.kube.as_ref() else {
        return Ok(None);
    };
    let runtime = ctx.require_runtime()?;
    let env_id = env.id.as_str();
    let profile = start_profile(&ctx.sandbox_cfg, env);
    let started = std::time::Instant::now();

    let Some(leased) =
        lease_or_resume_direct_slot(kube, authority, intent, target, env_id, profile, started)
            .await?
    else {
        return Ok(None);
    };
    let leased_layout = leased.slot.parsed_storage_layout()?;
    let mut env = env.clone();
    env.storage_layout = leased_layout;
    let mut intent = intent.clone();
    intent.standard_storage_layout = leased_layout;
    execute_leased_direct_warm_create(ctx, kube, runtime, authority, &env, &intent, leased, None)
        .await
}

/// Continues an inline direct warm-Pod create whose slot and generation-1
/// authority were already leased atomically inside `insert_environment`.
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %preleased.row.id))]
pub async fn try_direct_warm_create_preleased(
    ctx: &WorkerContext,
    preleased: PreLeasedDirectSlot,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
) -> anyhow::Result<Option<CreateHandover>> {
    let Some(kube) = ctx.kube.as_ref() else {
        return Ok(None);
    };
    let runtime = ctx.require_runtime()?;
    let (authority, env, intent, leased) = preleased.into_leased();
    execute_leased_direct_warm_create(
        ctx,
        kube,
        runtime,
        &authority,
        &env,
        &intent,
        leased,
        org_mutation_lease,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn execute_leased_direct_warm_create(
    ctx: &WorkerContext,
    kube: &kube::Client,
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    env: &EnvironmentRow,
    intent: &RenderingIntent,
    leased: LeasedDirectSlot,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
) -> anyhow::Result<Option<CreateHandover>> {
    let env_id = env.id.as_str();
    let profile = start_profile(&ctx.sandbox_cfg, env);

    // TX1 already verified authority, template metadata, and recorded backend
    // anchors for this leased slot. Run the two K8s calls without holding an
    // open Postgres transaction so 100-way bursts never pin the DB pool across
    // kube-apiserver latency or 429 retries; TX2 re-fences authority and
    // template metadata before committing the binding and cleans up on loss.
    let placement = Placement::new(&leased.slot.namespace);
    let patch_body = identity_label_json_patch(
        &leased.slot.pod_uid,
        env_id,
        &leased.org_id,
        authority.operation_generation(),
    );
    let slot_ns = leased.slot.namespace.clone();
    let slot_pod_name = leased.slot.pod_name.clone();
    let slot_pod_uid = leased.slot.pod_uid.clone();
    let slot_pod_ip = leased.slot.pod_ip.clone();
    let slot_org_id = leased.org_id.clone();
    let op_generation = authority.operation_generation();
    let already_stamped = leased.already_stamped;
    // TX1 already exclusively leased this warm-Pod slot to `env_id`; fire one
    // non-blocking wake knock in parallel with the K8s Pod label patch so the
    // Cloud Hypervisor VM unpauses and reconnects `BindWorkspace` while
    // `PATCH Pod` + TX2 run instead of sitting paused until after TX2 (#8009).
    if !already_stamped {
        pre_wake_leased_standard_pod(env, CREATE_MUTATION_STATES, &slot_pod_ip);
    }
    let k8s_result = await_external_mutation(async {
        let patch_fut = async {
            if already_stamped {
                Ok(false)
            } else {
                let patched_pod =
                    patch_direct_pod_identity(kube, &slot_ns, &slot_pod_name, &patch_body).await?;
                let is_broker =
                    match crate::runtime::kubernetes::observation::member_facts(&patched_pod) {
                        Ok(facts) => {
                            let is_broker = facts
                                .labels
                                .get(crate::egress::admission::EGRESS_MODE_LABEL)
                                .map(String::as_str)
                                == Some(crate::egress::admission::EGRESS_MODE_BROKER);
                            let expected = DirectPodAttestationExpectation {
                                namespace: &slot_ns,
                                pod_name: &slot_pod_name,
                                pod_uid: &slot_pod_uid,
                                pod_ip: &slot_pod_ip,
                                environment_id: env_id,
                                organization_id: &slot_org_id,
                                operation_generation: op_generation,
                            };
                            runtime.observe_patched_direct_pod_attestation(&expected, &facts);
                            is_broker
                        }
                        Err(_) => {
                            runtime.invalidate_pod_name_attestation(&slot_ns, &slot_pod_name);
                            false
                        }
                    };
                Ok(is_broker)
            }
        };
        let access_fut = ensure_direct_slot_access(runtime, &placement, intent, leased.resumed);
        let (is_broker, pre_bind_access) = tokio::try_join!(patch_fut, access_fut)?;
        Ok((is_broker, pre_bind_access))
    })
    .await;
    let (patched_pod_broker, pre_bind_access) = match k8s_result {
        Ok(pair) => pair,
        Err(error) => {
            if leased.binding_precommitted {
                // Fail-closed cleanup: release the TX1-precommitted binding if
                // Pod identity patching or pre-bind access failed.
                let _ = sqlx::query(
                    "UPDATE sandbox_workspace_bindings \
                        SET released_at = now() \
                      WHERE environment_id = $1 AND pod_uid = $2 AND released_at IS NULL",
                )
                .bind(env_id)
                .bind(&slot_pod_uid)
                .execute(authority.pool())
                .await;
            }
            return Err(error);
        }
    };

    let prove_result = if leased.binding_precommitted {
        notify_precommitted_binding_and_prove(
            ctx, authority, &placement, intent, env, &leased, profile,
        )
        .await
    } else {
        commit_binding_and_prove(
            ctx,
            authority,
            &placement,
            intent,
            &leased,
            profile,
            patched_pod_broker,
        )
        .await
    };
    let leased_slot = &leased.slot;
    let Some((proven_pod_uid, gateway_elapsed, daemon_read, post_bind_access)) =
        handle_direct_warm_prove_result(prove_result, env.never_ran, |error| async move {
            retire_poisoned_direct_warm_slot(ctx, kube, authority, env_id, leased_slot, &error)
                .await
        })
        .await?
    else {
        return Ok(None);
    };

    let handover = finalize_direct_create(
        authority,
        leased,
        proven_pod_uid,
        gateway_elapsed,
        daemon_read,
        env_id,
        profile,
        org_mutation_lease,
    )
    .await?;

    let deferred = DeferredCreateServices {
        daemon_service: post_bind_access == PostBindAccess::DaemonServiceDeferred,
        direct_udp_service: pre_bind_access == PreBindAccess::DirectUdpDeferred,
    };
    if deferred.any()
        && let Some(runtime_arc) = ctx.runtime.as_ref().map(Arc::clone)
    {
        spawn_deferred_create_services(
            ctx.pool.clone(),
            runtime_arc,
            placement,
            intent.clone(),
            deferred,
        );
    }

    Ok(handover)
}

fn should_retire_poisoned_direct_warm_slot(never_ran: bool, error: &anyhow::Error) -> bool {
    never_ran && super::readiness::is_host_key_mismatch(error)
}

async fn handle_direct_warm_prove_result<T, F, Fut>(
    prove_result: anyhow::Result<T>,
    never_ran: bool,
    retire: F,
) -> anyhow::Result<Option<T>>
where
    F: FnOnce(anyhow::Error) -> Fut,
    Fut: std::future::Future<Output = anyhow::Result<()>>,
{
    match prove_result {
        Ok(proven) => Ok(Some(proven)),
        Err(error) if should_retire_poisoned_direct_warm_slot(never_ran, &error) => {
            retire(error).await?;
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// Retires a freshly leased direct warm-Pod slot that hit a deterministic SSH
/// host-key mismatch (`Unknown server key`) before TX3: releases its workspace
/// binding, removes its mismatched host key and backend anchors under
/// `authority`, deletes the poisoned Pod/PVC and `warm_pool_slots` row, and
/// wakes the warm-pool reconciler so the caller can immediately recover on a
/// healthy slot or cold create without stalling for 10 minutes.
async fn retire_poisoned_direct_warm_slot(
    ctx: &WorkerContext,
    kube: &kube::Client,
    authority: &ActivityAuthority,
    env_id: &str,
    slot: &WarmPoolSlotRow,
    error: &anyhow::Error,
) -> anyhow::Result<()> {
    tracing::warn!(
        env = env_id,
        slot = %slot.pod_name,
        pod_uid = %slot.pod_uid,
        pool = %slot.pool_name,
        error = %format!("{error:#}"),
        "direct warm create: retiring poisoned warm-Pod slot after deterministic SSH host-key mismatch"
    );

    let mut tx = authority.pool().begin().await?;
    authority
        .lock_transaction_for_states(&mut tx, CREATE_MUTATION_STATES)
        .await?;
    sqlx::query(
        r#"WITH rel_bind AS (
               UPDATE sandbox_workspace_bindings
                  SET released_at = now()
                WHERE environment_id = $1
                  AND pod_uid = $2
                  AND released_at IS NULL
           ),
           del_key AS (
               DELETE FROM sandbox_ssh_host_keys
                WHERE environment_id = $1
                  AND pod_uid = $2
           )
           UPDATE sandbox_environment_backend
              SET sandbox_claim_name = NULL,
                  sandbox_claim_uid = NULL,
                  pod_name = NULL,
                  pod_uid = NULL,
                  pod_ip = NULL,
                  workspace_pvc_name = NULL,
                  workspace_pvc_uid = NULL,
                  node_name = NULL,
                  bound_at = NULL
            WHERE environment_id = $1
              AND sandbox_claim_uid = $2"#,
    )
    .bind(env_id)
    .bind(&slot.pod_uid)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    let delete_params = kube::api::DeleteParams::default();
    let pods: Api<Pod> = Api::namespaced(kube.clone(), &slot.namespace);
    if let Err(err) = pods.delete(&slot.pod_name, &delete_params).await
        && !matches!(
            &err,
            kube::Error::Api(status) if status.is_not_found()
        )
    {
        tracing::warn!(
            env = env_id,
            slot = %slot.pod_name,
            pod_uid = %slot.pod_uid,
            error = %err,
            "direct warm create: failed to delete poisoned warm Pod"
        );
    }
    if !slot.workspace_pvc_name.is_empty() {
        let pvcs: Api<k8s_openapi::api::core::v1::PersistentVolumeClaim> =
            Api::namespaced(kube.clone(), &slot.namespace);
        if let Err(err) = pvcs.delete(&slot.workspace_pvc_name, &delete_params).await
            && !matches!(
                &err,
                kube::Error::Api(status) if status.is_not_found()
            )
        {
            tracing::warn!(
                env = env_id,
                pvc = %slot.workspace_pvc_name,
                pod_uid = %slot.pod_uid,
                error = %err,
                "direct warm create: failed to delete poisoned warm PVC"
            );
        }
    }
    if let Err(err) =
        sqlx::query("DELETE FROM warm_pool_slots WHERE pod_uid = $1 AND leased_environment_id = $2")
            .bind(&slot.pod_uid)
            .bind(env_id)
            .execute(&ctx.pool_db)
            .await
    {
        tracing::warn!(
            env = env_id,
            slot = %slot.pod_name,
            pod_uid = %slot.pod_uid,
            error = %err,
            "direct warm create: failed to delete poisoned warm_pool_slots row"
        );
    }
    notify_direct_pool_refill();
    Ok(())
}

struct LeasedDirectSlot {
    slot: WarmPoolSlotRow,
    org_id: String,
    initial_bootstrap: CapturedBootstrap,
    already_stamped: bool,
    resumed: bool,
    accepted_at: Option<std::time::Instant>,
    created_audit: Option<InlineCreatedAudit>,
    binding_precommitted: bool,
}

async fn lease_or_resume_direct_slot(
    kube: &kube::Client,
    authority: &ActivityAuthority,
    intent: &RenderingIntent,
    target: Option<&DirectWarmPoolTarget>,
    env_id: &str,
    profile: StartProfile,
    started: std::time::Instant,
) -> anyhow::Result<Option<LeasedDirectSlot>> {
    // TX1: Resume an existing leased slot for env_id, or atomically lease one
    // ready, parked slot and record backend anchors (pod_uid and bound_at are
    // set atomically in TX2 by write_binding).
    let mut tx = authority.pool().begin().await?;
    let current_env = authority
        .lock_transaction_for_states_with_env(&mut tx, CREATE_MUTATION_STATES)
        .await?;
    validate_template_metadata(&current_env, intent)?;
    let Some(initial_bootstrap) = pod_scope_capture(&current_env) else {
        tx.rollback().await?;
        return Ok(None);
    };

    if let Some(existing) = load_slot_for_environment_in_tx(&mut tx, env_id).await? {
        tx.rollback().await?;
        let pods: Api<Pod> = Api::namespaced(kube.clone(), &existing.namespace);
        let Some(live_pod) = pods.get_opt(&existing.pod_name).await? else {
            anyhow::bail!(
                "previously leased direct warm-Pod {} is no longer present",
                existing.pod_name
            );
        };
        if live_pod.metadata.deletion_timestamp.is_some()
            || live_pod.metadata.uid.as_deref() != Some(existing.pod_uid.as_str())
        {
            anyhow::bail!(
                "previously leased direct warm-Pod {} changed UID or is terminating",
                existing.pod_name
            );
        }
        let expected_gen = authority.operation_generation().to_string();
        let labels = live_pod.metadata.labels.as_ref();
        let already_stamped = labels
            .and_then(|l| l.get(crate::sandbox::LABEL_ENV_ID))
            .map(String::as_str)
            == Some(env_id)
            && labels
                .and_then(|l| l.get(crate::sandbox::LABEL_ORG_ID))
                .map(String::as_str)
                == Some(current_env.org_id.as_str())
            && labels
                .and_then(|l| l.get(crate::sandbox::LABEL_OPERATION_GENERATION))
                .map(String::as_str)
                == Some(expected_gen.as_str());
        return Ok(Some(LeasedDirectSlot {
            slot: existing,
            org_id: current_env.org_id,
            initial_bootstrap,
            already_stamped,
            resumed: true,
            accepted_at: None,
            created_audit: None,
            binding_precommitted: false,
        }));
    }

    let Some(target) = target else {
        tx.rollback().await?;
        return Ok(None);
    };
    let Some(slot) = lease_ready_slot_in_tx(
        &mut tx,
        &target.shape,
        &target.runtime_profile,
        &target.pool_name,
        &target.pool_revision,
        &target.rollout_family,
        &target.previous_rollout_family,
        env_id,
        &current_env.org_id,
    )
    .await?
    else {
        tx.rollback().await?;
        return Ok(None);
    };
    record_rollout_fallback_lease_if_stale(target, &slot, env_id);

    let claim_name = direct_claim_name(env_id);
    let claim_uid = slot.pod_uid.clone();
    let claim_elapsed = started.elapsed();
    let claim_meta = elapsed_meta(claim_elapsed);
    let updated: i64 = sqlx::query_scalar(
        r#"WITH env_upd AS (
               UPDATE environments
                  SET storage_layout = $12
                WHERE id = $7
               RETURNING id
           ),
           backend_upd AS (
               UPDATE sandbox_environment_backend
                  SET sandbox_claim_name = $1,
                      sandbox_claim_uid = $2,
                      pod_name = $3,
                      pod_ip = $4,
                      workspace_pvc_name = $5,
                      workspace_pvc_uid = $6,
                      node_name = NULLIF($13, '')
                WHERE environment_id IN (SELECT id FROM env_upd)
               RETURNING environment_id
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT l.id, b.environment_id, l.phase, l.status, l.message, l.metadata
                 FROM backend_upd b
                 CROSS JOIN (VALUES
                     ($8, 'create_claim', 'completed', '', $9::jsonb),
                     ($10, 'access_ready', 'started', $11, NULL::jsonb)
                 ) AS l(id, phase, status, message, metadata)
           ),
           notified AS (
               SELECT pg_notify('environment_logs', environment_id)
                 FROM backend_upd
           )
           SELECT COUNT(*)::bigint FROM notified"#,
    )
    .bind(&claim_name)
    .bind(&claim_uid)
    .bind(&slot.pod_name)
    .bind(&slot.pod_ip)
    .bind(&slot.workspace_pvc_name)
    .bind(&slot.workspace_pvc_uid)
    .bind(env_id)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(claim_meta)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(ACCESS_READY_STARTED_MESSAGE)
    .bind(&slot.storage_layout)
    .bind(&slot.node_name)
    .fetch_one(&mut *tx)
    .await?;
    anyhow::ensure!(
        updated == 1,
        "sandbox backend row missing during direct warm lease"
    );
    tx.commit().await?;

    pool_route::record_pool_route();
    notify_direct_pool_refill();
    observe_create_stage(
        StartStage::CreateClaim,
        StartPath::Warm,
        profile,
        claim_elapsed,
    );
    tracing::info!(
        env = env_id,
        slot = %slot.pod_name,
        pool = %slot.pool_name,
        "create: leased direct warm-Pod slot"
    );
    Ok(Some(LeasedDirectSlot {
        slot,
        org_id: current_env.org_id,
        initial_bootstrap,
        already_stamped: false,
        resumed: false,
        accepted_at: None,
        created_audit: None,
        binding_precommitted: false,
    }))
}

/// Fast path when TX1 already inserted `sandbox_workspace_bindings` +
/// `sandbox_egress_enforcement` + `workspace_bind` log atomically with the
/// slot lease: skips TX2 entirely, wakes any parked `BindWorkspace` RPC now
/// that the Pod's Kubernetes identity labels are stamped, and proves access
/// under `authority.run_while_authoritative_for_states_after_commit`.
#[allow(clippy::too_many_arguments)]
async fn notify_precommitted_binding_and_prove(
    ctx: &WorkerContext,
    authority: &ActivityAuthority,
    placement: &Placement,
    intent: &RenderingIntent,
    env: &EnvironmentRow,
    leased: &LeasedDirectSlot,
    profile: StartProfile,
) -> anyhow::Result<(String, Duration, DirectDaemonRead, PostBindAccess)> {
    let slot = &leased.slot;
    let env_id = intent.identity.environment_id.as_str();
    if let Some(started) = leased.accepted_at
        && let Some(path) =
            super::super::start_timing::create_milestone_path(&env.state, StartPath::Warm)
    {
        record_create_milestone(
            env_id,
            CreateMilestone::Bound,
            path,
            profile,
            started.elapsed(),
        );
    }

    // Publish direct Pod IP hint BEFORE waking BindWorkspace so prove_access_fast
    // dials slot.pod_ip immediately once the host key lands.
    let (bound_pod_tx, bound_pod_rx) = watch::channel(Some(BoundPodHint {
        pod_name: slot.pod_name.clone(),
        pod_uid: slot.pod_uid.clone(),
        pod_ip: slot.pod_ip.clone(),
    }));
    let _ = &bound_pod_tx;
    if let Some(notifications) = &ctx.binding_notifications {
        notifications.notify(&slot.pod_uid);
    }
    // Wake any BindWorkspace long-poll parked on another orchestration replica
    // concurrently without blocking wake_bound_standard_pod_until_ready,
    // DirectDaemonRead, or prove_direct_warm_access on a DB round-trip.
    let notify_pool = authority.pool().clone();
    let notify_pod_uid = slot.pod_uid.clone();
    tokio::spawn(async move {
        let _ = sqlx::query("SELECT pg_notify($1, $2)")
            .bind(crate::workspace_binding::WORKSPACE_BINDINGS_CHANNEL)
            .bind(&notify_pod_uid)
            .execute(&notify_pool)
            .await;
    });

    let _wake_guard = wake_bound_standard_pod_until_ready(
        WriteOutcome::Recorded,
        env,
        CREATE_MUTATION_STATES,
        &slot.pod_ip,
    );

    let runtime = ctx.require_runtime()?;
    let daemon_svc_fut = async {
        if leased.resumed {
            Ok(PostBindAccess::Complete)
        } else {
            await_external_mutation(runtime.ensure_daemon_service_for_create(placement, intent))
                .await
        }
    };
    let host_keys = RecordedHostKeys(&ctx.pool);
    let gateway_started = std::time::Instant::now();
    let daemon_read = DirectDaemonRead::spawn(&ctx.sandbox_cfg.session_secret, env_id, slot);
    let (proven_pod_uid, post_bind_access) = match authority
        .run_while_authoritative_for_states_after_commit(CREATE_MUTATION_STATES, async {
            let prove_fut =
                prove_direct_warm_access(ctx, runtime, placement, env, &host_keys, bound_pod_rx);
            tokio::try_join!(prove_fut, daemon_svc_fut)
        })
        .await
    {
        Ok(pair) => pair,
        Err(error) => {
            if is_authority_lost(&error)
                && let Err(cleanup_err) = runtime.delete_access(placement, env_id).await
            {
                tracing::warn!(
                    env = env_id,
                    error = %cleanup_err,
                    "direct warm create lost authority after precommitted bind; access cleanup failed"
                );
            }
            return Err(error);
        }
    };
    let gateway_elapsed = gateway_started.elapsed();
    Ok((
        proven_pod_uid,
        gateway_elapsed,
        daemon_read,
        post_bind_access,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn commit_binding_and_prove(
    ctx: &WorkerContext,
    authority: &ActivityAuthority,
    placement: &Placement,
    intent: &RenderingIntent,
    leased: &LeasedDirectSlot,
    profile: StartProfile,
    patched_pod_broker: bool,
) -> anyhow::Result<(String, Duration, DirectDaemonRead, PostBindAccess)> {
    let slot = &leased.slot;
    let env_id = intent.identity.environment_id.as_str();
    // TX2: Re-fence authority and template metadata (since K8s mutations ran
    // without holding a DB transaction), commit Pod-scoped workspace binding,
    // and wake parked BindWorkspace.
    let bind_started = std::time::Instant::now();
    let mut tx = authority.pool().begin().await?;
    let locked_env = match authority
        .lock_transaction_for_states_with_env(&mut tx, CREATE_MUTATION_STATES)
        .await
        .and_then(|env| {
            validate_template_metadata(&env, intent)?;
            Ok(env)
        }) {
        Ok(env) => env,
        Err(error) => {
            // Best-effort rollback before cleaning up any access objects created
            // during the unlocked K8s phase if a racing destroy took over.
            let _ = tx.rollback().await;
            if is_authority_lost(&error)
                && let Ok(runtime) = ctx.require_runtime()
                && let Err(cleanup_err) = runtime.delete_access(placement, env_id).await
            {
                tracing::warn!(
                    env = env_id,
                    error = %cleanup_err,
                    "direct warm create lost authority before bind; access cleanup failed"
                );
            }
            return Err(error);
        }
    };
    let captured =
        pod_scope_capture(&locked_env).unwrap_or_else(|| leased.initial_bootstrap.clone());
    let predecide_plain_interception = can_predecide_plain_warm_interception(
        patched_pod_broker,
        ctx.sandbox_cfg.hosted_egress.enabled,
        &locked_env,
        &captured,
    );
    let record = BindingRecord {
        environment_id: env_id.to_owned(),
        organization_id: locked_env.org_id.clone(),
        pod_uid: slot.pod_uid.clone(),
        namespace: slot.namespace.clone(),
        pod_name: slot.pod_name.clone(),
        claim_uid: slot.pod_uid.clone(),
        sandbox_uid: slot.pod_uid.clone(),
        workspace_pvc_uid: Some(slot.workspace_pvc_uid.clone()),
        operation_generation: captured.operation_generation,
        projection_selection_sha256: captured.projection_selection_sha256,
        managed_credential_clients: captured.managed_credential_clients,
        credential_scope: WorkspaceCredentialScope::Pod,
    };
    let milestone_path =
        super::super::start_timing::create_milestone_path(&locked_env.state, StartPath::Warm);
    let folded_bind_log = FoldedBindLog {
        log_id: uuid::Uuid::new_v4().simple().to_string(),
        base_meta: serde_json::json!({
            "duration_ms": i64::try_from(bind_started.elapsed().as_millis()).unwrap_or(i64::MAX),
        }),
        record_since_accepted: milestone_path.is_some(),
    };
    let (outcome, folded_elapsed_secs) = write_binding_with_plain_interception_and_log(
        &mut tx,
        &record,
        predecide_plain_interception,
        Some(&folded_bind_log),
    )
    .await?;
    let bind_milestone = match (outcome, folded_elapsed_secs) {
        (WriteOutcome::Recorded, Some(elapsed_secs)) => milestone_path.and_then(|path| {
            let secs = elapsed_secs?;
            let since = Duration::try_from_secs_f64(secs.max(0.0)).ok()?;
            Some((path, since))
        }),
        (WriteOutcome::Recorded, None) => {
            record_bind_log_in_tx(&mut tx, &locked_env, StartPath::Warm, bind_started).await?
        }
        (WriteOutcome::Unchanged, _) => None,
    };
    tx.commit().await?;

    if let Some((path, since)) = bind_milestone {
        record_create_milestone(env_id, CreateMilestone::Bound, path, profile, since);
    }

    // Publish direct Pod IP hint BEFORE waking BindWorkspace so prove_access_fast
    // dials slot.pod_ip immediately once the host key lands.
    let (bound_pod_tx, bound_pod_rx) = watch::channel(Some(BoundPodHint {
        pod_name: slot.pod_name.clone(),
        pod_uid: slot.pod_uid.clone(),
        pod_ip: slot.pod_ip.clone(),
    }));
    // Keep sender alive across prove_access_fast so the watch channel does not close early.
    let _ = &bound_pod_tx;
    if let Some(notifications) = &ctx.binding_notifications {
        notifications.notify(&slot.pod_uid);
    }
    // Wake a paused `standard` warm-pool VM on port 7777 so the guest daemon
    // resumes and reconnects `BindWorkspace` immediately (#5602, #7060). Keep
    // re-knocking while access is unproven so a Pod that paused just after the
    // initial knock (racing `WARM_IDLE_PAUSE_GRACE`) wakes within ~400 ms
    // instead of stalling the 10 s inline warm-create timeout (#8018).
    let _wake_guard = wake_bound_standard_pod_until_ready(
        outcome,
        &locked_env,
        CREATE_MUTATION_STATES,
        &slot.pod_ip,
    );

    let runtime = ctx.require_runtime()?;
    let daemon_svc_fut = async {
        if leased.resumed {
            Ok(PostBindAccess::Complete)
        } else {
            await_external_mutation(runtime.ensure_daemon_service_for_create(placement, intent))
                .await
        }
    };
    let host_keys = RecordedHostKeys(&ctx.pool);
    let gateway_started = std::time::Instant::now();
    // Overlap the direct daemon readiness probe with SSH access proof so
    // `GetCapabilities` + `GetHealth` complete as soon as the woken guest
    // daemon finishes binding instead of paying a serial gRPC connect after
    // `access_ready`. Dropped (and aborted) automatically if proof fails.
    let daemon_read = DirectDaemonRead::spawn(&ctx.sandbox_cfg.session_secret, env_id, slot);
    let (proven_pod_uid, post_bind_access) = authority
        .run_while_authoritative_for_states_after_commit(CREATE_MUTATION_STATES, async {
            let prove_fut = prove_direct_warm_access(
                ctx,
                runtime,
                placement,
                &locked_env,
                &host_keys,
                bound_pod_rx,
            );
            tokio::try_join!(prove_fut, daemon_svc_fut)
        })
        .await?;
    let gateway_elapsed = gateway_started.elapsed();
    Ok((
        proven_pod_uid,
        gateway_elapsed,
        daemon_read,
        post_bind_access,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn finalize_direct_create(
    authority: &ActivityAuthority,
    leased: LeasedDirectSlot,
    proven_pod_uid: String,
    gateway_elapsed: Duration,
    daemon_read: DirectDaemonRead,
    env_id: &str,
    profile: StartProfile,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
) -> anyhow::Result<Option<CreateHandover>> {
    let LeasedDirectSlot {
        slot,
        accepted_at,
        created_audit,
        ..
    } = leased;
    let (daemon, accepted) = match accepted_at {
        Some(started) => (daemon_read.finish().await, Some(started.elapsed())),
        None => tokio::join!(
            daemon_read.finish(),
            since_accepted(authority.pool(), env_id)
        ),
    };
    observe_create_stage(
        StartStage::AccessReady,
        StartPath::Warm,
        profile,
        gateway_elapsed,
    );
    if let Some(since) = accepted {
        record_create_milestone(
            env_id,
            CreateMilestone::AccessReady,
            StartPath::Warm,
            profile,
            since,
        );
    }
    let gateway_meta = with_since_accepted(
        Some(serde_json::json!({
            "duration_ms": duration_ms(gateway_elapsed),
            "namespace": slot.namespace,
        })),
        accepted,
    );
    let (daemon_ready, defaults_generation, daemon_msg_meta) = match daemon {
        Some(d) => (
            d.state == "ready",
            d.defaults_generation,
            Some(super::super::setup::daemon_ready_log(&d)),
        ),
        None => (false, None, None),
    };
    let (created_audit_event, created_audit_done) =
        created_audit.map(InlineCreatedAudit::into_parts).unzip();
    let committed = commit_direct_create_tx3(
        authority,
        DirectCreateTx3Input {
            slot,
            proven_pod_uid,
            gateway_meta,
            daemon_ready,
            defaults_generation,
            daemon_msg_meta,
            accepted,
            org_mutation_lease_id: org_mutation_lease.map(|handle| handle.lease_id().to_owned()),
            created_audit_event,
        },
    )
    .await?;
    if committed.org_mutation_lease_released
        && let Some(lease_handle) = org_mutation_lease
    {
        lease_handle.mark_released_atomically();
    }
    if committed.created_audit_recorded
        && let Some(done) = created_audit_done
    {
        done.store(true, std::sync::atomic::Ordering::Release);
    }
    let handover = committed.handover;
    if handover.setup_completed() {
        if let Some(since) = accepted {
            record_create_milestone(
                env_id,
                CreateMilestone::SetupComplete,
                StartPath::Warm,
                profile,
                since,
            );
        }
        tracing::info!(
            environment_id = env_id,
            "environment.setup completed inline in direct create"
        );
    }
    Ok(Some(handover))
}

/// Whether a freshly leased broker-mode direct warm-Pod create carries zero
/// secret sources, zero credentials, and zero intercepted managed clients, so
/// TX2 may atomically pre-populate `interception` + `bound_secrets = []` from
/// the Pod's already-recorded warm-pool trust and front-door host rows (#7140).
fn can_predecide_plain_warm_interception(
    patched_pod_broker: bool,
    hosted_egress_enabled: bool,
    env: &EnvironmentRow,
    captured: &CapturedBootstrap,
) -> bool {
    patched_pod_broker
        && hosted_egress_enabled
        && env.project_spec.secrets.is_empty()
        && env.project_spec.credentials.is_none()
        && captured.projection_selection_sha256.is_none()
        && codewire_access::WorkspaceBindingClients::decode(&captured.managed_credential_clients)
            .is_ok_and(|clients| {
                clients.intercepted == codewire_access::ManagedCredentialClients::default()
            })
}

async fn patch_direct_pod_identity(
    kube: &kube::Client,
    namespace: &str,
    pod_name: &str,
    patch: &serde_json::Value,
) -> anyhow::Result<Pod> {
    let pods: Api<Pod> = Api::namespaced(kube.clone(), namespace);
    let patch_params = PatchParams::default();
    let patch = Patch::Json::<()>(
        serde_json::from_value(patch.clone())
            .map_err(|error| anyhow::anyhow!("decode direct warm-Pod JSON patch: {error}"))?,
    );
    retry_paced_k8s_mutation("patch_pod_identity", pod_name, || {
        pods.patch(pod_name, &patch_params, &patch)
    })
    .await
    .map_err(|error| anyhow::anyhow!("patch direct warm-Pod {pod_name} identity: {error}"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DeferredCreateServices {
    daemon_service: bool,
    direct_udp_service: bool,
}

impl DeferredCreateServices {
    const fn any(self) -> bool {
        self.daemon_service || self.direct_udp_service
    }
}

const DEFERRED_CREATE_SERVICES_MAX_IN_FLIGHT: usize = 8;

fn deferred_create_services_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(DEFERRED_CREATE_SERVICES_MAX_IN_FLIGHT)))
}

async fn environment_needs_deferred_services(
    pool: &sqlx::PgPool,
    environment_id: &str,
) -> Result<bool, sqlx::Error> {
    let live: Option<bool> = sqlx::query_scalar(
        "SELECT desired_state = 'started' \
            AND deletion_requested_at IS NULL \
            AND state NOT IN ('destroying', 'destroyed') \
           FROM environments \
          WHERE id = $1",
    )
    .bind(environment_id)
    .fetch_optional(pool)
    .await?;
    Ok(live.unwrap_or(false))
}

async fn reconcile_deferred_create_services_with<F, Fut>(
    runtime: &dyn RuntimeAccess,
    placement: &Placement,
    intent: &RenderingIntent,
    deferred: DeferredCreateServices,
    mut needs_service: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<bool, sqlx::Error>>,
{
    if !deferred.any() {
        return;
    }
    let env_id = intent.identity.environment_id.as_str();
    match needs_service().await {
        Ok(true) => {}
        Ok(false) => return,
        Err(error) => {
            tracing::warn!(
                env = env_id,
                %error,
                "deferred create services pre-check failed; skipping creation"
            );
            return;
        }
    }
    let daemon_fut = async {
        if !deferred.daemon_service {
            return false;
        }
        match runtime
            .apply_deferred_daemon_service(placement, intent, DeferredDaemonServiceOp::Ensure)
            .await
        {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(
                    env = env_id,
                    %error,
                    "deferred cw-daemon Service creation failed"
                );
                false
            }
        }
    };
    let direct_udp_fut = async {
        if !deferred.direct_udp_service {
            return false;
        }
        match runtime
            .apply_deferred_direct_udp_service(placement, intent, DeferredDaemonServiceOp::Ensure)
            .await
        {
            Ok(()) => true,
            Err(error) => {
                tracing::warn!(
                    env = env_id,
                    %error,
                    "deferred cw-tailnet-udp Service creation failed"
                );
                false
            }
        }
    };
    let (daemon_created, direct_udp_created) = tokio::join!(daemon_fut, direct_udp_fut);
    if !daemon_created && !direct_udp_created {
        return;
    }
    match needs_service().await {
        Ok(true) => {}
        Ok(false) => {
            let cleanup_daemon = async {
                if daemon_created
                    && let Err(error) = runtime
                        .apply_deferred_daemon_service(
                            placement,
                            intent,
                            DeferredDaemonServiceOp::Delete,
                        )
                        .await
                {
                    tracing::warn!(
                        env = env_id,
                        %error,
                        "cleanup of raced deferred cw-daemon Service failed"
                    );
                }
            };
            let cleanup_direct_udp = async {
                if direct_udp_created
                    && let Err(error) = runtime
                        .apply_deferred_direct_udp_service(
                            placement,
                            intent,
                            DeferredDaemonServiceOp::Delete,
                        )
                        .await
                {
                    tracing::warn!(
                        env = env_id,
                        %error,
                        "cleanup of raced deferred cw-tailnet-udp Service failed"
                    );
                }
            };
            tokio::join!(cleanup_daemon, cleanup_direct_udp);
        }
        Err(error) => {
            tracing::warn!(
                env = env_id,
                %error,
                "deferred create services post-check failed"
            );
        }
    }
}

fn spawn_deferred_create_services(
    pool: sqlx::PgPool,
    runtime: Arc<dyn RuntimeDriver>,
    placement: Placement,
    intent: RenderingIntent,
    deferred: DeferredCreateServices,
) {
    tokio::spawn(async move {
        let Ok(_permit) = Arc::clone(deferred_create_services_semaphore())
            .acquire_owned()
            .await
        else {
            return;
        };
        let env_id = intent.identity.environment_id.clone();
        reconcile_deferred_create_services_with(
            runtime.as_ref(),
            &placement,
            &intent,
            deferred,
            || environment_needs_deferred_services(&pool, &env_id),
        )
        .await;
    });
}

/// Ensures the pre-bind access stack for a direct warm-Pod slot: freshly leased
/// broker-mode `standard` slots defer `cw-tailnet-udp-<env>` post-`running`
/// (zero synchronous K8s writes before TX2), while non-broker creates ensure
/// `cw-tailnet-udp-<env>` pre-bind and resumed slots use `ensure_direct_access`
/// so an already-created `cw-tailnet-udp-<env>` Service keeps its allocated
/// UDP port (#6925) while skipping redundant per-environment
/// `cw-daemon-net-<env>` when `cw-direct-warm-claimed` is current.
async fn ensure_direct_slot_access(
    runtime: &dyn crate::runtime::RuntimeAccess,
    placement: &Placement,
    intent: &RenderingIntent,
    resumed: bool,
) -> anyhow::Result<PreBindAccess> {
    if resumed {
        runtime.ensure_direct_access(placement, intent).await?;
        Ok(PreBindAccess::Complete)
    } else {
        runtime
            .ensure_pre_bind_access_for_create(placement, intent)
            .await
    }
}

/// Helper to detect authority loss when callers inspect direct warm-create errors.
pub(crate) fn direct_create_authority_lost(error: &anyhow::Error) -> bool {
    is_authority_lost(error)
}

/// Recovery decision for a direct warm-Pod environment inside `run_environment_create`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DirectCreateRecovery {
    /// Continue with the ordinary create state machine.
    None,
    /// TX1 leased a direct warm-Pod slot whose Pod is still live before TX2
    /// committed its workspace binding: resume through `try_direct_warm_create`.
    ResumeLease,
    /// A direct warm-Pod with a retained slot + PVC has a missing, terminal,
    /// unready, or mismatched Pod: recreate it directly on the retained PVC
    /// instead of calling `SandboxClaim` APIs or leasing a fresh warm slot.
    RecreatePod,
}

pub(super) fn direct_create_recovery_action(
    env: &EnvironmentRow,
    backend: Option<&BackendRow>,
    probe: &RuntimeProbe,
) -> DirectCreateRecovery {
    let Some(backend) = backend else {
        return DirectCreateRecovery::None;
    };
    if !crate::sandbox::direct_pool::is_direct_claim_name(&backend.claim_name) {
        return DirectCreateRecovery::None;
    }
    let has_retained_slot = backend
        .pod_name
        .trim()
        .starts_with(crate::sandbox::direct_pool::DIRECT_SLOT_PREFIX)
        && backend
            .workspace_pvc_name
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        && backend
            .workspace_pvc_uid
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
    let previously_bound = backend.pod_uid.is_some() || !env.never_ran;
    if !previously_bound {
        if has_retained_slot
            && (!probe.pod_exists || matches!(probe.pod_phase.as_str(), "Failed" | "Succeeded"))
        {
            return DirectCreateRecovery::RecreatePod;
        }
        return if matches!(env.state.as_str(), "pending" | "creating") {
            DirectCreateRecovery::ResumeLease
        } else {
            DirectCreateRecovery::None
        };
    }
    if !has_retained_slot {
        return DirectCreateRecovery::None;
    }
    if !start_runtime_is_ready(probe)
        || backend.pod_uid.as_deref() != Some(probe.pod_uid.as_str())
        || backend.pod_name != probe.pod_name
    {
        return DirectCreateRecovery::RecreatePod;
    }
    DirectCreateRecovery::None
}

/// Replace a missing, failed, or unready direct warm-Pod during `create`
/// recovery (for example manual `cw start` from `state = 'error'` or
/// `reconcile` before `setup_complete`) without touching `SandboxClaim` APIs.
pub(super) async fn recover_direct_warm_pod_in_create(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    probe: &RuntimeProbe,
    authority: &ActivityAuthority,
    svc: &Service<PgLifecycleStore>,
) -> anyhow::Result<()> {
    let env_id = env.id.as_str();
    if env.state == "pending"
        && let Err(error) = svc.transition(env_id, "pending", "creating").await
    {
        authority.ensure().await?;
        tracing::warn!(env = env_id, error = %error, "CAS pending->creating for direct warm recovery failed");
    }
    let replacing_terminal =
        probe.pod_exists && matches!(probe.pod_phase.as_str(), "Failed" | "Succeeded");
    let started = std::time::Instant::now();
    if replacing_terminal {
        emit_authoritative_environment_log_for_states(
            authority,
            CREATE_MUTATION_STATES,
            "replace_terminal_pod",
            "started",
            "",
            None,
        )
        .await?;
    }
    match direct_lifecycle::recreate_direct_pod_and_bind(
        ctx,
        env,
        backend,
        authority,
        CREATE_MUTATION_STATES,
        None,
        false,
        None,
        None,
        None,
    )
    .await
    {
        Ok(_) => {
            if replacing_terminal {
                emit_authoritative_environment_log_for_states(
                    authority,
                    CREATE_MUTATION_STATES,
                    "replace_terminal_pod",
                    "completed",
                    "",
                    duration_meta(started),
                )
                .await?;
            }
            Ok(())
        }
        Err(error) => {
            if is_authority_lost(&error) {
                return Err(error);
            }
            if replacing_terminal {
                emit_authoritative_environment_log_for_states(
                    authority,
                    CREATE_MUTATION_STATES,
                    "replace_terminal_pod",
                    "failed",
                    &format!("{error:#}"),
                    duration_meta(started),
                )
                .await?;
            }
            record_error(
                ctx,
                svc,
                authority,
                env_id,
                &format!("replace terminal workspace Pod: {error:#}"),
            )
            .await?;
            Err(error)
        }
    }
}

/// Refresh a stale-bootstrap direct warm-Pod by recreating it on its retained
/// slot + PVC under the current operation generation.
pub(super) async fn refresh_direct_warm_pod_bootstrap(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    states: &[&str],
) -> anyhow::Result<()> {
    direct_lifecycle::recreate_direct_pod_and_bind(
        ctx, env, backend, authority, states, None, false, None, None, None,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::fake::FakeRuntimeDriver;

    #[tokio::test]
    async fn resumed_direct_slot_uses_ensure_access_to_preserve_existing_direct_udp_port() {
        use crate::runtime::{Isolation, RenderingIdentity, WorkspaceShape};

        let runtime = FakeRuntimeDriver::default();
        *runtime.ensure_access_ok.lock().unwrap() = true;
        let placement = Placement::new("dev-sandboxes");
        let intent = RenderingIntent {
            image: "registry.example/workspace:v1".into(),
            template_base: String::new(),
            isolation: Isolation::Standard,
            dedicated_cpu: false,
            systemd_workspace: false,
            runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD.into(),
            standard_storage_layout: Default::default(),
            systemd_opted_in: false,
            prewarm_browser: false,
            shape: WorkspaceShape {
                cpu_millicores: 2000,
                memory_mib: 4096,
                disk_gib: 20,
            },
            identity: RenderingIdentity {
                environment_id: "1d214e0a-9808-49f9-9a69-9615faf820f7".into(),
                organization_id: "org-1".into(),
                operation_generation: 1,
                projection_selection_sha256: None,
                earlier_projection_selection_sha256: Vec::new(),
                managed_credential_clients: codewire_access::ManagedCredentialClients::default(),
                source_snapshot_id: None,
                source_capture_kind: None,
                vm_restore_generation: None,
                confidential_storage_manifest_uri: String::new(),
            },
        };

        ensure_direct_slot_access(&runtime, &placement, &intent, false)
            .await
            .unwrap();
        ensure_direct_slot_access(&runtime, &placement, &intent, true)
            .await
            .unwrap();

        assert_eq!(
            *runtime.ensure_access_calls.lock().unwrap(),
            vec!["ensure_pre_bind_access_for_create", "ensure_direct_access"]
        );
    }

    #[tokio::test]
    async fn deferred_daemon_service_reconciler_skips_destroying_and_cleans_up_raced_teardown() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::runtime::{Isolation, RenderingIdentity, WorkspaceShape};

        let placement = Placement::new("dev-sandboxes");
        let env_id = "1d214e0a-9808-49f9-9a69-9615faf820f7";
        let intent = RenderingIntent {
            image: "registry.example/workspace:v1".into(),
            template_base: String::new(),
            isolation: Isolation::Standard,
            dedicated_cpu: false,
            systemd_workspace: false,
            runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD.into(),
            standard_storage_layout: Default::default(),
            systemd_opted_in: false,
            prewarm_browser: false,
            shape: WorkspaceShape {
                cpu_millicores: 1000,
                memory_mib: 1024,
                disk_gib: 120,
            },
            identity: RenderingIdentity {
                environment_id: env_id.into(),
                organization_id: "org-1".into(),
                operation_generation: 1,
                projection_selection_sha256: None,
                earlier_projection_selection_sha256: Vec::new(),
                managed_credential_clients: codewire_access::ManagedCredentialClients::default(),
                source_snapshot_id: None,
                source_capture_kind: None,
                vm_restore_generation: None,
                confidential_storage_manifest_uri: String::new(),
            },
        };

        // 1. Live environment -> Ensure both deferred services.
        let live_runtime = FakeRuntimeDriver::default();
        *live_runtime.ensure_access_ok.lock().unwrap() = true;
        let both = DeferredCreateServices {
            daemon_service: true,
            direct_udp_service: true,
        };
        reconcile_deferred_create_services_with(
            &live_runtime,
            &placement,
            &intent,
            both,
            || async { Ok(true) },
        )
        .await;
        assert_eq!(
            *live_runtime.deferred_daemon_service_ops.lock().unwrap(),
            vec![(env_id.to_owned(), DeferredDaemonServiceOp::Ensure)]
        );
        assert_eq!(
            *live_runtime.deferred_direct_udp_service_ops.lock().unwrap(),
            vec![(env_id.to_owned(), DeferredDaemonServiceOp::Ensure)]
        );

        // 2. Already destroying before permit -> zero K8s writes for both services.
        let destroyed_runtime = FakeRuntimeDriver::default();
        *destroyed_runtime.ensure_access_ok.lock().unwrap() = true;
        reconcile_deferred_create_services_with(
            &destroyed_runtime,
            &placement,
            &intent,
            both,
            || async { Ok(false) },
        )
        .await;
        assert!(
            destroyed_runtime
                .deferred_daemon_service_ops
                .lock()
                .unwrap()
                .is_empty()
        );
        assert!(
            destroyed_runtime
                .deferred_direct_udp_service_ops
                .lock()
                .unwrap()
                .is_empty()
        );

        // 3. Teardown raced during POST Service -> Ensure followed immediately by Delete for both.
        let raced_runtime = FakeRuntimeDriver::default();
        *raced_runtime.ensure_access_ok.lock().unwrap() = true;
        let checks = AtomicUsize::new(0);
        reconcile_deferred_create_services_with(&raced_runtime, &placement, &intent, both, || {
            let n = checks.fetch_add(1, Ordering::SeqCst);
            async move { Ok(n == 0) }
        })
        .await;
        assert_eq!(
            *raced_runtime.deferred_daemon_service_ops.lock().unwrap(),
            vec![
                (env_id.to_owned(), DeferredDaemonServiceOp::Ensure),
                (env_id.to_owned(), DeferredDaemonServiceOp::Delete),
            ]
        );
        assert_eq!(
            *raced_runtime
                .deferred_direct_udp_service_ops
                .lock()
                .unwrap(),
            vec![
                (env_id.to_owned(), DeferredDaemonServiceOp::Ensure),
                (env_id.to_owned(), DeferredDaemonServiceOp::Delete),
            ]
        );

        // 4. Only direct-UDP deferred (when cw-daemon was already created synchronously)
        // ensures and cleans up only cw-tailnet-udp.
        let udp_only_runtime = FakeRuntimeDriver::default();
        *udp_only_runtime.ensure_access_ok.lock().unwrap() = true;
        let udp_only = DeferredCreateServices {
            daemon_service: false,
            direct_udp_service: true,
        };
        let udp_checks = AtomicUsize::new(0);
        reconcile_deferred_create_services_with(
            &udp_only_runtime,
            &placement,
            &intent,
            udp_only,
            || {
                let n = udp_checks.fetch_add(1, Ordering::SeqCst);
                async move { Ok(n == 0) }
            },
        )
        .await;
        assert!(
            udp_only_runtime
                .deferred_daemon_service_ops
                .lock()
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            *udp_only_runtime
                .deferred_direct_udp_service_ops
                .lock()
                .unwrap(),
            vec![
                (env_id.to_owned(), DeferredDaemonServiceOp::Ensure),
                (env_id.to_owned(), DeferredDaemonServiceOp::Delete),
            ]
        );
    }

    fn direct_env(state: &str, never_ran: bool) -> EnvironmentRow {
        EnvironmentRow {
            id: "env-direct".into(),
            org_id: "org-1".into(),
            preset_id: None,
            env_type: "sandbox".into(),
            state: state.into(),
            desired_state: "started".into(),
            external_cleanup_completed_at: None,
            cpu_millicores: 2000,
            memory_mb: 8192,
            disk_gb: 120,
            source_snapshot_id: None,
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            runtime_profile: crate::sandbox::template::RUNTIME_PROFILE_STANDARD.into(),
            storage_layout: Default::default(),
            systemd_environments_enabled: false,
            nested_kvm_enabled: false,
            never_ran,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec::default(),
            operation_generation: 2,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(codewire_access::ManagedCredentialClients::default()),
        }
    }

    fn direct_backend_row(pod_uid: Option<&str>) -> BackendRow {
        BackendRow {
            namespace: "dev-sandboxes".into(),
            claim_name: direct_claim_name("env-direct"),
            claim_uid: pod_uid.unwrap_or("pod-uid-1").into(),
            pod_name: "cw-dpool-2000m-8192mi-120gi-44f0fd83-1dcea65b".into(),
            pod_ip: "10.92.0.10".into(),
            pod_uid: pod_uid.map(str::to_owned),
            workspace_pvc_name: Some(
                "cw-dpool-2000m-8192mi-120gi-44f0fd83-1dcea65b-workspace".into(),
            ),
            workspace_pvc_uid: Some("pvc-uid-1".into()),
            setup_complete: true,
            ..Default::default()
        }
    }

    #[test]
    fn direct_create_recovery_action_routes_deleted_and_failed_direct_pods_to_recreation() {
        let env = direct_env("pending", false);
        let backend = direct_backend_row(Some("pod-uid-1"));

        // Deleted direct Pod on manual `cw start` (state=pending) -> RecreatePod.
        assert_eq!(
            direct_create_recovery_action(&env, Some(&backend), &RuntimeProbe::default()),
            DirectCreateRecovery::RecreatePod
        );

        // Crashed workspace container (phase=Failed) on manual `cw start` -> RecreatePod
        // instead of WaitForReady -> replace_terminal_workspace_pod (SandboxClaim lookup).
        let failed_probe = RuntimeProbe {
            claim_exists: true,
            claim_ready: false,
            claim_reason: "PodFailed".into(),
            pod_exists: true,
            pod_phase: "Failed".into(),
            pod_name: backend.pod_name.clone(),
            pod_uid: "pod-uid-1".into(),
            pod_ip: backend.pod_ip.clone(),
            ..Default::default()
        };
        assert_eq!(
            direct_create_recovery_action(&env, Some(&backend), &failed_probe),
            DirectCreateRecovery::RecreatePod
        );

        // Healthy matching direct Pod -> None (proceed straight to MarkRunning).
        let healthy_probe = RuntimeProbe {
            claim_exists: true,
            claim_ready: true,
            pod_exists: true,
            pod_phase: "Running".into(),
            pod_name: backend.pod_name.clone(),
            pod_uid: "pod-uid-1".into(),
            pod_ip: backend.pod_ip.clone(),
            ..Default::default()
        };
        assert_eq!(
            direct_create_recovery_action(&env, Some(&backend), &healthy_probe),
            DirectCreateRecovery::None
        );

        // SandboxClaim-backed environments are never routed to direct recovery.
        let mut claim_backend = backend.clone();
        claim_backend.claim_name = "sandbox-env-direct".into();
        assert_eq!(
            direct_create_recovery_action(&env, Some(&claim_backend), &failed_probe),
            DirectCreateRecovery::None
        );

        // Unbound initial create interrupted between TX1 and TX2:
        // live Pod -> ResumeLease; deleted/failed Pod -> RecreatePod.
        let creating_env = direct_env("creating", true);
        let unbound_backend = direct_backend_row(None);
        assert_eq!(
            direct_create_recovery_action(&creating_env, Some(&unbound_backend), &healthy_probe),
            DirectCreateRecovery::ResumeLease
        );
        assert_eq!(
            direct_create_recovery_action(&creating_env, Some(&unbound_backend), &failed_probe),
            DirectCreateRecovery::RecreatePod
        );
        assert_eq!(
            direct_create_recovery_action(
                &creating_env,
                Some(&unbound_backend),
                &RuntimeProbe::default()
            ),
            DirectCreateRecovery::RecreatePod
        );
    }

    #[test]
    fn noop_setup_fast_path_requires_empty_setup_started_intent_and_proven_ready_daemon() {
        let env = direct_env("creating", true);
        assert!(can_fast_path_noop_setup(
            &env,
            "pod-uid-1",
            "pod-uid-1",
            true,
            Some(1),
        ));

        // Any real setup work disables the TX3 no-op fast path.
        let mut with_install = env.clone();
        with_install.project_spec.install_command = "npm ci".into();
        assert!(!can_fast_path_noop_setup(
            &with_install,
            "pod-uid-1",
            "pod-uid-1",
            true,
            Some(1),
        ));

        let mut with_startup = env.clone();
        with_startup.project_spec.startup_script = "./start.sh".into();
        assert!(!can_fast_path_noop_setup(
            &with_startup,
            "pod-uid-1",
            "pod-uid-1",
            true,
            Some(1),
        ));

        let mut with_repo = env.clone();
        with_repo
            .project_spec
            .repositories
            .push(codewire_project::RepositorySpec {
                source: "https://example.test/org/repo.git".into(),
                destination: "/workspace/repo".into(),
                ..Default::default()
            });
        assert!(!can_fast_path_noop_setup(
            &with_repo,
            "pod-uid-1",
            "pod-uid-1",
            true,
            Some(1),
        ));

        let mut with_port = env.clone();
        with_port
            .project_spec
            .application_ports
            .push(codewire_project::ApplicationPort {
                port: 3000,
                label: "web".into(),
                access: "private".into(),
            });
        assert!(!can_fast_path_noop_setup(
            &with_port,
            "pod-uid-1",
            "pod-uid-1",
            true,
            Some(1),
        ));

        // Cancelled intent, unready daemon, missing defaults_generation, or Pod mismatch disable it.
        let mut cancelled = env.clone();
        cancelled.desired_state = "stopped".into();
        assert!(!can_fast_path_noop_setup(
            &cancelled,
            "pod-uid-1",
            "pod-uid-1",
            true,
            Some(1),
        ));
        assert!(!can_fast_path_noop_setup(
            &env,
            "pod-uid-1",
            "pod-uid-1",
            false,
            Some(1),
        ));
        assert!(!can_fast_path_noop_setup(
            &env,
            "pod-uid-1",
            "pod-uid-1",
            true,
            None,
        ));
        assert!(!can_fast_path_noop_setup(
            &env,
            "pod-uid-1",
            "other-pod-uid",
            true,
            Some(1),
        ));
        assert!(!can_fast_path_noop_setup(
            &env,
            "pod-uid-1",
            "",
            true,
            Some(1),
        ));
    }

    #[test]
    fn tx3_commit_entries_match_setup_complete_contract_for_noop_vs_real_setup() {
        let accepted = Some(Duration::from_millis(420));

        // Real setup path stops at publish_setup and leaves setup phases for setup runner.
        let real = DirectCreateCommitEntries::build(None, None, None, accepted, false, None);
        assert_eq!(
            real.log_phases,
            vec![
                "access_ready",
                "store_backend",
                "lifecycle_transition",
                "lifecycle_checkpoint",
                "mark_running",
                "publish_setup",
            ]
        );
        assert_eq!(real.journal_phases.len(), 3);
        assert!(real.log_noop_only.iter().all(|&flag| !flag));
        assert!(real.journal_noop_only.iter().all(|&flag| !flag));

        // Metal V2 inline path includes `create_claim` completed before `access_ready`.
        let with_claim = DirectCreateCommitEntries::build(
            Some(serde_json::json!({ "duration_ms": 569 })),
            None,
            None,
            accepted,
            false,
            None,
        );
        assert_eq!(with_claim.log_phases[0], "create_claim");
        assert_eq!(with_claim.log_statuses[0], "completed");
        assert_eq!(with_claim.log_phases[1], "access_ready");
        assert_eq!(with_claim.log_phases.len(), real.log_phases.len() + 1);

        // No-op fast path with TTL appends all setup logs and mirrored checkpoints + shutdown_at.
        let noop = DirectCreateCommitEntries::build(None, None, None, accepted, true, Some(1800));
        assert_eq!(noop.log_noop_only.len(), noop.log_phases.len());
        assert_eq!(noop.journal_noop_only.len(), noop.journal_phases.len());
        assert_eq!(
            noop.log_noop_only.iter().filter(|&&flag| !flag).count(),
            real.log_phases.len()
        );
        assert_eq!(
            noop.journal_noop_only.iter().filter(|&&flag| !flag).count(),
            real.journal_phases.len()
        );
        let pairs: Vec<_> = noop
            .log_phases
            .iter()
            .copied()
            .zip(noop.log_statuses.iter().copied())
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("access_ready", "completed"),
                ("store_backend", "completed"),
                ("lifecycle_transition", "completed"),
                ("lifecycle_checkpoint", "completed"),
                ("mark_running", "completed"),
                ("publish_setup", "completed"),
                ("health_check", "started"),
                ("health_check", "completed"),
                ("configure_environment", "started"),
                ("configure_environment", "completed"),
                ("complete", "completed"),
                ("lifecycle_checkpoint", "completed"),
            ]
        );
        let journal_checkpoints: Vec<_> = noop
            .journal_checkpoints
            .iter()
            .copied()
            .zip(noop.journal_statuses.iter().copied())
            .collect();
        assert_eq!(
            journal_checkpoints,
            vec![
                (None, "completed"),
                (Some("started_at"), "completed"),
                (Some("publish_setup"), "completed"),
                (Some("health_check"), "started"),
                (Some("health_check"), "completed"),
                (Some("configure_environment"), "started"),
                (Some("configure_environment"), "completed"),
                (Some("complete"), "completed"),
                (Some("shutdown_at"), "completed"),
            ]
        );
    }

    #[test]
    fn plain_warm_interception_predecision_fails_closed_on_secrets_credentials_or_non_broker() {
        let plain_env = direct_env("creating", true);
        let plain_captured = CapturedBootstrap {
            operation_generation: 1,
            projection_selection_sha256: None,
            managed_credential_clients: codewire_access::WorkspaceBindingClients::default()
                .encode(),
        };

        assert!(can_predecide_plain_warm_interception(
            true,
            true,
            &plain_env,
            &plain_captured,
        ));
        assert!(!can_predecide_plain_warm_interception(
            false,
            true,
            &plain_env,
            &plain_captured,
        ));
        assert!(!can_predecide_plain_warm_interception(
            true,
            false,
            &plain_env,
            &plain_captured,
        ));

        let mut env_with_secret = plain_env.clone();
        env_with_secret.project_spec.secrets.environment = "env-secret".into();
        assert!(!can_predecide_plain_warm_interception(
            true,
            true,
            &env_with_secret,
            &plain_captured,
        ));

        let mut env_with_creds = plain_env.clone();
        env_with_creds.project_spec.credentials = Some(codewire_project::CredentialBinding {
            profile: "p".into(),
        });
        assert!(!can_predecide_plain_warm_interception(
            true,
            true,
            &env_with_creds,
            &plain_captured,
        ));

        let captured_with_digest = CapturedBootstrap {
            projection_selection_sha256: Some("a".repeat(64)),
            ..plain_captured.clone()
        };
        assert!(!can_predecide_plain_warm_interception(
            true,
            true,
            &plain_env,
            &captured_with_digest,
        ));

        let captured_with_client = CapturedBootstrap {
            managed_credential_clients: "invalid-clients-encoding".into(),
            ..plain_captured
        };
        assert!(!can_predecide_plain_warm_interception(
            true,
            true,
            &plain_env,
            &captured_with_client,
        ));
    }

    #[tokio::test]
    async fn host_key_mismatch_wrapped_in_readiness_wait_triggers_slot_retirement() {
        let mismatch = crate::sandbox::sidecar::HostKeyMismatchError {
            pod_uid: Some("pod-uid-poisoned".into()),
            detail: "Unknown server key".into(),
        };
        let wrapped_err: anyhow::Result<()> = super::super::readiness::readiness_wait(async move {
            Err::<(), anyhow::Error>(mismatch.into())
        })
        .await;
        let wrapped = wrapped_err.expect_err("readiness_wait must propagate error");
        assert!(
            wrapped
                .downcast_ref::<super::super::readiness::ReadinessWaitFailed>()
                .is_some(),
            "error must be wrapped in ReadinessWaitFailed as in production"
        );
        assert!(
            super::super::readiness::is_host_key_mismatch(&wrapped),
            "readiness::is_host_key_mismatch must unwrap ReadinessWaitFailed"
        );

        let mut retired_error = None;
        let outcome = handle_direct_warm_prove_result::<(), _, _>(Err(wrapped), true, |err| {
            retired_error = Some(format!("{err:#}"));
            async { Ok(()) }
        })
        .await
        .expect("poisoned slot retirement must return Ok(None) to fall through");
        assert!(outcome.is_none());
        let retired_msg = retired_error.expect("retire callback must be invoked");
        assert!(retired_msg.contains("Unknown server key"));

        // Context-wrapped ReadinessWaitFailed also triggers retirement on never_ran creates.
        let nested_mismatch = crate::sandbox::sidecar::HostKeyMismatchError {
            pod_uid: Some("pod-uid-poisoned-2".into()),
            detail: "Unknown server key".into(),
        };
        let nested = super::super::readiness::readiness_wait(async move {
            Err::<(), anyhow::Error>(anyhow::Error::from(nested_mismatch).context("access probe"))
        })
        .await
        .expect_err("nested readiness_wait error")
        .context("direct warm prove");
        let mut nested_retired = false;
        let nested_outcome = handle_direct_warm_prove_result::<(), _, _>(Err(nested), true, |_| {
            nested_retired = true;
            async { Ok(()) }
        })
        .await
        .expect("nested mismatch must trigger retirement");
        assert!(nested_retired);
        assert!(nested_outcome.is_none());

        // Environments that already ran or non-mismatch readiness failures must not retire.
        let already_ran_err = super::super::readiness::readiness_wait(async {
            Err::<(), anyhow::Error>(
                crate::sandbox::sidecar::HostKeyMismatchError {
                    pod_uid: Some("pod-uid-ran".into()),
                    detail: "Unknown server key".into(),
                }
                .into(),
            )
        })
        .await
        .expect_err("already-ran mismatch error");
        let mut already_ran_retired = false;
        assert!(
            handle_direct_warm_prove_result::<(), _, _>(Err(already_ran_err), false, |_| {
                already_ran_retired = true;
                async { Ok(()) }
            })
            .await
            .is_err()
        );
        assert!(!already_ran_retired);

        let timeout_err = super::super::readiness::readiness_wait(async {
            Err::<(), anyhow::Error>(anyhow::anyhow!("readiness timed out"))
        })
        .await
        .expect_err("timeout error");
        let mut timeout_retired = false;
        assert!(
            handle_direct_warm_prove_result::<(), _, _>(Err(timeout_err), true, |_| {
                timeout_retired = true;
                async { Ok(()) }
            })
            .await
            .is_err()
        );
        assert!(!timeout_retired);
    }
}
