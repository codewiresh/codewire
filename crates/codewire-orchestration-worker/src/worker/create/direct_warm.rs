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
    BindingRecord, CapturedBootstrap, WriteOutcome, fast_bind::record_bind_log_in_tx,
    pod_scope_capture, wake_bound_standard_pod, write_binding,
};
use super::{
    ACCESS_READY_STARTED_MESSAGE, CREATE_MUTATION_STATES, CreateHandover, DaemonRead,
    ReconciledRuntime, SandboxWorkerCfg, duration_meta, elapsed_meta, front_door_hosts,
    observe_create_stage, pool_route, readiness_wait, ready_timeout_for_environment, record_error,
    validate_template_metadata,
};
use crate::lifecycle::{PgLifecycleStore, Service};
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::kubernetes::warm_pools;
use crate::runtime::{
    BoundPodHint, DeferredDaemonServiceOp, Placement, PostBindAccess, RenderingIntent,
    RuntimeAccess, RuntimeDriver, RuntimeProbe,
};
use crate::sandbox::client::retry_paced_k8s_mutation;
use crate::sandbox::direct_pool::{
    direct_claim_name, direct_warm_pool_enabled, identity_label_json_patch,
    store::{
        WarmPoolSlotRow, has_ready_parked_slot, lease_ready_slot_in_tx,
        load_slot_for_environment_in_tx,
    },
};
use crate::sandbox::host_keys::RecordedHostKeys;
use crate::sandbox::template::render_sandbox_template;
use crate::sandbox::warm_pool::{pool_revision, shape_label};
use crate::start_metrics::StartProfile;
use crate::start_metrics::{CreateMilestone, StartPath, StartStage};
use crate::worker::WorkerContext;

/// Resolved direct warm-pool key for one create candidate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectWarmPoolTarget {
    pub shape: String,
    pub runtime_profile: String,
    pub pool_name: String,
    pub pool_revision: String,
}

/// Match an environment create against the configured direct warm pools,
/// requiring exact rendering-revision equality between the environment's own
/// rendering and the pool's identity-free rendering.
pub fn match_direct_warm_pool(
    cfg: &SandboxWorkerCfg,
    env: &EnvironmentRow,
    image_ref: &str,
    intent: &RenderingIntent,
) -> Option<DirectWarmPoolTarget> {
    if !direct_warm_pool_enabled() {
        return None;
    }
    let wanted = pool_route::pool_candidate(cfg, env, image_ref, intent).ok()?;
    let namespace = cfg.sandbox_namespace.trim();
    if namespace.is_empty() {
        return None;
    }
    let render_cfg = KubernetesRenderConfig::from(cfg);
    let desired = warm_pools::render_pool(&render_cfg, namespace, &wanted).ok()?;
    let own_opts = render_cfg.environment(intent).ok()?;
    let own_rev = pool_revision(&render_sandbox_template(namespace, &own_opts)["spec"]);
    if own_rev != desired.objects.revision {
        return None;
    }
    Some(DirectWarmPoolTarget {
        shape: shape_label(wanted.configured.shape),
        runtime_profile: own_opts.runtime_profile_spec().profile,
        pool_name: desired.objects.name,
        pool_revision: desired.objects.revision,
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
    )
    .await
    .unwrap_or(false)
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
    let already_stamped = leased.already_stamped;
    await_external_mutation(async {
        let patch_fut = async {
            if already_stamped {
                Ok(())
            } else {
                patch_direct_pod_identity(kube, &slot_ns, &slot_pod_name, &patch_body).await
            }
        };
        let access_fut = ensure_direct_slot_access(runtime, &placement, intent, leased.resumed);
        tokio::try_join!(patch_fut, access_fut)?;
        Ok(())
    })
    .await?;

    let (proven_pod_uid, gateway_elapsed, daemon_read, post_bind_access) =
        commit_binding_and_prove(ctx, authority, &placement, intent, &leased, profile).await?;

    let handover = finalize_direct_create(
        authority,
        leased.slot,
        proven_pod_uid,
        gateway_elapsed,
        daemon_read,
        env_id,
        profile,
    )
    .await?;

    if post_bind_access == PostBindAccess::DaemonServiceDeferred
        && let Some(runtime_arc) = ctx.runtime.as_ref().map(Arc::clone)
    {
        spawn_deferred_daemon_service(ctx.pool.clone(), runtime_arc, placement, intent.clone());
    }

    Ok(handover)
}

struct LeasedDirectSlot {
    slot: WarmPoolSlotRow,
    org_id: String,
    initial_bootstrap: CapturedBootstrap,
    already_stamped: bool,
    resumed: bool,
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
        env_id,
    )
    .await?
    else {
        tx.rollback().await?;
        return Ok(None);
    };

    let claim_name = direct_claim_name(env_id);
    let claim_uid = slot.pod_uid.clone();
    let claim_elapsed = started.elapsed();
    let claim_meta = elapsed_meta(claim_elapsed);
    let updated: i64 = sqlx::query_scalar(
        r#"WITH backend_upd AS (
               UPDATE sandbox_environment_backend
                  SET sandbox_claim_name = $1,
                      sandbox_claim_uid = $2,
                      pod_name = $3,
                      pod_ip = $4,
                      workspace_pvc_name = $5,
                      workspace_pvc_uid = $6
                WHERE environment_id = $7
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
    }))
}

async fn commit_binding_and_prove(
    ctx: &WorkerContext,
    authority: &ActivityAuthority,
    placement: &Placement,
    intent: &RenderingIntent,
    leased: &LeasedDirectSlot,
    profile: StartProfile,
) -> anyhow::Result<(String, Duration, DaemonRead, PostBindAccess)> {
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
    let outcome = write_binding(&mut tx, &record).await?;
    let bind_milestone = if outcome == WriteOutcome::Recorded {
        record_bind_log_in_tx(&mut tx, &locked_env, StartPath::Warm, bind_started).await?
    } else {
        None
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
    // resumes and reconnects `BindWorkspace` immediately (#5602, #7060).
    wake_bound_standard_pod(outcome, &locked_env, CREATE_MUTATION_STATES, &slot.pod_ip);

    // Prove workspace SSH access directly on the bound Pod IP while checking
    // post-bind access: when `cw-direct-warm-claimed` is verified exact, no
    // per-environment K8s writes block `running` and `cw-daemon-<env>` is
    // created asynchronously post-`running`; otherwise both `cw-daemon-<env>`
    // and `cw-daemon-net-<env>` complete synchronously before `running`.
    // TX2 just verified authority, so defer the first background authority poll.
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
    let (proven_pod_uid, post_bind_access) = authority
        .run_while_authoritative_for_states_after_commit(CREATE_MUTATION_STATES, async {
            let prove_fut = readiness_wait(front_door_hosts::prove_access_fast(
                ctx,
                placement,
                env_id,
                ready_timeout_for_environment(&ctx.sandbox_cfg, &locked_env),
                &host_keys,
                Some(bound_pod_rx),
            ));
            tokio::try_join!(prove_fut, daemon_svc_fut)
        })
        .await?;
    let gateway_elapsed = gateway_started.elapsed();
    let daemon_read = DaemonRead::spawn_at(ctx, &slot.namespace, env_id, Some(&slot.pod_ip));
    Ok((
        proven_pod_uid,
        gateway_elapsed,
        daemon_read,
        post_bind_access,
    ))
}

async fn finalize_direct_create(
    authority: &ActivityAuthority,
    slot: WarmPoolSlotRow,
    proven_pod_uid: String,
    gateway_elapsed: Duration,
    daemon_read: DaemonRead,
    env_id: &str,
    profile: StartProfile,
) -> anyhow::Result<Option<CreateHandover>> {
    let claim_name = direct_claim_name(env_id);
    let claim_uid = slot.pod_uid.clone();
    // Overlap daemon readiness RPC with accepted-time read, then commit
    // access_ready + store_backend + creating -> running + mark_started +
    // daemon_ready + publish_setup in one fenced transaction (TX3).
    let (daemon, accepted) = tokio::join!(
        daemon_read.finish(),
        since_accepted(authority.pool(), env_id),
    );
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
    let mut defaults_generation = None;
    let mut daemon_ready = false;
    let mut daemon_msg_meta = None;
    if let Some(daemon) = daemon {
        daemon_ready = daemon.state == "ready";
        defaults_generation = daemon.defaults_generation;
        daemon_msg_meta = Some(super::super::setup::daemon_ready_log(&daemon));
    }

    let mut tx = authority.pool().begin().await?;
    let mut final_env = authority
        .lock_transaction_for_states_with_env(&mut tx, &["creating"])
        .await?;
    let updated_backend = sqlx::query(
        r#"UPDATE sandbox_environment_backend
              SET pod_ip = $1, pod_name = $2
            WHERE environment_id = $3
              AND namespace = $4
              AND sandbox_claim_uid = $5
              AND pod_uid = $6"#,
    )
    .bind(&slot.pod_ip)
    .bind(&slot.pod_name)
    .bind(env_id)
    .bind(&slot.namespace)
    .bind(&claim_uid)
    .bind(&slot.pod_uid)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    anyhow::ensure!(
        updated_backend == 1,
        "direct warm backend changed before transition to running"
    );

    let transition_meta = serde_json::json!({
        "kind": "state_transition",
        "from": "creating",
        "to": "running",
    });
    let started_meta = serde_json::json!({ "kind": "started_at" });
    let mut log_ids = vec![
        uuid::Uuid::new_v4().simple().to_string(),
        uuid::Uuid::new_v4().simple().to_string(),
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().simple().to_string(),
    ];
    let mut log_phases = vec![
        "access_ready",
        "store_backend",
        "lifecycle_transition",
        "lifecycle_checkpoint",
        "mark_running",
    ];
    let mut log_messages = vec![
        String::new(),
        "Backend updated".to_owned(),
        "state transition creating -> running".to_owned(),
        "started timestamp recorded".to_owned(),
        "Sandbox running".to_owned(),
    ];
    let mut log_metadatas = vec![
        gateway_meta,
        None,
        Some(transition_meta.clone()),
        Some(started_meta.clone()),
        None,
    ];
    if let Some((message, metadata)) = daemon_msg_meta {
        let label = if message.is_empty() {
            super::super::env_log::env_phase_label("daemon_ready").to_owned()
        } else {
            message
        };
        log_ids.push(uuid::Uuid::new_v4().simple().to_string());
        log_phases.push("daemon_ready");
        log_messages.push(label);
        log_metadatas.push(Some(metadata));
    }
    log_ids.push(uuid::Uuid::new_v4().simple().to_string());
    log_phases.push("publish_setup");
    log_messages.push(super::super::env_log::env_phase_label("publish_setup").to_owned());
    log_metadatas.push(None);

    sqlx::query(
        r#"WITH env_upd AS (
               UPDATE environments
                  SET state = 'running',
                      state_changed_at = NOW(),
                      started_at = NOW(),
                      stopped_at = NULL,
                      last_activity_at = NOW(),
                      error_reason = NULL,
                      error_code = NULL,
                      restart_pending_cause = NULL
                WHERE id = $1 AND state = 'creating'
               RETURNING id
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT l.id, e.id, l.phase, 'completed', l.message, l.metadata
                 FROM env_upd e
                 CROSS JOIN UNNEST($2::text[], $3::text[], $4::text[], $5::jsonb[])
                   AS l(id, phase, message, metadata)
           ),
           journal_ins AS (
               INSERT INTO environment_lifecycle_journal
                   (id, environment_id, kind, actor, phase, status,
                    from_state, to_state, checkpoint, reason, metadata)
               SELECT j.id, e.id, j.kind, j.actor, j.phase, 'completed',
                      j.from_state, j.to_state, j.checkpoint, j.reason, j.metadata
                 FROM env_upd e
                 CROSS JOIN (VALUES
                     ($6, 'transition', 'lifecycle_service', 'lifecycle_transition', 'creating', 'running', NULL,
                      'state transition creating -> running', $9::jsonb),
                     ($7, 'checkpoint', 'lifecycle_service', 'lifecycle_checkpoint', NULL, NULL, 'started_at',
                      'started timestamp recorded', $10::jsonb),
                     ($8, 'checkpoint', 'worker', 'publish_setup', NULL, NULL, 'publish_setup',
                      'Starting setup', NULL::jsonb)
                 ) AS j(id, kind, actor, phase, from_state, to_state, checkpoint, reason, metadata)
           )
           SELECT pg_notify('environment_logs', id) FROM env_upd"#,
    )
    .bind(env_id)
    .bind(&log_ids)
    .bind(&log_phases)
    .bind(&log_messages)
    .bind(&log_metadatas)
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(uuid::Uuid::new_v4().to_string())
    .bind(&transition_meta)
    .bind(&started_meta)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;

    final_env.state = "running".to_owned();
    final_env.never_ran = false;
    let reconciled = ReconciledRuntime {
        environment: final_env,
        namespace: slot.namespace,
        claim_name,
        claim_uid,
        pod_name: slot.pod_name,
        pod_uid: slot.pod_uid,
        pod_ip: slot.pod_ip,
    };

    Ok(Some(CreateHandover {
        runtime: reconciled,
        proven_pod_uid: Some(proven_pod_uid),
        defaults_generation,
        daemon_ready,
        pod_marks: None,
    }))
}

async fn patch_direct_pod_identity(
    kube: &kube::Client,
    namespace: &str,
    pod_name: &str,
    patch: &serde_json::Value,
) -> anyhow::Result<()> {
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
    .map_err(|error| anyhow::anyhow!("patch direct warm-Pod {pod_name} identity: {error}"))?;
    Ok(())
}

const DEFERRED_DAEMON_SERVICE_MAX_IN_FLIGHT: usize = 8;

fn deferred_daemon_service_semaphore() -> &'static Arc<Semaphore> {
    static SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();
    SEMAPHORE.get_or_init(|| Arc::new(Semaphore::new(DEFERRED_DAEMON_SERVICE_MAX_IN_FLIGHT)))
}

async fn environment_needs_daemon_service(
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

async fn reconcile_deferred_daemon_service_with<F, Fut>(
    runtime: &dyn RuntimeAccess,
    placement: &Placement,
    intent: &RenderingIntent,
    mut needs_service: F,
) where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<bool, sqlx::Error>>,
{
    let env_id = intent.identity.environment_id.as_str();
    match needs_service().await {
        Ok(true) => {}
        Ok(false) => return,
        Err(error) => {
            tracing::warn!(
                env = env_id,
                %error,
                "deferred daemon service pre-check failed; skipping creation"
            );
            return;
        }
    }
    if let Err(error) = runtime
        .apply_deferred_daemon_service(placement, intent, DeferredDaemonServiceOp::Ensure)
        .await
    {
        tracing::warn!(
            env = env_id,
            %error,
            "deferred cw-daemon Service creation failed"
        );
        return;
    }
    match needs_service().await {
        Ok(true) => {}
        Ok(false) => {
            if let Err(error) = runtime
                .apply_deferred_daemon_service(placement, intent, DeferredDaemonServiceOp::Delete)
                .await
            {
                tracing::warn!(
                    env = env_id,
                    %error,
                    "cleanup of raced deferred cw-daemon Service failed"
                );
            }
        }
        Err(error) => {
            tracing::warn!(
                env = env_id,
                %error,
                "deferred daemon service post-check failed"
            );
        }
    }
}

fn spawn_deferred_daemon_service(
    pool: sqlx::PgPool,
    runtime: Arc<dyn RuntimeDriver>,
    placement: Placement,
    intent: RenderingIntent,
) {
    tokio::spawn(async move {
        let Ok(_permit) = Arc::clone(deferred_daemon_service_semaphore())
            .acquire_owned()
            .await
        else {
            return;
        };
        let env_id = intent.identity.environment_id.clone();
        reconcile_deferred_daemon_service_with(runtime.as_ref(), &placement, &intent, || {
            environment_needs_daemon_service(&pool, &env_id)
        })
        .await;
    });
}

/// Ensures the pre-bind access stack for a direct warm-Pod slot: freshly leased
/// slots create only the bind-required direct-UDP Service and broker
/// NetworkPolicy before TX2 (overlapping `cw-daemon-<env>` ClusterIP Service
/// with `bound -> access_ready`), while resumed slots use full `ensure_access`
/// so an already-created `cw-udp-<env>` Service keeps its allocated UDP port
/// (#6925).
async fn ensure_direct_slot_access(
    runtime: &dyn crate::runtime::RuntimeAccess,
    placement: &Placement,
    intent: &RenderingIntent,
    resumed: bool,
) -> anyhow::Result<()> {
    if resumed {
        runtime.ensure_access(placement, intent).await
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
        ctx, env, backend, authority, states, None, false,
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
            systemd_opted_in: false,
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
            vec!["ensure_pre_bind_access_for_create", "ensure_access"]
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
            systemd_opted_in: false,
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

        // 1. Live environment -> Ensure only.
        let live_runtime = FakeRuntimeDriver::default();
        *live_runtime.ensure_access_ok.lock().unwrap() = true;
        reconcile_deferred_daemon_service_with(&live_runtime, &placement, &intent, || async {
            Ok(true)
        })
        .await;
        assert_eq!(
            *live_runtime.deferred_daemon_service_ops.lock().unwrap(),
            vec![(env_id.to_owned(), DeferredDaemonServiceOp::Ensure)]
        );

        // 2. Already destroying before permit -> zero K8s writes.
        let destroyed_runtime = FakeRuntimeDriver::default();
        *destroyed_runtime.ensure_access_ok.lock().unwrap() = true;
        reconcile_deferred_daemon_service_with(&destroyed_runtime, &placement, &intent, || async {
            Ok(false)
        })
        .await;
        assert!(
            destroyed_runtime
                .deferred_daemon_service_ops
                .lock()
                .unwrap()
                .is_empty()
        );

        // 3. Teardown raced during POST Service -> Ensure followed immediately by Delete.
        let raced_runtime = FakeRuntimeDriver::default();
        *raced_runtime.ensure_access_ok.lock().unwrap() = true;
        let checks = AtomicUsize::new(0);
        reconcile_deferred_daemon_service_with(&raced_runtime, &placement, &intent, || {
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
            systemd_environments_enabled: false,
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
}
