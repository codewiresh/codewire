//! Direct warm-Pod create fast path (#7060).
//!
//! When `CODEWIRE_DIRECT_WARM_POOL=true`, creates matching a configured
//! `(shape, runtime_profile)` direct warm pool lease a pre-attested, daemon-
//! parked Pod+PVC slot atomically via `FOR UPDATE SKIP LOCKED` in Postgres,
//! stamp the 3 identity labels in parallel with `ensure_access_for_create`
//! (1 K8s RTT), commit the Pod-scoped binding + in-process wakeup, prove SSH
//! access directly on `pod_ip`, and commit `creating -> running` in one pass.

use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, Patch, PatchParams};
use tokio::sync::watch;

use super::super::activity_authority::{ActivityAuthority, is_authority_lost};
use super::super::env_data::EnvironmentRow;
use super::super::environment_auth::WorkspaceCredentialScope;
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
    ReconciledRuntime, SandboxWorkerCfg, elapsed_meta, emit_create_log, front_door_hosts,
    observe_create_stage, pool_route, readiness_wait, ready_timeout_for_environment,
    run_template_mutation, validate_template_metadata,
};
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::kubernetes::warm_pools;
use crate::runtime::{BoundPodHint, Placement, RenderingIntent};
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

    // Single template-mutation fence around both 1-RTT K8s calls so they run
    // truly in parallel without self-serializing on Postgres FOR NO KEY UPDATE.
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
    run_template_mutation(authority, intent, CREATE_MUTATION_STATES, async {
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

    let (proven_pod_uid, daemon_read) = commit_binding_and_prove(
        ctx,
        authority,
        &placement,
        &leased.slot,
        leased.initial_bootstrap,
        env_id,
        profile,
    )
    .await?;

    finalize_direct_create(authority, leased.slot, proven_pod_uid, daemon_read, env_id).await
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
    slot: &WarmPoolSlotRow,
    initial_bootstrap: CapturedBootstrap,
    env_id: &str,
    profile: StartProfile,
) -> anyhow::Result<(String, DaemonRead)> {
    // TX2: Commit Pod-scoped workspace binding and wake parked BindWorkspace.
    let bind_started = std::time::Instant::now();
    let mut tx = authority.pool().begin().await?;
    let locked_env = authority
        .lock_transaction_for_states_with_env(&mut tx, CREATE_MUTATION_STATES)
        .await?;
    let captured = pod_scope_capture(&locked_env).unwrap_or(initial_bootstrap);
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

    // Prove workspace SSH access directly on the bound Pod IP.
    let gateway_started = std::time::Instant::now();
    let proven_pod_uid = authority
        .run_while_authoritative_for_states(
            CREATE_MUTATION_STATES,
            readiness_wait(front_door_hosts::prove_access_fast(
                ctx,
                placement,
                env_id,
                ready_timeout_for_environment(&ctx.sandbox_cfg, &locked_env),
                &RecordedHostKeys(&ctx.pool),
                Some(bound_pod_rx),
            )),
        )
        .await?;
    let gateway_elapsed = gateway_started.elapsed();

    let daemon_read = DaemonRead::spawn_at(ctx, &slot.namespace, env_id, Some(&slot.pod_ip));
    let accepted = since_accepted(&ctx.pool, env_id).await;
    let gateway_meta = Some(serde_json::json!({
        "duration_ms": duration_ms(gateway_elapsed),
        "namespace": slot.namespace,
    }));
    emit_create_log(
        authority,
        "access_ready",
        "completed",
        "",
        with_since_accepted(gateway_meta, accepted),
    )
    .await?;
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
    Ok((proven_pod_uid, daemon_read))
}

async fn finalize_direct_create(
    authority: &ActivityAuthority,
    slot: WarmPoolSlotRow,
    proven_pod_uid: String,
    daemon_read: DaemonRead,
    env_id: &str,
) -> anyhow::Result<Option<CreateHandover>> {
    let claim_name = direct_claim_name(env_id);
    let claim_uid = slot.pod_uid.clone();
    // TX3: Collect daemon status and commit store_backend + creating -> running
    // + mark_started + daemon_ready + publish_setup in one fenced transaction.
    let daemon = daemon_read.finish().await;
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
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().to_string(),
        uuid::Uuid::new_v4().simple().to_string(),
    ];
    let mut log_phases = vec![
        "store_backend",
        "lifecycle_transition",
        "lifecycle_checkpoint",
        "mark_running",
    ];
    let mut log_messages = vec![
        "Backend updated".to_owned(),
        "state transition creating -> running".to_owned(),
        "started timestamp recorded".to_owned(),
        "Sandbox running".to_owned(),
    ];
    let mut log_metadatas = vec![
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

const PATCH_429_RETRY_BASE_DELAYS: [Duration; 3] = [
    Duration::from_millis(50),
    Duration::from_millis(150),
    Duration::from_millis(350),
];
const PATCH_429_JITTER_MAX_MS: u64 = 40;

fn is_k8s_too_many_requests(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(resp) if resp.code == 429)
}

fn jittered_retry_delay(base: Duration, attempt: usize) -> Duration {
    if base.is_zero() {
        return Duration::ZERO;
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::from(d.subsec_nanos()));
    let jitter_ms =
        nanos.wrapping_add((attempt as u64).wrapping_mul(17)) % (PATCH_429_JITTER_MAX_MS + 1);
    base + Duration::from_millis(jitter_ms)
}

async fn retry_k8s_too_many_requests<T, F, Fut>(
    pod_name: &str,
    base_delays: &[Duration],
    mut op: F,
) -> Result<T, kube::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, kube::Error>>,
{
    let mut attempt = 0;
    loop {
        match op().await {
            Ok(value) => return Ok(value),
            Err(error) if is_k8s_too_many_requests(&error) && attempt < base_delays.len() => {
                let delay = jittered_retry_delay(base_delays[attempt], attempt);
                attempt += 1;
                tracing::warn!(
                    pod = pod_name,
                    attempt,
                    delay_ms = delay.as_millis() as u64,
                    "direct warm-Pod identity patch received 429 TooManyRequests; retrying"
                );
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
            Err(error) => return Err(error),
        }
    }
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
    retry_k8s_too_many_requests(pod_name, &PATCH_429_RETRY_BASE_DELAYS, || {
        pods.patch(pod_name, &patch_params, &patch)
    })
    .await
    .map_err(|error| anyhow::anyhow!("patch direct warm-Pod {pod_name} identity: {error}"))?;
    Ok(())
}

/// Ensures the access stack for a direct warm-Pod slot: freshly leased slots
/// use the 1-RTT `ensure_access_for_create` cache path, while resumed slots
/// use `ensure_access` so an already-created `cw-udp-<env>` Service keeps its
/// allocated UDP port rather than pulling a different cached port (#6925).
async fn ensure_direct_slot_access(
    runtime: &dyn crate::runtime::RuntimeAccess,
    placement: &Placement,
    intent: &RenderingIntent,
    resumed: bool,
) -> anyhow::Result<()> {
    if resumed {
        runtime.ensure_access(placement, intent).await
    } else {
        runtime.ensure_access_for_create(placement, intent).await
    }
}

/// Helper to detect authority loss when callers inspect direct warm-create errors.
pub(crate) fn direct_create_authority_lost(error: &anyhow::Error) -> bool {
    is_authority_lost(error)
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
            vec!["ensure_access_for_create", "ensure_access"]
        );
    }

    fn k8s_api_error(code: u16, reason: &str) -> kube::Error {
        kube::Error::Api(
            kube::core::Status {
                metadata: Default::default(),
                status: Some(kube::core::response::StatusSummary::Failure),
                message: format!("status {code}"),
                reason: reason.to_owned(),
                details: None,
                code,
            }
            .boxed(),
        )
    }

    #[tokio::test]
    async fn patch_identity_retries_transient_429_and_succeeds() {
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let delays = [Duration::ZERO; 3];
        let result = retry_k8s_too_many_requests("cw-dpool-test", &delays, || {
            let n = attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            async move {
                if n < 2 {
                    Err(k8s_api_error(429, "TooManyRequests"))
                } else {
                    Ok("patched")
                }
            }
        })
        .await;

        assert_eq!(result.unwrap(), "patched");
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn patch_identity_does_not_retry_non_429_errors() {
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let delays = [Duration::ZERO; 3];
        let result: Result<(), kube::Error> =
            retry_k8s_too_many_requests("cw-dpool-test", &delays, || {
                attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Err(k8s_api_error(409, "Conflict")) }
            })
            .await;

        assert!(result.is_err());
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn patch_identity_stops_after_bounded_429_retries() {
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let delays = [Duration::ZERO; 3];
        let result: Result<(), kube::Error> =
            retry_k8s_too_many_requests("cw-dpool-test", &delays, || {
                attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async { Err(k8s_api_error(429, "TooManyRequests")) }
            })
            .await;

        assert!(is_k8s_too_many_requests(&result.unwrap_err()));
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 4);
    }
}
