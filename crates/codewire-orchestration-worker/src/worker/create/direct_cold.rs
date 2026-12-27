//! Direct Pod + PVC cold-create, custom-image (`oci-pull`), and snapshot-restore /
//! ephemeral-fork create path (#7414).
//!
//! When `CODEWIRE_DIRECT_COLD_CREATE=true`, non-confidential cold creates (warm
//! pool miss, non-pooled shape, custom image, or snapshot/fork restore) create a
//! 1:1 PVC (`<slot>-workspace`, optionally carrying `spec.dataSource` for a
//! `VolumeSnapshot`) and Pod (`<slot>`) directly in the sandbox namespace without
//! creating a `SandboxTemplate`, shadow `SandboxWarmPool`, or `SandboxClaim`.
//!
//! Direct cold Pods use the exact same `cw-dpool-...` slot naming,
//! `codewire.sh/direct-warm-pool` label, `direct-<env_id>` synthetic claim name,
//! static `cw-direct-warm-pool` / `cw-direct-warm-claimed` NetworkPolicies, and
//! `lifecycle/direct.rs` stop/start/delete/running-reconcile path as direct
//! warm-Pod slots.

use std::time::Duration;

use codewire_daemon_proto::{
    POD_RUNTIME_IMAGE_SOURCE_ENV, POD_RUNTIME_IMAGE_SOURCE_OCI_PULL, POD_RUNTIME_VM_STATE_ENV,
    POD_RUNTIME_VM_STATE_NEW,
};
use futures::StreamExt;
use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use kube::api::{Api, DeleteParams, PostParams, Preconditions, WatchEvent, WatchParams};
use tokio::sync::watch;

use super::super::activity_authority::{
    ActivityAuthority, await_external_mutation, is_authority_lost,
};
use super::super::env_data::{BackendRow, EnvironmentRow};
use super::super::env_log::emit_authoritative_environment_log_for_states;
use super::super::environment_auth::WorkspaceCredentialScope;
use super::super::start_timing::{
    ColdStartReason, claim_start_meta, cold_progress_meta, duration_ms, record_create_milestone,
    since_accepted, start_path_meta, start_profile, with_since_accepted,
};
use super::super::workspace_binding::{
    BindingRecord, WriteOutcome, fast_bind::record_bind_log_in_tx, pod_scope_capture, write_binding,
};
use super::{
    ACCESS_READY_STARTED_MESSAGE, CREATE_MUTATION_STATES, DaemonRead, SandboxWorkerCfg,
    duration_meta, emit_create_log, front_door_hosts, observe_create_stage, readiness_wait,
    ready_timeout_for_environment, validate_template_metadata,
};
use crate::runtime::kubernetes::observation::member_facts;
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::{
    BoundPodHint, DirectPodAttestationExpectation, Isolation, Placement, RenderingIntent,
    RuntimeDriver,
};
use crate::sandbox::client::{
    ContainerStartFailed, DIRECT_NO_CAPACITY_GRACE, NoCapacity, SandboxClient,
    SchedulingRefusalKind, WorkspacePvc, capacity_refusal,
};
use crate::sandbox::direct_pool::attest::{
    attest_bound_direct_pvc, attest_direct_member_security, expected_runtime_facts_from_template,
    is_confidential_opts, pod_is_ready, pod_terminally_failed, workspace_pool_revision_env_matches,
};
use crate::sandbox::direct_pool::blank_pvc::blank_pvc_lease_key;
use crate::sandbox::direct_pool::blank_pvc_store::{delete_blank_pvc_row, lease_ready_blank_pvc};
use crate::sandbox::direct_pool::oci_cache::resolve_oci_image_cache_snapshot;
use crate::sandbox::direct_pool::snapshot_prebind::{
    annotate_pvc_selected_node, pick_storage_node_for_snapshot_pvc, pvc_has_snapshot_data_source,
    set_pod_storage_node_affinity, wait_for_snapshot_pvc_bound,
};
use crate::sandbox::direct_pool::snapshot_standby::{
    ReplenishSnapshotStandbyInput, replenish_standby_pvcs_for_snapshot,
};
use crate::sandbox::direct_pool::snapshot_standby_store::{
    LeasedSnapshotStandbyPvc, delete_standby_pvc_row, lease_standby_pvc, load_snapshot_storage_node,
};
use crate::sandbox::direct_pool::{
    DIRECT_SLOT_PREFIX, ISOLATION_TIER_CONFIDENTIAL, ISOLATION_TIER_LABEL, StartIdentity,
    cold_pool_name, direct_claim_name, generate_slot_name, is_direct_claim_name, pod_live_identity,
    pool_name_from_slot_name, render_direct_cold_slot_objects, set_pod_workspace_pvc_claim,
};
use crate::sandbox::host_keys::RecordedHostKeys;
use crate::sandbox::template::{
    RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD, TemplateOpts,
    render_sandbox_template,
};
use crate::sandbox::warm_pool::{POOL_REVISION_ANNOTATION, pool_revision};
use crate::sandbox::{
    DIRECT_WARM_POOL_LABEL, DIRECT_WARM_POOL_NETWORK_POLICY, LABEL_ENV_ID,
    LABEL_OPERATION_GENERATION, LABEL_ORG_ID,
};
use crate::start_metrics::{CreateMilestone, StartPath, StartStage};
use crate::worker::WorkerContext;
use crate::worker::workspace_binding::checks::volume_matches;

/// Fallback timeout for the Kubernetes Pod watch in
/// [`wait_direct_cold_pod_ready`]. Watch events wake immediately; this bound
/// only fires if the watch stream stalls or closes without delivering a change.
const POD_WATCH_FALLBACK: Duration = Duration::from_secs(2);

/// Outcome of a completed direct cold create (ready, attested, bound, and
/// SSH-access proven). The outer `run_environment_create` loop follows with
/// `MarkRunning` (including `finalize_snapshot_restore` and cold start marks)
/// and `PublishSetup`.
pub(super) struct DirectColdOutcome {
    pub proven_pod_uid: String,
    pub daemon_read: DaemonRead,
}

/// Whether this cold create is eligible for the direct Pod + PVC path (#7414).
///
/// On `standard` and `confidential`, `pod-runtime` is always digest-pinned
/// (even when `standard` uses `CODEWIRE_IMAGE_SOURCE=oci-pull`); on other
/// profiles (`commodity`, `gvisor`), only digest-pinned images are admitted by
/// the direct Pod policy.
pub(crate) fn can_direct_cold_create(
    cfg: &SandboxWorkerCfg,
    env: &EnvironmentRow,
    intent: &RenderingIntent,
) -> bool {
    if env.runtime_profile == RUNTIME_PROFILE_METAL_V2
        || intent.runtime_profile == RUNTIME_PROFILE_METAL_V2
    {
        return false;
    }
    if intent.shape.cpu_millicores <= 0
        || intent.shape.memory_mib <= 0
        || intent.shape.disk_gib <= 0
    {
        return false;
    }
    let render_cfg = KubernetesRenderConfig::from(cfg);
    let Ok(opts) = render_cfg.environment(intent) else {
        return false;
    };
    let profile = opts.runtime_profile_spec().profile;
    profile == RUNTIME_PROFILE_STANDARD
        || profile == RUNTIME_PROFILE_CONFIDENTIAL
        || opts.image.contains("@sha256:")
}

/// Whether `backend` already records a direct cold slot (no `warm_pool_slots`
/// row, synthetic `direct-<env_id>` claim, `cw-dpool-*` Pod + PVC anchor) that
/// a retry should resume instead of falling back to `SandboxClaim`.
pub(super) fn has_resumable_direct_cold_slot(backend: &BackendRow) -> bool {
    is_direct_claim_name(&backend.claim_name)
        && backend.pod_name.trim().starts_with(DIRECT_SLOT_PREFIX)
        && backend
            .workspace_pvc_name
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
        && backend
            .workspace_pvc_uid
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
}

struct ActiveDirectColdSlot {
    pool_name: String,
    revision: String,
    slot_name: String,
    pod_uid: String,
    pvc_name: String,
    pvc_uid: String,
    opts: TemplateOpts,
    expected_runtime: crate::runtime::RuntimeFacts,
}

/// Create (or idempotently resume) a direct Pod + PVC for a cold create,
/// custom-image create, or snapshot-restore / ephemeral-fork create.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %env.id))]
pub(super) async fn create_or_resume_direct_cold(
    ctx: &WorkerContext,
    kube: &kube::Client,
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    env: &EnvironmentRow,
    backend: &BackendRow,
    intent: &RenderingIntent,
    cold_reason: Option<ColdStartReason>,
    started: std::time::Instant,
) -> anyhow::Result<DirectColdOutcome> {
    let env_id = env.id.as_str();
    let ns = backend.namespace.as_str();
    let placement = Placement::new(ns);
    let profile = start_profile(&ctx.sandbox_cfg, env);
    let pods_api: Api<Pod> = Api::namespaced(kube.clone(), ns);
    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), ns);

    let render_cfg = KubernetesRenderConfig::from(&ctx.sandbox_cfg);
    let mut opts = render_cfg.environment(intent)?;
    let is_resume = has_resumable_direct_cold_slot(backend);
    let has_credentials = oci_cache_blocked_by_credentials(&env.project_spec);
    let oci_cache_hit_entry = if !is_resume
        && let Some(hit) =
            resolve_oci_image_cache_snapshot(&ctx.pool_db, ns, &opts, has_credentials).await
    {
        tracing::info!(
            env = env_id,
            image = %opts.image,
            snapshot = %hit.snapshot_name,
            storage_node = ?hit.storage_node,
            "create: direct cold OCI image cache hit"
        );
        opts.workspace_source_snapshot = Some(hit.snapshot_name.clone());
        Some(hit)
    } else {
        None
    };
    let oci_cache_hit = oci_cache_hit_entry.is_some();
    let oci_cache_storage_node = oci_cache_hit_entry.and_then(|hit| hit.storage_node);
    if !oci_cache_hit && opts.workspace_source_snapshot.is_some() {
        let mut sandbox_client = SandboxClient::new(kube.clone(), ns);
        if let Some(standard) = ctx.sandbox_cfg.standard_runtime.as_ref() {
            sandbox_client = sandbox_client.with_standard_runtime_image(standard.runtime_image());
        }
        sandbox_client
            .resolve_source_snapshot_restore_floor(&mut opts)
            .await?;
    }
    let template = render_sandbox_template(ns, &opts);
    let revision = pool_revision(&template["spec"]);
    let expected_runtime = expected_runtime_facts_from_template(&template);
    let ready_timeout = ready_timeout_for_environment(&ctx.sandbox_cfg, env);
    let require_kvm = ctx.sandbox_cfg.runtime_profile == RUNTIME_PROFILE_STANDARD
        || ctx.sandbox_cfg.standard_runtime.is_some();

    let active = if has_resumable_direct_cold_slot(backend) {
        resume_direct_cold_slot(
            &pods_api,
            runtime,
            &placement,
            env_id,
            backend,
            intent,
            opts,
            expected_runtime,
        )
        .await?
    } else {
        create_fresh_direct_cold_slot(
            kube,
            &pods_api,
            &pvcs_api,
            runtime,
            authority,
            &placement,
            env,
            intent,
            opts,
            &template,
            revision,
            expected_runtime,
            profile,
            cold_reason,
            oci_cache_hit,
            oci_cache_storage_node,
            require_kvm,
            ready_timeout,
            started,
        )
        .await?
    };

    let ready_started = std::time::Instant::now();
    let live_pod = match authority
        .run_while_authoritative_for_states(
            CREATE_MUTATION_STATES,
            wait_direct_cold_pod_ready(
                &pods_api,
                authority,
                &active.slot_name,
                &active.pod_uid,
                cold_reason,
                oci_cache_hit,
                ready_timeout,
            ),
        )
        .await
    {
        Ok(pod) => pod,
        Err(error) => {
            if !is_authority_lost(&error) {
                emit_authoritative_environment_log_for_states(
                    authority,
                    CREATE_MUTATION_STATES,
                    "wait_for_ready",
                    "failed",
                    &format!("{error:#}"),
                    duration_meta(ready_started),
                )
                .await?;
            }
            return Err(error);
        }
    };
    let ready_elapsed = ready_started.elapsed();
    emit_authoritative_environment_log_for_states(
        authority,
        CREATE_MUTATION_STATES,
        "wait_for_ready",
        "completed",
        "",
        Some(claim_start_meta(
            ready_elapsed,
            StartPath::Cold,
            cold_reason,
        )),
    )
    .await?;
    observe_create_stage(
        StartStage::WaitForReady,
        StartPath::Cold,
        profile,
        ready_elapsed,
    );

    let (pod_uid, pod_ip) = attest_and_bind_direct_cold_pod(
        ctx, &pvcs_api, runtime, authority, &placement, env, intent, &active, &live_pod, profile,
    )
    .await?;

    emit_create_log(
        authority,
        "access_ready",
        "started",
        ACCESS_READY_STARTED_MESSAGE,
        Some(start_path_meta(StartPath::Cold, cold_reason)),
    )
    .await?;

    let (bound_pod_tx, bound_pod_rx) = watch::channel(Some(BoundPodHint {
        pod_name: active.slot_name.clone(),
        pod_uid: pod_uid.clone(),
        pod_ip: pod_ip.clone(),
    }));
    let _ = &bound_pod_tx;
    if let Some(notifications) = &ctx.binding_notifications {
        notifications.notify(&pod_uid);
    }

    let gateway_started = std::time::Instant::now();
    let host_keys = RecordedHostKeys(&ctx.pool);
    let confidential_observer = (env.isolation_tier == "confidential")
        .then(|| ctx.runtime.clone())
        .flatten()
        .map(|runtime| {
            super::super::confidential_progress::spawn_confidential_boot_observer(
                runtime,
                placement.clone(),
                env_id.to_owned(),
                Some(active.slot_name.clone()),
                authority.clone(),
                CREATE_MUTATION_STATES,
            )
        });
    let proven_pod_uid_res = authority
        .run_while_authoritative_for_states_after_commit(
            CREATE_MUTATION_STATES,
            readiness_wait(front_door_hosts::prove_access_fast(
                ctx,
                &placement,
                env_id,
                ready_timeout,
                &host_keys,
                Some(bound_pod_rx),
            )),
        )
        .await;
    if let Some(observer) = confidential_observer {
        observer.finish().await;
    }
    let proven_pod_uid = proven_pod_uid_res?;
    let gateway_elapsed = gateway_started.elapsed();
    let daemon_read = DaemonRead::spawn_at(ctx, ns, env_id, Some(&pod_ip));
    let accepted = since_accepted(&ctx.pool, env_id).await;
    let gateway_meta = Some(serde_json::json!({
        "duration_ms": duration_ms(gateway_elapsed),
        "namespace": ns,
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
        StartPath::Cold,
        profile,
        gateway_elapsed,
    );
    if let Some(since) = accepted {
        record_create_milestone(
            env_id,
            CreateMilestone::AccessReady,
            StartPath::Cold,
            profile,
            since,
        );
    }

    Ok(DirectColdOutcome {
        proven_pod_uid,
        daemon_read,
    })
}

#[allow(clippy::too_many_arguments)]
async fn resume_direct_cold_slot(
    pods_api: &Api<Pod>,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    env_id: &str,
    backend: &BackendRow,
    intent: &RenderingIntent,
    opts: TemplateOpts,
    expected_runtime: crate::runtime::RuntimeFacts,
) -> anyhow::Result<ActiveDirectColdSlot> {
    let slot_name = backend.pod_name.trim().to_owned();
    let pvc_name = backend
        .workspace_pvc_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("direct cold resume missing workspace_pvc_name"))?
        .to_owned();
    let pvc_uid = backend
        .workspace_pvc_uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("direct cold resume missing workspace_pvc_uid"))?
        .to_owned();
    let Some(live_pod) = pods_api.get_opt(&slot_name).await? else {
        anyhow::bail!("previously created direct cold Pod {slot_name} is no longer present");
    };
    if live_pod.metadata.deletion_timestamp.is_some() {
        anyhow::bail!("previously created direct cold Pod {slot_name} is terminating");
    }
    let pod_uid = live_pod
        .metadata
        .uid
        .as_deref()
        .filter(|u| !u.is_empty())
        .ok_or_else(|| anyhow::anyhow!("direct cold Pod {slot_name} missing UID"))?
        .to_owned();
    if !backend.claim_uid.is_empty() && backend.claim_uid != pod_uid {
        anyhow::bail!("direct cold Pod {slot_name} changed UID");
    }
    let labels = live_pod.metadata.labels.as_ref();
    anyhow::ensure!(
        labels.and_then(|l| l.get(LABEL_ENV_ID)).map(String::as_str) == Some(env_id),
        "direct cold Pod {slot_name} does not belong to environment {env_id}"
    );
    let pool_name = if is_confidential_opts(&opts) {
        anyhow::ensure!(
            labels
                .and_then(|l| l.get(ISOLATION_TIER_LABEL))
                .map(String::as_str)
                == Some(ISOLATION_TIER_CONFIDENTIAL),
            "confidential direct cold Pod {slot_name} missing isolation-tier label"
        );
        pool_name_from_slot_name(&slot_name).ok_or_else(|| {
            anyhow::anyhow!("confidential direct cold Pod {slot_name} has invalid slot name")
        })?
    } else {
        labels
            .and_then(|l| l.get(DIRECT_WARM_POOL_LABEL))
            .filter(|s| !s.is_empty())
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("direct cold Pod {slot_name} missing pool label"))?
    };
    let revision = live_pod
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(POOL_REVISION_ANNOTATION))
        .filter(|s| !s.is_empty())
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!("direct cold Pod {slot_name} missing pool-revision annotation")
        })?;
    await_external_mutation(runtime.ensure_direct_access(placement, intent)).await?;
    Ok(ActiveDirectColdSlot {
        pool_name,
        revision,
        slot_name,
        pod_uid,
        pvc_name,
        pvc_uid,
        opts,
        expected_runtime,
    })
}

#[allow(clippy::too_many_arguments)]
async fn create_fresh_direct_cold_slot(
    kube: &kube::Client,
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    placement: &Placement,
    env: &EnvironmentRow,
    intent: &RenderingIntent,
    opts: TemplateOpts,
    template: &serde_json::Value,
    revision: String,
    expected_runtime: crate::runtime::RuntimeFacts,
    profile: crate::start_metrics::StartProfile,
    cold_reason: Option<ColdStartReason>,
    oci_cache_hit: bool,
    oci_cache_storage_node: Option<String>,
    require_kvm: bool,
    ready_timeout: Duration,
    started: std::time::Instant,
) -> anyhow::Result<ActiveDirectColdSlot> {
    let env_id = env.id.as_str();
    let pool_name = cold_pool_name(intent.shape, &revision)?;
    let snapshot_id = if !oci_cache_hit && opts.workspace_source_snapshot.is_some() {
        env.source_snapshot_id.as_deref()
    } else {
        None
    };

    let leased_standby_slot = match snapshot_id {
        Some(snap_id) => {
            try_lease_live_standby_pvc(
                authority.pool(),
                pvcs_api,
                &placement.namespace,
                &env.org_id,
                snap_id,
                &pool_name,
                &revision,
                env_id,
            )
            .await
        }
        None => None,
    };

    let (
        objects,
        pvc_name,
        pvc_uid,
        pod_uid,
        leased_blank,
        leased_standby,
        replenish_storage_node,
        known_node_name,
    ) = if let Some(leased) = leased_standby_slot {
        let mut objects = render_direct_cold_slot_objects(
            &placement.namespace,
            &pool_name,
            &revision,
            &leased.slot_name,
            template,
            StartIdentity {
                environment_id: env_id,
                organization_id: &env.org_id,
                operation_generation: authority.operation_generation(),
            },
        )?;
        set_pod_storage_node_affinity(&mut objects.pod, &leased.storage_node);
        let pod_uid = match provision_direct_cold_pod_on_standby_pvc(
            pods_api, pvcs_api, runtime, authority, placement, intent, &objects, &leased,
        )
        .await
        {
            Ok(uid) => uid,
            Err(err) => {
                let _ = delete_with_uid(pvcs_api, &leased.pvc_name, &leased.pvc_uid).await;
                let _ = delete_standby_pvc_row(authority.pool(), &leased.pvc_uid).await;
                return Err(err);
            }
        };
        tracing::info!(
            env = env_id,
            slot = %objects.slot_name,
            pvc = %leased.pvc_name,
            storage_node = %leased.storage_node,
            was_ready = leased.was_ready,
            "create: leased standby snapshot PVC"
        );
        (
            objects,
            leased.pvc_name,
            leased.pvc_uid,
            pod_uid,
            false,
            true,
            Some(leased.storage_node.clone()),
            Some(leased.storage_node),
        )
    } else {
        let slot_name = generate_slot_name(&pool_name)?;
        let mut objects = render_direct_cold_slot_objects(
            &placement.namespace,
            &pool_name,
            &revision,
            &slot_name,
            template,
            StartIdentity {
                environment_id: env_id,
                organization_id: &env.org_id,
                operation_generation: authority.operation_generation(),
            },
        )?;
        let preferred_storage_node = match snapshot_id {
            Some(snap_id) => {
                match load_snapshot_storage_node(authority.pool(), &env.org_id, snap_id).await {
                    Ok(node) => node,
                    Err(err) => {
                        tracing::warn!(
                            env = env_id,
                            snapshot_id = snap_id,
                            error = %err,
                            "create: failed to load snapshot storage_node; falling back to prebind"
                        );
                        None
                    }
                }
            }
            None => oci_cache_storage_node,
        };
        let (pvc_name, pvc_uid, pod_uid, leased_blank, known_node_name) =
            provision_direct_cold_slot_objects(
                kube,
                pods_api,
                pvcs_api,
                runtime,
                authority,
                placement,
                env_id,
                &env.org_id,
                intent,
                &mut objects,
                preferred_storage_node.as_deref(),
                require_kvm,
                ready_timeout,
            )
            .await?;
        let replenish_node = snapshot_id.and(preferred_storage_node);
        (
            objects,
            pvc_name,
            pvc_uid,
            pod_uid,
            leased_blank,
            false,
            replenish_node,
            known_node_name,
        )
    };

    let claim_name = direct_claim_name(env_id);
    let claim_elapsed = started.elapsed();
    let claim_meta = Some(claim_start_meta(
        claim_elapsed,
        StartPath::Cold,
        cold_reason,
    ));
    let wait_started_meta = Some(start_path_meta(StartPath::Cold, cold_reason));
    let mut tx = authority.pool().begin().await?;
    let lock_res = authority
        .lock_transaction_for_states_with_env(&mut tx, CREATE_MUTATION_STATES)
        .await
        .and_then(|current| {
            validate_template_metadata(&current, intent)?;
            Ok(current)
        });
    if let Err(error) = lock_res {
        let _ = tx.rollback().await;
        if is_authority_lost(&error) {
            let _ = delete_with_uid(pods_api, &objects.slot_name, &pod_uid).await;
            let _ = delete_with_uid(pvcs_api, &pvc_name, &pvc_uid).await;
            let _ = clear_prebinding_direct_cold_pvc(authority.pool(), env_id, &pvc_uid).await;
            if leased_blank {
                let _ = delete_blank_pvc_row(authority.pool(), &pvc_uid).await;
            }
            if leased_standby {
                let _ = delete_standby_pvc_row(authority.pool(), &pvc_uid).await;
            }
            let _ = runtime.delete_access(placement, env_id).await;
        }
        return Err(error);
    }

    let updated: i64 = sqlx::query_scalar(
        r#"WITH backend_upd AS (
               UPDATE sandbox_environment_backend
                  SET sandbox_claim_name = $1,
                      sandbox_claim_uid = $2,
                      pod_name = $3,
                      workspace_pvc_name = $4,
                      workspace_pvc_uid = $5,
                      node_name = COALESCE(NULLIF($11, ''), node_name)
                WHERE environment_id = $6
               RETURNING environment_id
           ),
           standby_del AS (
               DELETE FROM snapshot_standby_pvcs
                WHERE pvc_uid = $5
                  AND state = 'leased'
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT l.id, b.environment_id, l.phase, l.status, l.message, l.metadata
                 FROM backend_upd b
                 CROSS JOIN (VALUES
                     ($7, 'create_claim', 'completed', '', $8::jsonb),
                     ($9, 'wait_for_ready', 'started', '', $10::jsonb)
                 ) AS l(id, phase, status, message, metadata)
           ),
           notified AS (
               SELECT pg_notify('environment_logs', environment_id)
                 FROM backend_upd
           )
           SELECT COUNT(*)::bigint FROM notified"#,
    )
    .bind(&claim_name)
    .bind(&pod_uid)
    .bind(&objects.slot_name)
    .bind(&pvc_name)
    .bind(&pvc_uid)
    .bind(env_id)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(claim_meta)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(wait_started_meta)
    .bind(known_node_name.as_deref().unwrap_or(""))
    .fetch_one(&mut *tx)
    .await?;
    anyhow::ensure!(
        updated == 1,
        "sandbox backend row missing during direct cold create bookkeeping"
    );
    tx.commit().await?;

    if let (Some(snap_id), Some(storage_node)) = (snapshot_id, replenish_storage_node)
        && !is_confidential_opts(&opts)
    {
        let size_gib = i32::try_from(
            opts.workspace_source_snapshot_min_gib
                .unwrap_or(intent.shape.disk_gib)
                .max(intent.shape.disk_gib),
        )
        .unwrap_or(i32::MAX);
        let replenish_input = ReplenishSnapshotStandbyInput {
            namespace: placement.namespace.clone(),
            org_id: env.org_id.clone(),
            snapshot_id: snap_id.to_owned(),
            storage_node,
            pool_name: pool_name.clone(),
            pool_revision: revision.clone(),
            size_gib,
            template: template.clone(),
        };
        let kube = kube.clone();
        let pool = authority.pool().clone();
        tokio::spawn(async move {
            match replenish_standby_pvcs_for_snapshot(&kube, &pool, &replenish_input).await {
                Ok(staged) if staged > 0 => {
                    tracing::info!(
                        snapshot_id = %replenish_input.snapshot_id,
                        staged,
                        "snapshot standby PVC: replenished pool after start"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(
                        snapshot_id = %replenish_input.snapshot_id,
                        error = %format!("{err:#}"),
                        "snapshot standby PVC: async replenishment failed"
                    );
                }
            }
        });
    }

    observe_create_stage(
        StartStage::CreateClaim,
        StartPath::Cold,
        profile,
        claim_elapsed,
    );
    tracing::info!(
        env = env_id,
        slot = %objects.slot_name,
        pvc = %pvc_name,
        leased_blank,
        leased_standby,
        snapshot = ?opts.workspace_source_snapshot,
        "create: created direct cold Pod + PVC"
    );

    Ok(ActiveDirectColdSlot {
        pool_name,
        revision,
        slot_name: objects.slot_name,
        pod_uid,
        pvc_name,
        pvc_uid,
        opts,
        expected_runtime,
    })
}

/// Maximum number of standby PVC rows [`try_lease_live_standby_pvc`] will
/// inspect before falling back to a fresh PVC. Prevents a single stale/deleted
/// standby row from forcing a duplicate PVC when healthy standbys remain.
const MAX_STANDBY_LEASE_ATTEMPTS: usize = 3;

/// Whether a live Kubernetes PVC matches the leased standby row's identity and
/// expected phase (`Bound` when leased `'ready'`; `Bound`, `Pending`, or unset
/// when adopting an in-flight `'warming'` clone).
fn standby_pvc_live_check_ok(
    pvc: &PersistentVolumeClaim,
    leased: &LeasedSnapshotStandbyPvc,
) -> bool {
    let uid_ok = pvc.metadata.uid.as_deref() == Some(leased.pvc_uid.as_str());
    let alive = pvc.metadata.deletion_timestamp.is_none();
    let phase = pvc.status.as_ref().and_then(|s| s.phase.as_deref());
    let phase_ok = if leased.was_ready {
        phase == Some("Bound")
    } else {
        matches!(phase, Some("Bound" | "Pending") | None)
    };
    uid_ok && alive && phase_ok
}

/// Atomically lease and live-verify a zero-RAM standby CoW snapshot PVC
/// matching `(namespace, org_id, snapshot_id, pool_name, pool_revision)`.
#[allow(clippy::too_many_arguments)]
async fn try_lease_live_standby_pvc(
    pool: &sqlx::PgPool,
    pvcs_api: &Api<PersistentVolumeClaim>,
    namespace: &str,
    org_id: &str,
    snapshot_id: &str,
    pool_name: &str,
    pool_revision: &str,
    env_id: &str,
) -> Option<LeasedSnapshotStandbyPvc> {
    for _ in 0..MAX_STANDBY_LEASE_ATTEMPTS {
        let leased = match lease_standby_pvc(
            pool,
            namespace,
            org_id,
            snapshot_id,
            pool_name,
            pool_revision,
            env_id,
        )
        .await
        {
            Ok(Some(leased)) => leased,
            Ok(None) => return None,
            Err(err) => {
                tracing::warn!(
                    env = env_id,
                    snapshot_id,
                    error = %err,
                    "create: standby snapshot PVC lease failed; falling back to fresh PVC"
                );
                return None;
            }
        };
        match pvcs_api.get_opt(&leased.pvc_name).await {
            Ok(Some(pvc)) if standby_pvc_live_check_ok(&pvc, &leased) => {
                return Some(leased);
            }
            Ok(_) => {
                tracing::warn!(
                    env = env_id,
                    snapshot_id,
                    pvc = %leased.pvc_name,
                    was_ready = leased.was_ready,
                    "create: leased standby snapshot PVC failed live check; deleting and trying next"
                );
                let _ = delete_with_uid(pvcs_api, &leased.pvc_name, &leased.pvc_uid).await;
                let _ = delete_standby_pvc_row(pool, &leased.pvc_uid).await;
            }
            Err(err) => {
                tracing::warn!(
                    env = env_id,
                    snapshot_id,
                    pvc = %leased.pvc_name,
                    error = %err,
                    "create: standby snapshot PVC live check errored; cleaning up leased row and falling back"
                );
                let _ = delete_with_uid(pvcs_api, &leased.pvc_name, &leased.pvc_uid).await;
                let _ = delete_standby_pvc_row(pool, &leased.pvc_uid).await;
                return None;
            }
        }
    }
    None
}

/// Create the direct cold Pod attached 1:1 to a leased standby snapshot PVC
/// in parallel with `ensure_access`, cleaning up the Pod if `ensure_access`
/// fails after Pod creation.
#[allow(clippy::too_many_arguments)]
async fn provision_direct_cold_pod_on_standby_pvc(
    pods_api: &Api<Pod>,
    _pvcs_api: &Api<PersistentVolumeClaim>,
    runtime: &dyn RuntimeDriver,
    _authority: &ActivityAuthority,
    placement: &Placement,
    intent: &RenderingIntent,
    objects: &crate::sandbox::direct_pool::DirectSlotObjects,
    leased: &LeasedSnapshotStandbyPvc,
) -> anyhow::Result<String> {
    await_external_mutation(async {
        let access_fut = runtime.ensure_direct_access(placement, intent);
        let pod_fut = async {
            let created_pod = pods_api
                .create(&PostParams::default(), &objects.pod)
                .await
                .map_err(|err| {
                    anyhow::anyhow!(
                        "create direct cold Pod {} for standby PVC {}: {err}",
                        objects.slot_name,
                        leased.pvc_name
                    )
                })?;
            created_pod
                .metadata
                .uid
                .filter(|u| !u.is_empty())
                .ok_or_else(|| {
                    anyhow::anyhow!("created direct cold Pod {} missing UID", objects.slot_name)
                })
        };
        let (access_res, pod_res) = tokio::join!(access_fut, pod_fut);
        match (access_res, pod_res) {
            (Ok(()), Ok(pod_uid)) => Ok(pod_uid),
            (Err(access_err), Ok(pod_uid)) => {
                let _ = delete_with_uid(pods_api, &objects.slot_name, &pod_uid).await;
                Err(access_err)
            }
            (_, Err(pod_err)) => Err(pod_err),
        }
    })
    .await
}

/// Provision the direct cold PVC (with `ensure_access` in parallel), wait for
/// snapshot-backed PVCs to pre-bind under `authority` (outside the 30s
/// `await_external_mutation` cap) when no known `preferred_storage_node` pins
/// the Pod and PVC to the snapshot's local storage node, and create the direct
/// Pod.
#[allow(clippy::too_many_arguments)]
async fn provision_direct_cold_slot_objects(
    kube: &kube::Client,
    pods_api: &Api<Pod>,
    pvcs_api: &Api<PersistentVolumeClaim>,
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    placement: &Placement,
    env_id: &str,
    org_id: &str,
    intent: &RenderingIntent,
    objects: &mut crate::sandbox::direct_pool::DirectSlotObjects,
    preferred_storage_node: Option<&str>,
    require_kvm: bool,
    ready_timeout: Duration,
) -> anyhow::Result<(String, String, String, bool, Option<String>)> {
    let pinned_snapshot_node = preferred_storage_node
        .map(str::trim)
        .filter(|node| !node.is_empty() && pvc_has_snapshot_data_source(&objects.pvc));
    if let Some(node) = pinned_snapshot_node {
        set_pod_storage_node_affinity(&mut objects.pod, node);
    }

    let (pvc_name, pvc_uid, leased_blank, prebind, known_node_name) =
        await_external_mutation(async {
            let pvc_fut = acquire_direct_cold_pvc(
                kube,
                authority.pool(),
                pvcs_api,
                &placement.namespace,
                env_id,
                org_id,
                &objects.pvc_name,
                &objects.pvc,
                pinned_snapshot_node,
                require_kvm,
            );
            let access_fut = async {
                runtime.ensure_direct_access(placement, intent).await?;
                Ok::<_, anyhow::Error>(())
            };
            let (pvc_res, access_res) = tokio::join!(pvc_fut, access_fut);
            match (pvc_res, access_res) {
                (Ok(pvc), Ok(())) => Ok(pvc),
                (Ok((pvc_name, pvc_uid, leased_blank, _prebind, _node)), Err(access_err)) => {
                    // Best-effort rollback of the acquired PVC so a failed ensure_access
                    // never leaks a cw-bpool-* or fresh PVC or leaves claimed_environment_id
                    // blocking retries.
                    let _ = delete_with_uid(pvcs_api, &pvc_name, &pvc_uid).await;
                    if leased_blank {
                        let _ = delete_blank_pvc_row(authority.pool(), &pvc_uid).await;
                    }
                    Err(access_err)
                }
                (Err(pvc_err), _) => Err(pvc_err),
            }
        })
        .await?;

    if prebind {
        // Persist the snapshot PVC's identity on `sandbox_environment_backend`
        // before waiting for CSI pre-binding so `direct_pool::reconciler`'s
        // unrecorded-orphan PVC sweeper (60s grace) never deletes a live
        // pre-binding PVC out from under `wait_for_snapshot_pvc_bound`.
        // `sandbox_claim_name` and `pod_name` remain unset until Pod creation
        // succeeds, so `has_resumable_direct_cold_slot` stays false.
        if let Err(err) =
            record_prebinding_direct_cold_pvc(authority, env_id, &pvc_name, &pvc_uid).await
        {
            let _ = delete_with_uid(pvcs_api, &pvc_name, &pvc_uid).await;
            if is_authority_lost(&err) {
                let _ = runtime.delete_access(placement, env_id).await;
            }
            return Err(err);
        }

        if let Err(err) = authority
            .run_while_authoritative_for_states(
                CREATE_MUTATION_STATES,
                wait_for_snapshot_pvc_bound(pvcs_api, &pvc_name, &pvc_uid, ready_timeout),
            )
            .await
        {
            // Best-effort cleanup of the newly created PVC when pre-bind fails or authority is lost.
            let _ = delete_with_uid(pvcs_api, &pvc_name, &pvc_uid).await;
            let _ = clear_prebinding_direct_cold_pvc(authority.pool(), env_id, &pvc_uid).await;
            if is_authority_lost(&err) {
                let _ = runtime.delete_access(placement, env_id).await;
            }
            return Err(err);
        }
    }

    if leased_blank {
        set_pod_workspace_pvc_claim(&mut objects.pod, &pvc_name)?;
    }

    let pod_uid = match await_external_mutation(async {
        let created_pod = pods_api
            .create(&PostParams::default(), &objects.pod)
            .await
            .map_err(|err| {
                anyhow::anyhow!("create direct cold Pod {}: {err}", objects.slot_name)
            })?;
        created_pod
            .metadata
            .uid
            .filter(|u| !u.is_empty())
            .ok_or_else(|| {
                anyhow::anyhow!("created direct cold Pod {} missing UID", objects.slot_name)
            })
    })
    .await
    {
        Ok(uid) => uid,
        Err(err) => {
            // Best-effort cleanup of the newly created or leased PVC; reconciler sweeps any remnant.
            let _ = delete_with_uid(pvcs_api, &pvc_name, &pvc_uid).await;
            if prebind {
                let _ = clear_prebinding_direct_cold_pvc(authority.pool(), env_id, &pvc_uid).await;
            }
            if leased_blank {
                let _ = delete_blank_pvc_row(authority.pool(), &pvc_uid).await;
            }
            return Err(err);
        }
    };

    Ok((pvc_name, pvc_uid, pod_uid, leased_blank, known_node_name))
}

async fn record_prebinding_direct_cold_pvc(
    authority: &ActivityAuthority,
    env_id: &str,
    pvc_name: &str,
    pvc_uid: &str,
) -> anyhow::Result<()> {
    let mut tx = authority.pool().begin().await?;
    authority
        .lock_transaction_for_states(&mut tx, CREATE_MUTATION_STATES)
        .await?;
    let updated = sqlx::query(
        "UPDATE sandbox_environment_backend
            SET workspace_pvc_name = $1,
                workspace_pvc_uid = $2
          WHERE environment_id = $3
            AND COALESCE(sandbox_claim_name, '') = ''",
    )
    .bind(pvc_name)
    .bind(pvc_uid)
    .bind(env_id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    anyhow::ensure!(
        updated == 1,
        "sandbox backend row missing or already claimed during direct cold PVC pre-bind anchor"
    );
    tx.commit().await?;
    Ok(())
}

async fn clear_prebinding_direct_cold_pvc(
    pool: &sqlx::PgPool,
    env_id: &str,
    pvc_uid: &str,
) -> anyhow::Result<()> {
    sqlx::query(
        "UPDATE sandbox_environment_backend
            SET workspace_pvc_name = NULL,
                workspace_pvc_uid = NULL
          WHERE environment_id = $1
            AND workspace_pvc_uid = $2
            AND COALESCE(sandbox_claim_name, '') = ''",
    )
    .bind(env_id)
    .bind(pvc_uid)
    .execute(pool)
    .await?;
    Ok(())
}

/// Lease a pre-provisioned `Bound` blank PVC matching `pvc_template` when one
/// is available; otherwise create `default_pvc_name` on demand. Returns
/// `(pvc_name, pvc_uid, leased_blank, should_prebind, known_node_name)`.
#[allow(clippy::too_many_arguments)]
async fn acquire_direct_cold_pvc(
    kube: &kube::Client,
    pool: &sqlx::PgPool,
    pvcs_api: &Api<PersistentVolumeClaim>,
    namespace: &str,
    env_id: &str,
    org_id: &str,
    default_pvc_name: &str,
    pvc_template: &PersistentVolumeClaim,
    pinned_snapshot_node: Option<&str>,
    require_kvm: bool,
) -> anyhow::Result<(String, String, bool, bool, Option<String>)> {
    if let Some((storage_class, size_gib)) = blank_pvc_lease_key(pvc_template) {
        match lease_ready_blank_pvc(pool, namespace, &storage_class, size_gib, env_id, org_id).await
        {
            Ok(Some(leased)) => {
                let live_ok = pvcs_api
                    .get_opt(&leased.pvc_name)
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|pvc| {
                        attest_bound_direct_pvc(&pvc, &leased.pvc_name, &leased.pvc_uid).is_ok()
                    });
                if live_ok {
                    tracing::info!(
                        env = env_id,
                        pvc = %leased.pvc_name,
                        size_gib,
                        node = %leased.node_name,
                        "create: leased pre-provisioned blank PVC"
                    );
                    return Ok((
                        leased.pvc_name,
                        leased.pvc_uid,
                        true,
                        false,
                        Some(leased.node_name),
                    ));
                }
                tracing::warn!(
                    env = env_id,
                    pvc = %leased.pvc_name,
                    "create: leased blank PVC failed live Bound check; deleting and falling back to fresh PVC"
                );
                // Never return a touched/stale blank PVC to the pool; tear down and fall back.
                let _ = delete_with_uid(pvcs_api, &leased.pvc_name, &leased.pvc_uid).await;
                let _ = delete_blank_pvc_row(pool, &leased.pvc_uid).await;
            }
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(
                    env = env_id,
                    error = %err,
                    "create: blank PVC pool lease failed; falling back to fresh PVC"
                );
            }
        }
    }

    let mut pvc_to_create = pvc_template.clone();
    let (prebind, selected_node) = if let Some(node) = pinned_snapshot_node {
        // Layer 1 (#7140): pin PVC + Pod to the snapshot's recorded local
        // LINSTOR storage node and let kube-scheduler + CSI bind concurrently
        // without the serial `wait_for_snapshot_pvc_bound` barrier.
        annotate_pvc_selected_node(&mut pvc_to_create, node);
        (false, Some(node.to_owned()))
    } else if pvc_has_snapshot_data_source(&pvc_to_create)
        && let Some(node) = pick_storage_node_for_snapshot_pvc(kube, require_kvm).await
    {
        annotate_pvc_selected_node(&mut pvc_to_create, &node);
        (true, Some(node))
    } else {
        (false, None)
    };

    let created_pvc = pvcs_api
        .create(&PostParams::default(), &pvc_to_create)
        .await
        .map_err(|err| anyhow::anyhow!("create direct cold PVC {default_pvc_name}: {err}"))?;
    let pvc_uid = created_pvc
        .metadata
        .uid
        .filter(|u| !u.is_empty())
        .ok_or_else(|| anyhow::anyhow!("created direct cold PVC {default_pvc_name} missing UID"))?;
    Ok((
        default_pvc_name.to_owned(),
        pvc_uid,
        false,
        prebind,
        selected_node,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn attest_and_bind_direct_cold_pod(
    ctx: &WorkerContext,
    pvcs_api: &Api<PersistentVolumeClaim>,
    runtime: &dyn RuntimeDriver,
    authority: &ActivityAuthority,
    placement: &Placement,
    env: &EnvironmentRow,
    intent: &RenderingIntent,
    active: &ActiveDirectColdSlot,
    live_pod: &Pod,
    profile: crate::start_metrics::StartProfile,
) -> anyhow::Result<(String, String)> {
    let env_id = env.id.as_str();
    let (pod_uid, pod_ip) = pod_live_identity(live_pod)
        .filter(|(uid, _)| uid == &active.pod_uid)
        .ok_or_else(|| {
            anyhow::anyhow!("direct cold Pod {} missing live UID/IP", active.slot_name)
        })?;

    let pvc = pvcs_api
        .get_opt(&active.pvc_name)
        .await?
        .ok_or_else(|| anyhow::anyhow!("direct cold PVC {} is missing", active.pvc_name))?;
    if let Err(reason) = attest_bound_direct_pvc(&pvc, &active.pvc_name, &active.pvc_uid) {
        anyhow::bail!(
            "direct cold PVC {} failed verification: {reason}",
            active.pvc_name
        );
    }

    let member = member_facts(live_pod)?;
    let is_confidential = is_confidential_opts(&active.opts);
    let hosted_egress = ctx.sandbox_cfg.hosted_egress.enabled;
    let direct_pool_policy_ok = if hosted_egress && !is_confidential {
        verify_direct_policy(runtime, placement).await?
    } else {
        true
    };
    let expected_gen = authority.operation_generation().to_string();
    let tier_and_pool_labels_ok = if is_confidential {
        member.labels.get(ISOLATION_TIER_LABEL).map(String::as_str)
            == Some(ISOLATION_TIER_CONFIDENTIAL)
            && !member.labels.contains_key(DIRECT_WARM_POOL_LABEL)
    } else {
        member
            .labels
            .get(DIRECT_WARM_POOL_LABEL)
            .map(String::as_str)
            == Some(active.pool_name.as_str())
            && !member.labels.contains_key(ISOLATION_TIER_LABEL)
    };
    anyhow::ensure!(
        member.controllers.is_empty()
            && member.labels.get(LABEL_ENV_ID).map(String::as_str) == Some(env_id)
            && member.labels.get(LABEL_ORG_ID).map(String::as_str) == Some(env.org_id.as_str())
            && member
                .labels
                .get(LABEL_OPERATION_GENERATION)
                .map(String::as_str)
                == Some(expected_gen.as_str())
            && tier_and_pool_labels_ok
            && member
                .annotations
                .get(POOL_REVISION_ANNOTATION)
                .map(String::as_str)
                == Some(active.revision.as_str())
            && workspace_pool_revision_env_matches(&member, &active.opts, &active.revision),
        "direct cold Pod {} identity labels, revision, or ownership mismatch",
        active.slot_name
    );
    if let Err(reason) = attest_direct_member_security(
        &member,
        &active.expected_runtime,
        &active.opts,
        hosted_egress,
        direct_pool_policy_ok,
    ) {
        anyhow::bail!(
            "direct cold Pod {} failed security attestation: {reason}",
            active.slot_name
        );
    }
    let claimed_pvc = WorkspacePvc::Claim {
        name: active.pvc_name.clone(),
        uid: active.pvc_uid.clone(),
        bound: true,
    };
    anyhow::ensure!(
        volume_matches(&member, &claimed_pvc),
        "direct cold Pod {} does not mount PVC {}",
        active.slot_name,
        active.pvc_name
    );

    let expected_attestation = DirectPodAttestationExpectation {
        namespace: &placement.namespace,
        pod_name: &active.slot_name,
        pod_uid: &pod_uid,
        pod_ip: &pod_ip,
        environment_id: env_id,
        organization_id: &env.org_id,
        operation_generation: authority.operation_generation(),
    };
    runtime.observe_patched_direct_pod_attestation(&expected_attestation, &member);

    let bind_started = std::time::Instant::now();
    let mut tx = authority.pool().begin().await?;
    let locked_env = authority
        .lock_transaction_for_states_with_env(&mut tx, CREATE_MUTATION_STATES)
        .await?;
    validate_template_metadata(&locked_env, intent)?;
    let captured = pod_scope_capture(&locked_env).ok_or_else(|| {
        anyhow::anyhow!("environment projection capture unavailable for direct cold create")
    })?;
    let scheduled_node_name = member.node_name.as_deref().unwrap_or("");
    sqlx::query(
        r#"UPDATE sandbox_environment_backend
              SET sandbox_claim_uid = $1,
                  pod_ip = $2,
                  pod_name = $3,
                  node_name = COALESCE(NULLIF($5, ''), node_name)
            WHERE environment_id = $4"#,
    )
    .bind(&pod_uid)
    .bind(&pod_ip)
    .bind(&active.slot_name)
    .bind(env_id)
    .bind(scheduled_node_name)
    .execute(&mut *tx)
    .await?;
    let record = BindingRecord {
        environment_id: env_id.to_owned(),
        organization_id: locked_env.org_id.clone(),
        pod_uid: pod_uid.clone(),
        namespace: placement.namespace.clone(),
        pod_name: active.slot_name.clone(),
        claim_uid: pod_uid.clone(),
        sandbox_uid: pod_uid.clone(),
        workspace_pvc_uid: Some(active.pvc_uid.clone()),
        operation_generation: captured.operation_generation,
        projection_selection_sha256: captured.projection_selection_sha256,
        managed_credential_clients: captured.managed_credential_clients,
        credential_scope: WorkspaceCredentialScope::Pod,
    };
    let outcome = write_binding(&mut tx, &record).await?;
    let bind_milestone = if outcome == WriteOutcome::Recorded {
        record_bind_log_in_tx(&mut tx, &locked_env, StartPath::Cold, bind_started).await?
    } else {
        None
    };
    tx.commit().await?;

    if let Some((path, since)) = bind_milestone {
        record_create_milestone(env_id, CreateMilestone::Bound, path, profile, since);
    }

    Ok((pod_uid, pod_ip))
}

/// Tracks live Kubernetes Pod condition transitions during a direct cold
/// create so each newly entered wait stage or milestone is emitted as a
/// `wait_for_ready` `progress` row while the user is waiting.
struct ColdPodStageTracker {
    stage_started: std::time::Instant,
    last_wait_stage: Option<&'static str>,
    scheduled_emitted: bool,
    booting_vm_emitted: bool,
}

impl ColdPodStageTracker {
    fn new(now: std::time::Instant) -> Self {
        Self {
            stage_started: now,
            last_wait_stage: None,
            scheduled_emitted: false,
            booting_vm_emitted: false,
        }
    }

    /// Inspects the latest Pod status and returns any newly entered wait stage
    /// or milestone token together with a user-facing summary and the elapsed
    /// duration of the previous phase.
    fn observe_with_context(
        &mut self,
        pod: &Pod,
        cold_reason: Option<ColdStartReason>,
        oci_cache_hit: bool,
        now: std::time::Instant,
    ) -> Vec<(&'static str, &'static str, Duration)> {
        let mut emitted = Vec::new();
        let conditions = pod
            .status
            .as_ref()
            .and_then(|s| s.conditions.as_deref())
            .unwrap_or(&[]);
        let cond_true = |kind: &str| {
            conditions
                .iter()
                .any(|c| c.type_ == kind && c.status == "True")
        };

        if !self.scheduled_emitted {
            if cond_true("PodScheduled") {
                let elapsed = now.saturating_duration_since(self.stage_started);
                self.stage_started = now;
                self.scheduled_emitted = true;
                self.last_wait_stage = Some("pod_scheduled");
                emitted.push(("pod_scheduled", "Scheduled on runtime node", elapsed));
            } else if let Some((stage, message)) = unscheduled_wait_stage(pod, cold_reason)
                && self.last_wait_stage != Some(stage)
            {
                let elapsed = now.saturating_duration_since(self.stage_started);
                self.stage_started = now;
                self.last_wait_stage = Some(stage);
                emitted.push((stage, message, elapsed));
            }
        }

        if self.scheduled_emitted && !self.booting_vm_emitted {
            let workspace_running = pod
                .status
                .as_ref()
                .and_then(|s| s.container_statuses.as_deref())
                .unwrap_or(&[])
                .iter()
                .any(|c| {
                    c.name == "workspace"
                        && c.state.as_ref().and_then(|s| s.running.as_ref()).is_some()
                });
            if cond_true("PodReadyToStartContainers") || workspace_running {
                let elapsed = now.saturating_duration_since(self.stage_started);
                self.stage_started = now;
                self.booting_vm_emitted = true;
                self.last_wait_stage = Some("booting_vm");
                emitted.push(("booting_vm", "Booting VM", elapsed));
            } else if is_pod_pulling_image(pod, oci_cache_hit)
                && self.last_wait_stage != Some("pulling_image")
            {
                let elapsed = now.saturating_duration_since(self.stage_started);
                self.stage_started = now;
                self.last_wait_stage = Some("pulling_image");
                emitted.push(("pulling_image", "Pulling workspace image", elapsed));
            }
        }

        emitted
    }

    #[cfg(test)]
    fn observe(&mut self, pod: &Pod, now: std::time::Instant) -> Vec<(&'static str, Duration)> {
        self.observe_with_context(pod, None, false, now)
            .into_iter()
            .map(|(stage, _, elapsed)| (stage, elapsed))
            .collect()
    }
}

fn unscheduled_wait_stage(
    pod: &Pod,
    cold_reason: Option<ColdStartReason>,
) -> Option<(&'static str, &'static str)> {
    if let Some((kind, _)) = capacity_refusal(pod) {
        return Some(match kind {
            SchedulingRefusalKind::NoCapacity => {
                ("waiting_for_capacity", "Waiting for compute capacity")
            }
            SchedulingRefusalKind::NodeMaintenance => {
                ("node_maintenance", "Waiting for runtime node maintenance")
            }
        });
    }
    let has_status = pod
        .status
        .as_ref()
        .and_then(|s| s.conditions.as_deref())
        .is_some_and(|c| !c.is_empty());
    if !has_status {
        return None;
    }
    if cold_reason == Some(ColdStartReason::SourceSnapshot) {
        Some(("restoring_snapshot", "Restoring workspace from snapshot"))
    } else {
        Some(("waiting_for_scheduling", "Waiting for cluster scheduling"))
    }
}

fn is_pod_pulling_image(pod: &Pod, oci_cache_hit: bool) -> bool {
    if !oci_cache_hit && pod_awaits_oci_pull(pod) {
        return true;
    }
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    status
        .init_container_statuses
        .as_deref()
        .into_iter()
        .flatten()
        .chain(status.container_statuses.as_deref().into_iter().flatten())
        .any(|cs| {
            cs.state
                .as_ref()
                .and_then(|s| s.waiting.as_ref())
                .and_then(|w| w.reason.as_deref())
                .is_some_and(|r| matches!(r, "ContainerCreating" | "PodInitializing"))
        })
}

/// Fresh `CODEWIRE_IMAGE_SOURCE=oci-pull` Pods (`CODEWIRE_VM_STATE=new`) run
/// an isolated Phase 1 OCI pull VM before booting the workspace VM.
/// `EgressService::Admit(image_pull=true)` refuses any Pod that already has a
/// live workspace binding (#6893/#6896), so orchestration must wait for
/// Kubernetes `Ready == "True"` (set only after Phase 1 seals the image disk
/// and boots the workspace VM) rather than early-binding on container start.
fn pod_awaits_oci_pull(pod: &Pod) -> bool {
    let Some(spec) = pod.spec.as_ref() else {
        return false;
    };
    let Some(workspace) = spec.containers.iter().find(|c| c.name == "workspace") else {
        return false;
    };
    let env = workspace.env.as_deref().unwrap_or_default();
    let literal_env = |name: &str| {
        env.iter()
            .find(|e| e.name == name && e.value_from.is_none())
            .and_then(|e| e.value.as_deref())
    };
    literal_env(POD_RUNTIME_IMAGE_SOURCE_ENV) == Some(POD_RUNTIME_IMAGE_SOURCE_OCI_PULL)
        && literal_env(POD_RUNTIME_VM_STATE_ENV) == Some(POD_RUNTIME_VM_STATE_NEW)
}

/// Whether a direct cold Pod has reached a bindable state: live `pod_ip` plus
/// either Kubernetes `Ready == "True"` or (except for fresh `oci-pull` Pods
/// still in Phase 1) `phase == "Running"` with every declared container
/// running from a resolved `imageID` (and every init container completed with
/// exit 0 or started as a sidecar).
///
/// Binding as soon as the container is running with resolved digests lets
/// `attest_and_bind_direct_cold_pod` and `prove_access_fast` overlap with VM
/// boot and skips waiting on kubelet's 1s/2s `exec sh -ec` probe cadence,
/// while preserving every immutable security attestation check.
#[cfg_attr(not(test), allow(dead_code))]
fn pod_bindable_direct_cold(pod: &Pod) -> bool {
    pod_bindable_direct_cold_with_cache(pod, false)
}

fn pod_bindable_direct_cold_with_cache(pod: &Pod, oci_cache_hit: bool) -> bool {
    let Some(status) = pod.status.as_ref() else {
        return false;
    };
    if !status
        .pod_ip
        .as_deref()
        .is_some_and(|ip| !ip.trim().is_empty())
    {
        return false;
    }
    if pod_is_ready(pod) {
        return true;
    }
    if !oci_cache_hit && pod_awaits_oci_pull(pod) {
        return false;
    }
    if status.phase.as_deref() != Some("Running") {
        return false;
    }
    let Some(spec) = pod.spec.as_ref() else {
        return false;
    };
    let statuses = status.container_statuses.as_deref().unwrap_or_default();
    if statuses.len() != spec.containers.len() {
        return false;
    }
    let containers_running = spec.containers.iter().all(|container| {
        statuses.iter().any(|cs| {
            cs.name == container.name
                && !cs.image_id.trim().is_empty()
                && cs.state.as_ref().and_then(|s| s.running.as_ref()).is_some()
        })
    });
    if !containers_running {
        return false;
    }
    let init_specs = spec.init_containers.as_deref().unwrap_or_default();
    let init_statuses = status
        .init_container_statuses
        .as_deref()
        .unwrap_or_default();
    init_statuses.len() == init_specs.len()
        && init_specs.iter().all(|container| {
            init_statuses.iter().any(|cs| {
                cs.name == container.name
                    && !cs.image_id.trim().is_empty()
                    && (cs.started == Some(true)
                        || cs
                            .state
                            .as_ref()
                            .and_then(|s| s.terminated.as_ref())
                            .is_some_and(|t| t.exit_code == 0))
            })
        })
}

/// Waits for a Kubernetes watch event on `pod_name` starting from `observed`'s
/// `resourceVersion`, bounded by `fallback` so a dropped watch still recovers.
async fn wait_for_pod_change(
    pods_api: &Api<Pod>,
    pod_name: &str,
    observed: &Pod,
    fallback: Duration,
) {
    let changed = async {
        let Some(version) = observed.metadata.resource_version.as_deref() else {
            return std::future::pending::<()>().await;
        };
        let params = WatchParams::default()
            .fields(&format!("metadata.name={pod_name}"))
            .timeout(fallback.as_secs().clamp(1, 290) as u32)
            .disable_bookmarks();
        let Ok(events) = pods_api.watch(&params, version).await else {
            return std::future::pending::<()>().await;
        };
        let mut events = std::pin::pin!(events);
        while let Some(event) = events.next().await {
            if matches!(
                event,
                Ok(WatchEvent::Added(_) | WatchEvent::Modified(_) | WatchEvent::Deleted(_))
            ) {
                return;
            }
        }
        std::future::pending::<()>().await
    };
    let _ = tokio::time::timeout(fallback, changed).await;
}

async fn wait_direct_cold_pod_ready(
    pods_api: &Api<Pod>,
    authority: &ActivityAuthority,
    pod_name: &str,
    expected_uid: &str,
    cold_reason: Option<ColdStartReason>,
    oci_cache_hit: bool,
    timeout: Duration,
) -> anyhow::Result<Pod> {
    let deadline = tokio::time::Instant::now() + timeout;
    let mut tracker = ColdPodStageTracker::new(std::time::Instant::now());
    let mut refusal_since: Option<(SchedulingRefusalKind, tokio::time::Instant)> = None;
    loop {
        if let Some(pod) = pods_api.get_opt(pod_name).await? {
            if pod.metadata.uid.as_deref() != Some(expected_uid) {
                anyhow::bail!("direct cold Pod {pod_name} was replaced during startup");
            }
            if let Some(failure) = pod_container_start_failure(&pod) {
                return Err(failure.into());
            }
            if pod_terminally_failed(&pod) {
                anyhow::bail!("direct cold Pod {pod_name} failed to start");
            }
            for (stage, message, elapsed) in tracker.observe_with_context(
                &pod,
                cold_reason,
                oci_cache_hit,
                std::time::Instant::now(),
            ) {
                let meta = cold_progress_meta(stage, elapsed, cold_reason);
                if let Err(err) = emit_authoritative_environment_log_for_states(
                    authority,
                    CREATE_MUTATION_STATES,
                    "wait_for_ready",
                    "progress",
                    message,
                    Some(meta),
                )
                .await
                {
                    if is_authority_lost(&err) {
                        return Err(err);
                    }
                    tracing::warn!(
                        pod = pod_name,
                        stage,
                        error = %err,
                        "direct cold: failed to emit live stage progress"
                    );
                }
            }
            if pod_bindable_direct_cold_with_cache(&pod, oci_cache_hit) {
                return Ok(pod);
            }
            let now = tokio::time::Instant::now();
            let mut wait = POD_WATCH_FALLBACK.min(deadline.saturating_duration_since(now));
            match capacity_refusal(&pod) {
                Some((kind, message)) => {
                    let since = match refusal_since {
                        Some((seen, since)) if seen == kind => since,
                        _ => now,
                    };
                    refusal_since = Some((kind, since));
                    let elapsed = now.saturating_duration_since(since);
                    if elapsed >= DIRECT_NO_CAPACITY_GRACE {
                        return Err(NoCapacity { kind, message }.into());
                    }
                    wait = wait.min(DIRECT_NO_CAPACITY_GRACE.saturating_sub(elapsed));
                }
                None => refusal_since = None,
            }
            if now >= deadline {
                if let Some((kind, message)) = capacity_refusal(&pod) {
                    return Err(NoCapacity { kind, message }.into());
                }
                if let Some(no_capacity) = pod_unschedulable(&pod) {
                    return Err(no_capacity.into());
                }
                anyhow::bail!("timed out waiting for direct cold Pod {pod_name} to become ready");
            }
            wait_for_pod_change(pods_api, pod_name, &pod, wait).await;
        } else {
            anyhow::bail!("direct cold Pod {pod_name} disappeared during startup");
        }
    }
}

fn pod_container_start_failure(pod: &Pod) -> Option<ContainerStartFailed> {
    let status = pod.status.as_ref()?;
    for container in status
        .init_container_statuses
        .as_deref()
        .into_iter()
        .flatten()
        .chain(status.container_statuses.as_deref().into_iter().flatten())
    {
        if let Some(waiting) = container.state.as_ref().and_then(|s| s.waiting.as_ref())
            && let Some(reason) = waiting.reason.as_deref()
            && matches!(
                reason,
                "ImagePullBackOff"
                    | "ErrImagePull"
                    | "InvalidImageName"
                    | "CreateContainerConfigError"
                    | "CreateContainerError"
                    | "RunContainerError"
            )
        {
            return Some(ContainerStartFailed {
                container: container.name.clone(),
                image: container.image.clone(),
                reason: reason.to_owned(),
                message: waiting.message.clone().unwrap_or_default(),
                exit_code: None,
            });
        }
    }
    None
}

fn pod_unschedulable(pod: &Pod) -> Option<NoCapacity> {
    let condition = pod
        .status
        .as_ref()?
        .conditions
        .as_deref()?
        .iter()
        .find(|c| c.type_ == "PodScheduled" && c.status == "False")?;
    if condition.reason.as_deref() != Some("Unschedulable") {
        return None;
    }
    Some(NoCapacity::capacity(
        condition.message.clone().unwrap_or_default(),
    ))
}

async fn verify_direct_policy(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
) -> anyhow::Result<bool> {
    let Some(expected) = runtime.rendered_direct_warm_pool_network_policy(Isolation::Standard)?
    else {
        return Ok(false);
    };
    let live = runtime
        .workspace_network_policies(&placement.namespace)
        .await?;
    Ok(live
        .iter()
        .find(|p| p.name == DIRECT_WARM_POOL_NETWORK_POLICY)
        .is_some_and(|p| p.facts == expected))
}

async fn delete_with_uid<K>(api: &Api<K>, name: &str, uid: &str) -> anyhow::Result<()>
where
    K: kube::Resource + Clone + serde::de::DeserializeOwned + std::fmt::Debug,
{
    let params = DeleteParams {
        preconditions: Some(Preconditions {
            uid: Some(uid.to_owned()),
            resource_version: None,
        }),
        ..DeleteParams::default()
    };
    match api.delete(name, &params).await {
        Ok(_) => Ok(()),
        Err(kube::Error::Api(status)) if status.code == 404 || status.code == 409 => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Returns true when the environment declares per-environment secrets or
/// credential bindings, which opt out of the shared public OCI image cache.
/// Cluster-wide `opts.credential_runtime` configuration is present on every
/// hosted sandbox regardless of whether the sandbox itself uses credentials.
fn oci_cache_blocked_by_credentials(spec: &codewire_project::ProjectSpec) -> bool {
    !spec.secrets.is_empty() || spec.credentials.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::RenderingIdentity;
    use crate::sandbox::template::{RUNTIME_PROFILE_COMMODITY, StandardRuntime};
    use crate::sandbox::warm_pool::WorkspaceShape;

    fn sample_env(isolation_tier: &str, runtime_profile: &str) -> EnvironmentRow {
        EnvironmentRow {
            id: "11111111-1111-4111-8111-111111111111".to_owned(),
            org_id: "org-1".to_owned(),
            preset_id: None,
            env_type: "sandbox".to_owned(),
            state: "creating".to_owned(),
            desired_state: "started".to_owned(),
            external_cleanup_completed_at: None,
            cpu_millicores: 2000,
            memory_mb: 4096,
            disk_gb: 20,
            source_snapshot_id: None,
            isolation_tier: isolation_tier.to_owned(),
            dedicated_cpu: false,
            systemd_workspace: false,
            runtime_profile: runtime_profile.to_owned(),
            storage_layout: Default::default(),
            systemd_environments_enabled: false,
            nested_kvm_enabled: false,
            never_ran: true,
            ttl_seconds: None,
            project_spec: Default::default(),
            operation_generation: 1,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(Default::default()),
        }
    }

    fn sample_intent(image: &str, runtime_profile: &str, isolation: Isolation) -> RenderingIntent {
        RenderingIntent {
            image: image.to_owned(),
            template_base: "workspace".to_owned(),
            isolation,
            dedicated_cpu: false,
            systemd_workspace: false,
            runtime_profile: runtime_profile.to_owned(),
            standard_storage_layout: Default::default(),
            systemd_opted_in: false,
            prewarm_browser: false,
            shape: WorkspaceShape {
                cpu_millicores: 2000,
                memory_mib: 4096,
                disk_gib: 20,
            },
            identity: RenderingIdentity {
                environment_id: "11111111-1111-4111-8111-111111111111".to_owned(),
                organization_id: "org-1".to_owned(),
                operation_generation: 1,
                projection_selection_sha256: None,
                earlier_projection_selection_sha256: Vec::new(),
                managed_credential_clients: Default::default(),
                source_snapshot_id: None,
                source_capture_kind: None,
                vm_restore_generation: None,
                confidential_storage_manifest_uri: String::new(),
            },
        }
    }

    fn sample_cfg_standard() -> SandboxWorkerCfg {
        crate::egress::gateway_check::assume_verified();
        SandboxWorkerCfg {
            pod_namespace: "dev".to_owned(),
            sandbox_namespace: "dev-sandboxes".to_owned(),
            runtime_profile: RUNTIME_PROFILE_STANDARD.to_owned(),
            daemon_image: "ghcr.io/codewiresh/daemon@sha256:2222222222222222222222222222222222222222222222222222222222222222".to_owned(),
            hosted_egress: crate::egress::own_mode::HostedEgress::on(
                crate::sandbox::template::HostedEgressTemplate {
                    stream_addr: "10.96.0.10:8089".to_owned(),
                    binding_addr: "10.96.0.11:8087".to_owned(),
                    gateway_addr: "10.96.0.12:443".to_owned(),
                    derp_addr: "derp.example.test=10.96.0.13:8443".to_owned(),
                    derp_tls_port: 8443,
                    cluster_dns_ip: "10.96.0.10".to_owned(),
                    fence_revision: "rev-1".to_owned(),
                    udp_relay_peers: Vec::new(),
                    oci_mirror_addr: None,
                    gateway: crate::sandbox::template::GatewayPeer {
                        namespace: "envoy-gateway-system".to_owned(),
                        gateway_name: "codewire-public".to_owned(),
                        gateway_namespace: "dev".to_owned(),
                        port: 443,
                    },
                },
            ),
            standard_runtime: Some(
                StandardRuntime::from_config(
                    "ghcr.io/codewiresh/pod-runtime@sha256:3333333333333333333333333333333333333333333333333333333333333333",
                    &[crate::sandbox::runtime_config::WorkspaceDiskConfig {
                        workspace_image: "ghcr.io/codewiresh/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
                        disk_image: "ghcr.io/codewiresh/disk@sha256:4444444444444444444444444444444444444444444444444444444444444444".to_owned(),
                        verity_root_hash: "a".repeat(64),
                        verity_salt: "b".repeat(32),
    dm_verity_root_hash: None,
    dm_verity_data_blocks: None,
}],
                )
                .unwrap()
                .with_arbitrary_images(true),
            ),
            ..Default::default()
        }
    }

    #[test]
    fn resumable_direct_cold_slot_requires_direct_claim_slot_and_pvc_anchor() {
        let mut backend = BackendRow {
            claim_name: "direct-11111111-1111-4111-8111-111111111111".to_owned(),
            pod_name: "cw-dpool-2000m-4096mi-20gi-a1b2c3d4-deadbeef".to_owned(),
            workspace_pvc_name: Some(
                "cw-dpool-2000m-4096mi-20gi-a1b2c3d4-deadbeef-workspace".to_owned(),
            ),
            workspace_pvc_uid: Some("pvc-uid-1".to_owned()),
            ..Default::default()
        };
        assert!(has_resumable_direct_cold_slot(&backend));

        backend.claim_name = "sandbox-11111111-1111-4111-8111-111111111111".to_owned();
        assert!(!has_resumable_direct_cold_slot(&backend));

        backend.claim_name = "direct-11111111-1111-4111-8111-111111111111".to_owned();
        backend.workspace_pvc_uid = None;
        assert!(!has_resumable_direct_cold_slot(&backend));
    }

    #[test]
    fn eligibility_allows_standard_and_confidential_and_excludes_unpinned_commodity() {
        let cfg = sample_cfg_standard();

        // Standard custom image (oci-pull) is eligible even without @sha256 on user image.
        let std_env = sample_env("standard", RUNTIME_PROFILE_STANDARD);
        let custom_intent = sample_intent(
            "ubuntu:24.04",
            RUNTIME_PROFILE_STANDARD,
            Isolation::Standard,
        );
        assert!(can_direct_cold_create(&cfg, &std_env, &custom_intent));

        // Confidential SEV-SNP pod-runtime is eligible for direct cold create (#7414)
        // when confidential config (storage class, measured roots, binding URL,
        // KBS, and catalog SHA) is configured.
        let mut conf_cfg = cfg.clone();
        conf_cfg.confidential_workspace_storage_class = "linstor-confidential".to_owned();
        conf_cfg.confidential_binding_roots_pem =
            "-----BEGIN CERTIFICATE-----\nTESTROOT\n-----END CERTIFICATE-----\n".to_owned();
        conf_cfg.api_base_url = "https://api.example.invalid".to_owned();
        conf_cfg.kata_coco_kbs_url = "https://10.96.0.45:8080".to_owned();
        conf_cfg.kata_coco_kbs_ca_pem =
            "-----BEGIN CERTIFICATE-----\nTESTKBSCA\n-----END CERTIFICATE-----\n".to_owned();
        conf_cfg.kata_coco_kbs_peer = Some(
            crate::sandbox::template::KbsPeer::parse(
                "codewire-trustee:app.kubernetes.io/name=codewire-trustee-kbs",
            )
            .expect("valid kbs peer"),
        );
        conf_cfg.confidential_cw_runtime_catalog_sha256 = Some("2".repeat(64));
        let conf_env = sample_env("confidential", RUNTIME_PROFILE_CONFIDENTIAL);
        let mut conf_intent = sample_intent(
            "ghcr.io/codewiresh/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            RUNTIME_PROFILE_CONFIDENTIAL,
            Isolation::Confidential,
        );
        conf_intent.identity.confidential_storage_manifest_uri = format!(
            "kbs:///default/codewire-storage-manifests/sha256-{}",
            "1".repeat(64)
        );
        assert!(can_direct_cold_create(&conf_cfg, &conf_env, &conf_intent));

        // Unpinned commodity image is excluded; digest-pinned commodity is eligible.
        let comm_cfg = SandboxWorkerCfg {
            runtime_profile: RUNTIME_PROFILE_COMMODITY.to_owned(),
            daemon_image: cfg.daemon_image.clone(),
            ..Default::default()
        };
        let comm_env = sample_env("standard", RUNTIME_PROFILE_COMMODITY);
        let unpinned_comm = sample_intent(
            "ubuntu:24.04",
            RUNTIME_PROFILE_COMMODITY,
            Isolation::Standard,
        );
        assert!(!can_direct_cold_create(
            &comm_cfg,
            &comm_env,
            &unpinned_comm
        ));
        let pinned_comm = sample_intent(
            "ghcr.io/codewiresh/workspace@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            RUNTIME_PROFILE_COMMODITY,
            Isolation::Standard,
        );
        assert!(can_direct_cold_create(&comm_cfg, &comm_env, &pinned_comm));
    }

    #[test]
    fn cold_pod_stage_tracker_emits_scheduled_then_booting_vm_once() {
        use k8s_openapi::api::core::v1::{
            ContainerState, ContainerStateRunning, ContainerStatus, PodCondition, PodStatus,
        };

        let t0 = std::time::Instant::now();
        let mut tracker = ColdPodStageTracker::new(t0);

        let unscheduled = Pod::default();
        assert!(tracker.observe(&unscheduled, t0).is_empty());

        let scheduled = Pod {
            status: Some(PodStatus {
                conditions: Some(vec![PodCondition {
                    type_: "PodScheduled".to_owned(),
                    status: "True".to_owned(),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let t1 = t0 + Duration::from_secs(4);
        let first = tracker.observe(&scheduled, t1);
        assert_eq!(first, vec![("pod_scheduled", Duration::from_secs(4))]);
        // Repeated poll at the same condition emits nothing.
        assert!(
            tracker
                .observe(&scheduled, t1 + Duration::from_millis(250))
                .is_empty()
        );

        let booting = Pod {
            status: Some(PodStatus {
                conditions: Some(vec![
                    PodCondition {
                        type_: "PodScheduled".to_owned(),
                        status: "True".to_owned(),
                        ..Default::default()
                    },
                    PodCondition {
                        type_: "PodReadyToStartContainers".to_owned(),
                        status: "True".to_owned(),
                        ..Default::default()
                    },
                ]),
                container_statuses: Some(vec![ContainerStatus {
                    name: "workspace".to_owned(),
                    state: Some(ContainerState {
                        running: Some(ContainerStateRunning::default()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let t2 = t1 + Duration::from_millis(800);
        let second = tracker.observe(&booting, t2);
        assert_eq!(second, vec![("booting_vm", Duration::from_millis(800))]);
        assert!(
            tracker
                .observe(&booting, t2 + Duration::from_millis(250))
                .is_empty()
        );
    }

    #[test]
    fn cold_pod_stage_tracker_surfaces_snapshot_restore_capacity_and_image_pull_stages() {
        use k8s_openapi::api::core::v1::{
            ContainerState, ContainerStateWaiting, ContainerStatus, PodCondition, PodStatus,
        };

        let t0 = std::time::Instant::now();
        let mut tracker = ColdPodStageTracker::new(t0);

        let binding_volume = Pod {
            status: Some(PodStatus {
                conditions: Some(vec![PodCondition {
                    type_: "PodScheduled".to_owned(),
                    status: "False".to_owned(),
                    reason: Some("Unschedulable".to_owned()),
                    message: Some("0/8 nodes are available: waiting for volume binding".to_owned()),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let t1 = t0 + Duration::from_secs(2);
        let snap = tracker.observe_with_context(
            &binding_volume,
            Some(ColdStartReason::SourceSnapshot),
            false,
            t1,
        );
        assert_eq!(
            snap,
            vec![(
                "restoring_snapshot",
                "Restoring workspace from snapshot",
                Duration::from_secs(2),
            )]
        );

        let no_cpu = Pod {
            status: Some(PodStatus {
                conditions: Some(vec![PodCondition {
                    type_: "PodScheduled".to_owned(),
                    status: "False".to_owned(),
                    reason: Some("Unschedulable".to_owned()),
                    message: Some(
                        "0/8 nodes are available: 1 Insufficient cpu, 3 node(s) had untolerated taint(s)"
                            .to_owned(),
                    ),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let t2 = t1 + Duration::from_secs(3);
        let cap =
            tracker.observe_with_context(&no_cpu, Some(ColdStartReason::SourceSnapshot), false, t2);
        assert_eq!(
            cap,
            vec![(
                "waiting_for_capacity",
                "Waiting for compute capacity",
                Duration::from_secs(3),
            )]
        );

        let pulling = Pod {
            status: Some(PodStatus {
                conditions: Some(vec![PodCondition {
                    type_: "PodScheduled".to_owned(),
                    status: "True".to_owned(),
                    ..Default::default()
                }]),
                container_statuses: Some(vec![ContainerStatus {
                    name: "workspace".to_owned(),
                    state: Some(ContainerState {
                        waiting: Some(ContainerStateWaiting {
                            reason: Some("ContainerCreating".to_owned()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    }),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };
        let t3 = t2 + Duration::from_secs(1);
        let pull = tracker.observe_with_context(
            &pulling,
            Some(ColdStartReason::SourceSnapshot),
            false,
            t3,
        );
        assert_eq!(
            pull,
            vec![
                (
                    "pod_scheduled",
                    "Scheduled on runtime node",
                    Duration::from_secs(1),
                ),
                (
                    "pulling_image",
                    "Pulling workspace image",
                    Duration::from_secs(0),
                ),
            ]
        );
    }

    #[test]
    fn pod_bindable_direct_cold_allows_running_resolved_containers_before_kubelet_probe() {
        use k8s_openapi::api::core::v1::{
            Container, ContainerState, ContainerStateRunning, ContainerStateTerminated,
            ContainerStatus, PodSpec, PodStatus,
        };

        let make_pod = |phase: &str, pod_ip: Option<&str>, image_id: &str, running: bool| Pod {
            spec: Some(PodSpec {
                containers: vec![Container {
                    name: "workspace".to_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            status: Some(PodStatus {
                phase: Some(phase.to_owned()),
                pod_ip: pod_ip.map(str::to_owned),
                container_statuses: Some(vec![ContainerStatus {
                    name: "workspace".to_owned(),
                    image_id: image_id.to_owned(),
                    state: Some(ContainerState {
                        running: running.then(ContainerStateRunning::default),
                        ..Default::default()
                    }),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };

        // Missing pod_ip or unresolved image_id or Pending phase is not bindable.
        assert!(!pod_bindable_direct_cold(&make_pod(
            "Running",
            None,
            "sha256:abc",
            true
        )));
        assert!(!pod_bindable_direct_cold(&make_pod(
            "Pending",
            Some("10.0.0.5"),
            "sha256:abc",
            true
        )));
        assert!(!pod_bindable_direct_cold(&make_pod(
            "Running",
            Some("10.0.0.5"),
            "",
            true
        )));
        assert!(!pod_bindable_direct_cold(&make_pod(
            "Running",
            Some("10.0.0.5"),
            "sha256:abc",
            false
        )));

        // Running + pod_ip + resolved image_id is bindable even before Ready=True.
        assert!(pod_bindable_direct_cold(&make_pod(
            "Running",
            Some("10.0.0.5"),
            "registry.example/pod-runtime@sha256:abc",
            true
        )));

        // Unfinished init container blocks binding; exit_code 0 allows it.
        let mut with_init = make_pod(
            "Running",
            Some("10.0.0.5"),
            "registry.example/pod-runtime@sha256:abc",
            true,
        );
        with_init.spec.as_mut().unwrap().init_containers = Some(vec![Container {
            name: "init".to_owned(),
            ..Default::default()
        }]);
        assert!(!pod_bindable_direct_cold(&with_init));
        with_init.status.as_mut().unwrap().init_container_statuses = Some(vec![ContainerStatus {
            name: "init".to_owned(),
            image_id: "registry.example/init@sha256:def".to_owned(),
            state: Some(ContainerState {
                terminated: Some(ContainerStateTerminated {
                    exit_code: 0,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }]);
        assert!(pod_bindable_direct_cold(&with_init));
    }

    #[test]
    fn pod_bindable_direct_cold_waits_for_ready_on_fresh_oci_pull_pods() {
        use k8s_openapi::api::core::v1::{
            Container, ContainerState, ContainerStateRunning, ContainerStatus, EnvVar,
            PodCondition, PodSpec, PodStatus,
        };

        let make_oci_pod = |vm_state: &str, ready: bool| Pod {
            spec: Some(PodSpec {
                containers: vec![Container {
                    name: "workspace".to_owned(),
                    env: Some(vec![
                        EnvVar {
                            name: POD_RUNTIME_IMAGE_SOURCE_ENV.to_owned(),
                            value: Some(POD_RUNTIME_IMAGE_SOURCE_OCI_PULL.to_owned()),
                            value_from: None,
                        },
                        EnvVar {
                            name: POD_RUNTIME_VM_STATE_ENV.to_owned(),
                            value: Some(vm_state.to_owned()),
                            value_from: None,
                        },
                    ]),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            status: Some(PodStatus {
                phase: Some("Running".to_owned()),
                pod_ip: Some("10.0.0.5".to_owned()),
                conditions: ready.then(|| {
                    vec![PodCondition {
                        type_: "Ready".to_owned(),
                        status: "True".to_owned(),
                        ..Default::default()
                    }]
                }),
                container_statuses: Some(vec![ContainerStatus {
                    name: "workspace".to_owned(),
                    image_id: "registry.example/pod-runtime@sha256:abc".to_owned(),
                    state: Some(ContainerState {
                        running: Some(ContainerStateRunning::default()),
                        ..Default::default()
                    }),
                    ..Default::default()
                }]),
                ..Default::default()
            }),
            ..Default::default()
        };

        // Fresh oci-pull Pod must NOT bind before Ready=True so Phase 1 image-pull egress is admitted.
        assert!(!pod_bindable_direct_cold(&make_oci_pod(
            POD_RUNTIME_VM_STATE_NEW,
            false
        )));
        // Once Phase 1 seals the disk and Phase 2 VM passes readiness probe, it becomes bindable.
        assert!(pod_bindable_direct_cold(&make_oci_pod(
            POD_RUNTIME_VM_STATE_NEW,
            true
        )));
        // Existing-volume oci-pull Pods (snapshot restore) skip Phase 1 and may still early-bind.
        assert!(pod_bindable_direct_cold(&make_oci_pod("existing", false)));
        // OCI image cache hits skip Phase 1 and may early-bind even with CODEWIRE_VM_STATE=new.
        assert!(pod_bindable_direct_cold_with_cache(
            &make_oci_pod(POD_RUNTIME_VM_STATE_NEW, false),
            true
        ));
    }

    #[test]
    fn oci_cache_blocked_by_credentials_ignores_cluster_runtime_and_blocks_secrets_or_creds() {
        let plain = codewire_project::ProjectSpec::default();
        assert!(!oci_cache_blocked_by_credentials(&plain));

        let mut with_secret = codewire_project::ProjectSpec::default();
        with_secret.secrets.project = "demo".to_owned();
        assert!(oci_cache_blocked_by_credentials(&with_secret));

        let with_creds = codewire_project::ProjectSpec {
            credentials: Some(codewire_project::CredentialBinding {
                profile: "platform:default".to_owned(),
            }),
            ..Default::default()
        };
        assert!(oci_cache_blocked_by_credentials(&with_creds));
    }

    #[test]
    fn prebinding_pvc_anchor_alone_is_not_treated_as_resumable_slot() {
        let prebinding_only = BackendRow {
            namespace: "sandboxes".to_owned(),
            claim_name: String::new(),
            claim_uid: String::new(),
            pod_ip: String::new(),
            pod_name: String::new(),
            setup_phase: 0,
            setup_complete: false,
            setup_error: String::new(),
            pod_uid: None,
            workspace_pvc_name: Some(
                "cw-dpool-2000m-8192mi-120gi-aabbccdd-11223344-workspace".to_owned(),
            ),
            workspace_pvc_uid: Some("11111111-2222-3333-4444-555555555555".to_owned()),
            node_name: None,
        };
        assert!(!has_resumable_direct_cold_slot(&prebinding_only));
    }

    #[test]
    fn standby_pvc_live_check_accepts_warming_pending_and_bound_rejects_stale() {
        use k8s_openapi::api::core::v1::PersistentVolumeClaimStatus;
        use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time};

        let make_leased = |was_ready: bool| LeasedSnapshotStandbyPvc {
            pvc_uid: "uid-standby-1".to_owned(),
            pvc_name: "cw-dpool-2000m-8192mi-120gi-aabbccdd-11223344-workspace".to_owned(),
            slot_name: "cw-dpool-2000m-8192mi-120gi-aabbccdd-11223344".to_owned(),
            storage_node: "node-alpha".to_owned(),
            was_ready,
        };
        let make_pvc = |uid: &str, phase: Option<&str>, deleting: bool| PersistentVolumeClaim {
            metadata: ObjectMeta {
                name: Some("cw-dpool-2000m-8192mi-120gi-aabbccdd-11223344-workspace".to_owned()),
                uid: Some(uid.to_owned()),
                deletion_timestamp: deleting
                    .then_some(Time(k8s_openapi::jiff::Timestamp::UNIX_EPOCH)),
                ..Default::default()
            },
            status: phase.map(|p| PersistentVolumeClaimStatus {
                phase: Some(p.to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };

        let warming = make_leased(false);
        assert!(standby_pvc_live_check_ok(
            &make_pvc("uid-standby-1", None, false),
            &warming
        ));
        assert!(standby_pvc_live_check_ok(
            &make_pvc("uid-standby-1", Some("Pending"), false),
            &warming
        ));
        assert!(standby_pvc_live_check_ok(
            &make_pvc("uid-standby-1", Some("Bound"), false),
            &warming
        ));
        assert!(!standby_pvc_live_check_ok(
            &make_pvc("uid-standby-1", Some("Lost"), false),
            &warming
        ));
        assert!(!standby_pvc_live_check_ok(
            &make_pvc("uid-other", Some("Pending"), false),
            &warming
        ));
        assert!(!standby_pvc_live_check_ok(
            &make_pvc("uid-standby-1", Some("Pending"), true),
            &warming
        ));

        let ready = make_leased(true);
        assert!(standby_pvc_live_check_ok(
            &make_pvc("uid-standby-1", Some("Bound"), false),
            &ready
        ));
        assert!(!standby_pvc_live_check_ok(
            &make_pvc("uid-standby-1", Some("Pending"), false),
            &ready
        ));
        assert!(!standby_pvc_live_check_ok(
            &make_pvc("uid-standby-1", None, false),
            &ready
        ));
    }
}
