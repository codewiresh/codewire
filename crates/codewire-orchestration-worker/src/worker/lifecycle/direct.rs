//! Stop, Start-from-stopped, Source-restart, and Running-reconcile lifecycle
//! handlers for direct warm-Pod environments (`direct-<env_id>`) (#7060).
//!
//! Direct warm-Pod environments have no `Sandbox` or `SandboxClaim` CRs:
//! - **Stop**: deletes the direct Pod (UID precondition) -> waits until absent
//!   -> releases workspace binding -> deletes access stack -> retains the 1:1
//!   workspace PVC (`workspace_pvc_name`/`workspace_pvc_uid`) and exact slot
//!   name (`pod_name = cw-dpool-...`).
//! - **Start**: verifies the retained PVC is live and bound with its recorded
//!   UID -> renders the environment's current template in Start-from-stopped
//!   mode (`existing`/`existing-subfolder`, `CODEWIRE_VM_STATE=existing`, all 3
//!   identity labels stamped at creation) -> ensures access stack -> creates
//!   the recreated Pod under the exact slot name -> waits Running+Ready ->
//!   re-verifies isolation/images/egress/PVC -> commits the new binding + wakes
//!   `BindWorkspace` -> proves SSH access -> transitions `starting -> running`.

use std::time::Duration;

use k8s_openapi::api::core::v1::{PersistentVolumeClaim, Pod};
use kube::api::{Api, DeleteParams, PostParams, Preconditions};
use temporalio_sdk::activities::ActivityContext;
use tokio::sync::watch;

use super::super::activity_authority::ActivityAuthority;
use super::super::create::{
    front_door_hosts, load_environment_rendering_intent, ready_timeout_for_environment,
    run_template_mutation,
};
use super::super::env_data::{BackendRow, EnvironmentRow};
use super::super::env_log::emit_authoritative_environment_log_for_states;
use super::super::environment_auth::WorkspaceCredentialScope;
use super::super::port_dns;
use super::super::setup::{handle_post_start_configuration, wait_for_sidecar};
use super::super::setup_lease::SetupActivityIdentity;
use super::super::start_timing::{duration_ms, start_profile};
use super::super::workspace_binding::{
    BindingRecord, pod_scope_capture, release_workspace_binding, write_binding,
};
use super::super::{JobPayload, WorkerContext};
use super::{
    DELETED_TIMEOUT, START_MUTATION_STATES, STOP_MUTATION_STATES, await_reconcile_or_cancel,
    emit_start_log, is_lifecycle_control_loss, observe_resume_stage, record_environment_error,
    stage_meta,
};
use crate::lifecycle::{PgLifecycleStore, Service};
use crate::runtime::kubernetes::observation::member_facts;
use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
use crate::runtime::{BoundPodHint, Isolation, Placement, RuntimeDriver};
use crate::sandbox::client::WorkspacePvc;
use crate::sandbox::direct_pool::attest::{
    attest_bound_direct_pvc, attest_direct_member_security, expected_runtime_facts_from_template,
    pod_is_ready, pod_terminally_failed,
};
use crate::sandbox::direct_pool::{
    DIRECT_SLOT_PREFIX, StartIdentity, pod_live_identity, render_direct_slot_objects,
};
use crate::sandbox::host_keys::RecordedHostKeys;
use crate::sandbox::template::render_sandbox_template;
use crate::sandbox::warm_pool::pool_revision;
use crate::sandbox::{
    DIRECT_WARM_POOL_LABEL, DIRECT_WARM_POOL_NETWORK_POLICY, LABEL_ENV_ID,
    LABEL_OPERATION_GENERATION, LABEL_ORG_ID,
};
use crate::start_metrics::StartStage;
use crate::worker::workspace_binding::checks::volume_matches;

const POD_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Stop a direct warm-Pod environment: delete Pod (fenced by UID), wait absent,
/// release binding, delete access stack, keep retained PVC and slot name.
pub(super) async fn stop_direct_environment(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    svc: &Service<PgLifecycleStore>,
) -> anyhow::Result<()> {
    let env_id = env.id.as_str();
    let runtime = ctx.require_runtime()?;
    let kube = ctx
        .kube
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Kubernetes client is unavailable"))?;
    let placement = Placement::new(&backend.namespace);

    if !backend.pod_name.trim().is_empty()
        && let Err(error) = delete_direct_pod_and_wait_absent(
            kube,
            &backend.namespace,
            &backend.pod_name,
            backend.pod_uid.as_deref(),
            env_id,
            authority,
            STOP_MUTATION_STATES,
            DELETED_TIMEOUT,
        )
        .await
    {
        record_environment_error(svc, authority, env_id, &format!("{error:#}")).await?;
        return Err(error);
    }

    release_workspace_binding(runtime, authority, STOP_MUTATION_STATES).await?;

    if let Err(error) = authority
        .run_external_mutation(
            STOP_MUTATION_STATES,
            runtime.delete_access(&placement, env_id),
        )
        .await
    {
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.stop (direct): failed to delete access stack, continuing"
        );
    }

    if let Err(error) = svc.complete_stop(env_id).await {
        if error
            .to_string()
            .contains(crate::lifecycle::STATE_NOT_TRANSITIONED)
        {
            return Err(crate::worker::activity_authority::AuthorityLost.into());
        }
        record_environment_error(svc, authority, env_id, &format!("{error:#}")).await?;
        return Err(error);
    }
    if let Err(error) = svc.mark_stopped(env_id).await {
        authority.ensure().await?;
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.stop (direct): mark stopped failed"
        );
    }
    // Best-effort clear of stale pod_ip after transitioning to stopped; Start overwrites pod_ip.
    let _ = authority
        .execute_for_states(
            &["stopped"],
            sqlx::query(
                "UPDATE sandbox_environment_backend SET pod_ip = NULL WHERE environment_id = $1",
            )
            .bind(env_id),
        )
        .await;

    if ctx.cloudflare.is_some()
        && let Err(error) = port_dns::delete_port_dns_records_authoritative(
            ctx,
            env_id,
            authority,
            &["stopped"],
            false,
        )
        .await
    {
        tracing::warn!(
            error = %error,
            "environment.stop (direct): failed to clean up port DNS"
        );
    }

    tracing::info!(
        environment_id = env_id,
        "environment.stop (direct) completed"
    );
    Ok(())
}

/// Start a stopped direct warm-Pod environment by recreating the Pod under the
/// exact retained slot name (`backend.pod_name`) mounting the retained 1:1 PVC.
#[allow(clippy::too_many_arguments)]
pub(super) async fn start_direct_environment(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    backend: &BackendRow,
    authority: &ActivityAuthority,
    svc: &Service<PgLifecycleStore>,
    payload: &JobPayload,
    setup_identity: SetupActivityIdentity,
    activity_ctx: ActivityContext,
) -> anyhow::Result<()> {
    let env_id = env.id.as_str();
    let ns = backend.namespace.as_str();
    let runtime = ctx.require_runtime()?;
    let kube = ctx
        .kube
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Kubernetes client is unavailable"))?;
    let placement = Placement::new(ns);
    let profile = start_profile(&ctx.sandbox_cfg, env);

    let slot_name = backend.pod_name.trim();
    anyhow::ensure!(
        slot_name.starts_with(DIRECT_SLOT_PREFIX),
        "direct start requires recorded slot name"
    );
    let pvc_name = backend
        .workspace_pvc_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("direct start requires recorded workspace_pvc_name"))?;
    let pvc_uid = backend
        .workspace_pvc_uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("direct start requires recorded workspace_pvc_uid"))?;

    // Ensure no leftover Pod incarnation remains and release any stale binding.
    await_reconcile_or_cancel(
        &activity_ctx,
        delete_direct_pod_and_wait_absent(
            kube,
            ns,
            slot_name,
            backend.pod_uid.as_deref(),
            env_id,
            authority,
            START_MUTATION_STATES,
            DELETED_TIMEOUT,
        ),
    )
    .await?;
    release_workspace_binding(runtime, authority, START_MUTATION_STATES).await?;

    // Verify retained PVC is live, Bound, unowned, and matches recorded UID.
    let pvcs_api: Api<PersistentVolumeClaim> = Api::namespaced(kube.clone(), ns);
    let pvc = pvcs_api
        .get_opt(pvc_name)
        .await?
        .ok_or_else(|| anyhow::anyhow!("retained direct workspace PVC {pvc_name} is missing"))?;
    if let Err(reason) = attest_bound_direct_pvc(&pvc, pvc_name, pvc_uid) {
        anyhow::bail!("retained direct workspace PVC {pvc_name} failed verification: {reason}");
    }
    let pool_name = pvc
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(DIRECT_WARM_POOL_LABEL))
        .filter(|s| !s.is_empty())
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!("retained direct workspace PVC {pvc_name} missing pool label")
        })?;

    let intent =
        load_environment_rendering_intent(ctx, env, authority.operation_generation()).await?;
    runtime.check_rendering(&intent)?;
    if let Err(reason) = runtime.check_runtime_profile(&intent) {
        anyhow::bail!(reason);
    }

    let render_cfg = KubernetesRenderConfig::from(&ctx.sandbox_cfg);
    let opts = render_cfg.environment(&intent)?;
    let template = render_sandbox_template(ns, &opts);
    let revision = pool_revision(&template["spec"]);
    let expected_runtime = expected_runtime_facts_from_template(&template);

    let objects = render_direct_slot_objects(
        ns,
        &pool_name,
        &revision,
        slot_name,
        &template,
        Some(StartIdentity {
            environment_id: env_id,
            organization_id: &env.org_id,
            operation_generation: authority.operation_generation(),
        }),
    )?;
    anyhow::ensure!(
        objects.pvc_name == pvc_name,
        "direct slot PVC name mismatch: rendered {} vs recorded {}",
        objects.pvc_name,
        pvc_name
    );

    // Ensure access stack exists before creating/binding the Pod (#6836).
    if let Err(error) = await_reconcile_or_cancel(
        &activity_ctx,
        run_template_mutation(
            authority,
            &intent,
            START_MUTATION_STATES,
            runtime.ensure_access(&placement, &intent),
        ),
    )
    .await
    {
        if is_lifecycle_control_loss(&error) {
            return Err(error);
        }
        record_environment_error(
            svc,
            authority,
            env_id,
            &format!("access objects: {error:#}"),
        )
        .await?;
        return Err(error);
    }

    let ready_started = std::time::Instant::now();
    emit_start_log(authority, "wait_for_ready", "started", "", None).await?;
    let pods_api: Api<Pod> = Api::namespaced(kube.clone(), ns);
    let created_pod = await_reconcile_or_cancel(
        &activity_ctx,
        authority.run_external_mutation(START_MUTATION_STATES, async {
            pods_api
                .create(&PostParams::default(), &objects.pod)
                .await
                .map_err(|error| anyhow::anyhow!("create direct start Pod {slot_name}: {error}"))
        }),
    )
    .await?;
    let new_pod_uid = created_pod
        .metadata
        .uid
        .filter(|u| !u.is_empty())
        .ok_or_else(|| anyhow::anyhow!("created direct start Pod {slot_name} missing UID"))?;

    let ready_timeout = ready_timeout_for_environment(&ctx.sandbox_cfg, env);
    let live_pod = match await_reconcile_or_cancel(
        &activity_ctx,
        authority.run_while_authoritative_for_states(
            START_MUTATION_STATES,
            wait_direct_pod_ready(&pods_api, slot_name, &new_pod_uid, ready_timeout),
        ),
    )
    .await
    {
        Ok(pod) => pod,
        Err(error) => {
            if is_lifecycle_control_loss(&error) {
                return Err(error);
            }
            emit_start_log(
                authority,
                "wait_for_ready",
                "failed",
                &format!("{error:#}"),
                Some(stage_meta(ready_started.elapsed())),
            )
            .await?;
            record_environment_error(svc, authority, env_id, &format!("{error:#}")).await?;
            return Err(error);
        }
    };
    let ready_elapsed = ready_started.elapsed();
    emit_start_log(
        authority,
        "wait_for_ready",
        "completed",
        "",
        Some(stage_meta(ready_elapsed)),
    )
    .await?;
    observe_resume_stage(StartStage::WaitForReady, profile, ready_elapsed);

    let (pod_uid, pod_ip) = pod_live_identity(&live_pod)
        .filter(|(uid, _)| uid == &new_pod_uid)
        .ok_or_else(|| anyhow::anyhow!("direct start Pod {slot_name} missing live UID/IP"))?;

    // Re-verify full security invariants on the recreated Pod before binding.
    let member = member_facts(&live_pod)?;
    let hosted_egress = ctx.sandbox_cfg.hosted_egress.enabled;
    let direct_pool_policy_ok = if hosted_egress {
        verify_direct_policy(runtime, &placement).await?
    } else {
        true
    };
    let expected_gen = authority.operation_generation().to_string();
    anyhow::ensure!(
        member.controllers.is_empty()
            && member.labels.get(LABEL_ENV_ID).map(String::as_str) == Some(env_id)
            && member.labels.get(LABEL_ORG_ID).map(String::as_str) == Some(env.org_id.as_str())
            && member
                .labels
                .get(LABEL_OPERATION_GENERATION)
                .map(String::as_str)
                == Some(expected_gen.as_str())
            && member
                .labels
                .get(DIRECT_WARM_POOL_LABEL)
                .map(String::as_str)
                == Some(pool_name.as_str())
            && member
                .annotations
                .get(crate::sandbox::warm_pool::POOL_REVISION_ANNOTATION)
                .map(String::as_str)
                == Some(revision.as_str())
            && crate::sandbox::direct_pool::attest::workspace_has_exact_pool_revision_env(
                &member, &revision,
            ),
        "recreated direct Pod {slot_name} identity labels, revision, or ownership mismatch"
    );
    if let Err(reason) = attest_direct_member_security(
        &member,
        &expected_runtime,
        &opts,
        hosted_egress,
        direct_pool_policy_ok,
    ) {
        anyhow::bail!("recreated direct Pod {slot_name} failed security attestation: {reason}");
    }
    let claimed_pvc = WorkspacePvc::Claim {
        name: pvc_name.to_owned(),
        uid: pvc_uid.to_owned(),
        bound: true,
    };
    anyhow::ensure!(
        volume_matches(&member, &claimed_pvc),
        "recreated direct Pod {slot_name} does not mount retained PVC {pvc_name}"
    );

    // Commit updated backend pointer + new Pod-scoped workspace binding.
    let mut tx = authority.pool().begin().await?;
    let locked_env = authority
        .lock_transaction_for_states_with_env(&mut tx, START_MUTATION_STATES)
        .await?;
    let captured = pod_scope_capture(&locked_env).ok_or_else(|| {
        anyhow::anyhow!("environment projection capture unavailable for direct start")
    })?;
    sqlx::query(
        r#"UPDATE sandbox_environment_backend
              SET sandbox_claim_uid = $1, pod_ip = $2, pod_name = $3
            WHERE environment_id = $4"#,
    )
    .bind(&pod_uid)
    .bind(&pod_ip)
    .bind(slot_name)
    .bind(env_id)
    .execute(&mut *tx)
    .await?;
    let record = BindingRecord {
        environment_id: env_id.to_owned(),
        organization_id: locked_env.org_id.clone(),
        pod_uid: pod_uid.clone(),
        namespace: ns.to_owned(),
        pod_name: slot_name.to_owned(),
        claim_uid: pod_uid.clone(),
        sandbox_uid: pod_uid.clone(),
        workspace_pvc_uid: Some(pvc_uid.to_owned()),
        operation_generation: captured.operation_generation,
        projection_selection_sha256: captured.projection_selection_sha256,
        managed_credential_clients: captured.managed_credential_clients,
        credential_scope: WorkspaceCredentialScope::Pod,
    };
    write_binding(&mut tx, &record).await?;
    tx.commit().await?;

    let (_bound_tx, bound_rx) = watch::channel(Some(BoundPodHint {
        pod_name: slot_name.to_owned(),
        pod_uid: pod_uid.clone(),
        pod_ip: pod_ip.clone(),
    }));
    if let Some(notifications) = &ctx.binding_notifications {
        notifications.notify(&pod_uid);
    }

    // Prove SSH access on the recreated Pod before marking running.
    if let Err(error) = await_reconcile_or_cancel(
        &activity_ctx,
        authority.run_while_authoritative_for_states(
            START_MUTATION_STATES,
            front_door_hosts::prove_access_fast(
                ctx,
                &placement,
                env_id,
                ready_timeout,
                &RecordedHostKeys(&ctx.pool),
                Some(bound_rx),
            ),
        ),
    )
    .await
    {
        if is_lifecycle_control_loss(&error) {
            return Err(error);
        }
        record_environment_error(svc, authority, env_id, &format!("gateway stack: {error:#}"))
            .await?;
        return Err(error);
    }

    if let Err(error) = svc.complete_start(env_id).await {
        record_environment_error(svc, authority, env_id, &format!("{error:#}")).await?;
        return Err(error);
    }
    if let Err(error) = svc.mark_started(env_id).await {
        authority.ensure().await?;
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.start (direct): mark started failed"
        );
    }
    if let Some(ttl) = env.ttl_seconds
        && let Err(error) = svc.schedule_shutdown_after_ttl(env_id, ttl).await
    {
        authority.ensure().await?;
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.start (direct): schedule shutdown failed"
        );
    }

    let sidecar_started = std::time::Instant::now();
    let sidecar_result = await_reconcile_or_cancel(
        &activity_ctx,
        authority
            .run_while_authoritative_for_states(&["running"], wait_for_sidecar(ctx, ns, env_id)),
    )
    .await;
    let sidecar_elapsed = sidecar_started.elapsed();
    match sidecar_result {
        Ok(()) => {
            emit_authoritative_environment_log_for_states(
                authority,
                &["running"],
                "access_ready",
                "completed",
                "",
                Some(serde_json::json!({
                    "duration_ms": duration_ms(sidecar_elapsed),
                    "pod_ip": pod_ip,
                    "namespace": ns,
                })),
            )
            .await?;
            observe_resume_stage(StartStage::AccessReady, profile, sidecar_elapsed);
            if let Err(error) = handle_post_start_configuration(
                ctx,
                payload,
                authority,
                setup_identity,
                activity_ctx.clone(),
            )
            .await
            {
                if is_lifecycle_control_loss(&error) {
                    return Err(error);
                }
                emit_authoritative_environment_log_for_states(
                    authority,
                    &["running"],
                    "configure_environment",
                    "failed",
                    &format!("{error:#}"),
                    None,
                )
                .await?;
                return Err(error);
            }
            emit_authoritative_environment_log_for_states(
                authority,
                &["running"],
                "complete",
                "completed",
                "Start complete",
                None,
            )
            .await?;
        }
        Err(error) => {
            if is_lifecycle_control_loss(&error) {
                return Err(error);
            }
            emit_authoritative_environment_log_for_states(
                authority,
                &["running"],
                "access_ready",
                "failed",
                &format!("{error:#}"),
                Some(serde_json::json!({
                    "duration_ms": duration_ms(sidecar_elapsed),
                    "pod_ip": pod_ip,
                    "namespace": ns,
                })),
            )
            .await?;
            tracing::warn!(
                environment_id = env_id,
                error = %error,
                "environment.start (direct): sidecar not ready yet; env is running"
            );
        }
    }

    tracing::info!(
        environment_id = env_id,
        "environment.start (direct) completed"
    );
    Ok(())
}

/// Remove any `warm_pool_slots` row owned by `env_id` after Destroy has proven
/// its Pod and PVC absent.
pub(super) async fn cleanup_direct_slot_row(pool: &sqlx::PgPool, env_id: &str) {
    if let Err(error) = sqlx::query("DELETE FROM warm_pool_slots WHERE leased_environment_id = $1")
        .bind(env_id)
        .execute(pool)
        .await
    {
        tracing::warn!(
            environment_id = env_id,
            error = %error,
            "environment.destroy (direct): failed to delete warm_pool_slots row"
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn delete_direct_pod_and_wait_absent(
    kube: &kube::Client,
    namespace: &str,
    pod_name: &str,
    expected_uid: Option<&str>,
    env_id: &str,
    authority: &ActivityAuthority,
    states: &[&str],
    timeout: Duration,
) -> anyhow::Result<()> {
    let pods_api: Api<Pod> = Api::namespaced(kube.clone(), namespace);
    let existing = pods_api.get_opt(pod_name).await?;
    if let Some(pod) = existing {
        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
        let label_matches = pod
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(LABEL_ENV_ID))
            .map(String::as_str)
            == Some(env_id);
        let uid_matches = expected_uid.is_some_and(|expected| expected == uid);
        if label_matches || uid_matches {
            let params = DeleteParams {
                preconditions: (!uid.is_empty()).then(|| Preconditions {
                    uid: Some(uid.to_owned()),
                    resource_version: None,
                }),
                ..DeleteParams::default()
            };
            authority
                .run_external_mutation(states, async {
                    match pods_api.delete(pod_name, &params).await {
                        Ok(_) => Ok(()),
                        Err(kube::Error::Api(status))
                            if status.code == 404 || status.code == 409 =>
                        {
                            Ok(())
                        }
                        Err(error) => Err(anyhow::anyhow!("delete direct Pod {pod_name}: {error}")),
                    }
                })
                .await?;
        }
    }

    let deadline = tokio::time::Instant::now() + timeout;
    authority
        .run_while_authoritative_for_states(states, async {
            loop {
                match pods_api.get_opt(pod_name).await? {
                    None => return Ok(()),
                    Some(pod) => {
                        let uid = pod.metadata.uid.as_deref().unwrap_or_default();
                        if expected_uid.is_some_and(|expected| expected != uid) {
                            return Ok(());
                        }
                        if tokio::time::Instant::now() >= deadline {
                            anyhow::bail!(
                                "timed out waiting for direct Pod {pod_name} to terminate"
                            );
                        }
                        tokio::time::sleep(POD_POLL_INTERVAL).await;
                    }
                }
            }
        })
        .await
}

async fn wait_direct_pod_ready(
    pods_api: &Api<Pod>,
    pod_name: &str,
    expected_uid: &str,
    timeout: Duration,
) -> anyhow::Result<Pod> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(pod) = pods_api.get_opt(pod_name).await? {
            if pod.metadata.uid.as_deref() != Some(expected_uid) {
                anyhow::bail!("direct start Pod {pod_name} was replaced during startup");
            }
            if pod_terminally_failed(&pod) {
                anyhow::bail!("direct start Pod {pod_name} failed to start");
            }
            if pod_is_ready(&pod)
                && pod
                    .status
                    .as_ref()
                    .and_then(|s| s.pod_ip.as_deref())
                    .is_some_and(|ip| !ip.trim().is_empty())
            {
                return Ok(pod);
            }
        } else {
            anyhow::bail!("direct start Pod {pod_name} disappeared during startup");
        }
        if tokio::time::Instant::now() >= deadline {
            anyhow::bail!("timed out waiting for direct start Pod {pod_name} to become ready");
        }
        tokio::time::sleep(POD_POLL_INTERVAL).await;
    }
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

/// Runs one terminal destroy-cleanup external step without holding an open
/// Postgres transaction across K8s deletes or absence waits. `desired_state =
/// 'destroyed'` is monotonic and terminal, so verifying authority up front and
/// polling while in flight preserves fencing while keeping the DB pool free
/// under burst teardowns.
pub(crate) async fn run_destroy_external_step<F, T>(
    authority: &ActivityAuthority,
    future: F,
) -> anyhow::Result<T>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    authority
        .ensure_for_states(super::DESTROY_CLEANUP_MUTATION_STATES)
        .await?;
    authority
        .run_while_authoritative_for_states_after_commit(
            super::DESTROY_CLEANUP_MUTATION_STATES,
            future,
        )
        .await
}
