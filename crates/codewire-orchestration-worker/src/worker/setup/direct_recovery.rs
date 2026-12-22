//! Setup recovery (reap + replacement recreation) for direct-Pod environments
//! (`direct-*`, #7060 / #7414) and legacy `SandboxClaim` environments.
//!
//! Direct-Pod environments have no `SandboxClaim` or `Sandbox` CRs, so
//! `scale_down_current` / `scale_up_current` (`set_replicas`) fail immediately
//! and `wait_for_no_workspace_pod` would wait the full 180s recovery timeout
//! for an untouched Pod. Instead, reap deletes every live workspace Pod with
//! its observed UID precondition and resume recreates the Pod under the
//! retained slot name + 1:1 PVC while holding `SetupResumeGuard`.

use std::time::Duration;

use k8s_openapi::api::core::v1::Pod;
use kube::api::{Api, PostParams};
use tokio::sync::watch;

use super::super::activity_authority::AuthorityLost;
use super::super::create::{front_door_hosts, run_template_mutation};
use super::super::env_data::load_backend_row;
use super::super::lifecycle::direct as direct_lifecycle;
use super::super::setup_lease::SetupLeaseRecord;
use super::super::workspace_binding::release_workspace_binding;
use super::{
    Inputs, SETUP_MUTATION_STATES, WorkerSetupOps, await_setup_or_cancel,
    replacement_runtime_timeout,
};
use crate::runtime::{BoundPodHint, Incarnation, Placement, RuntimeDriver};
use crate::sandbox::direct_pool::{DIRECT_SLOT_PREFIX, is_direct_claim_name};
use crate::sandbox::host_keys::RecordedHostKeys;

/// Request Pod termination for setup reaping: direct Pods are deleted by exact
/// observed UID (no `SandboxClaim`/`Sandbox` CR exists), while legacy claims
/// scale down via `Sandbox.spec.operatingMode`.
pub(super) async fn suspend_runtime(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    claim_name: &str,
    environment_id: &str,
    pod_name: &str,
    old_uid: &str,
) -> anyhow::Result<()> {
    if is_direct_claim_name(claim_name) {
        suspend_direct_members(runtime, placement, environment_id, pod_name, old_uid).await
    } else {
        runtime.scale_down_current(placement, environment_id).await
    }
}

/// Delete every live workspace Pod belonging to a direct-Pod environment so
/// `wait_for_no_workspace_pod` can observe absence and quiescence.
///
/// Deletes every member reported by `runtime.members` (not only `old_uid`) so
/// `settle_failed_recovery` also reaps a freshly created replacement Pod whose
/// readiness, bind, or access proof failed.
pub(super) async fn suspend_direct_members(
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    environment_id: &str,
    pod_name: &str,
    old_uid: &str,
) -> anyhow::Result<()> {
    runtime.invalidate_environment_attestation(Some(&placement.namespace), environment_id);
    crate::daemon_rpc::invalidate_daemon_channels_for_environment(environment_id);
    if !pod_name.trim().is_empty() {
        runtime.invalidate_pod_name_attestation(&placement.namespace, pod_name);
    }
    runtime.invalidate_pod_attestation(old_uid);

    let members = runtime.members(placement, environment_id, pod_name).await?;
    for member in members {
        runtime.invalidate_pod_name_attestation(&placement.namespace, &member.name);
        runtime.invalidate_pod_attestation(&member.uid);
        runtime.delete_refused_member(placement, &member).await?;
    }
    Ok(())
}

/// Resume and observe a replacement runtime after reaping, returning the fresh
/// replacement Pod UID.
pub(super) async fn resume_setup_runtime(
    ops: &WorkerSetupOps<'_>,
    input: &Inputs,
    old_owner: &SetupLeaseRecord,
    old_uid: &str,
) -> anyhow::Result<String> {
    if is_direct_claim_name(&ops.claim_name) {
        Ok(recover_direct_setup_phase(ops, input, old_owner, old_uid)
            .await?
            .uid)
    } else {
        recover_legacy_setup_phase(ops, input, old_owner, old_uid).await
    }
}

async fn recover_legacy_setup_phase(
    ops: &WorkerSetupOps<'_>,
    input: &Inputs,
    old_owner: &SetupLeaseRecord,
    old_uid: &str,
) -> anyhow::Result<String> {
    let Some(resume_guard) = ops.phase_authority.begin_resume(old_owner).await? else {
        return Err(AuthorityLost.into());
    };
    let resume_result = tokio::time::timeout(
        Duration::from_secs(30),
        ops.runtime()?.scale_up_current(
            &Placement::new(&input.namespace),
            &input.environment_id,
            ops.support_image(),
        ),
    )
    .await;
    resume_guard.commit().await?;
    match resume_result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            return settle_and_err(ops, input, old_owner, error).await;
        }
        Err(_) => {
            return settle_and_err(
                ops,
                input,
                old_owner,
                anyhow::anyhow!("setup recovery resume request timed out"),
            )
            .await;
        }
    }

    let replacement_probe = match await_setup_or_cancel(ops.activity_ctx.as_ref(), async {
        tokio::time::timeout(
            replacement_runtime_timeout(input),
            ops.authority.run_while_authoritative_for_states(
                SETUP_MUTATION_STATES,
                ops.wait_for_replacement_runtime(input, old_uid),
            ),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "setup recovery exceeded the replacement runtime deadline for {}",
                input.environment_id
            )
        })?
    })
    .await
    {
        Ok(probe) => probe,
        Err(error) => {
            return settle_and_err(ops, input, old_owner, error).await;
        }
    };
    let backend_update = ops
        .authority
        .execute_for_states(
            SETUP_MUTATION_STATES,
            sqlx::query(
                "UPDATE sandbox_environment_backend SET pod_name = $1, pod_ip = $2 \
                 WHERE environment_id = $3",
            )
            .bind(&replacement_probe.pod_name)
            .bind(&replacement_probe.pod_ip)
            .bind(&input.environment_id),
        )
        .await;
    if !matches!(backend_update, Ok(ref result) if result.rows_affected() == 1) {
        return settle_and_err(
            ops,
            input,
            old_owner,
            anyhow::anyhow!("setup recovery backend update did not converge"),
        )
        .await;
    }
    Ok(replacement_probe.pod_uid)
}

/// Recreate a direct-Pod environment (`direct-*`) under its retained slot name
/// and 1:1 PVC during setup recovery, holding `SetupResumeGuard` across the
/// bounded Pod creation request.
async fn recover_direct_setup_phase(
    ops: &WorkerSetupOps<'_>,
    input: &Inputs,
    old_owner: &SetupLeaseRecord,
    old_uid: &str,
) -> anyhow::Result<Incarnation> {
    let env_id = input.environment_id.as_str();
    let backend = load_backend_row(&ops.ctx.pool, env_id).await?;
    let ns = backend.namespace.as_str();
    let slot_name = backend.pod_name.trim();
    anyhow::ensure!(
        slot_name.starts_with(DIRECT_SLOT_PREFIX),
        "direct setup recovery requires recorded slot name"
    );
    let pvc_name = backend
        .workspace_pvc_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("direct setup recovery requires recorded workspace_pvc_name")
        })?;
    let pvc_uid = backend
        .workspace_pvc_uid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            anyhow::anyhow!("direct setup recovery requires recorded workspace_pvc_uid")
        })?;

    let runtime = ops.runtime()?;
    let kube = ops
        .ctx
        .kube
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("Kubernetes client is unavailable"))?;
    let placement = Placement::new(ns);

    runtime.invalidate_environment_attestation(Some(ns), env_id);
    crate::daemon_rpc::invalidate_daemon_channels_for_environment(env_id);
    runtime.invalidate_pod_name_attestation(ns, slot_name);
    runtime.invalidate_pod_attestation(old_uid);
    release_workspace_binding(runtime, ops.authority, SETUP_MUTATION_STATES).await?;

    let slot = direct_lifecycle::DirectSlotAnchor {
        ns,
        slot_name,
        pvc_name,
        pvc_uid,
        target_node: None,
    };
    let prepared = direct_lifecycle::render_and_prepare_direct_slot(
        ops.ctx,
        kube,
        runtime,
        &ops.env,
        &slot,
        ops.authority,
        SETUP_MUTATION_STATES,
        ops.activity_ctx.as_ref(),
        None,
        None,
    )
    .await?;

    await_setup_or_cancel(
        ops.activity_ctx.as_ref(),
        run_template_mutation(
            ops.authority,
            &prepared.intent,
            SETUP_MUTATION_STATES,
            runtime.ensure_direct_access(&placement, &prepared.intent),
        ),
    )
    .await?;

    let Some(resume_guard) = ops.phase_authority.begin_resume(old_owner).await? else {
        return Err(AuthorityLost.into());
    };
    let pods_api: Api<Pod> = Api::namespaced(kube.clone(), ns);
    let create_result = tokio::time::timeout(
        Duration::from_secs(30),
        pods_api.create(&PostParams::default(), &prepared.objects.pod),
    )
    .await;
    resume_guard.commit().await?;

    let created_pod = match create_result {
        Ok(Ok(pod)) => pod,
        Ok(Err(error)) => {
            return settle_and_err(
                ops,
                input,
                old_owner,
                anyhow::anyhow!("create direct recovery Pod {slot_name}: {error}"),
            )
            .await;
        }
        Err(_) => {
            return settle_and_err(
                ops,
                input,
                old_owner,
                anyhow::anyhow!("setup recovery direct Pod create timed out"),
            )
            .await;
        }
    };
    let Some(new_pod_uid) = created_pod
        .metadata
        .uid
        .filter(|uid| !uid.is_empty() && uid != old_uid)
    else {
        return settle_and_err(
            ops,
            input,
            old_owner,
            anyhow::anyhow!("created direct recovery Pod {slot_name} missing fresh UID"),
        )
        .await;
    };

    match wait_and_bind_recovered_direct_pod(
        ops,
        input,
        runtime,
        &placement,
        &pods_api,
        &slot,
        &prepared,
        &new_pod_uid,
    )
    .await
    {
        Ok(replacement) => Ok(replacement),
        Err(error) => settle_and_err(ops, input, old_owner, error).await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn wait_and_bind_recovered_direct_pod(
    ops: &WorkerSetupOps<'_>,
    input: &Inputs,
    runtime: &dyn RuntimeDriver,
    placement: &Placement,
    pods_api: &Api<Pod>,
    slot: &direct_lifecycle::DirectSlotAnchor<'_>,
    prepared: &direct_lifecycle::PreparedDirectSlot,
    new_pod_uid: &str,
) -> anyhow::Result<Incarnation> {
    let env_id = input.environment_id.as_str();
    let slot_name = slot.slot_name;
    let timeout = replacement_runtime_timeout(input);
    let deadline = tokio::time::Instant::now() + timeout;
    await_setup_or_cancel(ops.activity_ctx.as_ref(), async {
        tokio::time::timeout(
            timeout,
            ops.authority
                .run_while_authoritative_for_states(SETUP_MUTATION_STATES, async {
                    let live_pod = direct_lifecycle::wait_direct_pod_ready(
                        pods_api,
                        slot_name,
                        new_pod_uid,
                        deadline.saturating_duration_since(tokio::time::Instant::now()),
                    )
                    .await?;
                    let (pod_uid, pod_ip) = direct_lifecycle::attest_and_bind_recreated_pod(
                        ops.ctx,
                        runtime,
                        &ops.env,
                        slot,
                        new_pod_uid,
                        &live_pod,
                        prepared,
                        ops.authority,
                        SETUP_MUTATION_STATES,
                    )
                    .await?;
                    let (_bound_tx, bound_rx) = watch::channel(Some(BoundPodHint {
                        pod_name: slot_name.to_owned(),
                        pod_uid: pod_uid.clone(),
                        pod_ip,
                    }));
                    if let Some(notifications) = &ops.ctx.binding_notifications {
                        notifications.notify(&pod_uid);
                    }
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    anyhow::ensure!(
                        !remaining.is_zero(),
                        "setup recovery timed out waiting for direct Pod {slot_name} access"
                    );
                    front_door_hosts::prove_access_fast(
                        ops.ctx,
                        placement,
                        env_id,
                        remaining,
                        &RecordedHostKeys(&ops.ctx.pool),
                        Some(bound_rx),
                    )
                    .await?;
                    if ops.env.isolation_tier == "confidential" {
                        super::super::confidential_slots::release_after_ready(
                            &ops.ctx.pool,
                            env_id,
                        )
                        .await;
                    }
                    Ok::<_, anyhow::Error>(Incarnation {
                        name: slot_name.to_owned(),
                        uid: pod_uid,
                    })
                }),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "setup recovery exceeded the replacement runtime deadline for {}",
                input.environment_id
            )
        })?
    })
    .await
}

async fn settle_and_err<T>(
    ops: &WorkerSetupOps<'_>,
    input: &Inputs,
    old_owner: &SetupLeaseRecord,
    error: anyhow::Error,
) -> anyhow::Result<T> {
    match ops.settle_failed_recovery(input, old_owner, error).await {
        Err(settled) => Err(settled),
        Ok(()) => anyhow::bail!("setup recovery settled without an error"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::kubernetes::KubernetesDriver;
    use crate::runtime::kubernetes::rendering::KubernetesRenderConfig;
    use crate::sandbox::direct_pool::direct_claim_name;
    use crate::worker::setup::{SETUP_EXEC_QUIESCENCE, wait_for_no_workspace_pod};
    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Request, Response, StatusCode},
    };
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    #[derive(Clone)]
    struct RecordedRequest {
        method: String,
        path: String,
        body: String,
    }

    fn mock_pod_json(name: &str, uid: &str, env_id: &str) -> serde_json::Value {
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "namespace": "dev-sandboxes",
                "uid": uid,
                "labels": {
                    "codewire.sh/environment-id": env_id,
                    "codewire.sh/direct-warm-pool": "cw-pool-1000m-2048mi-10gi-1a80ccf6",
                    "codewire.sh/type": "workspace"
                }
            },
            "status": {
                "phase": "Running",
                "podIP": "10.92.4.11"
            }
        })
    }

    fn kubernetes_driver_with_live_pod(
        live_pod: Arc<Mutex<Option<(String, String)>>>,
        env_id: &'static str,
    ) -> (Arc<dyn RuntimeDriver>, Arc<Mutex<Vec<RecordedRequest>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        let service = Router::new().fallback(move |request: Request<Body>| {
            let live_pod = Arc::clone(&live_pod);
            let recorded = Arc::clone(&recorded);
            async move {
                let method = request.method().as_str().to_owned();
                let path = request.uri().path().to_owned();
                let bytes = to_bytes(request.into_body(), 1024 * 64)
                    .await
                    .unwrap_or_default();
                let body = String::from_utf8_lossy(&bytes).into_owned();
                recorded.lock().unwrap().push(RecordedRequest {
                    method: method.clone(),
                    path: path.clone(),
                    body: body.clone(),
                });

                let (status, payload) = match (method.as_str(), path.as_str()) {
                    ("GET", "/api/v1/namespaces/dev-sandboxes/pods") => {
                        let items = live_pod
                            .lock()
                            .unwrap()
                            .as_ref()
                            .map(|(name, uid)| vec![mock_pod_json(name, uid, env_id)])
                            .unwrap_or_default();
                        (
                            StatusCode::OK,
                            json!({ "apiVersion": "v1", "kind": "PodList", "items": items }),
                        )
                    }
                    ("GET", path) if path.starts_with("/api/v1/namespaces/dev-sandboxes/pods/") => {
                        let requested = path.rsplit('/').next().unwrap_or_default();
                        let guard = live_pod.lock().unwrap();
                        if let Some((name, uid)) = guard.as_ref().filter(|(n, _)| n == requested) {
                            (StatusCode::OK, mock_pod_json(name, uid, env_id))
                        } else {
                            (
                                StatusCode::NOT_FOUND,
                                json!({ "kind": "Status", "status": "Failure", "code": 404 }),
                            )
                        }
                    }
                    ("DELETE", path)
                        if path.starts_with("/api/v1/namespaces/dev-sandboxes/pods/") =>
                    {
                        let requested = path.rsplit('/').next().unwrap_or_default();
                        let expected_uid = serde_json::from_str::<serde_json::Value>(&body)
                            .ok()
                            .and_then(|v| {
                                v.pointer("/preconditions/uid")
                                    .and_then(serde_json::Value::as_str)
                                    .map(str::to_owned)
                            });
                        let mut guard = live_pod.lock().unwrap();
                        match guard.as_ref() {
                            Some((name, uid)) if name == requested => {
                                if expected_uid.as_deref() == Some(uid.as_str()) {
                                    let deleted = mock_pod_json(name, uid, env_id);
                                    *guard = None;
                                    (StatusCode::OK, deleted)
                                } else {
                                    (
                                        StatusCode::CONFLICT,
                                        json!({ "kind": "Status", "status": "Failure", "code": 409 }),
                                    )
                                }
                            }
                            _ => (
                                StatusCode::NOT_FOUND,
                                json!({ "kind": "Status", "status": "Failure", "code": 404 }),
                            ),
                        }
                    }
                    _ => (
                        StatusCode::NOT_FOUND,
                        json!({ "kind": "Status", "status": "Failure", "code": 404 }),
                    ),
                };

                Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(payload.to_string()))
                    .unwrap()
            }
        });
        let client = kube::Client::new(service, "dev-sandboxes");
        let driver = KubernetesDriver::shared(client, KubernetesRenderConfig::default());
        (driver, requests)
    }

    #[tokio::test(start_paused = true)]
    async fn direct_setup_suspend_deletes_pod_by_uid_without_sandbox_claim_calls() {
        const ENV_ID: &str = "91ddac31-dfbb-4e0b-a08e-cb9482c9ae34";
        const SLOT: &str = "cw-dpool-1000m-2048mi-10gi-1a80ccf6-f35bbde5";
        let live_pod = Arc::new(Mutex::new(Some((
            SLOT.to_owned(),
            "uid-direct-cold-1".to_owned(),
        ))));
        let (driver, requests) = kubernetes_driver_with_live_pod(Arc::clone(&live_pod), ENV_ID);
        let placement = Placement::new("dev-sandboxes");
        let claim = direct_claim_name(ENV_ID);

        let began = tokio::time::Instant::now();
        suspend_runtime(
            driver.as_ref(),
            &placement,
            &claim,
            ENV_ID,
            SLOT,
            "uid-direct-cold-1",
        )
        .await
        .expect("direct suspend must delete the live direct Pod without SandboxClaim lookups");

        wait_for_no_workspace_pod(
            driver.as_ref(),
            &placement,
            ENV_ID,
            SLOT,
            "uid-direct-cold-1",
        )
        .await
        .expect("Pod must be observed absent immediately after direct delete");
        assert_eq!(began.elapsed(), SETUP_EXEC_QUIESCENCE);
        assert!(live_pod.lock().unwrap().is_none());

        let log = requests.lock().unwrap();
        assert!(
            log.iter().all(|req| {
                !req.path.contains("sandboxclaim") && !req.path.contains("agents.x-k8s.io")
            }),
            "direct suspend must never touch SandboxClaim/Sandbox CRs: {:?}",
            log.iter().map(|r| (&r.method, &r.path)).collect::<Vec<_>>()
        );
        let deletes: Vec<_> = log.iter().filter(|r| r.method == "DELETE").collect();
        assert_eq!(deletes.len(), 1);
        assert_eq!(
            deletes[0].path,
            format!("/api/v1/namespaces/dev-sandboxes/pods/{SLOT}")
        );
        assert!(
            deletes[0].body.contains("uid-direct-cold-1"),
            "DELETE must fence on observed UID: {}",
            deletes[0].body
        );
    }

    #[tokio::test(start_paused = true)]
    async fn direct_setup_suspend_reaps_failed_replacement_pod_with_newer_uid() {
        const ENV_ID: &str = "838f679c-9922-444b-a33f-a0176ad9c6fe";
        const SLOT: &str = "cw-dpool-1000m-2048mi-10gi-1a80ccf6-72403beb";
        let live_pod = Arc::new(Mutex::new(Some((
            SLOT.to_owned(),
            "uid-replacement-2".to_owned(),
        ))));
        let (driver, requests) = kubernetes_driver_with_live_pod(Arc::clone(&live_pod), ENV_ID);
        let placement = Placement::new("dev-sandboxes");

        suspend_runtime(
            driver.as_ref(),
            &placement,
            &direct_claim_name(ENV_ID),
            ENV_ID,
            SLOT,
            "uid-original-1",
        )
        .await
        .expect("reaping after a failed replacement must delete the replacement Pod too");

        assert!(live_pod.lock().unwrap().is_none());
        let deletes: Vec<_> = requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.method == "DELETE")
            .cloned()
            .collect();
        assert_eq!(deletes.len(), 1);
        assert!(deletes[0].body.contains("uid-replacement-2"));
    }

    #[tokio::test]
    async fn legacy_claim_suspend_still_uses_sandbox_claim_scale_down() {
        const ENV_ID: &str = "11111111-1111-4111-8111-111111111111";
        let live_pod = Arc::new(Mutex::new(Some((
            "sandbox-11111111".to_owned(),
            "uid-legacy-1".to_owned(),
        ))));
        let (driver, requests) = kubernetes_driver_with_live_pod(Arc::clone(&live_pod), ENV_ID);
        let placement = Placement::new("dev-sandboxes");

        let err = suspend_runtime(
            driver.as_ref(),
            &placement,
            "sandbox-11111111-1111-4111-8111-111111111111",
            ENV_ID,
            "sandbox-11111111",
            "uid-legacy-1",
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("set replicas"), "{err:#}");
        let log = requests.lock().unwrap();
        assert!(
            log.iter().any(|r| r.path.contains("sandboxclaims")),
            "legacy claim must still scale down via SandboxClaim"
        );
        assert!(log.iter().all(|r| r.method != "DELETE"));
    }
}
