//! The early bind (design §10, amended), driven by the Claim watch (#6790).
//!
//! A freshly created Claim names no Sandbox until the controller adopts one,
//! so a first chain read fails and the old loop slept a fast poll (100 ms).
//! Watching the Claim from its creation revision wakes on the adoption itself.

use std::sync::Arc;

use tokio::sync::watch;

use super::checks::credential_scope;
use super::wake::{EARLY_BIND_FAST_POLL, EARLY_BIND_FAST_WINDOW, EARLY_BIND_POLL, early_bind_poll};
use super::{BindRefused, EarlyBind, bind_workspace_runtime_read_with_notify, claim_of};
use crate::runtime::{BoundPodHint, RuntimeDriver};
use crate::worker::activity_authority::ActivityAuthority;
use crate::worker::create::SandboxWorkerCfg;
use crate::worker::env_data::{BackendRow, EnvironmentRow, load_backend_row, load_environment};
use crate::worker::environment_auth::WorkspaceCredentialScope;
use crate::workspace_binding::BindingNotifications;

/// Optional fast-path wiring for [`bind_before_ready`].
#[derive(Default)]
pub(crate) struct FastBindContext {
    /// `resourceVersion` from the freshly created `SandboxClaim`, used to
    /// watch adoption immediately from the `POST` revision.
    pub initial_claim_rv: Option<String>,
    /// In-process wakeup hub notified immediately after `write_binding` commits.
    pub binding_notifications: Option<Arc<BindingNotifications>>,
    /// Where the bound Pod's name, UID and address go, for the access probe.
    pub bound_pod_tx: Option<watch::Sender<Option<BoundPodHint>>>,
    /// Already-loaded environment and backend rows for this create attempt,
    /// avoiding redundant Postgres reads on each post-adoption convergence
    /// poll; `write_binding` still locks and re-reads the live row in Postgres.
    pub seed_env: Option<EnvironmentRow>,
    pub seed_backend: Option<BackendRow>,
}

/// Design §10 (amended): while the caller waits for the gateway or for Claim
/// Ready, record an identity-free Pod's binding as soon as the exact chain is
/// bind-ready ([`RuntimeObservation::bind_ready`](crate::runtime::RuntimeObservation::bind_ready)), so its daemon listens and the
/// gateway connects while DinD's Docker daemon is still starting. It records
/// through the enforced [`bind_workspace_runtime`](super::bind_workspace_runtime), with every §5 check and
/// the locked re-check of the captured values.
///
/// Returns the recorded binding with the inputs it checked when this call
/// recorded it, or `None` when the Pod was already bound or is a legacy Pod,
/// which keeps the post-ready order unchanged. A refusal that can clear (labels not yet
/// converged, a replaced Pod, an unreadable chain) is retried; any other
/// refusal fails exactly as the post-ready bind does. The caller drops this
/// future once its own wait ends.
///
/// #6790: a freshly created Claim's adoption is watched from its creation
/// revision, a committed binding wakes this process's parked `BindWorkspace`
/// at once, and the bound Pod's address goes to the access probe.
#[cfg(test)]
#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %authority.environment_id()))]
pub(crate) async fn bind_before_ready(
    runtime: &dyn RuntimeDriver,
    cfg: Option<&SandboxWorkerCfg>,
    authority: &ActivityAuthority,
    states: &[&str],
) -> anyhow::Result<Option<EarlyBind>> {
    bind_before_ready_with(runtime, cfg, authority, states, FastBindContext::default()).await
}

#[tracing::instrument(level = "debug", skip_all, fields(environment_id = %authority.environment_id()))]
pub(crate) async fn bind_before_ready_with(
    runtime: &dyn RuntimeDriver,
    cfg: Option<&SandboxWorkerCfg>,
    authority: &ActivityAuthority,
    states: &[&str],
    mut fast: FastBindContext,
) -> anyhow::Result<Option<EarlyBind>> {
    let pool = authority.pool();
    let started = tokio::time::Instant::now();
    let mut pending_claim_rv = fast.initial_claim_rv.take();
    let mut cached_env = fast.seed_env.take();
    let mut cached_backend = fast.seed_backend.take();
    let mut known_runtime_name: Option<String> = None;
    loop {
        let mut observed = None;
        let env = match cached_env.as_ref() {
            Some(env) => env.clone(),
            None => {
                let loaded = load_environment(pool, authority.environment_id()).await?;
                cached_env = Some(loaded.clone());
                loaded
            }
        };
        let backend = match cached_backend.as_ref() {
            Some(backend) if !backend.namespace.is_empty() && !backend.claim_uid.is_empty() => {
                Some(backend.clone())
            }
            _ => {
                let loaded = load_backend_row(pool, authority.environment_id())
                    .await
                    .ok()
                    .filter(|backend| {
                        !backend.namespace.is_empty() && !backend.claim_uid.is_empty()
                    });
                if loaded.is_some() {
                    cached_backend = loaded.clone();
                }
                loaded
            }
        };

        if let Some(backend) = backend {
            let claim = claim_of(&env, &backend, authority.operation_generation());
            // For a freshly created Claim, watch from its POST resourceVersion
            // for up to EARLY_BIND_FAST_WINDOW (2 s) so adoption wakes the
            // millisecond status.sandbox.name lands instead of timing out early
            // and falling into a 100 ms sleep (#6790).
            let read = if let Some(rv) = pending_claim_rv.take() {
                match runtime
                    .observe_after_adoption(&claim, Some(&rv), EARLY_BIND_FAST_WINDOW)
                    .await
                {
                    Ok(Some(observation)) => Ok(observation),
                    _ => runtime.observe(&claim).await,
                }
            } else if let Some(runtime_name) = known_runtime_name.as_deref() {
                runtime.observe_known(&claim, runtime_name).await
            } else {
                runtime.observe(&claim).await
            };
            if let Ok(observation) = &read
                && let Some(name) = observation
                    .runtime
                    .name
                    .as_deref()
                    .filter(|n| !n.is_empty())
            {
                known_runtime_name = Some(name.to_owned());
            }

            if let Ok(observation) = &read
                && observation.bind_ready
            {
                if credential_scope(&observation.member) != Some(WorkspaceCredentialScope::Pod) {
                    return Ok(None);
                }
                match bind_workspace_runtime_read_with_notify(
                    runtime,
                    cfg,
                    &env,
                    &backend,
                    authority,
                    states,
                    &observation.chain,
                    Some(observation),
                    fast.binding_notifications.as_deref(),
                )
                .await
                {
                    Ok(None) => return Ok(None),
                    Ok(Some(recorded)) => {
                        let observation = read.expect("the bind-ready read succeeded");
                        if let Some(tx) = &fast.bound_pod_tx
                            && !observation.member.ip.is_empty()
                        {
                            // The receiver is the access probe; once it has
                            // finished nobody needs the hint.
                            let _ = tx.send(Some(BoundPodHint {
                                pod_name: observation.chain.member().name.clone(),
                                pod_uid: observation.chain.member().uid.clone(),
                                pod_ip: observation.member.ip.clone(),
                            }));
                        }
                        if observation.pre_attested_pvc.is_some()
                            && let Some(sandbox_name) = observation.runtime.name.as_deref()
                        {
                            runtime.consume_pre_attested_member(
                                &claim.placement,
                                &observation.pool,
                                sandbox_name,
                            );
                        }
                        return Ok(Some(EarlyBind {
                            recorded,
                            environment: env,
                            backend,
                            pod_ip: observation.member.ip,
                            chain: observation.chain,
                        }));
                    }
                    Err(error)
                        if matches!(
                            error.downcast_ref::<BindRefused>(),
                            Some(
                                BindRefused::NotConverged
                                    | BindRefused::PodChanged
                                    | BindRefused::ChainUnverified
                            )
                        ) => {}
                    Err(error) => return Err(error),
                }
            }
            observed = read.ok().map(|observation| (claim.placement, observation));
        }

        let waited = started.elapsed();
        match observed {
            Some((placement, observation)) if waited >= EARLY_BIND_FAST_WINDOW => {
                runtime
                    .wait_member_change(
                        &placement,
                        &observation,
                        EARLY_BIND_FAST_POLL,
                        EARLY_BIND_POLL,
                    )
                    .await;
            }
            Some((placement, observation)) => {
                // After adoption sets `status.sandbox.name`, the Sandbox
                // controller patches Pod labels and Sandbox status within tens
                // of milliseconds while SandboxClaim Ready=True lands later.
                // Race the Claim watch against a short Pod revision check
                // during the initial 500 ms window (using only existing GET
                // Pod + WATCH Claim RBAC) so warm binds catch convergence at
                // once instead of sleeping on Claim Ready.
                if waited < std::time::Duration::from_millis(500) {
                    let window = std::time::Duration::from_millis(25);
                    tokio::select! {
                        () = runtime.wait_claim_change(&placement, &observation, window) => {}
                        () = runtime.wait_member_change(
                            &placement,
                            &observation,
                            std::time::Duration::from_millis(10),
                            window,
                        ) => {}
                    }
                } else {
                    runtime
                        .wait_claim_change(&placement, &observation, EARLY_BIND_FAST_POLL)
                        .await;
                }
            }
            None => {
                let sleep = if waited < std::time::Duration::from_millis(500) {
                    std::time::Duration::from_millis(20)
                } else {
                    early_bind_poll(waited)
                };
                tokio::time::sleep(sleep).await;
            }
        }
    }
}
