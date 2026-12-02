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

/// Barrier ensuring the environment's access stack (including its direct-UDP
/// LoadBalancer Service) exists in Kubernetes before `write_binding` commits
/// and wakes `BindWorkspace` (#6836), while allowing `ensure_access` to overlap
/// with warm-pool `SandboxClaim` adoption (#6790).
pub(crate) struct PreBindAccess {
    ready_rx: watch::Receiver<Option<Result<(), String>>>,
    error_slot: Arc<std::sync::Mutex<Option<anyhow::Error>>>,
}

impl PreBindAccess {
    pub(crate) fn new(
        ready_rx: watch::Receiver<Option<Result<(), String>>>,
        error_slot: Arc<std::sync::Mutex<Option<anyhow::Error>>>,
    ) -> Self {
        Self {
            ready_rx,
            error_slot,
        }
    }

    pub(crate) fn clone_handle(&self) -> Self {
        Self {
            ready_rx: self.ready_rx.clone(),
            error_slot: Arc::clone(&self.error_slot),
        }
    }

    fn take_error(&self, fallback: &str) -> anyhow::Error {
        self.error_slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .unwrap_or_else(|| anyhow::anyhow!("{fallback}"))
    }

    /// Waits until `ensure_access` completes, propagating its original error.
    pub(crate) async fn wait_ready(&mut self) -> anyhow::Result<()> {
        let outcome = self
            .ready_rx
            .wait_for(Option::is_some)
            .await
            .map_err(|_| anyhow::anyhow!("concurrent access-stack task ended unexpectedly"))?
            .clone();
        match outcome {
            Some(Ok(())) => Ok(()),
            Some(Err(message)) => Err(self.take_error(&message)),
            None => unreachable!("wait_for(Option::is_some) returned None"),
        }
    }

    /// Resolves only if `ensure_access` fails; stays pending once it succeeds.
    pub(crate) async fn wait_failure(&mut self) -> anyhow::Error {
        let outcome = match self.ready_rx.wait_for(Option::is_some).await {
            Ok(outcome) => outcome.clone(),
            Err(_) => return anyhow::anyhow!("concurrent access-stack task ended unexpectedly"),
        };
        match outcome {
            Some(Ok(())) => std::future::pending().await,
            Some(Err(message)) => self.take_error(&message),
            None => unreachable!("wait_for(Option::is_some) returned None"),
        }
    }
}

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
    /// Barrier waited on strictly before `write_binding` commits and wakes
    /// `BindWorkspace`, so `ensure_access` overlaps with adoption without
    /// racing `direct_udp_endpoints` (#6836, #6790).
    pub pre_bind_access: Option<PreBindAccess>,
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

/// Adaptive poll intervals right after adoption while `SandboxReconciler`
/// patches Pod labels and bumps `Sandbox.status.observedGeneration`. Tight
/// early steps catch convergence without a 10–25 ms blind sleep or throwaway
/// watch stream per retry, while backing off cleanly if a Pod is still booting.
const POST_ADOPTION_FAST_POLLS: [std::time::Duration; 6] = [
    std::time::Duration::from_millis(2),
    std::time::Duration::from_millis(3),
    std::time::Duration::from_millis(5),
    std::time::Duration::from_millis(8),
    std::time::Duration::from_millis(10),
    std::time::Duration::from_millis(15),
];

/// Fast-path post-commit notifications delivered right after `write_binding`
/// commits so the access probe and parked `BindWorkspace` wake in order.
pub(super) struct BindNotify<'a> {
    pub binding_notifications: Option<&'a BindingNotifications>,
    pub bound_pod_tx: Option<&'a watch::Sender<Option<BoundPodHint>>>,
    pub bound_pod: Option<BoundPodHint>,
}

impl BindNotify<'_> {
    /// Publish the bound Pod IP hint before waking `BindWorkspace` so the
    /// access probe already holds the direct address if the host key lands
    /// milliseconds later.
    pub(super) fn deliver(self, pod_uid: &str) {
        if let (Some(tx), Some(hint)) = (self.bound_pod_tx, self.bound_pod) {
            // The receiver is the access probe; once it ends nobody needs it.
            let _ = tx.send(Some(hint));
        }
        if let Some(notifications) = self.binding_notifications {
            notifications.notify(pod_uid);
        }
    }
}

/// Resolves `BackendFacts` for `record_workspace_binding_with_notify`.
///
/// When the caller already read the §5.1 chain for a fresh create (`has_read`
/// and `env.never_ran`), skip the redundant pre-check Postgres SELECT because
/// `write_binding` still locks and re-verifies `sandbox_environment_backend FOR
/// UPDATE` before committing. Callers without a pre-read chain verify the row
/// up front before touching the runtime.
pub(super) async fn resolve_backend_facts(
    pool: &sqlx::PgPool,
    env: &EnvironmentRow,
    backend: &BackendRow,
    has_read: bool,
) -> anyhow::Result<super::BackendFacts> {
    if has_read
        && env.never_ran
        && !backend.namespace.is_empty()
        && !backend.claim_name.is_empty()
        && !backend.claim_uid.is_empty()
    {
        return Ok(super::BackendFacts {
            namespace: backend.namespace.clone(),
            claim_name: backend.claim_name.clone(),
            claim_uid: backend.claim_uid.clone(),
            workspace_pvc_uid: backend.workspace_pvc_uid.clone(),
        });
    }
    let facts = super::load_backend_facts(pool, &env.id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("workspace binding backend is incomplete"))?;
    anyhow::ensure!(
        facts.namespace == backend.namespace
            && facts.claim_name == backend.claim_name
            && facts.claim_uid == backend.claim_uid,
        "workspace binding backend association changed"
    );
    Ok(facts)
}

/// Computes `since_accepted` inside `tx` and inserts the `workspace_bind`
/// completed log row atomically with `write_binding`.
pub(super) async fn record_bind_log_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    env: &EnvironmentRow,
    path: crate::start_metrics::StartPath,
    started: std::time::Instant,
) -> anyhow::Result<Option<(crate::start_metrics::StartPath, std::time::Duration)>> {
    use crate::worker::env_log::emit_environment_log_in_transaction;
    use crate::worker::start_timing::{create_milestone_path, since_accepted, with_since_accepted};

    let milestone = match create_milestone_path(&env.state, path) {
        Some(path) => since_accepted(&mut **tx, &env.id)
            .await
            .map(|since| (path, since)),
        None => None,
    };
    let metadata = Some(serde_json::json!({
        "duration_ms": i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
    }));
    emit_environment_log_in_transaction(
        tx,
        &env.id,
        "workspace_bind",
        "completed",
        "",
        with_since_accepted(metadata, milestone.map(|(_, since)| since)),
    )
    .await?;
    Ok(milestone)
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
    let mut post_adoption_polls: usize = 0;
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
                    if let Some(access) = fast.pre_bind_access.as_mut() {
                        access.wait_ready().await?;
                    }
                    return Ok(None);
                }
                if let Some(access) = fast.pre_bind_access.as_mut() {
                    access.wait_ready().await?;
                }
                let bound_pod = (!observation.member.ip.is_empty()).then(|| BoundPodHint {
                    pod_name: observation.chain.member().name.clone(),
                    pod_uid: observation.chain.member().uid.clone(),
                    pod_ip: observation.member.ip.clone(),
                });
                let notify = BindNotify {
                    binding_notifications: fast.binding_notifications.as_deref(),
                    bound_pod_tx: fast.bound_pod_tx.as_ref(),
                    bound_pod,
                };
                match bind_workspace_runtime_read_with_notify(
                    runtime,
                    cfg,
                    &env,
                    &backend,
                    authority,
                    states,
                    &observation.chain,
                    Some(observation),
                    Some(notify),
                )
                .await
                {
                    Ok(None) => return Ok(None),
                    Ok(Some(recorded)) => {
                        let observation = read.expect("the bind-ready read succeeded");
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
                // Once adoption has named a Sandbox, `SandboxReconciler` patches
                // Pod labels and updates `Sandbox.status.observedGeneration`
                // within milliseconds. Short adaptive retries of `observe_known`
                // (1 parallel HTTP/2 RTT) catch whichever object finishes last
                // without a 10–25 ms blind sleep or a throwaway Claim watch per
                // tick.
                if known_runtime_name.is_some() && waited < std::time::Duration::from_millis(200) {
                    let delay = POST_ADOPTION_FAST_POLLS
                        [post_adoption_polls.min(POST_ADOPTION_FAST_POLLS.len() - 1)];
                    post_adoption_polls = post_adoption_polls.saturating_add(1);
                    tokio::time::sleep(delay).await;
                } else if waited < std::time::Duration::from_millis(500) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn bind_notify_publishes_pod_hint_before_waking_binding_waiter() {
        let notifications = Arc::new(BindingNotifications::default());
        let sub = notifications.subscribe("pod-uid-1");
        let (tx, rx) = watch::channel(None);
        let hint = BoundPodHint {
            pod_name: "sandbox-1".into(),
            pod_uid: "pod-uid-1".into(),
            pod_ip: "10.244.0.9".into(),
        };
        let notify = BindNotify {
            binding_notifications: Some(notifications.as_ref()),
            bound_pod_tx: Some(&tx),
            bound_pod: Some(hint.clone()),
        };
        let waiter = tokio::spawn(async move {
            sub.notified().await;
            rx.borrow().clone()
        });
        tokio::task::yield_now().await;
        notify.deliver("pod-uid-1");
        let seen = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("waiter woke promptly")
            .expect("waiter task succeeded");
        assert_eq!(seen, Some(hint));
    }
}
