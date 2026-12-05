//! The warm-member bridge (Program #2238 C6, #2434).
//!
//! A claim relabels its adopted warm-pool member with the environment ID, and
//! Cilium drops the gateway's traffic until the relabelled Pod has a new
//! security identity, which took 5–20 s on Dev. Once the warm binding is
//! committed, two bridge policies select the member by the Sandbox UID its
//! binding recorded (`agents.x-k8s.io/sandbox-uid`, stamped by the fork at the
//! Pod's birth) and admit exactly what the environment's own policies admit.
//!
//! The bridge is applied only here, only for a binding this activity just
//! recorded on the warm path, and only inside the generation fence while that
//! binding is the environment's live one, so an unbound member is never
//! selected and a cold create never gets one. Stop, destroy and a cold
//! re-claim remove it with the gateway stack.

use super::{ActivityAuthority, EnvironmentRow, WorkerContext, await_external_mutation};
use crate::runtime::{Placement, RenderingIntent, RuntimeDriver};
use crate::start_metrics::StartPath;
use crate::worker::activity_authority::{AuthorityLost, is_authority_lost};
use crate::worker::workspace_binding::{PreBindAccess, RecordedBind, live_binding_sandbox};

/// The namespace and Sandbox UID to bridge: present only when `recorded` is a
/// warm bind and the environment's live binding, read inside the fence, names
/// that same Sandbox. A cold bind, no live binding, or a live binding of
/// another Sandbox bridges nothing.
pub(super) fn warm_bridge_target(
    recorded: &RecordedBind,
    live: Option<(String, String)>,
) -> Option<(String, String)> {
    if recorded.path != StartPath::Warm || recorded.sandbox_uid.is_empty() {
        return None;
    }
    live.filter(|(namespace, sandbox_uid)| {
        !namespace.is_empty() && *sandbox_uid == recorded.sandbox_uid
    })
}

/// Apply the bridge for `recorded`, a binding this activity just recorded.
///
/// The bridge only shortens the wait for the relabelled member's identity,
/// so a Kubernetes or database failure is logged and the environment's own
/// policies keep admitting the gateway once Cilium converges. Losing
/// authority still fails the caller.
pub(super) async fn bridge_warm_member(
    ctx: &WorkerContext,
    env: &EnvironmentRow,
    authority: &ActivityAuthority,
    states: &[&str],
    recorded: &RecordedBind,
) -> anyhow::Result<()> {
    if recorded.path != StartPath::Warm {
        return Ok(());
    }
    let Some(runtime) = ctx.runtime.as_deref() else {
        return Ok(());
    };
    let intent = match super::load_environment_rendering_intent(
        ctx,
        env,
        authority.operation_generation(),
    )
    .await
    {
        Ok(intent) => intent,
        Err(error) if is_authority_lost(&error) => return Err(error),
        Err(error) => {
            tracing::warn!(
                env = %env.id,
                error = %format!("{error:#}"),
                "warm member bridge: not applied; the environment policies admit the gateway once the relabel converges"
            );
            return Ok(());
        }
    };
    bridge_warm_member_with_intent(runtime, &env.id, &intent, authority, states, recorded).await
}

/// [`bridge_warm_member`] using an already-loaded [`RenderingIntent`].
pub(super) async fn bridge_warm_member_with_intent(
    runtime: &dyn RuntimeDriver,
    env_id: &str,
    intent: &RenderingIntent,
    authority: &ActivityAuthority,
    states: &[&str],
    recorded: &RecordedBind,
) -> anyhow::Result<()> {
    if recorded.path != StartPath::Warm {
        return Ok(());
    }
    let result = async {
        anyhow::ensure!(env_id == authority.environment_id(), AuthorityLost);
        let mut guard = authority.begin_external_mutation(states).await?;
        let bridged = await_external_mutation(async {
            let live = live_binding_sandbox(&mut **guard.transaction(), env_id).await?;
            let Some((namespace, sandbox_uid)) = warm_bridge_target(recorded, live) else {
                return Ok(false);
            };
            runtime
                .bridge_adopted_member(&Placement::new(&namespace), intent, &sandbox_uid)
                .await?;
            Ok(true)
        })
        .await?;
        guard.commit().await?;
        Ok(bridged)
    }
    .await;
    match result {
        Ok(true) => Ok(()),
        Ok(false) => {
            tracing::warn!(env = %env_id, "warm member bridge: the recorded warm binding is not live; nothing bridged");
            Ok(())
        }
        Err(error) if is_authority_lost(&error) => Err(error),
        Err(error) => {
            tracing::warn!(
                env = %env_id,
                error = %format!("{error:#}"),
                "warm member bridge: not applied; the environment policies admit the gateway once the relabel converges"
            );
            Ok(())
        }
    }
}

/// Wiring returned by [`start_access_and_warm_bridge`].
#[derive(Default)]
pub(super) struct WarmAccessAndBridge {
    pub pre_bind_access: Option<PreBindAccess>,
    pub post_bind_tx: Option<tokio::sync::oneshot::Sender<RecordedBind>>,
    pub task: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

/// Wires `ensure_access` and the post-bind warm-member bridge for
/// `run_environment_create`.
pub(super) async fn start_create_access_and_bridge(
    ctx: &WorkerContext,
    authority: &ActivityAuthority,
    intent: &RenderingIntent,
    placement: &Placement,
    states: &'static [&'static str],
    claim_path: StartPath,
    fresh_claim: bool,
) -> anyhow::Result<WarmAccessAndBridge> {
    let access_runtime = ctx.runtime.clone();
    let access_authority = authority.clone();
    let access_intent = intent.clone();
    let access_placement = placement.clone();
    let bridge_runtime = ctx.runtime.clone();
    let bridge_env_id = authority.environment_id().to_owned();
    let bridge_authority = authority.clone();
    let bridge_intent = intent.clone();
    start_access_and_warm_bridge(
        claim_path,
        async move {
            let Some(runtime_arc) = access_runtime else {
                return Ok(());
            };
            let ensure = async {
                if fresh_claim {
                    runtime_arc
                        .ensure_access_for_create(&access_placement, &access_intent)
                        .await
                } else {
                    runtime_arc
                        .ensure_access(&access_placement, &access_intent)
                        .await
                }
            };
            super::run_template_mutation(&access_authority, &access_intent, states, ensure).await
        },
        move |recorded| async move {
            if let Some(runtime_arc) = bridge_runtime {
                bridge_warm_member_with_intent(
                    runtime_arc.as_ref(),
                    &bridge_env_id,
                    &bridge_intent,
                    &bridge_authority,
                    states,
                    &recorded,
                )
                .await?;
            }
            Ok(())
        },
    )
    .await
}

/// Prepares the environment access stack (including the direct-UDP LoadBalancer
/// Service) and, for warm claims, overlaps it with `SandboxClaim` adoption
/// while returning a [`PreBindAccess`] barrier that `early_bind` awaits
/// strictly before `write_binding` commits and wakes `BindWorkspace` (#6836,
/// #6790). Once `ensure_access` succeeds and `early_bind` commits, the same
/// background task applies the post-bind warm-member bridge in parallel with
/// `prove_access_fast`. Cold claims stay synchronous.
pub(super) async fn start_access_and_warm_bridge<AccessFut, BridgeFn, BridgeFut>(
    claim_path: StartPath,
    ensure_access: AccessFut,
    run_bridge: BridgeFn,
) -> anyhow::Result<WarmAccessAndBridge>
where
    AccessFut: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    BridgeFn: FnOnce(RecordedBind) -> BridgeFut + Send + 'static,
    BridgeFut: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
{
    if claim_path != StartPath::Warm {
        ensure_access.await?;
        return Ok(WarmAccessAndBridge::default());
    }
    let (ready_tx, ready_rx) = tokio::sync::watch::channel(None);
    let error_slot = std::sync::Arc::new(std::sync::Mutex::new(None));
    let task_error_slot = std::sync::Arc::clone(&error_slot);
    let (post_bind_tx, post_bind_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        if let Err(error) = ensure_access.await {
            let authority_lost = is_authority_lost(&error);
            let message = format!("{error:#}");
            *task_error_slot
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error);
            ready_tx.send_replace(Some(Err(message.clone())));
            return Err(if authority_lost {
                AuthorityLost.into()
            } else {
                anyhow::anyhow!("{message}")
            });
        }
        ready_tx.send_replace(Some(Ok(())));
        if let Ok(recorded) = post_bind_rx.await {
            run_bridge(recorded).await?;
        }
        Ok(())
    });
    Ok(WarmAccessAndBridge {
        pre_bind_access: Some(PreBindAccess::new(ready_rx, error_slot)),
        post_bind_tx: Some(post_bind_tx),
        task: Some(handle),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    const NAMESPACE: &str = "dev-sandboxes";
    const SANDBOX: &str = "0b6f4a52-5d1e-4c2a-9a4e-3f1d2c7b8e90";
    const OTHER_SANDBOX: &str = "7c3e9d10-2b4a-4f6e-8d1c-5a9b0e2f4c61";

    fn recorded(path: StartPath, sandbox_uid: &str) -> RecordedBind {
        RecordedBind {
            elapsed: Duration::from_millis(80),
            path,
            sandbox_uid: sandbox_uid.into(),
        }
    }

    fn live(namespace: &str, sandbox_uid: &str) -> Option<(String, String)> {
        Some((namespace.into(), sandbox_uid.into()))
    }

    /// No bridge without a recorded warm binding that is still the live one.
    #[test]
    fn only_a_live_recorded_warm_binding_is_bridged() {
        assert_eq!(
            warm_bridge_target(
                &recorded(StartPath::Warm, SANDBOX),
                live(NAMESPACE, SANDBOX)
            ),
            live(NAMESPACE, SANDBOX)
        );
        // A cold create, or a restart of a Sandbox some binding already
        // recorded, never bridges, even with a matching live binding.
        assert_eq!(
            warm_bridge_target(
                &recorded(StartPath::Cold, SANDBOX),
                live(NAMESPACE, SANDBOX)
            ),
            None
        );
        // No committed binding (not yet written, rolled back or released).
        assert_eq!(
            warm_bridge_target(&recorded(StartPath::Warm, SANDBOX), None),
            None
        );
        // The live binding names another Sandbox: a replacement bound since.
        assert_eq!(
            warm_bridge_target(
                &recorded(StartPath::Warm, SANDBOX),
                live(NAMESPACE, OTHER_SANDBOX)
            ),
            None
        );
        // Nothing recorded, or no namespace to bridge in.
        assert_eq!(
            warm_bridge_target(&recorded(StartPath::Warm, ""), live(NAMESPACE, "")),
            None
        );
        assert_eq!(
            warm_bridge_target(&recorded(StartPath::Warm, SANDBOX), live("", SANDBOX)),
            None
        );
    }

    #[tokio::test]
    async fn warm_claim_overlaps_ensure_access_with_adoption_but_gates_bind_commit() {
        let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
        let access_events = std::sync::Arc::clone(&events);
        let bridge_events = std::sync::Arc::clone(&events);
        let (allow_access_tx, allow_access_rx) = tokio::sync::oneshot::channel::<()>();

        let mut wired = start_access_and_warm_bridge(
            StartPath::Warm,
            async move {
                allow_access_rx.await.expect("test unblocks ensure_access");
                access_events.lock().unwrap().push("ensure_access");
                Ok(())
            },
            move |_recorded| async move {
                bridge_events.lock().unwrap().push("bridge_warm_member");
                Ok(())
            },
        )
        .await
        .expect("warm access task spawned");

        // Adoption observation runs while `ensure_access` is still in flight.
        events.lock().unwrap().push("adoption_observed");
        let mut pre_bind = wired
            .pre_bind_access
            .take()
            .expect("warm claim provides pre-bind access barrier");
        let wait_task = tokio::spawn(async move { pre_bind.wait_ready().await });
        tokio::task::yield_now().await;
        assert!(
            !wait_task.is_finished(),
            "write_binding must wait until ensure_access finishes"
        );

        allow_access_tx.send(()).expect("unblock ensure_access");
        wait_task
            .await
            .expect("wait task joined")
            .expect("ensure_access succeeded");
        events.lock().unwrap().push("write_binding");

        wired
            .post_bind_tx
            .take()
            .expect("warm claim returns post-bind channel")
            .send(recorded(StartPath::Warm, SANDBOX))
            .expect("bridge receiver alive");
        wired
            .task
            .take()
            .expect("warm claim spawns task")
            .await
            .expect("task joined")
            .expect("bridge succeeded");

        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "adoption_observed",
                "ensure_access",
                "write_binding",
                "bridge_warm_member"
            ]
        );
    }

    #[tokio::test]
    async fn warm_claim_access_failure_refuses_pre_bind_and_skips_bridge() {
        let bridge_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&bridge_ran);
        let mut wired = start_access_and_warm_bridge(
            StartPath::Warm,
            async { anyhow::bail!("direct UDP LB allocation failed") },
            move |_recorded| async move {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
        )
        .await
        .expect("warm task spawned");

        let err = wired
            .pre_bind_access
            .as_mut()
            .expect("pre-bind barrier")
            .wait_ready()
            .await
            .expect_err("ensure_access failure propagates through pre-bind barrier");
        assert!(err.to_string().contains("direct UDP LB allocation failed"));
        drop(wired.post_bind_tx);
        let _ = wired.task.expect("task").await;
        assert!(!bridge_ran.load(std::sync::atomic::Ordering::SeqCst));
    }

    #[tokio::test]
    async fn cold_claim_ensures_access_without_spawning_warm_bridge() {
        let access_ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&access_ran);
        let wired = start_access_and_warm_bridge(
            StartPath::Cold,
            async move {
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            },
            |_recorded| async { Ok(()) },
        )
        .await
        .expect("cold ensure_access succeeded");
        assert!(access_ran.load(std::sync::atomic::Ordering::SeqCst));
        assert!(wired.pre_bind_access.is_none());
        assert!(wired.post_bind_tx.is_none());
        assert!(wired.task.is_none());
    }

    #[tokio::test]
    async fn warm_claim_access_authority_loss_is_preserved_across_pre_bind_barrier() {
        let wired = start_access_and_warm_bridge(
            StartPath::Warm,
            async { Err(AuthorityLost.into()) },
            |_recorded| async { Ok(()) },
        )
        .await
        .expect("warm task spawned");

        let mut watcher = wired
            .pre_bind_access
            .as_ref()
            .expect("pre-bind barrier")
            .clone_handle();
        let err = watcher.wait_failure().await;
        assert!(
            is_authority_lost(&err),
            "AuthorityLost must survive watch: {err:#}"
        );

        drop(wired.post_bind_tx);
        let task_err = wired
            .task
            .expect("task")
            .await
            .expect("task joined")
            .expect_err("task propagates error");
        assert!(
            is_authority_lost(&task_err),
            "AuthorityLost must survive task join: {task_err:#}"
        );
    }
}
