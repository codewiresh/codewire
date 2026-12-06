//! A systemd workspace's Pod comes up only while every check holds
//! (docs/dev/SYSTEMD-WORKSPACE.md, "Where it is checked"). The worker refuses
//! to render one that fails them. This stops a systemd workspace whose
//! bring-up is under way when a check fails, with `systemd_refused` as its
//! stop reason: a create or start the worker refused, or a Pod orchestration
//! did not ask for, which liveness marks `starting` when it first sees it. A
//! running systemd workspace is left running until its next bring-up.

use super::WorkerContext;
use crate::lifecycle::{PgLifecycleStore, Service, StopReason};
pub use crate::sandbox::systemd_workspace::refused_environment_ids;

pub(super) async fn stop_refused_systemd_workspaces(ctx: &WorkerContext) {
    let ids = match refused_environment_ids(&ctx.pool, crate::sandbox::runtime_images::configured())
        .await
    {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(error = %e, "reconciler: query refused systemd workspaces");
            return;
        }
    };
    let svc = Service::<PgLifecycleStore>::for_pool(ctx.pool.clone());
    for id in ids {
        tracing::info!(
            environment_id = id,
            "reconciler: stopping a systemd workspace its bring-up checks refused"
        );
        if let Err(e) = svc.request_stop(&id, StopReason::SystemdRefused).await {
            tracing::error!(environment_id = id, error = %e, "reconciler: set desired_state=stopped for a refused systemd workspace");
            continue;
        }
        if let Err(e) =
            super::loops::enqueue_environment_reconcile(ctx, &id, false, "systemd refused").await
        {
            tracing::error!(environment_id = id, error = %e, "reconciler: failed to enqueue reconcile for a refused systemd workspace");
        }
    }
}
