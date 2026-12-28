//! `LISTEN orchestration_jobs` + `FOR UPDATE SKIP LOCKED` background worker loop.
//!
//! Wakes in ~1–3 ms on NVMe Postgres when any API handler or reconciler commits
//! an atomic outbox job, with a 2 s fallback tick so delayed retries and
//! expired leases are always reclaimed even if a `NOTIFY` is missed across a
//! reconnect.

use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::PgListener;
use tokio::sync::{Notify, Semaphore};
use tokio_util::sync::CancellationToken;

use super::executor::{DEFAULT_LEASE_TTL, execute_job};
use super::{ORCHESTRATION_JOBS_CHANNEL, store};
use crate::worker::WorkerContext;

/// Maximum concurrent `orchestration_jobs` executions per worker replica.
pub const DEFAULT_JOB_WORKER_CONCURRENCY: usize = 16;
/// Fallback poll cadence for delayed retries and expired lease reclaim.
const FALLBACK_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Reconnect delay if the Postgres `LISTEN` connection drops.
const LISTENER_RECONNECT_DELAY: Duration = Duration::from_secs(2);

/// Spawn the `orchestration_jobs` worker loop alongside the process's drain
/// token. Returns a join handle that resolves once all in-flight jobs finish
/// after `drain` is cancelled.
pub fn spawn_orchestration_job_worker(
    ctx: Arc<WorkerContext>,
    lease_owner: String,
    drain: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let wakeup = Arc::new(Notify::new());
        let listener_handle =
            spawn_notify_listener(ctx.pool.clone(), Arc::clone(&wakeup), drain.clone());
        let permits = Arc::new(Semaphore::new(DEFAULT_JOB_WORKER_CONCURRENCY));
        let mut active_tasks = tokio::task::JoinSet::new();
        let mut fallback_tick = tokio::time::interval(FALLBACK_POLL_INTERVAL);
        fallback_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        tracing::info!(
            lease_owner = %lease_owner,
            concurrency = DEFAULT_JOB_WORKER_CONCURRENCY,
            "orchestration_jobs worker started"
        );

        loop {
            if drain.is_cancelled() {
                break;
            }
            // Reap finished job tasks without blocking.
            while active_tasks.try_join_next().is_some() {}

            // Drain all immediately claimable jobs while permits are available.
            let mut claimed_any = false;
            loop {
                if drain.is_cancelled() {
                    break;
                }
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    break;
                };
                match store::claim_next_job(&ctx.pool, &lease_owner, DEFAULT_LEASE_TTL).await {
                    Ok(Some(job)) => {
                        claimed_any = true;
                        let task_ctx = Arc::clone(&ctx);
                        let task_owner = lease_owner.clone();
                        let task_drain = drain.clone();
                        let task_wakeup = Arc::clone(&wakeup);
                        active_tasks.spawn(async move {
                            Box::pin(execute_job(task_ctx, job, &task_owner, task_drain)).await;
                            drop(permit);
                            // Re-check queue immediately when a permit frees up.
                            task_wakeup.notify_one();
                        });
                    }
                    Ok(None) => {
                        drop(permit);
                        break;
                    }
                    Err(err) => {
                        drop(permit);
                        tracing::warn!(error = %err, "orchestration_jobs: claim_next_job failed");
                        break;
                    }
                }
            }

            if drain.is_cancelled() {
                break;
            }
            if claimed_any && permits.available_permits() > 0 {
                continue;
            }

            tokio::select! {
                _ = drain.cancelled() => break,
                _ = wakeup.notified() => {}
                _ = fallback_tick.tick() => {}
            }
        }

        listener_handle.abort();
        while active_tasks.join_next().await.is_some() {}
        tracing::info!(lease_owner = %lease_owner, "orchestration_jobs worker drained cleanly");
    })
}

fn spawn_notify_listener(
    pool: sqlx::PgPool,
    wakeup: Arc<Notify>,
    drain: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if drain.is_cancelled() {
                break;
            }
            let mut listener = match PgListener::connect_with(&pool).await {
                Ok(l) => l,
                Err(err) => {
                    tracing::warn!(error = %err, "orchestration_jobs: PgListener connect failed");
                    tokio::select! {
                        _ = drain.cancelled() => break,
                        _ = tokio::time::sleep(LISTENER_RECONNECT_DELAY) => continue,
                    }
                }
            };
            if let Err(err) = listener.listen(ORCHESTRATION_JOBS_CHANNEL).await {
                tracing::warn!(error = %err, "orchestration_jobs: LISTEN failed");
                tokio::select! {
                    _ = drain.cancelled() => break,
                    _ = tokio::time::sleep(LISTENER_RECONNECT_DELAY) => continue,
                }
            }
            // Wake once after (re)subscribing so jobs committed during a
            // listener reconnect are claimed immediately.
            wakeup.notify_one();

            loop {
                tokio::select! {
                    _ = drain.cancelled() => return,
                    msg = listener.recv() => match msg {
                        Ok(_) => wakeup.notify_one(),
                        Err(err) => {
                            tracing::warn!(error = %err, "orchestration_jobs: PgListener recv error; reconnecting");
                            break;
                        }
                    }
                }
            }
        }
    })
}
