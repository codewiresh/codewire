//! Async batched writer for `sandbox_audit_events` (#8613).
//!
//! Decouples best-effort lifecycle audit writes (`Created`, `Deleted`, etc.)
//! from synchronous create/delete commit latency by buffering events in a
//! bounded queue and flushing up to 128 events every 50 ms in a single
//! `UNNEST` Postgres statement. On graceful shutdown, [`AuditBatchWriter::shutdown`]
//! closes the queue and awaits the flusher task so buffered events are never
//! dropped.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use super::store::{AuditError, Event, actor_columns_for_batch, event_count_i64, record};

/// Default flush window (50 ms, within the 50-100 ms target in #8613).
pub const DEFAULT_FLUSH_WINDOW: Duration = Duration::from_millis(50);
/// Default maximum events flushed in a single `UNNEST` statement.
pub const DEFAULT_MAX_BATCH_SIZE: usize = 128;
/// Bounded queue capacity; callers fall back to direct writes if full.
pub const DEFAULT_QUEUE_CAPACITY: usize = 4_096;

/// Handle to a background task that batches `sandbox_audit_events` inserts.
pub struct AuditBatchWriter {
    tx: Mutex<Option<mpsc::Sender<Event>>>,
    handle: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl AuditBatchWriter {
    /// Starts a background flusher task with default window (50 ms), batch size
    /// (128), and queue capacity (4,096).
    pub fn start(pool: PgPool) -> Arc<Self> {
        Self::start_with_options(
            pool,
            DEFAULT_FLUSH_WINDOW,
            DEFAULT_MAX_BATCH_SIZE,
            DEFAULT_QUEUE_CAPACITY,
        )
    }

    /// Starts a background flusher task with explicit tuning parameters.
    pub fn start_with_options(
        pool: PgPool,
        flush_window: Duration,
        max_batch_size: usize,
        queue_capacity: usize,
    ) -> Arc<Self> {
        let max_batch = max_batch_size.max(1);
        let cap = queue_capacity.max(1);
        let (tx, rx) = mpsc::channel(cap);
        let handle = tokio::spawn(run_flusher(pool, rx, flush_window, max_batch));
        Arc::new(Self {
            tx: Mutex::new(Some(tx)),
            handle: tokio::sync::Mutex::new(Some(handle)),
        })
    }

    /// Non-blockingly enqueues `event` for batched flush. Returns `Err(Box<Event>)`
    /// if the queue is full or shutting down so the caller can fall back
    /// synchronously without dropping the event.
    pub fn try_enqueue(&self, event: Event) -> Result<(), Box<Event>> {
        let guard = self.tx.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(tx) = guard.as_ref() else {
            return Err(Box::new(event));
        };
        tx.try_send(event).map_err(|err| match err {
            mpsc::error::TrySendError::Full(e) | mpsc::error::TrySendError::Closed(e) => {
                Box::new(e)
            }
        })
    }

    /// Closes the queue and waits for all buffered events to flush to Postgres.
    pub async fn shutdown(&self) {
        {
            let mut guard = self.tx.lock().unwrap_or_else(PoisonError::into_inner);
            let _ = guard.take();
        }
        let handle = self.handle.lock().await.take();
        if let Some(handle) = handle
            && let Err(error) = handle.await
        {
            tracing::warn!(%error, "audit log: batch flusher task join failed during shutdown");
        }
    }
}

static GLOBAL_BATCH_WRITER: OnceLock<Arc<AuditBatchWriter>> = OnceLock::new();

/// Installs the process-wide [`AuditBatchWriter`] started by `main`.
pub fn install_global_batch_writer(writer: Arc<AuditBatchWriter>) {
    if GLOBAL_BATCH_WRITER.set(writer).is_err() {
        tracing::warn!("audit log: global batch writer already installed");
    }
}

/// Returns the installed process-wide [`AuditBatchWriter`], if any.
pub fn global_batch_writer() -> Option<&'static Arc<AuditBatchWriter>> {
    GLOBAL_BATCH_WRITER.get()
}

/// Enqueues `event` onto the process-wide [`AuditBatchWriter`] when installed
/// and below capacity, falling back to a direct Postgres write on `pool`
/// otherwise so no event is ever dropped and unit/DB tests without a
/// background flusher remain immediately consistent.
pub async fn enqueue_or_record(pool: &PgPool, event: Event) -> Result<(), AuditError> {
    let event = if let Some(writer) = global_batch_writer() {
        match writer.try_enqueue(event) {
            Ok(()) => return Ok(()),
            Err(rejected) => *rejected,
        }
    } else {
        event
    };
    let mut conn = pool.acquire().await?;
    record(&mut conn, &event).await
}

async fn run_flusher(
    pool: PgPool,
    mut rx: mpsc::Receiver<Event>,
    flush_window: Duration,
    max_batch_size: usize,
) {
    let mut batch = Vec::with_capacity(max_batch_size);
    while let Some(first) = rx.recv().await {
        batch.clear();
        batch.push(first);
        let deadline = tokio::time::Instant::now() + flush_window;
        while batch.len() < max_batch_size {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Some(event)) => batch.push(event),
                Ok(None) | Err(_) => break,
            }
        }
        if let Err(error) = flush_batch(&pool, &batch).await {
            tracing::warn!(
                %error,
                batch_len = batch.len(),
                "audit log: batched flush failed"
            );
        }
    }
}

/// Flushes a slice of events in minimal Postgres round-trips: all non-folding
/// events go in a single `UNNEST` multi-row `INSERT INTO sandbox_audit_events`
/// plus deduplicated `pg_notify('audit_changes', ...)`.
pub(crate) async fn flush_batch(pool: &PgPool, events: &[Event]) -> Result<(), AuditError> {
    if events.is_empty() {
        return Ok(());
    }
    let mut org_ids = Vec::with_capacity(events.len());
    let mut env_ids = Vec::with_capacity(events.len());
    let mut kinds = Vec::with_capacity(events.len());
    let mut actions = Vec::with_capacity(events.len());
    let mut subjects = Vec::with_capacity(events.len());
    let mut firsts = Vec::with_capacity(events.len());
    let mut lasts = Vec::with_capacity(events.len());
    let mut counts = Vec::with_capacity(events.len());
    let mut actor_types = Vec::with_capacity(events.len());
    let mut actor_ids = Vec::with_capacity(events.len());
    let mut actor_labels = Vec::with_capacity(events.len());
    let mut actor_roles = Vec::with_capacity(events.len());
    let mut client_ips = Vec::with_capacity(events.len());
    let mut details = Vec::with_capacity(events.len());
    let mut notify_targets = BTreeSet::new();
    let mut folding_indices = Vec::new();

    for (idx, event) in events.iter().enumerate() {
        let actor_key = super::store::actor_key_for_batch(event);
        let columns = event.what.columns(&actor_key)?;
        if columns.folds {
            folding_indices.push(idx);
            continue;
        }
        let actor = actor_columns_for_batch(&event.actor);
        org_ids.push(event.org_id.clone());
        env_ids.push(event.environment_id.clone());
        kinds.push(columns.kind.as_str().to_owned());
        actions.push(columns.action);
        subjects.push(columns.subject);
        firsts.push(event.first);
        lasts.push(event.last);
        counts.push(event_count_i64(event));
        actor_types.push(actor.0.to_owned());
        actor_ids.push(actor.1.map(str::to_owned));
        actor_labels.push(actor.2.map(str::to_owned));
        actor_roles.push(actor.3.map(str::to_owned));
        client_ips.push(event.client_ip.map(|ip| ip.to_string()));
        details.push(columns.detail);
        notify_targets.insert(format!("{}:{}", event.org_id, event.environment_id));
    }

    let mut conn = pool.acquire().await?;
    if !org_ids.is_empty() {
        let notify_list: Vec<String> = notify_targets.into_iter().collect();
        sqlx::query(
            "WITH ins AS ( \
               INSERT INTO sandbox_audit_events (org_id, environment_id, kind, action, subject, \
               first_at, last_at, count, actor_type, actor_id, actor_label, actor_role, client_ip, \
               detail) \
               SELECT u.org_id, u.environment_id, u.kind, u.action, u.subject, \
                      u.first_at, u.last_at, u.count, u.actor_type, u.actor_id, \
                      u.actor_label, u.actor_role, u.client_ip::inet, u.detail \
                 FROM UNNEST( \
                      $1::text[], $2::text[], $3::text[], $4::text[], $5::text[], \
                      $6::timestamptz[], $7::timestamptz[], $8::bigint[], $9::text[], \
                      $10::text[], $11::text[], $12::text[], $13::text[], $14::jsonb[] \
                 ) AS u(org_id, environment_id, kind, action, subject, \
                        first_at, last_at, count, actor_type, actor_id, \
                        actor_label, actor_role, client_ip, detail) \
               RETURNING 1 \
             ) \
             SELECT pg_notify('audit_changes', target) \
               FROM UNNEST($15::text[]) AS target \
              WHERE EXISTS (SELECT 1 FROM ins)",
        )
        .bind(&org_ids)
        .bind(&env_ids)
        .bind(&kinds)
        .bind(&actions)
        .bind(&subjects)
        .bind(&firsts)
        .bind(&lasts)
        .bind(&counts)
        .bind(&actor_types)
        .bind(&actor_ids)
        .bind(&actor_labels)
        .bind(&actor_roles)
        .bind(&client_ips)
        .bind(&details)
        .bind(&notify_list)
        .execute(&mut *conn)
        .await?;
    }

    for idx in folding_indices {
        record(&mut conn, &events[idx]).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::{Actor, Lifecycle, What};

    fn sample_event(env_id: &str) -> Event {
        Event::once(
            "org-batch-1",
            env_id,
            Actor::Platform,
            time::OffsetDateTime::now_utc(),
            What::Lifecycle(Lifecycle::Created {
                preset: None,
                from_snapshot: None,
                forked_from_environment: None,
            }),
        )
    }

    #[tokio::test]
    async fn batch_writer_rejects_after_shutdown_without_panicking() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
            .unwrap();
        pool.close().await;

        let writer = AuditBatchWriter::start_with_options(pool, Duration::from_millis(10), 16, 4);
        assert!(writer.try_enqueue(sample_event("env-1")).is_ok());
        writer.shutdown().await;
        assert!(
            writer.try_enqueue(sample_event("env-2")).is_err(),
            "post-shutdown enqueue must return Err(event) so callers fall back synchronously"
        );
    }

    #[tokio::test]
    async fn batch_writer_returns_event_when_bounded_queue_is_full() {
        let (tx, _rx) = mpsc::channel::<Event>(1);
        let writer = AuditBatchWriter {
            tx: Mutex::new(Some(tx)),
            handle: tokio::sync::Mutex::new(None),
        };
        assert!(writer.try_enqueue(sample_event("env-a")).is_ok());
        let overflow = writer.try_enqueue(sample_event("env-b"));
        assert!(
            overflow.is_err(),
            "full queue must return Err(event) for synchronous fallback instead of dropping"
        );
        assert_eq!(overflow.unwrap_err().environment_id, "env-b");
    }
}
