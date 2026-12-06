//! Zero-delay leader/follower batch coalescing for per-user rate limits.
//!
//! Under a high-concurrency burst for one user (e.g., 100 simultaneous sandbox
//! creates), individual `INSERT INTO rate_limit ... ON CONFLICT (key) DO UPDATE`
//! statements serialize on the single Postgres row lock and WAL flush. This
//! coalescer runs the first arrival immediately (`delta = 1`, zero added
//! latency when uncontended) and batches any concurrent arrivals for the same
//! `(pool, limit, user_id)` while that statement is in flight into one atomic
//! `count + N` increment, assigning each waiter its exact unique count.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use chrono::{DateTime, Utc};
use sqlx::{PgConnection, PgPool};
use tokio::sync::oneshot;

use super::{Decision, Limit, counted};

/// Upper bound on a single coalesced SQL increment so `i32` conversion never
/// overflows and one huge burst cannot starve fairness indefinitely.
const MAX_BATCH_SIZE: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BatchKey {
    /// Identity of the `PgPool`'s shared `PgConnectOptions` allocation so
    /// distinct test pools never coalesce across separate databases while
    /// clones of the same pool always coalesce together.
    pool_id: usize,
    limit_name: &'static str,
    user_id: String,
}

type WaiterTx = oneshot::Sender<Result<Decision, String>>;

struct KeyQueue {
    in_flight: bool,
    pending: Vec<WaiterTx>,
}

type BatcherMap = Mutex<HashMap<BatchKey, Arc<Mutex<KeyQueue>>>>;

fn batchers() -> &'static BatcherMap {
    static BATCHERS: OnceLock<BatcherMap> = OnceLock::new();
    BATCHERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pool_identity(pool: &PgPool) -> usize {
    Arc::as_ptr(&pool.connect_options()) as usize
}

#[derive(sqlx::FromRow)]
struct BatchConsumeRow {
    count: i32,
    last_request: i64,
    max_requests: i32,
    now_ms: i64,
}

/// Atomically resolves `max_in_force`, reads `clock_timestamp()`, and increments
/// `rate_limit.count` by `delta` (`>= 1`) in one Postgres round trip.
async fn consume_n_for_user(
    connection: &mut PgConnection,
    limit: &Limit,
    user_id: &str,
    delta: i32,
) -> Result<(BatchConsumeRow, i64), sqlx::Error> {
    let key = limit.key(user_id);
    let override_user = limit.per_user.then_some(user_id);
    let window_ms = limit.window_secs.saturating_mul(1_000);
    let row: BatchConsumeRow = sqlx::query_as(
        r#"WITH params AS MATERIALIZED (
               SELECT COALESCE(
                          (SELECT max_requests FROM rate_limit_overrides
                            WHERE user_id = $2 AND name = $3),
                          (SELECT max_requests FROM rate_limit_settings
                            WHERE name = $3),
                          $4
                      ) AS max_requests,
                      (FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000))::bigint AS now_ms
           ),
           upserted AS (
               INSERT INTO rate_limit (id, key, count, last_request)
               SELECT $1, $5, $6, params.now_ms
                 FROM params
               ON CONFLICT (key) DO UPDATE SET
                   count = CASE WHEN rate_limit.last_request < (SELECT now_ms - $7 FROM params)
                                THEN $6
                                ELSE rate_limit.count + $6 END,
                   last_request = CASE WHEN rate_limit.last_request < (SELECT now_ms - $7 FROM params)
                                       THEN (SELECT now_ms FROM params)
                                       ELSE rate_limit.last_request END
               RETURNING count, last_request
           )
           SELECT upserted.count, upserted.last_request, params.max_requests, params.now_ms
             FROM upserted
             CROSS JOIN params"#,
    )
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(override_user)
    .bind(limit.name)
    .bind(limit.default_max)
    .bind(&key)
    .bind(delta)
    .bind(window_ms)
    .fetch_one(connection)
    .await?;
    Ok((row, window_ms))
}

fn decision_from_row(row: &BatchConsumeRow, window_ms: i64, count: i32) -> Decision {
    let now = DateTime::<Utc>::from_timestamp_millis(row.now_ms).unwrap_or_else(Utc::now);
    let resets_at =
        DateTime::<Utc>::from_timestamp_millis(row.last_request.saturating_add(window_ms))
            .unwrap_or(now);
    Decision {
        allowed: count <= row.max_requests,
        count,
        max: row.max_requests,
        resets_at,
    }
}

/// Counts one request by `user_id` against `limit` in a single database round
/// trip on `connection`.
pub(super) async fn take_one_for_user(
    connection: &mut PgConnection,
    limit: &Limit,
    user_id: &str,
) -> Result<Decision, sqlx::Error> {
    let result = consume_n_for_user(connection, limit, user_id, 1)
        .await
        .map(|(row, window_ms)| decision_from_row(&row, window_ms, row.count));
    counted(limit, result)
}

/// Ensures that if the leader task is dropped/cancelled mid-flight while
/// followers are queued, a detached task finishes draining the queue and
/// clears `in_flight` so followers never hang.
struct LeaderGuard {
    pool: PgPool,
    limit: Limit,
    key: BatchKey,
    queue: Arc<Mutex<KeyQueue>>,
    armed: bool,
}

impl LeaderGuard {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let has_waiters = {
            let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            guard.pending.retain(|tx| !tx.is_closed());
            if guard.pending.is_empty() {
                guard.in_flight = false;
                false
            } else {
                true
            }
        };
        if !has_waiters {
            remove_if_idle(&self.key, &self.queue);
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let pool = self.pool.clone();
            let limit = self.limit;
            let key = self.key.clone();
            let queue = Arc::clone(&self.queue);
            handle.spawn(async move {
                drain_pending_batches(pool, limit, key, queue).await;
            });
        } else {
            let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            guard.in_flight = false;
            guard.pending.clear();
            drop(guard);
            remove_if_idle(&self.key, &self.queue);
        }
    }
}

fn remove_if_idle(key: &BatchKey, queue: &Arc<Mutex<KeyQueue>>) {
    let mut map = batchers().lock().unwrap_or_else(PoisonError::into_inner);
    let should_remove = map.get(key).is_some_and(|entry| {
        if !Arc::ptr_eq(entry, queue) {
            return false;
        }
        let guard = entry.lock().unwrap_or_else(PoisonError::into_inner);
        !guard.in_flight && guard.pending.is_empty()
    });
    if should_remove {
        map.remove(key);
    }
}

fn take_next_batch(key: &BatchKey, queue: &Arc<Mutex<KeyQueue>>) -> Option<Vec<WaiterTx>> {
    let mut guard = queue.lock().unwrap_or_else(PoisonError::into_inner);
    guard.pending.retain(|tx| !tx.is_closed());
    if guard.pending.is_empty() {
        guard.in_flight = false;
        drop(guard);
        remove_if_idle(key, queue);
        return None;
    }
    let take = guard.pending.len().min(MAX_BATCH_SIZE);
    Some(guard.pending.drain(..take).collect())
}

async fn execute_follower_batch(
    pool: &PgPool,
    limit: &Limit,
    user_id: &str,
    waiters: Vec<WaiterTx>,
) {
    let Ok(delta) = i32::try_from(waiters.len()) else {
        for tx in waiters {
            // Receiver may have been dropped on client disconnect.
            let _ = tx.send(Err("rate limit batch overflow".to_owned()));
        }
        return;
    };
    let result = async {
        let mut conn = pool.acquire().await?;
        consume_n_for_user(&mut conn, limit, user_id, delta).await
    }
    .await;

    match result {
        Ok((row, window_ms)) => {
            let start_count = row.count.saturating_sub(delta.saturating_sub(1));
            for (index, tx) in waiters.into_iter().enumerate() {
                let offset = i32::try_from(index).unwrap_or(i32::MAX);
                let my_count = start_count.saturating_add(offset);
                let decision = decision_from_row(&row, window_ms, my_count);
                // Receiver may have been dropped on client disconnect.
                let _ = tx.send(Ok(decision));
            }
        }
        Err(error) => {
            let message = error.to_string();
            for tx in waiters {
                // Receiver may have been dropped on client disconnect.
                let _ = tx.send(Err(message.clone()));
            }
        }
    }
}

async fn drain_pending_batches(
    pool: PgPool,
    limit: Limit,
    key: BatchKey,
    queue: Arc<Mutex<KeyQueue>>,
) {
    let guard = LeaderGuard {
        pool: pool.clone(),
        limit,
        key: key.clone(),
        queue: Arc::clone(&queue),
        armed: true,
    };
    while let Some(waiters) = take_next_batch(&key, &queue) {
        execute_follower_batch(&pool, &limit, &key.user_id, waiters).await;
    }
    guard.disarm();
}

/// Counts one request by `user_id` against `limit`, coalescing concurrent
/// in-process bursts for the same `(pool, limit, user_id)` into a single atomic
/// Postgres increment without adding delay to uncontended requests.
pub async fn take_for_user_batched(
    pool: &PgPool,
    limit: &Limit,
    user_id: &str,
) -> Result<Decision, sqlx::Error> {
    let key = BatchKey {
        pool_id: pool_identity(pool),
        limit_name: limit.name,
        user_id: user_id.to_owned(),
    };

    let (queue, follower_rx) = {
        let mut map = batchers().lock().unwrap_or_else(PoisonError::into_inner);
        let queue = Arc::clone(map.entry(key.clone()).or_insert_with(|| {
            Arc::new(Mutex::new(KeyQueue {
                in_flight: false,
                pending: Vec::new(),
            }))
        }));
        let follower_rx = {
            let mut q = queue.lock().unwrap_or_else(PoisonError::into_inner);
            if q.in_flight {
                let (tx, rx) = oneshot::channel();
                q.pending.push(tx);
                Some(rx)
            } else {
                q.in_flight = true;
                None
            }
        };
        (queue, follower_rx)
    };

    if let Some(rx) = follower_rx {
        let outcome = match rx.await {
            Ok(Ok(decision)) => Ok(decision),
            Ok(Err(message)) => Err(sqlx::Error::Protocol(message)),
            Err(_) => Err(sqlx::Error::Protocol(
                "rate limit batch leader dropped".to_owned(),
            )),
        };
        return counted(limit, outcome);
    }

    let guard = LeaderGuard {
        pool: pool.clone(),
        limit: *limit,
        key: key.clone(),
        queue: Arc::clone(&queue),
        armed: true,
    };

    let leader_result = match pool.acquire().await {
        Ok(mut conn) => take_one_for_user(&mut conn, limit, user_id).await,
        Err(error) => counted(limit, Err(error)),
    };

    // Drain any followers that queued while the leader's query ran, offloading
    // to a background task so the leader returns immediately without waiting
    // on the follow-up batch.
    let next_batch = take_next_batch(&key, &queue);
    guard.disarm();
    if let Some(first_batch) = next_batch {
        let pool = pool.clone();
        let limit = *limit;
        tokio::spawn(async move {
            let drain_guard = LeaderGuard {
                pool: pool.clone(),
                limit,
                key: key.clone(),
                queue: Arc::clone(&queue),
                armed: true,
            };
            execute_follower_batch(&pool, &limit, &key.user_id, first_batch).await;
            while let Some(waiters) = take_next_batch(&key, &queue) {
                execute_follower_batch(&pool, &limit, &key.user_id, waiters).await;
            }
            drain_guard.disarm();
        });
    }

    leader_result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn batched_rate_limit_fails_closed_for_concurrent_callers_on_closed_pool() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://postgres:postgres@127.0.0.1:1/unused")
            .unwrap();
        pool.close().await;
        let limit = super::super::SANDBOX_CREATE;
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let pool = pool.clone();
            let barrier = Arc::clone(&barrier);
            tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                take_for_user_batched(&pool, &limit, "closed-pool-user").await
            }));
        }
        for task in tasks {
            assert!(
                task.await.unwrap().is_err(),
                "closed pool must fail closed for every caller in the batch"
            );
        }
    }
}
