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

use sqlx::{PgConnection, PgPool};
use time::OffsetDateTime;
use tokio::sync::oneshot;

use super::{Decision, DefaultTier, Limit, counted, from_unix_timestamp_millis};

/// Upper bound on a single coalesced SQL increment so `i32` conversion never
/// overflows and one huge burst cannot starve fairness indefinitely.
const MAX_BATCH_SIZE: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum BatchScope {
    User {
        user_id: String,
        org_id: Option<String>,
    },
    Org {
        org_id: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct BatchKey {
    /// Identity of the `PgPool`'s shared `PgConnectOptions` allocation so
    /// distinct test pools never coalesce across separate databases while
    /// clones of the same pool always coalesce together.
    pool_id: usize,
    limit_name: &'static str,
    scope: BatchScope,
}

type WaiterTx = oneshot::Sender<Result<Decision, String>>;

struct Waiter {
    tx: WaiterTx,
    /// Fallback code default for this caller's tier when neither
    /// `rate_limit_overrides` nor `rate_limit_settings` specifies a count.
    default_max: i32,
}

struct KeyQueue {
    in_flight: bool,
    pending: Vec<Waiter>,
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
    /// Configured `rate_limit_overrides` or `rate_limit_settings` count, or
    /// `None` when each caller's tier code default applies.
    configured_max: Option<i32>,
    now_ms: i64,
}

/// Atomically resolves any configured override/setting, reads
/// `clock_timestamp()`, and increments `rate_limit.count` by `delta` (`>= 1`)
/// in one Postgres round trip.
async fn consume_n(
    connection: &mut PgConnection,
    limit: &Limit,
    scope: &BatchScope,
    delta: i32,
) -> Result<(BatchConsumeRow, i64), sqlx::Error> {
    let window_ms = limit.window_secs.saturating_mul(1_000);
    let row: BatchConsumeRow = match scope {
        BatchScope::User { user_id, org_id } => {
            let key = limit.key(user_id);
            let override_user = limit.per_user.then_some(user_id.as_str());
            let override_org = org_id.as_deref().filter(|_| limit.per_org);
            sqlx::query_as(
                r#"WITH params AS MATERIALIZED (
                       SELECT COALESCE(
                                  (SELECT max_requests FROM rate_limit_overrides
                                    WHERE user_id = $2 AND name = $3),
                                  (SELECT max_requests FROM org_rate_limit_overrides
                                    WHERE org_id = $7 AND name = $3),
                                  (SELECT max_requests FROM rate_limit_settings
                                    WHERE name = $3)
                              ) AS configured_max,
                              (FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000))::bigint AS now_ms
                   ),
                   upserted AS (
                       INSERT INTO rate_limit (id, key, count, last_request)
                       SELECT $1, $4, $5, params.now_ms
                         FROM params
                       ON CONFLICT (key) DO UPDATE SET
                           count = CASE WHEN rate_limit.last_request < (SELECT now_ms - $6 FROM params)
                                        THEN $5
                                        ELSE rate_limit.count + $5 END,
                           last_request = CASE WHEN rate_limit.last_request < (SELECT now_ms - $6 FROM params)
                                               THEN (SELECT now_ms FROM params)
                                               ELSE rate_limit.last_request END
                       RETURNING count, last_request
                   )
                   SELECT upserted.count, upserted.last_request, params.configured_max, params.now_ms
                     FROM upserted
                     CROSS JOIN params"#,
            )
            .bind(uuid::Uuid::new_v4().simple().to_string())
            .bind(override_user)
            .bind(limit.name)
            .bind(&key)
            .bind(delta)
            .bind(window_ms)
            .bind(override_org)
            .fetch_one(connection)
            .await?
        }
        BatchScope::Org { org_id } => {
            let key = limit.org_key(org_id);
            let override_org = limit.per_org.then_some(org_id.as_str());
            sqlx::query_as(
                r#"WITH params AS MATERIALIZED (
                       SELECT (SELECT max_requests FROM org_rate_limit_overrides
                                WHERE org_id = $2 AND name = $3) AS configured_max,
                              (FLOOR(EXTRACT(EPOCH FROM clock_timestamp()) * 1000))::bigint AS now_ms
                   ),
                   upserted AS (
                       INSERT INTO rate_limit (id, key, count, last_request)
                       SELECT $1, $4, $5, params.now_ms
                         FROM params
                       ON CONFLICT (key) DO UPDATE SET
                           count = CASE WHEN rate_limit.last_request < (SELECT now_ms - $6 FROM params)
                                        THEN $5
                                        ELSE rate_limit.count + $5 END,
                           last_request = CASE WHEN rate_limit.last_request < (SELECT now_ms - $6 FROM params)
                                               THEN (SELECT now_ms FROM params)
                                               ELSE rate_limit.last_request END
                       RETURNING count, last_request
                   )
                   SELECT upserted.count, upserted.last_request, params.configured_max, params.now_ms
                     FROM upserted
                     CROSS JOIN params"#,
            )
            .bind(uuid::Uuid::new_v4().simple().to_string())
            .bind(override_org)
            .bind(limit.name)
            .bind(&key)
            .bind(delta)
            .bind(window_ms)
            .fetch_one(connection)
            .await?
        }
    };
    Ok((row, window_ms))
}

fn decision_from_row(
    row: &BatchConsumeRow,
    window_ms: i64,
    count: i32,
    default_max: i32,
) -> Decision {
    let max = row.configured_max.unwrap_or(default_max);
    let now = from_unix_timestamp_millis(row.now_ms).unwrap_or_else(OffsetDateTime::now_utc);
    let resets_at =
        from_unix_timestamp_millis(row.last_request.saturating_add(window_ms)).unwrap_or(now);
    Decision {
        allowed: count <= max,
        count,
        max,
        resets_at,
    }
}

/// Counts one request by `user_id` against `limit` in a single database round
/// trip on `connection`, falling back to `default_max` when no override or
/// global setting is configured.
pub(super) async fn take_one_for_user(
    connection: &mut PgConnection,
    limit: &Limit,
    user_id: &str,
    default_max: i32,
) -> Result<Decision, sqlx::Error> {
    let scope = BatchScope::User {
        user_id: user_id.to_owned(),
        org_id: None,
    };
    take_one_for_scope(connection, limit, &scope, default_max).await
}

async fn take_one_for_scope(
    connection: &mut PgConnection,
    limit: &Limit,
    scope: &BatchScope,
    default_max: i32,
) -> Result<Decision, sqlx::Error> {
    let result = consume_n(connection, limit, scope, 1)
        .await
        .map(|(row, window_ms)| decision_from_row(&row, window_ms, row.count, default_max));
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
            guard.pending.retain(|waiter| !waiter.tx.is_closed());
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

fn take_next_batch(key: &BatchKey, queue: &Arc<Mutex<KeyQueue>>) -> Option<Vec<Waiter>> {
    let mut guard = queue.lock().unwrap_or_else(PoisonError::into_inner);
    guard.pending.retain(|waiter| !waiter.tx.is_closed());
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
    scope: &BatchScope,
    waiters: Vec<Waiter>,
) {
    let Ok(delta) = i32::try_from(waiters.len()) else {
        for waiter in waiters {
            // Receiver may have been dropped on client disconnect.
            let _ = waiter.tx.send(Err("rate limit batch overflow".to_owned()));
        }
        return;
    };
    let result = async {
        let mut conn = pool.acquire().await?;
        consume_n(&mut conn, limit, scope, delta).await
    }
    .await;

    match result {
        Ok((row, window_ms)) => {
            let start_count = row.count.saturating_sub(delta.saturating_sub(1));
            for (index, waiter) in waiters.into_iter().enumerate() {
                let offset = i32::try_from(index).unwrap_or(i32::MAX);
                let my_count = start_count.saturating_add(offset);
                let decision = decision_from_row(&row, window_ms, my_count, waiter.default_max);
                // Receiver may have been dropped on client disconnect.
                let _ = waiter.tx.send(Ok(decision));
            }
        }
        Err(error) => {
            let message = error.to_string();
            for waiter in waiters {
                // Receiver may have been dropped on client disconnect.
                let _ = waiter.tx.send(Err(message.clone()));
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
        execute_follower_batch(&pool, &limit, &key.scope, waiters).await;
    }
    guard.disarm();
}

/// Counts one request by `user_id` against `limit` at [`DefaultTier::Free`],
/// coalescing concurrent in-process bursts for the same
/// `(pool, limit, user_id)` into a single atomic Postgres increment without
/// adding delay to uncontended requests.
pub async fn take_for_user_batched(
    pool: &PgPool,
    limit: &Limit,
    user_id: &str,
) -> Result<Decision, sqlx::Error> {
    take_for_user_batched_for_tier(pool, limit, user_id, DefaultTier::Free).await
}

/// Counts one request by `user_id` against `limit`, using `tier` to choose the
/// fallback code default when neither `rate_limit_overrides` nor
/// `rate_limit_settings` specifies a count (#7338). Concurrent in-process
/// bursts for the same `(pool, limit, user_id)` coalesce into a single atomic
/// Postgres increment while evaluating each waiter against its own tier default.
pub async fn take_for_user_batched_for_tier(
    pool: &PgPool,
    limit: &Limit,
    user_id: &str,
    tier: DefaultTier,
) -> Result<Decision, sqlx::Error> {
    take_for_user_batched_with_default(pool, limit, user_id, limit.default_max_for_tier(tier)).await
}

/// Counts one request by `user_id` against `limit`, using an explicit
/// `default_max` (for example, a plan-based cap from
/// `billing_plan_definitions`, #7536) when neither `rate_limit_overrides` nor
/// `rate_limit_settings` specifies a count. Concurrent in-process bursts for
/// the same `(pool, limit, user_id)` coalesce into a single atomic Postgres
/// increment while evaluating each waiter against its own `default_max`.
pub async fn take_for_user_batched_with_default(
    pool: &PgPool,
    limit: &Limit,
    user_id: &str,
    default_max: i32,
) -> Result<Decision, sqlx::Error> {
    take_for_scope_batched_with_default(
        pool,
        limit,
        BatchScope::User {
            user_id: user_id.to_owned(),
            org_id: None,
        },
        default_max,
    )
    .await
}

/// Counts one request by `user_id` within `org_id` against `limit`, resolving
/// `rate_limit_overrides` -> `org_rate_limit_overrides` -> `rate_limit_settings`
/// -> `default_max`.
pub async fn take_for_user_in_org_batched_with_default(
    pool: &PgPool,
    limit: &Limit,
    user_id: &str,
    org_id: &str,
    default_max: i32,
) -> Result<Decision, sqlx::Error> {
    take_for_scope_batched_with_default(
        pool,
        limit,
        BatchScope::User {
            user_id: user_id.to_owned(),
            org_id: Some(org_id.to_owned()),
        },
        default_max,
    )
    .await
}

/// Counts one request for organization `org_id` against `limit` under the
/// org-scoped key (`<key_prefix>:org:<org_id>`), resolving
/// `org_rate_limit_overrides` -> `default_max`.
pub async fn take_for_org_batched_with_default(
    pool: &PgPool,
    limit: &Limit,
    org_id: &str,
    default_max: i32,
) -> Result<Decision, sqlx::Error> {
    take_for_scope_batched_with_default(
        pool,
        limit,
        BatchScope::Org {
            org_id: org_id.to_owned(),
        },
        default_max,
    )
    .await
}

async fn take_for_scope_batched_with_default(
    pool: &PgPool,
    limit: &Limit,
    scope: BatchScope,
    default_max: i32,
) -> Result<Decision, sqlx::Error> {
    let key = BatchKey {
        pool_id: pool_identity(pool),
        limit_name: limit.name,
        scope,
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
                q.pending.push(Waiter { tx, default_max });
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
        Ok(mut conn) => take_one_for_scope(&mut conn, limit, &key.scope, default_max).await,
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
            execute_follower_batch(&pool, &limit, &key.scope, first_batch).await;
            while let Some(waiters) = take_next_batch(&key, &queue) {
                execute_follower_batch(&pool, &limit, &key.scope, waiters).await;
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

    #[tokio::test]
    async fn batched_paid_tier_rate_limit_fails_closed_on_closed_pool() {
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
                take_for_user_batched_for_tier(
                    &pool,
                    &limit,
                    "closed-pool-paid-user",
                    DefaultTier::Paid,
                )
                .await
            }));
        }
        for task in tasks {
            assert!(
                task.await.unwrap().is_err(),
                "closed pool must fail closed for paid tier callers too"
            );
        }
    }

    #[test]
    fn decision_from_row_honors_configured_max_over_tier_default() {
        let row_unconfigured = BatchConsumeRow {
            count: 50,
            last_request: 1_793_712_000_000,
            configured_max: None,
            now_ms: 1_793_712_005_000,
        };
        let free = decision_from_row(&row_unconfigured, 60_000, 50, 10);
        assert!(!free.allowed && free.max == 10);
        let paid = decision_from_row(&row_unconfigured, 60_000, 50, 120);
        assert!(paid.allowed && paid.max == 120);

        // An explicit per-user override or global setting overrides the paid default.
        let row_throttled = BatchConsumeRow {
            configured_max: Some(5),
            ..row_unconfigured
        };
        let throttled = decision_from_row(&row_throttled, 60_000, 6, 120);
        assert!(!throttled.allowed && throttled.max == 5);
    }
}
