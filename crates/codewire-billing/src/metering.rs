//! Leader-gated billing loops: usage metering (a port of the Go worker's
//! `StartEnvironmentBilling`), credit metering (#3381) and the Stripe
//! webhook delivery check.
//!
//! These live in the billing service because they are billing-domain
//! crons, not orchestration. `BILLING_LOOPS` is the allow-list of crons
//! to run (`env-usage-metering`, `credit-metering`,
//! `stripe-delivery-check`). The billing service elects its own leader
//! under a distinct pg advisory lock, so its replicas never double-meter.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use sqlx::{Connection, PgConnection, PgPool, Row};

use crate::email::EmailClient;
use crate::stripe_client::StripeHandle;

/// "codebill" — distinct from the Go worker's 0x636F646573706163 and
/// orchestration's 0x636F646577697265 (see module docs).
const ADVISORY_LOCK_ID: i64 = 0x636F646562696C6C;

const USAGE_METERING_INTERVAL: Duration = Duration::from_secs(60);

/// Interval between billing leader primary-health heartbeats.
const LEADER_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(5);

/// Upper bound on leader connect, lock-acquire, and `NOT pg_is_in_recovery()`
/// heartbeats so an unplanned CNPG primary crash cannot hold leadership for
/// the OS TCP retransmission timeout (13-15m).
const LEADER_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct MeteringDeps {
    pub pool: PgPool,
    pub cache_index_pool: Option<PgPool>,
    pub stripe: Arc<StripeHandle>,
    pub email: Arc<EmailClient>,
    pub database_url: String,
    pub credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    /// Billing's own webhook route on its listener, for the delivery
    /// check's forged event.
    pub webhook_self_url: String,
}

pub fn start_loops(deps: Arc<MeteringDeps>, loops: &[String]) {
    if loops.is_empty() {
        return;
    }
    let dry_run = std::env::var("DRY_RUN").as_deref() == Ok("true");
    let is_leader = Arc::new(AtomicBool::new(false));
    {
        let url = deps.database_url.clone();
        let is_leader = is_leader.clone();
        tokio::spawn(async move { leader_loop(&url, is_leader).await });
    }

    for name in loops {
        match name.as_str() {
            "env-usage-metering" => {
                if dry_run {
                    tracing::info!("env billing: disabled (dry run)");
                    continue;
                }
                if std::env::var("BILLING_SESSION_LEDGER_CANONICAL").as_deref() == Ok("true") {
                    tracing::info!("env billing: disabled (session ledger canonical)");
                    continue;
                }
                let deps = deps.clone();
                let is_leader = is_leader.clone();
                tokio::spawn(async move {
                    interval_loop(USAGE_METERING_INTERVAL, is_leader, move || {
                        let deps = deps.clone();
                        async move {
                            if let Err(e) = report_environment_usage(&deps.pool).await {
                                tracing::error!(error = %e, "env billing: report failed");
                            }
                        }
                    })
                    .await;
                });
                tracing::info!(interval = ?USAGE_METERING_INTERVAL, "env billing: started");
            }
            "credit-metering" => {
                if dry_run {
                    tracing::info!("credit metering: disabled (dry run)");
                    continue;
                }
                // One task draws, settles and sends notices, on the minute's
                // tick and at once on a credit change, so two passes never
                // overlap and no notice is sent twice (#4754).
                tokio::spawn(crate::credit_changes::run(deps.clone(), is_leader.clone()));
                tracing::info!(
                    interval = ?crate::credit::CREDIT_METERING_INTERVAL,
                    channel = crate::credit_changes::CHANNEL,
                    "credit metering: started"
                );
            }
            "stripe-delivery-check" => {
                if deps.stripe.enabled().is_none() {
                    tracing::info!(
                        "Stripe webhook delivery check: disabled (Stripe not configured)"
                    );
                    continue;
                }
                let deps = deps.clone();
                let is_leader = is_leader.clone();
                tokio::spawn(async move {
                    // The first run comes soon after start, so a deploy that
                    // restarts billing daily still gets one; then daily.
                    let mut ticker = tokio::time::interval_at(
                        tokio::time::Instant::now() + crate::stripe_delivery_check::FIRST_RUN_AFTER,
                        crate::stripe_delivery_check::INTERVAL,
                    );
                    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                    loop {
                        ticker.tick().await;
                        if is_leader.load(Ordering::SeqCst) {
                            crate::stripe_delivery_check::run_once(
                                &deps.stripe,
                                &deps.pool,
                                &deps.webhook_self_url,
                            )
                            .await;
                        }
                    }
                });
                tracing::info!("Stripe webhook delivery check: started");
            }
            "cache-storage-metering" => {
                if dry_run {
                    tracing::info!("cache storage metering: disabled (dry run)");
                    continue;
                }
                let Some(cache_pool) = deps.cache_index_pool.clone() else {
                    tracing::info!(
                        "cache storage metering: disabled ({} not set)",
                        crate::cache_storage::CACHE_INDEX_DATABASE_URL_ENV
                    );
                    continue;
                };
                let deps = deps.clone();
                let is_leader = is_leader.clone();
                tokio::spawn(async move {
                    interval_loop(
                        crate::cache_storage::CACHE_STORAGE_METERING_INTERVAL,
                        is_leader,
                        move || {
                            let billing_pool = deps.pool.clone();
                            let cache_pool = cache_pool.clone();
                            async move {
                                match crate::cache_storage::sample_and_draw_cache_storage(
                                    &billing_pool,
                                    &cache_pool,
                                )
                                .await
                                {
                                    Ok(summary)
                                        if summary.organizations > 0 || summary.failed > 0 =>
                                    {
                                        tracing::info!(
                                            organizations = summary.organizations,
                                            failed = summary.failed,
                                            drawn_nano_eur = summary.drawn_nano_eur,
                                            "cache storage metering: sampled usage"
                                        );
                                    }
                                    Ok(_) => {}
                                    Err(error) => tracing::error!(
                                        error = %error,
                                        "cache storage metering: sampling failed"
                                    ),
                                }
                            }
                        },
                    )
                    .await;
                });
                tracing::info!(
                    interval = ?crate::cache_storage::CACHE_STORAGE_METERING_INTERVAL,
                    "cache storage metering: started"
                );
            }
            other => tracing::warn!(name = other, "billing: unknown loop name, ignoring"),
        }
    }
}

async fn interval_loop<F, Fut>(interval: Duration, is_leader: Arc<AtomicBool>, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut ticker = tokio::time::interval(interval);
    ticker.tick().await; // first fire after one interval, like time.NewTicker
    loop {
        ticker.tick().await;
        if !is_leader.load(Ordering::SeqCst) {
            continue;
        }
        f().await;
    }
}

/// Same advisory-lock leader pattern as the Go worker / orchestration.
async fn leader_loop(database_url: &str, is_leader: Arc<AtomicBool>) {
    loop {
        let mut conn = match tokio::time::timeout(
            LEADER_HEARTBEAT_TIMEOUT,
            PgConnection::connect(database_url),
        )
        .await
        {
            Ok(Ok(c)) => c,
            Ok(Err(e)) => {
                tracing::error!(error = %e, "billing leader: failed to acquire connection");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
            Err(_) => {
                tracing::error!(
                    timeout = ?LEADER_HEARTBEAT_TIMEOUT,
                    "billing leader: timed out acquiring connection"
                );
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        };
        let acquired: bool = match tokio::time::timeout(
            LEADER_HEARTBEAT_TIMEOUT,
            sqlx::query_scalar(
                "SELECT CASE WHEN pg_is_in_recovery() THEN FALSE ELSE pg_try_advisory_lock($1) END",
            )
            .bind(ADVISORY_LOCK_ID)
            .fetch_one(&mut conn),
        )
        .await
        {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                tracing::error!(error = %e, "billing leader: failed to acquire advisory lock");
                drop(conn);
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
            Err(_) => {
                tracing::error!(
                    timeout = ?LEADER_HEARTBEAT_TIMEOUT,
                    "billing leader: timed out acquiring advisory lock"
                );
                drop(conn);
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        if !acquired {
            drop(conn);
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        tracing::info!("billing leader: acquired leadership");
        is_leader.store(true, Ordering::SeqCst);
        hold_leadership(&mut conn).await;
        is_leader.store(false, Ordering::SeqCst);
        drop(conn);
        tracing::warn!("billing leader: connection lost, will retry");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}

async fn hold_leadership(conn: &mut PgConnection) {
    hold_leadership_with_probe(
        conn,
        LEADER_HEARTBEAT_INTERVAL,
        LEADER_HEARTBEAT_TIMEOUT,
        |conn| {
            Box::pin(async move {
                sqlx::query_scalar::<_, bool>("SELECT NOT pg_is_in_recovery()")
                    .fetch_one(&mut *conn)
                    .await
                    .map_err(|e| e.to_string())
            })
        },
    )
    .await;
}

async fn hold_leadership_with_probe<C, F>(
    conn: &mut C,
    heartbeat_interval: Duration,
    heartbeat_timeout: Duration,
    mut is_primary: F,
) where
    F: for<'a> FnMut(
        &'a mut C,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<bool, String>> + Send + 'a>,
    >,
{
    loop {
        tokio::time::sleep(heartbeat_interval).await;
        match tokio::time::timeout(heartbeat_timeout, is_primary(conn)).await {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => {
                tracing::error!(
                    "billing leader: postgres connection is in recovery (standby); relinquishing leadership"
                );
                return;
            }
            Ok(Err(error)) => {
                tracing::error!(%error, "billing leader: connection health check failed");
                return;
            }
            Err(_) => {
                tracing::error!(
                    timeout = ?heartbeat_timeout,
                    "billing leader: connection health check timed out; relinquishing leadership"
                );
                return;
            }
        }
    }
}

/// Mirrors `billing.LogBillingEvent` (warn-only).
pub async fn log_billing_event(
    pool: &PgPool,
    event_type: &str,
    org_id: &str,
    amount_cents: Option<i32>,
    currency: &str,
    stripe_item_id: &str,
    metadata: Option<serde_json::Value>,
) {
    let nil_if_empty = |s: &str| {
        if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        }
    };
    if let Err(e) = sqlx::query(
        r#"INSERT INTO billing_events (event_type, org_id, amount_cents, currency, stripe_item_id, metadata)
           VALUES ($1, $2, $3, $4, $5, $6)"#,
    )
    .bind(event_type)
    .bind(nil_if_empty(org_id))
    .bind(amount_cents)
    .bind(currency)
    .bind(nil_if_empty(stripe_item_id))
    .bind(metadata)
    .execute(pool)
    .await
    {
        tracing::warn!(r#type = event_type, error = %e, "billing: failed to log event");
    }
}

// ── Usage metering (port of ReportEnvironmentUsage) ────────────────────

pub async fn report_environment_usage(pool: &PgPool) -> anyhow::Result<()> {
    let rows = sqlx::query(
        r#"SELECT id, org_id, type, cpu_millicores, memory_mb, disk_gb, started_at, last_billing_event_at
           FROM environments
           WHERE state = 'running'
             AND (last_billing_event_at IS NULL OR last_billing_event_at < NOW() - INTERVAL '55 seconds')"#,
    )
    .fetch_all(pool)
    .await
    .map_err(|e| anyhow::anyhow!("query running environments: {e}"))?;

    let now = crate::time_util::utc_naive_now();
    let mut metered = 0;

    for row in rows {
        let id: String = row.try_get("id")?;
        let org_id: String = row.try_get("org_id")?;
        let env_type: String = row.try_get("type")?;
        let cpu: i32 = row.try_get("cpu_millicores")?;
        let mem: i32 = row.try_get("memory_mb")?;
        let disk: i32 = row.try_get("disk_gb")?;
        // timestamp WITHOUT time zone columns.
        let started_at: Option<time::PrimitiveDateTime> = row.try_get("started_at")?;
        let last_billing: Option<time::PrimitiveDateTime> = row.try_get("last_billing_event_at")?;

        let Some(ref_time) = last_billing.or(started_at) else {
            tracing::warn!(
                environment_id = id,
                "env billing: no reference time, skipping"
            );
            continue;
        };
        let elapsed_secs = (now - ref_time).whole_seconds();
        if elapsed_secs <= 0 {
            continue;
        }

        if let Err(e) = sqlx::query(
            r#"UPDATE environments
               SET last_billing_event_at = NOW(),
                   total_running_seconds = total_running_seconds + $1
               WHERE id = $2"#,
        )
        .bind(elapsed_secs as i32)
        .bind(&id)
        .execute(pool)
        .await
        {
            tracing::error!(environment_id = id, error = %e, "env billing: update tracking");
            continue;
        }

        log_billing_event(
            pool,
            "environment_usage",
            &org_id,
            None,
            "",
            "",
            Some(serde_json::json!({
                "elapsed_seconds": elapsed_secs,
                "cpu_millicores": cpu,
                "memory_mb": mem,
                "disk_gb": disk,
                "type": env_type,
            })),
        )
        .await;
        metered += 1;
    }

    if metered > 0 {
        tracing::info!(count = metered, "env billing: metered environments");
    }
    Ok(())
}

/// Mirrors `billingsessions.AggregateMonthlyUsage`.
pub(crate) async fn aggregate_monthly_usage(
    pool: &PgPool,
    org_id: &str,
    month_start: time::OffsetDateTime,
    runtime_tier: &str,
) -> anyhow::Result<(f64, f64, f64)> {
    let row: (f64, f64, f64) = sqlx::query_as(
        r#"WITH period AS (
               SELECT $1::timestamptz AS start_at,
                      ($1::timestamptz + interval '1 month') AS end_at
           ),
           bounded AS (
               -- A paused or hibernated stretch keeps its disk and uses no vCPU
               -- or memory (#5529, #6647).
               SELECT CASE WHEN s.rate_kind IN ('paused', 'hibernated') THEN 0 ELSE s.cpu_millicores END
                          AS cpu_millicores,
                      CASE WHEN s.rate_kind IN ('paused', 'hibernated') THEN 0 ELSE s.memory_mib END
                          AS memory_mib,
                      s.disk_gib,
                      GREATEST(s.started_at, p.start_at) AS bill_start,
                      LEAST(COALESCE(s.ended_at, NOW()), p.end_at) AS bill_end
               FROM sandbox_running_sessions s
               CROSS JOIN period p
               WHERE s.organization_id = $2
                 AND s.runtime_tier = $3
                 AND s.started_at < p.end_at
                 AND COALESCE(s.ended_at, NOW()) > p.start_at
           )
           SELECT
              COALESCE(SUM(EXTRACT(EPOCH FROM (bill_end - bill_start)) / 3600.0 * cpu_millicores / 1000.0), 0)::float8,
              COALESCE(SUM(EXTRACT(EPOCH FROM (bill_end - bill_start)) / 3600.0 * memory_mib / 1024.0), 0)::float8,
              COALESCE(SUM(EXTRACT(EPOCH FROM (bill_end - bill_start)) / 3600.0 * disk_gib), 0)::float8
           FROM bounded
           WHERE bill_end > bill_start"#,
    )
    .bind(month_start)
    .bind(org_id)
    .bind(runtime_tier)
    .fetch_one(pool)
    .await
    .map_err(|e| anyhow::anyhow!("aggregate sandbox session usage: {e}"))?;
    Ok(row)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::time::{Duration, Instant};

    use super::hold_leadership_with_probe;

    #[tokio::test]
    async fn billing_hold_leadership_relinquishes_on_heartbeat_timeout() {
        let mut calls = 0usize;
        let started = Instant::now();
        hold_leadership_with_probe(
            &mut calls,
            Duration::from_millis(10),
            Duration::from_millis(40),
            |calls| {
                *calls += 1;
                Box::pin(async { std::future::pending::<Result<bool, String>>().await })
            },
        )
        .await;
        assert_eq!(calls, 1);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "heartbeat timeout must bound blackholed primary socket"
        );
    }

    #[tokio::test]
    async fn billing_hold_leadership_relinquishes_when_connection_enters_recovery() {
        let mut responses = VecDeque::from([Ok(true), Ok(false)]);
        hold_leadership_with_probe(
            &mut responses,
            Duration::from_millis(5),
            Duration::from_millis(50),
            |queue| {
                let next = queue.pop_front().unwrap_or(Ok(false));
                Box::pin(async move { next })
            },
        )
        .await;
        assert!(
            responses.is_empty(),
            "loop must keep leadership on primary and exit once in recovery"
        );
    }

    #[tokio::test]
    async fn billing_hold_leadership_relinquishes_on_probe_error() {
        let mut responses = VecDeque::from([Ok(true), Err("connection reset".to_owned())]);
        hold_leadership_with_probe(
            &mut responses,
            Duration::from_millis(5),
            Duration::from_millis(50),
            |queue| {
                let next = queue.pop_front().unwrap_or(Err("eof".to_owned()));
                Box::pin(async move { next })
            },
        )
        .await;
        assert!(responses.is_empty());
    }
}
