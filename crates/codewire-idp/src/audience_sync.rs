//! Audience sync outbox worker and daily reconciler for Liminal CMS.
//!
//! - **Outbox worker:** claims due rows from `audience_sync_outbox` with the
//!   same `FOR UPDATE SKIP LOCKED` lease + attempt-fence pattern as
//!   [`crate::maintenance_email`], pushing `upsert` and `remove` mutations to
//!   Liminal without blocking Codewire auth or settings transactions.
//! - **Daily reconciler:** pulls unsubscribes, bounces, and complaints from
//!   Liminal (`GET .../unsubscribes?since=`), flips `users.marketing_opt_in =
//!   false` with `marketing_unsubscribed_at` preserved (suppressing redundant
//!   outbox re-enqueue), and then pushes eligible Codewire users in batches of
//!   500 so missed events or a rebuilt Liminal database self-heal.

pub mod client;
#[cfg(test)]
mod tests;

use std::sync::Arc;
use std::time::Duration;

use sqlx::{FromRow, PgPool};
use time::OffsetDateTime;

pub use client::{
    AudienceSyncConfig, AudienceSyncError, HttpLiminalSyncClient, LiminalSyncClient,
    MAX_BATCH_SIZE, SyncSubscriber, SyncUpsertResult, UnsubscribeEvent, UnsubscribePage,
    UnsubscribeReason,
};

pub const POLL_INTERVAL: Duration = Duration::from_secs(5);
pub const RECONCILE_CHECK_INTERVAL: Duration = Duration::from_secs(60);
pub const CLAIM_LEASE: Duration = Duration::from_secs(60);
pub const MAX_ATTEMPTS: i32 = 5;
pub const RETRY_DELAYS: [Duration; 4] = [
    Duration::from_secs(60),
    Duration::from_secs(300),
    Duration::from_secs(900),
    Duration::from_secs(3_600),
];
const PASS_LIMIT: i64 = 50;
const MAX_UNSUBSCRIBE_PAGES: usize = 1_000;
const RECONCILE_STATE_ID: &str = "liminal";
/// Advisory lock key for multi-replica reconciliation coordination.
const RECONCILE_ADVISORY_LOCK_KEY: i64 = 0x4357_4155_4453_594E; // "CWAUDSYN"

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboxAction {
    Upsert,
    Remove,
}

impl OutboxAction {
    fn parse(raw: &str) -> Result<Self, AudienceSyncError> {
        match raw {
            "upsert" => Ok(Self::Upsert),
            "remove" => Ok(Self::Remove),
            other => Err(AudienceSyncError::Decode(format!(
                "unknown outbox action: {other}"
            ))),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Upsert => "upsert",
            Self::Remove => "remove",
        }
    }
}

#[derive(Debug, Clone, FromRow)]
struct ClaimedOutboxRow {
    id: String,
    user_id: String,
    email: String,
    action: String,
    confirmed_at: Option<OffsetDateTime>,
    consent_version: Option<String>,
    tags: Vec<String>,
    attempts: i32,
}

#[derive(Debug, Clone, FromRow)]
struct EligibleUserRow {
    id: String,
    email: String,
    marketing_opt_in_at: OffsetDateTime,
    marketing_consent_version: String,
}

#[derive(Debug, Clone, FromRow)]
struct ReconcileStateRow {
    last_unsubscribe_sync_at: Option<OffsetDateTime>,
    last_reconcile_at: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    pub unsubscribes_pulled: usize,
    pub users_opted_out: u64,
    pub eligible_pushed: usize,
    pub upsert_result: SyncUpsertResult,
}

/// Spawns both the outbox drainer and the periodic reconciler when configured.
pub fn spawn(pool: PgPool, client: Arc<dyn LiminalSyncClient>, reconcile_interval: Duration) {
    let outbox_pool = pool.clone();
    let outbox_client = Arc::clone(&client);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = run_outbox_pass(&outbox_pool, outbox_client.as_ref()).await {
                tracing::warn!(reason = %error.safe_reason(), "audience sync outbox pass failed");
            }
        }
    });

    tokio::spawn(async move {
        let mut interval = tokio::time::interval(RECONCILE_CHECK_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            match run_reconcile_if_due(&pool, client.as_ref(), reconcile_interval).await {
                Ok(Some(report)) => {
                    tracing::info!(
                        unsubscribes_pulled = report.unsubscribes_pulled,
                        users_opted_out = report.users_opted_out,
                        eligible_pushed = report.eligible_pushed,
                        upserted = report.upsert_result.upserted,
                        skipped_unsubscribed = report.upsert_result.skipped_unsubscribed,
                        skipped_suppressed = report.upsert_result.skipped_suppressed,
                        "audience sync reconciliation completed"
                    );
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(reason = %error.safe_reason(), "audience sync reconciliation failed");
                }
            }
        }
    });
}

/// Claims and processes one bounded batch of due `audience_sync_outbox` rows.
pub async fn run_outbox_pass(
    pool: &PgPool,
    client: &dyn LiminalSyncClient,
) -> Result<usize, AudienceSyncError> {
    let lease_secs = i64::try_from(CLAIM_LEASE.as_secs()).unwrap_or(60);
    let claimed: Vec<ClaimedOutboxRow> = sqlx::query_as(
        r#"WITH due AS (
               SELECT id
                 FROM audience_sync_outbox
                WHERE (status = 'pending' AND next_attempt_at <= NOW())
                   OR (status = 'processing' AND claimed_until <= NOW())
                ORDER BY next_attempt_at ASC, created_at ASC
                LIMIT $1
                FOR UPDATE SKIP LOCKED
           )
           UPDATE audience_sync_outbox o
              SET status = 'processing',
                  attempts = o.attempts + 1,
                  claimed_until = NOW() + make_interval(secs => $2)
             FROM due
            WHERE o.id = due.id
        RETURNING o.id::text AS id, o.user_id, o.email, o.action,
                  o.confirmed_at, o.consent_version, o.tags, o.attempts"#,
    )
    .bind(PASS_LIMIT)
    .bind(lease_secs)
    .fetch_all(pool)
    .await?;

    let mut processed = 0usize;
    for row in claimed {
        let action = OutboxAction::parse(&row.action)?;
        let outcome = match action {
            OutboxAction::Upsert => {
                let subscriber = SyncSubscriber {
                    email: row.email.clone(),
                    external_id: row.user_id.clone(),
                    confirmed_at: row.confirmed_at.unwrap_or_else(OffsetDateTime::now_utc),
                    consent_version: row
                        .consent_version
                        .clone()
                        .unwrap_or_else(|| "v1".to_owned()),
                    tags: row.tags.clone(),
                };
                client.upsert_subscribers(&[subscriber]).await.map(|_| ())
            }
            OutboxAction::Remove => {
                client
                    .remove_subscribers(std::slice::from_ref(&row.email))
                    .await
            }
        };

        match outcome {
            Ok(()) => {
                sqlx::query(
                    "UPDATE audience_sync_outbox \
                        SET status = 'done', completed_at = NOW(), claimed_until = NULL, last_error = NULL \
                      WHERE id = $1::uuid AND attempts = $2",
                )
                .bind(&row.id)
                .bind(row.attempts)
                .execute(pool)
                .await?;
                processed += 1;
            }
            Err(error) => {
                let err_reason = error.safe_reason();
                if row.attempts >= MAX_ATTEMPTS {
                    sqlx::query(
                        "UPDATE audience_sync_outbox \
                            SET status = 'failed', claimed_until = NULL, last_error = $3 \
                          WHERE id = $1::uuid AND attempts = $2",
                    )
                    .bind(&row.id)
                    .bind(row.attempts)
                    .bind(&err_reason)
                    .execute(pool)
                    .await?;
                } else {
                    let delay_idx = usize::try_from(row.attempts.saturating_sub(1))
                        .unwrap_or(0)
                        .min(RETRY_DELAYS.len() - 1);
                    let delay_secs = i64::try_from(RETRY_DELAYS[delay_idx].as_secs()).unwrap_or(60);
                    sqlx::query(
                        "UPDATE audience_sync_outbox \
                            SET status = 'pending', \
                                claimed_until = NULL, \
                                next_attempt_at = NOW() + make_interval(secs => $3), \
                                last_error = $4 \
                          WHERE id = $1::uuid AND attempts = $2",
                    )
                    .bind(&row.id)
                    .bind(row.attempts)
                    .bind(delay_secs)
                    .bind(&err_reason)
                    .execute(pool)
                    .await?;
                }
                tracing::warn!(
                    outbox_id = %row.id,
                    action = action.as_str(),
                    attempts = row.attempts,
                    reason = %err_reason,
                    "audience sync outbox delivery failed"
                );
            }
        }
    }

    Ok(processed)
}

/// Runs a reconciliation pass if `reconcile_interval` has elapsed since the last
/// completed reconciliation, serialized across replicas via a Postgres advisory lock.
pub async fn run_reconcile_if_due(
    pool: &PgPool,
    client: &dyn LiminalSyncClient,
    reconcile_interval: Duration,
) -> Result<Option<ReconcileReport>, AudienceSyncError> {
    let mut conn = pool.acquire().await?;
    let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
        .bind(RECONCILE_ADVISORY_LOCK_KEY)
        .fetch_one(&mut *conn)
        .await?;
    if !acquired {
        return Ok(None);
    }

    let result = async {
        let state = load_reconcile_state(pool).await?;
        let due = match state.last_reconcile_at {
            None => true,
            Some(last) => {
                let elapsed = OffsetDateTime::now_utc() - last;
                Duration::try_from(elapsed).is_ok_and(|d| d >= reconcile_interval)
            }
        };
        if !due {
            return Ok(None);
        }
        run_reconcile_pass(pool, client).await.map(Some)
    }
    .await;

    // Best-effort advisory unlock; dropping the connection also releases it.
    let _ = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
        .bind(RECONCILE_ADVISORY_LOCK_KEY)
        .fetch_one(&mut *conn)
        .await;

    result
}

/// Executes one full reconciliation pass:
/// 1. Pull unsubscribes/bounces/complaints from Liminal and flip `marketing_opt_in = false` locally.
/// 2. Push all eligible Codewire users to Liminal in batches of 500.
/// 3. Advance `audience_sync_state` watermarks.
pub async fn run_reconcile_pass(
    pool: &PgPool,
    client: &dyn LiminalSyncClient,
) -> Result<ReconcileReport, AudienceSyncError> {
    let state = load_reconcile_state(pool).await?;
    let mut report = ReconcileReport::default();

    // 1. Reverse-sync unsubscribes and suppressions from Liminal before pushing.
    let mut cursor: Option<String> = None;
    let mut max_occurred_at: Option<OffsetDateTime> = state.last_unsubscribe_sync_at;
    for _ in 0..MAX_UNSUBSCRIBE_PAGES {
        let page = client
            .fetch_unsubscribes(state.last_unsubscribe_sync_at, cursor.as_deref())
            .await?;
        report.unsubscribes_pulled = report.unsubscribes_pulled.saturating_add(page.events.len());
        if !page.events.is_empty() {
            let mut tx = pool.begin().await?;
            // Liminal is the origin of these opt-outs, so suppress re-enqueuing
            // a redundant `remove` back to Liminal.
            sqlx::query("SELECT set_config('codewire.skip_audience_sync_outbox', 'on', true)")
                .execute(&mut *tx)
                .await?;
            for event in &page.events {
                let normalized = event.email.trim().to_ascii_lowercase();
                if normalized.is_empty() {
                    continue;
                }
                let updated = sqlx::query(
                    "UPDATE public.users \
                        SET marketing_opt_in = false, \
                            marketing_unsubscribed_at = COALESCE(marketing_unsubscribed_at, $2), \
                            updated_at = NOW() \
                      WHERE lower(btrim(email)) = $1 \
                        AND (marketing_opt_in = true OR marketing_unsubscribed_at IS NULL)",
                )
                .bind(&normalized)
                .bind(event.occurred_at)
                .execute(&mut *tx)
                .await?;
                report.users_opted_out = report
                    .users_opted_out
                    .saturating_add(updated.rows_affected());
                max_occurred_at = Some(match max_occurred_at {
                    Some(prev) if prev >= event.occurred_at => prev,
                    _ => event.occurred_at,
                });
            }
            tx.commit().await?;
        }
        match page.next_cursor.filter(|c| !c.is_empty()) {
            Some(next) if cursor.as_deref() != Some(next.as_str()) => cursor = Some(next),
            _ => break,
        }
    }

    let unsubscribe_watermark = max_occurred_at.unwrap_or_else(OffsetDateTime::now_utc);
    sqlx::query(
        "INSERT INTO public.audience_sync_state (id, last_unsubscribe_sync_at, updated_at) \
         VALUES ($1, $2, NOW()) \
         ON CONFLICT (id) DO UPDATE \
            SET last_unsubscribe_sync_at = EXCLUDED.last_unsubscribe_sync_at, \
                updated_at = NOW()",
    )
    .bind(RECONCILE_STATE_ID)
    .bind(unsubscribe_watermark)
    .execute(pool)
    .await?;

    // 2. Push all eligible Codewire users to Liminal in keyset-paginated batches of 500.
    let batch_limit = i64::try_from(MAX_BATCH_SIZE).unwrap_or(500);
    let mut after_id = String::new();
    loop {
        let rows: Vec<EligibleUserRow> = sqlx::query_as(
            r#"SELECT id,
                      lower(btrim(email)) AS email,
                      marketing_opt_in_at,
                      marketing_consent_version
                 FROM public.users
                WHERE id > $1
                  AND id <> 'deleted-user'
                  AND COALESCE(email_verified, false) = true
                  AND enabled = true
                  AND suspended_at IS NULL
                  AND marketing_opt_in = true
                  AND btrim(email) <> ''
                ORDER BY id ASC
                LIMIT $2"#,
        )
        .bind(&after_id)
        .bind(batch_limit)
        .fetch_all(pool)
        .await?;

        if rows.is_empty() {
            break;
        }
        if let Some(last) = rows.last() {
            after_id = last.id.clone();
        }
        let batch: Vec<SyncSubscriber> = rows
            .into_iter()
            .map(|row| SyncSubscriber {
                email: row.email,
                external_id: row.id,
                confirmed_at: row.marketing_opt_in_at,
                consent_version: row.marketing_consent_version,
                tags: Vec::new(),
            })
            .collect();
        let batch_len = batch.len();
        let res = client.upsert_subscribers(&batch).await?;
        report.eligible_pushed = report.eligible_pushed.saturating_add(batch_len);
        report.upsert_result.upserted = report.upsert_result.upserted.saturating_add(res.upserted);
        report.upsert_result.skipped_unsubscribed = report
            .upsert_result
            .skipped_unsubscribed
            .saturating_add(res.skipped_unsubscribed);
        report.upsert_result.skipped_suppressed = report
            .upsert_result
            .skipped_suppressed
            .saturating_add(res.skipped_suppressed);

        if batch_len < MAX_BATCH_SIZE {
            break;
        }
    }

    sqlx::query(
        "INSERT INTO public.audience_sync_state (id, last_reconcile_at, updated_at) \
         VALUES ($1, NOW(), NOW()) \
         ON CONFLICT (id) DO UPDATE \
            SET last_reconcile_at = NOW(), \
                updated_at = NOW()",
    )
    .bind(RECONCILE_STATE_ID)
    .execute(pool)
    .await?;

    Ok(report)
}

async fn load_reconcile_state(pool: &PgPool) -> Result<ReconcileStateRow, AudienceSyncError> {
    let row: Option<ReconcileStateRow> = sqlx::query_as(
        "SELECT last_unsubscribe_sync_at, last_reconcile_at \
           FROM public.audience_sync_state \
          WHERE id = $1",
    )
    .bind(RECONCILE_STATE_ID)
    .fetch_optional(pool)
    .await?;
    Ok(row.unwrap_or(ReconcileStateRow {
        last_unsubscribe_sync_at: None,
        last_reconcile_at: None,
    }))
}
