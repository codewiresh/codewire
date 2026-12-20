//! Outbox worker for super-admin operational notices.
//!
//! Claims due rows from `admin_operational_notice_deliveries` using the same
//! `FOR UPDATE SKIP LOCKED` lease + retry + attempt-fence pattern as
//! [`crate::maintenance_email`], checks SES account-level suppression before
//! sending, paces sends to stay well under SES throughput limits, and rolls up
//! completion status onto `admin_operational_notices`.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use codewire_email::{Email, EmailClient, Suppression};
use sqlx::{FromRow, PgPool};

use crate::invitation_email::reason;
use crate::operational_notice::{NoticeCategory, render_operational_email};

pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const CLAIM_LEASE: Duration = Duration::from_secs(60);
pub const MAX_ATTEMPTS: i32 = 3;
pub const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(60), Duration::from_secs(300)];
/// Rate-cap each worker pass to at most 10 deliveries paced 200ms apart (~5/s
/// per replica) so operational notices stay well under SES throughput caps.
pub const PASS_LIMIT: i64 = 10;
pub const PER_SEND_PACE: Duration = Duration::from_millis(200);

#[async_trait]
pub trait OperationalNoticeMailer: Send + Sync {
    fn is_available(&self) -> bool;
    async fn suppression(&self, address: &str) -> Suppression;
    async fn send(&self, to: &str, email: &Email) -> anyhow::Result<()>;
}

pub struct EmailOperationalNoticeMailer(pub EmailClient);

#[async_trait]
impl OperationalNoticeMailer for EmailOperationalNoticeMailer {
    fn is_available(&self) -> bool {
        self.0.is_configured()
    }

    async fn suppression(&self, address: &str) -> Suppression {
        self.0.suppression(address).await
    }

    async fn send(&self, to: &str, email: &Email) -> anyhow::Result<()> {
        self.0.send(to, email).await
    }
}

#[derive(Debug, Clone, FromRow)]
struct ClaimedDelivery {
    id: String,
    notice_id: String,
    recipient_email: String,
    attempts: i32,
    category: String,
    subject: String,
    body: String,
}

#[derive(Debug, Clone, FromRow)]
struct NoticeCounts {
    active: i64,
    failed: i64,
}

#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
pub struct PassReport {
    pub sent: usize,
    pub skipped_suppressed: usize,
    pub failed_or_retried: usize,
}

pub fn spawn(pool: PgPool, mailer: Arc<dyn OperationalNoticeMailer>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = run_pass(&pool, mailer.as_ref(), PER_SEND_PACE).await {
                tracing::warn!(error = %error, "operational notice worker pass failed");
            }
        }
    });
}

pub async fn run_pass(
    pool: &PgPool,
    mailer: &dyn OperationalNoticeMailer,
    per_send_pace: Duration,
) -> anyhow::Result<PassReport> {
    if !mailer.is_available() {
        return Ok(PassReport::default());
    }
    let lease_secs = i64::try_from(CLAIM_LEASE.as_secs()).unwrap_or(60);
    let claimed: Vec<ClaimedDelivery> = sqlx::query_as(
        r#"WITH due AS (
               SELECT id
                 FROM admin_operational_notice_deliveries
                WHERE (status = 'pending' AND next_attempt_at <= NOW())
                   OR (status = 'sending' AND claimed_until <= NOW())
                ORDER BY next_attempt_at ASC
                LIMIT $1
                FOR UPDATE SKIP LOCKED
           )
           UPDATE admin_operational_notice_deliveries d
              SET status = 'sending',
                  attempts = d.attempts + 1,
                  claimed_until = NOW() + make_interval(secs => $2)
             FROM due
             JOIN admin_operational_notice_deliveries d_ref ON d_ref.id = due.id
             JOIN admin_operational_notices n ON n.id = d_ref.notice_id
            WHERE d.id = due.id
        RETURNING d.id::text AS id, d.notice_id::text AS notice_id, d.recipient_email, d.attempts,
                  n.category, n.subject, n.body"#,
    )
    .bind(PASS_LIMIT)
    .bind(lease_secs)
    .fetch_all(pool)
    .await?;

    let mut report = PassReport::default();
    let mut touched_notices = HashSet::new();

    for (idx, row) in claimed.iter().enumerate() {
        touched_notices.insert(row.notice_id.clone());
        let category = NoticeCategory::from_db(&row.category).unwrap_or(NoticeCategory::Security);

        // Check SES account-level suppression before sending so hard-bounced
        // or complained addresses never hurt hello@codewire.sh reputation.
        let suppression = mailer.suppression(&row.recipient_email).await;
        if let Some(suppression_reason) = suppression.reason() {
            sqlx::query(
                "UPDATE admin_operational_notice_deliveries \
                    SET status = 'skipped_suppressed', \
                        suppression_reason = $3, \
                        claimed_until = NULL, \
                        last_error = NULL \
                  WHERE id = $1::uuid AND attempts = $2",
            )
            .bind(&row.id)
            .bind(row.attempts)
            .bind(suppression_reason)
            .execute(pool)
            .await?;
            report.skipped_suppressed += 1;
            continue;
        }

        let email = render_operational_email(category, &row.subject, &row.body, false);
        match mailer.send(&row.recipient_email, &email).await {
            Ok(()) => {
                sqlx::query(
                    "UPDATE admin_operational_notice_deliveries \
                        SET status = 'sent', sent_at = NOW(), claimed_until = NULL, last_error = NULL \
                      WHERE id = $1::uuid AND attempts = $2",
                )
                .bind(&row.id)
                .bind(row.attempts)
                .execute(pool)
                .await?;
                report.sent += 1;
            }
            Err(error) => {
                let err_reason = reason(&error);
                if row.attempts >= MAX_ATTEMPTS {
                    sqlx::query(
                        "UPDATE admin_operational_notice_deliveries \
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
                        "UPDATE admin_operational_notice_deliveries \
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
                report.failed_or_retried += 1;
                tracing::warn!(
                    notice_id = %row.notice_id,
                    delivery_id = %row.id,
                    attempts = row.attempts,
                    reason = %err_reason,
                    "operational notice delivery failed"
                );
            }
        }

        if !per_send_pace.is_zero() && idx + 1 < claimed.len() {
            tokio::time::sleep(per_send_pace).await;
        }
    }

    for notice_id in touched_notices {
        rollup_notice_status(pool, &notice_id).await?;
    }

    Ok(report)
}

async fn rollup_notice_status(pool: &PgPool, notice_id: &str) -> anyhow::Result<()> {
    let counts: NoticeCounts = sqlx::query_as(
        r#"SELECT COALESCE(COUNT(*) FILTER (WHERE status IN ('pending', 'sending')), 0) AS active,
                  COALESCE(COUNT(*) FILTER (WHERE status = 'failed'), 0) AS failed
             FROM admin_operational_notice_deliveries
            WHERE notice_id = $1::uuid"#,
    )
    .bind(notice_id)
    .fetch_one(pool)
    .await?;

    if counts.active > 0 {
        sqlx::query(
            "UPDATE admin_operational_notices \
                SET status = 'sending' \
              WHERE id = $1::uuid AND status = 'queued'",
        )
        .bind(notice_id)
        .execute(pool)
        .await?;
    } else {
        let final_status = if counts.failed > 0 {
            "completed_with_failures"
        } else {
            "completed"
        };
        sqlx::query(
            "UPDATE admin_operational_notices \
                SET status = $2, completed_at = COALESCE(completed_at, NOW()) \
              WHERE id = $1::uuid",
        )
        .bind(notice_id)
        .bind(final_status)
        .execute(pool)
        .await?;
    }
    Ok(())
}
