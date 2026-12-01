//! Transactional email worker for node-maintenance hibernate and resume
//! notices (`docs/dev/SANDBOX-SLEEP.md`, "Node maintenance hibernate and
//! auto-resume").
//!
//! Orchestration inserts rows into `node_maintenance_emails` when a node
//! maintenance run hibernates (`starting`) or finishes resuming (`resumed` /
//! `fallback`) a `standard` Sandbox. Because `codewire-idp` owns the
//! transactional-email credentials, each replica runs [`spawn`] to claim and
//! deliver due rows with the same lease + attempt-fence pattern as
//! [`crate::feedback_notice`].

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use codewire_email::EmailClient;
use sqlx::{FromRow, PgPool};

use crate::invitation_email::reason;

pub const POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const CLAIM_LEASE: Duration = Duration::from_secs(60);
pub const MAX_ATTEMPTS: i32 = 3;
pub const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(60), Duration::from_secs(300)];
const PASS_LIMIT: i64 = 20;

#[async_trait]
pub trait MaintenanceMailer: Send + Sync {
    fn is_available(&self) -> bool;
    async fn send(&self, to: &str, subject: &str, text: &str) -> anyhow::Result<()>;
}

pub struct EmailMaintenanceMailer(pub EmailClient);

#[async_trait]
impl MaintenanceMailer for EmailMaintenanceMailer {
    fn is_available(&self) -> bool {
        self.0.is_configured()
    }

    async fn send(&self, to: &str, subject: &str, text: &str) -> anyhow::Result<()> {
        self.0.send_plain(to, None, subject, text).await
    }
}

#[derive(Debug, Clone, FromRow)]
struct ClaimedNotice {
    id: String,
    recipient_email: String,
    kind: String,
    environment_name: String,
    estimated_minutes: i32,
    fallback_reason: Option<String>,
    attempts: i32,
}

fn sanitize_line(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && *c != '\u{2028}' && *c != '\u{2029}')
        .take(120)
        .collect::<String>()
        .trim()
        .to_owned()
}

pub fn render_notice(
    kind: &str,
    environment_name: &str,
    estimated_minutes: i32,
    fallback_reason: Option<&str>,
) -> (String, String) {
    let name = sanitize_line(environment_name);
    let display = if name.is_empty() {
        "your Sandbox"
    } else {
        &name
    };
    match kind {
        "starting" => (
            format!("Codewire maintenance: {display} is hibernating (~{estimated_minutes} min)"),
            format!(
                "Scheduled host maintenance is starting for your Sandbox \"{display}\".\n\n\
                 Your Sandbox is hibernating to its encrypted volume for roughly {estimated_minutes} minutes.\n\
                 No running processes or files will be lost — it will resume automatically once the host is back.\n"
            ),
        ),
        "fallback" => {
            let detail = fallback_reason
                .map(sanitize_line)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "restore unavailable".to_owned());
            (
                format!("Codewire maintenance complete: {display} restarted from disks"),
                format!(
                    "Scheduled host maintenance is complete and your Sandbox \"{display}\" is back running.\n\n\
                     Its memory image could not be restored ({detail}), so it booted cleanly from its disks.\n\
                     All files are intact, but processes that were running before maintenance stopped.\n"
                ),
            )
        }
        _ => (
            format!("Codewire maintenance complete: {display} is back running"),
            format!(
                "Scheduled host maintenance is complete and your Sandbox \"{display}\" is back running.\n\n\
                 All processes and files were restored intact from hibernate.\n"
            ),
        ),
    }
}

pub fn spawn(pool: PgPool, mailer: Arc<dyn MaintenanceMailer>) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = run_pass(&pool, mailer.as_ref()).await {
                tracing::warn!(error = %error, "maintenance email worker pass failed");
            }
        }
    });
}

pub async fn run_pass(pool: &PgPool, mailer: &dyn MaintenanceMailer) -> anyhow::Result<usize> {
    if !mailer.is_available() {
        return Ok(0);
    }
    let lease_secs = i64::try_from(CLAIM_LEASE.as_secs()).unwrap_or(60);
    let claimed: Vec<ClaimedNotice> = sqlx::query_as(
        r#"WITH due AS (
               SELECT id
                 FROM node_maintenance_emails
                WHERE (status = 'pending' AND next_attempt_at <= NOW())
                   OR (status = 'sending' AND claimed_until <= NOW())
                ORDER BY next_attempt_at ASC
                LIMIT $1
                FOR UPDATE SKIP LOCKED
           )
           UPDATE node_maintenance_emails e
              SET status = 'sending',
                  attempts = e.attempts + 1,
                  claimed_until = NOW() + make_interval(secs => $2)
             FROM due
            WHERE e.id = due.id
        RETURNING e.id::text AS id, e.recipient_email, e.kind, e.environment_name,
                  e.estimated_minutes, e.fallback_reason, e.attempts"#,
    )
    .bind(PASS_LIMIT)
    .bind(lease_secs)
    .fetch_all(pool)
    .await?;

    let mut sent = 0usize;
    for row in claimed {
        let (subject, body) = render_notice(
            &row.kind,
            &row.environment_name,
            row.estimated_minutes,
            row.fallback_reason.as_deref(),
        );
        match mailer.send(&row.recipient_email, &subject, &body).await {
            Ok(()) => {
                sqlx::query(
                    "UPDATE node_maintenance_emails \
                        SET status = 'sent', sent_at = NOW(), claimed_until = NULL, last_error = NULL \
                      WHERE id = $1::uuid AND attempts = $2",
                )
                .bind(&row.id)
                .bind(row.attempts)
                .execute(pool)
                .await?;
                sent += 1;
            }
            Err(error) => {
                let err_reason = reason(&error);
                if row.attempts >= MAX_ATTEMPTS {
                    sqlx::query(
                        "UPDATE node_maintenance_emails \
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
                        "UPDATE node_maintenance_emails \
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
                    notice_id = %row.id,
                    attempts = row.attempts,
                    reason = %err_reason,
                    "maintenance email send failed"
                );
            }
        }
    }
    Ok(sent)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_starting_resumed_and_fallback_notices() {
        let (subj, body) = render_notice("starting", "dev-box", 5, None);
        assert!(subj.contains("hibernating (~5 min)"));
        assert!(body.contains("No running processes or files will be lost"));

        let (subj, body) = render_notice("resumed", "dev-box", 5, None);
        assert!(subj.contains("back running"));
        assert!(body.contains("processes and files were restored intact"));

        let (subj, body) = render_notice("fallback", "dev-box", 5, Some("vmm-digest-mismatch"));
        assert!(subj.contains("restarted from disks"));
        assert!(body.contains("vmm-digest-mismatch"));
    }
}
