//! Affected-member email for Sandboxes stopped by an administrator's account
//! suspension (#6107).
//!
//! Orchestration's lifecycle service inserts one `sandbox_suspension_notices`
//! row whenever it stops a running Sandbox with `stop_reason = 'suspended'`.
//! Because `codewire-idp` holds the transactional-email credentials, every
//! replica runs [`spawn`], which makes a [`run_pass`] every [`POLL_INTERVAL`].
//!
//! Each pass claims one due organization at a time under a row lock on
//! `organizations` (`FOR UPDATE SKIP LOCKED`), after [`COALESCE_DELAY`] so
//! simultaneous stops from one suspension coalesce into one email per affected
//! member. Only enabled members of the organization who are authorized to see
//! each stopped Sandbox (its creator, organization owners, members with
//! `environment_access`, or all enabled members for organization-visible
//! Sandboxes) receive an email; disabled or suspended accounts do not, and the
//! administrator's internal suspension reason is never included.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use codewire_email::{Email, EmailClient};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::invitation_email::reason;
use crate::sandbox_restart_email::{
    OrganizationInfo, organization_url, sandbox_url, sanitize_name,
};

/// How often each replica looks for due suspension-stop notices.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// How long a claimed batch is leased before another replica may reclaim it.
pub const CLAIM_LEASE: Duration = Duration::from_secs(60);

/// Initial wait before sending a fresh organization batch so simultaneous
/// stops from one suspension coalesce into one email per affected member.
pub const COALESCE_DELAY: Duration = Duration::from_secs(5);

/// Maximum send attempts before a batch is marked failed.
pub const MAX_ATTEMPTS: i32 = 3;

/// Wait after the first and second failed attempt.
pub const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(60), Duration::from_secs(300)];

/// Maximum organization batches one pass processes; the next pass continues.
const PASS_LIMIT: usize = 20;

/// Maximum outbox rows claimed in a single organization batch.
const MAX_BATCH_ROWS: i64 = 100;

/// Maximum distinct Sandboxes itemized in one batched email.
const MAX_LISTED_SANDBOXES: usize = 20;

/// Sends one suspension-stop email. Production sends through the IdP's
/// transactional email client; tests record or fail sends instead.
#[async_trait]
pub trait SuspensionNoticeMailer: Send + Sync {
    fn is_available(&self) -> bool;
    async fn send(&self, to: &str, email: &Email) -> anyhow::Result<()>;
}

/// The production mailer backed by [`EmailClient`].
pub struct EmailSuspensionNoticeMailer(pub EmailClient);

#[async_trait]
impl SuspensionNoticeMailer for EmailSuspensionNoticeMailer {
    fn is_available(&self) -> bool {
        self.0.is_configured()
    }

    async fn send(&self, to: &str, email: &Email) -> anyhow::Result<()> {
        self.0.send(to, email).await
    }
}

/// One claimed outbox row, with its attempt number fencing its outcome.
#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub struct ClaimedNotice {
    pub id: String,
    pub org_id: String,
    pub environment_id: String,
    pub stopped_at: OffsetDateTime,
    pub attempts: i32,
}

/// One organization's claimed batch of suspension-stop notices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedBatch {
    pub org_id: String,
    pub notices: Vec<ClaimedNotice>,
}

/// One Sandbox stopped by an account suspension, rendered into an email.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuspensionEvent {
    pub environment_id: String,
    pub environment_name: Option<String>,
    pub stopped_at: OffsetDateTime,
}

#[derive(Debug, sqlx::FromRow)]
struct OrganizationRow {
    name: String,
    slug: String,
    deletion_state: String,
    org_suspended: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct EnvironmentNameRow {
    id: String,
    name: Option<String>,
}

#[derive(Debug, sqlx::FromRow)]
struct AffectedRecipientRow {
    environment_id: String,
    email: String,
}

/// What one pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PassReport {
    /// Rows skipped because email delivery is disabled, the org is deleting,
    /// or no enabled affected member exists.
    pub skipped: u64,
    /// Organization batches delivered to at least one affected member.
    pub sent_batches: usize,
    /// Total recipient emails delivered across all batches in this pass.
    pub sent_emails: usize,
    /// Organization batches scheduled for retry after delivery failure.
    pub retrying: usize,
    /// Organization batches that exhausted retries.
    pub failed: usize,
    /// Rows whose outcome was superseded by a newer claim.
    pub superseded: usize,
}

/// Outcome of processing one claimed batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BatchOutcome {
    Sent,
    Skipped,
    Failed(String),
}

/// What [`record_batch_result`] recorded for a batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordedBatch {
    Sent,
    Skipped,
    Retrying,
    Failed,
    Superseded,
}

struct GroupedSandbox {
    environment_id: String,
    display_name: String,
    detail_name: String,
    stopped_at: OffsetDateTime,
}

fn group_events(events: &[SuspensionEvent]) -> Vec<GroupedSandbox> {
    let mut grouped: Vec<GroupedSandbox> = Vec::new();
    let mut by_env: HashMap<&str, usize> = HashMap::new();
    for event in events {
        if let Some(&index) = by_env.get(event.environment_id.as_str()) {
            if event.stopped_at > grouped[index].stopped_at {
                grouped[index].stopped_at = event.stopped_at;
            }
            continue;
        }
        let clean_id = sanitize_name(Some(&event.environment_id));
        let clean_name = sanitize_name(event.environment_name.as_deref());
        let display_name = clean_name
            .clone()
            .or_else(|| clean_id.clone())
            .unwrap_or_else(|| "Sandbox".to_owned());
        let detail_name = match (clean_name, clean_id) {
            (Some(name), Some(id)) if name != id => format!("{name} ({id})"),
            (Some(name), _) => name,
            (None, Some(id)) => id,
            (None, None) => "Sandbox".to_owned(),
        };
        by_env.insert(&event.environment_id, grouped.len());
        grouped.push(GroupedSandbox {
            environment_id: event.environment_id.clone(),
            display_name,
            detail_name,
            stopped_at: event.stopped_at,
        });
    }
    grouped
}

/// Builds the affected-member email for one or more Sandboxes stopped by an
/// account suspension. Never includes the administrator's internal suspension
/// reason.
pub fn suspension_email(
    org: &OrganizationInfo,
    events: &[SuspensionEvent],
    org_suspended: bool,
    frontend_url: &str,
) -> Email {
    let grouped = group_events(events);
    let org_name = sanitize_name(Some(&org.name)).or_else(|| sanitize_name(Some(&org.slug)));
    let footer_reason = match &org_name {
        Some(name) => {
            format!("You're getting this because you have access to Sandboxes in {name}.")
        }
        None => "You're getting this because you have access to affected Sandboxes on Codewire."
            .to_owned(),
    };
    let cause_sentence = if org_suspended {
        "because the organization was suspended"
    } else {
        "because its creator's account was suspended"
    };
    let restart_note = if org_suspended {
        "Files are kept, and stopped Sandboxes stay stopped until the organization is unsuspended and a member starts them again."
    } else {
        "Files are kept, and stopped Sandboxes stay stopped until a member starts them again."
    };

    if grouped.len() == 1 {
        let sandbox = &grouped[0];
        let when = crate::time_util::format_human_utc(sandbox.stopped_at);
        let subject = format!("{} was stopped (account suspension)", sandbox.display_name);
        let heading = format!("{} was stopped", sandbox.display_name);
        let intro = match org_name.as_deref() {
            Some(name) => format!(
                "{} in {} was stopped {}. {}",
                sandbox.display_name, name, cause_sentence, restart_note
            ),
            None => format!(
                "{} was stopped {}. {}",
                sandbox.display_name, cause_sentence, restart_note
            ),
        };
        let url = sandbox_url(frontend_url, &org.slug, &sandbox.environment_id);
        let mut details = vec![("Sandbox".to_owned(), sandbox.detail_name.clone())];
        if let Some(name) = org_name.as_deref() {
            details.push(("Organization".to_owned(), name.to_owned()));
        }
        details.push(("Stopped".to_owned(), when));
        return Email::new(subject, heading)
            .paragraph(intro)
            .details(details)
            .button("Open Sandbox", url)
            .reason(footer_reason);
    }

    let count = grouped.len();
    let batch_cause = if org_suspended {
        "because the organization was suspended"
    } else {
        "because their creator's account was suspended"
    };
    let (subject, heading, intro, button_label) = match org_name.as_deref() {
        Some(name) => (
            format!("{count} Sandboxes in {name} were stopped (account suspension)"),
            format!("{count} Sandboxes in {name} were stopped"),
            format!("{count} Sandboxes in {name} were stopped {batch_cause}. {restart_note}"),
            format!("Open {name}"),
        ),
        None => (
            format!("{count} Sandboxes were stopped (account suspension)"),
            format!("{count} Sandboxes were stopped"),
            format!("{count} Sandboxes were stopped {batch_cause}. {restart_note}"),
            "Open Codewire".to_owned(),
        ),
    };

    let items = grouped.iter().take(MAX_LISTED_SANDBOXES).map(|sandbox| {
        let when = crate::time_util::format_human_utc(sandbox.stopped_at);
        format!("{} — stopped {when}", sandbox.detail_name)
    });

    let mut email = Email::new(subject, heading).paragraph(intro).list(items);
    if count > MAX_LISTED_SANDBOXES {
        let more = count - MAX_LISTED_SANDBOXES;
        let noun = if more == 1 { "Sandbox" } else { "Sandboxes" };
        email = email.note(format!("And {more} more stopped {noun}."));
    }
    email
        .button(button_label, organization_url(frontend_url, &org.slug))
        .reason(footer_reason)
}

/// Claims all due pending notices for one organization under a lock on its
/// `organizations` row so two IdP replicas never split or duplicate a batch.
pub async fn claim_next_batch(
    pool: &PgPool,
    coalesce_delay: Duration,
) -> anyhow::Result<Option<ClaimedBatch>> {
    let lease_secs = i64::try_from(CLAIM_LEASE.as_secs()).unwrap_or(60);
    let coalesce_secs = i64::try_from(coalesce_delay.as_secs()).unwrap_or(5);
    let mut tx = pool.begin().await?;

    let org_id: Option<String> = sqlx::query_scalar(
        r#"SELECT o.id
             FROM organizations o
            WHERE EXISTS (
                SELECT 1
                  FROM sandbox_suspension_notices n
                 WHERE n.org_id = o.id
                   AND n.status = 'pending'
                   AND n.next_attempt_at <= NOW()
                   AND (n.claimed_until IS NULL OR n.claimed_until <= NOW())
                   AND (n.attempts > 0 OR n.created_at <= NOW() - make_interval(secs => $1))
            )
            ORDER BY (
                SELECT MIN(n.next_attempt_at)
                  FROM sandbox_suspension_notices n
                 WHERE n.org_id = o.id
                   AND n.status = 'pending'
                   AND n.next_attempt_at <= NOW()
                   AND (n.claimed_until IS NULL OR n.claimed_until <= NOW())
            ) ASC
            LIMIT 1
            FOR UPDATE OF o SKIP LOCKED"#,
    )
    .bind(coalesce_secs)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(org_id) = org_id else {
        tx.commit().await?;
        return Ok(None);
    };

    let notices: Vec<ClaimedNotice> = sqlx::query_as(
        r#"WITH due AS (
               SELECT id
                 FROM sandbox_suspension_notices
                WHERE org_id = $1
                  AND status = 'pending'
                  AND next_attempt_at <= NOW()
                  AND (claimed_until IS NULL OR claimed_until <= NOW())
                ORDER BY stopped_at ASC, created_at ASC
                LIMIT $2
           )
           UPDATE sandbox_suspension_notices n
              SET attempts = n.attempts + 1,
                  claimed_until = NOW() + make_interval(secs => $3)
             FROM due
            WHERE n.id = due.id
        RETURNING n.id::text AS id, n.org_id, n.environment_id, n.stopped_at, n.attempts"#,
    )
    .bind(&org_id)
    .bind(MAX_BATCH_ROWS)
    .bind(lease_secs)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    if notices.is_empty() {
        return Ok(None);
    }
    Ok(Some(ClaimedBatch { org_id, notices }))
}

/// Processes one claimed organization batch and returns its outcome and the
/// number of recipient emails delivered.
pub async fn process_batch(
    pool: &PgPool,
    mailer: &dyn SuspensionNoticeMailer,
    batch: &ClaimedBatch,
    frontend_url: &str,
) -> anyhow::Result<(BatchOutcome, usize)> {
    if !mailer.is_available() {
        return Ok((BatchOutcome::Skipped, 0));
    }
    let Some(org_row) = sqlx::query_as::<_, OrganizationRow>(
        "SELECT name, slug, deletion_state, suspended_at IS NOT NULL AS org_suspended \
           FROM organizations WHERE id = $1",
    )
    .bind(&batch.org_id)
    .fetch_optional(pool)
    .await?
    else {
        return Ok((BatchOutcome::Skipped, 0));
    };
    if org_row.deletion_state != "active" {
        return Ok((BatchOutcome::Skipped, 0));
    }

    let env_ids: Vec<String> = batch
        .notices
        .iter()
        .map(|n| n.environment_id.clone())
        .collect();
    let env_rows: Vec<EnvironmentNameRow> =
        sqlx::query_as("SELECT id, name FROM environments WHERE org_id = $1 AND id = ANY($2)")
            .bind(&batch.org_id)
            .bind(&env_ids)
            .fetch_all(pool)
            .await?;
    let env_names: HashMap<String, Option<String>> =
        env_rows.into_iter().map(|r| (r.id, r.name)).collect();

    let recipient_rows: Vec<AffectedRecipientRow> = sqlx::query_as(
        r#"SELECT DISTINCT e.id AS environment_id, btrim(u.email) AS email
             FROM environments e
             JOIN org_members m ON m.org_id = e.org_id
             JOIN users u ON u.id = m.user_id
            WHERE e.org_id = $1
              AND e.id = ANY($2)
              AND u.enabled = true
              AND u.email IS NOT NULL
              AND btrim(u.email) <> ''
              AND (
                  u.id = e.created_by
                  OR m.role = 'owner'
                  OR e.visibility = 'organization'
                  OR EXISTS (
                      SELECT 1
                        FROM environment_access a
                       WHERE a.environment_id = e.id
                         AND a.user_id = u.id
                  )
              )
            ORDER BY email, e.id"#,
    )
    .bind(&batch.org_id)
    .bind(&env_ids)
    .fetch_all(pool)
    .await?;

    let mut per_recipient: BTreeMap<String, Vec<SuspensionEvent>> = BTreeMap::new();
    for row in recipient_rows {
        for notice in batch
            .notices
            .iter()
            .filter(|n| n.environment_id == row.environment_id)
        {
            per_recipient
                .entry(row.email.clone())
                .or_default()
                .push(SuspensionEvent {
                    environment_id: notice.environment_id.clone(),
                    environment_name: env_names.get(&notice.environment_id).cloned().flatten(),
                    stopped_at: notice.stopped_at,
                });
        }
    }

    if per_recipient.is_empty() {
        return Ok((BatchOutcome::Skipped, 0));
    }

    let org_info = OrganizationInfo {
        name: org_row.name,
        slug: org_row.slug,
    };

    let mut sent = 0usize;
    let mut last_failure: Option<String> = None;
    for (recipient, events) in &per_recipient {
        let message = suspension_email(&org_info, events, org_row.org_suspended, frontend_url);
        match mailer.send(recipient, &message).await {
            Ok(()) => sent += 1,
            Err(error) => {
                let err_reason = reason(&error);
                tracing::warn!(
                    org_id = %batch.org_id,
                    notice_count = events.len(),
                    reason = %err_reason,
                    "failed to send suspension stop email to affected member"
                );
                last_failure = Some(err_reason);
            }
        }
    }

    if sent > 0 {
        tracing::info!(
            org_id = %batch.org_id,
            notice_count = batch.notices.len(),
            recipients_sent = sent,
            recipients_total = per_recipient.len(),
            "sent suspension stop email to affected members"
        );
        Ok((BatchOutcome::Sent, sent))
    } else {
        Ok((
            BatchOutcome::Failed(
                last_failure.unwrap_or_else(|| "the email could not be sent".to_owned()),
            ),
            0,
        ))
    }
}

/// Records the outcome of a claimed batch, fenced by each row's `attempts`.
pub async fn record_batch_result(
    pool: &PgPool,
    batch: &ClaimedBatch,
    outcome: BatchOutcome,
) -> anyhow::Result<RecordedBatch> {
    let mut updated_any = false;
    let mut retried_any = false;
    let mut failed_any = false;

    for notice in &batch.notices {
        let rows = match &outcome {
            BatchOutcome::Sent => {
                sqlx::query(
                    "UPDATE sandbox_suspension_notices \
                        SET status = 'sent', sent_at = NOW(), claimed_until = NULL, last_error = NULL \
                      WHERE id = $1::uuid AND attempts = $2 AND status = 'pending'",
                )
                .bind(&notice.id)
                .bind(notice.attempts)
                .execute(pool)
                .await?
                .rows_affected()
            }
            BatchOutcome::Skipped => {
                sqlx::query(
                    "UPDATE sandbox_suspension_notices \
                        SET status = 'skipped', claimed_until = NULL, last_error = NULL \
                      WHERE id = $1::uuid AND attempts = $2 AND status = 'pending'",
                )
                .bind(&notice.id)
                .bind(notice.attempts)
                .execute(pool)
                .await?
                .rows_affected()
            }
            BatchOutcome::Failed(err) => {
                let clipped: String = err.chars().take(200).collect();
                let err_text = if clipped.is_empty() {
                    "send failed".to_owned()
                } else {
                    clipped
                };
                if notice.attempts >= MAX_ATTEMPTS {
                    let n = sqlx::query(
                        "UPDATE sandbox_suspension_notices \
                            SET status = 'failed', claimed_until = NULL, last_error = $3 \
                          WHERE id = $1::uuid AND attempts = $2 AND status = 'pending'",
                    )
                    .bind(&notice.id)
                    .bind(notice.attempts)
                    .bind(&err_text)
                    .execute(pool)
                    .await?
                    .rows_affected();
                    if n > 0 {
                        failed_any = true;
                    }
                    n
                } else {
                    let delay_idx = usize::try_from(notice.attempts.saturating_sub(1))
                        .unwrap_or(0)
                        .min(RETRY_DELAYS.len() - 1);
                    let delay_secs = i64::try_from(RETRY_DELAYS[delay_idx].as_secs()).unwrap_or(60);
                    let n = sqlx::query(
                        "UPDATE sandbox_suspension_notices \
                            SET claimed_until = NULL, \
                                next_attempt_at = NOW() + make_interval(secs => $3), \
                                last_error = $4 \
                          WHERE id = $1::uuid AND attempts = $2 AND status = 'pending'",
                    )
                    .bind(&notice.id)
                    .bind(notice.attempts)
                    .bind(delay_secs)
                    .bind(&err_text)
                    .execute(pool)
                    .await?
                    .rows_affected();
                    if n > 0 {
                        retried_any = true;
                    }
                    n
                }
            }
        };
        if rows > 0 {
            updated_any = true;
        }
    }

    if !updated_any {
        return Ok(RecordedBatch::Superseded);
    }
    Ok(match outcome {
        BatchOutcome::Sent => RecordedBatch::Sent,
        BatchOutcome::Skipped => RecordedBatch::Skipped,
        BatchOutcome::Failed(_) if retried_any => RecordedBatch::Retrying,
        BatchOutcome::Failed(_) if failed_any => RecordedBatch::Failed,
        BatchOutcome::Failed(_) => RecordedBatch::Superseded,
    })
}

/// Runs one delivery pass over due suspension-stop batches.
pub async fn run_pass(
    pool: &PgPool,
    mailer: &dyn SuspensionNoticeMailer,
    frontend_url: &str,
) -> anyhow::Result<PassReport> {
    run_pass_with_delay(pool, mailer, frontend_url, COALESCE_DELAY).await
}

/// Runs one delivery pass with an explicit coalesce delay (used by tests to
/// avoid waiting out the production coalesce window).
pub async fn run_pass_with_delay(
    pool: &PgPool,
    mailer: &dyn SuspensionNoticeMailer,
    frontend_url: &str,
    coalesce_delay: Duration,
) -> anyhow::Result<PassReport> {
    let mut report = PassReport::default();
    for _ in 0..PASS_LIMIT {
        let Some(batch) = claim_next_batch(pool, coalesce_delay).await? else {
            break;
        };
        let count = batch.notices.len();
        let (outcome, sent_emails) = process_batch(pool, mailer, &batch, frontend_url).await?;
        match record_batch_result(pool, &batch, outcome).await? {
            RecordedBatch::Sent => {
                report.sent_batches += 1;
                report.sent_emails += sent_emails;
            }
            RecordedBatch::Skipped => {
                report.skipped += u64::try_from(count).unwrap_or(0);
            }
            RecordedBatch::Retrying => {
                report.retrying += 1;
            }
            RecordedBatch::Failed => {
                report.failed += 1;
            }
            RecordedBatch::Superseded => {
                report.superseded += count;
            }
        }
    }
    Ok(report)
}

/// Spawns the background suspension-stop email worker.
pub fn spawn(pool: PgPool, mailer: Arc<dyn SuspensionNoticeMailer>, frontend_url: &str) {
    let frontend = frontend_url.to_owned();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = run_pass(&pool, mailer.as_ref(), &frontend).await {
                tracing::warn!(error = %error, "suspension stop email worker pass failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_single_and_batched_suspension_emails_without_internal_notes() {
        let org = OrganizationInfo {
            name: "Acme Labs".into(),
            slug: "acme".into(),
        };
        let t1 = OffsetDateTime::new_utc(
            time::Date::from_calendar_date(2026, time::Month::December, 16).unwrap(),
            time::Time::from_hms(12, 0, 0).unwrap(),
        );
        let t2 = OffsetDateTime::new_utc(
            time::Date::from_calendar_date(2026, time::Month::December, 16).unwrap(),
            time::Time::from_hms(12, 0, 5).unwrap(),
        );

        let single_org = suspension_email(
            &org,
            &[SuspensionEvent {
                environment_id: "env-1".into(),
                environment_name: Some("dev-box".into()),
                stopped_at: t1,
            }],
            true,
            "https://app.codewire.test",
        );
        assert_eq!(
            single_org.subject,
            "dev-box was stopped (account suspension)"
        );
        let single_org_text = single_org.text();
        assert!(single_org_text.contains("organization was suspended"));
        assert!(single_org_text.contains("Files are kept"));
        assert!(single_org_text.contains("https://app.codewire.test/acme/env-1/"));

        let single_creator = suspension_email(
            &org,
            &[SuspensionEvent {
                environment_id: "env-2".into(),
                environment_name: Some("shared-box".into()),
                stopped_at: t1,
            }],
            false,
            "https://app.codewire.test",
        );
        assert!(
            single_creator
                .text()
                .contains("creator's account was suspended")
        );

        let batch = suspension_email(
            &org,
            &[
                SuspensionEvent {
                    environment_id: "env-1".into(),
                    environment_name: Some("box-a".into()),
                    stopped_at: t1,
                },
                SuspensionEvent {
                    environment_id: "env-2".into(),
                    environment_name: Some("box-b".into()),
                    stopped_at: t2,
                },
            ],
            true,
            "https://app.codewire.test",
        );
        assert_eq!(
            batch.subject,
            "2 Sandboxes in Acme Labs were stopped (account suspension)"
        );
        let batch_text = batch.text();
        assert!(batch_text.contains("box-a (env-1)"));
        assert!(batch_text.contains("box-b (env-2)"));
        assert!(batch_text.contains("https://app.codewire.test/acme/"));
    }
}
