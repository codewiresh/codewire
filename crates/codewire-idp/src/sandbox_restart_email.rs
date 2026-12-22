//! Organization owner email for unplanned Sandbox restarts (#5997).
//!
//! Orchestration's lifecycle service inserts one `sandbox_restart_notices` row
//! whenever it records an unplanned restart (`pod_failed`, `runtime_replaced`,
//! `node_lost`, `configuration_changed`, `platform_release`,
//! `platform_restart`, `connection_changed`, or `daemon_restarted`). Because `codewire-idp` holds the
//! transactional-email credentials, every replica runs [`spawn`], which makes
//! a [`run_pass`] every [`POLL_INTERVAL`].
//!
//! Each pass claims one due organization at a time under a row lock on
//! `organizations` (`FOR UPDATE SKIP LOCKED`), so two replicas never split or
//! duplicate an organization's batch. Pending notices wait [`COALESCE_DELAY`]
//! for simultaneous restarts from one outage to coalesce, and at most one
//! restart email is sent per organization within [`BATCH_WINDOW`] (10 minutes)
//! so restart loops or rolling node drains share one summary email.
//!
//! Only current enabled organization owners receive the email; non-owner
//! members and disabled owners do not. Every send is attempt-fenced, retried
//! after [`RETRY_DELAYS`] up to [`MAX_ATTEMPTS`], and skipped cleanly when
//! email delivery is disabled, the organization is deleting, or no enabled
//! owner exists.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use codewire_email::{Email, EmailClient};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::invitation_email::reason;

/// How often each replica looks for due unplanned-restart notices.
pub const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// How long a claimed batch is leased before another replica may reclaim it.
pub const CLAIM_LEASE: Duration = Duration::from_secs(60);

/// Initial wait before sending a fresh organization batch so simultaneous
/// restarts (for example, a node drain) coalesce into one email.
pub const COALESCE_DELAY: Duration = Duration::from_secs(30);

/// Per-organization batching window (#5997): restarts within 10 minutes of a
/// previous restart email wait and share one batched email.
pub const BATCH_WINDOW: Duration = Duration::from_secs(600);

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

/// Maximum characters kept from an organization or Sandbox name.
const NAME_CHARS: usize = 100;

/// Why a running Sandbox restarted without a member asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartCause {
    PodFailed,
    RuntimeReplaced,
    NodeLost,
    ConfigurationChanged,
    PlatformRelease,
    PlatformRestart,
    ConnectionChanged,
    DaemonRestarted,
}

impl RestartCause {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pod_failed" => Some(Self::PodFailed),
            "runtime_replaced" => Some(Self::RuntimeReplaced),
            "node_lost" => Some(Self::NodeLost),
            "configuration_changed" => Some(Self::ConfigurationChanged),
            "platform_release" => Some(Self::PlatformRelease),
            "platform_restart" => Some(Self::PlatformRestart),
            "connection_changed" => Some(Self::ConnectionChanged),
            "daemon_restarted" => Some(Self::DaemonRestarted),
            _ => None,
        }
    }

    /// Plain wording for the cause, matching `cw info` / `cw ls` (#5997, #6105).
    pub fn phrase(self) -> &'static str {
        match self {
            Self::PodFailed => "it stopped unexpectedly",
            Self::RuntimeReplaced => "its runtime was replaced",
            Self::NodeLost => "the machine it ran on stopped responding, so it moved to another",
            Self::ConfigurationChanged => "its credentials or settings changed",
            Self::PlatformRelease => "a platform release updated its runtime",
            Self::PlatformRestart => "the platform restarted it",
            Self::ConnectionChanged => "a connection changed",
            Self::DaemonRestarted => "the environment daemon restarted",
        }
    }
}

/// Sends one unplanned-restart email. Production sends through the IdP's
/// transactional email client; tests record or fail sends instead.
#[async_trait]
pub trait RestartNoticeMailer: Send + Sync {
    fn is_available(&self) -> bool;
    async fn send(&self, to: &str, email: &Email) -> anyhow::Result<()>;
}

/// The production mailer backed by [`EmailClient`].
pub struct EmailRestartNoticeMailer(pub EmailClient);

#[async_trait]
impl RestartNoticeMailer for EmailRestartNoticeMailer {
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
    pub cause: String,
    pub restarted_at: OffsetDateTime,
    pub attempts: i32,
}

/// One organization's claimed batch of unplanned-restart notices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedBatch {
    pub org_id: String,
    pub notices: Vec<ClaimedNotice>,
}

/// Organization metadata shown in the email.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrganizationInfo {
    pub name: String,
    pub slug: String,
}

/// One unplanned restart event rendered into the email.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestartEvent {
    pub environment_id: String,
    pub environment_name: Option<String>,
    pub cause: RestartCause,
    pub restarted_at: OffsetDateTime,
}

#[derive(Debug, sqlx::FromRow)]
struct OrganizationRow {
    name: String,
    slug: String,
    deletion_state: String,
}

#[derive(Debug, sqlx::FromRow)]
struct EnvironmentNameRow {
    id: String,
    name: Option<String>,
}

/// What one pass did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PassReport {
    /// Rows skipped because email delivery is disabled, the org is deleting,
    /// or the org has no enabled owner.
    pub skipped: u64,
    /// Organization batches delivered to at least one owner.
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

fn is_misleading(character: char) -> bool {
    character.is_control()
        || ('\u{2028}'..='\u{2029}').contains(&character)
        || ('\u{202A}'..='\u{202E}').contains(&character)
        || ('\u{2066}'..='\u{2069}').contains(&character)
}

/// Sanitizes an organization or Sandbox name to a single bounded line free of
/// control characters and Unicode direction/line overrides. HTML escaping is
/// performed by [`codewire_email::Email::html`].
pub fn sanitize_name(raw: Option<&str>) -> Option<String> {
    let cleaned: String = raw?
        .chars()
        .filter_map(|character| {
            if ('\u{202A}'..='\u{202E}').contains(&character)
                || ('\u{2066}'..='\u{2069}').contains(&character)
            {
                None
            } else if is_misleading(character) {
                Some(' ')
            } else {
                Some(character)
            }
        })
        .collect();
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return None;
    }
    if collapsed.chars().count() <= NAME_CHARS {
        return Some(collapsed);
    }
    let cut: String = collapsed.chars().take(NAME_CHARS).collect();
    Some(format!("{}…", cut.trim_end()))
}

fn is_safe_path_segment(value: &str) -> bool {
    !value.is_empty()
        && !value.chars().any(|c| {
            is_misleading(c)
                || c.is_whitespace()
                || matches!(c, '/' | '\\' | '?' | '#' | '%' | '<' | '>' | '"')
        })
}

/// Dashboard URL for one organization.
pub fn organization_url(frontend_url: &str, org_slug: &str) -> String {
    let site = frontend_url.trim_end_matches('/');
    if is_safe_path_segment(org_slug) {
        format!("{site}/{org_slug}/")
    } else {
        format!("{site}/dashboard/")
    }
}

/// Dashboard URL for one Sandbox.
pub fn sandbox_url(frontend_url: &str, org_slug: &str, env_id: &str) -> String {
    let site = frontend_url.trim_end_matches('/');
    if is_safe_path_segment(org_slug) && is_safe_path_segment(env_id) {
        format!("{site}/{org_slug}/{env_id}/")
    } else {
        organization_url(frontend_url, org_slug)
    }
}

struct GroupedSandbox {
    environment_id: String,
    display_name: String,
    detail_name: String,
    count: usize,
    latest_at: OffsetDateTime,
    latest_cause: RestartCause,
}

fn group_events(events: &[RestartEvent]) -> Vec<GroupedSandbox> {
    let mut grouped: Vec<GroupedSandbox> = Vec::new();
    let mut by_env: HashMap<&str, usize> = HashMap::new();
    for event in events {
        if let Some(&index) = by_env.get(event.environment_id.as_str()) {
            let entry = &mut grouped[index];
            entry.count += 1;
            if event.restarted_at >= entry.latest_at {
                entry.latest_at = event.restarted_at;
                entry.latest_cause = event.cause;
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
            count: 1,
            latest_at: event.restarted_at,
            latest_cause: event.cause,
        });
    }
    grouped
}

/// Builds the owner email for one or more unplanned Sandbox restarts in `org`.
/// Every value is raw sanitized text; `codewire_email::Email::html` escapes it.
pub fn restart_email(org: &OrganizationInfo, events: &[RestartEvent], frontend_url: &str) -> Email {
    let grouped = group_events(events);
    let org_name = sanitize_name(Some(&org.name)).or_else(|| sanitize_name(Some(&org.slug)));
    let footer_reason = match &org_name {
        Some(name) => format!("You're getting this because you're an owner of {name}."),
        None => {
            "You're getting this because you're an owner of an organization on Codewire.".to_owned()
        }
    };

    if grouped.len() == 1 {
        return single_sandbox_email(
            &grouped[0],
            org,
            org_name.as_deref(),
            frontend_url,
            footer_reason,
        );
    }

    let count = grouped.len();
    let all_node_lost = grouped
        .iter()
        .all(|sandbox| sandbox.latest_cause == RestartCause::NodeLost);
    let any_node_lost = grouped
        .iter()
        .any(|sandbox| sandbox.latest_cause == RestartCause::NodeLost);
    let batch_impact = if all_node_lost {
        "Their workspace disks and running programs were lost, and those programs haven't been started again."
    } else if any_node_lost {
        "Programs that were running in them stopped and haven't been started again; any Sandbox whose machine stopped responding also lost its workspace disk."
    } else {
        "Their files are safe, but programs that were running in them stopped, and they haven't been started again."
    };
    let (subject, heading, intro, button_label) = match org_name.as_deref() {
        Some(name) => (
            format!("{count} Sandboxes in {name} restarted on their own"),
            format!("{count} Sandboxes in {name} restarted on their own"),
            format!("{count} Sandboxes in {name} restarted on their own. {batch_impact}"),
            format!("Open {name}"),
        ),
        None => (
            format!("{count} Sandboxes restarted on their own"),
            format!("{count} Sandboxes restarted on their own"),
            format!("{count} Sandboxes restarted on their own. {batch_impact}"),
            "Open Codewire".to_owned(),
        ),
    };

    let items = grouped.iter().take(MAX_LISTED_SANDBOXES).map(|sandbox| {
        let when = crate::time_util::format_human_utc(sandbox.latest_at);
        let disk_note = if sandbox.latest_cause == RestartCause::NodeLost {
            " (workspace disk lost)"
        } else {
            ""
        };
        if sandbox.count == 1 {
            format!(
                "{} — {when}: {}{disk_note}",
                sandbox.detail_name,
                sandbox.latest_cause.phrase()
            )
        } else {
            format!(
                "{} — restarted {} times, last at {when}: {}{disk_note}",
                sandbox.detail_name,
                sandbox.count,
                sandbox.latest_cause.phrase()
            )
        }
    });

    let mut email = Email::new(subject, heading).paragraph(intro).list(items);
    if grouped.len() > MAX_LISTED_SANDBOXES {
        let extra = grouped.len() - MAX_LISTED_SANDBOXES;
        let noun = if extra == 1 { "Sandbox" } else { "Sandboxes" };
        let in_org = match org_name.as_deref() {
            Some(name) => format!(" in {name}"),
            None => String::new(),
        };
        email = email.note(format!("And {extra} more {noun}{in_org}."));
    }
    email
        .button(button_label, organization_url(frontend_url, &org.slug))
        .reason(footer_reason)
}

fn single_sandbox_email(
    sandbox: &GroupedSandbox,
    org: &OrganizationInfo,
    org_name: Option<&str>,
    frontend_url: &str,
    footer_reason: String,
) -> Email {
    let title = format!("{} restarted on its own", sandbox.display_name);
    let hhmm = crate::time_util::format_utc_hm(sandbox.latest_at);
    let day_month = crate::time_util::format_day_month_full(sandbox.latest_at);
    let detailed_time = crate::time_util::format_human_utc(sandbox.latest_at);
    let cause = sandbox.latest_cause.phrase();
    let org_clause = match org_name {
        Some(name) => format!(" in {name}"),
        None => String::new(),
    };
    let impact = match sandbox.latest_cause {
        RestartCause::NodeLost => {
            "Its workspace disk and running programs were lost, and those programs haven't been started again."
        }
        RestartCause::PodFailed
        | RestartCause::RuntimeReplaced
        | RestartCause::ConfigurationChanged
        | RestartCause::PlatformRelease
        | RestartCause::PlatformRestart
        | RestartCause::ConnectionChanged
        | RestartCause::DaemonRestarted => {
            "Its files are safe, but programs that were running in it stopped, and they haven't been started again."
        }
    };
    let paragraph = if sandbox.count == 1 {
        format!(
            "Your Sandbox {}{org_clause} restarted at {hhmm} UTC on {day_month} because {cause}. {impact}",
            sandbox.display_name
        )
    } else {
        format!(
            "Your Sandbox {}{org_clause} restarted {} times, most recently at {hhmm} UTC on {day_month} because {cause}. {impact}",
            sandbox.display_name, sandbox.count
        )
    };
    let mut details = vec![("Sandbox".to_owned(), sandbox.detail_name.clone())];
    if let Some(name) = org_name {
        details.push(("Organization".to_owned(), name.to_owned()));
    }
    if sandbox.count > 1 {
        details.push(("Restarts".to_owned(), sandbox.count.to_string()));
        details.push(("Last restarted".to_owned(), detailed_time));
    } else {
        details.push(("Restarted".to_owned(), detailed_time));
    }
    details.push(("Why".to_owned(), cause.to_owned()));

    Email::new(title.clone(), title)
        .paragraph(paragraph)
        .button(
            format!("Open {}", sandbox.display_name),
            sandbox_url(frontend_url, &org.slug, &sandbox.environment_id),
        )
        .details(details)
        .reason(footer_reason)
}

/// Sends due unplanned-restart email batches using the production
/// [`COALESCE_DELAY`] and [`BATCH_WINDOW`].
pub async fn run_pass(
    pool: &PgPool,
    mailer: &dyn RestartNoticeMailer,
    frontend_url: &str,
) -> Result<PassReport, sqlx::Error> {
    run_pass_with_windows(pool, mailer, frontend_url, COALESCE_DELAY, BATCH_WINDOW).await
}

/// Sends due unplanned-restart email batches with explicit coalesce and batch
/// windows (used by tests to verify window behavior without sleeping).
pub async fn run_pass_with_windows(
    pool: &PgPool,
    mailer: &dyn RestartNoticeMailer,
    frontend_url: &str,
    coalesce_delay: Duration,
    batch_window: Duration,
) -> Result<PassReport, sqlx::Error> {
    if !mailer.is_available() {
        return Ok(PassReport {
            skipped: skip_unsendable(pool).await?,
            ..PassReport::default()
        });
    }
    let mut report = PassReport::default();
    for _ in 0..PASS_LIMIT {
        let Some(batch) =
            claim_next_org_batch(pool, CLAIM_LEASE, coalesce_delay, batch_window).await?
        else {
            break;
        };
        let (outcome, recipients_sent) = deliver_batch(pool, mailer, frontend_url, &batch).await?;
        match record_batch_result(pool, &batch, &outcome).await? {
            RecordedBatch::Sent => {
                report.sent_batches += 1;
                report.sent_emails += recipients_sent;
            }
            RecordedBatch::Skipped => {
                report.skipped += u64::try_from(batch.notices.len()).unwrap_or(0);
            }
            RecordedBatch::Retrying => report.retrying += 1,
            RecordedBatch::Failed => report.failed += 1,
            RecordedBatch::Superseded => {
                tracing::warn!(
                    org_id = %batch.org_id,
                    notice_count = batch.notices.len(),
                    "unplanned restart email batch result superseded by a newer claim"
                );
                report.superseded += 1;
            }
        }
    }
    Ok(report)
}

async fn deliver_batch(
    pool: &PgPool,
    mailer: &dyn RestartNoticeMailer,
    frontend_url: &str,
    batch: &ClaimedBatch,
) -> Result<(BatchOutcome, usize), sqlx::Error> {
    let Some(org_row): Option<OrganizationRow> =
        sqlx::query_as("SELECT name, slug, deletion_state FROM organizations WHERE id = $1")
            .bind(&batch.org_id)
            .fetch_optional(pool)
            .await?
    else {
        return Ok((BatchOutcome::Skipped, 0));
    };
    if org_row.deletion_state != "active" {
        return Ok((BatchOutcome::Skipped, 0));
    }

    let owners: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT u.email \
           FROM org_members m \
           JOIN users u ON u.id = m.user_id \
          WHERE m.org_id = $1 \
            AND m.role = 'owner' \
            AND u.enabled = true \
            AND btrim(u.email) <> '' \
          ORDER BY u.email",
    )
    .bind(&batch.org_id)
    .fetch_all(pool)
    .await?;
    if owners.is_empty() {
        return Ok((BatchOutcome::Skipped, 0));
    }

    let env_ids: Vec<String> = batch
        .notices
        .iter()
        .map(|n| n.environment_id.clone())
        .collect();
    let env_rows: Vec<EnvironmentNameRow> =
        sqlx::query_as("SELECT id, name FROM environments WHERE id = ANY($1)")
            .bind(&env_ids)
            .fetch_all(pool)
            .await?;
    let env_names: HashMap<String, Option<String>> =
        env_rows.into_iter().map(|r| (r.id, r.name)).collect();

    let events: Vec<RestartEvent> = batch
        .notices
        .iter()
        .filter_map(|notice| {
            let cause = RestartCause::parse(&notice.cause)?;
            Some(RestartEvent {
                environment_id: notice.environment_id.clone(),
                environment_name: env_names.get(&notice.environment_id).cloned().flatten(),
                cause,
                restarted_at: notice.restarted_at,
            })
        })
        .collect();
    if events.is_empty() {
        return Ok((BatchOutcome::Skipped, 0));
    }

    let org_info = OrganizationInfo {
        name: org_row.name,
        slug: org_row.slug,
    };
    let message = restart_email(&org_info, &events, frontend_url);

    let mut sent = 0usize;
    let mut last_failure: Option<String> = None;
    for recipient in &owners {
        match mailer.send(recipient, &message).await {
            Ok(()) => {
                sent += 1;
            }
            Err(error) => {
                let err_reason = reason(&error);
                tracing::warn!(
                    org_id = %batch.org_id,
                    notice_count = batch.notices.len(),
                    reason = %err_reason,
                    "failed to send unplanned restart email to organization owner"
                );
                last_failure = Some(err_reason);
            }
        }
    }

    if sent > 0 {
        tracing::info!(
            org_id = %batch.org_id,
            notice_count = batch.notices.len(),
            owners_sent = sent,
            owners_total = owners.len(),
            "sent unplanned restart email to organization owners"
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

/// Marks skipped every unclaimed or lease-expired pending notice when delivery
/// is disabled, clearing `claimed_until` to satisfy
/// `sandbox_restart_notices_claim_check`.
pub async fn skip_unsendable(pool: &PgPool) -> Result<u64, sqlx::Error> {
    Ok(sqlx::query(
        "UPDATE sandbox_restart_notices \
            SET status = 'skipped', claimed_until = NULL \
          WHERE status = 'pending' \
            AND (claimed_until IS NULL OR claimed_until <= now())",
    )
    .execute(pool)
    .await?
    .rows_affected())
}

/// Claims all due pending notices for one due organization, locking the
/// organization row with `FOR UPDATE SKIP LOCKED` so concurrent replicas never
/// split or duplicate a batch.
pub async fn claim_next_org_batch(
    pool: &PgPool,
    lease: Duration,
    coalesce_delay: Duration,
    batch_window: Duration,
) -> Result<Option<ClaimedBatch>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let org_id: Option<String> = sqlx::query_scalar(
        r#"SELECT o.id
             FROM organizations o
            WHERE EXISTS (
                SELECT 1
                  FROM sandbox_restart_notices n
                 WHERE n.org_id = o.id
                   AND n.status = 'pending'
                   AND n.next_attempt_at <= now()
                   AND (n.claimed_until IS NULL OR n.claimed_until <= now())
            )
              AND NOT EXISTS (
                SELECT 1
                  FROM sandbox_restart_notices n
                 WHERE n.org_id = o.id
                   AND n.status = 'pending'
                   AND n.claimed_until > now()
            )
              AND NOT EXISTS (
                SELECT 1
                  FROM sandbox_restart_notices n
                 WHERE n.org_id = o.id
                   AND n.status = 'sent'
                   AND n.sent_at > now() - make_interval(secs => $1)
            )
              AND (
                EXISTS (
                    SELECT 1
                      FROM sandbox_restart_notices n
                     WHERE n.org_id = o.id
                       AND n.status = 'pending'
                       AND n.attempts > 0
                       AND n.next_attempt_at <= now()
                       AND (n.claimed_until IS NULL OR n.claimed_until <= now())
                )
                OR (
                    SELECT MIN(n.created_at)
                      FROM sandbox_restart_notices n
                     WHERE n.org_id = o.id
                       AND n.status = 'pending'
                       AND (n.claimed_until IS NULL OR n.claimed_until <= now())
                ) <= now() - make_interval(secs => $2)
            )
            ORDER BY o.id
            LIMIT 1
              FOR UPDATE OF o SKIP LOCKED"#,
    )
    .bind(batch_window.as_secs_f64())
    .bind(coalesce_delay.as_secs_f64())
    .fetch_optional(&mut *tx)
    .await?;

    let Some(org_id) = org_id else {
        tx.commit().await?;
        return Ok(None);
    };

    let notices: Vec<ClaimedNotice> = sqlx::query_as(
        r#"WITH due AS (
               SELECT id
                 FROM sandbox_restart_notices
                WHERE org_id = $1
                  AND status = 'pending'
                  AND next_attempt_at <= now()
                  AND (claimed_until IS NULL OR claimed_until <= now())
                ORDER BY restarted_at ASC, id ASC
                LIMIT $2
           )
           UPDATE sandbox_restart_notices n
              SET attempts = n.attempts + 1,
                  claimed_until = now() + make_interval(secs => $3)
             FROM due
            WHERE n.id = due.id
        RETURNING n.id::text AS id, n.org_id, n.environment_id, n.cause, n.restarted_at, n.attempts"#,
    )
    .bind(&org_id)
    .bind(MAX_BATCH_ROWS)
    .bind(lease.as_secs_f64())
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;
    if notices.is_empty() {
        Ok(None)
    } else {
        Ok(Some(ClaimedBatch { org_id, notices }))
    }
}

/// Records the outcome of a claimed batch, fencing every row on its exact
/// claimed `attempts` count so a stalled sender cannot overwrite a newer claim.
pub async fn record_batch_result(
    pool: &PgPool,
    batch: &ClaimedBatch,
    outcome: &BatchOutcome,
) -> Result<RecordedBatch, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let mut updated_any = false;
    let mut retrying_any = false;
    let mut failed_any = false;

    for notice in &batch.notices {
        let rows = match outcome {
            BatchOutcome::Sent => {
                sqlx::query(
                    "UPDATE sandbox_restart_notices \
                        SET status = 'sent', sent_at = now(), claimed_until = NULL, last_error = NULL \
                      WHERE id = $1::uuid AND attempts = $2 AND status = 'pending'",
                )
                .bind(&notice.id)
                .bind(notice.attempts)
                .execute(&mut *tx)
                .await?
                .rows_affected()
            }
            BatchOutcome::Skipped => {
                sqlx::query(
                    "UPDATE sandbox_restart_notices \
                        SET status = 'skipped', claimed_until = NULL \
                      WHERE id = $1::uuid AND attempts = $2 AND status = 'pending'",
                )
                .bind(&notice.id)
                .bind(notice.attempts)
                .execute(&mut *tx)
                .await?
                .rows_affected()
            }
            BatchOutcome::Failed(err_reason) => match retry_delay(notice.attempts) {
                Some(delay) => {
                    let affected = sqlx::query(
                        "UPDATE sandbox_restart_notices \
                            SET claimed_until = NULL, last_error = $3, \
                                next_attempt_at = now() + make_interval(secs => $4) \
                          WHERE id = $1::uuid AND attempts = $2 AND status = 'pending'",
                    )
                    .bind(&notice.id)
                    .bind(notice.attempts)
                    .bind(err_reason)
                    .bind(delay.as_secs_f64())
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                    if affected > 0 {
                        retrying_any = true;
                    }
                    affected
                }
                None => {
                    let affected = sqlx::query(
                        "UPDATE sandbox_restart_notices \
                            SET status = 'failed', claimed_until = NULL, last_error = $3 \
                          WHERE id = $1::uuid AND attempts = $2 AND status = 'pending'",
                    )
                    .bind(&notice.id)
                    .bind(notice.attempts)
                    .bind(err_reason)
                    .execute(&mut *tx)
                    .await?
                    .rows_affected();
                    if affected > 0 {
                        failed_any = true;
                    }
                    affected
                }
            },
        };
        if rows > 0 {
            updated_any = true;
        }
    }

    tx.commit().await?;
    if !updated_any {
        return Ok(RecordedBatch::Superseded);
    }
    Ok(match outcome {
        BatchOutcome::Sent => RecordedBatch::Sent,
        BatchOutcome::Skipped => RecordedBatch::Skipped,
        BatchOutcome::Failed(_) => {
            if retrying_any {
                RecordedBatch::Retrying
            } else if failed_any {
                RecordedBatch::Failed
            } else {
                RecordedBatch::Superseded
            }
        }
    })
}

fn retry_delay(attempts: i32) -> Option<Duration> {
    if attempts >= MAX_ATTEMPTS {
        return None;
    }
    let index = usize::try_from(attempts.max(1) - 1).unwrap_or(0);
    Some(RETRY_DELAYS[index.min(RETRY_DELAYS.len() - 1)])
}

/// Starts this replica's unplanned-restart email sender: a pass every
/// [`POLL_INTERVAL`], for the life of the process.
pub fn spawn(pool: PgPool, mailer: Arc<dyn RestartNoticeMailer>, frontend_url: &str) {
    let frontend_url = frontend_url.to_owned();
    if !mailer.is_available() {
        tracing::info!(
            "sandbox restart email: delivery is not configured; unplanned restart notices will be skipped"
        );
    }
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            if let Err(error) = run_pass(&pool, mailer.as_ref(), &frontend_url).await {
                tracing::warn!(%error, "sandbox restart email pass failed");
            }
        }
    });
}

#[cfg(test)]
mod tests;
