//! Synthetic database proof for the account-suspension Sandbox stop email
//! outbox (#6107).

use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use codewire_email::Email;
use codewire_idp::sandbox_suspension_email::{
    MAX_ATTEMPTS, PassReport, SuspensionNoticeMailer, run_pass_with_delay,
};
use sqlx::PgPool;

use super::{FRONTEND, TestDatabase};

struct RecordingMailer {
    available: bool,
    fail_with: Option<String>,
    sent: Mutex<Vec<(String, Email)>>,
}

impl RecordingMailer {
    fn ok() -> Self {
        Self {
            available: true,
            fail_with: None,
            sent: Mutex::new(Vec::new()),
        }
    }

    fn unavailable() -> Self {
        Self {
            available: false,
            fail_with: None,
            sent: Mutex::new(Vec::new()),
        }
    }

    fn failing(message: &str) -> Self {
        Self {
            available: true,
            fail_with: Some(message.to_owned()),
            sent: Mutex::new(Vec::new()),
        }
    }

    fn sent(&self) -> Vec<(String, Email)> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl SuspensionNoticeMailer for RecordingMailer {
    fn is_available(&self) -> bool {
        self.available
    }

    async fn send(&self, to: &str, email: &Email) -> anyhow::Result<()> {
        if let Some(err) = &self.fail_with {
            anyhow::bail!("{err}");
        }
        self.sent
            .lock()
            .unwrap()
            .push((to.to_owned(), email.clone()));
        Ok(())
    }
}

async fn seed_user(pool: &PgPool, id: &str, email: &str, enabled: bool, suspended: bool) {
    sqlx::query(
        "INSERT INTO users (id, email, enabled, suspended_at) \
         VALUES ($1, $2, $3, CASE WHEN $4 THEN NOW() ELSE NULL END)",
    )
    .bind(id)
    .bind(email)
    .bind(enabled)
    .bind(suspended)
    .execute(pool)
    .await
    .unwrap();
}

async fn seed_org(
    pool: &PgPool,
    id: &str,
    name: &str,
    slug: &str,
    created_by: &str,
    suspended: bool,
) {
    sqlx::query(
        "INSERT INTO organizations (id, name, slug, created_by, suspended_at, suspended_for) \
         VALUES ($1, $2, $3, $4, CASE WHEN $5 THEN NOW() ELSE NULL END, CASE WHEN $5 THEN $4 ELSE NULL END)",
    )
    .bind(id)
    .bind(name)
    .bind(slug)
    .bind(created_by)
    .bind(suspended)
    .execute(pool)
    .await
    .unwrap();
}

async fn seed_member(pool: &PgPool, org_id: &str, user_id: &str, role: &str) {
    sqlx::query(
        "INSERT INTO org_members (id, org_id, user_id, role) \
         VALUES ($1 || '-' || $2, $1, $2, $3)",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(role)
    .execute(pool)
    .await
    .unwrap();
}

async fn seed_env(
    pool: &PgPool,
    id: &str,
    org_id: &str,
    created_by: &str,
    name: &str,
    visibility: &str,
) {
    sqlx::query(
        "INSERT INTO environments \
         (id, org_id, created_by, type, name, state, desired_state, stop_reason, visibility, project_spec) \
         VALUES ($1, $2, $3, 'sandbox', $4, 'stopped', 'stopped', 'suspended', $5, '{}'::jsonb)",
    )
    .bind(id)
    .bind(org_id)
    .bind(created_by)
    .bind(name)
    .bind(visibility)
    .execute(pool)
    .await
    .unwrap();
}

async fn enqueue_notice(pool: &PgPool, org_id: &str, env_id: &str) {
    sqlx::query(
        "INSERT INTO sandbox_suspension_notices (org_id, environment_id, stopped_at) \
         VALUES ($1, $2, NOW())",
    )
    .bind(org_id)
    .bind(env_id)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn suspension_email_notifies_only_enabled_affected_members_and_scopes_private_sandboxes() {
    let Some(db) = TestDatabase::create("susp_scope").await else {
        return;
    };
    let pool = &db.pool;

    // Sole-owned suspended org with:
    // - suspended_owner (disabled/suspended) -> must NOT be emailed
    // - member_a (enabled) -> created private env-a
    // - member_b (enabled) -> granted access to private env-b (created by owner)
    // - member_c (enabled) -> unrelated to private env-a and env-b, only sees org-visible env-c
    seed_user(pool, "owner", "owner@example.test", false, true).await;
    seed_user(pool, "member-a", "alice@example.test", true, false).await;
    seed_user(pool, "member-b", "bob@example.test", true, false).await;
    seed_user(pool, "member-c", "carol@example.test", true, false).await;

    seed_org(pool, "sole-org", "Sole Org", "sole-org", "owner", true).await;
    seed_member(pool, "sole-org", "owner", "owner").await;
    seed_member(pool, "sole-org", "member-a", "member").await;
    seed_member(pool, "sole-org", "member-b", "member").await;
    seed_member(pool, "sole-org", "member-c", "member").await;

    seed_env(
        pool,
        "env-a",
        "sole-org",
        "member-a",
        "alice-box",
        "private",
    )
    .await;
    seed_env(pool, "env-b", "sole-org", "owner", "shared-box", "private").await;
    seed_env(
        pool,
        "env-c",
        "sole-org",
        "owner",
        "team-box",
        "organization",
    )
    .await;

    sqlx::query(
        "INSERT INTO environment_access (environment_id, user_id, permission, granted_by) \
         VALUES ('env-b', 'member-b', 'operator', 'owner')",
    )
    .execute(pool)
    .await
    .unwrap();

    enqueue_notice(pool, "sole-org", "env-a").await;
    enqueue_notice(pool, "sole-org", "env-b").await;
    enqueue_notice(pool, "sole-org", "env-c").await;

    // Shared org (NOT suspended): suspended owner created env-shared; enabled co-owner gets emailed.
    seed_user(pool, "coowner", "coowner@example.test", true, false).await;
    seed_org(
        pool,
        "shared-org",
        "Shared Org",
        "shared-org",
        "owner",
        false,
    )
    .await;
    seed_member(pool, "shared-org", "owner", "owner").await;
    seed_member(pool, "shared-org", "coowner", "owner").await;
    seed_env(
        pool,
        "env-shared",
        "shared-org",
        "owner",
        "creator-box",
        "private",
    )
    .await;
    enqueue_notice(pool, "shared-org", "env-shared").await;

    let mailer = RecordingMailer::ok();
    let report = run_pass_with_delay(pool, &mailer, FRONTEND, Duration::ZERO)
        .await
        .unwrap();
    assert_eq!(
        report,
        PassReport {
            skipped: 0,
            sent_batches: 2,
            sent_emails: 4,
            retrying: 0,
            failed: 0,
            superseded: 0,
        }
    );

    let sent = mailer.sent();
    let email_for = |addr: &str| {
        sent.iter()
            .find(|(to, _)| to == addr)
            .map(|(_, email)| email.clone())
    };
    assert!(email_for("owner@example.test").is_none());

    let alice = email_for("alice@example.test")
        .expect("alice notified")
        .text();
    assert!(alice.contains("alice-box"));
    assert!(alice.contains("team-box"));
    assert!(!alice.contains("shared-box"));

    let bob = email_for("bob@example.test").expect("bob notified").text();
    assert!(bob.contains("shared-box"));
    assert!(bob.contains("team-box"));
    assert!(!bob.contains("alice-box"));

    let carol = email_for("carol@example.test")
        .expect("carol notified")
        .text();
    assert!(carol.contains("team-box"));
    assert!(!carol.contains("alice-box"));
    assert!(!carol.contains("shared-box"));

    let coowner = email_for("coowner@example.test")
        .expect("co-owner notified")
        .text();
    assert!(coowner.contains("creator-box"));
    assert!(coowner.contains("creator's account was suspended"));
}

#[tokio::test]
async fn suspension_email_skips_when_unavailable_and_retries_until_failed() {
    let Some(db) = TestDatabase::create("susp_retry").await else {
        return;
    };
    let pool = &db.pool;

    seed_user(pool, "owner", "owner@example.test", false, true).await;
    seed_user(pool, "member", "member@example.test", true, false).await;
    seed_org(pool, "org-1", "Org 1", "org-1", "owner", true).await;
    seed_member(pool, "org-1", "owner", "owner").await;
    seed_member(pool, "org-1", "member", "member").await;
    seed_env(pool, "env-skip", "org-1", "member", "skip-box", "private").await;
    enqueue_notice(pool, "org-1", "env-skip").await;

    let report = run_pass_with_delay(
        pool,
        &RecordingMailer::unavailable(),
        FRONTEND,
        Duration::ZERO,
    )
    .await
    .unwrap();
    assert_eq!(report.skipped, 1);
    let status: String = sqlx::query_scalar(
        "SELECT status FROM sandbox_suspension_notices WHERE environment_id = 'env-skip'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(status, "skipped");

    seed_env(pool, "env-fail", "org-1", "member", "fail-box", "private").await;
    enqueue_notice(pool, "org-1", "env-fail").await;
    let failing = RecordingMailer::failing("smtp down");

    for attempt in 1..=MAX_ATTEMPTS {
        sqlx::query(
            "UPDATE sandbox_suspension_notices \
                SET next_attempt_at = NOW() - interval '1 second' \
              WHERE environment_id = 'env-fail'",
        )
        .execute(pool)
        .await
        .unwrap();
        let report = run_pass_with_delay(pool, &failing, FRONTEND, Duration::ZERO)
            .await
            .unwrap();
        if attempt < MAX_ATTEMPTS {
            assert_eq!(report.retrying, 1, "attempt {attempt}");
        } else {
            assert_eq!(report.failed, 1, "attempt {attempt}");
        }
    }

    let (status, attempts): (String, i32) = sqlx::query_as(
        "SELECT status, attempts FROM sandbox_suspension_notices WHERE environment_id = 'env-fail'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(status, "failed");
    assert_eq!(attempts, MAX_ATTEMPTS);
}
