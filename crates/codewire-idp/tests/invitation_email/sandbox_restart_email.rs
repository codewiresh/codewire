//! Synthetic database proof for unplanned Sandbox restart owner emails (#5997):
//! every enabled owner (and never non-owner members or disabled owners) gets
//! one HTML+plain-text email with escaped org/sandbox names, restart time,
//! cause, and dashboard link; simultaneous restarts coalesce and restarts
//! within 10 minutes batch into one email (deduplicating restart loops);
//! failing delivery retries a bounded number of times; concurrent replicas
//! never double-claim an organization; disabled delivery, deleting orgs, and
//! deleted Sandboxes send nothing.

use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use codewire_email::Email;
use codewire_idp::sandbox_restart_email::{
    BATCH_WINDOW, COALESCE_DELAY, MAX_ATTEMPTS, PassReport, RestartNoticeMailer,
    claim_next_org_batch, run_pass, run_pass_with_windows,
};

use super::{FRONTEND, TestDatabase};

#[derive(Clone, Debug)]
struct Sent {
    to: String,
    subject: String,
    html: String,
    text: String,
}

#[derive(Default)]
struct Mailer {
    available: bool,
    failing: bool,
    sent: Mutex<Vec<Sent>>,
}

impl Mailer {
    fn working() -> Self {
        Self {
            available: true,
            ..Self::default()
        }
    }

    fn sent(&self) -> Vec<Sent> {
        self.sent.lock().unwrap().clone()
    }
}

#[async_trait]
impl RestartNoticeMailer for Mailer {
    fn is_available(&self) -> bool {
        self.available
    }

    async fn send(&self, to: &str, email: &Email) -> anyhow::Result<()> {
        self.sent.lock().unwrap().push(Sent {
            to: to.into(),
            subject: email.subject.clone(),
            html: email.html(),
            text: email.text(),
        });
        if self.failing {
            anyhow::bail!("SES email request failed with HTTP 503 (Throttled)");
        }
        Ok(())
    }
}

impl TestDatabase {
    async fn seed_sandbox(&self, env_id: &str, org_id: &str, created_by: &str, name: Option<&str>) {
        sqlx::query(
            "INSERT INTO environments \
             (id, org_id, created_by, preset_id, type, name, state, desired_state, project_spec) \
             VALUES ($1, $2, $3, NULL, 'sandbox', $4, 'running', 'started', \
                     '{\"schema_version\":1,\"working_directory\":\"/workspace\"}'::jsonb)",
        )
        .bind(env_id)
        .bind(org_id)
        .bind(created_by)
        .bind(name)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn queue_restart(&self, org_id: &str, env_id: &str, cause: &str) {
        sqlx::query(
            "INSERT INTO sandbox_restart_notices (org_id, environment_id, cause, restarted_at) \
             VALUES ($1, $2, $3, now())",
        )
        .bind(org_id)
        .bind(env_id)
        .bind(cause)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    async fn make_restarts_past_coalesce(&self) {
        sqlx::query(
            "UPDATE sandbox_restart_notices \
                SET created_at = now() - interval '60 seconds', \
                    next_attempt_at = now() \
              WHERE status = 'pending'",
        )
        .execute(&self.pool)
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn unplanned_restart_emails_every_enabled_owner_with_escaped_names_and_link() {
    let Some(db) = TestDatabase::create("restart_owners").await else {
        return;
    };
    sqlx::raw_sql(
        "UPDATE organizations \
            SET name = E'<b>Acme</b> & Co\\r\\nBcc: eve@example.test' \
          WHERE id = 'org'; \
         INSERT INTO users (id, email, name, enabled) VALUES \
           ('owner-a', 'owner-a@example.test', 'Alice', true), \
           ('owner-b', 'owner-b@example.test', 'Bob', true), \
           ('owner-disabled', 'disabled@example.test', 'Disabled', false), \
           ('member-c', 'member@example.test', 'Carol', true); \
         INSERT INTO org_members (id, org_id, user_id, role) VALUES \
           ('m-a', 'org', 'owner-a', 'owner'), \
           ('m-b', 'org', 'owner-b', 'owner'), \
           ('m-d', 'org', 'owner-disabled', 'owner'), \
           ('m-c', 'org', 'member-c', 'member');",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    db.seed_sandbox(
        "env-hostile",
        "org",
        "member-c",
        Some("<script>alert(1)</script>\r\nSubject: evil"),
    )
    .await;
    db.queue_restart("org", "env-hostile", "runtime_replaced")
        .await;
    db.make_restarts_past_coalesce().await;

    let mailer = Mailer::working();
    let report = run_pass(&db.pool, &mailer, FRONTEND).await.unwrap();
    assert_eq!(
        report,
        PassReport {
            sent_batches: 1,
            sent_emails: 2,
            ..PassReport::default()
        }
    );

    let sent = mailer.sent();
    let recipients: Vec<&str> = sent.iter().map(|m| m.to.as_str()).collect();
    assert_eq!(recipients, ["owner-a@example.test", "owner-b@example.test"]);
    for email in &sent {
        assert!(
            !email.subject.chars().any(char::is_control),
            "{}",
            email.subject
        );
        assert!(
            email.subject.ends_with("restarted on its own"),
            "{}",
            email.subject
        );
        assert!(!email.html.contains("<script>"), "{}", email.html);
        assert!(!email.html.contains("<b>Acme</b>"), "{}", email.html);
        assert!(
            email.html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
            "{}",
            email.html
        );
        assert!(
            email.html.contains("&lt;b&gt;Acme&lt;/b&gt; &amp; Co"),
            "{}",
            email.html
        );
        assert!(
            email.text.contains("its runtime was replaced"),
            "{}",
            email.text
        );
        assert!(email.text.contains("env-hostile"), "{}", email.text);
        assert!(
            email
                .text
                .contains("https://app.codewire.test/acme/env-hostile/"),
            "{}",
            email.text
        );
    }

    // Re-running sends nothing more.
    let again = run_pass(&db.pool, &mailer, FRONTEND).await.unwrap();
    assert_eq!(again, PassReport::default());
    assert_eq!(mailer.sent().len(), 2);
    db.drop().await;
}

#[tokio::test]
async fn multiple_restarts_coalesce_and_ten_minute_window_batches_restart_loops() {
    let Some(db) = TestDatabase::create("restart_batch").await else {
        return;
    };
    sqlx::raw_sql(
        "INSERT INTO users (id, email, name, enabled) VALUES \
           ('owner-a', 'owner@example.test', 'Alice', true); \
         INSERT INTO org_members (id, org_id, user_id, role) VALUES \
           ('m-a', 'org', 'owner-a', 'owner');",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    db.seed_sandbox("env-1", "org", "owner-a", Some("app"))
        .await;
    db.seed_sandbox("env-2", "org", "owner-a", Some("api"))
        .await;
    db.seed_sandbox("env-3", "org", "owner-a", Some("worker"))
        .await;

    db.queue_restart("org", "env-1", "runtime_replaced").await;
    db.queue_restart("org", "env-2", "pod_failed").await;
    db.queue_restart("org", "env-3", "node_lost").await;

    let mailer = Mailer::working();
    // Freshly inserted notices wait for the coalesce window.
    let waiting = run_pass(&db.pool, &mailer, FRONTEND).await.unwrap();
    assert_eq!(waiting, PassReport::default());
    assert!(mailer.sent().is_empty());

    // Once past coalesce, all 3 Sandboxes share ONE email.
    db.make_restarts_past_coalesce().await;
    let first = run_pass(&db.pool, &mailer, FRONTEND).await.unwrap();
    assert_eq!(
        first,
        PassReport {
            sent_batches: 1,
            sent_emails: 1,
            ..PassReport::default()
        }
    );
    let sent = mailer.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].subject,
        "3 Sandboxes in Acme & Co restarted on their own"
    );
    assert!(sent[0].text.contains("app (env-1)"));
    assert!(sent[0].text.contains("api (env-2)"));
    assert!(sent[0].text.contains("worker (env-3)"));
    assert!(sent[0].text.contains("https://app.codewire.test/acme/"));

    // Crash loop on `app`: 3 more restarts within the 10-minute window are held.
    for _ in 0..3 {
        db.queue_restart("org", "env-1", "pod_failed").await;
    }
    db.make_restarts_past_coalesce().await;
    let cooled = run_pass(&db.pool, &mailer, FRONTEND).await.unwrap();
    assert_eq!(cooled, PassReport::default());
    assert_eq!(mailer.sent().len(), 1, "10-minute window prevents spam");

    // Once the 10-minute window elapses, all 3 loop restarts collapse into 1 email.
    sqlx::query(
        "UPDATE sandbox_restart_notices \
            SET sent_at = now() - interval '11 minutes' \
          WHERE status = 'sent'",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let second = run_pass(&db.pool, &mailer, FRONTEND).await.unwrap();
    assert_eq!(
        second,
        PassReport {
            sent_batches: 1,
            sent_emails: 1,
            ..PassReport::default()
        }
    );
    let sent = mailer.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].subject, "app restarted on its own");
    assert!(
        sent[1].text.contains("restarted 3 times"),
        "{}",
        sent[1].text
    );
    assert!(sent[1].text.contains("Restarts: 3"), "{}", sent[1].text);
    db.drop().await;
}

#[tokio::test]
async fn failing_mailer_retries_and_concurrent_replicas_claim_once() {
    let Some(db) = TestDatabase::create("restart_retry_concurrency").await else {
        return;
    };
    sqlx::raw_sql(
        "INSERT INTO users (id, email, name, enabled) VALUES \
           ('owner-a', 'owner@example.test', 'Alice', true); \
         INSERT INTO org_members (id, org_id, user_id, role) VALUES \
           ('m-a', 'org', 'owner-a', 'owner');",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    db.seed_sandbox("env-fail", "org", "owner-a", Some("app"))
        .await;
    db.queue_restart("org", "env-fail", "configuration_changed")
        .await;
    db.make_restarts_past_coalesce().await;

    // Concurrent claims against the same org: only one replica wins.
    let (a, b) = tokio::join!(
        claim_next_org_batch(
            &db.pool,
            Duration::from_secs(60),
            COALESCE_DELAY,
            BATCH_WINDOW
        ),
        claim_next_org_batch(
            &db.pool,
            Duration::from_secs(60),
            COALESCE_DELAY,
            BATCH_WINDOW
        ),
    );
    let claimed_count = usize::from(a.unwrap().is_some()) + usize::from(b.unwrap().is_some());
    assert_eq!(claimed_count, 1, "only one replica may claim an org batch");

    // Reset the claim so the retry loop tests all MAX_ATTEMPTS attempts cleanly.
    sqlx::query(
        "UPDATE sandbox_restart_notices \
            SET attempts = 0, claimed_until = NULL, next_attempt_at = now()",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    let mailer = Mailer {
        available: true,
        failing: true,
        ..Mailer::default()
    };
    for attempt in 1..=MAX_ATTEMPTS {
        let report =
            run_pass_with_windows(&db.pool, &mailer, FRONTEND, Duration::ZERO, BATCH_WINDOW)
                .await
                .unwrap();
        if attempt < MAX_ATTEMPTS {
            assert_eq!(
                report,
                PassReport {
                    retrying: 1,
                    ..PassReport::default()
                }
            );
            db.make_restarts_past_coalesce().await;
        } else {
            assert_eq!(
                report,
                PassReport {
                    failed: 1,
                    ..PassReport::default()
                }
            );
        }
    }
    let (status, attempts, last_error): (String, i32, Option<String>) = sqlx::query_as(
        "SELECT status, attempts, last_error \
         FROM sandbox_restart_notices WHERE environment_id = 'env-fail'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(status, "failed");
    assert_eq!(attempts, MAX_ATTEMPTS);
    assert!(
        last_error
            .as_deref()
            .is_some_and(|e| e.contains("HTTP 503")),
        "{last_error:?}"
    );
    db.drop().await;
}

#[tokio::test]
async fn disabled_mailer_and_deleted_sandbox_send_nothing() {
    let Some(db) = TestDatabase::create("restart_skip").await else {
        return;
    };
    sqlx::raw_sql(
        "INSERT INTO users (id, email, name, enabled) VALUES \
           ('owner-a', 'owner@example.test', 'Alice', true); \
         INSERT INTO org_members (id, org_id, user_id, role) VALUES \
           ('m-a', 'org', 'owner-a', 'owner');",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    db.seed_sandbox("env-gone", "org", "owner-a", Some("gone"))
        .await;
    db.queue_restart("org", "env-gone", "pod_failed").await;
    // Deleting the Sandbox cascades its queued notice.
    sqlx::query("DELETE FROM environments WHERE id = 'env-gone'")
        .execute(&db.pool)
        .await
        .unwrap();
    let mailer = Mailer::working();
    let report = run_pass_with_windows(&db.pool, &mailer, FRONTEND, Duration::ZERO, BATCH_WINDOW)
        .await
        .unwrap();
    assert_eq!(report, PassReport::default());
    assert!(mailer.sent().is_empty());

    // Disabled delivery marks pending notices skipped.
    db.seed_sandbox("env-skip", "org", "owner-a", Some("skip"))
        .await;
    db.queue_restart("org", "env-skip", "pod_failed").await;
    let disabled = Mailer::default();
    let report = run_pass(&db.pool, &disabled, FRONTEND).await.unwrap();
    assert_eq!(
        report,
        PassReport {
            skipped: 1,
            ..PassReport::default()
        }
    );
    let status: String = sqlx::query_scalar(
        "SELECT status FROM sandbox_restart_notices WHERE environment_id = 'env-skip'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(status, "skipped");

    // An expired-lease row is also skipped cleanly (clearing `claimed_until`
    // to satisfy `sandbox_restart_notices_claim_check`), while a row with an
    // active lease stays pending.
    db.seed_sandbox("env-expired", "org", "owner-a", Some("expired"))
        .await;
    db.seed_sandbox("env-active", "org", "owner-a", Some("active"))
        .await;
    db.queue_restart("org", "env-expired", "pod_failed").await;
    db.queue_restart("org", "env-active", "pod_failed").await;
    sqlx::raw_sql(
        "UPDATE sandbox_restart_notices \
            SET attempts = 1, claimed_until = now() - interval '5 seconds' \
          WHERE environment_id = 'env-expired'; \
         UPDATE sandbox_restart_notices \
            SET attempts = 1, claimed_until = now() + interval '60 seconds' \
          WHERE environment_id = 'env-active';",
    )
    .execute(&db.pool)
    .await
    .unwrap();
    let report = run_pass(&db.pool, &disabled, FRONTEND).await.unwrap();
    assert_eq!(
        report,
        PassReport {
            skipped: 1,
            ..PassReport::default()
        }
    );
    let (expired_status, expired_claimed): (String, bool) = sqlx::query_as(
        "SELECT status, claimed_until IS NOT NULL \
           FROM sandbox_restart_notices WHERE environment_id = 'env-expired'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(
        (expired_status.as_str(), expired_claimed),
        ("skipped", false)
    );
    let (active_status, active_claimed): (String, bool) = sqlx::query_as(
        "SELECT status, claimed_until IS NOT NULL \
           FROM sandbox_restart_notices WHERE environment_id = 'env-active'",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!((active_status.as_str(), active_claimed), ("pending", true));
    db.drop().await;
}
