use super::TestDatabase;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use codewire_email::{Email, Suppression};
use codewire_idp::operational_notice::worker::{OperationalNoticeMailer, PassReport, run_pass};

struct FakeOperationalMailer {
    suppressed: HashMap<String, Suppression>,
    sent: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl OperationalNoticeMailer for FakeOperationalMailer {
    fn is_available(&self) -> bool {
        true
    }

    async fn suppression(&self, address: &str) -> Suppression {
        self.suppressed
            .get(address)
            .copied()
            .unwrap_or(Suppression::NotSuppressed)
    }

    async fn send(&self, to: &str, email: &Email) -> anyhow::Result<()> {
        self.sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push((to.to_owned(), email.subject.clone()));
        Ok(())
    }
}

#[tokio::test]
async fn operational_notice_worker_skips_suppressed_delivers_valid_and_rolls_up_status() {
    let Some(db) = TestDatabase::create("opnotice").await else {
        return;
    };

    sqlx::query(
        "INSERT INTO users (id, email, email_verified, enabled, is_admin) VALUES \
         ('admin-1', 'admin@example.test', true, true, true), \
         ('u-ok', 'ok@example.test', true, true, false), \
         ('u-bounce', 'bounce@example.test', true, true, false)",
    )
    .execute(&db.pool)
    .await
    .unwrap();

    let notice_id: String = sqlx::query_scalar(
        "INSERT INTO admin_operational_notices \
         (id, created_by, created_by_email, category, audience_kind, subject, body, recipient_count) \
         VALUES (gen_random_uuid(), 'admin-1', 'admin@example.test', 'security', 'all_active_verified', \
                 'Security notice', 'Rotate your keys.', 2) \
         RETURNING id::text",
    )
    .fetch_one(&db.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO admin_operational_notice_deliveries (id, notice_id, user_id, recipient_email) VALUES \
         (gen_random_uuid(), $1::uuid, 'u-ok', 'ok@example.test'), \
         (gen_random_uuid(), $1::uuid, 'u-bounce', 'bounce@example.test')",
    )
    .bind(&notice_id)
    .execute(&db.pool)
    .await
    .unwrap();

    let mut suppressed = HashMap::new();
    suppressed.insert("bounce@example.test".into(), Suppression::Bounced);
    let mailer = FakeOperationalMailer {
        suppressed,
        sent: Mutex::new(Vec::new()),
    };

    let report = run_pass(&db.pool, &mailer, Duration::ZERO).await.unwrap();
    assert_eq!(
        report,
        PassReport {
            sent: 1,
            skipped_suppressed: 1,
            failed_or_retried: 0,
        }
    );

    {
        let sent = mailer
            .sent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(
            sent.as_slice(),
            &[("ok@example.test".to_owned(), "Security notice".to_owned())]
        );
    }

    let notice_status: String =
        sqlx::query_scalar("SELECT status FROM admin_operational_notices WHERE id = $1::uuid")
            .bind(&notice_id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
    assert_eq!(notice_status, "completed");

    let bounce_reason: Option<String> = sqlx::query_scalar(
        "SELECT suppression_reason FROM admin_operational_notice_deliveries \
          WHERE notice_id = $1::uuid AND recipient_email = 'bounce@example.test'",
    )
    .bind(&notice_id)
    .fetch_one(&db.pool)
    .await
    .unwrap();
    assert_eq!(bounce_reason.as_deref(), Some("bounce"));

    db.drop().await;
}
