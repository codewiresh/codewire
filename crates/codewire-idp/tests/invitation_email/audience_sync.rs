//! Synthetic database proof for the Liminal CMS audience sync outbox worker
//! and daily reconciler.

use std::sync::Mutex;

use async_trait::async_trait;
use codewire_idp::audience_sync::{
    AudienceSyncError, LiminalSyncClient, SyncSubscriber, SyncUpsertResult, UnsubscribeEvent,
    UnsubscribePage, UnsubscribeReason, run_outbox_pass, run_reconcile_pass,
};
use time::OffsetDateTime;

use super::TestDatabase;

#[derive(Default)]
struct RecordingLiminal {
    upserts: Mutex<Vec<Vec<SyncSubscriber>>>,
    removes: Mutex<Vec<Vec<String>>>,
    unsubscribe_pages: Mutex<Vec<UnsubscribePage>>,
    fail_upserts: Mutex<bool>,
}

impl RecordingLiminal {
    fn with_unsubscribes(pages: Vec<UnsubscribePage>) -> Self {
        Self {
            unsubscribe_pages: Mutex::new(pages),
            ..Default::default()
        }
    }
}

#[async_trait]
impl LiminalSyncClient for RecordingLiminal {
    async fn upsert_subscribers(
        &self,
        subscribers: &[SyncSubscriber],
    ) -> Result<SyncUpsertResult, AudienceSyncError> {
        if *self.fail_upserts.lock().unwrap() {
            return Err(AudienceSyncError::HttpStatus {
                status: 503,
                detail: "service unavailable".to_owned(),
            });
        }
        self.upserts.lock().unwrap().push(subscribers.to_vec());
        Ok(SyncUpsertResult {
            upserted: u64::try_from(subscribers.len()).unwrap_or(0),
            skipped_unsubscribed: 0,
            skipped_suppressed: 0,
        })
    }

    async fn remove_subscribers(&self, emails: &[String]) -> Result<(), AudienceSyncError> {
        self.removes.lock().unwrap().push(emails.to_vec());
        Ok(())
    }

    async fn fetch_unsubscribes(
        &self,
        _since: Option<OffsetDateTime>,
        _cursor: Option<&str>,
    ) -> Result<UnsubscribePage, AudienceSyncError> {
        let mut pages = self.unsubscribe_pages.lock().unwrap();
        if pages.is_empty() {
            Ok(UnsubscribePage::default())
        } else {
            Ok(pages.remove(0))
        }
    }
}

#[tokio::test]
async fn outbox_worker_and_reconciler_enforce_opt_out_preservation() {
    let Some(db) = TestDatabase::create("audience_sync").await else {
        return;
    };
    let pool = &db.pool;

    // Seed users covering every eligibility case.
    sqlx::query(
        "INSERT INTO users (id, email, email_verified, enabled, marketing_opt_in) VALUES \
         ('u-active', 'active@example.test', true, true, true), \
         ('u-unsub-remote', 'remote-unsub@example.test', true, true, true), \
         ('u-unverified', 'unverified@example.test', false, true, true), \
         ('u-opted-out', 'optedout@example.test', true, true, false), \
         ('u-disabled', 'disabled@example.test', true, false, true)",
    )
    .execute(pool)
    .await
    .unwrap();

    let mock = RecordingLiminal::with_unsubscribes(vec![UnsubscribePage {
        events: vec![UnsubscribeEvent {
            email: "remote-unsub@example.test".to_owned(),
            reason: UnsubscribeReason::Unsubscribe,
            occurred_at: OffsetDateTime::new_utc(
                time::Date::from_calendar_date(2026, time::Month::December, 19).unwrap(),
                time::Time::from_hms(15, 0, 0).unwrap(),
            ),
        }],
        next_cursor: None,
    }]);

    // Outbox pass drains the 2 initial eligible inserts (u-active, u-unsub-remote).
    let drained = run_outbox_pass(pool, &mock).await.unwrap();
    assert_eq!(drained, 2);
    assert_eq!(mock.upserts.lock().unwrap().len(), 2);

    // Reconcile pulls the remote unsubscribe, flips u-unsub-remote to marketing_opt_in = false
    // WITHOUT enqueuing a redundant remove, and pushes ONLY u-active.
    mock.upserts.lock().unwrap().clear();
    let report = run_reconcile_pass(pool, &mock).await.unwrap();
    assert_eq!(report.unsubscribes_pulled, 1);
    assert_eq!(report.users_opted_out, 1);
    assert_eq!(report.eligible_pushed, 1);

    let pushed: Vec<String> = mock
        .upserts
        .lock()
        .unwrap()
        .iter()
        .flatten()
        .map(|s| s.email.clone())
        .collect();
    assert_eq!(pushed, vec!["active@example.test".to_owned()]);

    let pending_outbox: i64 =
        sqlx::query_scalar("SELECT count(*) FROM audience_sync_outbox WHERE status = 'pending'")
            .fetch_one(pool)
            .await
            .unwrap();
    assert_eq!(
        pending_outbox, 0,
        "reverse-synced unsubscribe must not enqueue a redundant remove"
    );

    let (opt_in, unsub_at): (bool, Option<OffsetDateTime>) = sqlx::query_as(
        "SELECT marketing_opt_in, marketing_unsubscribed_at FROM users WHERE id = 'u-unsub-remote'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(!opt_in);
    assert!(unsub_at.is_some());

    // Subsequent outbox failure retries with backoff and does not mark done.
    *mock.fail_upserts.lock().unwrap() = true;
    sqlx::query("UPDATE users SET email = 'active2@example.test' WHERE id = 'u-active'")
        .execute(pool)
        .await
        .unwrap();
    let drained_on_err = run_outbox_pass(pool, &mock).await.unwrap();
    // Remove of old email succeeds (1), upsert of new email fails and is retried.
    assert_eq!(drained_on_err, 1);
    let retry_status: String = sqlx::query_scalar(
        "SELECT status FROM audience_sync_outbox WHERE email = 'active2@example.test'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(retry_status, "pending");

    db.drop().await;
}
