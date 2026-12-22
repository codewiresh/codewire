//! Throttled sliding-expiry resolution for browser session cookies.
//!
//! Validating a session cookie starts with a plain indexed read of `sessions`
//! joined to `users`. The row is updated only when its stored `expires_at` is
//! at least [`SESSION_EXPIRY_SLIDE_THROTTLE`] behind `NOW() + SESSION_DURATION`,
//! keeping steady-state authenticated traffic free of per-request row locks and
//! WAL flushes while preserving sliding expiry within the throttle window.

use sqlx::PgPool;
use time::{Duration, PrimitiveDateTime};

use super::SESSION_DURATION;

/// Minimum expiry advance required before a session validation writes the
/// `sessions` row (one-tenth of [`SESSION_DURATION`]: 48 minutes).
///
/// Requests whose stored expiry is already closer than this to
/// `NOW() + SESSION_DURATION` stay plain indexed reads. A session therefore
/// expires at most this much earlier than an unthrottled slide.
pub const SESSION_EXPIRY_SLIDE_THROTTLE: Duration = Duration::minutes(48);

/// Remaining lifetime at or below which a live session slides its expiry.
pub const SESSION_EXPIRY_REFRESH_CUTOFF_SECS: i64 =
    SESSION_DURATION.whole_seconds() - SESSION_EXPIRY_SLIDE_THROTTLE.whole_seconds();

/// A live browser session resolved for product authentication.
///
/// Selects only the minimal `sessions` columns (`id`, `user_id`, `expires_at`,
/// `token_hash`) granted to restricted database roles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBrowserSession {
    pub session_id: String,
    pub user_id: String,
    pub is_admin: bool,
    pub expires_at: PrimitiveDateTime,
}

/// A live browser session resolved for the IdP's `/api/auth/get-session`
/// endpoint, which additionally reads `two_factor_setup_skipped_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdpBrowserSession {
    pub session_id: String,
    pub user_id: String,
    pub expires_at: PrimitiveDateTime,
    pub two_factor_setup_skipped: bool,
}

#[derive(sqlx::FromRow)]
struct SessionLookupRow {
    session_id: String,
    user_id: String,
    is_admin: bool,
    expires_at: PrimitiveDateTime,
    current_time: PrimitiveDateTime,
}

#[derive(sqlx::FromRow)]
struct IdpSessionLookupRow {
    session_id: String,
    user_id: String,
    expires_at: PrimitiveDateTime,
    two_factor_setup_skipped: bool,
    current_time: PrimitiveDateTime,
}

/// Reports whether a live session whose stored expiry is `expires_at` at `now`
/// has moved past `throttle` and should be extended to `now + duration`.
///
/// Expired sessions (`expires_at <= now`) and sessions whose expiry is already
/// within `throttle` of `now + duration` (or beyond it) return `false`.
pub fn should_slide_session_expiry(
    expires_at: PrimitiveDateTime,
    now: PrimitiveDateTime,
    duration: Duration,
    throttle: Duration,
) -> bool {
    if expires_at <= now {
        return false;
    }
    let target_expiry = now + duration;
    target_expiry - expires_at >= throttle
}

async fn slide_session_expiry_if_needed(
    pool: &PgPool,
    session_id: &str,
    expires_at: PrimitiveDateTime,
    current_time: PrimitiveDateTime,
) -> Result<PrimitiveDateTime, sqlx::Error> {
    if !should_slide_session_expiry(
        expires_at,
        current_time,
        SESSION_DURATION,
        SESSION_EXPIRY_SLIDE_THROTTLE,
    ) {
        return Ok(expires_at);
    }

    // Re-check the cutoff predicate in SQL so concurrent requests arriving
    // together at the boundary coalesce to a single row update.
    let refreshed: Option<PrimitiveDateTime> = sqlx::query_scalar(
        r#"
        UPDATE sessions AS session
           SET expires_at = GREATEST(
                   session.expires_at,
                   NOW() + ($2::bigint * interval '1 second')
               ),
               updated_at = NOW()
          FROM users AS user_account
         WHERE session.id = $1
           AND session.expires_at > NOW()
           AND session.expires_at <= NOW() + ($3::bigint * interval '1 second')
           AND session.user_id = user_account.id
           AND user_account.enabled
         RETURNING session.expires_at
        "#,
    )
    .bind(session_id)
    .bind(SESSION_DURATION.whole_seconds())
    .bind(SESSION_EXPIRY_REFRESH_CUTOFF_SECS)
    .fetch_optional(pool)
    .await?;

    Ok(refreshed.unwrap_or(expires_at))
}

/// Resolve an enabled account's live browser session by `token_hash` and
/// extend its sliding expiry only when it is past
/// [`SESSION_EXPIRY_SLIDE_THROTTLE`].
pub async fn resolve_browser_session(
    pool: &PgPool,
    token_hash: &str,
) -> Result<Option<ResolvedBrowserSession>, sqlx::Error> {
    let row: Option<SessionLookupRow> = sqlx::query_as(
        r#"
        SELECT session.id AS session_id,
               session.user_id,
               COALESCE(user_account.is_admin, false) AS is_admin,
               session.expires_at,
               NOW()::timestamp AS current_time
          FROM sessions AS session
          JOIN users AS user_account ON user_account.id = session.user_id
         WHERE session.token_hash = $1
           AND session.expires_at > NOW()
           AND user_account.enabled
        "#,
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let expires_at =
        slide_session_expiry_if_needed(pool, &row.session_id, row.expires_at, row.current_time)
            .await?;

    Ok(Some(ResolvedBrowserSession {
        session_id: row.session_id,
        user_id: row.user_id,
        is_admin: row.is_admin,
        expires_at,
    }))
}

/// Resolve an enabled account's live browser session for the IdP, including
/// `two_factor_setup_skipped_at`, with the same throttled sliding-expiry
/// policy as [`resolve_browser_session`].
pub async fn resolve_idp_browser_session(
    pool: &PgPool,
    token_hash: &str,
) -> Result<Option<ResolvedIdpBrowserSession>, sqlx::Error> {
    let row: Option<IdpSessionLookupRow> = sqlx::query_as(
        r#"
        SELECT session.id AS session_id,
               session.user_id,
               session.expires_at,
               session.two_factor_setup_skipped_at IS NOT NULL AS two_factor_setup_skipped,
               NOW()::timestamp AS current_time
          FROM sessions AS session
          JOIN users AS user_account ON user_account.id = session.user_id
         WHERE session.token_hash = $1
           AND session.expires_at > NOW()
           AND user_account.enabled
        "#,
    )
    .bind(token_hash)
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let expires_at =
        slide_session_expiry_if_needed(pool, &row.session_id, row.expires_at, row.current_time)
            .await?;

    Ok(Some(ResolvedIdpBrowserSession {
        session_id: row.session_id,
        user_id: row.user_id,
        expires_at,
        two_factor_setup_skipped: row.two_factor_setup_skipped,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(secs_from_epoch: i64) -> PrimitiveDateTime {
        let dt = time::OffsetDateTime::from_unix_timestamp(secs_from_epoch)
            .expect("valid test timestamp");
        PrimitiveDateTime::new(dt.date(), dt.time())
    }

    #[test]
    fn throttle_is_one_tenth_of_session_duration() {
        assert_eq!(SESSION_EXPIRY_SLIDE_THROTTLE * 10, SESSION_DURATION);
        assert_eq!(
            SESSION_EXPIRY_REFRESH_CUTOFF_SECS,
            (SESSION_DURATION - SESSION_EXPIRY_SLIDE_THROTTLE).whole_seconds()
        );
    }

    #[test]
    fn skips_writes_within_throttle_window_and_writes_at_and_past_boundary() {
        let created_at = ts(1_800_000_000);
        let expires_at = created_at + SESSION_DURATION;

        // Fresh session and every point strictly before the 48-minute mark skip.
        for elapsed in [
            Duration::ZERO,
            Duration::seconds(1),
            Duration::minutes(15),
            SESSION_EXPIRY_SLIDE_THROTTLE - Duration::seconds(1),
            SESSION_EXPIRY_SLIDE_THROTTLE - Duration::milliseconds(1),
        ] {
            assert!(
                !should_slide_session_expiry(
                    expires_at,
                    created_at + elapsed,
                    SESSION_DURATION,
                    SESSION_EXPIRY_SLIDE_THROTTLE,
                ),
                "write should be skipped at elapsed={elapsed}"
            );
        }

        // Reaching or passing the throttle window triggers a slide until expiry.
        for elapsed in [
            SESSION_EXPIRY_SLIDE_THROTTLE,
            SESSION_EXPIRY_SLIDE_THROTTLE + Duration::seconds(1),
            Duration::hours(4),
            SESSION_DURATION - Duration::seconds(1),
        ] {
            assert!(
                should_slide_session_expiry(
                    expires_at,
                    created_at + elapsed,
                    SESSION_DURATION,
                    SESSION_EXPIRY_SLIDE_THROTTLE,
                ),
                "write should occur at elapsed={elapsed}"
            );
        }
    }

    #[test]
    fn never_writes_for_expired_or_longer_than_window_sessions() {
        let now = ts(1_800_000_000);

        for expired in [now, now - Duration::seconds(1), now - Duration::hours(1)] {
            assert!(!should_slide_session_expiry(
                expired,
                now,
                SESSION_DURATION,
                SESSION_EXPIRY_SLIDE_THROTTLE,
            ));
        }

        // A session already expiring further out than SESSION_DURATION never writes.
        let extended = now + SESSION_DURATION + Duration::hours(2);
        assert!(!should_slide_session_expiry(
            extended,
            now,
            SESSION_DURATION,
            SESSION_EXPIRY_SLIDE_THROTTLE,
        ));
    }

    #[test]
    fn burst_writes_once_past_window_and_skips_until_next_window() {
        fn handle_request(
            expires_at: &mut PrimitiveDateTime,
            writes: &mut usize,
            now: PrimitiveDateTime,
        ) {
            if should_slide_session_expiry(
                *expires_at,
                now,
                SESSION_DURATION,
                SESSION_EXPIRY_SLIDE_THROTTLE,
            ) {
                *expires_at = (*expires_at).max(now + SESSION_DURATION);
                *writes += 1;
            }
        }

        let t0 = ts(1_800_000_000);
        let mut expires_at = t0 + SESSION_DURATION;
        let mut writes = 0usize;

        // Burst of 50 requests immediately after sign-in: zero writes.
        for s in 0..50 {
            handle_request(&mut expires_at, &mut writes, t0 + Duration::seconds(s));
        }
        assert_eq!(writes, 0);
        assert_eq!(expires_at, t0 + SESSION_DURATION);

        // Burst of 50 requests once the 48-minute throttle window has passed:
        // only the first request writes and slides the expiry forward.
        let t1 = t0 + SESSION_EXPIRY_SLIDE_THROTTLE;
        for s in 0..50 {
            handle_request(&mut expires_at, &mut writes, t1 + Duration::seconds(s));
        }
        assert_eq!(writes, 1);
        assert_eq!(expires_at, t1 + SESSION_DURATION);

        // Another burst just before the next window elapses: still no write.
        let t2 = t1 + SESSION_EXPIRY_SLIDE_THROTTLE - Duration::seconds(60);
        for s in 0..50 {
            handle_request(&mut expires_at, &mut writes, t2 + Duration::seconds(s));
        }
        assert_eq!(writes, 1);

        // Once a second throttle window elapses, one more write slides expiry again.
        let t3 = t1 + SESSION_EXPIRY_SLIDE_THROTTLE;
        for s in 0..50 {
            handle_request(&mut expires_at, &mut writes, t3 + Duration::seconds(s));
        }
        assert_eq!(writes, 2);
        assert_eq!(expires_at, t3 + SESSION_DURATION);
    }
}
