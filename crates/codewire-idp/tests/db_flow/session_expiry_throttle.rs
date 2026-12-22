//! Postgres integration proof that `GET /api/auth/get-session` throttles
//! sliding-expiry writes on `sessions`.

use codewire_idp::auth_session::SignupInvitePolicy;
use codewire_server_core::auth::hash_session_token;
use sqlx::PgPool;

#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
struct SessionRowVersion {
    xmin: String,
    expires_at: time::PrimitiveDateTime,
    updated_at: Option<time::PrimitiveDateTime>,
}

async fn session_row_version(pool: &PgPool, session_id: &str) -> SessionRowVersion {
    sqlx::query_as("SELECT xmin::text AS xmin, expires_at, updated_at FROM sessions WHERE id = $1")
        .bind(session_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn get_session_throttles_sliding_expiry_writes_against_postgres() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        eprintln!("DATABASE_URL unset — skipping idp session expiry throttle e2e");
        return;
    };
    super::in_own_database(
        &url,
        "cw_idp_session_expiry_throttle",
        get_session_throttles_sliding_expiry_writes,
    )
    .await;
}

async fn get_session_throttles_sliding_expiry_writes(pool: PgPool) {
    let user_id = "u_idp_session_throttle";
    let email = "session-throttle@example.test";
    let session_id = "s_idp_session_throttle";
    let token = "idp_session_throttle_token";

    sqlx::query(
        "INSERT INTO users (id, email, name, email_verified, is_admin, enabled) \
         VALUES ($1, $2, 'Session Throttle', true, false, true)",
    )
    .bind(user_id)
    .bind(email)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO sessions (id, user_id, token_hash, expires_at, updated_at) \
         VALUES ($1, $2, $3, NOW() + interval '8 hours', NOW() - interval '10 minutes')",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(hash_session_token(token))
    .execute(&pool)
    .await
    .unwrap();

    let app = codewire_idp::auth_session::router(pool.clone(), false, SignupInvitePolicy::open());

    // 1. Fresh session: burst of 10 get-session requests returns the session
    //    without writing the sessions row.
    let fresh_before = session_row_version(&pool, session_id).await;
    for _ in 0..10 {
        let (st, body, _) =
            super::sess_req(&app, "GET", "/api/auth/get-session", Some(token), "").await;
        assert_eq!(st, 200, "fresh get-session: {body}");
        assert_eq!(body["user"]["email"], email);
        assert_eq!(body["session"]["id"], session_id);
    }
    assert_eq!(
        session_row_version(&pool, session_id).await,
        fresh_before,
        "fresh get-session burst must not write sessions"
    );

    // 2. Past the 48-minute throttle window: the first get-session request
    //    slides expires_at forward and writes once; the next 9 requests in the
    //    burst perform zero additional writes.
    sqlx::query(
        "UPDATE sessions \
            SET expires_at = NOW() + interval '7 hours 10 minutes', \
                updated_at = NOW() - interval '50 minutes' \
          WHERE id = $1",
    )
    .bind(session_id)
    .execute(&pool)
    .await
    .unwrap();
    let stale_before = session_row_version(&pool, session_id).await;

    let (st, body, _) =
        super::sess_req(&app, "GET", "/api/auth/get-session", Some(token), "").await;
    assert_eq!(st, 200, "stale get-session: {body}");
    assert_eq!(body["session"]["id"], session_id);

    let after_first = session_row_version(&pool, session_id).await;
    assert_ne!(
        after_first.xmin, stale_before.xmin,
        "first get-session past throttle window must update sessions"
    );
    assert!(
        after_first.expires_at > stale_before.expires_at + time::Duration::minutes(40),
        "first get-session past throttle window must slide expires_at forward: before={}, after={}",
        stale_before.expires_at,
        after_first.expires_at
    );
    assert!(
        after_first.updated_at > stale_before.updated_at,
        "first get-session past throttle window must advance updated_at"
    );
    assert_eq!(
        body["session"]["expires_at"],
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            after_first.expires_at.year(),
            u8::from(after_first.expires_at.month()),
            after_first.expires_at.day(),
            after_first.expires_at.hour(),
            after_first.expires_at.minute(),
            after_first.expires_at.second(),
        ),
        "get-session response must report the newly extended expiry"
    );

    for _ in 0..9 {
        let (st, body, _) =
            super::sess_req(&app, "GET", "/api/auth/get-session", Some(token), "").await;
        assert_eq!(st, 200, "burst get-session: {body}");
        assert_eq!(body["session"]["id"], session_id);
    }
    assert_eq!(
        session_row_version(&pool, session_id).await,
        after_first,
        "remaining get-session requests in the burst must not write sessions again"
    );

    // 3. Disabled account returns null without refreshing its session.
    sqlx::query(
        "UPDATE sessions \
            SET expires_at = NOW() + interval '1 hour', \
                updated_at = NOW() - interval '7 hours' \
          WHERE id = $1",
    )
    .bind(session_id)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("UPDATE users SET enabled = false WHERE id = $1")
        .bind(user_id)
        .execute(&pool)
        .await
        .unwrap();

    let (st, body, _) =
        super::sess_req(&app, "GET", "/api/auth/get-session", Some(token), "").await;
    assert_eq!(st, 200);
    assert!(body.is_null(), "disabled user must not resolve session");
}
