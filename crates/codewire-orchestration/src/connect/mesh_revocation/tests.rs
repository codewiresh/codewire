//! Contract and database tests for `MeshRevocationService` (#3586).

use std::net::SocketAddr;
use std::time::Duration;

use axum::http::header::AUTHORIZATION;
use codewire_proto::codewire::internal::v1::{
    CredentialRevocationKind, MeshRevocationServiceClient, WatchCredentialRevocationsRequest,
    WatchCredentialRevocationsResponse, watch_credential_revocations_response,
};
use codewire_server_core::AppBuilder;
use codewire_server_core::internal_hmac::{derive_internal_hmac_secret, issue_internal_hmac_token};
use codewire_server_core::revocation::Fence;
use connectrpc::ErrorCode;
use connectrpc::client::{ClientConfig, HttpClient};
use sqlx::PgPool;

use super::*;

const SECRET: &str = "mesh-revocation-service-test-secret";

async fn start_relay(pool: PgPool, fence: Fence) -> SocketAddr {
    let app = AppBuilder::new("mesh-revocation-test")
        .with_connect_routes_internal_service(
            router(pool, fence),
            internal_service_layer(SECRET).expect("layer"),
        )
        .into_router();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(codewire_server_core::serve_with_listener(app, listener));
    addr
}

fn relay_client(addr: SocketAddr, hmac: &str) -> MeshRevocationServiceClient<HttpClient> {
    let config = ClientConfig::new(format!("http://{addr}").parse().expect("uri"))
        .with_default_header(AUTHORIZATION, format!("Bearer {hmac}"));
    MeshRevocationServiceClient::new(HttpClient::plaintext_http2_only(), config)
}

fn valid_hmac() -> String {
    let key = derive_internal_hmac_secret(SECRET, MESH_REVOCATION_HMAC_LABEL).expect("derive");
    issue_internal_hmac_token(
        &key,
        MESH_REVOCATION_CALLER,
        MESH_REVOCATION_METHOD,
        time::OffsetDateTime::now_utc(),
    )
    .expect("hmac")
}

#[test]
fn retention_gap_covers_empty_pruned_and_ahead_cursors() {
    let empty = LogExtentRow {
        oldest: None,
        newest: None,
    };
    assert!(!is_retention_gap(0, &empty));
    assert!(is_retention_gap(1, &empty));

    let retained = LogExtentRow {
        oldest: Some(10),
        newest: Some(20),
    };
    assert!(!is_retention_gap(0, &retained));
    assert!(is_retention_gap(8, &retained), "below oldest - 1");
    assert!(!is_retention_gap(9, &retained), "exactly oldest - 1");
    assert!(!is_retention_gap(15, &retained), "within retained extent");
    assert!(!is_retention_gap(20, &retained), "at newest");
    assert!(is_retention_gap(21, &retained), "ahead of newest");
}

#[test]
fn empty_table_startup_tracks_seq_1_gap_when_seq_2_commits_first() {
    let empty = LogExtentRow {
        oldest: None,
        newest: None,
    };
    let mut cursor = cursor_after_snapshot(0, false, &empty, std::iter::empty(), Instant::now());
    assert_eq!(cursor.position(), 0);

    // Transaction 2 commits before transaction 1: seq 1 must be recorded as a
    // gap and position must stay at 0 until seq 1 arrives.
    cursor.record([2].into_iter(), Instant::now());
    assert_eq!(cursor.gap_seqs(), vec![1]);
    assert_eq!(cursor.position(), 0);

    cursor.record([1].into_iter(), Instant::now());
    assert!(cursor.gap_seqs().is_empty());
    assert_eq!(cursor.position(), 2);
}

#[test]
fn retention_gap_on_empty_reset_resets_cursor_to_zero() {
    let empty = LogExtentRow {
        oldest: None,
        newest: None,
    };
    let cursor = cursor_after_snapshot(42, true, &empty, std::iter::empty(), Instant::now());
    assert_eq!(cursor.position(), 0);
    assert_eq!(cursor.last_seq(), 0);
}

#[tokio::test]
async fn rejects_unauthenticated_or_wrong_hop_hmac() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    let addr = start_relay(pool, Fence::new()).await;

    // A token signed with the raw (underived) secret must be rejected.
    let raw_hmac = issue_internal_hmac_token(
        SECRET,
        MESH_REVOCATION_CALLER,
        MESH_REVOCATION_METHOD,
        time::OffsetDateTime::now_utc(),
    )
    .expect("raw hmac");
    let client = relay_client(addr, &raw_hmac);
    let err = match client
        .watch_credential_revocations(WatchCredentialRevocationsRequest {
            after_seq: 0,
            ..Default::default()
        })
        .await
    {
        Ok(mut stream) => stream
            .message::<WatchCredentialRevocationsResponse>()
            .await
            .expect_err("underived HMAC stream must fail"),
        Err(err) => err,
    };
    assert_eq!(err.code, ErrorCode::Unauthenticated);

    // Negative after_seq is rejected even with valid derived HMAC.
    let valid = relay_client(addr, &valid_hmac());
    let err = match valid
        .watch_credential_revocations(WatchCredentialRevocationsRequest {
            after_seq: -1,
            ..Default::default()
        })
        .await
    {
        Ok(mut stream) => stream
            .message::<WatchCredentialRevocationsResponse>()
            .await
            .expect_err("negative after_seq stream must fail"),
        Err(err) => err,
    };
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[tokio::test]
#[ignore = "requires the bounded PostgreSQL integration harness"]
async fn relays_live_revocations_and_flags_retention_gaps() {
    let database_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must be set by the bounded PostgreSQL integration harness");
    let pool = PgPool::connect(&database_url).await.expect("connect");
    let fence = Fence::new();
    let listener = fence.spawn_listener(pool.clone());
    fence.wait_ready().await;

    let addr = start_relay(pool.clone(), fence.clone()).await;
    let client = relay_client(addr, &valid_hmac());
    let mut stream = client
        .watch_credential_revocations(WatchCredentialRevocationsRequest {
            after_seq: 0,
            ..Default::default()
        })
        .await
        .expect("open relay stream");

    // Drain through initial sync.
    let initial_through = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = stream
                .message::<WatchCredentialRevocationsResponse>()
                .await
                .expect("stream ok")
                .expect("stream open")
                .to_owned_message();
            if let Some(watch_credential_revocations_response::Event::Sync(sync)) = msg.event {
                assert!(
                    !sync.retention_gap,
                    "initial sync from 0 has no retention gap"
                );
                break sync.through;
            }
        }
    })
    .await
    .expect("initial sync arrived");

    // Seed a user + session, then delete the session so the DB trigger writes a row.
    let ns = uuid::Uuid::new_v4().simple().to_string();
    let user_id = format!("u_mesh_relay_{ns}");
    let session_id = format!("s_mesh_relay_{ns}");
    sqlx::query("INSERT INTO users (id, email) VALUES ($1, $1 || '@mesh-relay.test')")
        .bind(&user_id)
        .execute(&pool)
        .await
        .expect("insert user");
    sqlx::query(
        "INSERT INTO sessions (id, user_id, expires_at, token_hash) \
         VALUES ($1, $2, NOW() + interval '1 hour', encode(sha256($1::bytea), 'hex'))",
    )
    .bind(&session_id)
    .bind(&user_id)
    .execute(&pool)
    .await
    .expect("insert session");
    sqlx::query("DELETE FROM sessions WHERE id = $1")
        .bind(&session_id)
        .execute(&pool)
        .await
        .expect("delete session");

    let received = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let msg = stream
                .message::<WatchCredentialRevocationsResponse>()
                .await
                .expect("stream ok")
                .expect("stream open")
                .to_owned_message();
            if let Some(watch_credential_revocations_response::Event::Row(row)) = msg.event
                && row.user_id == user_id
            {
                break row;
            }
        }
    })
    .await
    .expect("live revocation row relayed");
    assert_eq!(received.kind, CredentialRevocationKind::Session);
    assert_eq!(received.authority_id, session_id);
    assert!(received.seq > initial_through);

    // Reconnecting with a cursor beyond the log's newest seq signals a
    // retention gap so Mesh resets its live Dial sessions and lookback window.
    let mut ahead_stream = client
        .watch_credential_revocations(WatchCredentialRevocationsRequest {
            after_seq: received.seq + 100,
            ..Default::default()
        })
        .await
        .expect("open ahead relay stream");
    let gap_sync = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let msg = ahead_stream
                .message::<WatchCredentialRevocationsResponse>()
                .await
                .expect("stream ok")
                .expect("stream open")
                .to_owned_message();
            if let Some(watch_credential_revocations_response::Event::Sync(sync)) = msg.event {
                break sync;
            }
        }
    })
    .await
    .expect("ahead sync arrived");
    assert!(
        gap_sync.retention_gap,
        "after_seq > newest must flag retention_gap"
    );

    listener.abort();
}
