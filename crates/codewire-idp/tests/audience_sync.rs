//! Wire-contract integration test for `HttpLiminalSyncClient` against a local
//! mock Liminal server.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, put};
use axum::{Json, Router};
use codewire_idp::audience_sync::{
    AudienceSyncConfig, HttpLiminalSyncClient, LiminalSyncClient, SyncSubscriber, UnsubscribeReason,
};
use serde_json::{Value, json};
use time::OffsetDateTime;

type RecordedCall = (String, String, Option<String>, Value);

#[derive(Default)]
struct MockState {
    calls: Mutex<Vec<RecordedCall>>,
}

#[tokio::test]
async fn http_client_matches_liminal_wire_contract() {
    let state = Arc::new(MockState::default());
    let app = Router::new()
        .route(
            "/api/v1/newsletters/nl_cw/subscribers/sync",
            put(
                |State(state): State<Arc<MockState>>, headers: HeaderMap, body: String| async move {
                    let body: Value = serde_json::from_str(&body).unwrap();
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    state.calls.lock().unwrap().push((
                        "PUT".to_owned(),
                        "/api/v1/newsletters/nl_cw/subscribers/sync".to_owned(),
                        auth,
                        body,
                    ));
                    Json(json!({
                        "upserted": 1,
                        "skipped_unsubscribed": 0,
                        "skipped_suppressed": 0
                    }))
                },
            )
            .delete(
                |State(state): State<Arc<MockState>>, headers: HeaderMap, body: String| async move {
                    let body: Value = serde_json::from_str(&body).unwrap();
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    state.calls.lock().unwrap().push((
                        "DELETE".to_owned(),
                        "/api/v1/newsletters/nl_cw/subscribers/sync".to_owned(),
                        auth,
                        body,
                    ));
                    StatusCode::OK
                },
            ),
        )
        .route(
            "/api/v1/newsletters/nl_cw/unsubscribes",
            get(
                |State(state): State<Arc<MockState>>,
                 headers: HeaderMap,
                 Query(params): Query<HashMap<String, String>>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    state.calls.lock().unwrap().push((
                        "GET".to_owned(),
                        "/api/v1/newsletters/nl_cw/unsubscribes".to_owned(),
                        auth,
                        json!(params),
                    ));
                    Json(json!({
                        "events": [
                            {
                                "email": "opted-out@example.test",
                                "reason": "unsubscribe",
                                "occurred_at": "2026-12-19T12:00:00Z"
                            }
                        ],
                        "next_cursor": "cur_2"
                    }))
                },
            ),
        )
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let cfg = AudienceSyncConfig::new(
        format!("http://{addr}"),
        "lim_sync_test_key",
        "nl_cw",
        Duration::from_secs(3600),
    )
    .unwrap();
    let client = HttpLiminalSyncClient::new(cfg).unwrap();

    let confirmed_at = OffsetDateTime::new_utc(
        time::Date::from_calendar_date(2026, time::Month::December, 19).unwrap(),
        time::Time::from_hms(10, 0, 0).unwrap(),
    );
    let upsert_res = client
        .upsert_subscribers(&[SyncSubscriber {
            email: "alice@example.test".to_owned(),
            external_id: "usr_alice".to_owned(),
            confirmed_at,
            consent_version: "v1".to_owned(),
            tags: vec!["plan:pro".to_owned()],
        }])
        .await
        .unwrap();
    assert_eq!(upsert_res.upserted, 1);

    client
        .remove_subscribers(&["alice@example.test".to_owned()])
        .await
        .unwrap();

    let page = client
        .fetch_unsubscribes(Some(confirmed_at), Some("cur_1"))
        .await
        .unwrap();
    assert_eq!(page.events.len(), 1);
    assert_eq!(page.events[0].email, "opted-out@example.test");
    assert_eq!(page.events[0].reason, UnsubscribeReason::Unsubscribe);
    assert_eq!(page.next_cursor.as_deref(), Some("cur_2"));

    let calls = state.calls.lock().unwrap();
    assert_eq!(calls.len(), 3);
    for (_, _, auth, _) in calls.iter() {
        assert_eq!(auth.as_deref(), Some("Bearer lim_sync_test_key"));
    }
    assert_eq!(calls[0].3["subscribers"][0]["external_id"], "usr_alice");
    assert_eq!(calls[0].3["subscribers"][0]["tags"][0], "plan:pro");
    assert_eq!(calls[1].3["emails"][0], "alice@example.test");
    assert_eq!(calls[2].3["cursor"], "cur_1");
}
