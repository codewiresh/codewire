//! Same-origin first-party endpoint for browser-triggered Google Ads click
//! conversions (`book_demo`, `copy_install_prompt`).
//!
//! Public pages are cached without CSRF cookies, so this endpoint enforces
//! exact `Origin` / `Referer` matching against `public_origin`, reads the
//! first-party `cw_ad_click` cookie, and returns `204 No Content` immediately
//! while uploading the conversion in the background.

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use codewire_server_core::ad_click::{AD_CLICK_COOKIE_NAME, parse_ad_click};
use serde::Deserialize;

use crate::{google_ads::ConversionEvent, security::cookie_value, state::AppState};

pub(crate) const AD_CONVERSION_PATH: &str = "/_analytics/ad-conversion";
const MAX_BODY_BYTES: usize = 1024;

#[derive(Deserialize)]
struct AdConversionPayload {
    event: String,
}

pub(crate) fn router() -> Router<AppState> {
    Router::new().route(
        AD_CONVERSION_PATH,
        post(record_ad_conversion).layer(DefaultBodyLimit::max(MAX_BODY_BYTES)),
    )
}

async fn record_ad_conversion(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(payload): Json<AdConversionPayload>,
) -> Response {
    if !is_same_origin(&headers, &state.public_origin) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(event) = ConversionEvent::parse_browser_event(&payload.event) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if let Some(google_ads) = state.google_ads.as_ref()
        && let Some(click) = cookie_value(&headers, AD_CLICK_COOKIE_NAME).and_then(parse_ad_click)
    {
        google_ads.notify(event, click, None);
    }
    StatusCode::NO_CONTENT.into_response()
}

fn is_same_origin(headers: &HeaderMap, public_origin: &str) -> bool {
    let expected = public_origin.trim_end_matches('/');
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        return origin.trim_end_matches('/') == expected;
    }
    if let Some(referer) = headers.get(header::REFERER).and_then(|v| v.to_str().ok()) {
        return referer == expected
            || referer
                .strip_prefix(expected)
                .is_some_and(|rest| rest.starts_with('/') || rest.starts_with('?'));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex as StdMutex};

    use crate::{
        google_ads::{DashboardGoogleAdsActions, DashboardGoogleAdsClient, GoogleAdsAuthConfig},
        test_support::{LOOPBACK_HANG_GUARD, unreachable_config},
    };

    async fn serve_router(app: Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), handle)
    }

    #[tokio::test]
    async fn rejects_cross_origin_and_unknown_events() {
        let state = AppState::new(unreachable_config());
        let (base, server) = serve_router(router().with_state(state)).await;
        let client = reqwest::Client::builder()
            .timeout(LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();

        let cross = client
            .post(format!("{base}{AD_CONVERSION_PATH}"))
            .header(header::ORIGIN, "https://evil.example")
            .json(&serde_json::json!({ "event": "book_demo" }))
            .send()
            .await
            .unwrap();
        assert_eq!(cross.status(), StatusCode::FORBIDDEN);

        let bad_event = client
            .post(format!("{base}{AD_CONVERSION_PATH}"))
            .header(header::ORIGIN, "https://codewire.test")
            .json(&serde_json::json!({ "event": "create_account" }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_event.status(), StatusCode::BAD_REQUEST);

        server.abort();
    }

    #[tokio::test]
    async fn uploads_book_demo_and_copy_install_prompt_when_cookie_present() {
        let uploads: Arc<StdMutex<Vec<serde_json::Value>>> = Arc::new(StdMutex::new(Vec::new()));
        let mock_ads = Router::new()
            .route(
                "/token",
                post(|| async {
                    Json(serde_json::json!({
                        "access_token": "tok-1",
                        "expires_in": 3600
                    }))
                }),
            )
            .route(
                "/v26/customers/1234567890:uploadClickConversions",
                post(
                    |State(cap): State<Arc<StdMutex<Vec<serde_json::Value>>>>, body: String| async move {
                        let parsed: serde_json::Value = serde_json::from_str(&body).unwrap();
                        cap.lock().unwrap().push(parsed);
                        Json(serde_json::json!({ "results": [{}] }))
                    },
                ),
            )
            .with_state(Arc::clone(&uploads));

        let (ads_origin, ads_server) = serve_router(mock_ads).await;

        let mut state = AppState::new(unreachable_config());
        state.google_ads = Some(
            DashboardGoogleAdsClient::new(
                GoogleAdsAuthConfig {
                    customer_id: "1234567890".into(),
                    client_id: "cid".into(),
                    client_secret: "csec".into(),
                    refresh_token: "rtok".into(),
                    api_origin: ads_origin.clone(),
                    token_url: format!("{ads_origin}/token"),
                },
                DashboardGoogleAdsActions {
                    book_demo: Some("1001".into()),
                    create_account: Some("1002".into()),
                    copy_install_prompt: Some("1003".into()),
                },
            )
            .unwrap(),
        );
        let (base, app_server) = serve_router(router().with_state(state)).await;
        let client = reqwest::Client::builder()
            .timeout(LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();

        for event in ["book_demo", "copy_install_prompt"] {
            let response = client
                .post(format!("{base}{AD_CONVERSION_PATH}"))
                .header(header::ORIGIN, "https://codewire.test")
                .header(header::COOKIE, "cw_ad_click=gclid:CjwKCAiA_demo_test")
                .json(&serde_json::json!({ "event": event }))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }

        // Wait briefly for the two spawned background uploads to finish.
        for _ in 0..50 {
            if uploads.lock().unwrap().len() == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let guard = uploads.lock().unwrap();
        assert_eq!(guard.len(), 2);
        let actions: Vec<&str> = guard
            .iter()
            .map(|u| u["conversions"][0]["conversionAction"].as_str().unwrap())
            .collect();
        assert!(actions.contains(&"customers/1234567890/conversionActions/1001"));
        assert!(actions.contains(&"customers/1234567890/conversionActions/1003"));

        app_server.abort();
        ads_server.abort();
    }
}
