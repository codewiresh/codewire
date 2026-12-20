//! Account Settings action for toggling product-updates newsletter opt-in
//! (`POST /settings/_actions/email-preferences`).

use axum::{
    Form,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use serde::Deserialize;

use crate::{
    account_sessions,
    response::{login_redirect, redirect},
    security::{canonical_cookie, request_has_same_origin, valid_csrf_token},
    state::AppState,
};

#[cfg(test)]
pub(crate) const ACTION_PATH: &str = "/settings/_actions/email-preferences";
const SECTION_ANCHOR: &str = "#email-preferences";

#[derive(Debug, Deserialize)]
pub(super) struct EmailPreferencesForm {
    #[serde(default, rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    marketing_opt_in: String,
}

pub(super) fn approved_message(code: &str) -> &'static str {
    match code {
        "email-preferences-unsubscribed" => {
            "You have unsubscribed from Codewire product updates and newsletters."
        }
        "email-preferences-subscribed" => {
            "You are subscribed to Codewire product updates and newsletters."
        }
        _ => "",
    }
}

pub(super) fn approved_error(code: &str) -> &'static str {
    match code {
        "email-preferences-failed" => {
            "We could not update your email preferences. Try again shortly."
        }
        "email-preferences-invalid" => "Refresh the page and try updating your preference again.",
        _ => "",
    }
}

pub(super) async fn update_action(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<EmailPreferencesForm>,
) -> Response {
    let continuation = format!("/settings/{SECTION_ANCHOR}");
    if !account_sessions::cookie_authority_is_unique(&headers) {
        return login_redirect(&continuation, &headers);
    }
    let cookie = match canonical_cookie(&headers) {
        Ok(cookie) => cookie,
        Err(()) => return login_redirect(&continuation, &headers),
    };
    if !request_has_same_origin(&headers, &state.public_origin)
        || !valid_csrf_token(&headers, &form.csrf)
    {
        return redirect_with("error", "email-preferences-invalid", &headers);
    }
    let marketing_opt_in = match form.marketing_opt_in.trim() {
        "true" => true,
        "false" => false,
        _ => return redirect_with("error", "email-preferences-invalid", &headers),
    };

    let url = format!(
        "{}/api/auth/marketing-opt-in",
        state.identity_origin_string.trim_end_matches('/')
    );
    let response = match state
        .http
        .post(url)
        .headers(crate::transport::trace_context())
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, &state.public_origin)
        .json(&serde_json::json!({ "marketing_opt_in": marketing_opt_in }))
        .send()
        .await
    {
        Ok(response) => response,
        Err(_) => return redirect_with("error", "email-preferences-failed", &headers),
    };

    if response.status() == StatusCode::UNAUTHORIZED {
        return login_redirect(&continuation, &headers);
    }
    if !response.status().is_success() {
        return redirect_with("error", "email-preferences-failed", &headers);
    }

    let message = if marketing_opt_in {
        "email-preferences-subscribed"
    } else {
        "email-preferences-unsubscribed"
    };
    redirect_with("message", message, &headers)
}

fn redirect_with(param: &str, code: &str, headers: &HeaderMap) -> Response {
    redirect(
        format!("/settings/?{param}={code}{SECTION_ANCHOR}"),
        headers,
    )
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use askama::Template;
    use axum::{
        Json, Router,
        extract::State as AxumState,
        http::{StatusCode, header},
        routing::{get, post},
    };
    use serde_json::{Value, json};

    use crate::{
        routes::router,
        state::AppState,
        templates::SettingsTemplate,
        test_support::unreachable_config,
        view::{DashboardView, SettingsPageView},
    };

    const SESSION_COOKIE: &str = "codewire.session_token";
    const CSRF_COOKIE: &str = "codewire_ssr_csrf";

    #[derive(Default)]
    struct MockIdp {
        marketing_opt_in: Mutex<bool>,
        fail_updates: Mutex<bool>,
        received_updates: Mutex<Vec<bool>>,
    }

    async fn start_mock_idp(initial_opt_in: bool) -> (String, Arc<MockIdp>) {
        let mock = Arc::new(MockIdp {
            marketing_opt_in: Mutex::new(initial_opt_in),
            ..Default::default()
        });
        let app = Router::new()
            .route(
                "/api/auth/get-session",
                get(|AxumState(mock): AxumState<Arc<MockIdp>>| async move {
                    let opt_in = *mock.marketing_opt_in.lock().unwrap();
                    Json(json!({
                        "user": {
                            "id": "usr_test",
                            "email": "user@example.test",
                            "name": "Test User",
                            "email_verified": true,
                            "two_factor_enabled": true,
                            "marketing_opt_in": opt_in,
                            "created_at": "2026-12-19T00:00:00Z"
                        },
                        "skip_2fa_setup": true
                    }))
                }),
            )
            .route(
                "/api/auth/marketing-opt-in",
                post(
                    |AxumState(mock): AxumState<Arc<MockIdp>>, body: String| async move {
                        if *mock.fail_updates.lock().unwrap() {
                            return StatusCode::INTERNAL_SERVER_ERROR;
                        }
                        let body: Value = serde_json::from_str(&body).unwrap();
                        let next = body["marketing_opt_in"].as_bool().unwrap();
                        *mock.marketing_opt_in.lock().unwrap() = next;
                        mock.received_updates.lock().unwrap().push(next);
                        StatusCode::OK
                    },
                ),
            )
            .with_state(Arc::clone(&mock));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://{addr}"), mock)
    }

    async fn start_dashboard(idp_origin: String) -> String {
        let mut config = unreachable_config();
        config.identity_origin_string = idp_origin;
        config.public_origin = "https://dashboard.example.test".to_owned();
        let state = AppState::new(config);
        let app = router().with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[test]
    fn settings_template_renders_subscribed_and_unsubscribed_states() {
        let subscribed = SettingsTemplate {
            view: &DashboardView::default(),
            settings: &SettingsPageView {
                marketing_opt_in: true,
                csrf_token: "csrf-1".to_owned(),
                ..Default::default()
            },
        }
        .render()
        .expect("render subscribed settings");
        assert!(subscribed.contains(r#"id="email-preferences""#));
        assert!(subscribed.contains("Subscribed"));
        assert!(subscribed.contains(r#"name="marketing_opt_in" value="false""#));
        assert!(subscribed.contains(">Unsubscribe</button>"));

        let unsubscribed = SettingsTemplate {
            view: &DashboardView::default(),
            settings: &SettingsPageView {
                marketing_opt_in: false,
                csrf_token: "csrf-1".to_owned(),
                ..Default::default()
            },
        }
        .render()
        .expect("render unsubscribed settings");
        assert!(unsubscribed.contains("Unsubscribed"));
        assert!(unsubscribed.contains(r#"name="marketing_opt_in" value="true""#));
        assert!(unsubscribed.contains(">Subscribe</button>"));
    }

    #[tokio::test]
    async fn toggles_marketing_opt_in_and_enforces_csrf() {
        let (idp_origin, mock) = start_mock_idp(true).await;
        let base = start_dashboard(idp_origin).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        let csrf = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let cookie = format!("{SESSION_COOKIE}=sess-1; {CSRF_COOKIE}={csrf}");
        let action_url = format!("{base}{}", super::ACTION_PATH);

        // Missing/wrong CSRF token is rejected cleanly.
        let bad = client
            .post(&action_url)
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, "https://dashboard.example.test")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("_csrf=wrong&marketing_opt_in=false")
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            bad.headers().get(header::LOCATION).unwrap(),
            "/settings/?error=email-preferences-invalid#email-preferences"
        );
        assert!(mock.received_updates.lock().unwrap().is_empty());

        // Valid opt-out forwards `marketing_opt_in: false` to IdP.
        let opt_out = client
            .post(&action_url)
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, "https://dashboard.example.test")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!("_csrf={csrf}&marketing_opt_in=false"))
            .send()
            .await
            .unwrap();
        assert_eq!(opt_out.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            opt_out.headers().get(header::LOCATION).unwrap(),
            "/settings/?message=email-preferences-unsubscribed#email-preferences"
        );
        assert_eq!(*mock.received_updates.lock().unwrap(), vec![false]);

        // Valid opt-in forwards `marketing_opt_in: true` to IdP.
        let opt_in = client
            .post(&action_url)
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, "https://dashboard.example.test")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!("_csrf={csrf}&marketing_opt_in=true"))
            .send()
            .await
            .unwrap();
        assert_eq!(opt_in.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            opt_in.headers().get(header::LOCATION).unwrap(),
            "/settings/?message=email-preferences-subscribed#email-preferences"
        );
        assert_eq!(*mock.received_updates.lock().unwrap(), vec![false, true]);

        // IdP failure surfaces error redirect.
        *mock.fail_updates.lock().unwrap() = true;
        let failed = client
            .post(&action_url)
            .header(header::COOKIE, &cookie)
            .header(header::ORIGIN, "https://dashboard.example.test")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(format!("_csrf={csrf}&marketing_opt_in=false"))
            .send()
            .await
            .unwrap();
        assert_eq!(failed.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            failed.headers().get(header::LOCATION).unwrap(),
            "/settings/?error=email-preferences-failed#email-preferences"
        );
    }
}
