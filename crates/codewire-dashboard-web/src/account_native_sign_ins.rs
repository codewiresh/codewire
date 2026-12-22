//! Metadata-only adapter for the cookie-owned IdP native sign-in controls
//! (`/api/auth/sign-ins*` for the signed-in account and
//! `/api/admin/accounts/{user_id}/sign-ins*` for global administrators).
//! Never forwards upstream diagnostics or accepts an alternate authentication
//! method.
use std::collections::BTreeSet;

use axum::http::{HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};

use crate::{
    account_sessions::{Failure, bounded_json, valid_id, valid_time},
    state::AppState,
};

const PAGE_LIMIT: usize = 50;
pub(crate) const MAX_ADMIN_REASON_CHARS: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativeSignInMetadata {
    pub(crate) id: String,
    pub(crate) client_id: String,
    pub(crate) client_name: Option<String>,
    pub(crate) created_at: String,
    pub(crate) last_used_at: String,
    pub(crate) expires_at: Option<String>,
    pub(crate) active_user_tokens: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Inventory {
    pub(crate) account_id: String,
    pub(crate) sign_ins: Vec<NativeSignInMetadata>,
    pub(crate) next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Revoked {
    pub(crate) revoked: bool,
    pub(crate) access_tokens_revoked: i64,
    pub(crate) refresh_tokens_revoked: i64,
    pub(crate) user_tokens_revoked: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdminInventory {
    pub(crate) user_id: String,
    pub(crate) sign_ins: Vec<NativeSignInMetadata>,
    pub(crate) next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdminRevoked {
    pub(crate) revoked: bool,
    pub(crate) user_id: String,
    pub(crate) sign_in_id: String,
    pub(crate) client_id: String,
    pub(crate) access_tokens_revoked: i64,
    pub(crate) refresh_tokens_revoked: i64,
    pub(crate) user_tokens_revoked: i64,
}

fn valid_client_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 128 && value.bytes().all(|b| b.is_ascii_graphic())
}

fn validate_page(
    sign_ins: &[NativeSignInMetadata],
    next_cursor: Option<&str>,
    cursor: Option<&str>,
) -> bool {
    if sign_ins.len() > PAGE_LIMIT {
        return false;
    }
    let mut ids = BTreeSet::new();
    let mut previous = cursor.unwrap_or("");
    for sign_in in sign_ins {
        if !valid_id(&sign_in.id)
            || sign_in.id.as_str() <= previous
            || !ids.insert(sign_in.id.as_str())
            || !valid_client_id(&sign_in.client_id)
            || !valid_time(&sign_in.created_at)
            || !valid_time(&sign_in.last_used_at)
            || sign_in
                .expires_at
                .as_deref()
                .is_some_and(|time| !valid_time(time))
            || sign_in.active_user_tokens < 0
        {
            return false;
        }
        previous = &sign_in.id;
    }
    match next_cursor {
        None => true,
        Some(next) => sign_ins.len() == PAGE_LIMIT && valid_id(next) && next == previous,
    }
}

impl Inventory {
    fn validate(&self, account_id: &str, cursor: Option<&str>) -> bool {
        self.account_id == account_id
            && valid_id(account_id)
            && validate_page(&self.sign_ins, self.next_cursor.as_deref(), cursor)
    }
}

impl AdminInventory {
    fn validate(&self, user_id: &str, cursor: Option<&str>) -> bool {
        self.user_id == user_id
            && valid_id(user_id)
            && validate_page(&self.sign_ins, self.next_cursor.as_deref(), cursor)
    }
}

pub(crate) async fn inventory(
    state: &AppState,
    cookie: HeaderValue,
    account_id: &str,
    cursor: Option<&str>,
) -> Result<Inventory, Failure> {
    if !valid_id(account_id) || cursor.is_some_and(|id| !valid_id(id)) {
        return Err(Failure::Unavailable);
    }
    let mut url = reqwest::Url::parse(&format!(
        "{}/api/auth/sign-ins",
        state.identity_origin_string
    ))
    .map_err(|_| Failure::Unavailable)?;
    url.query_pairs_mut().append_pair("account_id", account_id);
    if let Some(cursor) = cursor {
        url.query_pairs_mut().append_pair("cursor", cursor);
    }
    let response = state
        .account_http
        .get(url)
        .headers(crate::transport::trace_context())
        .header(header::COOKIE, cookie)
        .send()
        .await
        .map_err(|_| Failure::Unavailable)?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED => return Err(Failure::Unauthorized),
        StatusCode::FORBIDDEN => return Err(Failure::Forbidden),
        _ => return Err(Failure::Unavailable),
    }
    let inventory: Inventory = bounded_json(response)
        .await
        .map_err(|_| Failure::Unavailable)?;
    if !inventory.validate(account_id, cursor) {
        return Err(Failure::Unavailable);
    }
    Ok(inventory)
}

pub(crate) async fn revoke(
    state: &AppState,
    cookie: HeaderValue,
    account_id: &str,
    sign_in_id: &str,
) -> Result<Revoked, Failure> {
    if !valid_id(account_id) || !valid_id(sign_in_id) {
        return Err(Failure::NoLongerAvailable);
    }
    #[derive(Serialize)]
    struct Request<'a> {
        account_id: &'a str,
        sign_in_id: &'a str,
    }
    let origin = reqwest::Url::parse(&state.public_origin)
        .map_err(|_| Failure::UnknownOutcome)?
        .origin()
        .ascii_serialization();
    let response = state
        .account_http
        .post(format!(
            "{}/api/auth/sign-ins/revoke",
            state.identity_origin_string
        ))
        .headers(crate::transport::trace_context())
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, origin)
        .json(&Request {
            account_id,
            sign_in_id,
        })
        .send()
        .await
        .map_err(|_| Failure::UnknownOutcome)?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED => return Err(Failure::Unauthorized),
        StatusCode::FORBIDDEN => return Err(Failure::Forbidden),
        StatusCode::NOT_FOUND => return Err(Failure::NoLongerAvailable),
        _ => return Err(Failure::UnknownOutcome),
    }
    let acknowledgement: Revoked = bounded_json(response)
        .await
        .map_err(|_| Failure::UnknownOutcome)?;
    if !acknowledgement.revoked
        || acknowledgement.access_tokens_revoked < 0
        || acknowledgement.refresh_tokens_revoked < 0
        || acknowledgement.user_tokens_revoked < 0
    {
        return Err(Failure::UnknownOutcome);
    }
    Ok(acknowledgement)
}

pub(crate) async fn admin_inventory(
    state: &AppState,
    cookie: HeaderValue,
    user_id: &str,
    cursor: Option<&str>,
) -> Result<AdminInventory, Failure> {
    if !valid_id(user_id) || cursor.is_some_and(|id| !valid_id(id)) {
        return Err(Failure::NoLongerAvailable);
    }
    let mut url = reqwest::Url::parse(&format!(
        "{}/api/admin/accounts/{user_id}/sign-ins",
        state.identity_origin_string
    ))
    .map_err(|_| Failure::Unavailable)?;
    if let Some(cursor) = cursor {
        url.query_pairs_mut().append_pair("cursor", cursor);
    }
    let response = state
        .account_http
        .get(url)
        .headers(crate::transport::trace_context())
        .header(header::COOKIE, cookie)
        .send()
        .await
        .map_err(|_| Failure::Unavailable)?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED => return Err(Failure::Unauthorized),
        StatusCode::FORBIDDEN => return Err(Failure::Forbidden),
        StatusCode::NOT_FOUND => return Err(Failure::NoLongerAvailable),
        _ => return Err(Failure::Unavailable),
    }
    let inventory: AdminInventory = bounded_json(response)
        .await
        .map_err(|_| Failure::Unavailable)?;
    if !inventory.validate(user_id, cursor) {
        return Err(Failure::Unavailable);
    }
    Ok(inventory)
}

pub(crate) async fn admin_revoke(
    state: &AppState,
    cookie: HeaderValue,
    user_id: &str,
    sign_in_id: &str,
    reason: Option<&str>,
) -> Result<AdminRevoked, Failure> {
    if !valid_id(user_id) || !valid_id(sign_in_id) {
        return Err(Failure::NoLongerAvailable);
    }
    #[derive(Serialize)]
    struct Request<'a> {
        sign_in_id: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        reason: Option<&'a str>,
    }
    let origin = reqwest::Url::parse(&state.public_origin)
        .map_err(|_| Failure::UnknownOutcome)?
        .origin()
        .ascii_serialization();
    let response = state
        .account_http
        .post(format!(
            "{}/api/admin/accounts/{user_id}/sign-ins/revoke",
            state.identity_origin_string
        ))
        .headers(crate::transport::trace_context())
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, origin)
        .json(&Request { sign_in_id, reason })
        .send()
        .await
        .map_err(|_| Failure::UnknownOutcome)?;
    match response.status() {
        StatusCode::OK => {}
        StatusCode::UNAUTHORIZED => return Err(Failure::Unauthorized),
        StatusCode::FORBIDDEN => return Err(Failure::Forbidden),
        StatusCode::NOT_FOUND => return Err(Failure::NoLongerAvailable),
        _ => return Err(Failure::UnknownOutcome),
    }
    let acknowledgement: AdminRevoked = bounded_json(response)
        .await
        .map_err(|_| Failure::UnknownOutcome)?;
    if !acknowledgement.revoked
        || acknowledgement.user_id != user_id
        || acknowledgement.sign_in_id != sign_in_id
        || !valid_client_id(&acknowledgement.client_id)
        || acknowledgement.access_tokens_revoked < 0
        || acknowledgement.refresh_tokens_revoked < 0
        || acknowledgement.user_tokens_revoked < 0
    {
        return Err(Failure::UnknownOutcome);
    }
    Ok(acknowledgement)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn adapter_bounds_streams_rejects_unknown_fields_and_validates_ordering() {
        use axum::{Router, body::Body, extract::Request, response::Response, routing::any};
        use std::sync::{
            Arc, Mutex,
            atomic::{AtomicUsize, Ordering},
        };

        let response_case = Arc::new(AtomicUsize::new(0));
        let observed = Arc::new(Mutex::new(Vec::new()));
        let case = response_case.clone();
        let requests = observed.clone();
        let router = Router::new().fallback(any(move |request: Request| {
            let case = case.load(Ordering::SeqCst);
            let requests = requests.clone();
            async move {
                assert!(!request.headers().contains_key(header::AUTHORIZATION));
                assert_eq!(
                    request.headers()[header::COOKIE],
                    "codewire.session_token=synthetic"
                );
                let path = request.uri().to_string();
                let origin = request.headers().get(header::ORIGIN).cloned();
                let body = axum::body::to_bytes(request.into_body(), 2048)
                    .await
                    .unwrap();
                requests.lock().unwrap().push((path, origin, body));
                let mut builder =
                    Response::builder().header(header::CONTENT_TYPE, "application/json");
                let body = match case {
                    0 => Body::from(
                        r#"{"account_id":"account-1","sign_ins":[{"id":"si-001","client_id":"codewire-cli","client_name":"Codewire CLI","created_at":"2026-12-18T01:00:00Z","last_used_at":"2026-12-18T02:00:00Z","expires_at":"2027-03-18T02:00:00Z","active_user_tokens":1}],"next_cursor":null}"#,
                    ),
                    1 => {
                        builder = builder
                            .status(StatusCode::TEMPORARY_REDIRECT)
                            .header(header::LOCATION, "/redirect-must-not-be-followed");
                        Body::empty()
                    }
                    2 => Body::from(
                        r#"{"revoked":true,"access_tokens_revoked":1,"refresh_tokens_revoked":1,"user_tokens_revoked":0}"#,
                    ),
                    3 => Body::from(
                        r#"{"revoked":true,"access_tokens_revoked":1,"refresh_tokens_revoked":1,"user_tokens_revoked":0,"token":"forbidden-capability"}"#,
                    ),
                    4 => {
                        builder = builder.status(StatusCode::NOT_FOUND);
                        Body::empty()
                    }
                    5 => Body::from(
                        r#"{"user_id":"target-1","sign_ins":[{"id":"si-002","client_id":"codewire-ios","client_name":"Codewire iOS","created_at":"2026-12-18T01:00:00Z","last_used_at":"2026-12-18T03:00:00Z","expires_at":null,"active_user_tokens":0}],"next_cursor":null}"#,
                    ),
                    _ => Body::from(
                        r#"{"revoked":true,"user_id":"target-1","sign_in_id":"si-002","client_id":"codewire-ios","access_tokens_revoked":2,"refresh_tokens_revoked":1,"user_tokens_revoked":0}"#,
                    ),
                };
                builder.body(body).unwrap()
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });

        let state = AppState::new(crate::Config {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            runtime_mode: crate::RuntimeMode::CurrentThread,
            public_origin: "https://dashboard.example.test".into(),
            api_origin: format!("http://{addr}").parse().unwrap(),
            credential_origin: format!("http://{addr}").parse().unwrap(),
            identity_origin_string: format!("http://{addr}"),
            browser_api_origin: "https://dashboard.example.test".into(),
            billing_origin: format!("http://{addr}").parse().unwrap(),
            docs_root: std::path::PathBuf::new(),
            confidential_storage_enabled: false,
            turnstile_site_key: String::new(),
            github_app_slug: String::new(),
            github_app_client_id: String::new(),
            support_email: None,
            updates_site: None,
            analytics: None,
        });
        let cookie = HeaderValue::from_static("codewire.session_token=synthetic");

        let inv = inventory(&state, cookie.clone(), "account-1", Some("si-000"))
            .await
            .unwrap();
        assert_eq!(inv.sign_ins.len(), 1);
        assert_eq!(inv.sign_ins[0].id, "si-001");
        assert_eq!(inv.sign_ins[0].active_user_tokens, 1);

        response_case.store(1, Ordering::SeqCst);
        assert!(matches!(
            inventory(&state, cookie.clone(), "account-1", None).await,
            Err(Failure::Unavailable)
        ));

        response_case.store(2, Ordering::SeqCst);
        let rev = revoke(&state, cookie.clone(), "account-1", "si-001")
            .await
            .unwrap();
        assert_eq!(rev.access_tokens_revoked, 1);
        assert_eq!(rev.refresh_tokens_revoked, 1);

        response_case.store(3, Ordering::SeqCst);
        assert!(matches!(
            revoke(&state, cookie.clone(), "account-1", "si-001").await,
            Err(Failure::UnknownOutcome)
        ));

        response_case.store(4, Ordering::SeqCst);
        assert!(matches!(
            revoke(&state, cookie.clone(), "account-1", "si-001").await,
            Err(Failure::NoLongerAvailable)
        ));

        response_case.store(5, Ordering::SeqCst);
        let admin_inv = admin_inventory(&state, cookie.clone(), "target-1", None)
            .await
            .unwrap();
        assert_eq!(admin_inv.sign_ins.len(), 1);
        assert_eq!(admin_inv.sign_ins[0].client_id, "codewire-ios");

        response_case.store(6, Ordering::SeqCst);
        let admin_rev = admin_revoke(&state, cookie, "target-1", "si-002", Some("lost device"))
            .await
            .unwrap();
        assert_eq!(admin_rev.access_tokens_revoked, 2);
        assert_eq!(admin_rev.refresh_tokens_revoked, 1);

        let calls = observed.lock().unwrap();
        assert_eq!(
            calls[0].0,
            "/api/auth/sign-ins?account_id=account-1&cursor=si-000"
        );
        assert_eq!(calls[2].0, "/api/auth/sign-ins/revoke");
        assert_eq!(
            calls[2].1.as_ref().unwrap(),
            "https://dashboard.example.test"
        );
        assert_eq!(calls[5].0, "/api/admin/accounts/target-1/sign-ins");
        assert_eq!(calls[6].0, "/api/admin/accounts/target-1/sign-ins/revoke");
        assert_eq!(
            calls[6].1.as_ref().unwrap(),
            "https://dashboard.example.test"
        );
        let admin_body: serde_json::Value = serde_json::from_slice(&calls[6].2).unwrap();
        assert_eq!(admin_body["sign_in_id"], "si-002");
        assert_eq!(admin_body["reason"], "lost device");

        server.abort();
    }
}
