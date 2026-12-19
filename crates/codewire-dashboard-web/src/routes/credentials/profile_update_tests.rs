//! Regression proof for Settings › Credentials › Edit Profile: omitting the
//! `gemini` form field preserves a profile's existing Gemini binding at the
//! observed revision, while submitting `gemini=""` clears it and submitting a
//! credential ID sets it (#6555).

use std::sync::{Arc, Mutex};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse as _, Response},
    routing::any,
};
use buffa::Message as _;
use codewire_proto::codewire::v1::{
    AccessProfile, AccessProfileEntry, GetAccessProfileRequest, GetAccessProfileResponse,
    UpdateAccessProfileRequest, UpdateAccessProfileResponse,
};

use super::{confirmed_ids, entries, message, updated};
use crate::credentials_connect::EditReach;
use crate::view::ProfileDeliveryView;

const ORIGIN: &str = "https://dashboard.synthetic.invalid";
const ACCOUNT: &str = "synthetic-account";
const ACTION: &str = "/settings/credentials/_actions/profiles/update";
const PROFILE_ID: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
const CODEX_ID: &str = "11111111-1111-4111-8111-111111111111";
const GEMINI_ID: &str = "22222222-2222-4222-8222-222222222222";
const GEMINI_NEW_ID: &str = "33333333-3333-4333-8333-333333333333";
const ANTIGRAVITY_ID: &str = "44444444-4444-4444-8444-444444444444";
const GET_PROFILE_RPC: &str = "/codewire.v1.AccessProfileService/GetAccessProfile";
const UPDATE_PROFILE_RPC: &str = "/codewire.v1.AccessProfileService/UpdateAccessProfile";
const SHOWN_REVISION: u64 = 3;

type Calls = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

struct TestServer {
    origin: String,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve(router: Router) -> TestServer {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    TestServer { origin, task }
}

fn config(upstream: &str) -> crate::Config {
    crate::Config {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        runtime_mode: crate::RuntimeMode::CurrentThread,
        public_origin: ORIGIN.into(),
        api_origin: upstream.parse().unwrap(),
        credential_origin: upstream.parse().unwrap(),
        identity_origin_string: upstream.into(),
        browser_api_origin: ORIGIN.into(),
        billing_origin: upstream.parse().unwrap(),
        docs_root: std::path::PathBuf::new(),
        confidential_storage_enabled: false,
        turnstile_site_key: String::new(),
        github_app_slug: String::new(),
        github_app_client_id: String::new(),
        support_email: None,
        updates_site: None,
        analytics: None,
    }
}

fn proto(message: impl buffa::Message) -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/proto")
        .body(Body::from(message.encode_to_vec()))
        .unwrap()
}

fn profile(revision: u64, entries: Vec<AccessProfileEntry>) -> AccessProfile {
    AccessProfile {
        id: PROFILE_ID.into(),
        name: "work".into(),
        revision,
        entries,
        ..Default::default()
    }
}

async fn upstream(existing_entries: Vec<AccessProfileEntry>) -> (TestServer, Calls) {
    let calls = Calls::default();
    let captured = calls.clone();
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let calls = captured.clone();
        let existing_entries = existing_entries.clone();
        async move {
            let path = request.uri().path().to_owned();
            let body = to_bytes(request.into_body(), 32 * 1024).await.unwrap();
            calls.lock().unwrap().push((path.clone(), body.to_vec()));
            match path.as_str() {
                "/api/auth/get-session" => Json(serde_json::json!({"user": {
                    "id": ACCOUNT, "email": "synthetic@example.test", "two_factor_enabled": true
                }}))
                .into_response(),
                GET_PROFILE_RPC => {
                    let req = GetAccessProfileRequest::decode_from_slice(&body).unwrap();
                    assert_eq!(req.revision, Some(SHOWN_REVISION));
                    proto(GetAccessProfileResponse {
                        access_profile: Some(profile(SHOWN_REVISION, existing_entries)).into(),
                        ..Default::default()
                    })
                }
                UPDATE_PROFILE_RPC => {
                    let req = UpdateAccessProfileRequest::decode_from_slice(&body).unwrap();
                    assert_eq!(req.access_profile_id, PROFILE_ID);
                    assert_eq!(req.expected_revision, SHOWN_REVISION);
                    proto(UpdateAccessProfileResponse {
                        access_profile: Some(profile(SHOWN_REVISION + 1, req.entries)).into(),
                        ..Default::default()
                    })
                }
                _ => (StatusCode::NOT_FOUND, "unexpected").into_response(),
            }
        }
    }));
    (serve(router).await, calls)
}

fn authority(csrf: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
    headers.insert(
        header::COOKIE,
        format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}")
            .parse()
            .unwrap(),
    );
    headers
}

async fn post_update(dashboard: &TestServer, fields: &[(&str, &str)]) -> (StatusCode, String) {
    let csrf = crate::security::new_csrf_token();
    let shown = SHOWN_REVISION.to_string();
    let mut form: Vec<(&str, &str)> = vec![
        ("_csrf", csrf.as_str()),
        ("profile_id", PROFILE_ID),
        ("expected_revision", shown.as_str()),
    ];
    form.extend_from_slice(fields);
    let response = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
        .build()
        .unwrap()
        .post(format!("{}{ACTION}", dashboard.origin))
        .headers(authority(&csrf))
        .form(&form)
        .send()
        .await
        .unwrap();
    let location = response
        .headers()
        .get(header::LOCATION)
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (response.status(), location)
}

fn update_requests(calls: &Calls) -> Vec<UpdateAccessProfileRequest> {
    calls
        .lock()
        .unwrap()
        .iter()
        .filter(|(path, _)| path == UPDATE_PROFILE_RPC)
        .map(|(_, body)| UpdateAccessProfileRequest::decode_from_slice(body).unwrap())
        .collect()
}

fn entry(slot: &str, id: &str) -> AccessProfileEntry {
    AccessProfileEntry {
        capability_slot: slot.into(),
        credential_id: id.into(),
        ..Default::default()
    }
}

#[test]
fn entries_are_closed_and_use_exact_credential_ids() {
    let id = "00000000-0000-4000-8000-000000000001";
    let profile_entries = entries(
        id.into(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(profile_entries.len(), 1);
    assert_eq!(profile_entries[0].capability_slot, "codex");
    assert_eq!(profile_entries[0].credential_id, id);
    let gemini_entries = entries(
        String::new(),
        String::new(),
        String::new(),
        id.into(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(gemini_entries.len(), 1);
    assert_eq!(gemini_entries[0].capability_slot, "gemini");
    assert_eq!(gemini_entries[0].credential_id, id);
    let amp_entries = entries(
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        id.into(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(amp_entries.len(), 1);
    assert_eq!(amp_entries[0].capability_slot, "amp");
    assert_eq!(amp_entries[0].credential_id, id);
    let kimi_entries = entries(
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        id.into(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(kimi_entries.len(), 1);
    assert_eq!(kimi_entries[0].capability_slot, "kimi");
    assert_eq!(kimi_entries[0].credential_id, id);
    let zai_entries = entries(
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        id.into(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(zai_entries.len(), 1);
    assert_eq!(zai_entries[0].capability_slot, "zai");
    assert_eq!(zai_entries[0].credential_id, id);
    let antigravity_entries = entries(
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        id.into(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        Vec::new(),
    )
    .unwrap();
    assert_eq!(antigravity_entries.len(), 1);
    assert_eq!(antigravity_entries[0].capability_slot, "antigravity");
    assert_eq!(antigravity_entries[0].credential_id, id);
    let reg_entries = entries(
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        vec![id.into()],
    )
    .unwrap();
    assert_eq!(reg_entries.len(), 1);
    assert_eq!(reg_entries[0].capability_slot, format!("bound/{id}"));
    assert_eq!(reg_entries[0].credential_id, id);
    assert!(
        entries(
            "not-an-id".into(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            Vec::new(),
        )
        .is_err()
    );
}

#[tokio::test]
async fn registry_checkboxes_attach_preserve_and_detach_bound_entries() {
    const REG_ONE: &str = "55555555-5555-4555-8555-555555555555";
    const REG_TWO: &str = "66666666-6666-4666-8666-666666666666";
    let bound_one = format!("bound/{REG_ONE}");
    let bound_two = format!("bound/{REG_TWO}");
    let (api, calls) = upstream(vec![entry("codex", CODEX_ID), entry(&bound_one, REG_ONE)]).await;
    let dashboard = serve(crate::app(config(&api.origin))).await;

    // Submitting two registry checkboxes attaches both bound entries.
    let (status, location) = post_update(
        &dashboard,
        &[
            ("codex", CODEX_ID),
            ("gemini", ""),
            ("amp", ""),
            ("kimi", ""),
            ("zai", ""),
            ("antigravity", ""),
            ("gmail", ""),
            ("slack", ""),
            ("messaging", ""),
            ("registries_present", "1"),
            ("registry", REG_ONE),
            ("registry", REG_TWO),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.contains("message=profile-updated"), "{location}");

    // Submitting registries_present without any checked registry clears them.
    let (status, _) = post_update(
        &dashboard,
        &[
            ("codex", CODEX_ID),
            ("gemini", ""),
            ("amp", ""),
            ("kimi", ""),
            ("zai", ""),
            ("antigravity", ""),
            ("gmail", ""),
            ("slack", ""),
            ("messaging", ""),
            ("registries_present", "1"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // Omitting registries_present preserves the existing bound entry.
    let (status, _) = post_update(
        &dashboard,
        &[
            ("codex", CODEX_ID),
            ("gemini", ""),
            ("amp", ""),
            ("kimi", ""),
            ("zai", ""),
            ("antigravity", ""),
            ("gmail", ""),
            ("slack", ""),
            ("messaging", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    let updates = update_requests(&calls);
    assert_eq!(updates.len(), 3);
    assert_eq!(
        updates[0].entries,
        vec![
            entry("codex", CODEX_ID),
            entry(&bound_one, REG_ONE),
            entry(&bound_two, REG_TWO),
        ]
    );
    assert_eq!(updates[1].entries, vec![entry("codex", CODEX_ID)]);
    assert_eq!(
        updates[2].entries,
        vec![entry("codex", CODEX_ID), entry(&bound_one, REG_ONE)]
    );
}

#[tokio::test]
async fn omitting_gemini_field_preserves_existing_binding_while_empty_string_clears_it() {
    let existing = vec![
        entry("codex", CODEX_ID),
        entry("gemini", GEMINI_ID),
        entry("antigravity", ANTIGRAVITY_ID),
    ];

    // 1. Form without `gemini` or `antigravity` (matches current template): preserves both.
    let (up, calls) = upstream(existing.clone()).await;
    let dashboard = serve(crate::app(config(&up.origin))).await;
    let (status, location) = post_update(
        &dashboard,
        &[
            ("codex", CODEX_ID),
            ("openai", ""),
            ("anthropic", ""),
            ("ssh", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.contains("message=profile-updated"), "{location}");
    assert!(
        calls
            .lock()
            .unwrap()
            .iter()
            .any(|(path, _)| path == GET_PROFILE_RPC),
        "omitted gemini/antigravity fields must read the observed revision"
    );
    let sent = update_requests(&calls);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].entries,
        vec![
            entry("codex", CODEX_ID),
            entry("gemini", GEMINI_ID),
            entry("antigravity", ANTIGRAVITY_ID),
        ]
    );

    // 2. Explicit `gemini=""` and `antigravity=""`: clears both without reading.
    let (up, calls) = upstream(existing.clone()).await;
    let dashboard = serve(crate::app(config(&up.origin))).await;
    let (status, location) = post_update(
        &dashboard,
        &[
            ("codex", CODEX_ID),
            ("openai", ""),
            ("anthropic", ""),
            ("gemini", ""),
            ("amp", ""),
            ("kimi", ""),
            ("zai", ""),
            ("antigravity", ""),
            ("gmail", ""),
            ("slack", ""),
            ("notion", ""),
            ("messaging", ""),
            ("ssh", ""),
            ("registries_present", "1"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.contains("message=profile-updated"), "{location}");
    assert!(
        !calls
            .lock()
            .unwrap()
            .iter()
            .any(|(path, _)| path == GET_PROFILE_RPC),
        "explicit gemini=\"\" and antigravity=\"\" must not preserve previous bindings"
    );
    let sent = update_requests(&calls);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].entries, vec![entry("codex", CODEX_ID)]);

    // 3. Explicit `gemini=<new-id>` with omitted `antigravity`: replaces gemini and preserves antigravity.
    let (up, calls) = upstream(existing).await;
    let dashboard = serve(crate::app(config(&up.origin))).await;
    let (status, location) = post_update(
        &dashboard,
        &[
            ("codex", CODEX_ID),
            ("openai", ""),
            ("anthropic", ""),
            ("gemini", GEMINI_NEW_ID),
            ("ssh", ""),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.contains("message=profile-updated"), "{location}");
    let sent = update_requests(&calls);
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].entries,
        vec![
            entry("codex", CODEX_ID),
            entry("gemini", GEMINI_NEW_ID),
            entry("antigravity", ANTIGRAVITY_ID),
        ]
    );
}

#[test]
fn a_refused_sign_in_edit_asks_and_lists_where_it_goes() {
    use super::super::tests::{page_view, render_view, render_with};
    use crate::credentials_connect::{
        ConfirmationKind, CredentialSettingsData, ReachedEnvironment,
    };
    use crate::view::{CredentialChoicesView, CredentialProfileRowView};

    const WORK: &str = "00000000-0000-4000-8000-000000000032";
    const SOLO: &str = "00000000-0000-4000-8000-000000000033";
    const SIGN_IN: &str = "00000000-0000-4000-8000-000000000034";
    const DRAFT: &str = "00000000-0000-4000-8000-000000000003";

    let data = || CredentialSettingsData {
        credentials: Vec::new(),
        profiles: vec![CredentialProfileRowView {
            id: PROFILE_ID.into(),
            name: "dev".into(),
            revision: 9,
            is_default: false,
            entries: Vec::new(),
            attention: Vec::new(),
            codex: String::new(),
            openai: String::new(),
            anthropic: String::new(),
            gemini: String::new(),
            amp: String::new(),
            kimi: String::new(),
            zai: String::new(),
            antigravity: String::new(),
            gmail: String::new(),
            slack: String::new(),
            messaging: String::new(),
            notion: String::new(),
            ssh: String::new(),
            registries: Vec::new(),
            bound_tokens: Vec::new(),
        }],
        choices: CredentialChoicesView::default(),
    };
    let delivery = |environments| ProfileDeliveryView {
        kind: ConfirmationKind::DirectDelivery,
        profile_id: PROFILE_ID.into(),
        expected_revision: 9,
        codex: String::new(),
        openai: String::new(),
        anthropic: SIGN_IN.into(),
        gemini: Some(String::new()),
        amp: None,
        kimi: None,
        zai: None,
        antigravity: None,
        ssh: String::new(),
        registries: None,
        bound_tokens: None,
        environments,
    };
    let confirmation = |html: &str| {
        let start = html
            .find(&format!(
                "<dialog class=\"cw-dialog cw-credential-dialog\" data-dialog id=\"profile-{PROFILE_ID}-confirm\""
            ))
            .expect("no confirmation dialog");
        let end = start + html[start..].find("</dialog>").unwrap();
        html[start..end].to_owned()
    };

    let page = page_view("", "", data(), &format!("?creation_draft={DRAFT}"), "");
    let reached = vec![
        ReachedEnvironment {
            id: WORK.into(),
            name: "work".into(),
            shared: true,
            owner_id: String::new(),
            owner_email: String::new(),
            running: true,
        },
        ReachedEnvironment {
            id: SOLO.into(),
            name: "solo".into(),
            shared: false,
            owner_id: String::new(),
            owner_email: String::new(),
            running: true,
        },
    ];
    let html = render_with(&page, Some(&delivery(reached)));
    let dialog = confirmation(&html);
    assert!(dialog.contains("data-dialog-auto-open>"));
    assert!(dialog.contains(&format!(
        "<h2 id=\"profile-{PROFILE_ID}-confirm-title\">Edit profile \"dev\"</h2>"
    )));
    assert!(dialog.contains(
        "<p>Anyone who can open an environment using profile &#34;dev&#34; will be able to read this sign-in, including work, which others can open. Continue?</p>"
    ));
    assert!(dialog.contains(
        "<h3 class=\"cw-section-label\">Reaches 2 environments</h3><ul class=\"cw-row-list\" aria-label=\"Environments\"><li><strong>work</strong> <span class=\"cw-badge\" data-tone=\"warning\">Others can open</span></li><li><strong>solo</strong></li>"
    ));
    assert!(dialog.contains(&format!(
        "action=\"/settings/credentials/_actions/profiles/update?creation_draft={DRAFT}\""
    )));
    for (name, value) in [
        ("_csrf", "synthetic-csrf"),
        ("profile_id", PROFILE_ID),
        ("expected_revision", "9"),
        ("codex", ""),
        ("openai", ""),
        ("anthropic", SIGN_IN),
        ("gemini", ""),
        ("ssh", ""),
        ("confirmed_environments", &format!("{WORK} {SOLO}")),
    ] {
        assert!(
            dialog.contains(&format!(
                "<input type=\"hidden\" name=\"{name}\" value=\"{value}\">"
            )),
            "{name}"
        );
    }
    assert!(!dialog.contains("name=\"antigravity\""));
    assert!(dialog.contains(&format!(
        "<form class=\"cw-dialog-launcher\" method=\"get\" action=\"/settings/credentials/\"><input type=\"hidden\" name=\"creation_draft\" value=\"{DRAFT}\"><button class=\"cw-button cw-button--outline\" type=\"submit\" data-dialog-close autofocus>Cancel</button></form>"
    )));
    assert!(dialog.contains(&format!(
        "<button class=\"cw-button\" type=\"submit\" form=\"profile-{PROFILE_ID}-confirm-form\">Continue</button>"
    )));

    // Reaching no environment still asks and lists nothing.
    let empty_page = page_view("", "", data(), "", "");
    let empty_html = render_with(&empty_page, Some(&delivery(Vec::new())));
    let empty_dialog = confirmation(&empty_html);
    assert!(empty_dialog.contains("will be able to read this sign-in. Continue?</p>"));
    assert!(!empty_dialog.contains("<ul") && !empty_dialog.contains("<h3"));
    assert!(
        empty_dialog.contains("<input type=\"hidden\" name=\"confirmed_environments\" value=\"\">")
    );
    assert!(!render_view(&empty_page).contains("-confirm\""));
}

#[test]
fn confirmation_ids_and_saved_edit_reach_messages_are_validated() {
    const WORK: &str = "00000000-0000-4000-8000-000000000032";
    const SOLO: &str = "00000000-0000-4000-8000-000000000033";

    assert_eq!(confirmed_ids(""), Ok(Vec::new()));
    assert_eq!(
        confirmed_ids(&format!("{WORK} {SOLO}")),
        Ok(vec![WORK.to_owned(), SOLO.to_owned()])
    );
    for field in [
        "env-a".to_owned(),
        format!("{WORK} {WORK}"),
        format!("{WORK}  {SOLO}"),
        format!("{WORK},{SOLO}"),
        format!(" {WORK}"),
    ] {
        assert_eq!(confirmed_ids(&field), Err(()), "{field}");
    }
    let reach = |applied, at_next_restart, stopped| EditReach {
        applied,
        at_next_restart,
        stopped,
    };
    assert_eq!(
        message(&updated(reach(3, 1, 2))),
        "Profile updated. Applied to 3 running environments. 2 stopped ones get it when they start, and 1 at its next restart."
    );
    assert_eq!(updated(reach(0, 0, 0)), "profile-updated");
    assert_eq!(message("profile-updated"), "Profile updated.");
    assert_eq!(message("profile-renamed"), "Profile renamed.");
    for code in [
        "profile-updated-3-1",
        "profile-updated-3-1-2-4",
        "profile-updated-+3-1-2",
        "profile-updated-3--1-2",
        "profile-updated-4294967296-0-0",
        "profile-updated-0-0-0",
    ] {
        assert_eq!(message(code), "", "{code}");
    }
}

#[tokio::test]
async fn bound_token_checkboxes_coexist_with_registries_and_detach_cleanly() {
    const REG_ID: &str = "55555555-5555-4555-8555-555555555555";
    const BOUND_ONE: &str = "77777777-7777-4777-8777-777777777777";
    const BOUND_TWO: &str = "88888888-8888-4888-8888-888888888888";
    let slot_reg = format!("bound/{REG_ID}");
    let slot_one = format!("bound/{BOUND_ONE}");
    let slot_two = format!("bound/{BOUND_TWO}");
    let (api, calls) = upstream(vec![
        entry("codex", CODEX_ID),
        entry(&slot_reg, REG_ID),
        entry(&slot_one, BOUND_ONE),
    ])
    .await;
    let dashboard = serve(crate::app(config(&api.origin))).await;

    // 1. Submitting both registry and bound_token checkboxes attaches all three.
    let (status, location) = post_update(
        &dashboard,
        &[
            ("codex", CODEX_ID),
            ("gemini", ""),
            ("amp", ""),
            ("kimi", ""),
            ("zai", ""),
            ("antigravity", ""),
            ("gmail", ""),
            ("slack", ""),
            ("notion", ""),
            ("messaging", ""),
            ("registries_present", "1"),
            ("registry", REG_ID),
            ("bound_tokens_present", "1"),
            ("bound_token", BOUND_ONE),
            ("bound_token", BOUND_TWO),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.contains("message=profile-updated"), "{location}");

    // 2. Unchecking bound tokens while keeping the registry detaches only bound tokens.
    let (status, _) = post_update(
        &dashboard,
        &[
            ("codex", CODEX_ID),
            ("gemini", ""),
            ("amp", ""),
            ("kimi", ""),
            ("zai", ""),
            ("antigravity", ""),
            ("gmail", ""),
            ("slack", ""),
            ("notion", ""),
            ("messaging", ""),
            ("registries_present", "1"),
            ("registry", REG_ID),
            ("bound_tokens_present", "1"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);

    // 3. Duplicate ID submitted across both registry and bound_token is refused.
    let (status, location) = post_update(
        &dashboard,
        &[
            ("codex", CODEX_ID),
            ("gemini", ""),
            ("amp", ""),
            ("kimi", ""),
            ("zai", ""),
            ("antigravity", ""),
            ("gmail", ""),
            ("slack", ""),
            ("notion", ""),
            ("messaging", ""),
            ("registries_present", "1"),
            ("registry", BOUND_ONE),
            ("bound_tokens_present", "1"),
            ("bound_token", BOUND_ONE),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert!(location.contains("error=profile-invalid"), "{location}");

    let updates = update_requests(&calls);
    assert_eq!(updates.len(), 2);
    assert_eq!(
        updates[0].entries,
        vec![
            entry("codex", CODEX_ID),
            entry(&slot_reg, REG_ID),
            entry(&slot_one, BOUND_ONE),
            entry(&slot_two, BOUND_TWO),
        ]
    );
    assert_eq!(
        updates[1].entries,
        vec![entry("codex", CODEX_ID), entry(&slot_reg, REG_ID)]
    );
}
