//! A profile edit that delivers a sign-in, through the registered route and a
//! synthetic profile service (#6339): the refusal asks in place, Continue
//! sends exactly the environments the dialog listed, a second refusal asks
//! again with the new list, and a saved edit says where it applied.

use super::*;
use codewire_proto::codewire::v1::{
    AccessProfile, AccessProfileEditReach, ListAccessProfilesResponse, UpdateAccessProfileRequest,
    UpdateAccessProfileResponse,
};
use std::collections::VecDeque;

const PATH: &str = "/settings/credentials/";
const UPDATE: &str = "/settings/credentials/_actions/profiles/update";
const SIGN_IN: &str = "00000000-0000-4000-8000-000000000005";
const WORK: &str = "00000000-0000-4000-8000-000000000006";
const SOLO: &str = "00000000-0000-4000-8000-000000000007";
const LATE: &str = "00000000-0000-4000-8000-000000000008";

/// What the synthetic service answers each edit, in order.
enum Reply {
    Refuse(&'static [(&'static str, &'static str, bool)]),
    RefuseOrg(&'static [(&'static str, &'static str, &'static str, bool)]),
    Save(u32, u32, u32),
    Fail(StatusCode, &'static str),
}

type Sent = Arc<Mutex<Vec<UpdateAccessProfileRequest>>>;

/// The refusal as the profile service sends it: the environments as a JSON
/// list in the ErrorInfo's `environments`.
fn delivery_refusal(environments: &[(&str, &str, bool)]) -> axum::response::Response {
    use base64::Engine as _;
    let listed: Vec<_> = environments
        .iter()
        .map(|(id, name, shared)| serde_json::json!({"id": id, "name": name, "shared": shared}))
        .collect();
    let mut info = codewire_proto::google::rpc::ErrorInfo {
        domain: "codewire.sh".into(),
        reason: "DIRECT_DELIVERY_CONFIRMATION_REQUIRED".into(),
        ..Default::default()
    };
    info.metadata.insert(
        "environments".into(),
        serde_json::Value::Array(listed).to_string(),
    );
    let value = base64::engine::general_purpose::STANDARD_NO_PAD.encode(info.encode_to_vec());
    let body = serde_json::json!({"code": "failed_precondition", "message": "synthetic refusal",
        "details": [{"type": "google.rpc.ErrorInfo", "value": value}]});
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

fn org_edit_refusal(environments: &[(&str, &str, &str, bool)]) -> axum::response::Response {
    use base64::Engine as _;
    let listed: Vec<_> = environments
        .iter()
        .map(|(id, name, owner_email, running)| {
            serde_json::json!({
                "id": id,
                "name": name,
                "shared": false,
                "owner_id": format!("uid-{owner_email}"),
                "owner_email": owner_email,
                "running": running,
            })
        })
        .collect();
    let mut info = codewire_proto::google::rpc::ErrorInfo {
        domain: "codewire.sh".into(),
        reason: "ORGANIZATION_PROFILE_EDIT_CONFIRMATION_REQUIRED".into(),
        ..Default::default()
    };
    info.metadata.insert(
        "environments".into(),
        serde_json::Value::Array(listed).to_string(),
    );
    let value = base64::engine::general_purpose::STANDARD_NO_PAD.encode(info.encode_to_vec());
    let body = serde_json::json!({"code": "failed_precondition", "message": "synthetic org refusal",
        "details": [{"type": "google.rpc.ErrorInfo", "value": value}]});
    (StatusCode::BAD_REQUEST, Json(body)).into_response()
}

fn saved(request: UpdateAccessProfileRequest, reach: (u32, u32, u32)) -> Vec<u8> {
    let (applied, at_next_restart, stopped) = reach;
    UpdateAccessProfileResponse {
        access_profile: Some(AccessProfile {
            id: request.access_profile_id,
            name: "dev".into(),
            revision: request.expected_revision + 1,
            entries: request.entries,
            ..Default::default()
        })
        .into(),
        reach: Some(AccessProfileEditReach {
            applied,
            at_next_restart,
            stopped,
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
    .encode_to_vec()
}

async fn profile_service(replies: Vec<Reply>) -> (TestServer, Sent) {
    let replies = Arc::new(Mutex::new(VecDeque::from(replies)));
    let sent = Sent::default();
    let captured = sent.clone();
    let router = Router::new().fallback(any(move |request: axum::extract::Request| {
        let (replies, sent) = (replies.clone(), captured.clone());
        async move {
            let path = request.uri().path().to_owned();
            let body = to_bytes(request.into_body(), 64 * 1024).await.unwrap();
            if path == "/api/auth/get-session" {
                return Json(serde_json::json!({"user": {"id": "synthetic-account",
                    "email": "synthetic@example.test", "two_factor_enabled": true}}))
                .into_response();
            }
            let bytes = if path.ends_with("/UpdateAccessProfile") {
                let request = UpdateAccessProfileRequest::decode(&mut body.as_ref()).unwrap();
                sent.lock().unwrap().push(request.clone());
                let reply = replies.lock().unwrap().pop_front();
                match reply.expect("an edit the test did not expect") {
                    Reply::Refuse(environments) => return delivery_refusal(environments),
                    Reply::RefuseOrg(environments) => return org_edit_refusal(environments),
                    Reply::Fail(status, code) => {
                        let body = serde_json::json!({"code": code, "message": "synthetic"});
                        return (status, Json(body)).into_response();
                    }
                    Reply::Save(applied, restart, stopped) => {
                        saved(request, (applied, restart, stopped))
                    }
                }
            } else if path.ends_with("/ListAccessProfiles") {
                ListAccessProfilesResponse {
                    access_profiles: vec![AccessProfile {
                        id: PROJECT.into(),
                        name: "dev".into(),
                        revision: 9,
                        ..Default::default()
                    }],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListCredentials")
                || path.ends_with("/ListOrganizations")
                || path.ends_with("/GetGitIdentity")
            {
                Vec::new()
            } else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            ([(header::CONTENT_TYPE, "application/proto")], bytes).into_response()
        }
    }));
    (serve(router).await, sent)
}

/// The edit as the dialog posts it: the Anthropic slot moved to a sign-in,
/// with the environments a confirmation carries back.
async fn post_edit(origin: &str, confirmed: Option<&str>) -> reqwest::Response {
    let csrf = crate::security::new_csrf_token();
    let mut form = vec![
        ("_csrf", csrf.as_str()),
        ("profile_id", PROJECT),
        ("expected_revision", "9"),
        ("anthropic", SIGN_IN),
        ("gemini", ""),
        ("antigravity", ""),
        ("gmail", ""),
        ("slack", ""),
        ("messaging", ""),
        ("notion", ""),
        ("amp", ""),
        ("kimi", ""),
        ("zai", ""),
        ("registries_present", "1"),
    ];
    if let Some(ids) = confirmed {
        form.push(("confirmed_environments", ids));
    }
    client()
        .post(format!("{origin}{UPDATE}?creation_draft={DRAFT}"))
        .headers(authority(&csrf))
        .form(&form)
        .send()
        .await
        .unwrap()
}

/// The value of the confirmation form's hidden `name`.
fn carried(html: &str, name: &str) -> String {
    let marker = format!("<input type=\"hidden\" name=\"{name}\" value=\"");
    let dialog = &html[html.find("-confirm-form\"").expect("no confirmation form")..];
    let start = dialog.find(&marker).unwrap() + marker.len();
    dialog[start..start + dialog[start..].find('"').unwrap()].to_owned()
}

#[tokio::test]
async fn a_sign_in_edit_asks_then_sends_exactly_the_environments_it_listed() {
    let (upstream, sent) = profile_service(vec![
        Reply::Refuse(&[(WORK, "work", true), (SOLO, "solo", false)]),
        Reply::Refuse(&[
            (WORK, "work", true),
            (SOLO, "solo", false),
            (LATE, "late", true),
        ]),
        Reply::Save(2, 0, 1),
    ])
    .await;
    let dashboard = serve(crate::app(config(&upstream.origin))).await;

    let asked = post_edit(&dashboard.origin, None).await;
    assert_eq!(asked.status(), StatusCode::OK);
    let html = asked.text().await.unwrap();
    assert!(html.contains("including work, which others can open. Continue?</p>"));
    assert!(html.contains("<li><strong>solo</strong></li>"));
    assert_eq!(carried(&html, "profile_id"), PROJECT);
    assert_eq!(carried(&html, "expected_revision"), "9");
    assert_eq!(carried(&html, "anthropic"), SIGN_IN);
    let first = carried(&html, "confirmed_environments");
    assert_eq!(first, format!("{WORK} {SOLO}"));

    // An environment joined the profile while the dialog was open.
    let again = post_edit(&dashboard.origin, Some(&first)).await;
    assert_eq!(again.status(), StatusCode::OK);
    let html = again.text().await.unwrap();
    assert!(html.contains("including work and late, which others can open. Continue?</p>"));
    let second = carried(&html, "confirmed_environments");
    assert_eq!(second, format!("{WORK} {SOLO} {LATE}"));

    let saved = post_edit(&dashboard.origin, Some(&second)).await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    let target = saved.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        target,
        format!("{PATH}?creation_draft={DRAFT}&message=profile-updated-2-0-1")
    );
    let csrf = crate::security::new_csrf_token();
    let page = client()
        .get(format!("{}{target}", dashboard.origin))
        .headers(authority(&csrf))
        .send()
        .await
        .unwrap();
    assert!(page.text().await.unwrap().contains(
        "role=\"status\">Profile updated. Applied to 2 running environments. 1 stopped one gets it when it starts.</div>"
    ));

    let sent = sent.lock().unwrap();
    let confirmations: Vec<_> = sent
        .iter()
        .map(|request| {
            assert_eq!(request.access_profile_id, PROJECT);
            assert_eq!(request.expected_revision, 9);
            assert_eq!(request.entries.len(), 1);
            assert_eq!(request.entries[0].capability_slot, "anthropic");
            assert_eq!(request.entries[0].credential_id, SIGN_IN);
            request
                .direct_delivery_confirmation
                .as_option()
                .map(|confirmation| confirmation.environment_ids.clone())
        })
        .collect();
    assert_eq!(
        confirmations,
        [
            None,
            Some(vec![WORK.to_owned(), SOLO.to_owned()]),
            Some(vec![WORK.to_owned(), SOLO.to_owned(), LATE.to_owned()]),
        ]
    );
}

#[tokio::test]
async fn other_edit_outcomes_keep_their_redirects() {
    let edit_dialog = format!("dialog=profile-{PROJECT}-edit");
    for (reply, confirmed, outcome, edits) in [
        (
            Some(Reply::Fail(StatusCode::CONFLICT, "aborted")),
            None,
            "error=profile-conflict",
            1,
        ),
        (
            Some(Reply::Fail(StatusCode::BAD_REQUEST, "failed_precondition")),
            None,
            "error=request-failed",
            1,
        ),
        // A refusal whose list isn't exact ids is not shown as a question.
        (
            Some(Reply::Refuse(&[("env-a", "work", true)])),
            None,
            "error=request-failed",
            1,
        ),
        (None, Some("not-an-id"), "error=profile-invalid", 0),
        (
            Some(Reply::Save(0, 0, 0)),
            Some(""),
            "message=profile-updated",
            1,
        ),
    ] {
        let (upstream, sent) = profile_service(reply.into_iter().collect()).await;
        let dashboard = serve(crate::app(config(&upstream.origin))).await;
        let response = post_edit(&dashboard.origin, confirmed).await;
        assert_eq!(response.status(), StatusCode::SEE_OTHER, "{outcome}");
        let target = response.headers()[header::LOCATION].to_str().unwrap();
        assert!(target.contains(outcome), "{target}");
        if outcome.starts_with("error=") {
            assert!(target.ends_with(&edit_dialog), "{target}");
        } else {
            assert!(target.ends_with("&message=profile-updated"), "{target}");
        }
        assert_eq!(sent.lock().unwrap().len(), edits, "{outcome}");
    }
}

#[tokio::test]
async fn organization_profile_edit_confirmation_shows_owners_and_commits_on_confirm() {
    let (upstream, sent) = profile_service(vec![
        Reply::RefuseOrg(&[
            (WORK, "alice-box", "alice@example.test", true),
            (SOLO, "bob-box", "bob@example.test", true),
        ]),
        Reply::Save(2, 0, 0),
    ])
    .await;
    let dashboard = serve(crate::app(config(&upstream.origin))).await;

    let asked = post_edit(&dashboard.origin, None).await;
    assert_eq!(asked.status(), StatusCode::OK);
    let html = asked.text().await.unwrap();
    assert!(
        html.contains("Applies to 2 running Sandboxes: 1 of alice@example.test, 1 of bob@example.test using organization profile &#34;dev&#34;. Continue?"),
        "missing organization edit confirmation question: {html}"
    );
    assert!(html.contains("alice@example.test"));
    assert!(html.contains("bob@example.test"));
    let confirmed = carried(&html, "confirmed_environments");
    assert_eq!(confirmed, format!("{WORK} {SOLO}"));

    let saved = post_edit(&dashboard.origin, Some(&confirmed)).await;
    assert_eq!(saved.status(), StatusCode::SEE_OTHER);
    let sent = sent.lock().unwrap();
    assert_eq!(sent.len(), 2);
    assert_eq!(
        sent[1]
            .direct_delivery_confirmation
            .as_option()
            .map(|c| c.environment_ids.clone()),
        Some(vec![WORK.to_owned(), SOLO.to_owned()])
    );
}
