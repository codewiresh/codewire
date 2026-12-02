use super::*;

fn issued_credentials(issuer: &str) -> OAuthCredentials {
    OAuthCredentials::new(
        issuer,
        "codewire-cli",
        "access-token-6365",
        "refresh-token-6365",
        1_800_000_000,
        "openid codewire.api",
    )
    .unwrap()
}

fn test_org(id: &str, name: &str, slug: &str, role: &str) -> OrgWithRole {
    OrgWithRole {
        id: id.to_string(),
        name: name.to_string(),
        slug: slug.to_string(),
        role: role.to_string(),
        ..OrgWithRole::default()
    }
}

async fn mock_revocation(
    server: &wiremock::MockServer,
    hint: &str,
    token: &str,
    status: u16,
    calls: u64,
) {
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/api/oauth/revoke"))
        .and(wiremock::matchers::body_string_contains(format!(
            "token_type_hint={hint}"
        )))
        .and(wiremock::matchers::body_string_contains(format!(
            "token={token}"
        )))
        .respond_with(wiremock::ResponseTemplate::new(status).set_body_string("revocation refused"))
        .expect(calls)
        .mount(server)
        .await;
}

#[tokio::test]
async fn picker_cancel_revokes_issued_tokens_and_saves_nothing() {
    let server = wiremock::MockServer::start().await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 1).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 1).await;
    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let credentials = issued_credentials(&server.uri());
    let orgs = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Codewire", "codewire", "admin"),
    ];
    let mut save_called = false;

    let result = finish_login_with(
        &client,
        &credentials,
        LoginOrgChoice {
            configured_org: None,
            requested_org: None,
            interactive: true,
        },
        |_bearer| async move { Ok(orgs) },
        |_orgs| Err(anyhow::anyhow!("canceled; nothing selected")),
        |_default_org| {
            save_called = true;
            Ok(None)
        },
    )
    .await;

    let Err((error, revocation)) = result else {
        panic!("expected picker cancel to return an error");
    };
    assert_eq!(error.to_string(), "canceled; nothing selected");
    assert_eq!(revocation, UnsavedLoginRevocation::Revoked);
    assert_eq!(
        revocation.notice(),
        "Sign-in was not saved; the server ended the issued sign-in."
    );
    assert!(!save_called, "picker cancel must not save credentials");
}

#[tokio::test]
async fn failed_org_list_revokes_issued_tokens_and_saves_nothing() {
    let server = wiremock::MockServer::start().await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 1).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 1).await;
    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let credentials = issued_credentials(&server.uri());
    let mut picker_called = false;
    let mut save_called = false;

    let result = finish_login_with(
        &client,
        &credentials,
        LoginOrgChoice {
            configured_org: None,
            requested_org: None,
            interactive: true,
        },
        |_bearer| async { Err(anyhow::anyhow!("server unavailable")) },
        |_orgs| {
            picker_called = true;
            unreachable!("picker should not run after failed org list")
        },
        |_default_org| {
            save_called = true;
            Ok(None)
        },
    )
    .await;

    let Err((error, revocation)) = result else {
        panic!("expected failed org list to return an error");
    };
    assert_eq!(
        format!("{error:#}"),
        "list organizations after login: server unavailable"
    );
    assert_eq!(revocation, UnsavedLoginRevocation::Revoked);
    assert!(!picker_called);
    assert!(!save_called);
}

#[tokio::test]
async fn failed_org_resolution_revokes_issued_tokens_and_saves_nothing() {
    let server = wiremock::MockServer::start().await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 1).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 1).await;
    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let credentials = issued_credentials(&server.uri());
    let orgs = vec![test_org("org_1", "Noel Labs", "noel-labs", "owner")];
    let mut save_called = false;

    let result = finish_login_with(
        &client,
        &credentials,
        LoginOrgChoice {
            configured_org: None,
            requested_org: Some("missing-org"),
            interactive: false,
        },
        |_bearer| async move { Ok(orgs) },
        |_orgs| unreachable!("picker should not run for explicit --org"),
        |_default_org| {
            save_called = true;
            Ok(None)
        },
    )
    .await;

    let Err((_, revocation)) = result else {
        panic!("expected unknown --org to return an error");
    };
    assert_eq!(revocation, UnsavedLoginRevocation::Revoked);
    assert!(!save_called);
}

#[tokio::test]
async fn failed_save_revokes_issued_tokens() {
    let server = wiremock::MockServer::start().await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 1).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 1).await;
    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let credentials = issued_credentials(&server.uri());
    let orgs = vec![test_org("org_1", "Noel Labs", "noel-labs", "owner")];

    let result = finish_login_with(
        &client,
        &credentials,
        LoginOrgChoice {
            configured_org: None,
            requested_org: None,
            interactive: false,
        },
        |_bearer| async move { Ok(orgs) },
        |_orgs| unreachable!("single org is auto-selected"),
        |_default_org| Err(anyhow::anyhow!("save OAuth credentials: permission denied")),
    )
    .await;

    let Err((error, revocation)) = result else {
        panic!("expected failed save to return an error");
    };
    assert_eq!(
        error.to_string(),
        "save OAuth credentials: permission denied"
    );
    assert_eq!(revocation, UnsavedLoginRevocation::Revoked);
}

#[tokio::test]
async fn successful_login_does_not_revoke_tokens() {
    let server = wiremock::MockServer::start().await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 0).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 0).await;
    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let credentials = issued_credentials(&server.uri());
    let orgs = vec![test_org("org_1", "Noel Labs", "noel-labs", "owner")];
    let mut saved_org = None;

    let finished = finish_login_with(
        &client,
        &credentials,
        LoginOrgChoice {
            configured_org: None,
            requested_org: None,
            interactive: false,
        },
        |_bearer| async move { Ok(orgs) },
        |_orgs| unreachable!("single org is auto-selected"),
        |default_org| {
            saved_org = default_org.map(str::to_owned);
            Ok(None)
        },
    )
    .await
    .unwrap();

    assert_eq!(saved_org.as_deref(), Some("org_1"));
    assert_eq!(finished.orgs.len(), 1);
}

#[tokio::test]
async fn revocation_failure_reports_unconfirmed_and_preserves_original_error() {
    for (refresh_status, access_status, access_calls) in [(500, 200, 0), (200, 400, 1)] {
        let server = wiremock::MockServer::start().await;
        mock_revocation(
            &server,
            "refresh_token",
            "refresh-token-6365",
            refresh_status,
            1,
        )
        .await;
        mock_revocation(
            &server,
            "access_token",
            "access-token-6365",
            access_status,
            access_calls,
        )
        .await;
        let client = OAuthClient::for_server_url(server.uri()).unwrap();
        let credentials = issued_credentials(&server.uri());
        let orgs = vec![
            test_org("org_1", "Noel Labs", "noel-labs", "owner"),
            test_org("org_2", "Codewire", "codewire", "admin"),
        ];

        let Err((error, revocation)) = finish_login_with(
            &client,
            &credentials,
            LoginOrgChoice {
                configured_org: None,
                requested_org: None,
                interactive: true,
            },
            |_bearer| async move { Ok(orgs) },
            |_orgs| Err(anyhow::anyhow!("canceled; nothing selected")),
            |_default_org| Ok(None),
        )
        .await
        else {
            panic!("expected picker cancel to return an error");
        };

        assert_eq!(error.to_string(), "canceled; nothing selected");
        let UnsavedLoginRevocation::NotConfirmed {
            reason,
            access_token_expires_at_unix,
        } = &revocation
        else {
            panic!("expected unconfirmed revocation, got {revocation:?}");
        };
        assert!(reason.contains("revocation refused"), "{reason}");
        assert_eq!(*access_token_expires_at_unix, 1_800_000_000);
        let notice = revocation.notice();
        assert!(
            notice.contains("Sign-in was not saved, and the server did not confirm it ended"),
            "{notice}"
        );
        assert!(notice.contains("until 2027-01-15 08:00 UTC"), "{notice}");
    }
}

#[tokio::test]
async fn unreachable_revocation_endpoint_reports_unconfirmed_and_preserves_original_error() {
    let server_url = "http://127.0.0.1:1";
    let client = OAuthClient::for_server_url(server_url).unwrap();
    let credentials = issued_credentials(server_url);

    let Err((error, revocation)) = finish_login_with(
        &client,
        &credentials,
        LoginOrgChoice {
            configured_org: None,
            requested_org: None,
            interactive: false,
        },
        |_bearer| async { Err(anyhow::anyhow!("connection reset")) },
        |_orgs| unreachable!(),
        |_default_org| Ok(None),
    )
    .await
    else {
        panic!("expected failed org list to return an error");
    };

    assert_eq!(
        format!("{error:#}"),
        "list organizations after login: connection reset"
    );
    assert_eq!(
        revocation,
        UnsavedLoginRevocation::NotConfirmed {
            reason: "the server could not be reached".to_owned(),
            access_token_expires_at_unix: 1_800_000_000,
        }
    );
}

#[test]
fn login_outcome_notes_waiting_for_activation_only_when_pending() {
    let style = crate::output::Style::new(false, crate::output::Charset::Ascii);
    let active = test_org("org_1", "Acme", "acme", "owner");
    let active_text = login_outcome(
        &LoginOrgResolution::Selected(active.clone()),
        std::slice::from_ref(&active),
        style,
    );
    assert_eq!(active_text, "Default org: Acme (acme).");

    let mut waiting = active;
    waiting.cloud_activation_pending = true;
    let waiting_text = login_outcome(
        &LoginOrgResolution::Selected(waiting.clone()),
        std::slice::from_ref(&waiting),
        style,
    );
    assert!(
        waiting_text.contains("Default org: Acme (acme)."),
        "{waiting_text}"
    );
    assert!(
        waiting_text.contains("waiting for capacity activation")
            && waiting_text.contains("cw create --local"),
        "{waiting_text}"
    );
}
