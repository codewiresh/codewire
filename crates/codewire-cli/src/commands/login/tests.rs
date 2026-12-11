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

    let keys = super::super::login_screen::KeyWatch::new();
    let result = finish_login_with(
        &client,
        &credentials,
        &keys,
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

    let keys = super::super::login_screen::KeyWatch::new();
    let result = finish_login_with(
        &client,
        &credentials,
        &keys,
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

    let keys = super::super::login_screen::KeyWatch::new();
    let result = finish_login_with(
        &client,
        &credentials,
        &keys,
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

    let keys = super::super::login_screen::KeyWatch::new();
    let result = finish_login_with(
        &client,
        &credentials,
        &keys,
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

    let keys = super::super::login_screen::KeyWatch::new();
    let finished = finish_login_with(
        &client,
        &credentials,
        &keys,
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

        let keys = super::super::login_screen::KeyWatch::new();
        let Err((error, revocation)) = finish_login_with(
            &client,
            &credentials,
            &keys,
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

    let keys = super::super::login_screen::KeyWatch::new();
    let Err((error, revocation)) = finish_login_with(
        &client,
        &credentials,
        &keys,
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

#[tokio::test]
async fn ctrl_c_while_waiting_between_device_polls_cancels_without_revoking() {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/api/oauth/token"))
        .respond_with(wiremock::ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 0).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 0).await;

    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let keys = super::super::login_screen::KeyWatch::new();
    let poll = poll_device_authorization(
        &client,
        "device-code-6365",
        Duration::from_secs(60),
        Instant::now() + Duration::from_secs(120),
        &keys,
    );
    let result = tokio::join!(poll, async {
        tokio::task::yield_now().await;
        keys.cancel_for_test();
    })
    .0
    .unwrap();
    assert!(result.is_none(), "cancel before poll must issue no tokens");
}

#[tokio::test]
async fn ctrl_c_during_device_token_exchange_still_returns_and_revokes_issued_tokens() {
    struct CancelDuringExchange(std::sync::Arc<super::super::login_screen::KeyWatch>);
    impl wiremock::Respond for CancelDuringExchange {
        fn respond(&self, _request: &wiremock::Request) -> wiremock::ResponseTemplate {
            self.0.cancel_for_test();
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "access-token-6365",
                "refresh_token": "refresh-token-6365",
                "token_type": "Bearer",
                "expires_in": 3600,
                "scope": "openid codewire.api"
            }))
        }
    }

    let server = wiremock::MockServer::start().await;
    let keys = std::sync::Arc::new(super::super::login_screen::KeyWatch::new());
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/api/oauth/token"))
        .respond_with(CancelDuringExchange(keys.clone()))
        .expect(1)
        .mount(&server)
        .await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 1).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 1).await;

    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let credentials = poll_device_authorization(
        &client,
        "device-code-6365",
        Duration::ZERO,
        Instant::now() + Duration::from_secs(30),
        &keys,
    )
    .await
    .unwrap()
    .expect("in-flight token exchange must return issued credentials for revocation");

    let mut userinfo_called = false;
    let Err((error, revocation)) =
        complete_device_login_with(&client, credentials, &keys, |_bearer| {
            userinfo_called = true;
            async { unreachable!("cancelled login must not fetch userinfo") }
        })
        .await
    else {
        panic!("expected cancelled post-exchange completion to fail and revoke");
    };
    assert_eq!(error.to_string(), LOGIN_CANCELLED_MESSAGE);
    assert_eq!(revocation, UnsavedLoginRevocation::Revoked);
    assert!(!userinfo_called);
}

#[tokio::test]
async fn ctrl_c_during_pending_device_poll_stops_without_revoking() {
    struct CancelDuringPending(std::sync::Arc<super::super::login_screen::KeyWatch>);
    impl wiremock::Respond for CancelDuringPending {
        fn respond(&self, _request: &wiremock::Request) -> wiremock::ResponseTemplate {
            self.0.cancel_for_test();
            wiremock::ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": "authorization_pending"
            }))
        }
    }

    let server = wiremock::MockServer::start().await;
    let keys = std::sync::Arc::new(super::super::login_screen::KeyWatch::new());
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .and(wiremock::matchers::path("/api/oauth/token"))
        .respond_with(CancelDuringPending(keys.clone()))
        .expect(1)
        .mount(&server)
        .await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 0).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 0).await;

    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let result = poll_device_authorization(
        &client,
        "device-code-6365",
        Duration::ZERO,
        Instant::now() + Duration::from_secs(30),
        &keys,
    )
    .await
    .unwrap();
    assert!(result.is_none());
}

#[tokio::test]
async fn ctrl_c_during_userinfo_cancels_and_revokes_issued_tokens() {
    let server = wiremock::MockServer::start().await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 1).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 1).await;
    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let credentials = issued_credentials(&server.uri());
    let keys = super::super::login_screen::KeyWatch::new();
    let started = tokio::sync::Notify::new();

    let completion = complete_device_login_with(&client, credentials, &keys, |_bearer| {
        started.notify_one();
        async { std::future::pending::<anyhow::Result<OAuthUserInfo>>().await }
    });
    let Err((error, revocation)) = tokio::join!(completion, async {
        started.notified().await;
        keys.cancel_for_test();
    })
    .0
    else {
        panic!("expected Ctrl-C during userinfo to fail and revoke");
    };
    assert_eq!(error.to_string(), LOGIN_CANCELLED_MESSAGE);
    assert_eq!(revocation, UnsavedLoginRevocation::Revoked);
}

#[tokio::test]
async fn ctrl_c_during_org_list_cancels_and_revokes_issued_tokens() {
    let server = wiremock::MockServer::start().await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 1).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 1).await;
    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let credentials = issued_credentials(&server.uri());
    let keys = super::super::login_screen::KeyWatch::new();
    let started = tokio::sync::Notify::new();
    let mut picker_called = false;
    let mut save_called = false;

    let finish = finish_login_with(
        &client,
        &credentials,
        &keys,
        LoginOrgChoice {
            configured_org: None,
            requested_org: None,
            interactive: true,
        },
        |_bearer| {
            started.notify_one();
            async { std::future::pending::<anyhow::Result<Vec<OrgWithRole>>>().await }
        },
        |_orgs| {
            picker_called = true;
            unreachable!("picker must not run after Ctrl-C during org list")
        },
        |_default_org| {
            save_called = true;
            Ok(None)
        },
    );
    let Err((error, revocation)) = tokio::join!(finish, async {
        started.notified().await;
        keys.cancel_for_test();
    })
    .0
    else {
        panic!("expected Ctrl-C during org list to fail and revoke");
    };
    assert_eq!(error.to_string(), LOGIN_CANCELLED_MESSAGE);
    assert_eq!(revocation, UnsavedLoginRevocation::Revoked);
    assert!(!picker_called);
    assert!(!save_called);
}

#[tokio::test]
async fn ctrl_c_before_save_aborts_and_revokes_issued_tokens() {
    let server = wiremock::MockServer::start().await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 1).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 1).await;
    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let credentials = issued_credentials(&server.uri());
    let keys = super::super::login_screen::KeyWatch::new();
    let orgs = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Codewire", "codewire", "admin"),
    ];
    let mut save_called = false;

    let Err((error, revocation)) = finish_login_with(
        &client,
        &credentials,
        &keys,
        LoginOrgChoice {
            configured_org: None,
            requested_org: None,
            interactive: true,
        },
        |_bearer| async move { Ok(orgs) },
        |orgs| {
            keys.cancel_for_test();
            Ok(orgs[0].clone())
        },
        |_default_org| {
            save_called = true;
            Ok(None)
        },
    )
    .await
    else {
        panic!("expected Ctrl-C before save to fail and revoke");
    };
    assert_eq!(error.to_string(), LOGIN_CANCELLED_MESSAGE);
    assert_eq!(revocation, UnsavedLoginRevocation::Revoked);
    assert!(!save_called, "cancelled login must never save credentials");
}

#[tokio::test]
async fn multi_org_login_saves_without_revoking_when_picker_cannot_prompt() {
    let cases = [
        (
            "pty stdin with piped stdout and stderr",
            crate::output::TerminalFacts {
                stdin_tty: true,
                stdout_tty: false,
                stderr_tty: false,
                columns: None,
                rows: None,
            },
            vec![("TERM", "xterm-256color")],
        ),
        (
            "pty stdin and stdout with piped stderr",
            crate::output::TerminalFacts {
                stdin_tty: true,
                stdout_tty: true,
                stderr_tty: false,
                columns: None,
                rows: None,
            },
            vec![("TERM", "xterm-256color")],
        ),
        (
            "dumb terminal cannot draw live picker",
            crate::output::TerminalFacts {
                stdin_tty: true,
                stdout_tty: true,
                stderr_tty: true,
                columns: Some(80),
                rows: Some(24),
            },
            vec![("TERM", "dumb")],
        ),
    ];

    for (label, facts, env_vars) in cases {
        let server = wiremock::MockServer::start().await;
        mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 0).await;
        mock_revocation(&server, "access_token", "access-token-6365", 200, 0).await;
        let client = OAuthClient::for_server_url(server.uri()).unwrap();
        let credentials = issued_credentials(&server.uri());
        let orgs = vec![
            test_org("org_1", "Noel Labs", "noel-labs", "owner"),
            test_org("org_2", "Codewire", "codewire", "admin"),
        ];
        let env = config::MapEnv::new(env_vars);
        let keys = super::super::login_screen::KeyWatch::new();
        let mut picker_called = false;
        let mut save_called = false;
        let mut saved_org = Some("unexpected".to_owned());

        let finished = finish_login_with(
            &client,
            &credentials,
            &keys,
            LoginOrgChoice::for_terminal(None, None, &facts, &env),
            |_bearer| async move { Ok(orgs) },
            |orgs| {
                picker_called = true;
                // Mirrors org_choice's non-interactive fallback, which bails on
                // multiple orgs and would trigger token revocation if called.
                Ok(select_org(orgs, None)?.clone())
            },
            |default_org| {
                save_called = true;
                saved_org = default_org.map(str::to_owned);
                Ok(None)
            },
        )
        .await
        .unwrap_or_else(|(error, revocation)| {
            panic!(
                "{label}: expected sign-in to save without revoking, got {error:#} ({revocation:?})"
            )
        });

        assert!(!picker_called, "{label}: picker must not be invoked");
        assert!(save_called, "{label}: sign-in must be saved");
        assert_eq!(saved_org, None, "{label}: no default org should be saved");
        assert!(
            matches!(
                finished.org_resolution,
                LoginOrgResolution::SelectionRequired
            ),
            "{label}: expected SelectionRequired, got {:?}",
            finished.org_resolution
        );
        let outcome = login_outcome(
            &finished.org_resolution,
            &finished.orgs,
            crate::output::Style::new(false, crate::output::Charset::Ascii),
        );
        assert_eq!(
            outcome,
            "You're in 2 organizations and none is your default yet.\n-> cw org set noel-labs",
            "{label}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn multi_org_login_prompts_when_stdin_and_stderr_are_live_terminals() {
    let server = wiremock::MockServer::start().await;
    mock_revocation(&server, "refresh_token", "refresh-token-6365", 200, 0).await;
    mock_revocation(&server, "access_token", "access-token-6365", 200, 0).await;
    let client = OAuthClient::for_server_url(server.uri()).unwrap();
    let credentials = issued_credentials(&server.uri());
    let orgs = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Codewire", "codewire", "admin"),
    ];
    let facts = crate::output::TerminalFacts {
        stdin_tty: true,
        stdout_tty: false,
        stderr_tty: true,
        columns: Some(80),
        rows: Some(24),
    };
    let env = config::MapEnv::new([("TERM", "xterm-256color")]);
    let keys = super::super::login_screen::KeyWatch::new();
    let mut picker_called = false;
    let mut saved_org = None;

    let finished = finish_login_with(
        &client,
        &credentials,
        &keys,
        LoginOrgChoice::for_terminal(None, None, &facts, &env),
        |_bearer| async move { Ok(orgs) },
        |orgs| {
            picker_called = true;
            Ok(orgs[1].clone())
        },
        |default_org| {
            saved_org = default_org.map(str::to_owned);
            Ok(None)
        },
    )
    .await
    .unwrap();

    assert!(picker_called, "interactive terminal should prompt for org");
    assert_eq!(saved_org.as_deref(), Some("org_2"));
    assert!(
        matches!(&finished.org_resolution, LoginOrgResolution::Selected(org) if org.id == "org_2"),
        "expected Selected(org_2), got {:?}",
        finished.org_resolution
    );
}
