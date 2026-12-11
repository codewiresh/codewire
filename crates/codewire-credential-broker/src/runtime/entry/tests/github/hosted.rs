//! GitHub's two hosts behind a hosted Sandbox's front door (#4001): nothing
//! goes untouched, so a Git request that carries no placeholder gets
//! GitHub's own challenge where the binding selects the `github` slot, and
//! every other such request is refused; a lease whose placeholder key could
//! not be read refuses the request on either host, as on Anthropic's route.

use super::*;

/// A hosted broker whose binding selects the `github` slot.
fn challenging(recorded: &Recorded) -> OpenAiBroker<Authority, Upstream> {
    recorded
        .broker_without_answer()
        .with_untouched_forwards_refused_challenging_git()
}

fn git(
    method: &str,
    path: &str,
    query: &str,
    headers: &[(&str, String)],
) -> v1::CredentialBridgeRequest {
    github("github.com", method, path, query, headers, b"")
}

/// Git's smart-HTTP requests to `github.com` with no placeholder-shaped
/// value, anonymous or with the user's own token: 401 with GitHub's Basic
/// challenge and a fixed body, no lease, and nothing sent.
#[tokio::test]
async fn gits_request_without_a_placeholder_gets_githubs_challenge() {
    let own = [("authorization", basic(USERS_TOKEN))];
    for (method, path, query, headers) in [
        (
            "GET",
            "/owner/repo.git/info/refs",
            "service=git-upload-pack",
            &[][..],
        ),
        (
            "GET",
            "/owner/repo/info/refs",
            "service=git-receive-pack",
            &[][..],
        ),
        (
            "GET",
            "/owner/repo.git/info/refs",
            "service=git-upload-pack",
            &own[..],
        ),
        ("POST", "/owner/repo.git/git-upload-pack", "", &[][..]),
        ("POST", "/owner/repo.git/git-receive-pack", "", &own[..]),
    ] {
        let recorded = ours();
        let broker = challenging(&recorded);
        let (status, headers, body) = collect(
            broker
                .execute_front_door(git(method, path, query, headers))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert_eq!(
            headers[http::header::WWW_AUTHENTICATE],
            "Basic realm=\"GitHub\""
        );
        assert_eq!(headers[http::header::CACHE_CONTROL], "no-store");
        assert_eq!(
            headers[http::header::CONTENT_TYPE],
            "text/plain; charset=utf-8"
        );
        assert!(
            contains(&body, "Authentication required."),
            "{method} {path}"
        );
        assert!(!contains(&body, USERS_TOKEN));
        assert_eq!(recorded.leases(), 0, "{method} {path}");
        assert!(recorded.outbound().is_empty(), "{method} {path}");
    }
}

/// A streamed push body is answered the same, before anything is read or
/// sent.
#[tokio::test]
async fn a_streamed_git_push_without_a_placeholder_gets_the_challenge() {
    let recorded = ours();
    let broker = challenging(&recorded);
    let mut push = git("POST", "/owner/repo.git/git-receive-pack", "", &[]);
    push.streamed_body = true;
    let (status, headers, _) = collect(
        broker
            .execute_front_door_streamed(push, streamed(vec![vec![b'p'; 1024]]), &Arc::default())
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers[http::header::WWW_AUTHENTICATE],
        "Basic realm=\"GitHub\""
    );
    assert_eq!(recorded.leases(), 0);
    assert!(recorded.outbound().is_empty());
}

/// Each condition on its own side: `api.github.com`, a service Git does not
/// fetch or push with, an extra path suffix and a path off Git's grammar are
/// refused `selected_credential_only` as before; so is Git's own request on
/// a broker whose binding does not select the `github` slot.
#[tokio::test]
async fn every_other_request_without_a_placeholder_is_refused() {
    let selecting = ours();
    let not_selecting = ours();
    let unselected = not_selecting
        .broker_without_answer()
        .with_untouched_forwards_refused();
    let broker = challenging(&selecting);
    for request in [
        github("api.github.com", "GET", "/user", "", &[], b""),
        github(
            "api.github.com",
            "GET",
            "/owner/repo.git/info/refs",
            "service=git-upload-pack",
            &[],
            b"",
        ),
        git(
            "GET",
            "/owner/repo.git/info/refs",
            "service=git-upload-archive",
            &[],
        ),
        git("GET", "/owner/repo.git/info/refs", "", &[]),
        git(
            "GET",
            "/owner/repo.git/info/refs/x",
            "service=git-upload-pack",
            &[],
        ),
        git("POST", "/owner/repo.git/git-upload-pack/x", "", &[]),
        git("POST", "/owner/repo.git/info/lfs/objects/batch", "", &[]),
        git("GET", "/owner/repo/archive/refs/heads/main.zip", "", &[]),
        git("GET", "/owner/repo/releases/tag/v1", "", &[]),
        git(
            "GET",
            "/owner/repo/releases/download/v1/a.tar.gz",
            "token=1",
            &[],
        ),
        github(
            "api.github.com",
            "GET",
            "/repos/koalaman/shellcheck/releases/tags/v0.11.0",
            "",
            &[],
            b"",
        ),
    ] {
        let target = format!(
            "{}{}?{}",
            request.intercepted_host, request.path, request.query
        );
        let refused = broker.execute_front_door(request).await;
        assert_eq!(
            refused.err(),
            Some(BrokerRequestError::SelectedCredentialOnly),
            "{target}"
        );
    }
    let refused = unselected
        .execute_front_door(git(
            "GET",
            "/owner/repo.git/info/refs",
            "service=git-upload-pack",
            &[],
        ))
        .await;
    assert_eq!(
        refused.err(),
        Some(BrokerRequestError::SelectedCredentialOnly)
    );
    for recorded in [selecting, not_selecting] {
        assert_eq!(recorded.leases(), 0);
        assert!(recorded.outbound().is_empty());
    }
}

/// Public GitHub release downloads without any credential header are forwarded
/// unauthenticated on a hosted broker whose binding selects the `github` slot,
/// with zero lease and zero broker token injected (#7612).
#[tokio::test]
async fn unauthenticated_public_release_downloads_are_forwarded_without_a_lease() {
    for (method, path) in [
        (
            "GET",
            "/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz",
        ),
        (
            "HEAD",
            "/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz",
        ),
        (
            "GET",
            "/kubernetes-sigs/kustomize/releases/download/kustomize/v5.6.0/kustomize_v5.6.0_linux_amd64.tar.gz",
        ),
        ("GET", "/owner/repo/releases/latest/download/tool.tar.gz"),
        ("GET", "/owner/repo/releases/latest"),
        ("GET", "/owner/repo/releases/download/v1.0/a%20file.tar.gz"),
    ] {
        let recorded = ours();
        let broker = challenging(&recorded);
        let (status, _, _) = collect(
            broker
                .execute_front_door(git(method, path, "", &[]))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{method} {path}");
        assert_eq!(recorded.leases(), 0, "{method} {path}");
        assert_eq!(recorded.forwarded(), 1, "{method} {path}");
        let outbound = recorded.outbound();
        assert_eq!(outbound.len(), 1);
        assert_eq!(outbound[0].1, format!("https://github.com{path}"));
        assert!(header(&outbound[0], "authorization").is_empty());
        assert!(header(&outbound[0], "cookie").is_empty());
        assert!(!carries(
            &outbound[0],
            std::str::from_utf8(crate::http_test_support::TOKEN).unwrap()
        ));
    }
}

/// On a hosted broker, release download paths carrying any foreign credential
/// or cookie stay refused `selected_credential_only`, carrying any placeholder
/// stay refused `placeholder_outside_route`, unselected bindings stay refused,
/// and network policy refusal still wins before anything is sent (#7612).
#[tokio::test]
async fn release_downloads_with_credentials_or_unselected_binding_stay_refused() {
    let path =
        "/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz";
    for headers in [
        vec![("authorization", format!("Bearer {USERS_TOKEN}"))],
        vec![("authorization", basic(USERS_TOKEN))],
        vec![("cookie", "user_session=1".to_owned())],
        vec![("x-api-key", USERS_TOKEN.to_owned())],
    ] {
        let recorded = ours();
        let broker = challenging(&recorded);
        let refused = broker
            .execute_front_door(git("GET", path, "", &headers))
            .await;
        assert_eq!(
            refused.err(),
            Some(BrokerRequestError::SelectedCredentialOnly),
            "{headers:?}"
        );
        assert_eq!(recorded.leases(), 0);
        assert!(recorded.outbound().is_empty());
    }
    for placeholder in [OURS, THEIRS] {
        for cred in [format!("Bearer {placeholder}"), basic(placeholder)] {
            let recorded = ours();
            let broker = challenging(&recorded);
            let (status, _, body) = collect(
                broker
                    .execute_front_door(git("GET", path, "", &[("authorization", cred)]))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(contains(&body, "Git LFS is not served"));
            assert_eq!(recorded.leases(), 0);
            assert!(recorded.outbound().is_empty());
        }
    }
    // Unselected github slot stays refused.
    let recorded = ours();
    let unselected = recorded
        .broker_without_answer()
        .with_untouched_forwards_refused();
    assert_eq!(
        unselected
            .execute_front_door(git("GET", path, "", &[]))
            .await
            .err(),
        Some(BrokerRequestError::SelectedCredentialOnly)
    );
    assert_eq!(recorded.leases(), 0);
    assert!(recorded.outbound().is_empty());

    // Network policy refusing GitHub still blocks before forwarding.
    let recorded = ours();
    let denied = challenging(&recorded).with_network_policy_allowing_github(false);
    let (status, _, body) = collect(
        denied
            .execute_front_door(git("GET", path, "", &[]))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(contains(&body, "network policy"));
    assert_eq!(recorded.leases(), 0);
    assert!(recorded.outbound().is_empty());
}

/// Authenticated read-only release metadata on `api.github.com` is served with
/// this environment's placeholder, while release asset downloads and release
/// writes remain refused `placeholder_outside_route` without a lease (#7612).
#[tokio::test]
async fn authenticated_release_metadata_is_served_while_asset_downloads_and_writes_stay_refused() {
    let auth = [("authorization", format!("token {OURS}"))];
    for (path, query) in [
        ("/repos/koalaman/shellcheck/releases", "per_page=10&page=1"),
        ("/repos/koalaman/shellcheck/releases/latest", ""),
        ("/repos/koalaman/shellcheck/releases/tags/v0.11.0", ""),
        (
            "/repos/kubernetes-sigs/kustomize/releases/tags/kustomize/v5.6.0",
            "",
        ),
        ("/repos/koalaman/shellcheck/releases/42", ""),
        ("/repos/koalaman/shellcheck/releases/42/assets", "page=1"),
    ] {
        let recorded = ours();
        let broker = challenging(&recorded);
        let (status, _, _) = collect(
            broker
                .execute_front_door(github("api.github.com", "GET", path, query, &auth, b""))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}");
        assert_eq!(recorded.leases(), 1, "{path}");
        assert_eq!(recorded.forwarded(), 0, "{path}");
        assert!(!carries(&recorded.outbound()[0], OURS));
    }
    for (method, path) in [
        ("GET", "/repos/koalaman/shellcheck/releases/assets/7"),
        ("POST", "/repos/koalaman/shellcheck/releases"),
        ("PATCH", "/repos/koalaman/shellcheck/releases/42"),
        ("DELETE", "/repos/koalaman/shellcheck/releases/42"),
        ("POST", "/repos/koalaman/shellcheck/releases/42/assets"),
        ("POST", "/repos/koalaman/shellcheck/releases/generate-notes"),
    ] {
        let recorded = ours();
        let broker = challenging(&recorded);
        let (status, _, body) = collect(
            broker
                .execute_front_door(github("api.github.com", method, path, "", &auth, b""))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], "placeholder_outside_route", "{method} {path}");
        assert_eq!(recorded.leases(), 0, "{method} {path}");
        assert!(recorded.outbound().is_empty(), "{method} {path}");
    }
}

/// A request that carries a placeholder is never challenged: another
/// environment's, once a lease shows it is not ours, is refused like any
/// untouched forward, and this environment's is served.
#[tokio::test]
async fn a_request_carrying_a_placeholder_is_never_challenged() {
    let refs = |placeholder| {
        git(
            "GET",
            "/owner/repo.git/info/refs",
            "service=git-upload-pack",
            &[("authorization", basic(placeholder))],
        )
    };
    let recorded = ours();
    let broker = challenging(&recorded);
    let refused = broker.execute_front_door(refs(THEIRS)).await;
    assert_eq!(
        refused.err(),
        Some(BrokerRequestError::SelectedCredentialOnly)
    );
    assert_eq!(recorded.leases(), 1);
    assert!(recorded.outbound().is_empty());

    let (status, _, _) = collect(broker.execute_front_door(refs(OURS)).await.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(recorded.leases(), 2);
    assert_eq!(recorded.forwarded(), 0);
    assert!(!carries(&recorded.outbound()[0], OURS));
}

/// A lease whose placeholder key could not be read refuses the request on
/// either host, this environment's placeholder and another's alike, and
/// nothing is sent, on a hosted broker and one that may forward (#5087).
#[tokio::test]
async fn a_failed_key_read_refuses_githubs_requests_whatever_they_carry() {
    for hosted in [false, true] {
        let recorded = Recorded {
            placeholder_failed: true,
            ..Recorded::default()
        };
        let broker = if hosted {
            challenging(&recorded)
        } else {
            recorded.broker()
        };
        let mut sent = 0;
        for presented in [OURS, THEIRS] {
            for mut request in on_the_grammar() {
                let credential = if request.intercepted_host == "github.com" {
                    basic(presented)
                } else {
                    format!("token {presented}")
                };
                request.headers = vec![v1::CredentialHttpHeader {
                    name: "authorization".into(),
                    value: credential.into_bytes(),
                }];
                let host = request.intercepted_host.clone();
                let answer = broker.execute_front_door(request).await;
                sent += 1;
                assert_eq!(
                    answer.err(),
                    Some(BrokerRequestError::AuthorityUnavailable),
                    "{host}: refused, never forwarded (hosted: {hosted})"
                );
            }
        }
        assert_eq!(recorded.leases(), sent);
        assert_eq!(recorded.forwarded(), 0);
        assert!(recorded.outbound().is_empty());
    }
}
