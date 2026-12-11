use super::*;

fn url(raw: &str) -> Url {
    Url::parse(raw).unwrap()
}

#[test]
fn a_broker_started_without_an_answer_refuses_every_untouched_forward() {
    assert_eq!(
        UntouchedForwards::default().check(&url("https://api.anthropic.com/v1/messages"), false),
        Err(BrokerRequestError::NameNotAllowed)
    );
}

#[test]
fn only_a_named_host_on_443_is_forwarded() {
    let rule = UntouchedForwards::AllowedHosts(["api.anthropic.com".to_owned()].into());
    assert_eq!(
        rule.check(&url("https://api.anthropic.com/v1/messages"), false),
        Ok(())
    );
    assert_eq!(
        rule.check(&url("https://API.Anthropic.com/v1/messages"), false),
        Ok(())
    );
    for refused in [
        "https://chatgpt.com/backend-api/codex",
        "https://api.anthropic.com:8443/v1/messages",
        "http://api.anthropic.com/v1/messages",
    ] {
        assert_eq!(
            rule.check(&url(refused), false),
            Err(BrokerRequestError::NameNotAllowed),
            "{refused}"
        );
    }
}

/// A `*.` entry lets through only a routed forward to a name exactly one
/// label under a routed suffix; it never stands in for an exact host, and
/// one for any other suffix counts for nothing.
#[test]
fn a_routed_suffix_entry_allows_only_a_routed_forward_one_label_under_it() {
    let rule = UntouchedForwards::AllowedHosts(
        ["*.chatgpt.com".to_owned(), "*.example.com".to_owned()].into(),
    );
    assert_eq!(
        rule.check(
            &url("https://a.chatgpt.com/backend-api/codex/responses"),
            true
        ),
        Ok(())
    );
    for (target, routed) in [
        ("https://a.chatgpt.com/backend-api/codex/responses", false),
        ("https://a.b.chatgpt.com/backend-api/codex/responses", true),
        ("https://chatgpt.com/backend-api/codex/responses", true),
        ("https://a.example.com/", true),
        (
            "https://a.chatgpt.com:8443/backend-api/codex/responses",
            true,
        ),
    ] {
        assert_eq!(
            rule.check(&url(target), routed),
            Err(BrokerRequestError::NameNotAllowed),
            "{target} {routed}"
        );
    }
}

#[test]
fn a_hosted_broker_refuses_whatever_is_allowed() {
    for git_challenge in [false, true] {
        for target in [
            "https://api.anthropic.com/v1/messages",
            "https://github.com/owner/repo.git/info/refs?service=git-upload-pack",
        ] {
            assert_eq!(
                UntouchedForwards::Refused { git_challenge }.check(&url(target), false),
                Err(BrokerRequestError::SelectedCredentialOnly)
            );
        }
    }
}

/// GitHub's challenge needs every condition: a hosted broker whose
/// binding selects the `github` slot, `github.com`, and Git's smart-HTTP
/// grammar exactly. Each request here fails exactly one of them.
#[test]
fn only_gits_smart_http_to_github_com_is_challenged_and_only_when_github_is_selected() {
    let selected = UntouchedForwards::Refused {
        git_challenge: true,
    };
    let challenged = |forwards: &UntouchedForwards, host, method, path, query| {
        forwards.challenges_git(host, &method, path, query)
    };
    let grammar = [
        (
            Method::GET,
            "/owner/repo.git/info/refs",
            Some("service=git-upload-pack"),
        ),
        (
            Method::GET,
            "/owner/repo/info/refs",
            Some("service=git-receive-pack"),
        ),
        (Method::POST, "/owner/repo.git/git-upload-pack", None),
        (Method::POST, "/owner/repo.git/git-receive-pack", None),
    ];
    for (method, path, query) in grammar.clone() {
        assert!(
            challenged(&selected, RouteHost::GitHub, method.clone(), path, query),
            "{method} {path}"
        );
        // Never on the API's host.
        assert!(!challenged(
            &selected,
            RouteHost::GitHubApi,
            method.clone(),
            path,
            query
        ));
        // Never unless the binding selects the github slot, and never on
        // a broker that may forward.
        for other in [
            UntouchedForwards::Refused {
                git_challenge: false,
            },
            UntouchedForwards::AllowedHosts(["github.com".to_owned()].into()),
            UntouchedForwards::default(),
        ] {
            assert!(!challenged(
                &other,
                RouteHost::GitHub,
                method.clone(),
                path,
                query
            ));
        }
    }
    for (method, path, query) in [
        // A service Git does not fetch or push with, or none.
        (
            Method::GET,
            "/owner/repo.git/info/refs",
            Some("service=git-upload-archive"),
        ),
        (
            Method::GET,
            "/owner/repo.git/info/refs",
            Some("service=git-upload-pack&x=1"),
        ),
        (
            Method::GET,
            "/owner/repo.git/info/refs",
            Some("x=1&service=git-upload-pack"),
        ),
        (Method::GET, "/owner/repo.git/info/refs", Some("service=")),
        (Method::GET, "/owner/repo.git/info/refs", Some("")),
        (Method::GET, "/owner/repo.git/info/refs", None),
        // An extra path suffix, or none before the suffix.
        (
            Method::GET,
            "/owner/repo.git/info/refs/x",
            Some("service=git-upload-pack"),
        ),
        (
            Method::GET,
            "/owner/repo.git/info/refsx",
            Some("service=git-upload-pack"),
        ),
        (Method::GET, "/info/refs", Some("service=git-upload-pack")),
        (Method::POST, "/owner/repo.git/git-upload-pack/x", None),
        (Method::POST, "/git-receive-pack", None),
        (Method::POST, "/owner/repo.git/info/lfs/objects/batch", None),
        // A query on a POST, or the other method for a path.
        (
            Method::POST,
            "/owner/repo.git/git-upload-pack",
            Some("service=git-upload-pack"),
        ),
        (
            Method::POST,
            "/owner/repo.git/info/refs",
            Some("service=git-upload-pack"),
        ),
        (Method::GET, "/owner/repo.git/git-upload-pack", None),
        (Method::PUT, "/owner/repo.git/git-receive-pack", None),
        (
            Method::HEAD,
            "/owner/repo.git/info/refs",
            Some("service=git-upload-pack"),
        ),
    ] {
        assert!(
            !challenged(&selected, RouteHost::GitHub, method.clone(), path, query),
            "{method} {path} {query:?}"
        );
    }
}

/// Public release download forwarding on a hosted broker requires every
/// condition: `github` selected, `github.com` (never `api.github.com`),
/// `GET`/`HEAD`, no query, no body, zero credential headers, and a safe
/// public release path (#7612).
#[test]
fn only_unauthenticated_public_github_release_downloads_bypass_hosted_refusal() {
    let selected = UntouchedForwards::Refused {
        git_challenge: true,
    };
    let empty = HeaderMap::new();
    let allowed_paths = [
        "/koalaman/shellcheck/releases/download/v0.11.0/shellcheck-v0.11.0.linux.x86_64.tar.xz",
        "/kubernetes-sigs/kustomize/releases/download/kustomize/v5.6.0/kustomize_v5.6.0_linux_amd64.tar.gz",
        "/owner/repo/releases/download/v1.0/a%20file.tar.gz",
        "/owner/repo/releases/download/v1.0+build.1/tool_(linux).zip",
        "/owner/repo/releases/latest/download/tool.tar.gz",
        "/owner/repo/releases/latest",
    ];
    for path in allowed_paths {
        for method in [Method::GET, Method::HEAD] {
            assert!(
                selected.allows_public_github_release_download(
                    RouteHost::GitHub,
                    &method,
                    path,
                    None,
                    &empty,
                    b"",
                    false,
                ),
                "{method} {path}"
            );
            // Never on api.github.com.
            assert!(
                !selected.allows_public_github_release_download(
                    RouteHost::GitHubApi,
                    &method,
                    path,
                    None,
                    &empty,
                    b"",
                    false,
                ),
                "api host must fail: {method} {path}"
            );
            // Never when github is unselected or on a local AllowedHosts broker.
            for other in [
                UntouchedForwards::Refused {
                    git_challenge: false,
                },
                UntouchedForwards::AllowedHosts(["github.com".to_owned()].into()),
                UntouchedForwards::default(),
            ] {
                assert!(
                    !other.allows_public_github_release_download(
                        RouteHost::GitHub,
                        &method,
                        path,
                        None,
                        &empty,
                        b"",
                        false,
                    ),
                    "{other:?} {method} {path}"
                );
            }
        }
    }
    let sample = "/owner/repo/releases/download/v1.0.0/tool.tar.gz";
    // Any credential header refuses it.
    for name in &CREDENTIAL_HEADERS {
        let mut headers = HeaderMap::new();
        headers.insert(name.clone(), http::HeaderValue::from_static("token-value"));
        assert!(
            !selected.allows_public_github_release_download(
                RouteHost::GitHub,
                &Method::GET,
                sample,
                None,
                &headers,
                b"",
                false,
            ),
            "{name}"
        );
    }
    // Any other method, query, body, or streamed body refuses it.
    for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
        assert!(!selected.allows_public_github_release_download(
            RouteHost::GitHub,
            &method,
            sample,
            None,
            &empty,
            b"",
            false,
        ));
    }
    assert!(!selected.allows_public_github_release_download(
        RouteHost::GitHub,
        &Method::GET,
        sample,
        Some("token=x"),
        &empty,
        b"",
        false,
    ));
    assert!(!selected.allows_public_github_release_download(
        RouteHost::GitHub,
        &Method::GET,
        sample,
        None,
        &empty,
        b"body",
        false,
    ));
    assert!(!selected.allows_public_github_release_download(
        RouteHost::GitHub,
        &Method::GET,
        sample,
        None,
        &empty,
        b"",
        true,
    ));
    // Disallowed or malformed paths.
    for path in [
        "/owner/repo/releases",
        "/owner/repo/releases/tag/v1.0.0",
        "/owner/repo/releases/download",
        "/owner/repo/releases/download/v1.0.0",
        "/owner/repo/releases/download/v1.0.0/",
        "/owner/repo/releases/latest/download",
        "/owner/repo/releases/latest/download/a/b",
        "/owner/repo/releases/latest/extra",
        "/owner/repo/archive/refs/heads/main.zip",
        "/owner/repo/raw/main/README.md",
        "/../repo/releases/download/v1/a.tgz",
        "/owner/../releases/download/v1/a.tgz",
        "/owner/repo/releases/download/../a.tgz",
        "/owner/repo/releases/download/v1/..",
        "/owner/repo/releases/download/v1/%2e%2e",
        "/owner/repo/releases/download/v1/.%2e",
        "/owner/repo/releases/download/v1/a%2fb.tgz",
        "/owner/repo/releases/download/v1/a%5cb.tgz",
        "/owner/repo/releases/download/v1/a%00b.tgz",
        "/owner/repo/releases/download/v1/a%ZZ.tgz",
        "/owner/repo/releases/download/v1/a b.tgz",
        "/owner/repo/releases/download/a/b/c/d/e/f/g/h.tgz",
    ] {
        assert!(
            !selected.allows_public_github_release_download(
                RouteHost::GitHub,
                &Method::GET,
                path,
                None,
                &empty,
                b"",
                false,
            ),
            "{path}"
        );
    }
}
