//! Settings → Credentials action for adding Docker/OCI container registry
//! credentials (Docker Hub, GHCR, or custom private registry).

use axum::{Form, extract::State, http::HeaderMap, response::Response};
use codewire_access::{
    BoundHost, RegistryBinding, RegistryTokenEndpoint, ReservedHosts, StoredRegistryBinding,
    registry_preset,
};

use super::{
    CredentialQuery, addition_error, mutation_cookie, page_redirect, parse_expiration_utc,
    reject_addition, valid_credential_name,
};
use crate::{credentials_connect, state::AppState, view::CredentialRegistrySubmission};

pub(in crate::routes) async fn add_registry_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialRegistrySubmission>,
) -> Response {
    let dialog = "add-registry";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    let username = form.username.trim();
    let password = form.password.into_bytes();
    let expiry = parse_expiration_utc(&form.expiration_utc);
    let parsed = parse_registry_target(
        &form.preset,
        &form.registry_hosts,
        username,
        &form.token_endpoint,
    );
    if !valid_credential_name(name)
        || RegistryBinding::validate_value(&password).is_err()
        || expiry.is_err()
        || parsed.is_err()
    {
        return reject_addition(&state, &headers, &query, dialog, "registry-invalid", name).await;
    }
    let target = parsed.expect("checked above");
    match credentials_connect::add_registry(
        &state,
        cookie,
        name.to_owned(),
        target.preset,
        target.registry_hosts,
        username.to_owned(),
        target.token_endpoint,
        password,
        expiry.expect("checked above"),
    )
    .await
    {
        Ok(()) => page_redirect("registry-added", false, &query, &headers),
        Err(error) => addition_error(&state, &headers, &query, dialog, name, error.code).await,
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedRegistryTarget {
    preset: Option<String>,
    registry_hosts: Vec<String>,
    token_endpoint: Option<String>,
}

fn parse_registry_target(
    preset_raw: &str,
    hosts_raw: &str,
    username: &str,
    token_endpoint_raw: &str,
) -> Result<ParsedRegistryTarget, ()> {
    let reserved = ReservedHosts::default();
    let preset_key = preset_raw.trim().to_ascii_lowercase();
    let custom_hosts: Vec<String> = hosts_raw
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let token_endpoint = token_endpoint_raw.trim();

    match preset_key.as_str() {
        "docker-hub" | "ghcr" => {
            if !custom_hosts.is_empty() || !token_endpoint.is_empty() {
                return Err(());
            }
            let preset = registry_preset(&preset_key).ok_or(())?;
            preset.binding(username).parse(&reserved).map_err(|_| ())?;
            Ok(ParsedRegistryTarget {
                preset: Some(preset.name.to_owned()),
                registry_hosts: Vec::new(),
                token_endpoint: None,
            })
        }
        "" | "custom" => {
            if custom_hosts.is_empty() {
                return Err(());
            }
            let mut normalized = Vec::with_capacity(custom_hosts.len());
            for host in &custom_hosts {
                normalized.push(
                    BoundHost::parse(host, &reserved)
                        .map_err(|_| ())?
                        .as_str()
                        .to_owned(),
                );
            }
            let endpoint = if token_endpoint.is_empty() {
                None
            } else {
                Some(
                    RegistryTokenEndpoint::parse(token_endpoint, &reserved)
                        .map_err(|_| ())?
                        .as_url(),
                )
            };
            let stored = StoredRegistryBinding {
                registry_hosts: normalized.clone(),
                username: username.to_owned(),
                token_endpoint: endpoint.clone(),
                preset: None,
            };
            stored.parse(&reserved).map_err(|_| ())?;
            Ok(ParsedRegistryTarget {
                preset: None,
                registry_hosts: normalized,
                token_endpoint: endpoint,
            })
        }
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_registry_target_validates_presets_and_custom_hosts() {
        assert_eq!(
            parse_registry_target("docker-hub", "", "octocat", "").unwrap(),
            ParsedRegistryTarget {
                preset: Some("docker-hub".to_owned()),
                registry_hosts: Vec::new(),
                token_endpoint: None,
            }
        );
        assert_eq!(
            parse_registry_target("ghcr", "", "octocat", "").unwrap(),
            ParsedRegistryTarget {
                preset: Some("ghcr".to_owned()),
                registry_hosts: Vec::new(),
                token_endpoint: None,
            }
        );
        assert_eq!(
            parse_registry_target(
                "custom",
                "Registry.Example.COM, mirror.example.com",
                "ci-bot",
                "https://auth.example.com/token"
            )
            .unwrap(),
            ParsedRegistryTarget {
                preset: None,
                registry_hosts: vec![
                    "registry.example.com".to_owned(),
                    "mirror.example.com".to_owned()
                ],
                token_endpoint: Some("https://auth.example.com/token".to_owned()),
            }
        );
        // Presets reject stray custom hosts; custom rejects loopback or empty hosts.
        assert!(parse_registry_target("ghcr", "registry.example.com", "octocat", "").is_err());
        assert!(parse_registry_target("custom", "", "octocat", "").is_err());
        assert!(parse_registry_target("custom", "127.0.0.1", "octocat", "").is_err());
    }

    #[tokio::test]
    async fn add_registry_route_enforces_csrf_accepts_presets_and_never_echoes_password() {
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
            AddRegistryCredentialRequest, AddRegistryCredentialResponse, Credential,
            CredentialAuthenticationKind, CredentialStatus, ListAccessProfilesResponse,
            ListCredentialsResponse, RegistryBinding as ProtoRegistryBinding,
        };

        const ORIGIN: &str = "https://dashboard.synthetic.invalid";
        const SECRET_CANARY: &str = "synthetic-registry-password-canary-9988";
        type CapturedCalls = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
        let calls: CapturedCalls = Arc::default();
        let captured = calls.clone();

        let upstream = Router::new().fallback(any(move |request: axum::extract::Request| {
            let calls = captured.clone();
            async move {
                let path = request.uri().path().to_owned();
                let body = to_bytes(request.into_body(), 32 * 1024).await.unwrap();
                calls.lock().unwrap().push((path.clone(), body.to_vec()));
                let proto = |bytes: Vec<u8>| {
                    Response::builder()
                        .header(header::CONTENT_TYPE, "application/proto")
                        .body(Body::from(bytes))
                        .unwrap()
                };
                match path.as_str() {
                    "/api/auth/get-session" => Json(serde_json::json!({
                        "user": { "id": "synthetic-user", "email": "synthetic@example.test", "two_factor_enabled": true }
                    }))
                    .into_response(),
                    "/codewire.v1.CredentialMutationService/AddRegistryCredential" => {
                        let req = AddRegistryCredentialRequest::decode_from_slice(&body).unwrap();
                        assert_eq!(req.name, "ghcr-work");
                        assert_eq!(req.preset.as_deref(), Some("ghcr"));
                        assert_eq!(req.username, "octocat");
                        assert_eq!(req.password, SECRET_CANARY.as_bytes());
                        proto(
                            AddRegistryCredentialResponse {
                                credential: Some(Credential {
                                    id: "77777777-7777-4777-8777-777777777777".into(),
                                    name: req.name,
                                    provider: "registry".into(),
                                    authentication_kind: CredentialAuthenticationKind::AccessToken
                                        .into(),
                                    status: CredentialStatus::Active.into(),
                                    revocation_generation: 1,
                                    registry_binding: Some(ProtoRegistryBinding {
                                        registry_hosts: vec!["ghcr.io".into()],
                                        username: "octocat".into(),
                                        token_endpoint: Some("https://ghcr.io/token".into()),
                                        preset: Some("ghcr".into()),
                                        ..Default::default()
                                    })
                                    .into(),
                                    ..Default::default()
                                })
                                .into(),
                                ..Default::default()
                            }
                            .encode_to_vec(),
                        )
                    }
                    "/codewire.v1.CredentialService/ListCredentials" => {
                        proto(ListCredentialsResponse::default().encode_to_vec())
                    }
                    "/codewire.v1.AccessProfileService/ListAccessProfiles" => {
                        proto(ListAccessProfilesResponse::default().encode_to_vec())
                    }
                    _ => Json(serde_json::json!({ "organizations": [] })).into_response(),
                }
            }
        }));

        let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_origin = format!("http://{}", api_listener.local_addr().unwrap());
        let api_task =
            tokio::spawn(async move { axum::serve(api_listener, upstream).await.unwrap() });

        let cfg = crate::Config {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            runtime_mode: crate::RuntimeMode::CurrentThread,
            public_origin: ORIGIN.into(),
            api_origin: api_origin.parse().unwrap(),
            credential_origin: api_origin.parse().unwrap(),
            identity_origin_string: api_origin.clone(),
            browser_api_origin: ORIGIN.into(),
            billing_origin: api_origin.parse().unwrap(),
            docs_root: std::path::PathBuf::new(),
            confidential_storage_enabled: false,
            turnstile_site_key: String::new(),
            github_app_slug: String::new(),
            github_app_client_id: String::new(),
            support_email: None,
            updates_site: None,
            analytics: None,
        };
        let dash_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dash_origin = format!("http://{}", dash_listener.local_addr().unwrap());
        let app = crate::app(cfg);
        let dash_task = tokio::spawn(async move { axum::serve(dash_listener, app).await.unwrap() });

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();
        let url = format!("{dash_origin}/settings/credentials/_actions/credentials/registry/add");

        // 1. Missing/mismatched CSRF is rejected before contacting upstream.
        let csrf = crate::security::new_csrf_token();
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());
        headers.insert(
            header::COOKIE,
            format!("codewire.session_token=synthetic-session; codewire_ssr_csrf={csrf}")
                .parse()
                .unwrap(),
        );
        let bad_csrf = client
            .post(&url)
            .headers(headers.clone())
            .form(&[
                ("_csrf", "wrong-csrf"),
                ("preset", "ghcr"),
                ("name", "ghcr-work"),
                ("username", "octocat"),
                ("password", SECRET_CANARY),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(bad_csrf.status(), StatusCode::FORBIDDEN);
        assert!(
            !calls
                .lock()
                .unwrap()
                .iter()
                .any(|(path, _)| path.contains("AddRegistryCredential"))
        );

        // 2. Valid GHCR preset submission succeeds and redirects with registry-added.
        let ok = client
            .post(&url)
            .headers(headers.clone())
            .form(&[
                ("_csrf", csrf.as_str()),
                ("preset", "ghcr"),
                ("name", "ghcr-work"),
                ("username", "octocat"),
                ("password", SECRET_CANARY),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::SEE_OTHER);
        let location = ok
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(location.contains("message=registry-added"), "{location}");

        // 3. Invalid custom host returns 422 in-place and NEVER echoes the submitted password.
        let invalid = client
            .post(&url)
            .headers(headers)
            .form(&[
                ("_csrf", csrf.as_str()),
                ("preset", "custom"),
                ("name", "bad-reg"),
                ("registry_hosts", "127.0.0.1"),
                ("username", "octocat"),
                ("password", SECRET_CANARY),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let html = invalid.text().await.unwrap();
        assert!(html.contains("bad-reg"), "name retained for correction");
        assert!(
            !html.contains(SECRET_CANARY),
            "password must never be echoed"
        );

        dash_task.abort();
        api_task.abort();
    }
}
