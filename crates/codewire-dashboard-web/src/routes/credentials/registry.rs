//! Settings → Credentials action for adding Docker/OCI container registry
//! credentials (Docker Hub, GHCR, or custom private registry).

use axum::{Form, extract::State, http::HeaderMap, response::Response};
use codewire_access::{
    BindingError, BoundHost, RegistryBinding, RegistryBindingError, RegistryTokenEndpoint,
    ReservedHosts, StoredRegistryBinding, registry_preset,
};

use super::{
    CredentialQuery, mutation_cookie, page_redirect, parse_expiration_utc, registry_addition_error,
    reject_registry_addition, valid_credential_name,
};
use crate::{
    credentials_connect,
    state::AppState,
    view::{CredentialRegistrySubmission, RetainedRegistryForm},
};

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
    let retained = retain_non_secret_fields(&form);
    let password = form.password.into_bytes();

    if !valid_credential_name(name) {
        return reject_registry_addition(
            &state,
            &headers,
            &query,
            dialog,
            "registry-name-invalid",
            name,
            retained,
        )
        .await;
    }
    let target = match parse_registry_target(
        &form.preset,
        &form.registry_hosts,
        username,
        &form.token_endpoint,
    ) {
        Ok(target) => target,
        Err(error_code) => {
            return reject_registry_addition(
                &state, &headers, &query, dialog, error_code, name, retained,
            )
            .await;
        }
    };
    if RegistryBinding::validate_value(&password).is_err() {
        return reject_registry_addition(
            &state,
            &headers,
            &query,
            dialog,
            "registry-password-invalid",
            name,
            retained,
        )
        .await;
    }
    let expiry = match parse_expiration_utc(&form.expiration_utc) {
        Ok(expiry) => expiry,
        Err(()) => {
            return reject_registry_addition(
                &state,
                &headers,
                &query,
                dialog,
                "registry-expiry-invalid",
                name,
                retained,
            )
            .await;
        }
    };
    match credentials_connect::add_registry(
        &state,
        cookie,
        name.to_owned(),
        target.preset,
        target.registry_hosts,
        username.to_owned(),
        target.token_endpoint,
        password,
        expiry,
    )
    .await
    {
        Ok(()) => page_redirect("registry-added", false, &query, &headers),
        Err(error) => {
            registry_addition_error(&state, &headers, &query, dialog, name, retained, error.code)
                .await
        }
    }
}

fn retain_bounded(raw: &str, max_bytes: usize) -> String {
    let trimmed = raw.trim();
    if trimmed.len() <= max_bytes && !trimmed.bytes().any(|byte| byte.is_ascii_control()) {
        trimmed.to_owned()
    } else {
        String::new()
    }
}

fn retain_non_secret_fields(form: &CredentialRegistrySubmission) -> RetainedRegistryForm {
    let preset_key = form.preset.trim().to_ascii_lowercase();
    let preset = match preset_key.as_str() {
        "docker-hub" | "ghcr" | "custom" => preset_key,
        "" => "custom".to_owned(),
        _ => "docker-hub".to_owned(),
    };
    let is_custom = preset == "custom";
    RetainedRegistryForm {
        preset,
        username: retain_bounded(&form.username, 256),
        registry_hosts: if is_custom {
            retain_bounded(&form.registry_hosts, 512)
        } else {
            String::new()
        },
        token_endpoint: if is_custom {
            retain_bounded(&form.token_endpoint, 256)
        } else {
            String::new()
        },
        expiration_utc: retain_bounded(&form.expiration_utc, 32),
    }
}

#[derive(Debug, PartialEq, Eq)]
struct ParsedRegistryTarget {
    preset: Option<String>,
    registry_hosts: Vec<String>,
    token_endpoint: Option<String>,
}

fn map_binding_error(error: &BindingError) -> &'static str {
    match error {
        BindingError::NoHosts => "registry-hosts-required",
        BindingError::TooManyHosts => "registry-hosts-too-many",
        BindingError::DuplicateHost(_) => "registry-host-duplicate",
        BindingError::InvalidUsername | BindingError::BasicUserColon => "registry-username-invalid",
        BindingError::InvalidValue => "registry-password-invalid",
        BindingError::Wildcard(_)
        | BindingError::IpAddress(_)
        | BindingError::Port(_)
        | BindingError::NotPublic(_)
        | BindingError::InvalidHost(_)
        | BindingError::ProviderHost(_)
        | BindingError::DeploymentHost(_)
        | BindingError::InvalidDeploymentName(_) => "registry-host-invalid",
        BindingError::InvalidPreset => "registry-preset-invalid",
        BindingError::RefusedHeader(_)
        | BindingError::InvalidHeader(_)
        | BindingError::TooManyHeaders
        | BindingError::DuplicateHeader(_)
        | BindingError::InvalidScheme
        | BindingError::InvalidPrefix => "registry-invalid",
    }
}

fn map_registry_binding_error(error: &RegistryBindingError) -> &'static str {
    match error {
        RegistryBindingError::Binding(binding) => map_binding_error(binding),
        RegistryBindingError::InvalidTokenEndpoint => "registry-token-endpoint-invalid",
        RegistryBindingError::TooManyTotalHosts => "registry-hosts-too-many",
    }
}

fn parse_registry_target(
    preset_raw: &str,
    hosts_raw: &str,
    username: &str,
    token_endpoint_raw: &str,
) -> Result<ParsedRegistryTarget, &'static str> {
    let reserved = ReservedHosts::default();
    let preset_key = preset_raw.trim().to_ascii_lowercase();

    match preset_key.as_str() {
        "docker-hub" | "ghcr" => {
            // Presets define their own registry hosts and token endpoint; any
            // hidden or scriptless custom fields are ignored rather than rejected.
            let preset = registry_preset(&preset_key).ok_or("registry-preset-invalid")?;
            preset
                .binding(username)
                .parse(&reserved)
                .map_err(|error| map_registry_binding_error(&error))?;
            Ok(ParsedRegistryTarget {
                preset: Some(preset.name.to_owned()),
                registry_hosts: Vec::new(),
                token_endpoint: None,
            })
        }
        "" | "custom" => {
            let custom_hosts: Vec<String> = hosts_raw
                .split(|c: char| c == ',' || c.is_ascii_whitespace())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            if custom_hosts.is_empty() {
                return Err("registry-hosts-required");
            }
            let mut normalized = Vec::with_capacity(custom_hosts.len());
            for host in &custom_hosts {
                normalized.push(
                    BoundHost::parse(host, &reserved)
                        .map_err(|error| map_binding_error(&error))?
                        .as_str()
                        .to_owned(),
                );
            }
            let token_endpoint = token_endpoint_raw.trim();
            let endpoint = if token_endpoint.is_empty() {
                None
            } else {
                Some(
                    RegistryTokenEndpoint::parse(token_endpoint, &reserved)
                        .map_err(|_| "registry-token-endpoint-invalid")?
                        .as_url(),
                )
            };
            let stored = StoredRegistryBinding {
                registry_hosts: normalized.clone(),
                username: username.to_owned(),
                token_endpoint: endpoint.clone(),
                preset: None,
            };
            stored
                .parse(&reserved)
                .map_err(|error| map_registry_binding_error(&error))?;
            Ok(ParsedRegistryTarget {
                preset: None,
                registry_hosts: normalized,
                token_endpoint: endpoint,
            })
        }
        _ => Err("registry-preset-invalid"),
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
        // Presets ignore stale/hidden custom hosts and token endpoints.
        assert_eq!(
            parse_registry_target(
                "ghcr",
                "registry.example.com",
                "octocat",
                "https://auth.example.com/token"
            )
            .unwrap(),
            ParsedRegistryTarget {
                preset: Some("ghcr".to_owned()),
                registry_hosts: Vec::new(),
                token_endpoint: None,
            }
        );
        assert_eq!(
            parse_registry_target("docker-hub", "127.0.0.1", "octocat", "not-a-url").unwrap(),
            ParsedRegistryTarget {
                preset: Some("docker-hub".to_owned()),
                registry_hosts: Vec::new(),
                token_endpoint: None,
            }
        );
        // Specific actionable error codes for invalid inputs.
        assert_eq!(
            parse_registry_target("custom", "", "octocat", ""),
            Err("registry-hosts-required")
        );
        assert_eq!(
            parse_registry_target("custom", "127.0.0.1", "octocat", ""),
            Err("registry-host-invalid")
        );
        assert_eq!(
            parse_registry_target(
                "custom",
                "registry.example.com, registry.example.com",
                "octocat",
                ""
            ),
            Err("registry-host-duplicate")
        );
        assert_eq!(
            parse_registry_target(
                "custom",
                "registry.example.com",
                "octocat",
                "http://insecure.example.com/token"
            ),
            Err("registry-token-endpoint-invalid")
        );
        assert_eq!(
            parse_registry_target("docker-hub", "", "bad:user", ""),
            Err("registry-username-invalid")
        );
        assert_eq!(
            parse_registry_target("unknown-preset", "", "octocat", ""),
            Err("registry-preset-invalid")
        );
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
                        assert!(req.registry_hosts.is_empty());
                        assert_eq!(req.token_endpoint, None);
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

        // 2. Valid GHCR preset submission succeeds even if stale custom fields
        // were included (presets ignore hidden custom fields) and redirects with
        // registry-added.
        let ok = client
            .post(&url)
            .headers(headers.clone())
            .form(&[
                ("_csrf", csrf.as_str()),
                ("preset", "ghcr"),
                ("name", "ghcr-work"),
                ("username", "octocat"),
                ("registry_hosts", "stale.example.com"),
                ("token_endpoint", "https://stale.example.com/token"),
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

        // 3. Invalid custom host returns 422 in-place with specific error copy,
        // retains all non-secret fields (preset, name, username, hosts,
        // token_endpoint, expiration_utc), renders zero <details> toggles, and
        // NEVER echoes the submitted password.
        let invalid = client
            .post(&url)
            .headers(headers.clone())
            .form(&[
                ("_csrf", csrf.as_str()),
                ("preset", "custom"),
                ("name", "bad-reg"),
                ("registry_hosts", "127.0.0.1"),
                ("token_endpoint", "https://auth.example.com/token"),
                ("username", "ci-bot"),
                ("expiration_utc", "2099-05-01T12:00"),
                ("password", SECRET_CANARY),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let html = invalid.text().await.unwrap();
        assert!(
            html.contains(
                "Enter public registry hostnames without https://, paths, wildcards, ports, or IP addresses"
            ),
            "specific host validation error should be shown"
        );
        assert!(
            html.contains(r#"data-registry-mode="custom""#),
            "preset retained"
        );
        assert!(
            html.contains(r#"<option value="custom" selected>"#),
            "custom option selected"
        );
        assert!(html.contains("bad-reg"), "name retained for correction");
        assert!(html.contains("127.0.0.1"), "hosts retained for correction");
        assert!(
            html.contains("https://auth.example.com/token"),
            "token endpoint retained for correction"
        );
        assert!(html.contains("ci-bot"), "username retained for correction");
        assert!(
            html.contains("2099-05-01T12:00"),
            "expiration_utc retained for correction"
        );
        assert!(
            !html.contains("Custom private registry settings"),
            "no disclosure toggle in add-registry dialog"
        );
        assert!(
            !html.contains(SECRET_CANARY),
            "password must never be echoed"
        );

        // 4. Empty custom hosts returns specific hosts-required error and
        // retains preset + non-secret fields.
        let missing_hosts = client
            .post(&url)
            .headers(headers)
            .form(&[
                ("_csrf", csrf.as_str()),
                ("preset", "custom"),
                ("name", "acme-reg"),
                ("registry_hosts", ""),
                ("username", "ci-bot"),
                ("password", SECRET_CANARY),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(missing_hosts.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let missing_html = missing_hosts.text().await.unwrap();
        assert!(
            missing_html.contains("Enter at least one custom registry hostname"),
            "specific missing-hosts error should be shown"
        );
        assert!(missing_html.contains("acme-reg"));
        assert!(missing_html.contains("ci-bot"));
        assert!(!missing_html.contains(SECRET_CANARY));

        dash_task.abort();
        api_task.abort();
    }
}
