//! Settings → Credentials action for adding generic host-bound token
//! credentials (`header` for bearer/custom-header API tokens and `basic` for
//! HTTP Basic / Git over HTTPS, #5043).

use axum::{Form, extract::State, http::HeaderMap, response::Response};
use codewire_access::{
    BindingError, BoundCredentialBindingError, BoundCredentialEnvVar, BoundHost, PlaceholderPrefix,
    Presentation, ReservedHosts, StoredBoundCredentialBinding, StoredPresentation,
    reserves_provider_prefix,
};

use super::{
    CredentialQuery, bound_addition_error, mutation_cookie, page_redirect, parse_expiration_utc,
    reject_bound_addition, valid_credential_name,
};
use crate::{
    credentials_connect,
    state::AppState,
    view::{CredentialBoundSubmission, RetainedBoundForm},
};

pub(in crate::routes) async fn add_bound_action(
    State(state): State<AppState>,
    CredentialQuery(query): CredentialQuery,
    headers: HeaderMap,
    Form(form): Form<CredentialBoundSubmission>,
) -> Response {
    let dialog = "add-bound";
    let cookie = match mutation_cookie(&state, &headers, &form.csrf, &query).await {
        Ok(cookie) => cookie,
        Err(response) => return response,
    };
    let name = form.name.trim();
    let retained = retain_non_secret_fields(&form);

    if !valid_credential_name(name) {
        return reject_bound_addition(
            &state,
            &headers,
            &query,
            dialog,
            "bound-name-invalid",
            name,
            retained,
        )
        .await;
    }
    if reserves_provider_prefix(name) {
        return reject_bound_addition(
            &state,
            &headers,
            &query,
            dialog,
            "bound-name-reserved",
            name,
            retained,
        )
        .await;
    }
    let parsed = match parse_bound_target(&form) {
        Ok(parsed) => parsed,
        Err(error_code) => {
            return reject_bound_addition(
                &state, &headers, &query, dialog, error_code, name, retained,
            )
            .await;
        }
    };
    let expiry = match parse_expiration_utc(&form.expiration_utc) {
        Ok(expiry) => expiry,
        Err(()) => {
            return reject_bound_addition(
                &state,
                &headers,
                &query,
                dialog,
                "bound-expiry-invalid",
                name,
                retained,
            )
            .await;
        }
    };
    let name = name.to_owned();
    let token = form.token.into_bytes();
    if parsed.binding.validate_value(&token).is_err() {
        return reject_bound_addition(
            &state,
            &headers,
            &query,
            dialog,
            "bound-token-invalid",
            &name,
            retained,
        )
        .await;
    }
    match credentials_connect::add_bound(
        &state,
        cookie,
        name.clone(),
        parsed.hosts,
        parsed.presentation,
        parsed.headers,
        parsed.scheme,
        parsed.username,
        parsed.env_var,
        parsed.prefix,
        token,
        expiry,
    )
    .await
    {
        Ok(()) => page_redirect("bound-added", false, &query, &headers),
        Err(error) => {
            bound_addition_error(&state, &headers, &query, dialog, &name, retained, &error).await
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

fn retain_multiline_bounded(raw: &str, max_bytes: usize) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let trimmed = normalized.trim();
    if trimmed.len() <= max_bytes
        && !trimmed
            .bytes()
            .any(|byte| byte.is_ascii_control() && byte != b'\n')
    {
        trimmed.to_owned()
    } else {
        String::new()
    }
}

fn retain_non_secret_fields(form: &CredentialBoundSubmission) -> RetainedBoundForm {
    let mode = form.presentation.trim().to_ascii_lowercase();
    let presentation = match mode.as_str() {
        "basic" => "basic".to_owned(),
        _ => "header".to_owned(),
    };
    let is_basic = presentation == "basic";
    RetainedBoundForm {
        presentation,
        hosts: retain_multiline_bounded(&form.hosts, 512),
        headers: if is_basic {
            String::new()
        } else {
            retain_bounded(&form.headers, 256)
        },
        scheme: if is_basic {
            String::new()
        } else {
            retain_bounded(&form.scheme, 64)
        },
        env_var: if is_basic {
            String::new()
        } else {
            retain_bounded(&form.env_var, 128)
        },
        prefix: if is_basic {
            String::new()
        } else {
            retain_bounded(&form.prefix, 32)
        },
        username: if is_basic {
            retain_bounded(&form.username, 256)
        } else {
            String::new()
        },
        expiration_utc: retain_bounded(&form.expiration_utc, 32),
    }
}

struct ParsedBoundTarget {
    hosts: Vec<String>,
    presentation: String,
    headers: Vec<String>,
    scheme: Option<String>,
    username: Option<String>,
    env_var: Option<String>,
    prefix: Option<String>,
    binding: codewire_access::BoundCredentialBinding,
}

fn map_binding_error(error: &BindingError) -> &'static str {
    match error {
        BindingError::NoHosts => "bound-hosts-required",
        BindingError::TooManyHosts => "bound-hosts-too-many",
        BindingError::DuplicateHost(_) => "bound-host-duplicate",
        BindingError::ProviderHost(_) => "bound-host-provider",
        BindingError::DeploymentHost(_) | BindingError::InvalidDeploymentName(_) => {
            "bound-host-reserved"
        }
        BindingError::Wildcard(_)
        | BindingError::IpAddress(_)
        | BindingError::Port(_)
        | BindingError::NotPublic(_)
        | BindingError::InvalidHost(_) => "bound-host-invalid",
        BindingError::RefusedHeader(_) => "bound-header-refused",
        BindingError::InvalidHeader(_) => "bound-header-invalid",
        BindingError::TooManyHeaders => "bound-headers-too-many",
        BindingError::DuplicateHeader(_) => "bound-header-duplicate",
        BindingError::InvalidScheme => "bound-scheme-invalid",
        BindingError::InvalidPrefix => "bound-prefix-invalid",
        BindingError::InvalidUsername | BindingError::BasicUserColon => "bound-username-invalid",
        BindingError::InvalidValue => "bound-token-invalid",
        BindingError::InvalidPreset => "bound-invalid",
    }
}

fn map_bound_error(error: &BoundCredentialBindingError) -> &'static str {
    match error {
        BoundCredentialBindingError::Binding(binding) => map_binding_error(binding),
        BoundCredentialBindingError::InvalidEnvVar(_) => "bound-env-var-invalid",
        BoundCredentialBindingError::ReservedEnvVar(_) => "bound-env-var-reserved",
        BoundCredentialBindingError::UnsupportedPresentation
        | BoundCredentialBindingError::BasicEnvVarUnsupported
        | BoundCredentialBindingError::BasicPrefixUnsupported => "bound-invalid",
    }
}

fn parse_bound_target(form: &CredentialBoundSubmission) -> Result<ParsedBoundTarget, &'static str> {
    let reserved = ReservedHosts::default();
    let mode = form.presentation.trim().to_ascii_lowercase();
    if !matches!(mode.as_str(), "" | "header" | "basic") {
        return Err("bound-presentation-invalid");
    }

    let raw_hosts: Vec<&str> = form
        .hosts
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if raw_hosts.is_empty() {
        return Err("bound-hosts-required");
    }
    let mut normalized_hosts = Vec::with_capacity(raw_hosts.len());
    for host in raw_hosts {
        normalized_hosts.push(
            BoundHost::parse(host, &reserved)
                .map_err(|error| map_binding_error(&error))?
                .as_str()
                .to_owned(),
        );
    }

    if mode == "basic" {
        // Basic mode ignores any hidden or scriptless header-mode fields.
        let raw_user = form.username.trim();
        let candidate = (!raw_user.is_empty()).then_some(raw_user);
        let Presentation::Basic { username } =
            Presentation::basic(candidate).map_err(|error| map_binding_error(&error))?
        else {
            return Err("bound-invalid");
        };
        let stored = StoredBoundCredentialBinding {
            hosts: normalized_hosts.clone(),
            presentation: StoredPresentation::Basic {
                username: username.clone(),
            },
            prefix: None,
            env_var: None,
        };
        let binding = stored
            .parse(&reserved)
            .map_err(|error| map_bound_error(&error))?;
        return Ok(ParsedBoundTarget {
            hosts: normalized_hosts,
            presentation: "basic".to_owned(),
            headers: Vec::new(),
            scheme: None,
            username: Some(username),
            env_var: None,
            prefix: None,
            binding,
        });
    }

    // Header mode ignores any hidden or scriptless basic-mode username.
    let parsed_headers: Vec<String> = form
        .headers
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let headers = if parsed_headers.is_empty() {
        vec!["Authorization".to_owned()]
    } else {
        parsed_headers
    };

    let raw_scheme = form.scheme.trim();
    let (stored_scheme, wire_scheme) = if raw_scheme.is_empty() {
        (Some("Bearer".to_owned()), Some("Bearer".to_owned()))
    } else if raw_scheme.eq_ignore_ascii_case("none") {
        (None, Some("none".to_owned()))
    } else {
        (Some(raw_scheme.to_owned()), Some(raw_scheme.to_owned()))
    };

    let env_var = match form.env_var.trim() {
        "" => None,
        raw => Some(
            BoundCredentialEnvVar::parse(raw)
                .map_err(|error| map_bound_error(&error))?
                .as_str()
                .to_owned(),
        ),
    };
    let prefix = match form.prefix.trim() {
        "" => None,
        raw => Some(
            PlaceholderPrefix::parse(raw)
                .map_err(|error| map_binding_error(&error))?
                .as_str()
                .to_owned(),
        ),
    };

    let stored = StoredBoundCredentialBinding {
        hosts: normalized_hosts.clone(),
        presentation: StoredPresentation::Header {
            headers: headers.clone(),
            scheme: stored_scheme,
        },
        prefix: prefix.clone(),
        env_var: env_var.clone(),
    };
    let binding = stored
        .parse(&reserved)
        .map_err(|error| map_bound_error(&error))?;
    Ok(ParsedBoundTarget {
        hosts: normalized_hosts,
        presentation: "header".to_owned(),
        headers,
        scheme: wire_scheme,
        username: None,
        env_var,
        prefix,
        binding,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn submission(presentation: &str, hosts: &str) -> CredentialBoundSubmission {
        CredentialBoundSubmission {
            csrf: "csrf".into(),
            name: "forgejo-api".into(),
            presentation: presentation.into(),
            hosts: hosts.into(),
            headers: String::new(),
            scheme: String::new(),
            env_var: String::new(),
            prefix: String::new(),
            username: String::new(),
            token: "synthetic-token".into(),
            expiration_utc: String::new(),
        }
    }

    #[test]
    fn parse_bound_target_handles_header_defaults_custom_fields_and_basic_mode() {
        // Default header mode: Authorization: Bearer, no env_var/prefix.
        let parsed = parse_bound_target(&submission("header", "API.Vendor.Example.COM")).unwrap();
        assert_eq!(parsed.hosts, vec!["api.vendor.example.com"]);
        assert_eq!(parsed.presentation, "header");
        assert_eq!(parsed.headers, vec!["Authorization"]);
        assert_eq!(parsed.scheme.as_deref(), Some("Bearer"));
        assert_eq!(parsed.env_var, None);
        assert_eq!(parsed.prefix, None);
        assert_eq!(parsed.username, None);

        // Custom header + scheme none + env_var + prefix; stale username ignored.
        let mut custom = submission("header", "api.vendor.example.com, eu.vendor.example.com");
        custom.headers = "X-Api-Key, X-Secondary".into();
        custom.scheme = "none".into();
        custom.env_var = "VENDOR_API_TOKEN".into();
        custom.prefix = "vt_".into();
        custom.username = "stale:user".into();
        let parsed = parse_bound_target(&custom).unwrap();
        assert_eq!(
            parsed.hosts,
            vec!["api.vendor.example.com", "eu.vendor.example.com"]
        );
        assert_eq!(parsed.headers, vec!["X-Api-Key", "X-Secondary"]);
        assert_eq!(parsed.scheme.as_deref(), Some("none"));
        assert_eq!(parsed.env_var.as_deref(), Some("VENDOR_API_TOKEN"));
        assert_eq!(parsed.prefix.as_deref(), Some("vt_"));
        assert_eq!(parsed.username, None);

        // Basic mode defaults to x-access-token and ignores stale header fields.
        let mut basic = submission("basic", "git.example.com");
        basic.headers = "Host".into();
        basic.scheme = "bad scheme!".into();
        basic.env_var = "PATH".into();
        basic.prefix = "cwp1_".into();
        let parsed = parse_bound_target(&basic).unwrap();
        assert_eq!(parsed.presentation, "basic");
        assert_eq!(parsed.username.as_deref(), Some("x-access-token"));
        assert!(parsed.headers.is_empty());
        assert_eq!(parsed.scheme, None);
        assert_eq!(parsed.env_var, None);
        assert_eq!(parsed.prefix, None);

        // Basic mode with explicit username.
        basic.username = "forge-bot".into();
        let parsed = parse_bound_target(&basic).unwrap();
        assert_eq!(parsed.username.as_deref(), Some("forge-bot"));
    }

    #[test]
    fn parse_bound_target_maps_specific_validation_errors() {
        assert_eq!(
            parse_bound_target(&submission("header", "")).err(),
            Some("bound-hosts-required")
        );
        assert_eq!(
            parse_bound_target(&submission("header", "*.example.com")).err(),
            Some("bound-host-invalid")
        );
        assert_eq!(
            parse_bound_target(&submission("header", "api.openai.com")).err(),
            Some("bound-host-provider")
        );
        assert_eq!(
            parse_bound_target(&submission("header", "api.example.com, api.example.com")).err(),
            Some("bound-host-duplicate")
        );
        assert_eq!(
            parse_bound_target(&submission("unknown", "api.example.com")).err(),
            Some("bound-presentation-invalid")
        );

        let mut refused_header = submission("header", "api.example.com");
        refused_header.headers = "Cookie".into();
        assert_eq!(
            parse_bound_target(&refused_header).err(),
            Some("bound-header-refused")
        );

        let mut too_many_headers = submission("header", "api.example.com");
        too_many_headers.headers = "X-One, X-Two, X-Three".into();
        assert_eq!(
            parse_bound_target(&too_many_headers).err(),
            Some("bound-headers-too-many")
        );

        let mut bad_scheme = submission("header", "api.example.com");
        bad_scheme.scheme = "has space".into();
        assert_eq!(
            parse_bound_target(&bad_scheme).err(),
            Some("bound-scheme-invalid")
        );

        let mut bad_env = submission("header", "api.example.com");
        bad_env.env_var = "lowercase_var".into();
        assert_eq!(
            parse_bound_target(&bad_env).err(),
            Some("bound-env-var-invalid")
        );

        let mut reserved_env = submission("header", "api.example.com");
        reserved_env.env_var = "OPENAI_API_KEY".into();
        assert_eq!(
            parse_bound_target(&reserved_env).err(),
            Some("bound-env-var-reserved")
        );

        let mut bad_prefix = submission("header", "api.example.com");
        bad_prefix.prefix = "cwp1_".into();
        assert_eq!(
            parse_bound_target(&bad_prefix).err(),
            Some("bound-prefix-invalid")
        );

        let mut bad_user = submission("basic", "git.example.com");
        bad_user.username = "bad:user".into();
        assert_eq!(
            parse_bound_target(&bad_user).err(),
            Some("bound-username-invalid")
        );
    }

    #[tokio::test]
    async fn add_bound_route_enforces_csrf_accepts_header_and_basic_and_never_echoes_token() {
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
            AddBoundCredentialRequest, AddBoundCredentialResponse,
            BoundCredentialBinding as ProtoBoundBinding, Credential, CredentialAuthenticationKind,
            CredentialStatus, ListAccessProfilesResponse, ListCredentialsResponse,
        };

        const ORIGIN: &str = "https://dashboard.synthetic.invalid";
        const SECRET_CANARY: &str = "synthetic-bound-token-canary-7731";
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
                    "/codewire.v1.CredentialMutationService/AddBoundCredential" => {
                        let req = AddBoundCredentialRequest::decode_from_slice(&body).unwrap();
                        if req.hosts == vec!["reserved.example.com"] {
                            use base64::{Engine as _, engine::general_purpose::STANDARD_NO_PAD};
                            let detail = codewire_proto::google::rpc::ErrorInfo {
                                reason: "CREDENTIAL_BOUND_HOST_RESERVED".into(),
                                domain: "codewire.sh".into(),
                                ..Default::default()
                            };
                            let encoded = STANDARD_NO_PAD.encode(detail.encode_to_vec());
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({
                                    "code": "invalid_argument",
                                    "message": "that hostname is reserved by Codewire and cannot be bound",
                                    "details": [{
                                        "type": "google.rpc.ErrorInfo",
                                        "value": encoded,
                                    }]
                                })),
                            )
                                .into_response();
                        }
                        assert_eq!(req.name, "forgejo-api");
                        assert_eq!(req.hosts, vec!["git.example.com"]);
                        assert_eq!(req.presentation, "header");
                        assert_eq!(req.headers, vec!["Authorization"]);
                        assert_eq!(req.scheme.as_deref(), Some("token"));
                        assert_eq!(req.env_var.as_deref(), Some("FORGEJO_API"));
                        assert_eq!(req.prefix.as_deref(), Some("fj_"));
                        assert_eq!(req.token, SECRET_CANARY.as_bytes());
                        proto(
                            AddBoundCredentialResponse {
                                credential: Some(Credential {
                                    id: "00000000-0000-4000-8000-000000000071".into(),
                                    name: req.name,
                                    provider: "bound".into(),
                                    authentication_kind: CredentialAuthenticationKind::AccessToken
                                        .into(),
                                    status: CredentialStatus::Active.into(),
                                    revocation_generation: 1,
                                    bound_binding: Some(ProtoBoundBinding {
                                        hosts: req.hosts,
                                        presentation: req.presentation,
                                        headers: req.headers,
                                        scheme: req.scheme,
                                        prefix: req.prefix,
                                        username: None,
                                        env_var: req.env_var,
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
                    _ => Json(serde_json::json!({})).into_response(),
                }
            }
        }));
        let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_origin = format!("http://{}", api_listener.local_addr().unwrap());
        let api_task =
            tokio::spawn(async move { axum::serve(api_listener, upstream).await.unwrap() });
        let config = crate::Config {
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
        let app_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let app_addr = app_listener.local_addr().unwrap();
        let app = crate::app(config);
        let dash_task = tokio::spawn(async move { axum::serve(app_listener, app).await.unwrap() });
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();
        let csrf = crate::security::new_csrf_token();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("codewire.session_token=synthetic; codewire_ssr_csrf={csrf}")
                .parse()
                .unwrap(),
        );
        headers.insert(header::ORIGIN, ORIGIN.parse().unwrap());

        // 0. Mismatched CSRF is refused before contacting upstream.
        let bad_csrf = client
            .post(format!(
                "http://{app_addr}/settings/credentials/_actions/credentials/bound/add"
            ))
            .headers(headers.clone())
            .form(&[
                ("_csrf", "wrong-csrf"),
                ("name", "forgejo-api"),
                ("presentation", "header"),
                ("hosts", "git.example.com"),
                ("token", SECRET_CANARY),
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
                .any(|(path, _)| path.contains("AddBoundCredential"))
        );

        // 1. Valid header-mode submission succeeds and redirects with bound-added.
        let response = client
            .post(format!(
                "http://{app_addr}/settings/credentials/_actions/credentials/bound/add"
            ))
            .headers(headers.clone())
            .form(&[
                ("_csrf", csrf.as_str()),
                ("name", "forgejo-api"),
                ("presentation", "header"),
                ("hosts", "GIT.Example.COM"),
                ("headers", "Authorization"),
                ("scheme", "token"),
                ("env_var", "FORGEJO_API"),
                ("prefix", "fj_"),
                ("token", SECRET_CANARY),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            response
                .headers()
                .get(header::LOCATION)
                .unwrap()
                .to_str()
                .unwrap(),
            "/settings/credentials/?message=bound-added"
        );

        // 2. Rejected submission (reserved provider host) returns 422 in-place,
        // retains non-secret fields (including multiline hosts), and NEVER echoes the submitted token.
        let rejected = client
            .post(format!(
                "http://{app_addr}/settings/credentials/_actions/credentials/bound/add"
            ))
            .headers(headers.clone())
            .form(&[
                ("_csrf", csrf.as_str()),
                ("name", "bad-openai"),
                ("presentation", "header"),
                ("hosts", "api.openai.com\napi2.example.com"),
                ("headers", "X-Api-Key"),
                ("scheme", "none"),
                ("env_var", "MY_VENDOR_KEY"),
                ("prefix", "vk_"),
                ("token", SECRET_CANARY),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let html = rejected.text().await.unwrap();
        assert!(html.contains("id=\"add-bound\""));
        assert!(html.contains("bad-openai"));
        assert!(html.contains("api.openai.com\napi2.example.com"));
        assert!(html.contains("X-Api-Key"));
        assert!(html.contains("MY_VENDOR_KEY"));
        assert!(html.contains("vk_"));
        assert!(
            !html.contains(SECRET_CANARY),
            "rejected bound form must never echo token"
        );

        // 3. Upstream reserved-host rejection (CREDENTIAL_BOUND_HOST_RESERVED)
        // renders the specific reserved-host message rather than bound-invalid.
        let upstream_reserved = client
            .post(format!(
                "http://{app_addr}/settings/credentials/_actions/credentials/bound/add"
            ))
            .headers(headers)
            .form(&[
                ("_csrf", csrf.as_str()),
                ("name", "reserved-host-token"),
                ("presentation", "header"),
                ("hosts", "reserved.example.com"),
                ("token", SECRET_CANARY),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(upstream_reserved.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let reserved_html = upstream_reserved.text().await.unwrap();
        assert!(
            reserved_html.contains("That hostname is reserved by Codewire and cannot be bound."),
            "expected reserved-host feedback, got: {reserved_html}"
        );
        assert!(
            !reserved_html.contains(
                "Check the proxy-injected token name, hosts, presentation settings, and token value."
            ),
            "must not fall back to generic bound-invalid feedback"
        );
        assert!(
            !reserved_html.contains(SECRET_CANARY),
            "upstream-rejected bound form must never echo token"
        );
        dash_task.abort();
        api_task.abort();
    }
}
