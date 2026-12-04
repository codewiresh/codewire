use axum::{
    Form,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use codewire_proto::codewire::v1::UpdateEnvironmentNetworkPolicyRequest;
use connectrpc::ErrorCode;
use serde::Deserialize;

use super::{
    environments::{apply_confidential_visibility, edit_sources_view},
    organization_governance::{action_context, connect_page_error, get_context, mutation_redirect},
    terminal::{canonical_environment_id, terminal_path},
};
use crate::{
    environment_connect, environment_sources,
    error::WebError,
    network_policies_connect,
    response::{error_page, login_redirect, render_template},
    security::csrf_cookie_value,
    state::AppState,
    templates::SandboxSettingsTemplate,
};

pub(super) async fn fragment(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) = match get_context(&state, &headers, &slug, &path).await {
        Ok(context) => context,
        Err(response) => return response,
    };
    let mut environment = match environment_connect::environment(
        &state,
        cookie.clone(),
        &organization.id,
        &environment_id,
    )
    .await
    {
        Ok(environment) => environment,
        Err(error) => return connect_page_error(error, &path, &headers),
    };
    apply_confidential_visibility(&state, &mut environment);
    if !environment.confidential_actions_allowed {
        return error_page(WebError::Forbidden);
    }
    let (policy_list, tailscale_list, editor) = tokio::join!(
        network_policies_connect::list(&state, cookie.clone(), &organization.id),
        async {
            if organization.tailscale {
                crate::tailscale_connect::list(&state, cookie.clone(), &organization.id)
                    .await
                    .ok()
            } else {
                None
            }
        },
        async {
            if !environment.can_destroy {
                return None;
            }
            let (fields, ()) = tokio::join!(
                environment_sources::options(&state, cookie.clone(), &organization.id),
                environment_connect::hydrate_bound_sources(
                    &state,
                    cookie.clone(),
                    &organization.id,
                    &mut environment,
                ),
            );
            edit_sources_view(&environment, fields)
        },
    );
    render_template(
        StatusCode::OK,
        SandboxSettingsTemplate {
            organization: &organization,
            environment_id: &environment_id,
            editor,
            network_selection: &environment.network_policy,
            network_policies: policy_list.ok(),
            tailscale: environment.tailscale.as_ref(),
            tailscale_connections: tailscale_list,
            csrf_token: csrf_cookie_value(&headers).unwrap_or_default(),
        },
    )
}

#[derive(Deserialize)]
pub(super) struct PolicySubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    network_policy: String,
}

pub(super) async fn update_network_policy(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(form): Form<PolicySubmission>,
) -> Response {
    if !canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let path = terminal_path(&slug, &environment_id);
    let (_, organization, cookie) =
        match action_context(&state, &headers, &slug, &form.csrf, path.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let request = UpdateEnvironmentNetworkPolicyRequest {
        org_id: organization.id,
        environment_id,
        network_policy: form.network_policy,
        ..Default::default()
    };
    match network_policies_connect::update_sandbox(&state, cookie, request).await {
        Ok(()) => mutation_redirect(path, "network-policy-updated", "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&path, &headers),
        Err(_) => mutation_redirect(path, "", "network-policy-change-failed", &headers),
    }
}

#[cfg(test)]
mod tests {
    use askama::Template as _;
    use axum::{
        Json, Router,
        http::{StatusCode, header},
        response::IntoResponse as _,
        routing::any,
    };
    use buffa::Message as _;
    use codewire_proto::codewire::v1::{
        ListEnvironmentsResponse, ListOrganizationsResponse, OrgRole, Organization,
        OrganizationMembership,
    };

    use crate::{templates::SandboxSettingsTemplate, view::OrganizationContext};

    const ORIGIN: &str = "https://dashboard.synthetic.invalid";
    const ORG: &str = "00000000-0000-4000-8000-000000000002";
    const ENV_ID: &str = "00000000-0000-4000-8000-000000000005";
    const CSRF: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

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

    #[test]
    fn sandbox_settings_template_formats_builtin_network_policy_labels() {
        let organization = OrganizationContext {
            id: ORG.into(),
            name: "Synthetic".into(),
            slug: "synthetic".into(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            environments_url: "/synthetic/".into(),
            presets_url: "/synthetic/presets/".into(),
            secrets_url: "/synthetic/secrets/".into(),
            api_keys_url: "/synthetic/api-keys/".into(),
            members_url: "/synthetic/members/".into(),
            billing_url: "/synthetic/billing/".into(),
        };
        for (wire, expected) in [
            ("", "Hosted default"),
            ("hosted-default", "Hosted default"),
            ("open", "Open"),
            ("web", "Web"),
            ("locked", "Locked"),
            ("custom-policy", "custom-policy"),
        ] {
            let html = SandboxSettingsTemplate {
                organization: &organization,
                environment_id: ENV_ID,
                editor: None,
                network_selection: wire,
                network_policies: None,
                tailscale: None,
                tailscale_connections: None,
                csrf_token: CSRF,
            }
            .render()
            .expect("sandbox settings template");
            assert!(
                html.contains(&format!("data-workspace-network-summary>{expected}</span>")),
                "wire value `{wire}` should render `{expected}`, got:\n{html}"
            );
            // Network policy and Ports follow the sources; Tailscale stays hidden
            // while the organization has not opted in.
            let at = |marker: &str| {
                html.find(marker)
                    .unwrap_or_else(|| panic!("missing {marker}"))
            };
            let order = [
                at("data-workspace-detail-open=\"network\""),
                at("data-workspace-detail-open=\"ports\""),
                at("data-workspace-detail=\"network\" hidden"),
                at("data-workspace-detail=\"ports\" hidden"),
                at("id=\"sandbox-ports-content\""),
            ];
            assert!(order.windows(2).all(|pair| pair[0] < pair[1]), "{order:?}");
            assert!(!html.contains("data-workspace-detail-open=\"tailscale\""));
            assert!(!html.contains("data-workspace-detail=\"tailscale\""));
            assert_eq!(
                html.matches("data-workspace-detail-back aria-label=\"Back to Sandbox settings\"")
                    .count(),
                2
            );
            assert!(html.contains("data-workspace-ports-summary>Loading preview ports…</span>"));
        }

        let mut opted_in = organization;
        opted_in.tailscale = true;
        let html = SandboxSettingsTemplate {
            organization: &opted_in,
            environment_id: ENV_ID,
            editor: None,
            network_selection: "hosted-default",
            network_policies: None,
            tailscale: None,
            tailscale_connections: None,
            csrf_token: CSRF,
        }
        .render()
        .expect("opted-in sandbox settings template");
        assert!(html.contains("data-workspace-detail-open=\"tailscale\""));
        assert!(html.contains("data-workspace-detail=\"tailscale\" hidden"));
        assert_eq!(
            html.matches("data-workspace-detail-back aria-label=\"Back to Sandbox settings\"")
                .count(),
            3
        );
    }

    #[tokio::test]
    async fn update_network_policy_validates_slug_and_redirects_to_login_on_unauthenticated() {
        let upstream = serve(Router::new().fallback(any(|request: axum::extract::Request| async move {
            let path = request.uri().path().to_owned();
            if path == "/api/auth/get-session" {
                return Json(serde_json::json!({"user": {"id": "synthetic-account", "email": "synthetic@example.test", "two_factor_enabled": true}})).into_response();
            }
            if path.ends_with("/UpdateEnvironmentNetworkPolicy") {
                return (
                    StatusCode::UNAUTHORIZED,
                    [(header::CONTENT_TYPE, "application/json")],
                    r#"{"code":"unauthenticated","message":"session expired"}"#,
                )
                    .into_response();
            }
            let bytes = if path.ends_with("/ListOrganizations") {
                ListOrganizationsResponse {
                    organizations: vec![OrganizationMembership {
                        organization: Some(Organization {
                            id: ORG.into(),
                            name: "Synthetic".into(),
                            slug: "synthetic".into(),
                            ..Default::default()
                        })
                        .into(),
                        role: OrgRole::Admin.into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }
                .encode_to_vec()
            } else if path.ends_with("/ListEnvironments") {
                ListEnvironmentsResponse::default().encode_to_vec()
            } else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            (
                StatusCode::OK,
                [(header::CONTENT_TYPE, "application/proto")],
                bytes,
            )
                .into_response()
        })))
        .await;

        let dashboard = serve(crate::app(config(&upstream.origin))).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();

        let bad_slug = client
            .post(format!(
                "{}/BAD_SLUG/{ENV_ID}/_actions/network-policy",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[("_csrf", CSRF), ("network_policy", "web")])
            .send()
            .await
            .unwrap();
        assert_eq!(bad_slug.status(), StatusCode::NOT_FOUND);

        let expired = client
            .post(format!(
                "{}/synthetic/{ENV_ID}/_actions/network-policy",
                dashboard.origin
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(
                header::COOKIE,
                format!("codewire.session_token=synthetic; codewire_ssr_csrf={CSRF}"),
            )
            .form(&[("_csrf", CSRF), ("network_policy", "web")])
            .send()
            .await
            .unwrap();
        assert_eq!(expired.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            expired
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(format!("/login?return_to=%2Fsynthetic%2F{ENV_ID}%2F").as_str())
        );
    }
}
