//! Organization-scoped sandbox identity audit view (`/{slug}/identity-audit/`,
//! #7467; docs/dev/SANDBOX-IDENTITY.md, "Audit").

use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use serde::Deserialize;

use super::organization_governance::{connect_page_error, get_context_without_rail};
use crate::{
    error::WebError,
    response::{error_page, render_page},
    sandbox_identity_connect,
    state::AppState,
    templates::OrganizationIdentityAuditTemplate,
};

#[derive(Debug, Default, Deserialize)]
pub(super) struct IdentityAuditQuery {
    #[serde(default)]
    environment_id: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    offset: i32,
}

fn audit_url(slug: &str, offset: i32, environment_id: &str, action: &str) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    if !environment_id.is_empty() {
        query.append_pair("environment_id", environment_id);
    }
    if !action.is_empty() {
        query.append_pair("action", action);
    }
    if offset > 0 {
        query.append_pair("offset", &offset.to_string());
    }
    let encoded = query.finish();
    if encoded.is_empty() {
        format!("/{slug}/identity-audit/")
    } else {
        format!("/{slug}/identity-audit/?{encoded}")
    }
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<IdentityAuditQuery>,
    headers: HeaderMap,
) -> Response {
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let path = format!("/{slug}/identity-audit/");
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &path).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !organization.can_admin {
        return error_page(WebError::Forbidden);
    }
    let environment_id = query.environment_id.trim().to_owned();
    let action = query.action.trim().to_owned();
    let offset = query.offset.max(0);
    let logs = match sandbox_identity_connect::list_audit_logs(
        &state,
        cookie,
        &organization.id,
        &environment_id,
        &action,
        offset,
    )
    .await
    {
        Ok(logs) => logs,
        Err(error) => return connect_page_error(error, &path, &headers),
    };
    let has_previous = offset > 0;
    let has_next = logs.len() == 50;
    let previous_url = audit_url(&slug, offset.saturating_sub(50), &environment_id, &action);
    let next_url = audit_url(&slug, offset.saturating_add(50), &environment_id, &action);
    render_page(OrganizationIdentityAuditTemplate {
        view: &dashboard,
        organization: &organization,
        logs: &logs,
        environment_id: &environment_id,
        action: &action,
        has_previous,
        has_next,
        previous_url: &previous_url,
        next_url: &next_url,
        active_tab: "identity-audit",
    })
}

#[cfg(test)]
mod tests {
    use axum::{
        Json, Router,
        http::{StatusCode, header},
        response::IntoResponse as _,
        routing::any,
    };
    use buffa::Message as _;
    use codewire_proto::codewire::v1::{
        IdentityAuditLogEntry, ListIdentityAuditLogsResponse, ListOrganizationsResponse, OrgRole,
        Organization, OrganizationMembership,
    };

    const ORIGIN: &str = "https://dashboard.synthetic.invalid";
    const ORG: &str = "00000000-0000-4000-8000-000000000002";
    const ENV_ID: &str = "00000000-0000-4000-8000-000000000005";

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

    #[tokio::test]
    async fn org_identity_audit_requires_admin_and_renders_actor_group_and_expiry() {
        let role = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let role_for_router = role.clone();
        let upstream =
            serve(
                Router::new().fallback(any(move |request: axum::extract::Request| {
                    let role = role_for_router.clone();
                    async move {
                        let path = request.uri().path().to_owned();
                        if path == "/api/auth/get-session" {
                            return Json(serde_json::json!({
                                "user": {
                                    "id": "synthetic-account",
                                    "email": "admin@example.test",
                                    "two_factor_enabled": true
                                }
                            }))
                            .into_response();
                        }
                        let bytes =
                            if path.ends_with("/ListOrganizations") {
                                let org_role = if role.load(std::sync::atomic::Ordering::SeqCst) {
                                    OrgRole::Admin
                                } else {
                                    OrgRole::Member
                                };
                                ListOrganizationsResponse {
                                    organizations: vec![OrganizationMembership {
                                        organization: Some(Organization {
                                            id: ORG.into(),
                                            name: "Synthetic".into(),
                                            slug: "synthetic".into(),
                                            ..Default::default()
                                        })
                                        .into(),
                                        role: org_role.into(),
                                        ..Default::default()
                                    }],
                                    ..Default::default()
                                }
                                .encode_to_vec()
                            } else if path.ends_with("/ListIdentityAuditLogs") {
                                ListIdentityAuditLogsResponse {
                        entries: vec![IdentityAuditLogEntry {
                            id: "audit-1".into(),
                            timestamp: Some(buffa_types::Timestamp::from_unix(1_797_158_400, 0))
                                .into(),
                            action: "identity.groups.changed".into(),
                            actor_user_id: "user-admin".into(),
                            actor_email: "admin@example.test".into(),
                            environment_id: ENV_ID.into(),
                            group: "k8s-dev-admin".into(),
                            operation: "grant".into(),
                            expires_at: Some(buffa_types::Timestamp::from_unix(1_797_165_600, 0))
                                .into(),
                            metadata_json: r#"{"group":"k8s-dev-admin","ttl_seconds":7200}"#.into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }
                    .encode_to_vec()
                            } else {
                                return StatusCode::SERVICE_UNAVAILABLE.into_response();
                            };
                        (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "application/proto")],
                            bytes,
                        )
                            .into_response()
                    }
                })),
            )
            .await;

        let dashboard = serve(crate::app(config(&upstream.origin))).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();

        // Non-admin member gets 403 Forbidden.
        let forbidden = client
            .get(format!("{}/synthetic/identity-audit/", dashboard.origin))
            .header(header::COOKIE, "codewire.session_token=synthetic")
            .send()
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

        // Org admin sees the identity audit table with actor, group, and expiry.
        role.store(true, std::sync::atomic::Ordering::SeqCst);
        let ok = client
            .get(format!("{}/synthetic/identity-audit/", dashboard.origin))
            .header(header::COOKIE, "codewire.session_token=synthetic")
            .send()
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let body = ok.text().await.unwrap();
        assert!(body.contains("identity.groups.changed"));
        assert!(body.contains("admin@example.test"));
        assert!(body.contains("k8s-dev-admin"));
        assert!(body.contains("2026-12-13 12:40 UTC"));
    }
}
