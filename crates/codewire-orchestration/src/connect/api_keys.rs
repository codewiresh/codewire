//! Connect-RPC adapter for the organization-scoped API-key service.
//!
//! This module maps `crate::api::api_keys::service` to Connect requests,
//! pagination, errors, and protobuf.

use std::borrow::Cow;
use std::sync::Arc;

use buffa_types::Timestamp;
use codewire_proto::codewire::v1::{
    ApiKey, ApiKeyService, CreateApiKeyRequest, CreateApiKeyResponse, DeleteApiKeyRequest,
    DeleteApiKeyResponse, ListApiKeysRequest, ListApiKeysResponse, UpdateApiKeyRequest,
    UpdateApiKeyResponse,
};
use codewire_server_core::auth::ApiKeyPermission;
use codewire_server_core::connect::{auth_context, auth_user, rpc_app_error};
use codewire_server_core::{AppError, ValidationIssue};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use sqlx::PgPool;
use time::PrimitiveDateTime;

use crate::api::api_keys::service::{
    self, ApiKeyRecord, CreateApiKeyParams, MAX_API_KEY_EXPIRES_IN_DAYS, UpdateApiKeyParams,
};

/// Registers the four ApiKeyService RPCs on their generated Connect routes.
pub fn router(pool: PgPool) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(ApiKeyConnectService { pool }))
}

struct ApiKeyConnectService {
    pool: PgPool,
}

#[allow(refining_impl_trait)]
impl ApiKeyService for ApiKeyConnectService {
    async fn list_api_keys(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListApiKeysRequest>,
    ) -> ServiceResult<ListApiKeysResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();

        validate_pagination(request.page_size, request.page_token)
            .map_err(|err| rpc_app_error(&err, &ctx))?;

        let api_keys = service::list(&self.pool, &user, request.org_id)
            .await
            .map_err(|err| rpc_app_error(&err, &ctx))?;

        connectrpc::Response::ok(ListApiKeysResponse {
            api_keys: api_keys.into_iter().map(proto_api_key).collect(),
            next_page_token: String::new(),
            ..Default::default()
        })
    }

    async fn create_api_key(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreateApiKeyRequest>,
    ) -> ServiceResult<CreateApiKeyResponse> {
        let user = auth_user(&ctx)?.clone();
        codewire_server_core::auth::require_first_party_sign_in(auth_context(&ctx)?)
            .map_err(|err| rpc_app_error(&err, &ctx))?;
        let request = request.view();
        let permissions = validate_create(
            request.name,
            request.expires_in_days,
            request
                .permissions
                .as_option()
                .map(|list| list.names.iter().copied().collect()),
        )
        .map_err(|err| rpc_app_error(&err, &ctx))?;

        let created = service::create(
            &self.pool,
            &user,
            request.org_id,
            CreateApiKeyParams {
                name: request.name.to_owned(),
                scopes: Some(
                    request
                        .scopes
                        .iter()
                        .map(|scope| (*scope).to_owned())
                        .collect(),
                ),
                expires_in_days: request.expires_in_days,
                permissions,
            },
        )
        .await
        .map_err(|err| rpc_app_error(&err, &ctx))?;

        connectrpc::Response::ok(CreateApiKeyResponse {
            api_key: Some(proto_api_key(created.record)).into(),
            key: created.raw_key,
            ..Default::default()
        })
    }

    async fn update_api_key(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateApiKeyRequest>,
    ) -> ServiceResult<UpdateApiKeyResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        validate_update(request.disabled).map_err(|err| rpc_app_error(&err, &ctx))?;

        let api_key = service::update(
            &self.pool,
            &user,
            request.org_id,
            request.key_id,
            UpdateApiKeyParams {
                disabled: request.disabled,
            },
        )
        .await
        .map_err(|err| rpc_app_error(&err, &ctx))?;

        connectrpc::Response::ok(UpdateApiKeyResponse {
            api_key: Some(proto_api_key(api_key)).into(),
            ..Default::default()
        })
    }

    async fn delete_api_key(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteApiKeyRequest>,
    ) -> ServiceResult<DeleteApiKeyResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();

        service::delete(&self.pool, &user, request.org_id, request.key_id)
            .await
            .map_err(|err| rpc_app_error(&err, &ctx))?;

        connectrpc::Response::ok(DeleteApiKeyResponse::default())
    }
}

/// Checks a create request and returns the permissions it names, `None` when
/// it names no set; an unknown name is a field violation naming it.
fn validate_create(
    name: &str,
    expires_in_days: Option<i32>,
    permissions: Option<Vec<&str>>,
) -> Result<Option<Vec<ApiKeyPermission>>, AppError> {
    let mut errors = Vec::new();
    if !service::name_is_valid(name) {
        errors.push(ValidationIssue {
            path: Cow::Borrowed("/name"),
            message: Cow::Borrowed("must not be blank"),
        });
    }
    if !service::expires_in_days_is_valid(expires_in_days) {
        errors.push(ValidationIssue {
            path: Cow::Borrowed("/expires_in_days"),
            message: Cow::Owned(format!(
                "must be between 1 and {MAX_API_KEY_EXPIRES_IN_DAYS}"
            )),
        });
    }
    let parsed = permissions.map(|names| {
        names
            .into_iter()
            .filter_map(|name| {
                let parsed = name.parse::<ApiKeyPermission>().ok();
                if parsed.is_none() {
                    errors.push(ValidationIssue {
                        path: Cow::Borrowed("/permissions/names"),
                        message: Cow::Owned(format!(
                            "{name:?} is not a permission; the permissions are {}",
                            ApiKeyPermission::ALL
                                .map(ApiKeyPermission::as_str)
                                .join(", ")
                        )),
                    });
                }
                parsed
            })
            .collect()
    });
    validation_result(errors).map(|()| parsed)
}

fn validate_update(disabled: Option<bool>) -> Result<(), AppError> {
    let errors = if service::disabled_is_present(disabled) {
        Vec::new()
    } else {
        vec![ValidationIssue {
            path: Cow::Borrowed("/disabled"),
            message: Cow::Borrowed("is required"),
        }]
    };
    validation_result(errors)
}

fn validate_pagination(_page_size: i32, page_token: &str) -> Result<(), AppError> {
    if !page_token.is_empty() {
        return Err(AppError::BadRequest("unrecognized page_token".into()));
    }
    Ok(())
}

fn validation_result(errors: Vec<ValidationIssue>) -> Result<(), AppError> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(AppError::Validation { errors })
    }
}

fn proto_timestamp(value: PrimitiveDateTime) -> Timestamp {
    let value = value.assume_utc();
    Timestamp::from_unix(value.unix_timestamp(), value.nanosecond() as i32)
}

fn optional_proto_timestamp(
    value: Option<PrimitiveDateTime>,
) -> buffa::MessageField<Timestamp, buffa::Inline<Timestamp>> {
    value.map(proto_timestamp).into()
}

fn proto_api_key(record: ApiKeyRecord) -> ApiKey {
    ApiKey {
        id: record.id,
        user_id: record.user_id,
        org_id: record.org_id,
        name: record.name,
        key_prefix: record.key_prefix,
        scopes: record.scopes,
        permissions: record
            .permissions
            .into_iter()
            .map(|permission| permission.as_str().to_owned())
            .collect(),
        last_used_at: optional_proto_timestamp(record.last_used_at),
        expires_at: optional_proto_timestamp(record.expires_at),
        disabled_at: optional_proto_timestamp(record.disabled_at),
        created_at: Some(proto_timestamp(record.created_at)).into(),
        created_by_name: record.created_by_name,
        created_by_email: record.created_by_email,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use codewire_server_core::connect_error::ConnectErrorDetail;
    use codewire_server_core::{ConnectCode, ConnectError};

    use super::*;

    fn rendered_validation(err: AppError) -> ConnectError {
        ConnectError::from_app_error(&err, Some("req_test"))
    }

    /// A user token can't make an API key (#5688): refused by its kind before
    /// the request is read or the database is touched.
    #[tokio::test]
    async fn a_user_token_is_refused_making_a_key() {
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, StatusCode};
        use codewire_server_core::auth::{AuthUser, CredentialContext};
        use codewire_server_core::connect::connect_router;
        use tower::ServiceExt as _;

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        let mut request = Request::post("/codewire.v1.ApiKeyService/CreateApiKey")
            .header("content-type", "application/json")
            .header("connect-protocol-version", "1")
            .body(Body::from(r#"{"orgId":"org-one","name":"ci"}"#))
            .unwrap();
        request.extensions_mut().insert(AuthUser {
            user_id: "synthetic-user".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        });
        request
            .extensions_mut()
            .insert(CredentialContext::UserToken {
                token_id: "synthetic-token".into(),
                client_id: "codewire-cli".into(),
                scopes: vec!["codewire.api".into()],
            });
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            connect_router(router(pool)).oneshot(request),
        )
        .await
        .expect("refused before any database access")
        .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["code"], "permission_denied", "{body}");
        // The reason travels in the ErrorInfo detail, as protobuf bytes.
        use base64::Engine as _;
        let info = base64::engine::general_purpose::STANDARD_NO_PAD
            .decode(
                body["details"][0]["value"]
                    .as_str()
                    .unwrap()
                    .trim_end_matches('='),
            )
            .unwrap();
        assert!(
            String::from_utf8_lossy(&info).contains("USER_TOKEN_NOT_ALLOWED"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn third_party_oauth_client_is_refused_making_a_key() {
        use axum::body::{Body, to_bytes};
        use axum::http::{Request, StatusCode};
        use codewire_server_core::auth::{AuthUser, CredentialContext};
        use codewire_server_core::connect::connect_router;
        use tower::ServiceExt as _;

        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@127.0.0.1:1/unused")
            .unwrap();
        for client_id in [
            "mcp_dcr_0123456789abcdef",
            "https://third-party.example/oauth/client.json",
        ] {
            let mut request = Request::post("/codewire.v1.ApiKeyService/CreateApiKey")
                .header("content-type", "application/json")
                .header("connect-protocol-version", "1")
                .body(Body::from(r#"{"orgId":"org-one","name":"ci"}"#))
                .unwrap();
            request.extensions_mut().insert(AuthUser {
                user_id: "synthetic-user".into(),
                org_id: None,
                is_admin: false,
                via_api_key: false,
            });
            request
                .extensions_mut()
                .insert(CredentialContext::OidcAccessToken {
                    client_id: client_id.into(),
                    scopes: vec!["openid".into(), "codewire.api".into()],
                });
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                connect_router(router(pool.clone())).oneshot(request),
            )
            .await
            .expect("refused before any database access")
            .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(body["code"], "permission_denied", "{body}");
            use base64::Engine as _;
            let info = base64::engine::general_purpose::STANDARD_NO_PAD
                .decode(
                    body["details"][0]["value"]
                        .as_str()
                        .unwrap()
                        .trim_end_matches('='),
                )
                .unwrap();
            assert!(
                String::from_utf8_lossy(&info).contains("THIRD_PARTY_OAUTH_NOT_ALLOWED"),
                "{body}"
            );
        }
    }

    #[test]
    fn create_validation_uses_connect_bad_request_fields() {
        let err = validate_create(" \t", Some(0), Some(vec!["manage:everything"]))
            .expect_err("every field is invalid");
        let rendered = rendered_validation(err);
        assert_eq!(rendered.code, ConnectCode::InvalidArgument);
        let ConnectErrorDetail::BadRequest(detail) = &rendered.details[0] else {
            panic!("expected BadRequest detail");
        };
        assert_eq!(detail.field_violations.len(), 3);
        assert_eq!(detail.field_violations[0].field, "name");
        assert_eq!(detail.field_violations[1].field, "expires_in_days");
        assert_eq!(detail.field_violations[2].field, "permissions.names");
        assert!(
            detail.field_violations[2]
                .description
                .contains("\"manage:everything\"")
        );
    }

    #[test]
    fn update_validation_requires_presence_but_accepts_false() {
        let err = validate_update(None).expect_err("missing disabled must fail");
        let rendered = rendered_validation(err);
        assert_eq!(rendered.code, ConnectCode::InvalidArgument);
        let ConnectErrorDetail::BadRequest(detail) = &rendered.details[0] else {
            panic!("expected BadRequest detail");
        };
        assert_eq!(detail.field_violations[0].field, "disabled");
        assert!(validate_update(Some(false)).is_ok());
        assert!(validate_update(Some(true)).is_ok());
    }

    #[test]
    fn timestamp_mapping_preserves_database_microseconds() {
        let value = codewire_orchestration_core::time_util::parse_primitive_iso_or_space(
            "2026-07-11T12:34:56.123456",
        )
        .unwrap();
        let timestamp = proto_timestamp(value);
        assert_eq!(timestamp.nanos, 123_456_000);
        assert_eq!(timestamp.seconds, value.assume_utc().unix_timestamp());
    }

    #[test]
    fn valid_create_semantics_pass_through() {
        assert_eq!(validate_create("deploy", None, None).unwrap(), None);
        assert_eq!(
            validate_create("deploy", None, Some(Vec::new())).unwrap(),
            Some(Vec::new())
        );
        assert!(validate_create("deploy", Some(1), None).is_ok());
        assert!(validate_create("deploy", Some(MAX_API_KEY_EXPIRES_IN_DAYS), None).is_ok());
        assert_eq!(
            validate_create(
                "deploy",
                None,
                Some(vec!["delete:environments", "manage:members"])
            )
            .unwrap(),
            Some(vec![
                ApiKeyPermission::DeleteEnvironments,
                ApiKeyPermission::ManageMembers
            ])
        );
    }

    #[test]
    fn pagination_rejects_tokens_and_never_caps_the_complete_list() {
        let err = validate_pagination(10, "opaque")
            .expect_err("tokens are not recognized before real pagination exists");
        let rendered = ConnectError::from_app_error(&err, None);
        assert_eq!(rendered.code, ConnectCode::InvalidArgument);
        assert_eq!(rendered.message, "unrecognized page_token");

        for page_size in [i32::MIN, -1, 0, 1, 2, i32::MAX] {
            assert!(validate_pagination(page_size, "").is_ok());
        }
    }
}
