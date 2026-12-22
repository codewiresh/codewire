//! Connect-RPC adapter for sandbox identity's records (#4663):
//! `SandboxIdentityService` over [`crate::api::identity`].

use std::sync::Arc;

use buffa_types::{Duration, Timestamp};
use codewire_proto::codewire::v1::{
    EnvironmentIdentityGroupGrant, EnvironmentIdentityGroups, GetEnvironmentIdentityGroupsRequest,
    GetEnvironmentIdentityGroupsResponse, GrantEnvironmentIdentityGroupRequest,
    GrantEnvironmentIdentityGroupResponse, IdentityAudience, IdentityAudienceGroups,
    IdentityAuditLogEntry, IdentityGroupUser, IdentityGroupUserReason,
    ListIdentityAudiencesRequest, ListIdentityAudiencesResponse, ListIdentityAuditLogsRequest,
    ListIdentityAuditLogsResponse, MintLocalIdentityTokenRequest, MintLocalIdentityTokenResponse,
    RegisterIdentityAudienceRequest, RegisterIdentityAudienceResponse,
    RemoveIdentityAudienceRequest, RemoveIdentityAudienceResponse, ResumeIdentityMintingRequest,
    ResumeIdentityMintingResponse, RevokeEnvironmentIdentityGroupRequest,
    RevokeEnvironmentIdentityGroupResponse, SandboxIdentityService,
    SetEnvironmentIdentityGroupsRequest, SetEnvironmentIdentityGroupsResponse,
    StopIdentityMintingRequest, StopIdentityMintingResponse,
};
use codewire_server_core::connect::{auth_user, rpc_app_error};
use codewire_server_core::{AppError, AppResult};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::api::identity::audiences::{
    AudienceRequest, AudienceView, list_audiences, register_audience, remove_audience,
};
use crate::api::identity::audit_logs::{
    IdentityAuditEntry, ListIdentityAuditParams, list_identity_audit_logs,
};
use crate::api::identity::groups::{
    CodeRunner, CodeRunnerReason, GroupGrantView, GroupsView, get_groups, grant_group,
    revoke_group, set_groups,
};
use crate::api::identity::stops::{StopTarget, resume_minting, stop_minting};
use crate::identity::audience::AudienceDenylist;
use crate::identity::mint::{IdentityMinting, LocalMintRequest, MintRefusal};

pub fn router(
    pool: PgPool,
    denylist: AudienceDenylist,
    minting: Option<Arc<IdentityMinting>>,
) -> connectrpc::Router {
    connectrpc::Router::new().add_service(Arc::new(SandboxIdentityConnectService {
        pool,
        denylist,
        minting,
    }))
}

struct SandboxIdentityConnectService {
    pool: PgPool,
    denylist: AudienceDenylist,
    minting: Option<Arc<IdentityMinting>>,
}

#[allow(refining_impl_trait)]
impl SandboxIdentityService for SandboxIdentityConnectService {
    async fn get_environment_identity_groups(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetEnvironmentIdentityGroupsRequest>,
    ) -> ServiceResult<GetEnvironmentIdentityGroupsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let groups = get_groups(&self.pool, &user, request.org_id, request.environment_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GetEnvironmentIdentityGroupsResponse {
            groups: Some(proto_groups(groups)).into(),
            ..Default::default()
        })
    }

    async fn set_environment_identity_groups(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetEnvironmentIdentityGroupsRequest>,
    ) -> ServiceResult<SetEnvironmentIdentityGroupsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let outcome = set_groups(
            &self.pool,
            &user,
            &request.org_id,
            &request.environment_id,
            &request.groups,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(SetEnvironmentIdentityGroupsResponse {
            groups: Some(proto_groups(outcome.groups)).into(),
            previous_groups: outcome.previous,
            changed: outcome.changed,
            can_run_code: outcome.can_run_code.into_iter().map(proto_runner).collect(),
            ..Default::default()
        })
    }

    async fn grant_environment_identity_group(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GrantEnvironmentIdentityGroupRequest>,
    ) -> ServiceResult<GrantEnvironmentIdentityGroupResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let ttl = request
            .ttl
            .as_option()
            .map(grant_ttl)
            .transpose()
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let outcome = grant_group(
            &self.pool,
            &user,
            &request.org_id,
            &request.environment_id,
            &request.group,
            ttl,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(GrantEnvironmentIdentityGroupResponse {
            groups: Some(proto_groups(outcome.groups)).into(),
            grant: Some(proto_grant(outcome.grant)).into(),
            changed: outcome.changed,
            can_run_code: outcome.can_run_code.into_iter().map(proto_runner).collect(),
            ..Default::default()
        })
    }

    async fn revoke_environment_identity_group(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RevokeEnvironmentIdentityGroupRequest>,
    ) -> ServiceResult<RevokeEnvironmentIdentityGroupResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let outcome = revoke_group(
            &self.pool,
            &user,
            request.org_id,
            request.environment_id,
            request.group,
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(RevokeEnvironmentIdentityGroupResponse {
            groups: Some(proto_groups(outcome.groups)).into(),
            changed: outcome.changed,
            ..Default::default()
        })
    }

    async fn list_identity_audit_logs(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListIdentityAuditLogsRequest>,
    ) -> ServiceResult<ListIdentityAuditLogsResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let entries = list_identity_audit_logs(
            &self.pool,
            &user,
            request.org_id,
            ListIdentityAuditParams {
                environment_id: (!request.environment_id.is_empty())
                    .then_some(request.environment_id),
                action: (!request.action.is_empty()).then_some(request.action),
                limit: request.limit,
                offset: request.offset,
            },
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListIdentityAuditLogsResponse {
            entries: entries.into_iter().map(proto_audit_entry).collect(),
            ..Default::default()
        })
    }

    async fn register_identity_audience(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RegisterIdentityAudienceRequest>,
    ) -> ServiceResult<RegisterIdentityAudienceResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.to_owned_message();
        let visible_groups = request
            .visible_groups
            .as_option()
            .map(|groups| groups.names.clone());
        let lifetime = request
            .lifetime
            .as_option()
            .map(lifetime)
            .transpose()
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        let registered = register_audience(
            &self.pool,
            &self.denylist,
            &user,
            &request.org_id,
            AudienceRequest {
                audience: &request.audience,
                visible_groups: visible_groups.as_deref(),
                lifetime,
                claim_created_by: request.claim_created_by,
                claim_environment_name: request.claim_environment_name,
                file_name: request.file_name.as_deref(),
            },
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(RegisterIdentityAudienceResponse {
            audience: Some(proto_audience(registered)).into(),
            ..Default::default()
        })
    }

    async fn list_identity_audiences(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListIdentityAudiencesRequest>,
    ) -> ServiceResult<ListIdentityAudiencesResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        if !request.page_token.is_empty() {
            return Err(rpc_app_error(
                &AppError::BadRequest("unrecognized page_token".into()),
                &ctx,
            ));
        }
        let audiences = list_audiences(&self.pool, &user, request.org_id)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ListIdentityAudiencesResponse {
            audiences: audiences.into_iter().map(proto_audience).collect(),
            next_page_token: String::new(),
            ..Default::default()
        })
    }

    async fn remove_identity_audience(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RemoveIdentityAudienceRequest>,
    ) -> ServiceResult<RemoveIdentityAudienceResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let audience = remove_audience(&self.pool, &user, request.org_id, request.audience)
            .await
            .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(RemoveIdentityAudienceResponse {
            audience,
            ..Default::default()
        })
    }

    async fn stop_identity_minting(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, StopIdentityMintingRequest>,
    ) -> ServiceResult<StopIdentityMintingResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let changed = stop_minting(
            &self.pool,
            &user,
            request.org_id,
            target(request.environment_id),
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(StopIdentityMintingResponse {
            changed,
            ..Default::default()
        })
    }

    async fn resume_identity_minting(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ResumeIdentityMintingRequest>,
    ) -> ServiceResult<ResumeIdentityMintingResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let changed = resume_minting(
            &self.pool,
            &user,
            request.org_id,
            target(request.environment_id),
        )
        .await
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        connectrpc::Response::ok(ResumeIdentityMintingResponse {
            changed,
            ..Default::default()
        })
    }

    async fn mint_local_identity_token(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, MintLocalIdentityTokenRequest>,
    ) -> ServiceResult<MintLocalIdentityTokenResponse> {
        let user = auth_user(&ctx)?.clone();
        let request = request.view();
        let response = mint_local_for_user(
            self.minting.as_deref(),
            &user,
            request.org_id,
            request.vm_id,
            request.resource,
            request.environment_name,
        )
        .await?;
        connectrpc::Response::ok(response)
    }
}

async fn mint_local_for_user(
    minting: Option<&IdentityMinting>,
    user: &codewire_server_core::auth::AuthUser,
    org_id: &str,
    vm_id: &str,
    resource: &str,
    environment_name: Option<&str>,
) -> Result<MintLocalIdentityTokenResponse, connectrpc::ConnectError> {
    if user.via_api_key {
        return Err(MintRefusal::IdentityStopped.connect());
    }
    let Some(minting) = minting else {
        return Err(MintRefusal::IdentityUnavailable.connect());
    };
    let issued = minting
        .mint_local(
            LocalMintRequest {
                org_id,
                owner_user_id: &user.user_id,
                vm_id,
                resource,
                environment_name,
            },
            OffsetDateTime::now_utc(),
        )
        .await
        .map_err(MintRefusal::connect)?;
    Ok(MintLocalIdentityTokenResponse {
        token: issued.token.to_string(),
        expires_at: issued.expires_at,
        ..Default::default()
    })
}

fn target(environment_id: &str) -> StopTarget<'_> {
    if environment_id.is_empty() {
        StopTarget::Organization
    } else {
        StopTarget::Environment(environment_id)
    }
}

/// A requested lifetime, in whole seconds; its range is checked with the
/// rest of the registration.
fn lifetime(value: &Duration) -> AppResult<std::time::Duration> {
    let invalid = || AppError::Coded {
        status: axum::http::StatusCode::BAD_REQUEST,
        code: "invalid_audience_lifetime",
        detail: "a lifetime is whole seconds from 1 to 10 minutes".into(),
    };
    if value.nanos != 0 {
        return Err(invalid());
    }
    u64::try_from(value.seconds)
        .map(std::time::Duration::from_secs)
        .map_err(|_| invalid())
}

/// A requested JIT group grant TTL, in whole seconds; its range is checked
/// with the rest of the grant.
fn grant_ttl(value: &Duration) -> AppResult<std::time::Duration> {
    let invalid = || AppError::Coded {
        status: axum::http::StatusCode::BAD_REQUEST,
        code: "invalid_identity_group_ttl",
        detail: "a group grant TTL is whole seconds from 1 minute to 24 hours".into(),
    };
    if value.nanos != 0 {
        return Err(invalid());
    }
    u64::try_from(value.seconds)
        .map(std::time::Duration::from_secs)
        .map_err(|_| invalid())
}

fn proto_timestamp(value: OffsetDateTime) -> Timestamp {
    Timestamp::from_unix(
        value.unix_timestamp(),
        i32::try_from(value.nanosecond()).unwrap_or_default(),
    )
}

fn proto_grant(grant: GroupGrantView) -> EnvironmentIdentityGroupGrant {
    EnvironmentIdentityGroupGrant {
        group: grant.group,
        expires_at: grant.expires_at.map(proto_timestamp).into(),
        granted_by: grant.granted_by,
        granted_at: grant.granted_at.map(proto_timestamp).into(),
        ..Default::default()
    }
}

fn proto_groups(view: GroupsView) -> EnvironmentIdentityGroups {
    EnvironmentIdentityGroups {
        environment_id: view.environment_id,
        groups: view.groups,
        version: view.version,
        updated_at: view.updated_at.map(proto_timestamp).into(),
        grants: view.grants.into_iter().map(proto_grant).collect(),
        ..Default::default()
    }
}

fn proto_audit_entry(entry: IdentityAuditEntry) -> IdentityAuditLogEntry {
    IdentityAuditLogEntry {
        id: entry.id,
        timestamp: Some(proto_timestamp(entry.timestamp)).into(),
        action: entry.action,
        actor_user_id: entry.actor_user_id,
        actor_email: entry.actor_email,
        environment_id: entry.environment_id,
        group: entry.group,
        operation: entry.operation,
        expires_at: entry.expires_at.map(proto_timestamp).into(),
        metadata_json: entry.metadata_json,
        ..Default::default()
    }
}

fn proto_runner(runner: CodeRunner) -> IdentityGroupUser {
    let reason = match runner.reason {
        CodeRunnerReason::Creator => IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_CREATOR,
        CodeRunnerReason::OwnerGrant => {
            IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_OWNER_GRANT
        }
        CodeRunnerReason::OperatorGrant => {
            IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_OPERATOR_GRANT
        }
        CodeRunnerReason::OrganizationAdmin => {
            IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_ORGANIZATION_ADMIN
        }
        CodeRunnerReason::OrganizationMember => {
            IdentityGroupUserReason::IDENTITY_GROUP_USER_REASON_ORGANIZATION_MEMBER
        }
    };
    IdentityGroupUser {
        user_id: runner.user_id,
        email: runner.email,
        reason: reason.into(),
        ..Default::default()
    }
}

fn proto_audience(view: AudienceView) -> IdentityAudience {
    IdentityAudience {
        org_id: view.org_id,
        audience: view.audience,
        visible_groups: view
            .visible_groups
            .map(|names| IdentityAudienceGroups {
                names,
                ..Default::default()
            })
            .into(),
        lifetime: Some(Duration::from_secs(i64::from(view.lifetime_seconds))).into(),
        claim_created_by: view.claim_created_by,
        claim_environment_name: view.claim_environment_name,
        file_name: view.file_name,
        version: view.version,
        created_by: view.created_by,
        created_at: Some(proto_timestamp(view.created_at)).into(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use codewire_server_core::auth::AuthUser;
    use connectrpc::ErrorCode;

    use super::*;

    #[tokio::test]
    async fn mint_local_is_refused_when_sandbox_identity_is_disabled() {
        let user = AuthUser {
            user_id: "user_1".into(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let error = mint_local_for_user(
            None,
            &user,
            "org_1",
            "7b1f2e3d-4c5b-4a69-8877-665544332211",
            "https://k8s.walk.example",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::Unavailable);
        assert_eq!(error.message.as_deref(), Some("identity_unavailable"));
    }

    #[tokio::test]
    async fn mint_local_refuses_api_keys() {
        let user = AuthUser {
            user_id: "user_1".into(),
            org_id: Some("org_1".into()),
            is_admin: false,
            via_api_key: true,
        };
        let error = mint_local_for_user(
            None,
            &user,
            "org_1",
            "7b1f2e3d-4c5b-4a69-8877-665544332211",
            "https://k8s.walk.example",
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, ErrorCode::PermissionDenied);
        assert_eq!(error.message.as_deref(), Some("identity_stopped"));
    }
}
