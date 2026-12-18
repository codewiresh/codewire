//! Generated Connect adapter for personal profile metadata and explicit consent.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use buffa_types::Timestamp;
use codewire_proto::codewire::v1::{
    AccessProfile, AccessProfileEditReach, AccessProfileEntry, AccessProfileRevision,
    AccessProfileService, CreateAccessProfileRequest, CreateAccessProfileResponse,
    DeleteAccessProfileRequest, DeleteAccessProfileResponse, EnvironmentAccessProfileBinding,
    GetAccessProfileRequest, GetAccessProfileResponse, GetEnvironmentAccessProfileRequest,
    GetEnvironmentAccessProfileResponse, ListAccessProfileRevisionsRequest,
    ListAccessProfileRevisionsResponse, ListAccessProfilesRequest, ListAccessProfilesResponse,
    RenameAccessProfileRequest, RenameAccessProfileResponse, SetDefaultAccessProfileRequest,
    SetDefaultAccessProfileResponse, UpdateAccessProfileRequest, UpdateAccessProfileResponse,
    get_access_profile_request,
};
use codewire_server_core::auth::AuthUser;
use codewire_server_core::connect::{auth_user, rpc_app_error, wire_error};
use codewire_server_core::connect_error::{
    ConnectCode, ConnectError, ConnectErrorDetail, ERROR_INFO_DOMAIN, ErrorInfo,
};
use codewire_server_core::{AppError, AppResult};
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use sqlx::PgPool;

use crate::access_profiles::edit::{ConfirmationKind, ReachedEnvironment};
use crate::access_profiles::{
    AccessProfiles, ProfileSelector, ProfileUpdate, profile_entries_with_bound,
};

/// The ErrorInfo reason of a profile edit that moves a slot to a different
/// directly delivered credential without its owner's confirmation of where it
/// goes, or with one that no longer matches (#6339).
pub const DIRECT_DELIVERY_CONFIRMATION_REQUIRED: &str = "DIRECT_DELIVERY_CONFIRMATION_REQUIRED";

/// The ErrorInfo reason of an organization profile edit that reaches one or
/// more environments in the organization without the editor's confirmation of
/// exactly those environments (#6354).
pub const ORGANIZATION_PROFILE_EDIT_CONFIRMATION_REQUIRED: &str =
    "ORGANIZATION_PROFILE_EDIT_CONFIRMATION_REQUIRED";

/// The refusal: which environments the edit reaches, as ErrorInfo metadata
/// `environments` (a JSON list).
fn confirmation_required(
    kind: ConfirmationKind,
    reached: &[ReachedEnvironment],
) -> connectrpc::ConnectError {
    let (reason, message, environments): (&str, &str, Vec<serde_json::Value>) = match kind {
        ConfirmationKind::DirectDelivery => (
            DIRECT_DELIVERY_CONFIRMATION_REQUIRED,
            "this edit delivers a sign-in into the environments that use the profile; \
             confirm them to continue",
            reached
                .iter()
                .map(|environment| {
                    serde_json::json!({
                        "id": environment.id,
                        "name": environment.name,
                        "shared": environment.shared,
                    })
                })
                .collect(),
        ),
        ConfirmationKind::OrganizationEdit => (
            ORGANIZATION_PROFILE_EDIT_CONFIRMATION_REQUIRED,
            "this organization profile edit reaches environments in your organization; \
             confirm them to continue",
            reached
                .iter()
                .map(|environment| {
                    serde_json::json!({
                        "id": environment.id,
                        "name": environment.name,
                        "shared": environment.shared,
                        "owner_id": environment.owner_id,
                        "owner_email": environment.owner_email,
                        "running": environment.reached.is_running(),
                    })
                })
                .collect(),
        ),
    };
    wire_error(&ConnectError {
        code: ConnectCode::FailedPrecondition,
        message: message.into(),
        details: vec![ConnectErrorDetail::ErrorInfo(ErrorInfo {
            reason: reason.into(),
            domain: ERROR_INFO_DOMAIN.into(),
            metadata: std::collections::BTreeMap::from([(
                "environments".to_owned(),
                serde_json::Value::Array(environments).to_string(),
            )]),
        })],
    })
}

/// Bounds each response's admission, including pool acquisition and waits.
const PROFILE_REQUEST_BOUND: Duration = Duration::from_secs(5);

/// Mount with the ordinary authenticated Connect layer. The service additionally
/// rejects organization API keys for every account-scoped method.
pub fn router(pool: PgPool) -> connectrpc::Router {
    router_with_bounds(pool, None)
}

/// [`router`] with `bound` in place of both the response bound and the
/// profile store's statement ceiling, five seconds each by default. A test
/// whose subject is neither lengthens them into a hang guard, so a stalled CI
/// slot cannot spend them (#3310). Production mounts [`router`].
pub fn router_with_bounds(pool: PgPool, bound: Option<Duration>) -> connectrpc::Router {
    let profiles = AccessProfiles::new(pool);
    let (profiles, request_bound) = match bound {
        Some(bound) => (profiles.with_statement_timeout(bound), bound),
        None => (profiles, PROFILE_REQUEST_BOUND),
    };
    connectrpc::Router::new().add_service(Arc::new(ProfileConnectService {
        profiles,
        request_bound,
    }))
}

struct ProfileConnectService {
    profiles: AccessProfiles,
    request_bound: Duration,
}

#[allow(refining_impl_trait)]
impl AccessProfileService for ProfileConnectService {
    async fn list_access_profiles(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListAccessProfilesRequest>,
    ) -> ServiceResult<ListAccessProfilesResponse> {
        let user = account_user(&ctx)?;
        let request = request.view();
        let (profiles, next_page_token) = bounded(
            &ctx,
            self.request_bound,
            self.profiles
                .list(&user, request.page_size, request.page_token),
        )
        .await?;
        connectrpc::Response::ok(ListAccessProfilesResponse {
            access_profiles: profiles
                .into_iter()
                .map(|(profile, is_default)| proto_profile(profile, is_default))
                .collect(),
            next_page_token,
            ..Default::default()
        })
    }

    async fn get_access_profile(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetAccessProfileRequest>,
    ) -> ServiceResult<GetAccessProfileResponse> {
        let user = account_user(&ctx)?;
        let request = request.to_owned_message();
        let selector = match &request.selector {
            Some(get_access_profile_request::Selector::AccessProfileId(id)) => {
                ProfileSelector::Id(id)
            }
            Some(get_access_profile_request::Selector::Name(name)) => ProfileSelector::Name(name),
            None => {
                return Err(rpc_app_error(
                    &AppError::BadRequest("one profile selector is required".into()),
                    &ctx,
                ));
            }
        };
        let profile = bounded(
            &ctx,
            self.request_bound,
            self.profiles.get(&user, selector, request.revision),
        )
        .await?;
        connectrpc::Response::ok(GetAccessProfileResponse {
            access_profile: Some(proto_profile(profile.0, profile.1)).into(),
            ..Default::default()
        })
    }

    async fn create_access_profile(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, CreateAccessProfileRequest>,
    ) -> ServiceResult<CreateAccessProfileResponse> {
        let user = account_user(&ctx)?;
        let request = request.to_owned_message();
        let (entries, bound_entries) = profile_entries_with_bound(
            request
                .entries
                .iter()
                .map(|entry| (entry.capability_slot.as_str(), entry.credential_id.as_str())),
        )
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let profile = bounded(
            &ctx,
            self.request_bound,
            self.profiles
                .create_with_bound(&user, &request.name, entries, bound_entries),
        )
        .await?;
        connectrpc::Response::ok(CreateAccessProfileResponse {
            access_profile: Some(proto_profile(profile.0, profile.1)).into(),
            ..Default::default()
        })
    }

    async fn update_access_profile(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, UpdateAccessProfileRequest>,
    ) -> ServiceResult<UpdateAccessProfileResponse> {
        let user = account_user(&ctx)?;
        let request = request.to_owned_message();
        let (entries, bound_entries) = profile_entries_with_bound(
            request
                .entries
                .iter()
                .map(|entry| (entry.capability_slot.as_str(), entry.credential_id.as_str())),
        )
        .map_err(|error| rpc_app_error(&error, &ctx))?;
        let confirmed = request
            .direct_delivery_confirmation
            .as_option()
            .map(|confirmation| confirmation.environment_ids.clone());
        let update = bounded(
            &ctx,
            self.request_bound,
            self.profiles.update_with_bound(
                &user,
                &request.access_profile_id,
                request.expected_revision,
                entries,
                bound_entries,
                confirmed.as_deref(),
            ),
        )
        .await?;
        match update {
            ProfileUpdate::Updated {
                profile,
                default,
                reach,
            } => connectrpc::Response::ok(UpdateAccessProfileResponse {
                access_profile: Some(proto_profile(profile, default)).into(),
                reach: Some(AccessProfileEditReach {
                    applied: reach.applied,
                    at_next_restart: reach.at_next_restart,
                    stopped: reach.stopped,
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            }),
            ProfileUpdate::ConfirmationRequired { kind, reached } => {
                Err(confirmation_required(kind, &reached))
            }
        }
    }

    async fn rename_access_profile(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, RenameAccessProfileRequest>,
    ) -> ServiceResult<RenameAccessProfileResponse> {
        let user = account_user(&ctx)?;
        let request = request.view();
        let profile = bounded(
            &ctx,
            self.request_bound,
            self.profiles.rename(
                &user,
                request.access_profile_id,
                request.expected_revision,
                request.expected_name,
                request.name,
            ),
        )
        .await?;
        connectrpc::Response::ok(RenameAccessProfileResponse {
            access_profile: Some(proto_profile(profile.0, profile.1)).into(),
            ..Default::default()
        })
    }

    async fn delete_access_profile(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, DeleteAccessProfileRequest>,
    ) -> ServiceResult<DeleteAccessProfileResponse> {
        let user = account_user(&ctx)?;
        let request = request.view();
        bounded(
            &ctx,
            self.request_bound,
            self.profiles
                .delete(&user, request.access_profile_id, request.expected_revision),
        )
        .await?;
        connectrpc::Response::ok(DeleteAccessProfileResponse::default())
    }

    async fn set_default_access_profile(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, SetDefaultAccessProfileRequest>,
    ) -> ServiceResult<SetDefaultAccessProfileResponse> {
        let user = account_user(&ctx)?;
        let request = request.view();
        let profile = bounded(
            &ctx,
            self.request_bound,
            self.profiles.set_default(&user, request.access_profile_id),
        )
        .await?;
        connectrpc::Response::ok(SetDefaultAccessProfileResponse {
            access_profile: Some(proto_profile(profile, true)).into(),
            ..Default::default()
        })
    }

    async fn list_access_profile_revisions(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, ListAccessProfileRevisionsRequest>,
    ) -> ServiceResult<ListAccessProfileRevisionsResponse> {
        let user = account_user(&ctx)?;
        let request = request.view();
        let (revisions, is_default, next_page_token) = bounded(
            &ctx,
            self.request_bound,
            self.profiles.list_revisions(
                &user,
                request.access_profile_id,
                request.page_size,
                request.page_token,
            ),
        )
        .await?;
        connectrpc::Response::ok(ListAccessProfileRevisionsResponse {
            revisions: revisions
                .into_iter()
                .map(|(profile, created_at_unix_ms)| AccessProfileRevision {
                    access_profile: Some(proto_profile(profile, is_default)).into(),
                    created_at: Some(Timestamp::from_unix(
                        created_at_unix_ms.div_euclid(1000),
                        (created_at_unix_ms.rem_euclid(1000) * 1_000_000) as i32,
                    ))
                    .into(),
                    ..Default::default()
                })
                .collect(),
            next_page_token,
            ..Default::default()
        })
    }

    async fn get_environment_access_profile(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, GetEnvironmentAccessProfileRequest>,
    ) -> ServiceResult<GetEnvironmentAccessProfileResponse> {
        let user = account_user(&ctx)?;
        let request = request.view();
        let metadata = bounded(
            &ctx,
            self.request_bound,
            self.profiles.get_binding(&user, request.environment_id),
        )
        .await?;
        // Either credential's confirmation; only a sign-in's admits direct
        // delivery, which this read doesn't report.
        let confirmed = metadata
            .personal_confirmation
            .owner()
            .is_some_and(|owner| owner.as_str() == user.user_id);
        connectrpc::Response::ok(GetEnvironmentAccessProfileResponse {
            binding: Some(proto_binding(metadata.binding)).into(),
            personal_credentials_confirmed: confirmed,
            ..Default::default()
        })
    }
}

fn account_user(ctx: &RequestContext) -> Result<AuthUser, connectrpc::ConnectError> {
    let user = auth_user(ctx)?.clone();
    user.require_account_credential()
        .map_err(|error| rpc_app_error(&error, ctx))?;
    Ok(user)
}

async fn bounded<T>(
    ctx: &RequestContext,
    bound: Duration,
    operation: impl Future<Output = AppResult<T>>,
) -> Result<T, connectrpc::ConnectError> {
    // Bound overall response admission, including pool acquisition and waits.
    // Dropping SQLx's future does not cancel its PostgreSQL statement: the
    // shared profile transaction initializer separately bounds server statement
    // and idle ownership. Network loss can still obscure cleanup/COMMIT ACKs.
    // An already-accepted COMMIT may succeed without its reply; callers must
    // inspect the current revision/binding, never blindly retry its CAS.
    tokio::time::timeout(bound, operation)
        .await
        .map_err(|_| {
            rpc_app_error(
                &AppError::ServiceUnavailable("access profile service unavailable".into()),
                ctx,
            )
        })?
        .map_err(|error| rpc_app_error(&error, ctx))
}

fn proto_profile(profile: codewire_access::AccessProfile, is_default: bool) -> AccessProfile {
    AccessProfile {
        id: profile.id.as_str().to_owned(),
        name: profile.name.as_str().to_owned(),
        revision: profile.revision,
        entries: profile
            .entries
            .into_iter()
            .map(|(slot, id)| AccessProfileEntry {
                capability_slot: slot.as_str().to_owned(),
                credential_id: id.as_str().to_owned(),
                ..Default::default()
            })
            .chain(
                profile
                    .bound_entries
                    .into_iter()
                    .map(|(slot, id)| AccessProfileEntry {
                        capability_slot: slot.to_string(),
                        credential_id: id.as_str().to_owned(),
                        ..Default::default()
                    }),
            )
            .collect(),
        is_default,
        ..Default::default()
    }
}

fn proto_binding(
    binding: codewire_access::EnvironmentAccessBinding,
) -> EnvironmentAccessProfileBinding {
    EnvironmentAccessProfileBinding {
        environment_id: binding.environment_id.as_str().to_owned(),
        access_profile_id: binding.profile_id.as_str().to_owned(),
        access_profile_revision: binding.profile_revision,
        ..Default::default()
    }
}

#[cfg(test)]
mod bound_tests {
    use super::*;

    #[test]
    fn production_response_bound_is_five_seconds() {
        assert_eq!(PROFILE_REQUEST_BOUND, Duration::from_secs(5));
    }
}
