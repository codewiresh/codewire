//! `IssueSandboxApiToken` (#6978, #8587, `docs/dev/SANDBOX-API-AUTH.md`).
//!
//! Mints a short-lived `cwsb_` HMAC-signed sandbox API token for the bound
//! Pod's environment, attested strictly by the host-only Sandbox API proxy
//! credential (`codewire.internal.sandbox-api-proxy.v1` on Kubernetes, or
//! `cwmv2.sandbox-api.<vm_id>.<secret>` on Metal V2) + live Pod/VM IP matching
//! on orchestration's internal workspace-binding listener (`8087`).
//! Guest-mounted workspace-binding tokens are refused.

use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use codewire_proto::codewire::internal::v1::IssueSandboxApiTokenResponse;
use codewire_server_core::sandbox_api_token::{
    SANDBOX_API_TOKEN_LIFETIME_SECS, SandboxApiIssueInput, SandboxCapabilities, issue,
};
use connectrpc::ServiceResult;

use super::{BindError, WorkspaceBindingState, observe};

impl WorkspaceBindingState {
    pub(crate) async fn issue_sandbox_api_token(
        &self,
        headers: &HeaderMap,
        peer: Option<IpAddr>,
    ) -> Result<IssueSandboxApiTokenResponse, BindError> {
        if !self.sandbox_api_auth_enabled {
            return Err(BindError::FailedPrecondition);
        }
        let bound = self.bound_sandbox_api_proxy(headers, peer).await?;
        super::still_valid(&bound.caller.identity)?;

        let subject = self
            .store
            .lookup_sandbox_api_subject(&bound.binding.environment_id)
            .await
            .map_err(|_| BindError::Unavailable)?
            .ok_or(BindError::FailedPrecondition)?;

        if subject.operation_generation != bound.binding.environment_generation {
            return Err(BindError::FailedPrecondition);
        }

        let issued_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| BindError::Unavailable)?
            .as_secs();
        let issued_at = i64::try_from(issued_at).map_err(|_| BindError::Unavailable)?;
        let expires_at = issued_at.saturating_add(SANDBOX_API_TOKEN_LIFETIME_SECS);
        let capabilities = SandboxCapabilities::for_mesh_network_policy(
            self.agent_mesh_enabled,
            subject.mesh_peer_access.as_deref(),
        )
        .with_spawn(subject.can_spawn);
        let token = issue(
            &self.session_secret,
            &SandboxApiIssueInput {
                environment_id: &subject.environment_id,
                pod_uid: &bound.binding.pod_uid,
                org_id: &subject.org_id,
                creator_user_id: &subject.creator_user_id,
                generation: subject.operation_generation,
                capabilities,
                issued_at,
                expires_at,
            },
        )
        .map_err(|_| BindError::Unavailable)?;

        let server_url = if !self.server_url.is_empty() {
            self.server_url.clone()
        } else {
            self.access.coordinator_url.clone()
        };

        Ok(IssueSandboxApiTokenResponse {
            token,
            expires_at,
            environment_id: subject.environment_id,
            org_id: subject.org_id,
            server_url,
            capabilities: capabilities
                .names()
                .into_iter()
                .map(str::to_owned)
                .collect(),
            ..Default::default()
        })
    }
}

pub(super) fn observe_sandbox_api_token(
    result: Result<IssueSandboxApiTokenResponse, BindError>,
) -> ServiceResult<IssueSandboxApiTokenResponse> {
    observe("issue_sandbox_api_token", result)
}
