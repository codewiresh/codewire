//! Fail-closed Connect admission and extractors for [`SandboxPrincipal`] (#6978,
//! `docs/dev/SANDBOX-API-AUTH.md`).
//!
//! A `cwsb_` sandbox API token never inserts an [`AuthUser`] into request
//! extensions. Only the explicitly allowlisted product RPCs below may admit a
//! sandbox token, and handlers must opt in through [`auth_caller`] or
//! [`sandbox_principal`].

use crate::auth::AuthUser;
use crate::error::AppError;
use crate::sandbox_api_token::{SandboxCapabilities, SandboxCapability, SandboxPrincipal};

/// Stable `connect_rpc` telemetry spelling for a sandbox API token.
pub const SANDBOX_CREDENTIAL_KIND: &str = "sandbox_token";

/// Closed allowlist of product Connect methods a [`SandboxPrincipal`] may call
/// and the capability each method requires.
const SANDBOX_METHOD_CAPABILITIES: &[(&str, SandboxCapability)] = &[
    (
        "/codewire.v1.EnvironmentService/GetEnvironment",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.PortService/ListPorts",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentSessionService/LaunchSession",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentSessionService/ListSessions",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentSessionService/GetSession",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentSessionService/StopSession",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentSessionService/RestartSession",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentSessionService/SendSessionInput",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentSessionService/ReadSessionOutput",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentAgentService/GetEnvironmentAgentInfo",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentAgentService/ListEnvironmentAgents",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentAgentService/ReadEnvironmentAgent",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentAgentService/MutateEnvironmentAgent",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.EnvironmentAgentService/ObserveEnvironmentAgent",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.MeshPeerService/ListSelfSessions",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.MeshPeerService/ReadSelfInbox",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.MeshPeerService/WaitMeshEvents",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.MeshPeerService/AckSelfInbox",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.ArtifactService/BeginArtifactUpload",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.ArtifactService/UploadArtifactChunk",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.ArtifactService/CompleteArtifactUpload",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.ArtifactService/AbortArtifactUpload",
        SandboxCapability::SelfRead,
    ),
    (
        "/codewire.v1.MeshPeerService/ListMeshPeers",
        SandboxCapability::MeshMessage,
    ),
    (
        "/codewire.v1.MeshPeerService/SendMeshMessage",
        SandboxCapability::MeshMessage,
    ),
    (
        "/codewire.v1.MeshPeerService/GetMeshMessage",
        SandboxCapability::MeshMessage,
    ),
    (
        "/codewire.v1.MeshPeerService/ExecMeshPeerCommand",
        SandboxCapability::MeshCommand,
    ),
    (
        "/codewire.v1.MeshPeerService/LaunchMeshPeerSession",
        SandboxCapability::MeshCommand,
    ),
    (
        "/codewire.v1.EnvironmentService/CreateEnvironment",
        SandboxCapability::Spawn,
    ),
    (
        "/codewire.v1.EnvironmentService/CreateAndExec",
        SandboxCapability::Spawn,
    ),
    (
        "/codewire.v1.EnvironmentService/ListEnvironments",
        SandboxCapability::Spawn,
    ),
    (
        "/codewire.v1.EnvironmentService/StopEnvironment",
        SandboxCapability::Spawn,
    ),
    (
        "/codewire.v1.EnvironmentService/DeleteEnvironment",
        SandboxCapability::Spawn,
    ),
    ("/codewire.v1.ExecService/Exec", SandboxCapability::Spawn),
    (
        "/codewire.v1.ExecService/StreamExec",
        SandboxCapability::Spawn,
    ),
    ("/codewire.v1.ExecService/Run", SandboxCapability::Spawn),
    (
        "/codewire.v1.FileService/ListFiles",
        SandboxCapability::Spawn,
    ),
    (
        "/codewire.v1.FileService/StatFile",
        SandboxCapability::Spawn,
    ),
    (
        "/codewire.v1.FileService/DownloadFile",
        SandboxCapability::Spawn,
    ),
    (
        "/codewire.v1.FileService/UploadFile",
        SandboxCapability::Spawn,
    ),
    (
        "/codewire.v1.FileService/WriteFiles",
        SandboxCapability::Spawn,
    ),
    ("/codewire.v1.FileService/Mkdir", SandboxCapability::Spawn),
    ("/codewire.v1.FileService/Remove", SandboxCapability::Spawn),
];

/// Returns the capability required for a sandbox token to call `path`, or
/// `None` when no sandbox token may call it.
pub fn sandbox_method_capability(path: &str) -> Option<SandboxCapability> {
    SANDBOX_METHOD_CAPABILITIES
        .iter()
        .find_map(|(method, capability)| (*method == path).then_some(*capability))
}

/// Refuses a sandbox token on any method outside the closed allowlist or
/// missing the required capability.
pub fn require_sandbox_capability(
    capabilities: SandboxCapabilities,
    path: &str,
) -> Result<(), AppError> {
    match sandbox_method_capability(path) {
        Some(required) if capabilities.allows(required) => Ok(()),
        Some(required) => Err(sandbox_permission_denied(format!(
            "this sandbox lacks the {} capability for {path}",
            required.as_str()
        ))),
        None => Err(sandbox_permission_denied(format!(
            "a sandbox cannot call {path}; in-sandbox authentication is limited to self-read and explicitly permitted Mesh peer or descendant spawn operations"
        ))),
    }
}

/// Standard `403 sandbox_permission_denied` refusal returned when a sandbox
/// token attempts a disallowed RPC or targets a non-self resource.
pub fn sandbox_permission_denied(detail: impl Into<String>) -> AppError {
    AppError::Coded {
        status: http::StatusCode::FORBIDDEN,
        code: "sandbox_permission_denied",
        detail: detail.into().into(),
    }
}

/// Caller authenticated on a product Connect endpoint that explicitly opts into
/// sandbox principals.
#[derive(Clone, Copy, Debug)]
pub enum AuthenticatedCaller<'a> {
    User(&'a AuthUser),
    Sandbox(&'a SandboxPrincipal),
}

/// Extracts the [`SandboxPrincipal`] attached by [`super::ConnectAuthLayer`],
/// if the request authenticated with a `cwsb_` sandbox API token.
pub fn sandbox_principal(ctx: &connectrpc::RequestContext) -> Option<&SandboxPrincipal> {
    ctx.extensions().get::<SandboxPrincipal>()
}

/// Extracts either the authenticated [`AuthUser`] or the authenticated
/// [`SandboxPrincipal`] on an RPC that explicitly supports sandbox callers.
pub fn auth_caller(
    ctx: &connectrpc::RequestContext,
) -> Result<AuthenticatedCaller<'_>, connectrpc::ConnectError> {
    if let Some(user) = ctx.extensions().get::<AuthUser>() {
        return Ok(AuthenticatedCaller::User(user));
    }
    if let Some(sandbox) = ctx.extensions().get::<SandboxPrincipal>() {
        return Ok(AuthenticatedCaller::Sandbox(sandbox));
    }
    Err(connectrpc::ConnectError::unauthenticated(
        "request has no authenticated caller",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_permits_only_phase1_self_read_methods() {
        let caps = SandboxCapabilities::self_read();
        assert!(
            require_sandbox_capability(caps, "/codewire.v1.EnvironmentService/GetEnvironment")
                .is_ok()
        );
        assert!(
            require_sandbox_capability(
                caps,
                "/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus"
            )
            .is_ok()
        );
        assert!(require_sandbox_capability(caps, "/codewire.v1.PortService/ListPorts").is_ok());
        for allowed_self_session in [
            "/codewire.v1.EnvironmentSessionService/LaunchSession",
            "/codewire.v1.EnvironmentSessionService/ListSessions",
            "/codewire.v1.EnvironmentSessionService/GetSession",
            "/codewire.v1.EnvironmentSessionService/StopSession",
            "/codewire.v1.EnvironmentSessionService/RestartSession",
            "/codewire.v1.EnvironmentSessionService/SendSessionInput",
            "/codewire.v1.EnvironmentSessionService/ReadSessionOutput",
            "/codewire.v1.EnvironmentAgentService/GetEnvironmentAgentInfo",
            "/codewire.v1.EnvironmentAgentService/ListEnvironmentAgents",
            "/codewire.v1.EnvironmentAgentService/ReadEnvironmentAgent",
            "/codewire.v1.EnvironmentAgentService/MutateEnvironmentAgent",
            "/codewire.v1.EnvironmentAgentService/ObserveEnvironmentAgent",
        ] {
            assert!(
                require_sandbox_capability(caps, allowed_self_session).is_ok(),
                "self-VM session/agent method must be allowed for SelfRead: {allowed_self_session}"
            );
        }

        for denied in [
            "/codewire.v1.EnvironmentSessionService/AttachSession",
            "/codewire.v1.EnvironmentService/ListEnvironments",
            "/codewire.v1.EnvironmentService/CreateEnvironment",
            "/codewire.v1.EnvironmentService/DeleteEnvironment",
            "/codewire.v1.ApiKeyService/CreateApiKey",
            "/codewire.v1.OrganizationService/ListOrganizations",
            "/codewire.v1.PortService/CreatePort",
            "/codewire.v1.SecretService/ListSecrets",
            "/codewire.admin.v1.AdminService/GetOverview",
            "/codewire.v1.MeshPeerService/GetMeshNetworkPolicy",
            "/codewire.v1.MeshPeerService/UpdateMeshNetworkPolicy",
            "/codewire.v1.MeshPeerService/ListMeshPeers",
            "/codewire.v1.MeshPeerService/SendMeshMessage",
            "/codewire.v1.MeshPeerService/GetMeshMessage",
            "/codewire.v1.MeshPeerService/ExecMeshPeerCommand",
            "/codewire.v1.MeshPeerService/LaunchMeshPeerSession",
        ] {
            let err = require_sandbox_capability(caps, denied)
                .expect_err("non-self-read method must be refused for sandbox tokens");
            assert!(
                matches!(
                    err,
                    AppError::Coded {
                        status: http::StatusCode::FORBIDDEN,
                        code: "sandbox_permission_denied",
                        ..
                    }
                ),
                "unexpected error for {denied}: {err:?}"
            );
        }
    }

    #[test]
    fn mesh_capabilities_gate_mesh_peer_methods_precisely() {
        let self_only = SandboxCapabilities::self_read();
        assert!(
            require_sandbox_capability(self_only, "/codewire.v1.MeshPeerService/ListSelfSessions")
                .is_ok()
        );
        assert!(
            require_sandbox_capability(self_only, "/codewire.v1.MeshPeerService/ReadSelfInbox")
                .is_ok()
        );
        assert!(
            require_sandbox_capability(self_only, "/codewire.v1.MeshPeerService/WaitMeshEvents")
                .is_ok()
        );
        assert!(
            require_sandbox_capability(self_only, "/codewire.v1.MeshPeerService/AckSelfInbox")
                .is_ok()
        );
        for method in [
            "/codewire.v1.ArtifactService/BeginArtifactUpload",
            "/codewire.v1.ArtifactService/UploadArtifactChunk",
            "/codewire.v1.ArtifactService/CompleteArtifactUpload",
            "/codewire.v1.ArtifactService/AbortArtifactUpload",
        ] {
            assert!(
                require_sandbox_capability(self_only, method).is_ok(),
                "expected {method} to be allowed for SelfRead"
            );
        }
        for denied in [
            "/codewire.v1.ArtifactService/GetArtifactVersion",
            "/codewire.v1.ArtifactService/DownloadArtifactVersion",
            "/codewire.v1.ArtifactService/ListArtifacts",
            "/codewire.v1.ArtifactService/UpdateArtifactVisibility",
            "/codewire.v1.ArtifactService/SendArtifactToSandbox",
        ] {
            assert!(
                require_sandbox_capability(self_only, denied).is_err(),
                "expected {denied} to be refused for SandboxPrincipal"
            );
        }

        let managed = SandboxCapabilities::for_mesh_network_policy(true, Some("managed"));
        assert!(
            require_sandbox_capability(managed, "/codewire.v1.MeshPeerService/ListMeshPeers")
                .is_ok()
        );
        assert!(
            require_sandbox_capability(managed, "/codewire.v1.MeshPeerService/SendMeshMessage")
                .is_ok()
        );
        assert!(
            require_sandbox_capability(managed, "/codewire.v1.MeshPeerService/GetMeshMessage")
                .is_ok()
        );
        assert!(
            require_sandbox_capability(managed, "/codewire.v1.MeshPeerService/ExecMeshPeerCommand")
                .is_err()
        );
        assert!(
            require_sandbox_capability(
                managed,
                "/codewire.v1.MeshPeerService/LaunchMeshPeerSession"
            )
            .is_err()
        );
        assert!(
            require_sandbox_capability(
                managed,
                "/codewire.v1.MeshPeerService/UpdateMeshNetworkPolicy"
            )
            .is_err()
        );

        let commands = SandboxCapabilities::for_mesh_network_policy(true, Some("commands"));
        assert!(
            require_sandbox_capability(
                commands,
                "/codewire.v1.MeshPeerService/ExecMeshPeerCommand"
            )
            .is_ok()
        );
        assert!(
            require_sandbox_capability(
                commands,
                "/codewire.v1.MeshPeerService/LaunchMeshPeerSession"
            )
            .is_ok()
        );
        assert!(
            require_sandbox_capability(
                commands,
                "/codewire.v1.MeshPeerService/GetMeshNetworkPolicy"
            )
            .is_err()
        );
        for local_bridge_only in [
            "/codewire.v1.MeshPeerService/HeartbeatLocalMeshPeer",
            "/codewire.v1.MeshPeerService/PollLocalMeshPeerTask",
            "/codewire.v1.MeshPeerService/CompleteLocalMeshPeerTask",
        ] {
            assert!(
                require_sandbox_capability(commands, local_bridge_only).is_err(),
                "expected {local_bridge_only} to be refused for sandbox tokens"
            );
        }
    }

    #[test]
    fn spawn_capability_gates_descendant_methods_precisely() {
        let spawn = SandboxCapabilities::self_read().with_spawn(true);
        assert!(spawn.allows(SandboxCapability::Spawn));
        assert_eq!(spawn.names(), vec!["self-read", "sandbox:spawn"]);

        for allowed in [
            "/codewire.v1.EnvironmentService/CreateEnvironment",
            "/codewire.v1.EnvironmentService/CreateAndExec",
            "/codewire.v1.EnvironmentService/ListEnvironments",
            "/codewire.v1.EnvironmentService/GetEnvironment",
            "/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus",
            "/codewire.v1.EnvironmentService/StopEnvironment",
            "/codewire.v1.EnvironmentService/DeleteEnvironment",
            "/codewire.v1.ExecService/Exec",
            "/codewire.v1.ExecService/StreamExec",
            "/codewire.v1.ExecService/Run",
            "/codewire.v1.FileService/ListFiles",
            "/codewire.v1.FileService/StatFile",
            "/codewire.v1.FileService/DownloadFile",
            "/codewire.v1.FileService/UploadFile",
            "/codewire.v1.FileService/WriteFiles",
            "/codewire.v1.FileService/Mkdir",
            "/codewire.v1.FileService/Remove",
        ] {
            assert!(
                require_sandbox_capability(spawn, allowed).is_ok(),
                "expected {allowed} to be allowed for Spawn capability"
            );
        }

        for denied in [
            "/codewire.v1.ApiKeyService/CreateApiKey",
            "/codewire.v1.SecretService/ListSecrets",
            "/codewire.v1.OrganizationService/ListOrganizations",
            "/codewire.admin.v1.AdminService/GetOverview",
            "/codewire.v1.MeshPeerService/SendMeshMessage",
            "/codewire.v1.MeshPeerService/ExecMeshPeerCommand",
        ] {
            assert!(
                require_sandbox_capability(spawn, denied).is_err(),
                "expected {denied} to be refused for Spawn capability"
            );
        }
    }
}
