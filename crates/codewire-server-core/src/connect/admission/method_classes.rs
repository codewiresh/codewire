//! What an API key needs to call each method (`docs/dev/AUTH-POLICY.md`,
//! "API key permissions and expiry"). One table classifies every method a
//! product mount serves: a permission, every key, or never a key. The
//! Connect auth layer refuses a key a method missing from it, and
//! `scripts/checks/repo_policy/key_method_classes.py` fails when a method in
//! `proto/codewire/v1`, `proto/codewire/console/v1` or
//! `proto/codewire/testing/v1` is missing from it or the table names one that
//! no longer exists.
//!
//! `codewire.admin.v1` is absent on purpose: its mounts refuse every key
//! before this table is read, and a key that reached one would be refused
//! here as missing.

use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use crate::auth::ApiKeyPermission;

/// Whether a third-party OAuth client (an `OidcAccessToken` whose `client_id`
/// is not in [`crate::auth::NATIVE_CLIENTS`]) may call a Connect method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThirdPartyOAuthClass {
    /// Allowed within the consented sandbox/workspace management scope.
    Allowed,
    /// Reserved for first-party sign-ins (`SessionCookie` or a native client
    /// in `NATIVE_CLIENTS`). Rejected fail-closed for third-party OAuth tokens.
    FirstPartyOnly,
}

/// What a key needs to call one method.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodClass {
    /// A key holding this permission may call it.
    Needs(ApiKeyPermission),
    /// Every key may call it: reads, and using the environments the key's
    /// creator can reach.
    EveryKey,
    /// No key may call it: making keys, account services, credentials and
    /// anything outside the key's one organization.
    NeverKey,
}

use ApiKeyPermission as P;
use MethodClass::{EveryKey, Needs, NeverKey};

#[rustfmt::skip]
const METHOD_CLASSES: &[(&str, MethodClass)] = &[
    ("/codewire.v1.AccessProfileService/ListAccessProfiles", NeverKey),
    ("/codewire.v1.AccessProfileService/GetAccessProfile", NeverKey),
    ("/codewire.v1.AccessProfileService/CreateAccessProfile", NeverKey),
    ("/codewire.v1.AccessProfileService/UpdateAccessProfile", NeverKey),
    ("/codewire.v1.AccessProfileService/RenameAccessProfile", NeverKey),
    ("/codewire.v1.AccessProfileService/DeleteAccessProfile", NeverKey),
    ("/codewire.v1.AccessProfileService/SetDefaultAccessProfile", NeverKey),
    ("/codewire.v1.AccessProfileService/ListAccessProfileRevisions", NeverKey),
    ("/codewire.v1.AccessProfileService/GetEnvironmentAccessProfile", NeverKey),

    ("/codewire.v1.ApiKeyService/ListApiKeys", EveryKey),
    ("/codewire.v1.ApiKeyService/CreateApiKey", NeverKey),
    // Re-enabling or deleting a key is not a permission a key can hold.
    ("/codewire.v1.ApiKeyService/UpdateApiKey", NeverKey),
    ("/codewire.v1.ApiKeyService/DeleteApiKey", NeverKey),

    // Codewire Artifacts (#8074): reads are EveryKey (scoped by org gate and
    // visibility), uploads and Sandbox handoff require WriteEnvironments, and
    // visibility changes and deletion require an interactive sign-in.
    ("/codewire.v1.ArtifactService/BeginArtifactUpload", Needs(P::WriteEnvironments)),
    ("/codewire.v1.ArtifactService/UploadArtifactChunk", Needs(P::WriteEnvironments)),
    ("/codewire.v1.ArtifactService/CompleteArtifactUpload", Needs(P::WriteEnvironments)),
    ("/codewire.v1.ArtifactService/AbortArtifactUpload", Needs(P::WriteEnvironments)),
    ("/codewire.v1.ArtifactService/GetArtifactVersion", EveryKey),
    ("/codewire.v1.ArtifactService/DownloadArtifactVersion", EveryKey),
    ("/codewire.v1.ArtifactService/ListArtifacts", EveryKey),
    ("/codewire.v1.ArtifactService/UpdateArtifactVisibility", NeverKey),
    ("/codewire.v1.ArtifactService/DeleteArtifact", NeverKey),
    ("/codewire.v1.ArtifactService/SendArtifactToSandbox", Needs(P::WriteEnvironments)),

    ("/codewire.v1.AuditService/ListAuditEvents", EveryKey),

    ("/codewire.v1.AutomationService/ListAutomations", EveryKey),
    ("/codewire.v1.AutomationService/GetAutomation", EveryKey),
    ("/codewire.v1.AutomationService/ListAutomationRuns", EveryKey),
    ("/codewire.v1.AutomationService/GetAutomationRun", EveryKey),
    // An automation executes under its owner's identity and may bind personal
    // credential profiles, which an API key may never do.
    ("/codewire.v1.AutomationService/CreateAutomation", NeverKey),
    ("/codewire.v1.AutomationService/UpdateAutomation", NeverKey),
    ("/codewire.v1.AutomationService/DeleteAutomation", NeverKey),
    ("/codewire.v1.AutomationService/RunAutomation", NeverKey),

    ("/codewire.v1.AssistantChannelService/GetEnvironmentInboundChannels", NeverKey),
    ("/codewire.v1.AssistantChannelService/SetEnvironmentInboundChannels", NeverKey),
    ("/codewire.v1.AssistantChannelService/StartSendbluePairing", NeverKey),
    ("/codewire.v1.AssistantChannelService/CheckSendbluePairing", NeverKey),
    ("/codewire.v1.AssistantChannelService/CompleteSendbluePairing", NeverKey),

    ("/codewire.v1.CredentialDelegationService/DelegateCredentials", NeverKey),
    ("/codewire.v1.CredentialDelegationService/FrontDoorDelegation", NeverKey),
    ("/codewire.v1.CredentialDelegationService/EnvironmentCredentialPlaceholders", NeverKey),
    ("/codewire.v1.CredentialDelegationService/EnvironmentBoundSecrets", NeverKey),

    ("/codewire.v1.CredentialService/ListCredentials", NeverKey),
    ("/codewire.v1.CredentialService/GetCredential", NeverKey),
    ("/codewire.v1.GithubRepositoryService/ListGithubRepositories", NeverKey),
    ("/codewire.v1.GithubRepositoryService/ListGithubPendingPermissions", NeverKey),
    ("/codewire.v1.GithubRepositoryService/ReadGithubRepositoryProjectYaml", NeverKey),
    ("/codewire.v1.CredentialMutationService/EnrollCodex", NeverKey),
    ("/codewire.v1.CredentialMutationService/EnrollGithub", NeverKey),
    ("/codewire.v1.CredentialMutationService/CompleteGithubAppAuthorization", NeverKey),
    ("/codewire.v1.CredentialMutationService/AddApiKeyCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/AddBedrockCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/AddBedrockOidcCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/AddClaudeSubscriptionTokenCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/StartClaudeSignIn", NeverKey),
    ("/codewire.v1.CredentialMutationService/CompleteClaudeSignIn", NeverKey),
    ("/codewire.v1.CredentialMutationService/StartAntigravitySignIn", NeverKey),
    ("/codewire.v1.CredentialMutationService/CompleteAntigravitySignIn", NeverKey),
    ("/codewire.v1.CredentialMutationService/StartGmailSignIn", NeverKey),
    ("/codewire.v1.CredentialMutationService/CompleteGmailSignIn", NeverKey),
    ("/codewire.v1.CredentialMutationService/StartSlackSignIn", NeverKey),
    ("/codewire.v1.CredentialMutationService/CompleteSlackSignIn", NeverKey),
    ("/codewire.v1.CredentialMutationService/StartNotionSignIn", NeverKey),
    ("/codewire.v1.CredentialMutationService/CompleteNotionSignIn", NeverKey),
    ("/codewire.v1.CredentialMutationService/AddMessagingCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/VerifySendblueContact", NeverKey),
    ("/codewire.v1.CredentialMutationService/AddRegistryCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/AddBoundCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/UpdateBoundCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/RenameCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/RotateApiKeyCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/GenerateSshCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/AddSshCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/RevokeCredential", NeverKey),
    ("/codewire.v1.CredentialMutationService/DeleteCredential", NeverKey),

    ("/codewire.v1.EnvironmentAgentService/GetEnvironmentAgentInfo", EveryKey),
    ("/codewire.v1.EnvironmentAgentService/MutateEnvironmentAgent", EveryKey),
    ("/codewire.v1.EnvironmentAgentService/ObserveEnvironmentAgent", EveryKey),
    ("/codewire.v1.EnvironmentAgentService/ListEnvironmentAgents", EveryKey),
    ("/codewire.v1.EnvironmentAgentService/ReadEnvironmentAgent", EveryKey),

    ("/codewire.v1.EnvironmentCwRuntimeService/GetEnvironmentCwRuntime", EveryKey),
    ("/codewire.v1.EnvironmentCwRuntimeService/UpdateEnvironmentCwRuntime", EveryKey),
    ("/codewire.v1.EnvironmentCwRuntimeService/RollbackEnvironmentCwRuntime", EveryKey),
    ("/codewire.v1.EnvironmentCwRuntimeService/ObserveEnvironmentCwRuntime", EveryKey),

    ("/codewire.v1.EnvironmentDesktopService/StartDesktop", EveryKey),
    ("/codewire.v1.EnvironmentDesktopService/GetDesktop", EveryKey),
    ("/codewire.v1.EnvironmentDesktopService/StopDesktop", EveryKey),

    ("/codewire.v1.EnvironmentBrowserService/StartBrowser", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentBrowserService/GetBrowser", EveryKey),
    ("/codewire.v1.EnvironmentBrowserService/MintBrowserConnectUrl", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentBrowserService/StopBrowser", Needs(P::WriteEnvironments)),

    ("/codewire.v1.BrowserSessionService/CreateBrowserSession", Needs(P::WriteEnvironments)),
    // GetBrowserSession itself is EveryKey for read-only callers; its handler
    // enforces WriteEnvironments whenever `include_connect_url == true`.
    ("/codewire.v1.BrowserSessionService/GetBrowserSession", EveryKey),
    ("/codewire.v1.BrowserSessionService/ListBrowserSessions", EveryKey),
    ("/codewire.v1.BrowserSessionService/DestroyBrowserSession", Needs(P::DeleteEnvironments)),
    ("/codewire.v1.BrowserSessionService/GetBrowserSessionConnectUrl", Needs(P::WriteEnvironments)),

    ("/codewire.v1.EnvironmentService/ListEnvironments", EveryKey),
    ("/codewire.v1.EnvironmentService/CreateEnvironment", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/CreateAndExec", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/ForkEnvironment", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/GetEnvironment", EveryKey),
    ("/codewire.v1.EnvironmentService/GetEnvironmentProjectSpec", EveryKey),
    ("/codewire.v1.EnvironmentService/PlanEnvironmentResize", EveryKey),
    ("/codewire.v1.EnvironmentService/ResizeEnvironment", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/GetEnvironmentResizeOperation", EveryKey),
    ("/codewire.v1.EnvironmentService/DeleteEnvironment", Needs(P::DeleteEnvironments)),
    ("/codewire.v1.EnvironmentService/StopEnvironment", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/StartEnvironment", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/SuspendEnvironment", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/HibernateEnvironment", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/ResumeEnvironment", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/UpdateEnvironmentSources", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/UpdateEnvironmentLabels", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/ProtectEnvironment", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/UnprotectEnvironment", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/CancelEnvironmentDeletion", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/ExtendEnvironmentTtl", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/SetEnvironmentIdleStop", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/SetEnvironmentIdleSuspend", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/SetEnvironmentIdleHibernate", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/SetEnvironmentStartupScript", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/SetEnvironmentVisibility", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/SetEnvironmentDesktopWallpaper", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/GetEnvironmentTrustReport", EveryKey),
    ("/codewire.v1.EnvironmentService/GetEnvironmentHostKey", EveryKey),
    ("/codewire.v1.EnvironmentService/GetEnvironmentDaemonStatus", EveryKey),
    ("/codewire.v1.EnvironmentService/StreamEnvironmentDaemonLogs", EveryKey),
    ("/codewire.v1.EnvironmentService/RepairEnvironmentDaemon", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/RetryEnvironmentSetup", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/ListEnvironmentAccess", EveryKey),
    ("/codewire.v1.EnvironmentService/GrantEnvironmentAccess", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/RevokeEnvironmentAccess", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentService/WatchEnvironmentCreate", EveryKey),
    ("/codewire.v1.EnvironmentService/StreamLogs", EveryKey),
    ("/codewire.v1.EnvironmentService/StreamEnvironmentMetrics", EveryKey),

    ("/codewire.v1.EnvironmentImportService/GetImportStatus", EveryKey),
    ("/codewire.v1.EnvironmentImportService/UploadImportPart", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentImportService/CompleteImport", Needs(P::WriteEnvironments)),
    ("/codewire.v1.EnvironmentImportService/AbortImport", Needs(P::WriteEnvironments)),

    ("/codewire.v1.EnvironmentSessionService/LaunchSession", EveryKey),
    ("/codewire.v1.EnvironmentSessionService/ListSessions", EveryKey),
    ("/codewire.v1.EnvironmentSessionService/GetSession", EveryKey),
    ("/codewire.v1.EnvironmentSessionService/StopSession", EveryKey),
    ("/codewire.v1.EnvironmentSessionService/RestartSession", EveryKey),
    ("/codewire.v1.EnvironmentSessionService/SendSessionInput", EveryKey),
    ("/codewire.v1.EnvironmentSessionService/ReadSessionOutput", EveryKey),
    ("/codewire.v1.EnvironmentSessionService/AttachSession", EveryKey),

    ("/codewire.v1.ExecService/Exec", EveryKey),
    ("/codewire.v1.ExecService/StreamExec", EveryKey),
    ("/codewire.v1.ExecService/Run", EveryKey),

    // Anyone may send feedback, signed in or not.
    ("/codewire.v1.FeedbackService/SubmitFeedback", EveryKey),

    ("/codewire.v1.FileService/ListFiles", EveryKey),
    ("/codewire.v1.FileService/StatFile", EveryKey),
    ("/codewire.v1.FileService/DownloadFile", EveryKey),
    ("/codewire.v1.FileService/UploadFile", EveryKey),
    ("/codewire.v1.FileService/UploadFilePart", EveryKey),
    ("/codewire.v1.FileService/WriteFiles", EveryKey),
    ("/codewire.v1.FileService/Mkdir", EveryKey),
    ("/codewire.v1.FileService/Remove", EveryKey),
    ("/codewire.v1.FileService/CopyFile", EveryKey),

    // A host proves itself with its own key inside the stream; these are
    // never mounted behind a user credential.
    ("/codewire.v1.HostAgentService/AttachHost", NeverKey),
    ("/codewire.v1.HostAgentService/OpenHostTunnel", NeverKey),

    ("/codewire.v1.HostService/EnrollHost", Needs(P::ManageHosts)),
    ("/codewire.v1.HostService/ListHosts", EveryKey),
    ("/codewire.v1.HostService/GetHost", EveryKey),
    ("/codewire.v1.HostService/UpdateHostProvide", Needs(P::ManageHosts)),
    ("/codewire.v1.HostService/GrantHost", Needs(P::ManageHosts)),
    ("/codewire.v1.HostService/RevokeHostGrant", Needs(P::ManageHosts)),
    ("/codewire.v1.HostService/RevokeHost", Needs(P::ManageHosts)),
    ("/codewire.v1.HostService/LeaveHost", Needs(P::ManageHosts)),

    ("/codewire.v1.MeshGroupService/ListMeshGroups", EveryKey),
    ("/codewire.v1.MeshGroupService/CreateMeshGroup", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshGroupService/GetMeshGroup", EveryKey),
    ("/codewire.v1.MeshGroupService/DeleteMeshGroup", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshGroupService/SetMeshGroupPolicy", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshGroupService/AddMeshGroupMember", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshGroupService/RemoveMeshGroupMember", Needs(P::ManageMesh)),

    ("/codewire.v1.MeshInviteService/ListMeshInvites", EveryKey),
    ("/codewire.v1.MeshInviteService/CreateMeshInvite", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshInviteService/DeleteMeshInvite", Needs(P::ManageMesh)),

    // The values are a network's data, not its shape, so reading them is
    // not one of the reads every key may make.
    ("/codewire.v1.MeshKeyValueService/ListMeshKeyValues", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshKeyValueService/GetMeshKeyValue", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshKeyValueService/SetMeshKeyValue", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshKeyValueService/DeleteMeshKeyValue", Needs(P::ManageMesh)),

    ("/codewire.v1.MeshNetworkService/ListMeshNetworks", EveryKey),
    ("/codewire.v1.MeshNetworkService/CreateMeshNetwork", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshNetworkService/DeleteMeshNetwork", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshNetworkService/JoinMeshNetwork", Needs(P::ManageMesh)),

    ("/codewire.v1.MeshNodeService/ListMeshNodes", EveryKey),
    ("/codewire.v1.MeshNodeService/RevokeMeshNode", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshNodeService/CreateMeshNodeEnrollment", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshNodeService/RedeemMeshNodeEnrollment", Needs(P::ManageMesh)),

    ("/codewire.v1.MeshPeerService/ListMeshPeers", EveryKey),
    ("/codewire.v1.MeshPeerService/SendMeshMessage", EveryKey),
    ("/codewire.v1.MeshPeerService/GetMeshMessage", EveryKey),
    ("/codewire.v1.MeshPeerService/ListSelfSessions", EveryKey),
    ("/codewire.v1.MeshPeerService/ReadSelfInbox", EveryKey),
    ("/codewire.v1.MeshPeerService/WaitMeshEvents", EveryKey),
    ("/codewire.v1.MeshPeerService/AckSelfInbox", EveryKey),
    ("/codewire.v1.MeshPeerService/ExecMeshPeerCommand", EveryKey),
    ("/codewire.v1.MeshPeerService/LaunchMeshPeerSession", EveryKey),
    ("/codewire.v1.MeshPeerService/GetMeshNetworkPolicy", EveryKey),
    ("/codewire.v1.MeshPeerService/UpdateMeshNetworkPolicy", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshPeerService/ListMeshNetworkSummaries", EveryKey),
    ("/codewire.v1.MeshPeerService/HeartbeatLocalMeshPeer", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshPeerService/PollLocalMeshPeerTask", Needs(P::ManageMesh)),
    ("/codewire.v1.MeshPeerService/CompleteLocalMeshPeerTask", Needs(P::ManageMesh)),

    ("/codewire.v1.NetworkPolicyService/CreateNetworkPolicy", Needs(P::WriteNetworkPolicies)),
    ("/codewire.v1.NetworkPolicyService/ListNetworkPolicies", EveryKey),
    ("/codewire.v1.NetworkPolicyService/GetNetworkPolicy", EveryKey),
    ("/codewire.v1.NetworkPolicyService/UpdateNetworkPolicy", Needs(P::WriteNetworkPolicies)),
    ("/codewire.v1.NetworkPolicyService/DeleteNetworkPolicy", Needs(P::DeleteNetworkPolicies)),
    // Choosing an environment's policy changes what it may reach.
    ("/codewire.v1.NetworkPolicyService/UpdateEnvironmentNetworkPolicy", Needs(P::WriteNetworkPolicies)),

    ("/codewire.v1.OperationService/GetOperation", EveryKey),
    ("/codewire.v1.OperationService/ListOperations", EveryKey),
    ("/codewire.v1.OperationService/ResumeOperation", Needs(P::WriteEnvironments)),
    ("/codewire.v1.OperationService/CancelOperation", Needs(P::WriteEnvironments)),

    // A key lists only its own organization.
    ("/codewire.v1.OrganizationService/ListOrganizations", EveryKey),
    ("/codewire.v1.OrganizationService/CreateOrganization", NeverKey),
    ("/codewire.v1.OrganizationService/GetOrganization", EveryKey),
    ("/codewire.v1.OrganizationService/DeleteOrganization", NeverKey),
    ("/codewire.v1.OrganizationService/ListMembers", EveryKey),
    ("/codewire.v1.OrganizationService/UpdateMemberRole", Needs(P::ManageMembers)),
    ("/codewire.v1.OrganizationService/RemoveMember", Needs(P::ManageMembers)),
    ("/codewire.v1.OrganizationService/GetMemberAssignments", EveryKey),
    ("/codewire.v1.OrganizationService/UpdateMemberAssignments", Needs(P::ManageMembers)),
    ("/codewire.v1.OrganizationService/ListInvitations", EveryKey),
    ("/codewire.v1.OrganizationService/CreateInvitation", Needs(P::ManageMembers)),
    ("/codewire.v1.OrganizationService/RevokeInvitation", Needs(P::ManageMembers)),
    ("/codewire.v1.OrganizationService/ListMyInvitations", NeverKey),
    ("/codewire.v1.OrganizationService/AcceptInvitation", NeverKey),
    ("/codewire.v1.OrganizationService/GetInvitationByToken", NeverKey),
    ("/codewire.v1.OrganizationService/GetNestedKvmAccessStatus", EveryKey),
    ("/codewire.v1.OrganizationService/RequestNestedKvmAccess", NeverKey),

    // Organization OpenTelemetry export stores encrypted custom headers and
    // controls outbound telemetry destinations (#7761).
    ("/codewire.v1.OrgOtelService/GetOrgOtelConfig", Needs(P::ManageSecrets)),
    ("/codewire.v1.OrgOtelService/UpdateOrgOtelConfig", Needs(P::ManageSecrets)),
    ("/codewire.v1.OrgOtelService/DeleteOrgOtelConfig", Needs(P::ManageSecrets)),
    ("/codewire.v1.OrgOtelService/TestOrgOtelConnection", Needs(P::ManageSecrets)),

    ("/codewire.v1.PortService/ListPorts", EveryKey),
    ("/codewire.v1.PortService/CreatePort", EveryKey),
    ("/codewire.v1.PortService/DeletePort", EveryKey),

    ("/codewire.v1.PresetService/ListPresets", EveryKey),
    ("/codewire.v1.PresetService/CreatePreset", Needs(P::WritePresets)),
    ("/codewire.v1.PresetService/GetPreset", EveryKey),
    ("/codewire.v1.PresetService/UpdatePreset", Needs(P::WritePresets)),
    ("/codewire.v1.PresetService/DeletePreset", Needs(P::DeletePresets)),

    ("/codewire.v1.SecretService/ListSecrets", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/SetSecret", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/DeleteSecret", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/RenameSecret", Needs(P::ManageSecrets)),
    // A person's own secrets belong to their account, not the organization.
    ("/codewire.v1.SecretService/ListUserSecrets", NeverKey),
    ("/codewire.v1.SecretService/SetUserSecret", NeverKey),
    ("/codewire.v1.SecretService/DeleteUserSecret", NeverKey),
    ("/codewire.v1.SecretService/RenameUserSecret", NeverKey),
    ("/codewire.v1.SecretService/ListSecretProjects", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/CreateSecretProject", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/DeleteSecretProject", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/ListProjectSecrets", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/SetProjectSecret", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/DeleteProjectSecret", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/RenameProjectSecret", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/ListSecretProjectEnvironments", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/CreateSecretProjectEnvironment", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/RenameSecretProjectEnvironment", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/DeleteSecretProjectEnvironment", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/ListProjectEnvironmentSecrets", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/SetProjectEnvironmentSecret", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/DeleteProjectEnvironmentSecret", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/RenameProjectEnvironmentSecret", Needs(P::ManageSecrets)),
    ("/codewire.v1.SecretService/PreviewWorkloadSecretResolution", Needs(P::ManageSecrets)),

    // A Sandbox's identity groups and the organization's audiences decide what
    // its workload tokens can reach outside Codewire, so changing them, or
    // stopping and resuming minting, is managing credentials.
    ("/codewire.v1.SandboxIdentityService/GetEnvironmentIdentityGroups", EveryKey),
    ("/codewire.v1.SandboxIdentityService/SetEnvironmentIdentityGroups", Needs(P::ManageSecrets)),
    ("/codewire.v1.SandboxIdentityService/GrantEnvironmentIdentityGroup", Needs(P::ManageSecrets)),
    ("/codewire.v1.SandboxIdentityService/RevokeEnvironmentIdentityGroup", Needs(P::ManageSecrets)),
    ("/codewire.v1.SandboxIdentityService/ListIdentityAuditLogs", EveryKey),
    ("/codewire.v1.SandboxIdentityService/RegisterIdentityAudience", Needs(P::ManageSecrets)),
    ("/codewire.v1.SandboxIdentityService/ListIdentityAudiences", EveryKey),
    ("/codewire.v1.SandboxIdentityService/RemoveIdentityAudience", Needs(P::ManageSecrets)),
    ("/codewire.v1.SandboxIdentityService/StopIdentityMinting", Needs(P::ManageSecrets)),
    ("/codewire.v1.SandboxIdentityService/ResumeIdentityMinting", Needs(P::ManageSecrets)),
    // Local identity tokens are minted only for a person's own sign-in.
    ("/codewire.v1.SandboxIdentityService/MintLocalIdentityToken", NeverKey),

    // Organization build cache OIDC rules and enablement control which external
    // CI issuers can read/write scoped caches (#5935).
    ("/codewire.v1.CacheService/GetCacheConfig", EveryKey),
    ("/codewire.v1.CacheService/UpdateCacheConfig", Needs(P::ManageSecrets)),
    ("/codewire.v1.CacheService/CreateCacheOidcRule", Needs(P::ManageSecrets)),
    ("/codewire.v1.CacheService/ListCacheOidcRules", EveryKey),
    ("/codewire.v1.CacheService/DeleteCacheOidcRule", Needs(P::ManageSecrets)),
    ("/codewire.v1.CacheService/PurgeCacheScope", Needs(P::ManageSecrets)),

    ("/codewire.v1.CheckpointService/CreateCheckpoint", Needs(P::WriteSnapshots)),
    ("/codewire.v1.CheckpointService/ListCheckpoints", EveryKey),
    ("/codewire.v1.CheckpointService/GetCheckpoint", EveryKey),
    ("/codewire.v1.CheckpointService/RestoreCheckpoint", Needs(P::WriteEnvironments)),
    ("/codewire.v1.CheckpointService/GetCheckpointRestoreOperation", EveryKey),
    ("/codewire.v1.CheckpointService/DeleteCheckpoint", Needs(P::DeleteSnapshots)),

    ("/codewire.v1.SnapshotService/CreateSnapshot", Needs(P::WriteSnapshots)),
    ("/codewire.v1.SnapshotService/ListSnapshots", EveryKey),
    ("/codewire.v1.SnapshotService/GetSnapshot", EveryKey),
    ("/codewire.v1.SnapshotService/RenameSnapshot", Needs(P::WriteSnapshots)),
    ("/codewire.v1.SnapshotService/DeleteSnapshot", Needs(P::DeleteSnapshots)),

    // Organization Tailscale/Headscale connections register OIDC audiences on
    // the org issuer; per-Sandbox attach/disconnect changes a Sandbox's egress.
    ("/codewire.v1.TailscaleConnectionService/CreateTailscaleConnection", Needs(P::ManageSecrets)),
    ("/codewire.v1.TailscaleConnectionService/ListTailscaleConnections", EveryKey),
    ("/codewire.v1.TailscaleConnectionService/DeleteTailscaleConnection", Needs(P::ManageSecrets)),
    ("/codewire.v1.TailscaleConnectionService/UpdateEnvironmentTailscale", Needs(P::WriteNetworkPolicies)),
    ("/codewire.v1.MeshRexService/GetMeshRexConfig", EveryKey),
    ("/codewire.v1.MeshRexService/ListMeshRexConfigs", EveryKey),
    ("/codewire.v1.MeshRexService/UpdateMeshRexConfig", Needs(P::WriteNetworkPolicies)),

    // Independent persistent volumes: reads are EveryKey (org-scoped),
    // creation/forking requires WriteEnvironments, and deletion requires
    // DeleteEnvironments.
    ("/codewire.v1.VolumeService/CreateVolume", Needs(P::WriteEnvironments)),
    ("/codewire.v1.VolumeService/GetVolume", EveryKey),
    ("/codewire.v1.VolumeService/ListVolumes", EveryKey),
    ("/codewire.v1.VolumeService/DeleteVolume", Needs(P::DeleteEnvironments)),

    ("/codewire.console.v1.AccountService/GetGitIdentity", NeverKey),
    ("/codewire.console.v1.AccountService/UpdateGitIdentity", NeverKey),
    ("/codewire.console.v1.AccountService/GetAccountDeletionPlan", NeverKey),
    ("/codewire.console.v1.AccountService/DeleteAccount", NeverKey),

    ("/codewire.console.v1.BillingService/ListOrgPlans", EveryKey),
    ("/codewire.console.v1.BillingService/ListResourcePlans", EveryKey),
    ("/codewire.console.v1.BillingService/GetSignupCredit", EveryKey),
    ("/codewire.console.v1.BillingService/GetPublicRates", EveryKey),
    ("/codewire.console.v1.BillingService/GetBillingOverview", EveryKey),
    ("/codewire.console.v1.BillingService/ListInvoices", EveryKey),
    ("/codewire.console.v1.BillingService/ListBillingEvents", EveryKey),
    ("/codewire.console.v1.BillingService/GetEnvironmentUsage", EveryKey),
    ("/codewire.console.v1.BillingService/CreateCheckoutSession", NeverKey),
    ("/codewire.console.v1.BillingService/ReconcilePlanCheckoutSession", NeverKey),
    ("/codewire.console.v1.BillingService/ActivatePaygPlan", NeverKey),
    ("/codewire.console.v1.BillingService/ActivatePendingPlan", NeverKey),
    ("/codewire.console.v1.BillingService/ReservePlan", NeverKey),
    ("/codewire.console.v1.BillingService/SwitchOrganizationPlan", NeverKey),
    ("/codewire.console.v1.BillingService/CreatePortalSession", NeverKey),
    ("/codewire.console.v1.BillingService/CreateSetupSession", NeverKey),
    ("/codewire.console.v1.BillingService/UpdateAutoTopUp", NeverKey),
    ("/codewire.console.v1.BillingService/AddCredit", NeverKey),
    ("/codewire.console.v1.BillingService/ListPaymentMethods", EveryKey),
    ("/codewire.console.v1.BillingService/BeginCardSetup", NeverKey),
    ("/codewire.console.v1.BillingService/FinishCardSetup", NeverKey),
    ("/codewire.console.v1.BillingService/SetDefaultPaymentMethod", NeverKey),
    ("/codewire.console.v1.BillingService/RemovePaymentMethod", NeverKey),

    ("/codewire.console.v1.EnvironmentSetupService/GetEnvironmentCreateOptions", EveryKey),
    // Terminal tickets are for browser sessions only.
    ("/codewire.console.v1.EnvironmentSetupService/IssueTerminalTicket", NeverKey),
    // Change notices carry only identifiers; each fetch they lead to is
    // checked on its own.
    ("/codewire.console.v1.LiveService/Watch", EveryKey),

    ("/codewire.testing.v1.PingService/PublicPing", EveryKey),
    ("/codewire.testing.v1.PingService/Ping", EveryKey),
    ("/codewire.testing.v1.PingService/AdminPing", NeverKey),
    ("/codewire.testing.v1.PingService/StreamPing", EveryKey),
];

static BY_PATH: LazyLock<HashMap<&'static str, MethodClass>> =
    LazyLock::new(|| METHOD_CLASSES.iter().copied().collect());

/// `EveryKey` methods that expose sensitive account, security, audit, API-key,
/// invitation, or billing information and are therefore reserved for
/// first-party sign-ins (never third-party OAuth clients).
const FIRST_PARTY_ONLY_EVERY_KEY_METHODS: &[&str] = &[
    "/codewire.v1.ApiKeyService/ListApiKeys",
    "/codewire.v1.AuditService/ListAuditEvents",
    "/codewire.v1.MeshInviteService/ListMeshInvites",
    "/codewire.v1.OrganizationService/ListInvitations",
    "/codewire.v1.SandboxIdentityService/GetEnvironmentIdentityGroups",
    "/codewire.v1.SandboxIdentityService/ListIdentityAuditLogs",
    "/codewire.v1.SandboxIdentityService/ListIdentityAudiences",
    "/codewire.console.v1.BillingService/GetBillingOverview",
    "/codewire.console.v1.BillingService/ListInvoices",
    "/codewire.console.v1.BillingService/ListBillingEvents",
    "/codewire.console.v1.BillingService/ListPaymentMethods",
];

static FIRST_PARTY_ONLY_EVERY_KEY: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| FIRST_PARTY_ONLY_EVERY_KEY_METHODS.iter().copied().collect());

/// What a key needs to call the method at `path` (`/{package}.{Service}/{Method}`),
/// or `None` for a method the table lacks, which no key may call.
pub fn method_class(path: &str) -> Option<MethodClass> {
    BY_PATH.get(path).copied()
}

/// Whether a third-party OAuth client may call the method at `path`.
///
/// Fails closed: any method absent from [`METHOD_CLASSES`] (including all
/// `codewire.admin.v1.*` methods), every [`MethodClass::NeverKey`] method,
/// every organization-security/secret/member/host/mesh/network-policy mutation,
/// and every sensitive read in [`FIRST_PARTY_ONLY_EVERY_KEY_METHODS`] requires
/// a first-party sign-in.
pub fn third_party_oauth_class(path: &str) -> ThirdPartyOAuthClass {
    match method_class(path) {
        None | Some(NeverKey) => ThirdPartyOAuthClass::FirstPartyOnly,
        Some(Needs(
            P::ManageMembers
            | P::ManageSecrets
            | P::ManageHosts
            | P::ManageMesh
            | P::WriteNetworkPolicies
            | P::DeleteNetworkPolicies,
        )) => ThirdPartyOAuthClass::FirstPartyOnly,
        Some(EveryKey) if FIRST_PARTY_ONLY_EVERY_KEY.contains(path) => {
            ThirdPartyOAuthClass::FirstPartyOnly
        }
        Some(EveryKey)
        | Some(Needs(
            P::WriteEnvironments
            | P::DeleteEnvironments
            | P::WriteSnapshots
            | P::DeleteSnapshots
            | P::WritePresets
            | P::DeletePresets,
        )) => ThirdPartyOAuthClass::Allowed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_path_is_listed_once() {
        assert_eq!(BY_PATH.len(), METHOD_CLASSES.len());
        for (path, _) in METHOD_CLASSES {
            let mut parts = path.splitn(3, '/');
            assert_eq!(parts.next(), Some(""), "{path}");
            let service = parts.next().unwrap_or_default();
            let method = parts.next().unwrap_or_default();
            assert!(
                service.starts_with("codewire.") && !method.is_empty(),
                "{path}"
            );
            assert!(!method.contains('/'), "{path}");
        }
    }

    #[test]
    fn making_keys_and_account_services_are_never_a_key() {
        for path in [
            "/codewire.v1.ApiKeyService/CreateApiKey",
            "/codewire.v1.AccessProfileService/ListAccessProfiles",
            "/codewire.v1.CredentialService/ListCredentials",
            "/codewire.v1.CredentialDelegationService/DelegateCredentials",
            "/codewire.console.v1.AccountService/DeleteAccount",
        ] {
            assert_eq!(method_class(path), Some(NeverKey), "{path}");
        }
        assert_eq!(
            method_class("/codewire.v1.ApiKeyService/NoSuchMethod"),
            None
        );
        assert_eq!(
            method_class("/codewire.admin.v1.AdminService/GetStats"),
            None
        );
    }

    #[test]
    fn third_party_oauth_classification_is_exhaustive_and_fail_closed() {
        // Every method listed in FIRST_PARTY_ONLY_EVERY_KEY_METHODS must exist
        // in METHOD_CLASSES with class EveryKey so no stale entries accumulate.
        for path in FIRST_PARTY_ONLY_EVERY_KEY_METHODS {
            assert_eq!(
                method_class(path),
                Some(EveryKey),
                "stale or non-EveryKey entry in FIRST_PARTY_ONLY_EVERY_KEY_METHODS: {path}"
            );
            assert_eq!(
                third_party_oauth_class(path),
                ThirdPartyOAuthClass::FirstPartyOnly,
                "{path}"
            );
        }

        // Invariant across EVERY Connect method in the table:
        // - NeverKey is ALWAYS FirstPartyOnly.
        // - Security/admin permissions (ManageMembers, ManageSecrets,
        //   ManageHosts, ManageMesh, WriteNetworkPolicies, DeleteNetworkPolicies)
        //   are ALWAYS FirstPartyOnly.
        for &(path, class) in METHOD_CLASSES {
            let oauth_class = third_party_oauth_class(path);
            match class {
                NeverKey => assert_eq!(
                    oauth_class,
                    ThirdPartyOAuthClass::FirstPartyOnly,
                    "NeverKey method {path} must be FirstPartyOnly"
                ),
                Needs(
                    P::ManageMembers
                    | P::ManageSecrets
                    | P::ManageHosts
                    | P::ManageMesh
                    | P::WriteNetworkPolicies
                    | P::DeleteNetworkPolicies,
                ) => assert_eq!(
                    oauth_class,
                    ThirdPartyOAuthClass::FirstPartyOnly,
                    "privileged method {path} must be FirstPartyOnly"
                ),
                EveryKey
                | Needs(
                    P::WriteEnvironments
                    | P::DeleteEnvironments
                    | P::WriteSnapshots
                    | P::DeleteSnapshots
                    | P::WritePresets
                    | P::DeletePresets,
                ) => {}
            }
        }

        // Unclassified and admin methods fail closed.
        for path in [
            "/codewire.v1.ApiKeyService/NoSuchMethod",
            "/codewire.admin.v1.AdminService/GetStats",
            "/codewire.admin.v1.AdminService/SuspendAccount",
            "/codewire.admin.v1.BillingCatalogAdminService/UpdatePlan",
        ] {
            assert_eq!(
                third_party_oauth_class(path),
                ThirdPartyOAuthClass::FirstPartyOnly,
                "{path} must fail closed"
            );
        }

        // High-risk privilege-escalation, persistence, account, secret,
        // billing, org-admin, host, mesh-admin, and audit endpoints are all
        // blocked for third-party OAuth clients.
        for path in [
            "/codewire.v1.ApiKeyService/ListApiKeys",
            "/codewire.v1.ApiKeyService/CreateApiKey",
            "/codewire.v1.ApiKeyService/UpdateApiKey",
            "/codewire.v1.ApiKeyService/DeleteApiKey",
            "/codewire.console.v1.AccountService/GetGitIdentity",
            "/codewire.console.v1.AccountService/UpdateGitIdentity",
            "/codewire.console.v1.AccountService/GetAccountDeletionPlan",
            "/codewire.console.v1.AccountService/DeleteAccount",
            "/codewire.v1.AccessProfileService/ListAccessProfiles",
            "/codewire.v1.AccessProfileService/CreateAccessProfile",
            "/codewire.v1.CredentialService/ListCredentials",
            "/codewire.v1.CredentialMutationService/EnrollGithub",
            "/codewire.v1.CredentialMutationService/AddSshCredential",
            "/codewire.v1.CredentialDelegationService/DelegateCredentials",
            "/codewire.v1.CredentialDelegationService/FrontDoorDelegation",
            "/codewire.v1.GithubRepositoryService/ListGithubRepositories",
            "/codewire.v1.AuditService/ListAuditEvents",
            "/codewire.v1.SecretService/ListUserSecrets",
            "/codewire.v1.SecretService/SetUserSecret",
            "/codewire.v1.SecretService/DeleteUserSecret",
            "/codewire.v1.SecretService/ListSecrets",
            "/codewire.v1.SecretService/SetSecret",
            "/codewire.v1.OrganizationService/CreateOrganization",
            "/codewire.v1.OrganizationService/DeleteOrganization",
            "/codewire.v1.OrganizationService/CreateInvitation",
            "/codewire.v1.OrganizationService/ListInvitations",
            "/codewire.v1.OrganizationService/UpdateMemberRole",
            "/codewire.v1.OrganizationService/RemoveMember",
            "/codewire.v1.OrganizationService/AcceptInvitation",
            "/codewire.v1.OrganizationService/ListMyInvitations",
            "/codewire.v1.AutomationService/CreateAutomation",
            "/codewire.v1.AutomationService/RunAutomation",
            "/codewire.v1.AssistantChannelService/SetEnvironmentInboundChannels",
            "/codewire.v1.OrgOtelService/UpdateOrgOtelConfig",
            "/codewire.v1.SandboxIdentityService/MintLocalIdentityToken",
            "/codewire.v1.SandboxIdentityService/RegisterIdentityAudience",
            "/codewire.v1.SandboxIdentityService/ListIdentityAuditLogs",
            "/codewire.v1.CacheService/CreateCacheOidcRule",
            "/codewire.v1.TailscaleConnectionService/CreateTailscaleConnection",
            "/codewire.v1.HostService/EnrollHost",
            "/codewire.v1.HostService/GrantHost",
            "/codewire.v1.MeshInviteService/ListMeshInvites",
            "/codewire.v1.MeshInviteService/CreateMeshInvite",
            "/codewire.v1.MeshNodeService/CreateMeshNodeEnrollment",
            "/codewire.v1.MeshKeyValueService/SetMeshKeyValue",
            "/codewire.v1.NetworkPolicyService/CreateNetworkPolicy",
            "/codewire.v1.ArtifactService/UpdateArtifactVisibility",
            "/codewire.v1.ArtifactService/DeleteArtifact",
            "/codewire.console.v1.BillingService/CreateCheckoutSession",
            "/codewire.console.v1.BillingService/AddCredit",
            "/codewire.console.v1.BillingService/GetBillingOverview",
            "/codewire.console.v1.BillingService/ListInvoices",
            "/codewire.console.v1.BillingService/ListPaymentMethods",
            "/codewire.console.v1.EnvironmentSetupService/IssueTerminalTicket",
            "/codewire.testing.v1.PingService/AdminPing",
        ] {
            assert_eq!(
                third_party_oauth_class(path),
                ThirdPartyOAuthClass::FirstPartyOnly,
                "{path} must be FirstPartyOnly"
            );
        }

        // Consented sandbox and workspace management methods stay allowed.
        for path in [
            "/codewire.v1.OrganizationService/ListOrganizations",
            "/codewire.v1.EnvironmentService/ListEnvironments",
            "/codewire.v1.EnvironmentService/CreateEnvironment",
            "/codewire.v1.EnvironmentService/GetEnvironment",
            "/codewire.v1.EnvironmentService/StartEnvironment",
            "/codewire.v1.EnvironmentService/StopEnvironment",
            "/codewire.v1.EnvironmentService/DeleteEnvironment",
            "/codewire.v1.EnvironmentService/StreamLogs",
            "/codewire.v1.ExecService/Exec",
            "/codewire.v1.EnvironmentSessionService/LaunchSession",
            "/codewire.v1.EnvironmentSessionService/ListSessions",
            "/codewire.v1.FileService/WriteFiles",
            "/codewire.v1.FileService/ListFiles",
            "/codewire.v1.FileService/DownloadFile",
            "/codewire.v1.PortService/ListPorts",
            "/codewire.v1.PortService/CreatePort",
            "/codewire.v1.SnapshotService/CreateSnapshot",
            "/codewire.v1.SnapshotService/ListSnapshots",
            "/codewire.v1.CheckpointService/CreateCheckpoint",
            "/codewire.v1.VolumeService/CreateVolume",
            "/codewire.v1.PresetService/ListPresets",
            "/codewire.testing.v1.PingService/Ping",
        ] {
            assert_eq!(
                third_party_oauth_class(path),
                ThirdPartyOAuthClass::Allowed,
                "{path} should remain Allowed for third-party OAuth"
            );
        }
    }
}
