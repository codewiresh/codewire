//! The CLI's and native apps' layer over the Codewire Rust SDK (`codewire`,
//! codewire#3511): sign-in (OAuth device flow, PKCE, credential stores,
//! refresh), billing, setup following, credential delegation, the tailnet and
//! the hosted shell.
//!
//! It re-exports the SDK, so `codewire_client::X` names the SDK's `X` wherever
//! this crate doesn't define its own. [`CodewireClient`] wraps the SDK client,
//! dereferences to it, and adds the console and app-only calls.

mod auth;
pub mod cache;
mod coordinator;
pub mod create_options;
mod credential_delegation;
pub mod environment_setup;
#[cfg(feature = "tailnet-session")]
pub mod hosted_shell;
#[cfg(target_os = "linux")]
pub mod member_tailnet;
pub mod session_wire;
mod startup_script;
mod stdio_heard;
mod tailnet;
#[cfg(feature = "tailnet-session")]
pub mod tailnet_session;

#[cfg(test)]
mod sandbox_run_tests;

use std::ops::Deref;
use std::sync::Arc;

pub use codewire::*;

use codewire_proto::codewire::console::v1::BillingServiceClient;
use codewire_proto::codewire::v1::{
    ArtifactServiceClient, EnvironmentImportServiceClient, MeshPeerServiceClient,
    OperationServiceClient,
};

#[cfg(feature = "desktop-keyring")]
pub use auth::KeyringCredentialStore;
pub use auth::{
    AuthClient, AuthClientError, AuthResponse, AuthSession, AuthUser, CODEWIRE_CLI_OAUTH_CLIENT_ID,
    CODEWIRE_CLI_OAUTH_SCOPES, CODEWIRE_DESKTOP_OAUTH_CLIENT_ID,
    CODEWIRE_DESKTOP_OAUTH_REDIRECT_URI, CODEWIRE_DESKTOP_OAUTH_SCOPES, CredentialStore,
    FileCredentialStore, OAuthClient, OAuthCredentials, OAuthDeviceAuthorization, OAuthDiscovery,
    OAuthPkceAuthorization, OAuthTokenResponse, OAuthUserInfo, RefreshingTokenProvider,
    USER_TOKEN_MAX_DAYS, UserToken, UserTokenLifetime, UserTokenLifetimeError,
};
#[cfg(feature = "desktop-pkce-loopback")]
pub use auth::{DesktopOAuthCancellation, DesktopOAuthLogin};
pub use codewire_proto::codewire::console::v1::{
    BillingLimitUsage, BillingLimits, GetBillingOverviewRequest, GetBillingOverviewResponse,
    UsageSummary,
};
pub use codewire_proto::codewire::v1::{
    AbortArtifactUploadRequest, AbortArtifactUploadResponse, AbortImportRequest,
    AbortImportResponse, AckSelfInboxRequest, AckSelfInboxResponse, BeginArtifactUploadRequest,
    BeginArtifactUploadResponse, CacheOidcRule, CacheOrgConfig, CacheUsageSummary,
    CancelOperationRequest, CancelOperationResponse, CompleteArtifactUploadRequest,
    CompleteArtifactUploadResponse, CompleteImportRequest, CompleteImportResponse,
    CompleteLocalMeshPeerTaskRequest, CompleteLocalMeshPeerTaskResponse,
    CreateCacheOidcRuleRequest, CreateCacheOidcRuleResponse, DeleteCacheOidcRuleRequest,
    DeleteCacheOidcRuleResponse, DownloadArtifactVersionRequest, DownloadArtifactVersionResponse,
    EnvironmentBoundSecretsRequest, EnvironmentBoundSecretsResponse,
    EnvironmentCredentialPlaceholder, EnvironmentCredentialPlaceholdersRequest,
    EnvironmentCredentialPlaceholdersResponse, EnvironmentImportSpec, EnvironmentImportState,
    EnvironmentImportStatus, ExecMeshPeerCommandRequest, ExecMeshPeerCommandResponse,
    GetCacheConfigRequest, GetCacheConfigResponse, GetImportStatusRequest, GetImportStatusResponse,
    GetMeshMessageRequest, GetMeshMessageResponse, GetMeshNetworkPolicyRequest,
    GetMeshNetworkPolicyResponse, GetOperationRequest, GetOperationResponse,
    HeartbeatLocalMeshPeerRequest, HeartbeatLocalMeshPeerResponse, LaunchMeshPeerSessionRequest,
    LaunchMeshPeerSessionResponse, ListArtifactsRequest, ListArtifactsResponse,
    ListCacheOidcRulesRequest, ListCacheOidcRulesResponse, ListMeshPeersRequest,
    ListMeshPeersResponse, ListOperationsRequest, ListOperationsResponse, ListSelfSessionsRequest,
    ListSelfSessionsResponse, LocalBootBinding, LocalBootBoundSecret, LocalBootBoundSecrets,
    LocalMeshDeliverMailboxResult, LocalMeshDeliverMailboxTask, LocalMeshDeliverManagedResult,
    LocalMeshDeliverManagedTask, LocalMeshDeliverReplyResult, LocalMeshDeliverReplyTask,
    LocalMeshExecCommandTask, LocalMeshLaunchSessionTask, LocalMeshPeerTask,
    LocalMeshReadMailboxResult, LocalMeshReadMailboxTask, LocalMeshReadManagedRecordResult,
    LocalMeshReadManagedRecordTask, LocalMeshSendTerminalResult, LocalMeshSendTerminalTask,
    MeshInboxEntry, MeshMessageState, MeshNetworkAccess, MeshPeer, MeshPeerMessage,
    MeshPeerPlacement, MeshPeerSession, MeshReportStatus, Operation, OperationDiskState,
    OperationState, PollLocalMeshPeerTaskRequest, PollLocalMeshPeerTaskResponse,
    PurgeCacheScopeRequest, PurgeCacheScopeResponse, ReadSelfInboxRequest, ReadSelfInboxResponse,
    ResumeOperationRequest, ResumeOperationResponse, SendMeshMessageRequest,
    SendMeshMessageResponse, UpdateArtifactVisibilityRequest, UpdateArtifactVisibilityResponse,
    UpdateCacheConfigRequest, UpdateCacheConfigResponse, UpdateMeshNetworkPolicyRequest,
    UpdateMeshNetworkPolicyResponse, UploadArtifactChunkRequest, UploadArtifactChunkResponse,
    UploadImportPartRequest, UploadImportPartResponse, WaitMeshEventsRequest,
    WaitMeshEventsResponse, WithheldCredential, complete_local_mesh_peer_task_request,
    local_mesh_peer_task,
};
pub use coordinator::{
    COORDINATOR_SETUP_TIMEOUT, CoordinatorPeerSession, Error as CoordinatorError,
    Handlers as CoordinatorHandlers, MeshCoordinateIdentity, MeshCoordinatorPeerSession,
    PrimaryCoordinateIdentity,
};
pub use credential_delegation::{
    AdmittedCredentialDelegation, CredentialDelegationStream, FRONT_DOOR_EPOCH_BYTES,
    FRONT_DOOR_EPOCH_HEADER, FrontDoorDelegationStream, FrontDoorEpoch,
};
pub use stdio_heard::stdio_silent_for;
pub use tailnet::{
    EnvironmentTailnetDiagnostic, ExpectedTransport, NativeClientFacade, SshTransportMode,
    StunServer, TailnetConnection, TailnetDerpMapDiagnostic, TailnetDiagnosticOptions,
    TailnetDiagnosticStage, TailnetPathDiagnostic, TailnetPeerDiagnostic, derp_target_for_host,
    derp_target_from_map, diagnose_environment_tailnet, parse_duration, pipe_shell_stdio,
    resolve_stun_servers, stun_servers_from_map,
};

/// The one Rust client core consumed by the CLI and native bindings: the
/// SDK's client plus the console and app-only calls.
#[derive(Clone)]
pub struct CodewireClient {
    sdk: codewire::CodewireClient,
    billing: BillingServiceClient<ReqwestConnectTransport>,
}

impl Deref for CodewireClient {
    type Target = codewire::CodewireClient;

    fn deref(&self) -> &Self::Target {
        &self.sdk
    }
}

impl CodewireClient {
    pub fn new(
        config: ClientConfig,
        token_provider: impl TokenProvider + 'static,
    ) -> Result<Self, ClientError> {
        Self::from_sdk(codewire::CodewireClient::new(config, token_provider)?)
    }

    /// Construct with a caller-supplied HTTP client for tests and custom TLS
    /// policy.
    pub fn with_http(
        config: ClientConfig,
        token_provider: impl TokenProvider + 'static,
        http: reqwest::Client,
    ) -> Result<Self, ClientError> {
        Self::from_sdk(codewire::CodewireClient::with_http(
            config,
            token_provider,
            http,
        )?)
    }

    /// Construct from a shared token provider. Native consumers use this for
    /// the single refresh-capable OAuth provider across every generated
    /// Connect facade.
    pub fn with_token_provider(
        config: ClientConfig,
        token_provider: Arc<dyn TokenProvider>,
    ) -> Result<Self, ClientError> {
        Self::from_sdk(codewire::CodewireClient::with_token_provider(
            config,
            token_provider,
        )?)
    }

    /// Construct with a shared provider and caller-supplied HTTP client for
    /// tests and custom TLS policy.
    pub fn with_http_token_provider(
        config: ClientConfig,
        token_provider: Arc<dyn TokenProvider>,
        http: reqwest::Client,
    ) -> Result<Self, ClientError> {
        Self::from_sdk(codewire::CodewireClient::with_http_token_provider(
            config,
            token_provider,
            http,
        )?)
    }

    fn from_sdk(sdk: codewire::CodewireClient) -> Result<Self, ClientError> {
        let billing = BillingServiceClient::new(sdk.transport(), sdk.config().connect_config()?);
        Ok(Self { sdk, billing })
    }

    fn mesh_peer_client(
        &self,
    ) -> Result<MeshPeerServiceClient<ReqwestConnectTransport>, ClientError> {
        Ok(MeshPeerServiceClient::new(
            self.sdk.transport(),
            self.sdk.config().connect_config()?,
        ))
    }

    pub fn artifacts_client(
        &self,
    ) -> Result<ArtifactServiceClient<ReqwestConnectTransport>, ClientError> {
        Ok(ArtifactServiceClient::new(
            self.sdk.transport(),
            self.sdk.config().connect_config()?,
        ))
    }

    fn environment_import_client(
        &self,
    ) -> Result<EnvironmentImportServiceClient<ReqwestConnectTransport>, ClientError> {
        Ok(EnvironmentImportServiceClient::new(
            self.sdk.transport(),
            self.sdk.config().connect_config()?,
        ))
    }

    fn operation_client(
        &self,
    ) -> Result<OperationServiceClient<ReqwestConnectTransport>, ClientError> {
        Ok(OperationServiceClient::new(
            self.sdk.transport(),
            self.sdk.config().connect_config()?,
        ))
    }

    pub async fn get_operation(
        &self,
        request: GetOperationRequest,
    ) -> Result<GetOperationResponse, ClientError> {
        self.operation_client()?
            .get_operation_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_operations(
        &self,
        request: ListOperationsRequest,
    ) -> Result<ListOperationsResponse, ClientError> {
        self.operation_client()?
            .list_operations_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn resume_operation(
        &self,
        request: ResumeOperationRequest,
    ) -> Result<ResumeOperationResponse, ClientError> {
        self.operation_client()?
            .resume_operation_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn cancel_operation(
        &self,
        request: CancelOperationRequest,
    ) -> Result<CancelOperationResponse, ClientError> {
        self.operation_client()?
            .cancel_operation_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn get_import_status(
        &self,
        request: GetImportStatusRequest,
    ) -> Result<GetImportStatusResponse, ClientError> {
        self.environment_import_client()?
            .get_import_status_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn upload_import_part(
        &self,
        request: UploadImportPartRequest,
    ) -> Result<UploadImportPartResponse, ClientError> {
        self.environment_import_client()?
            .upload_import_part_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn complete_import(
        &self,
        request: CompleteImportRequest,
    ) -> Result<CompleteImportResponse, ClientError> {
        self.environment_import_client()?
            .complete_import_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn abort_import(
        &self,
        request: AbortImportRequest,
    ) -> Result<AbortImportResponse, ClientError> {
        self.environment_import_client()?
            .abort_import_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub fn auth(&self) -> AuthClient {
        AuthClient::authenticated(
            self.config().clone(),
            Arc::clone(self.token_provider()),
            self.http().clone(),
        )
    }

    /// Entry point for creating, finding, and listing high-level [`Sandbox`]
    /// handles bound to `org_id`.
    pub fn sandboxes(&self, org_id: impl Into<String>) -> Result<Sandboxes, ClientError> {
        self.sdk.sandboxes(org_id)
    }

    pub async fn get_billing_overview(
        &self,
        request: GetBillingOverviewRequest,
    ) -> Result<GetBillingOverviewResponse, ClientError> {
        self.billing
            .get_billing_overview_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn get_mesh_network_policy(
        &self,
        request: GetMeshNetworkPolicyRequest,
    ) -> Result<GetMeshNetworkPolicyResponse, ClientError> {
        self.mesh_peer_client()?
            .get_mesh_network_policy_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn update_mesh_network_policy(
        &self,
        request: UpdateMeshNetworkPolicyRequest,
    ) -> Result<UpdateMeshNetworkPolicyResponse, ClientError> {
        self.mesh_peer_client()?
            .update_mesh_network_policy_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_mesh_peers(
        &self,
        request: ListMeshPeersRequest,
    ) -> Result<ListMeshPeersResponse, ClientError> {
        self.mesh_peer_client()?
            .list_mesh_peers_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn send_mesh_message(
        &self,
        request: SendMeshMessageRequest,
    ) -> Result<SendMeshMessageResponse, ClientError> {
        self.mesh_peer_client()?
            .send_mesh_message_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn get_mesh_message(
        &self,
        request: GetMeshMessageRequest,
    ) -> Result<GetMeshMessageResponse, ClientError> {
        self.mesh_peer_client()?
            .get_mesh_message_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_self_sessions(
        &self,
        request: ListSelfSessionsRequest,
    ) -> Result<ListSelfSessionsResponse, ClientError> {
        self.mesh_peer_client()?
            .list_self_sessions_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn read_self_inbox(
        &self,
        request: ReadSelfInboxRequest,
    ) -> Result<ReadSelfInboxResponse, ClientError> {
        self.mesh_peer_client()?
            .read_self_inbox_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn wait_mesh_events(
        &self,
        request: WaitMeshEventsRequest,
    ) -> Result<WaitMeshEventsResponse, ClientError> {
        self.mesh_peer_client()?
            .wait_mesh_events_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn ack_self_inbox(
        &self,
        request: AckSelfInboxRequest,
    ) -> Result<AckSelfInboxResponse, ClientError> {
        self.mesh_peer_client()?
            .ack_self_inbox_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn exec_mesh_peer_command(
        &self,
        request: ExecMeshPeerCommandRequest,
    ) -> Result<ExecMeshPeerCommandResponse, ClientError> {
        self.mesh_peer_client()?
            .exec_mesh_peer_command_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn launch_mesh_peer_session(
        &self,
        request: LaunchMeshPeerSessionRequest,
    ) -> Result<LaunchMeshPeerSessionResponse, ClientError> {
        self.mesh_peer_client()?
            .launch_mesh_peer_session_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn heartbeat_local_mesh_peer(
        &self,
        request: HeartbeatLocalMeshPeerRequest,
    ) -> Result<HeartbeatLocalMeshPeerResponse, ClientError> {
        self.mesh_peer_client()?
            .heartbeat_local_mesh_peer_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn poll_local_mesh_peer_task(
        &self,
        request: PollLocalMeshPeerTaskRequest,
    ) -> Result<PollLocalMeshPeerTaskResponse, ClientError> {
        self.mesh_peer_client()?
            .poll_local_mesh_peer_task_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn complete_local_mesh_peer_task(
        &self,
        request: CompleteLocalMeshPeerTaskRequest,
    ) -> Result<CompleteLocalMeshPeerTaskResponse, ClientError> {
        self.mesh_peer_client()?
            .complete_local_mesh_peer_task_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn begin_artifact_upload(
        &self,
        request: BeginArtifactUploadRequest,
    ) -> Result<BeginArtifactUploadResponse, ClientError> {
        self.artifacts_client()?
            .begin_artifact_upload_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn upload_artifact_chunk(
        &self,
        request: UploadArtifactChunkRequest,
    ) -> Result<UploadArtifactChunkResponse, ClientError> {
        self.artifacts_client()?
            .upload_artifact_chunk_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn complete_artifact_upload(
        &self,
        request: CompleteArtifactUploadRequest,
    ) -> Result<CompleteArtifactUploadResponse, ClientError> {
        self.artifacts_client()?
            .complete_artifact_upload_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn abort_artifact_upload(
        &self,
        request: AbortArtifactUploadRequest,
    ) -> Result<AbortArtifactUploadResponse, ClientError> {
        self.artifacts_client()?
            .abort_artifact_upload_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn list_artifacts(
        &self,
        request: ListArtifactsRequest,
    ) -> Result<ListArtifactsResponse, ClientError> {
        self.artifacts_client()?
            .list_artifacts_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }

    pub async fn download_artifact_version(
        &self,
        request: DownloadArtifactVersionRequest,
    ) -> Result<
        connectrpc::client::ServerStream<
            <ReqwestConnectTransport as connectrpc::client::ClientTransport>::ResponseBody,
            codewire_proto::codewire::v1::DownloadArtifactVersionResponseView<'static>,
        >,
        ClientError,
    > {
        self.artifacts_client()?
            .download_artifact_version_with_options(request, self.auth_options().await?)
            .await
            .map_err(ClientError::from)
    }

    pub async fn update_artifact_visibility(
        &self,
        request: UpdateArtifactVisibilityRequest,
    ) -> Result<UpdateArtifactVisibilityResponse, ClientError> {
        self.artifacts_client()?
            .update_artifact_visibility_with_options(request, self.auth_options().await?)
            .await
            .map(|response| response.into_owned())
            .map_err(ClientError::from)
    }
}

#[cfg(test)]
mod tests {
    use buffa::Message as _;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    const GET_BILLING_OVERVIEW_PATH: &str =
        "/codewire.console.v1.BillingService/GetBillingOverview";

    async fn test_client(server: &MockServer) -> CodewireClient {
        let config = ClientConfig::new(server.uri())
            .expect("server URL")
            .with_user_agent("codewire-client-test/1")
            .expect("user-agent");
        CodewireClient::with_http(
            config,
            StaticTokenProvider::new("test-token").expect("token"),
            reqwest::Client::new(),
        )
        .expect("client")
    }

    #[tokio::test]
    async fn generated_billing_service_uses_the_provider() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(GET_BILLING_OVERVIEW_PATH))
            .and(header("authorization", "Bearer test-token"))
            .and(header("user-agent", "codewire-client-test/1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        GetBillingOverviewResponse {
                            plan: "team".into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(&server).await;
        assert_eq!(
            client
                .get_billing_overview(GetBillingOverviewRequest {
                    org_id: "org_123".into(),
                    ..Default::default()
                })
                .await
                .expect("get billing overview")
                .plan,
            "team"
        );
    }

    #[tokio::test]
    async fn codewire_client_reexports_sandbox_and_typed_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/GetEnvironment"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        GetEnvironmentResponse {
                            environment: Environment {
                                id: "sb_reexport".into(),
                                org_id: "org_123".into(),
                                state: EnvironmentState::Running.into(),
                                ..Default::default()
                            }
                            .into(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
            )
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/codewire.v1.ExecService/Exec"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        ExecResponse {
                            exit_code: 42,
                            stdout: Vec::new(),
                            stderr: b"boom".to_vec(),
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
            )
            .mount(&server)
            .await;

        let client = test_client(&server).await;
        let sb: Sandbox = client
            .sandboxes("org_123")
            .expect("sandboxes")
            .get("sb_reexport")
            .await
            .expect("get sandbox");
        assert_eq!(sb.id(), "sb_reexport");

        let err: SandboxError = sb
            .commands()
            .run(["exit-bad", ""], CommandRunOptions::new().check(true))
            .await
            .expect_err("non-zero checked exit");
        assert!(err.is_command_exit());
        let exit: &CommandExitError = err.as_command_exit().expect("command exit details");
        assert_eq!(exit.exit_code, 42);
        assert_eq!(exit.command, ["exit-bad", ""]);
    }

    #[tokio::test]
    async fn artifact_service_methods_attach_bearer_token() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.ArtifactService/BeginArtifactUpload"))
            .and(header("authorization", "Bearer test-token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(
                        BeginArtifactUploadResponse {
                            upload_id: "up_1".into(),
                            artifact_id: "art_1".into(),
                            version_number: 1,
                            max_chunk_bytes: 1024,
                            ..Default::default()
                        }
                        .encode_to_vec(),
                    ),
            )
            .expect(1)
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/codewire.v1.ArtifactService/ListArtifacts"))
            .and(header("authorization", "Bearer test-token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(ListArtifactsResponse::default().encode_to_vec()),
            )
            .expect(1)
            .mount(&server)
            .await;

        let client = test_client(&server).await;
        let begin = client
            .begin_artifact_upload(BeginArtifactUploadRequest {
                org_id: "org_123".into(),
                filename: "demo.mp4".into(),
                expected_size_bytes: 12,
                ..Default::default()
            })
            .await
            .expect("begin artifact upload");
        assert_eq!(begin.artifact_id, "art_1");

        let list = client
            .list_artifacts(ListArtifactsRequest {
                org_id: "org_123".into(),
                ..Default::default()
            })
            .await
            .expect("list artifacts");
        assert!(list.artifacts.is_empty());
    }
}
