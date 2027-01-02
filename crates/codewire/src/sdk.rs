//! The SDK's front door: [`Codewire`], configured from the environment like
//! the Go, Python and TypeScript SDKs, and [`EnvironmentHandle`], one
//! environment's calls with its organization and ID already filled in.
//!
//! Every call takes and returns the generated `codewire.v1` messages; this
//! module only fills the IDs a handle already knows. [`Codewire::client`]
//! reaches every other call.

use std::env;
use std::fmt;
use std::time::Duration;

use bytes::Bytes;
use connectrpc::ErrorCode;
use futures_util::{StreamExt as _, TryStreamExt as _};

mod profile;
mod settings;

pub use settings::{
    CODEWIRE_API_KEY_ENV, CODEWIRE_JWT_TOKEN_ENV, CODEWIRE_ORG_ID_ENV,
    CODEWIRE_ORGANIZATION_ID_ENV, CodewireOptions, CredentialKind,
};

use crate::browser::{
    CreateBrowserSessionRequest, CreateBrowserSessionResponse, DestroyBrowserSessionRequest,
    DestroyBrowserSessionResponse, EnvironmentBrowser, GetBrowserRequest,
    GetBrowserSessionConnectUrlRequest, GetBrowserSessionConnectUrlResponse,
    GetBrowserSessionRequest, GetBrowserSessionResponse, ListBrowserSessionsRequest,
    ListBrowserSessionsResponse, MintBrowserConnectUrlRequest, MintBrowserConnectUrlResponse,
    StartBrowserRequest, StartBrowserResponse, StopBrowserRequest,
};
use crate::desktop::{
    EnvironmentDesktop, GetDesktopRequest, StartDesktopRequest, StopDesktopRequest,
};
use crate::{
    ClientError, CodewireClient, CreateEnvironmentRequest, CreatePortRequest, CreatePortResponse,
    DeleteEnvironmentRequest, DeletePortRequest, DownloadFileRequest, Environment,
    EnvironmentState, ExecRequest, ExecResponse, FileEntry, GetEnvironmentRequest,
    ListFilesRequest, ListFilesResponse, ListPortsRequest, ListPortsResponse, MkdirRequest,
    ProjectCredentialBinding, RemoveRequest, ResumeEnvironmentRequest, StartEnvironmentRequest,
    StatFileRequest, StaticTokenProvider, StopEnvironmentRequest, SuspendEnvironmentRequest,
    UploadFileHeader, UploadFilePartHeader, UploadFilePartRequest, UploadFileRequest,
    UploadFileResponse, WriteFile, WriteFilesRequest, download_file_response,
    upload_file_part_request, upload_file_request,
};

/// How often [`EnvironmentHandle::wait_ready`] polls when the server names no
/// interval.
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// The size of each upload frame.
const UPLOAD_CHUNK: usize = 512 * 1024;
/// Maximum payload bytes sent in a single `UploadFile` or `UploadFilePart`
/// request (64 MiB), well below the 100 MiB public edge request body cap.
pub(crate) const UPLOAD_PART_BYTES: usize = 64 * 1024 * 1024;
/// The ErrorInfo reason the platform gives a missing file, as distinct from
/// a missing organization or environment.
const FILE_NOT_FOUND_REASON: &str = "FILE_NOT_FOUND";

/// A Codewire client configured with an API key or a user token and an
/// optional default organization.
#[derive(Clone)]
pub struct Codewire {
    client: CodewireClient,
    org_id: String,
    credential: Option<CredentialKind>,
}

impl fmt::Debug for Codewire {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Codewire")
            .field("api_url", &self.client.config().server_url().as_str())
            .field("org_id", &self.org_id)
            .field("credential", &self.credential)
            .finish()
    }
}

impl Codewire {
    /// Reads credentials and defaults from the process environment according to
    /// `docs/dev/AUTH-POLICY.md` ("Signing in from the environment"):
    /// `CODEWIRE_API_KEY` or `CODEWIRE_JWT_TOKEN` (API key wins when both are
    /// set), `CODEWIRE_ORGANIZATION_ID` (alias `CODEWIRE_ORG_ID`), and
    /// `CODEWIRE_API_URL` / `CODEWIRE_SERVER_URL` / `CODEWIRE_URL` (default
    /// `https://codewire.sh`).
    pub fn from_env() -> Result<Self, ClientError> {
        Self::from_options(CodewireOptions::default())
    }

    /// Builds a client from code-level [`CodewireOptions`], falling back to the
    /// process environment and default server.
    pub fn from_options(options: CodewireOptions) -> Result<Self, ClientError> {
        Self::from_options_with_env(&options, |name| env::var(name).ok())
    }

    fn from_options_with_env(
        options: &CodewireOptions,
        getenv: impl Fn(&str) -> Option<String>,
    ) -> Result<Self, ClientError> {
        let resolved = settings::resolve_settings(options, getenv)?;
        settings::report_once(&resolved.warnings);
        let client =
            CodewireClient::new(resolved.config, StaticTokenProvider::new(resolved.bearer)?)?;
        Ok(Self {
            client,
            org_id: resolved.organization_id,
            credential: Some(resolved.credential),
        })
    }

    /// Binds an existing client to an organization.
    pub fn new(client: CodewireClient, org_id: impl Into<String>) -> Result<Self, ClientError> {
        let org_id = org_id.into();
        if org_id.trim().is_empty() {
            return Err(ClientError::new(
                ErrorCode::InvalidArgument,
                format!("set {CODEWIRE_ORGANIZATION_ID_ENV} to the organization's ID"),
            ));
        }
        Ok(Self {
            client,
            org_id,
            credential: None,
        })
    }

    /// The client underneath, for every call this type doesn't wrap.
    pub fn client(&self) -> &CodewireClient {
        &self.client
    }

    /// Native Artifacts handle bound to this client and its default organization.
    pub fn artifacts(&self) -> crate::Artifacts {
        crate::Artifacts::new(self.clone())
    }

    pub fn org_id(&self) -> &str {
        &self.org_id
    }

    /// The credential kind resolved by [`Self::from_env`] or
    /// [`Self::from_options`], or `None` when built from a custom
    /// [`CodewireClient`] via [`Self::new`].
    pub fn credential_kind(&self) -> Option<CredentialKind> {
        self.credential
    }

    fn resolve_org_id(&self, field: &mut String) -> Result<(), ClientError> {
        fill(field, &self.org_id);
        if field.trim().is_empty() {
            return Err(ClientError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "an organization is required: set {CODEWIRE_ORGANIZATION_ID_ENV} \
                     or pass organization_id in CodewireOptions"
                ),
            ));
        }
        Ok(())
    }

    /// Creates an environment, in this client's organization when the
    /// request names none.
    ///
    /// When `request.project_spec.credentials.profile` is set without
    /// `expected_profile_revision`, this resolves the profile's current
    /// revision automatically after verifying that the caller is not using an
    /// API key and has set `confirm_personal_credentials = true`.
    pub async fn create_environment(
        &self,
        mut request: CreateEnvironmentRequest,
    ) -> Result<EnvironmentHandle, ClientError> {
        self.resolve_org_id(&mut request.org_id)?;
        let requested_profile = request
            .project_spec
            .as_option()
            .and_then(|spec| spec.credentials.as_option())
            .map(|credentials| credentials.profile.trim().to_owned())
            .filter(|profile| !profile.is_empty());
        if let Some(profile_ref) = requested_profile {
            if self.credential == Some(CredentialKind::ApiKey) {
                return Err(profile::refuse_api_key_profile_binding());
            }
            if !request.confirm_personal_credentials {
                return Err(profile::refuse_unconfirmed_profile_binding());
            }
            if request.expected_profile_revision.is_none() {
                let (canonical_profile, revision) = profile::resolve_profile_binding(
                    &self.client,
                    self.credential,
                    &profile_ref,
                    request.confirm_personal_credentials,
                )
                .await?;
                let spec = request.project_spec.get_or_insert_default();
                spec.credentials = Some(ProjectCredentialBinding {
                    profile: canonical_profile,
                    ..Default::default()
                })
                .into();
                request.expected_profile_revision = Some(revision);
            }
        }
        self.send_create_environment(request).await
    }

    /// Creates an environment bound to the named personal credential profile in
    /// one call: verifies that the client uses a user token (not an API key)
    /// and that `confirm_personal_credentials` is true, reads the profile's
    /// current revision, pins it on the request, and creates the environment.
    pub async fn create_environment_with_profile(
        &self,
        mut request: CreateEnvironmentRequest,
        profile_name: impl AsRef<str>,
        confirm_personal_credentials: bool,
    ) -> Result<EnvironmentHandle, ClientError> {
        self.resolve_org_id(&mut request.org_id)?;
        let already_sets_profile = request
            .project_spec
            .as_option()
            .and_then(|spec| spec.credentials.as_option())
            .is_some_and(|credentials| !credentials.profile.trim().is_empty());
        if already_sets_profile || request.expected_profile_revision.is_some() {
            return Err(ClientError::new(
                ErrorCode::InvalidArgument,
                "do not set project_spec.credentials or expected_profile_revision when passing a profile argument",
            ));
        }
        let (canonical_profile, revision) = profile::resolve_profile_binding(
            &self.client,
            self.credential,
            profile_name.as_ref(),
            confirm_personal_credentials,
        )
        .await?;
        let spec = request.project_spec.get_or_insert_default();
        spec.credentials = Some(ProjectCredentialBinding {
            profile: canonical_profile,
            ..Default::default()
        })
        .into();
        request.expected_profile_revision = Some(revision);
        request.confirm_personal_credentials = true;
        self.send_create_environment(request).await
    }

    /// Creates a dedicated ephemeral browser session in one call and returns
    /// its session metadata plus a connectable CDP WebSocket URL.
    pub async fn create_browser_session(
        &self,
        mut request: CreateBrowserSessionRequest,
    ) -> Result<CreateBrowserSessionResponse, ClientError> {
        self.resolve_org_id(&mut request.org_id)?;
        self.client.create_browser_session(request).await
    }

    /// Retrieves a browser session by ID.
    pub async fn get_browser_session(
        &self,
        mut request: GetBrowserSessionRequest,
    ) -> Result<GetBrowserSessionResponse, ClientError> {
        self.resolve_org_id(&mut request.org_id)?;
        self.client.get_browser_session(request).await
    }

    /// Lists browser sessions in the configured organization.
    pub async fn list_browser_sessions(
        &self,
        mut request: ListBrowserSessionsRequest,
    ) -> Result<ListBrowserSessionsResponse, ClientError> {
        self.resolve_org_id(&mut request.org_id)?;
        self.client.list_browser_sessions(request).await
    }

    /// Destroys a browser session and its underlying environment idempotently.
    pub async fn destroy_browser_session(
        &self,
        mut request: DestroyBrowserSessionRequest,
    ) -> Result<DestroyBrowserSessionResponse, ClientError> {
        self.resolve_org_id(&mut request.org_id)?;
        self.client.destroy_browser_session(request).await
    }

    /// Mints a fresh short-lived CDP WebSocket connect URL for a running
    /// browser session.
    pub async fn get_browser_session_connect_url(
        &self,
        mut request: GetBrowserSessionConnectUrlRequest,
    ) -> Result<GetBrowserSessionConnectUrlResponse, ClientError> {
        self.resolve_org_id(&mut request.org_id)?;
        self.client.get_browser_session_connect_url(request).await
    }

    async fn send_create_environment(
        &self,
        request: CreateEnvironmentRequest,
    ) -> Result<EnvironmentHandle, ClientError> {
        let response = self.client.create_environment(request).await?;
        let environment = response.environment.into_option().ok_or_else(|| {
            ClientError::new(
                ErrorCode::Internal,
                "the server created an environment but did not return it",
            )
        })?;
        Ok(self.handle(environment, None))
    }

    pub(crate) async fn prepare_create_request(
        &self,
        mut request: CreateEnvironmentRequest,
        profile_name: Option<String>,
        confirm_personal_credentials: bool,
    ) -> Result<CreateEnvironmentRequest, ClientError> {
        self.resolve_org_id(&mut request.org_id)?;
        if let Some(profile_name) = profile_name {
            if request
                .project_spec
                .as_option()
                .and_then(|spec| spec.credentials.as_option())
                .is_some()
                || request.expected_profile_revision.is_some()
            {
                return Err(ClientError::new(
                    ErrorCode::InvalidArgument,
                    "do not set project_spec.credentials or expected_profile_revision when passing a profile",
                ));
            }
            let (canonical_profile, revision) = profile::resolve_profile_binding(
                &self.client,
                self.credential,
                profile_name.as_str(),
                confirm_personal_credentials,
            )
            .await?;
            let spec = request.project_spec.get_or_insert_default();
            spec.credentials = Some(ProjectCredentialBinding {
                profile: canonical_profile,
                ..Default::default()
            })
            .into();
            request.expected_profile_revision = Some(revision);
            request.confirm_personal_credentials = true;
        }
        Ok(request)
    }

    pub async fn create_and_exec(
        &self,
        mut create: CreateEnvironmentRequest,
        initial_command: crate::CreateAndExecCommand,
        timeout: Option<Duration>,
    ) -> Result<(EnvironmentHandle, crate::ExecResponse), ClientError> {
        self.resolve_org_id(&mut create.org_id)?;
        let response = self
            .client
            .create_and_exec_with_timeout(
                crate::CreateAndExecRequest {
                    create: Some(create).into(),
                    initial_command: Some(initial_command).into(),
                    ..Default::default()
                },
                timeout,
            )
            .await?;
        let environment = response
            .create
            .into_option()
            .and_then(|created| created.environment.into_option())
            .ok_or_else(|| {
                ClientError::new(
                    ErrorCode::Internal,
                    "create_and_exec response omitted environment",
                )
            })?;
        let exec = response.exec.into_option().ok_or_else(|| {
            ClientError::new(
                ErrorCode::Internal,
                "create_and_exec response omitted exec result",
            )
        })?;
        Ok((self.handle(environment, None), exec))
    }

    /// A handle to an existing environment, read from the server.
    pub async fn environment(
        &self,
        environment_id: impl Into<String>,
    ) -> Result<EnvironmentHandle, ClientError> {
        let mut org_id = String::new();
        self.resolve_org_id(&mut org_id)?;
        let mut handle = self.handle(
            Environment {
                id: environment_id.into(),
                org_id,
                ..Default::default()
            },
            None,
        );
        handle.refresh().await?;
        Ok(handle)
    }

    pub(crate) fn handle_for_environment(
        &self,
        environment: Environment,
        poll_interval: Option<Duration>,
    ) -> EnvironmentHandle {
        self.handle(environment, poll_interval)
    }

    fn handle(
        &self,
        environment: Environment,
        poll_interval: Option<Duration>,
    ) -> EnvironmentHandle {
        EnvironmentHandle {
            codewire: self.clone(),
            environment,
            poll_interval: poll_interval.unwrap_or(DEFAULT_POLL_INTERVAL),
        }
    }
}

/// One environment. Its calls fill in the organization and environment IDs
/// that a request leaves empty.
#[derive(Clone)]
pub struct EnvironmentHandle {
    codewire: Codewire,
    environment: Environment,
    poll_interval: Duration,
}

impl EnvironmentHandle {
    pub fn id(&self) -> &str {
        &self.environment.id
    }

    /// The environment as the server last described it.
    pub fn environment(&self) -> &Environment {
        &self.environment
    }

    pub(crate) fn set_cached_labels(&mut self, labels: std::collections::BTreeMap<String, String>) {
        self.environment.labels = labels.into_iter().collect();
    }

    fn org_id(&self) -> &str {
        if self.environment.org_id.is_empty() {
            self.codewire.org_id()
        } else {
            &self.environment.org_id
        }
    }

    fn ids(&self, org_id: &mut String, environment_id: &mut String) {
        fill(org_id, self.org_id());
        fill(environment_id, &self.environment.id);
    }

    /// Reads the environment again.
    pub async fn refresh(&mut self) -> Result<&Environment, ClientError> {
        let mut request = GetEnvironmentRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        let response = self.codewire.client.get_environment(request).await?;
        if let Some(interval) = response
            .poll_interval
            .into_option()
            .and_then(|interval| Duration::try_from(interval).ok())
            .filter(|interval| !interval.is_zero())
        {
            self.poll_interval = interval;
        }
        self.environment = response.environment.into_option().ok_or_else(|| {
            ClientError::new(ErrorCode::NotFound, "the server returned no environment")
        })?;
        Ok(&self.environment)
    }

    /// Polls until the environment is running, at the interval the server
    /// asks for. An environment that fails, or is destroyed, ends the wait
    /// with its reason. A stopped or archived one keeps the wait going until
    /// something starts it; call [`Self::start`] first. Wrap the call in
    /// `tokio::time::timeout` to bound it.
    pub async fn wait_ready(&mut self) -> Result<&Environment, ClientError> {
        loop {
            self.refresh().await?;
            match self.environment.state.as_known() {
                Some(EnvironmentState::Running) => return Ok(&self.environment),
                Some(
                    state @ (EnvironmentState::Error
                    | EnvironmentState::BuildFailed
                    | EnvironmentState::Destroying
                    | EnvironmentState::Destroyed),
                ) => {
                    let reason = [
                        &self.environment.error_reason,
                        &self.environment.setup_error,
                    ]
                    .into_iter()
                    .find(|reason| !reason.is_empty())
                    .map(|reason| format!(": {reason}"))
                    .unwrap_or_default();
                    return Err(ClientError::new(
                        ErrorCode::FailedPrecondition,
                        format!(
                            "environment {} will not become ready; it is {state:?}{reason}",
                            self.environment.id
                        ),
                    ));
                }
                _ => tokio::time::sleep(self.poll_interval).await,
            }
        }
    }

    /// Runs a command and waits for it to finish.
    pub async fn exec(&self, mut request: ExecRequest) -> Result<ExecResponse, ClientError> {
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.exec(request).await
    }

    /// Lists a directory, one page at a time.
    pub async fn list_files(
        &self,
        mut request: ListFilesRequest,
    ) -> Result<ListFilesResponse, ClientError> {
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.list_files(request).await
    }

    /// The entry [`Self::list_files`] shows for `path`, without listing its
    /// folder; a final symlink is described as itself. A missing path is
    /// `NotFound`.
    pub async fn stat_file(&self, path: impl Into<String>) -> Result<FileEntry, ClientError> {
        let mut request = StatFileRequest {
            path: path.into(),
            ..Default::default()
        };
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire
            .client
            .stat_file(request)
            .await?
            .entry
            .into_option()
            .ok_or_else(|| {
                ClientError::new(ErrorCode::Internal, "the server returned no file entry")
            })
    }

    /// Whether `path` exists. Only a missing file (`NotFound` with reason
    /// `FILE_NOT_FOUND`) is false; any other failure, such as an unknown
    /// organization, is returned.
    pub async fn file_exists(&self, path: impl Into<String>) -> Result<bool, ClientError> {
        match self.stat_file(path).await {
            Ok(_) => Ok(true),
            Err(error)
                if error.code() == ErrorCode::NotFound
                    && error.reason() == Some(FILE_NOT_FOUND_REASON) =>
            {
                Ok(false)
            }
            Err(error) => Err(error),
        }
    }

    /// Writes every `(path, contents)` pair in one call, at most 1,000 files
    /// and 16 MiB in all, each as [`Self::upload`] writes one: missing parent
    /// folders are made, the mode is 0644 and an existing file is replaced.
    /// No file is put in place until every file is staged. Returns each
    /// file's path and size in the order given. A request that breaks a rule
    /// is refused whole as `InvalidArgument`; a larger batch is not split.
    pub async fn write_files<P, C>(
        &self,
        files: impl IntoIterator<Item = (P, C)>,
    ) -> Result<Vec<UploadFileResponse>, ClientError>
    where
        P: Into<String>,
        C: Into<Vec<u8>>,
    {
        let mut request = WriteFilesRequest {
            files: files
                .into_iter()
                .map(|(path, content)| WriteFile {
                    path: path.into(),
                    content: content.into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        self.ids(&mut request.org_id, &mut request.environment_id);
        Ok(self.codewire.client.write_files(request).await?.files)
    }

    /// Creates a directory at `path`. When `parents` is `true`, creates
    /// missing parent directories and succeeds if `path` already exists as a
    /// directory. `mode` defaults to `0o755` when `0`.
    pub async fn mkdir(
        &self,
        path: impl Into<String>,
        parents: bool,
        mode: u32,
    ) -> Result<String, ClientError> {
        let mut request = MkdirRequest {
            path: path.into(),
            parents,
            mode,
            ..Default::default()
        };
        self.ids(&mut request.org_id, &mut request.environment_id);
        Ok(self.codewire.client.mkdir(request).await?.path)
    }

    /// Removes a file, symlink, or directory at `path`.
    pub async fn remove(
        &self,
        path: impl Into<String>,
        recursive: bool,
        force: bool,
    ) -> Result<(), ClientError> {
        let mut request = RemoveRequest {
            path: path.into(),
            recursive,
            force,
            ..Default::default()
        };
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.remove(request).await?;
        Ok(())
    }

    /// Writes `contents` to `path`, replacing any file there. Payloads larger
    /// than 64 MiB are transparently uploaded in 64 MiB `UploadFilePart`
    /// requests so files >100 MiB cross the public edge without caller-side
    /// splitting.
    pub async fn upload(
        &self,
        path: impl Into<String>,
        contents: impl Into<Bytes>,
    ) -> Result<(), ClientError> {
        self.upload_with_part_bytes(path.into(), contents.into(), UPLOAD_PART_BYTES)
            .await
    }

    pub(crate) async fn upload_with_part_bytes(
        &self,
        path: String,
        contents: Bytes,
        part_bytes: usize,
    ) -> Result<(), ClientError> {
        if contents.len() <= part_bytes {
            let mut header = UploadFileHeader {
                path,
                ..Default::default()
            };
            self.ids(&mut header.org_id, &mut header.environment_id);
            let header = UploadFileRequest {
                payload: Some(upload_file_request::Payload::Header(Box::new(header))),
                ..Default::default()
            };
            let chunks = futures_util::stream::unfold(contents, |mut rest| async move {
                (!rest.is_empty()).then(|| {
                    let chunk = rest.split_to(rest.len().min(UPLOAD_CHUNK));
                    let frame = UploadFileRequest {
                        payload: Some(upload_file_request::Payload::Chunk(chunk.to_vec())),
                        ..Default::default()
                    };
                    (frame, rest)
                })
            });
            let requests = futures_util::stream::once(std::future::ready(header)).chain(chunks);
            self.codewire.client.upload_file(requests).await?;
            return Ok(());
        }

        let upload_id = uuid::Uuid::new_v4().simple().to_string();
        let total = contents.len();
        let mut offset = 0usize;
        while offset < total {
            let end = (offset + part_bytes).min(total);
            let finish = end == total;
            let part = contents.slice(offset..end);
            let mut header = UploadFilePartHeader {
                path: path.clone(),
                upload_id: upload_id.clone(),
                offset: i64::try_from(offset).map_err(|_| {
                    ClientError::new(ErrorCode::InvalidArgument, "upload offset overflow")
                })?,
                finish,
                ..Default::default()
            };
            self.ids(&mut header.org_id, &mut header.environment_id);
            let header = UploadFilePartRequest {
                payload: Some(upload_file_part_request::Payload::Header(Box::new(header))),
                ..Default::default()
            };
            let chunks = futures_util::stream::unfold(part, |mut rest| async move {
                (!rest.is_empty()).then(|| {
                    let chunk = rest.split_to(rest.len().min(UPLOAD_CHUNK));
                    let frame = UploadFilePartRequest {
                        payload: Some(upload_file_part_request::Payload::Chunk(chunk.to_vec())),
                        ..Default::default()
                    };
                    (frame, rest)
                })
            });
            let requests = futures_util::stream::once(std::future::ready(header)).chain(chunks);
            let response = self.codewire.client.upload_file_part(requests).await?;
            let expected = i64::try_from(end).map_err(|_| {
                ClientError::new(ErrorCode::InvalidArgument, "upload size overflow")
            })?;
            if response.size != expected {
                return Err(ClientError::new(
                    ErrorCode::DataLoss,
                    format!(
                        "upload part ended with {} bytes held; expected {expected}",
                        response.size
                    ),
                ));
            }
            if finish && !response.finished {
                return Err(ClientError::new(
                    ErrorCode::DataLoss,
                    "server did not publish file after final upload part",
                ));
            }
            offset = end;
        }
        Ok(())
    }

    /// Reads the whole file at `path` into memory; for a file too large for
    /// that, stream it with [`CodewireClient::download_file`]. A stream that
    /// ends short of the size the server announced fails as `DataLoss`.
    pub async fn download(&self, path: impl Into<String>) -> Result<Vec<u8>, ClientError> {
        let mut request = DownloadFileRequest {
            path: path.into(),
            ..Default::default()
        };
        self.ids(&mut request.org_id, &mut request.environment_id);
        let frames = self.codewire.client.download_file(request).await?;
        let (size, contents) = frames
            .try_fold(
                (None, Vec::new()),
                |(mut size, mut contents), frame| async move {
                    match frame.payload {
                        Some(download_file_response::Payload::Info(info)) if size.is_none() => {
                            size = Some(u64::try_from(info.size).map_err(|_| {
                                ClientError::new(
                                    ErrorCode::Internal,
                                    "the server announced a negative file size",
                                )
                            })?);
                        }
                        Some(download_file_response::Payload::Chunk(chunk)) if size.is_some() => {
                            contents.extend_from_slice(&chunk);
                            if Some(contents.len() as u64) > size {
                                return Err(ClientError::new(
                                    ErrorCode::DataLoss,
                                    format!(
                                        "the download sent more than the {} bytes it announced",
                                        size.unwrap_or_default()
                                    ),
                                ));
                            }
                        }
                        _ => {
                            return Err(ClientError::new(
                                ErrorCode::Internal,
                                "the server sent a download frame out of order",
                            ));
                        }
                    }
                    Ok((size, contents))
                },
            )
            .await?;
        let size = size.ok_or_else(|| {
            ClientError::new(ErrorCode::Internal, "the server sent no file information")
        })?;
        if contents.len() as u64 != size {
            return Err(ClientError::new(
                ErrorCode::DataLoss,
                format!(
                    "the download ended after {} of {size} bytes",
                    contents.len()
                ),
            ));
        }
        Ok(contents)
    }

    pub async fn list_ports(
        &self,
        mut request: ListPortsRequest,
    ) -> Result<ListPortsResponse, ClientError> {
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.list_ports(request).await
    }

    /// Opens a port, giving it a URL.
    pub async fn create_port(
        &self,
        mut request: CreatePortRequest,
    ) -> Result<CreatePortResponse, ClientError> {
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.create_port(request).await
    }

    pub async fn delete_port(&self, port_id: impl Into<String>) -> Result<(), ClientError> {
        let mut request = DeletePortRequest {
            port_id: port_id.into(),
            ..Default::default()
        };
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.delete_port(request).await?;
        Ok(())
    }

    /// Starts the environment's desktop, or returns the one that runs. A
    /// running desktop carries the password its viewer is asked for.
    pub async fn start_desktop(&self) -> Result<EnvironmentDesktop, ClientError> {
        let mut request = StartDesktopRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire
            .client
            .start_desktop(request)
            .await?
            .desktop
            .into_option()
            .ok_or_else(no_desktop)
    }

    pub async fn desktop(&self) -> Result<EnvironmentDesktop, ClientError> {
        let mut request = GetDesktopRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire
            .client
            .get_desktop(request)
            .await?
            .desktop
            .into_option()
            .ok_or_else(no_desktop)
    }

    /// Stops the desktop. Stopping one that does not run succeeds.
    pub async fn stop_desktop(&self) -> Result<EnvironmentDesktop, ClientError> {
        let mut request = StopDesktopRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire
            .client
            .stop_desktop(request)
            .await?
            .desktop
            .into_option()
            .ok_or_else(no_desktop)
    }

    /// Starts the environment's managed browser and returns a ready-to-connect
    /// CDP WebSocket URL.
    pub async fn start_browser(
        &self,
        mut request: StartBrowserRequest,
    ) -> Result<StartBrowserResponse, ClientError> {
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.start_browser(request).await
    }

    /// Reads the environment's managed browser state without minting a connect URL.
    pub async fn browser(&self) -> Result<EnvironmentBrowser, ClientError> {
        let mut request = GetBrowserRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire
            .client
            .get_browser(request)
            .await?
            .browser
            .into_option()
            .ok_or_else(no_browser)
    }

    /// Mints a fresh short-lived CDP WebSocket connect URL for a running browser.
    pub async fn mint_browser_connect_url(
        &self,
    ) -> Result<MintBrowserConnectUrlResponse, ClientError> {
        let mut request = MintBrowserConnectUrlRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.mint_browser_connect_url(request).await
    }

    /// Stops the environment's managed browser.
    pub async fn stop_browser(&self) -> Result<EnvironmentBrowser, ClientError> {
        let mut request = StopBrowserRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire
            .client
            .stop_browser(request)
            .await?
            .browser
            .into_option()
            .ok_or_else(no_browser)
    }

    /// Stops the environment, keeping its disk.
    pub async fn stop(&self) -> Result<(), ClientError> {
        let mut request = StopEnvironmentRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.stop_environment(request).await?;
        Ok(())
    }

    /// Starts a stopped environment. Follow it with [`Self::wait_ready`].
    pub async fn start(&self) -> Result<(), ClientError> {
        let mut request = StartEnvironmentRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.start_environment(request).await?;
        Ok(())
    }

    /// Pauses a running `standard` environment's VM inside its Pod.
    pub async fn suspend(&self) -> Result<(), ClientError> {
        let mut request = SuspendEnvironmentRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.suspend_environment(request).await?;
        Ok(())
    }

    /// Wakes a suspended `standard` environment's VM.
    pub async fn resume(&self) -> Result<(), ClientError> {
        let mut request = ResumeEnvironmentRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.resume_environment(request).await?;
        Ok(())
    }

    /// Deletes the environment and its disk.
    pub async fn delete(&self) -> Result<(), ClientError> {
        let mut request = DeleteEnvironmentRequest::default();
        self.ids(&mut request.org_id, &mut request.environment_id);
        self.codewire.client.delete_environment(request).await?;
        Ok(())
    }
}

fn no_desktop() -> ClientError {
    ClientError::new(ErrorCode::Internal, "the server returned no desktop")
}

fn no_browser() -> ClientError {
    ClientError::new(ErrorCode::Internal, "the server returned no browser")
}

fn fill(field: &mut String, value: &str) {
    if field.is_empty() {
        value.clone_into(field);
    }
}

#[cfg(test)]
mod tests;
