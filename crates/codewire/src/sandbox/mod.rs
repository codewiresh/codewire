//! Native high-level [`Sandbox`] handle, discovery, lifecycle, ports,
//! commands, files, terminal, and typed errors over Codewire's Connect API.

pub mod commands;
pub mod error;
pub mod files;

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use commands::{
    CommandHandle, CommandInput, CommandResult, CommandRunOptions, CommandWaitOptions,
    SandboxCommands, SandboxSession, SandboxSessionState, SandboxTerminal, SessionOutputChunk,
    SessionOutputOptions, SessionOutputPage, SessionOutputStream, TerminalOpenOptions,
    TerminalSession,
};
pub use error::{CommandExitError, SandboxError};
pub use files::{FileRemoveOptions, SandboxFiles};

use crate::{
    ClientError, Codewire, CodewireClient, CodewireOptions, CreateAndExecCommand,
    CreateEnvironmentRequest, CreatePortRequest, CreateSnapshotRequest, Environment,
    EnvironmentHandle, EnvironmentState, EnvironmentVisibility, ErrorCode,
    ExtendEnvironmentTtlRequest, IsolationTier, ListEnvironmentsRequest, ListPortsRequest, Port,
    PortAccess, ProjectResources, ProjectSpec, ProtoDuration, Snapshot, SnapshotState, Timestamp,
    UpdateEnvironmentLabelsRequest,
};

const DEFAULT_WORKING_DIR: &str = "/workspace";
const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(300);
const SERVER_TIMEOUT_BUFFER: Duration = Duration::from_secs(5);

/// Combined outcome of [`Sandbox::create_and_exec`] / [`Sandboxes::create_and_exec`].
pub struct SandboxCreateAndExecResult {
    pub sandbox: Sandbox,
    pub result: CommandResult,
}

/// Compute and disk sizing for a new [`Sandbox`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SandboxResources {
    /// vCPU count (for example, `2.0` -> `2000` millicores). Mutually
    /// exclusive with `cpu_millicores`.
    pub cpu: Option<f64>,
    pub cpu_millicores: Option<u32>,
    /// Memory in MiB. Mutually exclusive with `memory_mib`.
    pub memory_mb: Option<u64>,
    pub memory_mib: Option<u64>,
    /// Disk in GiB. Mutually exclusive with `disk_gib`.
    pub disk_gb: Option<u64>,
    pub disk_gib: Option<u64>,
}

impl SandboxResources {
    fn resolve(&self) -> Result<Option<ProjectResources>, SandboxError> {
        let mut out = ProjectResources::default();
        let mut any = false;

        if self.cpu.is_some() && self.cpu_millicores.is_some() {
            return Err(SandboxError::invalid_argument(
                "set either resources.cpu or resources.cpu_millicores, not both",
            ));
        }
        if let Some(cpu) = self.cpu {
            if !cpu.is_finite() || cpu <= 0.0 {
                return Err(SandboxError::invalid_argument(
                    "resources.cpu must be a positive number",
                ));
            }
            let scaled = (cpu * 1000.0).round();
            if scaled <= 0.0 || scaled > f64::from(u32::MAX) {
                return Err(SandboxError::invalid_argument(
                    "resources.cpu is out of range",
                ));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "bounded to positive finite integer in 1..=u32::MAX immediately above"
            )]
            let millicores = scaled as u32;
            out.cpu_millicores = Some(millicores);
            any = true;
        } else if let Some(millicores) = self.cpu_millicores {
            if millicores == 0 {
                return Err(SandboxError::invalid_argument(
                    "resources.cpu_millicores must be positive",
                ));
            }
            out.cpu_millicores = Some(millicores);
            any = true;
        }

        if self.memory_mb.is_some() && self.memory_mib.is_some() {
            return Err(SandboxError::invalid_argument(
                "set either resources.memory_mb or resources.memory_mib, not both",
            ));
        }
        if let Some(mem) = self.memory_mib.or(self.memory_mb) {
            if mem == 0 {
                return Err(SandboxError::invalid_argument(
                    "resources.memory_mib must be positive",
                ));
            }
            out.memory_mib = Some(mem);
            any = true;
        }

        if self.disk_gb.is_some() && self.disk_gib.is_some() {
            return Err(SandboxError::invalid_argument(
                "set either resources.disk_gb or resources.disk_gib, not both",
            ));
        }
        if let Some(disk) = self.disk_gib.or(self.disk_gb) {
            if disk == 0 {
                return Err(SandboxError::invalid_argument(
                    "resources.disk_gib must be positive",
                ));
            }
            out.disk_gib = Some(disk);
            any = true;
        }

        Ok(any.then_some(out))
    }
}

/// Options for [`Sandbox::create`] and [`Sandboxes::create`].
#[derive(Clone)]
pub struct SandboxCreateOptions {
    pub image: Option<String>,
    pub preset: Option<String>,
    pub preset_id: Option<String>,
    pub name: Option<String>,
    pub env: BTreeMap<String, String>,
    /// Sandbox lifetime TTL in seconds (must be positive).
    pub timeout: Option<u32>,
    pub resources: Option<SandboxResources>,
    pub labels: BTreeMap<String, String>,
    pub network_policy: Option<String>,
    pub snapshot: Option<String>,
    pub working_directory: Option<String>,
    pub profile: Option<String>,
    pub confirm_personal_credentials: bool,
    pub isolation_tier: Option<IsolationTier>,
    pub visibility: Option<EnvironmentVisibility>,
    pub network: Option<String>,
    /// Wait until the Sandbox reaches `EnvironmentState::Running` before
    /// returning. Defaults to `true`.
    pub wait: bool,
    /// Maximum duration to wait for readiness when `wait` is true. Defaults to
    /// 300s.
    pub wait_timeout: Duration,
    /// Optional client configuration override when calling static
    /// [`Sandbox::create`].
    pub client_options: Option<CodewireOptions>,
}

impl Default for SandboxCreateOptions {
    fn default() -> Self {
        Self {
            image: None,
            preset: None,
            preset_id: None,
            name: None,
            env: BTreeMap::new(),
            timeout: None,
            resources: None,
            labels: BTreeMap::new(),
            network_policy: None,
            snapshot: None,
            working_directory: None,
            profile: None,
            confirm_personal_credentials: false,
            isolation_tier: None,
            visibility: None,
            network: None,
            wait: true,
            wait_timeout: DEFAULT_WAIT_TIMEOUT,
            client_options: None,
        }
    }
}

impl SandboxCreateOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn image(mut self, image: impl Into<String>) -> Self {
        self.image = Some(image.into());
        self
    }

    pub fn preset(mut self, preset: impl Into<String>) -> Self {
        self.preset = Some(preset.into());
        self
    }

    pub fn preset_id(mut self, preset_id: impl Into<String>) -> Self {
        self.preset_id = Some(preset_id.into());
        self
    }

    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }

    pub fn timeout(mut self, seconds: u32) -> Self {
        self.timeout = Some(seconds);
        self
    }

    pub fn resources(mut self, resources: SandboxResources) -> Self {
        self.resources = Some(resources);
        self
    }

    pub fn label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.labels.insert(key.into(), value.into());
        self
    }

    pub fn network_policy(mut self, policy: impl Into<String>) -> Self {
        self.network_policy = Some(policy.into());
        self
    }

    pub fn snapshot(mut self, snapshot_id: impl Into<String>) -> Self {
        self.snapshot = Some(snapshot_id.into());
        self
    }

    pub fn working_directory(mut self, dir: impl Into<String>) -> Self {
        self.working_directory = Some(dir.into());
        self
    }

    pub fn profile(
        mut self,
        profile: impl Into<String>,
        confirm_personal_credentials: bool,
    ) -> Self {
        self.profile = Some(profile.into());
        self.confirm_personal_credentials = confirm_personal_credentials;
        self
    }

    pub fn wait(mut self, wait: bool) -> Self {
        self.wait = wait;
        self
    }

    pub fn wait_timeout(mut self, timeout: Duration) -> Self {
        self.wait_timeout = timeout;
        self
    }

    pub fn client_options(mut self, options: CodewireOptions) -> Self {
        self.client_options = Some(options);
        self
    }
}

/// Filters for [`Sandbox::list`] and [`Sandboxes::list`].
#[derive(Clone, Default)]
pub struct SandboxListOptions {
    pub labels: BTreeMap<String, String>,
    pub state: Option<EnvironmentState>,
    pub environment_type: Option<String>,
    pub include_destroyed: bool,
    pub client_options: Option<CodewireOptions>,
}

impl SandboxListOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn label(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.labels.insert(key.into(), value.into());
        self
    }

    pub fn state(mut self, state: EnvironmentState) -> Self {
        self.state = Some(state);
        self
    }

    pub fn environment_type(mut self, environment_type: impl Into<String>) -> Self {
        self.environment_type = Some(environment_type.into());
        self
    }

    pub fn include_destroyed(mut self, include: bool) -> Self {
        self.include_destroyed = include;
        self
    }

    pub fn client_options(mut self, options: CodewireOptions) -> Self {
        self.client_options = Some(options);
        self
    }
}

/// Lifecycle state of a hosted disk snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxSnapshotState {
    Unspecified,
    Capturing,
    Ready,
    Failed,
    Deleting,
}

impl SandboxSnapshotState {
    fn from_proto(state: Option<SnapshotState>) -> Self {
        match state {
            Some(SnapshotState::Capturing) => Self::Capturing,
            Some(SnapshotState::Ready) => Self::Ready,
            Some(SnapshotState::Failed) => Self::Failed,
            Some(SnapshotState::Deleting) => Self::Deleting,
            _ => Self::Unspecified,
        }
    }
}

/// Verified Cloud Hypervisor live VM checkpoint metadata on a hosted snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxSnapshotLiveCheckpoint {
    pub memory_bytes: u64,
    pub vcpu_count: u32,
    pub memory_mib: u32,
    pub disk_gib: u32,
    pub restorable_live: bool,
    pub live_restore_unavailable_reason: String,
}

/// Hosted snapshot returned by [`Sandbox::snapshot`].
#[derive(Clone, Debug, PartialEq)]
pub struct SandboxSnapshot {
    pub id: String,
    pub org_id: String,
    pub name: String,
    pub source_environment_id: String,
    pub state: SandboxSnapshotState,
    pub failure_code: Option<String>,
    pub size_bytes: Option<i64>,
    pub created_at: Option<Timestamp>,
    pub last_used_at: Option<Timestamp>,
    pub has_live_checkpoint: bool,
    pub live_checkpoint: Option<SandboxSnapshotLiveCheckpoint>,
}

impl SandboxSnapshot {
    fn from_proto(snapshot: Snapshot) -> Self {
        let live_checkpoint =
            snapshot
                .live_checkpoint
                .into_option()
                .map(|lc| SandboxSnapshotLiveCheckpoint {
                    memory_bytes: lc.memory_bytes,
                    vcpu_count: lc.vcpu_count,
                    memory_mib: lc.memory_mib,
                    disk_gib: lc.disk_gib,
                    restorable_live: lc.restorable_live,
                    live_restore_unavailable_reason: lc.live_restore_unavailable_reason,
                });
        Self {
            id: snapshot.id,
            org_id: snapshot.org_id,
            name: snapshot.name,
            source_environment_id: snapshot.source_environment_id,
            state: SandboxSnapshotState::from_proto(snapshot.state.as_known()),
            failure_code: snapshot.failure_code,
            size_bytes: snapshot.size_bytes,
            created_at: snapshot.created_at.into_option(),
            last_used_at: snapshot.last_used_at.into_option(),
            has_live_checkpoint: snapshot.has_live_checkpoint,
            live_checkpoint,
        }
    }
}

/// Options for [`SandboxPorts::url`] and [`SandboxPorts::expose`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortUrlOptions {
    pub access: Option<PortAccess>,
    pub label: Option<String>,
}

impl PortUrlOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn access(mut self, access: PortAccess) -> Self {
        self.access = Some(access);
        self
    }

    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }
}

/// Port preview URL namespace on a [`Sandbox`].
#[derive(Clone)]
pub struct SandboxPorts {
    handle: EnvironmentHandle,
}

impl SandboxPorts {
    /// List all exposed ports on this Sandbox.
    pub async fn list(&self) -> Result<Vec<Port>, SandboxError> {
        let mut page_token = String::new();
        let mut ports = Vec::new();
        loop {
            let response = self
                .handle
                .list_ports(ListPortsRequest {
                    page_token,
                    ..Default::default()
                })
                .await?;
            ports.extend(response.ports);
            if response.next_page_token.is_empty() {
                return Ok(ports);
            }
            page_token = response.next_page_token;
        }
    }

    /// Expose a port on this Sandbox.
    pub async fn expose(&self, port: u16, opts: PortUrlOptions) -> Result<Port, SandboxError> {
        validate_port(port)?;
        let label = opts.label.unwrap_or_else(|| format!("port-{port}"));
        let access = opts.access.unwrap_or(PortAccess::Unspecified);
        let response = self
            .handle
            .create_port(CreatePortRequest {
                port: i32::from(port),
                label,
                access: access.into(),
                ..Default::default()
            })
            .await?;
        response
            .port
            .into_option()
            .ok_or_else(|| SandboxError::internal("port response omitted port"))
    }

    /// Remove an exposed port by its port record ID.
    pub async fn delete(&self, port_id: impl Into<String>) -> Result<(), SandboxError> {
        self.handle.delete_port(port_id).await?;
        Ok(())
    }

    /// Return the preview URL for `port`, reusing an existing exposed port
    /// record or exposing it when not yet registered.
    ///
    /// When `opts.access` is explicitly requested and the port is already
    /// exposed with a different access level, returns a 409 conflict
    /// [`SandboxError::Api`] instead of silently returning a mismatched-access
    /// URL.
    pub async fn url(&self, port: u16, opts: PortUrlOptions) -> Result<String, SandboxError> {
        validate_port(port)?;
        let existing = self
            .list()
            .await?
            .into_iter()
            .find(|entry| entry.port == i32::from(port));
        if let Some(existing) = existing {
            if let Some(requested_access) = opts.access
                && requested_access != PortAccess::Unspecified
                && existing.access.as_known() != Some(requested_access)
            {
                return Err(SandboxError::conflict(format!(
                    "port {port} is already exposed with access {:?}, not {requested_access:?}",
                    existing.access
                )));
            }
            if let Some(url) = existing.preview_url.filter(|u| !u.is_empty()) {
                return Ok(url);
            }
        }
        let created = self.expose(port, opts).await?;
        created
            .preview_url
            .filter(|u| !u.is_empty())
            .ok_or_else(|| SandboxError::internal(format!("port {port} has no preview URL")))
    }
}

/// Native high-level Sandbox handle over Codewire's Connect API.
#[derive(Clone)]
pub struct Sandbox {
    handle: EnvironmentHandle,
    codewire: Codewire,
}

impl Sandbox {
    fn from_handle(handle: EnvironmentHandle, codewire: Codewire) -> Self {
        Self { handle, codewire }
    }

    /// Create a new Sandbox from environment or [`SandboxCreateOptions::client_options`].
    pub async fn create(mut opts: SandboxCreateOptions) -> Result<Self, SandboxError> {
        let codewire = resolve_codewire(opts.client_options.take())?;
        codewire.sandboxes().create(opts).await
    }

    /// Create a new standard Sandbox and run an initial non-interactive command
    /// in one RPC round trip, falling back to create + exec on older servers
    /// that return `UNIMPLEMENTED`.
    pub async fn create_and_exec(
        command: impl Into<CommandInput>,
        mut opts: SandboxCreateOptions,
        cmd_opts: CommandRunOptions,
    ) -> Result<SandboxCreateAndExecResult, SandboxError> {
        let codewire = resolve_codewire(opts.client_options.take())?;
        codewire
            .sandboxes()
            .create_and_exec(command, opts, cmd_opts)
            .await
    }

    /// Fetch an existing Sandbox by ID using environment credentials.
    pub async fn get(id: impl Into<String>) -> Result<Self, SandboxError> {
        let codewire = Codewire::from_env()?;
        codewire.sandboxes().get(id).await
    }

    /// Fetch an existing Sandbox by ID with explicit [`CodewireOptions`].
    pub async fn get_with_options(
        id: impl Into<String>,
        options: CodewireOptions,
    ) -> Result<Self, SandboxError> {
        let codewire = Codewire::from_options(options)?;
        codewire.sandboxes().get(id).await
    }

    /// List Sandboxes using environment or [`SandboxListOptions::client_options`].
    pub async fn list(mut opts: SandboxListOptions) -> Result<Vec<Self>, SandboxError> {
        let codewire = resolve_codewire(opts.client_options.take())?;
        codewire.sandboxes().list(opts).await
    }

    pub fn id(&self) -> &str {
        self.handle.id()
    }

    pub fn org_id(&self) -> &str {
        let env_org = &self.handle.environment().org_id;
        if env_org.is_empty() {
            self.codewire.org_id()
        } else {
            env_org
        }
    }

    pub fn name(&self) -> &str {
        &self.handle.environment().name
    }

    pub fn state(&self) -> Option<EnvironmentState> {
        self.handle.environment().state.as_known()
    }

    pub fn labels(&self) -> BTreeMap<String, String> {
        self.handle
            .environment()
            .labels
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// The underlying proto [`Environment`].
    pub fn environment(&self) -> &Environment {
        self.handle.environment()
    }

    /// The underlying [`EnvironmentHandle`].
    pub fn environment_handle(&self) -> &EnvironmentHandle {
        &self.handle
    }

    /// Command execution namespace.
    pub fn commands(&self) -> SandboxCommands {
        SandboxCommands {
            client: self.codewire.client().clone(),
            org_id: self.org_id().to_owned(),
            environment_id: self.id().to_owned(),
        }
    }

    /// File operations namespace.
    pub fn files(&self) -> SandboxFiles {
        SandboxFiles {
            handle: self.handle.clone(),
            commands: self.commands(),
        }
    }

    /// Port preview URL namespace.
    pub fn ports(&self) -> SandboxPorts {
        SandboxPorts {
            handle: self.handle.clone(),
        }
    }

    /// Terminal (PTY) namespace.
    pub fn terminal(&self) -> SandboxTerminal {
        SandboxTerminal {
            client: self.codewire.client().clone(),
            org_id: self.org_id().to_owned(),
            environment_id: self.id().to_owned(),
        }
    }

    /// Start a stopped Sandbox.
    pub async fn start(&self) -> Result<(), SandboxError> {
        self.handle.start().await?;
        Ok(())
    }

    /// Stop a running Sandbox.
    pub async fn stop(&self) -> Result<(), SandboxError> {
        self.handle.stop().await?;
        Ok(())
    }

    /// Delete this Sandbox.
    pub async fn delete(&self) -> Result<(), SandboxError> {
        self.handle.delete().await?;
        Ok(())
    }

    /// Extend this Sandbox's TTL by `seconds` (60 to 86400).
    pub async fn set_timeout(&self, seconds: u32) -> Result<(), SandboxError> {
        if seconds == 0 {
            return Err(SandboxError::invalid_argument(
                "seconds must be a positive integer",
            ));
        }
        let additional_seconds = i32::try_from(seconds)
            .map_err(|_| SandboxError::invalid_argument("seconds exceeds maximum TTL range"))?;
        self.codewire
            .client()
            .extend_environment_ttl(ExtendEnvironmentTtlRequest {
                org_id: self.org_id().to_owned(),
                environment_id: self.id().to_owned(),
                additional_seconds,
                ..Default::default()
            })
            .await?;
        Ok(())
    }

    /// Capture a hosted disk snapshot of this Sandbox.
    pub async fn snapshot(&self, name: Option<&str>) -> Result<SandboxSnapshot, SandboxError> {
        let snapshot_name = name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| {
                let millis = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                format!("snap-{millis}")
            });
        let response = self
            .codewire
            .client()
            .create_snapshot(CreateSnapshotRequest {
                org_id: self.org_id().to_owned(),
                environment_id: self.id().to_owned(),
                name: snapshot_name,
                ..Default::default()
            })
            .await?;
        let snapshot = response
            .snapshot
            .into_option()
            .ok_or_else(|| SandboxError::internal("snapshot response omitted snapshot"))?;
        Ok(SandboxSnapshot::from_proto(snapshot))
    }

    /// Wait until this Sandbox reaches `EnvironmentState::Running`, bounded by
    /// `timeout`.
    pub async fn wait_ready(&mut self, timeout: Duration) -> Result<(), SandboxError> {
        if timeout.is_zero() {
            return Err(SandboxError::invalid_argument(
                "wait timeout must be a positive duration",
            ));
        }
        let env_id = self.id().to_owned();
        tokio::time::timeout(timeout, self.handle.wait_ready())
            .await
            .map_err(|_| {
                SandboxError::timeout(format!("sandbox {env_id} not ready after {timeout:?}"))
            })??;
        Ok(())
    }

    /// Reload Sandbox metadata and state from the server.
    pub async fn refresh(&mut self) -> Result<&Environment, SandboxError> {
        Ok(self.handle.refresh().await?)
    }

    /// Update or replace labels on this Sandbox and refresh cached labels.
    pub async fn update_labels(
        &mut self,
        set: BTreeMap<String, String>,
        remove: Vec<String>,
        replace: bool,
    ) -> Result<BTreeMap<String, String>, SandboxError> {
        let response = self
            .codewire
            .client()
            .update_environment_labels(UpdateEnvironmentLabelsRequest {
                org_id: self.org_id().to_owned(),
                environment_id: self.id().to_owned(),
                set: set.into_iter().collect(),
                remove,
                replace,
                ..Default::default()
            })
            .await?;
        let updated: BTreeMap<String, String> = response.labels.into_iter().collect();
        self.handle.set_cached_labels(updated.clone());
        Ok(updated)
    }
}

/// Client-bound entry point for creating, finding, and listing [`Sandbox`]
/// handles.
#[derive(Clone)]
pub struct Sandboxes {
    codewire: Codewire,
}

impl Sandboxes {
    pub(crate) fn new(codewire: Codewire) -> Self {
        Self { codewire }
    }

    fn build_create_request(
        opts: &SandboxCreateOptions,
    ) -> Result<CreateEnvironmentRequest, SandboxError> {
        if opts.preset.is_some() && opts.preset_id.is_some() {
            return Err(SandboxError::invalid_argument(
                "set either preset or preset_id, not both",
            ));
        }
        let resources = opts
            .resources
            .as_ref()
            .map(SandboxResources::resolve)
            .transpose()?
            .flatten();
        let ttl_seconds = opts
            .timeout
            .map(|seconds| {
                if seconds == 0 {
                    return Err(SandboxError::invalid_argument(
                        "timeout must be a positive integer",
                    ));
                }
                i32::try_from(seconds)
                    .map_err(|_| SandboxError::invalid_argument("timeout exceeds maximum TTL"))
            })
            .transpose()?;

        let project_spec = ProjectSpec {
            schema_version: 1,
            working_directory: opts
                .working_directory
                .clone()
                .unwrap_or_else(|| DEFAULT_WORKING_DIR.to_owned()),
            image: opts.image.clone().unwrap_or_default(),
            preset: opts.preset.clone().unwrap_or_default(),
            environment: opts
                .env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            resources: resources.into(),
            ..Default::default()
        };
        Ok(CreateEnvironmentRequest {
            preset_id: opts.preset_id.clone(),
            name: opts.name.clone(),
            ttl_seconds,
            isolation_tier: opts
                .isolation_tier
                .unwrap_or(IsolationTier::Unspecified)
                .into(),
            visibility: opts
                .visibility
                .unwrap_or(EnvironmentVisibility::Unspecified)
                .into(),
            project_spec: Some(project_spec).into(),
            network: opts.network.clone().unwrap_or_default(),
            source_snapshot_id: opts.snapshot.clone().unwrap_or_default(),
            network_policy: opts.network_policy.clone().unwrap_or_default(),
            labels: opts
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            ..Default::default()
        })
    }

    pub async fn create(&self, opts: SandboxCreateOptions) -> Result<Sandbox, SandboxError> {
        let request = Self::build_create_request(&opts)?;
        let handle = if let Some(profile) = opts.profile {
            self.codewire
                .create_environment_with_profile(
                    request,
                    profile,
                    opts.confirm_personal_credentials,
                )
                .await?
        } else {
            self.codewire.create_environment(request).await?
        };
        let mut sandbox = Sandbox::from_handle(handle, self.codewire.clone());
        if opts.wait && sandbox.environment().state.as_known() != Some(EnvironmentState::Running) {
            let wait_timeout = if opts.wait_timeout.is_zero() {
                DEFAULT_WAIT_TIMEOUT
            } else {
                opts.wait_timeout
            };
            sandbox.wait_ready(wait_timeout).await?;
        }
        Ok(sandbox)
    }

    /// Create a standard cloud Sandbox and execute an initial non-interactive
    /// command in one RPC round trip. Falls back to `create` + `commands.run`
    /// only when an older server returns `UNIMPLEMENTED`.
    pub async fn create_and_exec(
        &self,
        command: impl Into<CommandInput>,
        opts: SandboxCreateOptions,
        mut cmd_opts: CommandRunOptions,
    ) -> Result<SandboxCreateAndExecResult, SandboxError> {
        let argv = command.into().normalize()?;
        if cmd_opts.stdin.is_some() {
            return Err(SandboxError::invalid_argument(
                "stdin is not supported for create_and_exec",
            ));
        }
        let timeout_proto = if let Some(timeout) = cmd_opts.timeout {
            if timeout.is_zero() {
                return Err(SandboxError::invalid_argument(
                    "command timeout must be positive",
                ));
            }
            Some(ProtoDuration::from(timeout))
        } else {
            None
        };
        let create_req = Self::build_create_request(&opts)?;
        let prepared_create = self
            .codewire
            .prepare_create_request(
                create_req,
                opts.profile.clone(),
                opts.confirm_personal_credentials,
            )
            .await?;
        let initial_command = CreateAndExecCommand {
            command: argv.clone(),
            working_dir: cmd_opts.cwd.clone().unwrap_or_default(),
            env: cmd_opts
                .env
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            timeout: timeout_proto.into(),
            user: cmd_opts.user.clone().unwrap_or_default(),
            ..Default::default()
        };
        let wait_timeout = if opts.wait_timeout.is_zero() {
            DEFAULT_WAIT_TIMEOUT
        } else {
            opts.wait_timeout
        };
        let command_timeout = cmd_opts.timeout.unwrap_or(crate::DEFAULT_EXEC_TIMEOUT);
        let rpc_timeout = Some(
            wait_timeout
                .saturating_add(command_timeout)
                .saturating_add(SERVER_TIMEOUT_BUFFER),
        );

        match self
            .codewire
            .create_and_exec(prepared_create.clone(), initial_command, rpc_timeout)
            .await
        {
            Ok((handle, exec)) => {
                let sandbox = Sandbox::from_handle(handle, self.codewire.clone());
                let result = CommandResult {
                    exit_code: exec.exit_code,
                    stdout: String::from_utf8_lossy(&exec.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&exec.stderr).into_owned(),
                };
                if let Some(cb) = cmd_opts.on_stdout.as_mut()
                    && !result.stdout.is_empty()
                {
                    cb(&result.stdout);
                }
                if let Some(cb) = cmd_opts.on_stderr.as_mut()
                    && !result.stderr.is_empty()
                {
                    cb(&result.stderr);
                }
                let result = if cmd_opts.check {
                    result.check(argv)?
                } else {
                    result
                };
                Ok(SandboxCreateAndExecResult { sandbox, result })
            }
            Err(error) if error.code() == ErrorCode::Unimplemented => {
                let handle = self.codewire.create_environment(prepared_create).await?;
                let mut sandbox = Sandbox::from_handle(handle, self.codewire.clone());
                if sandbox.environment().state.as_known() != Some(EnvironmentState::Running) {
                    let wait_timeout = if opts.wait_timeout.is_zero() {
                        DEFAULT_WAIT_TIMEOUT
                    } else {
                        opts.wait_timeout
                    };
                    sandbox.wait_ready(wait_timeout).await?;
                }
                let result = sandbox.commands().run(argv, cmd_opts).await?;
                Ok(SandboxCreateAndExecResult { sandbox, result })
            }
            Err(error) => Err(error.into()),
        }
    }

    pub async fn get(&self, id: impl Into<String>) -> Result<Sandbox, SandboxError> {
        let handle = self.codewire.environment(id).await?;
        Ok(Sandbox::from_handle(handle, self.codewire.clone()))
    }

    pub async fn list(&self, opts: SandboxListOptions) -> Result<Vec<Sandbox>, SandboxError> {
        let org_id = self.codewire.org_id();
        if org_id.trim().is_empty() {
            return Err(SandboxError::invalid_argument(
                "an organization is required: set CODEWIRE_ORGANIZATION_ID or pass organization_id",
            ));
        }
        let mut page_token = String::new();
        let mut sandboxes = Vec::new();
        loop {
            let response = self
                .codewire
                .client()
                .list_environments(ListEnvironmentsRequest {
                    org_id: org_id.to_owned(),
                    r#type: opts.environment_type.clone().unwrap_or_default(),
                    state: opts.state.unwrap_or(EnvironmentState::Unspecified).into(),
                    include_destroyed: opts.include_destroyed,
                    labels: opts.labels.clone().into_iter().collect(),
                    page_token,
                    ..Default::default()
                })
                .await?;
            let poll_interval = response
                .poll_interval
                .into_option()
                .and_then(|d| Duration::try_from(d).ok())
                .filter(|d| !d.is_zero());
            for env in response.environments {
                let handle = self.codewire.handle_for_environment(env, poll_interval);
                sandboxes.push(Sandbox::from_handle(handle, self.codewire.clone()));
            }
            if response.next_page_token.is_empty() {
                return Ok(sandboxes);
            }
            page_token = response.next_page_token;
        }
    }
}

impl Codewire {
    /// Entry point for creating, finding, and listing high-level [`Sandbox`]
    /// handles.
    pub fn sandboxes(&self) -> Sandboxes {
        Sandboxes::new(self.clone())
    }
}

impl CodewireClient {
    /// Entry point for creating, finding, and listing high-level [`Sandbox`]
    /// handles bound to `org_id`.
    pub fn sandboxes(&self, org_id: impl Into<String>) -> Result<Sandboxes, ClientError> {
        Ok(Codewire::new(self.clone(), org_id)?.sandboxes())
    }
}

fn resolve_codewire(options: Option<CodewireOptions>) -> Result<Codewire, SandboxError> {
    match options {
        Some(opts) => Ok(Codewire::from_options(opts)?),
        None => Ok(Codewire::from_env()?),
    }
}

fn validate_port(port: u16) -> Result<(), SandboxError> {
    if port == 0 {
        return Err(SandboxError::invalid_argument(
            "port must be an integer between 1 and 65535",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
