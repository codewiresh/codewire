//! Host-side L7 HTTP/2 Sandbox API proxy (`<vsock_socket>_7785`) for
//! `cw-metal-worker` (#8587, `docs/dev/SANDBOX-API-AUTH.md`).
//!
//! Mirrors `cw __pod-runtime`'s `vsock:7785` proxy so `/codewire/run/cw-api.sock`
//! works identically on Metal V2 and Kubernetes `standard` Pods while keeping
//! both the host-only `cwmv2.sandbox-api.*` credential and minted `cwsb_`
//! bearer tokens strictly in parent `cw-metal-worker` host RAM — never inside
//! the guest VM or the unprivileged per-VM supervisor subprocess.

use std::fs;
use std::io;
use std::net::SocketAddr;
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use async_trait::async_trait;
use axum::body::{Body, Bytes};
use axum::http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use codewire_vmm_guest_probe::hosted_control::{
    HOSTED_API_PROXY_MAX_CONNS, HOSTED_API_PROXY_VSOCK_PORT,
};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use serde::{Deserialize, Serialize};
use tokio::net::UnixListener;
use tokio::sync::{Mutex, Semaphore, watch};
use zeroize::Zeroizing;

#[cfg(not(target_os = "linux"))]
use crate::credentials::chown_if_root;

/// Local read-only sandbox identity endpoint served directly by the host proxy.
pub const SANDBOX_API_SELF_PATH: &str = "/_codewire/sandbox/self";
/// Maximum buffered request body size accepted per RPC (16 MiB).
const MAX_REQUEST_BODY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum allowed RPC path length.
const MAX_PATH_BYTES: usize = 256;
/// Brief negative cache when `CODEWIRE_SANDBOX_API_AUTH_ENABLED=false`.
const DISABLED_BACKOFF: Duration = Duration::from_secs(5);
/// Upstream HTTP request timeout matching `pod-runtime` and Envoy.
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Timeout for `WorkspaceBindingService/IssueSandboxApiToken` calls to `:8087`.
const MINT_RPC_TIMEOUT: Duration = Duration::from_secs(10);
/// Connect unary RPC path for minting short-lived `cwsb_` tokens on `:8087`.
const ISSUE_SANDBOX_API_TOKEN_PATH: &str =
    "/codewire.internal.v1.WorkspaceBindingService/IssueSandboxApiToken";

/// Short-lived `cwsb_` grant returned by `IssueSandboxApiToken`.
#[derive(Clone)]
pub struct IssuedSandboxApiToken {
    pub token: Zeroizing<String>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub environment_id: String,
    pub org_id: String,
    pub server_url: String,
    pub capabilities: Vec<String>,
}

/// Why `IssueSandboxApiToken` returned no token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxApiMintError {
    Disabled,
    Unavailable,
}

/// Abstraction over `WorkspaceBindingService/IssueSandboxApiToken` for unit
/// testing without a live control plane.
#[async_trait]
pub trait SandboxApiTokenSource: Send + Sync + 'static {
    async fn issue(&self) -> Result<IssuedSandboxApiToken, SandboxApiMintError>;
}

/// Factory creating a per-VM [`SandboxApiTokenSource`] from its host-only
/// `cwmv2.sandbox-api.<vm_id>.<secret>` token.
pub type TokenSourceFactory =
    Arc<dyn Fn(&str, Zeroizing<String>) -> Result<Arc<dyn SandboxApiTokenSource>> + Send + Sync>;

/// Worker-wide shared upstream `reqwest::Client` cache keyed by target origin.
type SharedUpstreamClients = Arc<Mutex<std::collections::HashMap<String, reqwest::Client>>>;

/// Worker-wide configuration for spawning per-VM `<vsock_socket>_7785` proxies.
#[derive(Clone)]
pub struct MetalApiProxyConfig {
    pub api_addr: Option<SocketAddr>,
    pub extra_roots_pem: Option<Vec<u8>>,
    source_factory: TokenSourceFactory,
    upstream_clients: SharedUpstreamClients,
}

impl MetalApiProxyConfig {
    /// Builds proxy configuration from the worker's environment variables
    /// (`CODEWIRE_WORKSPACE_BINDING_URL`, optional `CODEWIRE_WORKSPACE_BINDING_ADDR`,
    /// optional `CODEWIRE_API_ADDR`, optional `CW_METAL_BINDING_TLS_ROOTS_DIR`,
    /// optional `CW_METAL_COORDINATOR_EXTRA_ROOTS_PATH`). Returns `Ok(None)`
    /// when `CODEWIRE_WORKSPACE_BINDING_URL` is unset or empty.
    pub fn from_env() -> Result<Option<Self>> {
        let Ok(binding_url) = std::env::var("CODEWIRE_WORKSPACE_BINDING_URL") else {
            return Ok(None);
        };
        let binding_url = binding_url.trim().to_owned();
        if binding_url.is_empty() {
            return Ok(None);
        }
        let binding_addr = std::env::var("CODEWIRE_WORKSPACE_BINDING_ADDR")
            .ok()
            .and_then(|raw| raw.trim().parse::<SocketAddr>().ok());
        let api_addr = std::env::var("CODEWIRE_API_ADDR")
            .ok()
            .and_then(|raw| raw.trim().parse::<SocketAddr>().ok());
        let binding_roots_dir = std::env::var("CW_METAL_BINDING_TLS_ROOTS_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| PathBuf::from(v.trim()))
            .unwrap_or_else(|| PathBuf::from("/etc/codewire/binding-roots"));
        let binding_roots_pem = read_optional_roots(&binding_roots_dir.join("ca.crt"))?;
        let extra_roots_pem = std::env::var("CW_METAL_COORDINATOR_EXTRA_ROOTS_PATH")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| read_optional_roots(Path::new(v.trim())))
            .transpose()?
            .flatten();

        // Build one worker-wide pooled HTTP client for `:8087`
        // (`IssueSandboxApiToken`) so spawning N VMs reuses a single TLS/H2
        // connection pool and parses the CA bundle only once.
        let binding_client = WorkspaceBindingTokenSource::build_client(
            &binding_url,
            binding_addr,
            binding_roots_pem.as_deref(),
        )?;
        let endpoint_url = format!(
            "{}{}",
            binding_url.trim_end_matches('/'),
            ISSUE_SANDBOX_API_TOKEN_PATH
        );

        let source_factory: TokenSourceFactory = Arc::new(move |_vm_id, host_token| {
            Ok(Arc::new(WorkspaceBindingTokenSource::with_client(
                binding_client.clone(),
                endpoint_url.clone(),
                host_token,
            )))
        });

        Ok(Some(Self {
            api_addr,
            extra_roots_pem,
            source_factory,
            upstream_clients: Arc::new(Mutex::new(std::collections::HashMap::new())),
        }))
    }

    /// Constructs a proxy configuration backed by a custom token-source
    /// factory (used in tests to wire an in-process mock control plane).
    pub fn with_source_factory(
        api_addr: Option<SocketAddr>,
        extra_roots_pem: Option<Vec<u8>>,
        source_factory: TokenSourceFactory,
    ) -> Self {
        Self {
            api_addr,
            extra_roots_pem,
            source_factory,
            upstream_clients: Arc::new(Mutex::new(std::collections::HashMap::new())),
        }
    }

    fn build_source(
        &self,
        vm_id: &str,
        host_token: Zeroizing<String>,
    ) -> Result<Arc<dyn SandboxApiTokenSource>> {
        (self.source_factory)(vm_id, host_token)
    }
}

/// Active `<vsock_socket>_7785` proxy task bound for one running Metal V2 VM.
/// Dropping or calling [`Self::shutdown`] stops accepting new connections and
/// removes the Unix socket file.
pub struct MetalApiProxyHandle {
    shutdown: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    socket_path: PathBuf,
    remove_socket_on_drop: bool,
}

impl MetalApiProxyHandle {
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn shutdown(mut self) {
        self.remove_socket_on_drop = true;
        let _ = self.shutdown.send(true);
        self.task.abort();
        remove_socket_no_symlink(&self.socket_path);
    }

    /// Stop serving requests without unlinking the underlying Unix socket path
    /// so a holder-owned listening FD (`cw-metal-holder`) remains intact for
    /// the replacement `cw-metal-worker` to re-attach via `ReattachFds`.
    pub fn detach(mut self) {
        self.remove_socket_on_drop = false;
        let _ = self.shutdown.send(true);
        self.task.abort();
    }
}

impl Drop for MetalApiProxyHandle {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
        if self.remove_socket_on_drop {
            remove_socket_no_symlink(&self.socket_path);
        }
    }
}

fn remove_socket_no_symlink(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt as _;
        if let Ok(meta) = fs::symlink_metadata(path)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_socket()
        {
            // Best-effort cleanup of the per-VM hybrid-vsock listener path.
            let _ = fs::remove_file(path);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = fs::remove_file(path);
    }
}

/// Returns the Cloud Hypervisor host-side hybrid-vsock listener path for port
/// `7785`: `<vsock_socket>_7785`.
pub fn host_api_proxy_socket_path(vsock_socket: &Path) -> PathBuf {
    let mut path = vsock_socket.as_os_str().to_owned();
    path.push(format!("_{HOSTED_API_PROXY_VSOCK_PORT}"));
    PathBuf::from(path)
}

/// Binds `<vsock_socket>_7785` with `0600` permissions owned by `(owner_uid,
/// owner_gid)` so only that VM's unprivileged Cloud Hypervisor process can
/// connect to it. Pins the parent directory with `O_NOFOLLOW` and refuses any
/// symlink at the socket path to eliminate root symlink TOCTOU races.
pub fn bind_host_api_proxy_listener(
    vsock_socket: &Path,
    owner_uid: u32,
    owner_gid: u32,
) -> Result<(UnixListener, PathBuf)> {
    let path = host_api_proxy_socket_path(vsock_socket);
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
        use std::os::unix::ffi::OsStrExt as _;

        let parent = path.parent().ok_or_else(|| {
            anyhow::anyhow!("vsock api proxy path has no parent: {}", path.display())
        })?;
        let file_name = path.file_name().ok_or_else(|| {
            anyhow::anyhow!("vsock api proxy path has no filename: {}", path.display())
        })?;
        let parent_cstr = CString::new(parent.as_os_str().as_bytes())
            .with_context(|| format!("invalid NUL in parent path {}", parent.display()))?;
        let name_cstr = CString::new(file_name.as_bytes())
            .with_context(|| format!("invalid NUL in socket name {}", path.display()))?;

        // SAFETY: `parent_cstr` is a valid NUL-terminated path; `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`
        // pins the parent directory fd without following a symlink.
        let raw_parent = unsafe {
            libc::open(
                parent_cstr.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if raw_parent < 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("open parent dir {}", parent.display()));
        }
        // SAFETY: `raw_parent >= 0` is a newly opened directory descriptor.
        let parent_fd = unsafe { OwnedFd::from_raw_fd(raw_parent) };

        // SAFETY: `libc::stat` is a plain C struct where an all-zero bit pattern is valid.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `parent_fd` is valid, `name_cstr` is NUL-terminated, and `st` is writable.
        let stat_rc = unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                name_cstr.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if stat_rc == 0 {
            let file_type = st.st_mode & libc::S_IFMT;
            if file_type == libc::S_IFLNK || file_type != libc::S_IFSOCK {
                anyhow::bail!(
                    "refusing to unlink non-socket or symlink at {}",
                    path.display()
                );
            }
            // SAFETY: verified non-symlink socket relative to pinned `parent_fd`.
            if unsafe { libc::unlinkat(parent_fd.as_raw_fd(), name_cstr.as_ptr(), 0) } != 0 {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("unlink stale {}", path.display()));
            }
        } else {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(err).with_context(|| format!("fstatat {}", path.display()));
            }
        }

        let listener =
            UnixListener::bind(&path).with_context(|| format!("bind {}", path.display()))?;
        // SAFETY: `libc::stat` is a plain C struct where an all-zero bit pattern is valid.
        let mut bound_st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: verify the bound entry via `parent_fd` without following symlinks.
        if unsafe {
            libc::fstatat(
                parent_fd.as_raw_fd(),
                name_cstr.as_ptr(),
                &mut bound_st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } != 0
        {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("fstatat bound {}", path.display()));
        }
        if (bound_st.st_mode & libc::S_IFMT) != libc::S_IFSOCK {
            anyhow::bail!("bound path is not a socket: {}", path.display());
        }
        // SAFETY: `parent_fd` and `name_cstr` are valid; entry was verified as `S_IFSOCK`.
        if unsafe { libc::fchmodat(parent_fd.as_raw_fd(), name_cstr.as_ptr(), 0o600, 0) } != 0 {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("fchmodat 0600 {}", path.display()));
        }
        if crate::fs_guard::is_effective_root() {
            // SAFETY: `AT_SYMLINK_NOFOLLOW` guarantees `fchownat` never follows symlinks.
            if unsafe {
                libc::fchownat(
                    parent_fd.as_raw_fd(),
                    name_cstr.as_ptr(),
                    owner_uid,
                    owner_gid,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } != 0
            {
                return Err(io::Error::last_os_error())
                    .with_context(|| format!("fchownat {}", path.display()));
            }
        }
        Ok((listener, path))
    }
    #[cfg(not(target_os = "linux"))]
    {
        match fs::remove_file(&path) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => {
                return Err(err).with_context(|| format!("remove stale {}", path.display()));
            }
            _ => {}
        }
        let listener =
            UnixListener::bind(&path).with_context(|| format!("bind {}", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("chmod 0600 {}", path.display()))?;
        chown_if_root(&path, owner_uid, owner_gid)
            .map_err(|err| anyhow::anyhow!("chown {}: {err}", path.display()))?;
        Ok((listener, path))
    }
}

/// `SO_PEERCRED` peer UID authorization policy for a VM's `<vsock_socket>_7785`
/// sandbox API proxy listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiProxyPeerPolicy {
    /// Allow the VM's dedicated `owner_uid` (or `root` for host-side probes).
    OwnerOrRoot(u32),
    /// Require an exact UID match with no root exemption.
    Exact(u32),
}

impl ApiProxyPeerPolicy {
    /// Returns `true` when `peer_uid` satisfies this policy.
    pub const fn allows(self, peer_uid: u32) -> bool {
        match self {
            Self::OwnerOrRoot(expected) => peer_uid == expected || peer_uid == 0,
            Self::Exact(expected) => peer_uid == expected,
        }
    }
}

/// Resolve the `SO_PEERCRED` UID allowed to connect to a VM's `vsock:7785`
/// sandbox API proxy: `owner_uid` when running as root, or the current
/// effective UID in unprivileged tests.
pub fn effective_api_proxy_peer_uid(owner_uid: u32) -> u32 {
    if crate::fs_guard::is_effective_root() {
        owner_uid
    } else {
        crate::fs_guard::current_euid()
    }
}

/// Spawns the per-VM host-side `<vsock_socket>_7785` Sandbox API proxy task.
pub fn spawn_vm_api_proxy(
    config: &MetalApiProxyConfig,
    vm_id: &str,
    vsock_socket: &Path,
    owner_uid: u32,
    owner_gid: u32,
    host_token: Zeroizing<String>,
) -> Result<MetalApiProxyHandle> {
    let (listener, socket_path) = bind_host_api_proxy_listener(vsock_socket, owner_uid, owner_gid)?;
    spawn_vm_api_proxy_from_listener(
        config,
        vm_id,
        listener,
        socket_path,
        host_token,
        true,
        Some(ApiProxyPeerPolicy::OwnerOrRoot(
            effective_api_proxy_peer_uid(owner_uid),
        )),
    )
}

/// Spawns the per-VM host-side `<vsock_socket>_7785` Sandbox API proxy task on
/// an already-bound [`UnixListener`] (such as one re-attached from
/// `cw-metal-holder` via `ReattachFds` `SCM_RIGHTS` FD passing).
pub fn spawn_vm_api_proxy_from_listener(
    config: &MetalApiProxyConfig,
    vm_id: &str,
    listener: UnixListener,
    socket_path: PathBuf,
    host_token: Zeroizing<String>,
    remove_socket_on_drop: bool,
    peer_policy: Option<ApiProxyPeerPolicy>,
) -> Result<MetalApiProxyHandle> {
    let source = config.build_source(vm_id, host_token)?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let api_addr = config.api_addr;
    let extra_roots_pem = config.extra_roots_pem.clone();
    let upstream_clients = Arc::clone(&config.upstream_clients);
    let task = tokio::spawn(async move {
        serve_listener_with_pool(
            listener,
            source,
            api_addr,
            extra_roots_pem,
            upstream_clients,
            peer_policy,
            shutdown_rx,
        )
        .await;
    });
    Ok(MetalApiProxyHandle {
        shutdown: shutdown_tx,
        task,
        socket_path,
        remove_socket_on_drop,
    })
}

/// Calls `WorkspaceBindingService/IssueSandboxApiToken` on `:8087` using the
/// host-only `cwmv2.sandbox-api.<vm_id>.<secret>` token over Connect JSON.
pub struct WorkspaceBindingTokenSource {
    client: reqwest::Client,
    endpoint_url: String,
    host_token: Zeroizing<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireIssueSandboxApiTokenResponse {
    #[serde(default)]
    token: String,
    #[serde(default, deserialize_with = "deserialize_i64_or_string")]
    expires_at: i64,
    #[serde(default)]
    environment_id: String,
    #[serde(default)]
    org_id: String,
    #[serde(default)]
    server_url: String,
    #[serde(default)]
    capabilities: Vec<String>,
}

#[derive(Deserialize)]
struct WireConnectError {
    #[serde(default)]
    code: String,
}

fn deserialize_i64_or_string<'de, D>(deserializer: D) -> std::result::Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum IntOrStr {
        Int(i64),
        Str(String),
    }
    match IntOrStr::deserialize(deserializer)? {
        IntOrStr::Int(v) => Ok(v),
        IntOrStr::Str(s) => s.parse::<i64>().map_err(serde::de::Error::custom),
    }
}

impl WorkspaceBindingTokenSource {
    pub fn build_client(
        binding_url: &str,
        binding_addr: Option<SocketAddr>,
        binding_roots_pem: Option<&[u8]>,
    ) -> Result<reqwest::Client> {
        let parsed = reqwest::Url::parse(binding_url)
            .with_context(|| format!("parse binding URL {binding_url:?}"))?;
        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(MINT_RPC_TIMEOUT)
            .timeout(MINT_RPC_TIMEOUT)
            .tcp_nodelay(true)
            .pool_max_idle_per_host(16);
        if let Some(pem) = binding_roots_pem {
            for cert in reqwest::Certificate::from_pem_bundle(pem)
                .context("parse workspace-binding TLS roots")?
            {
                builder = builder.add_root_certificate(cert);
            }
        }
        if let (Some(addr), Some(host)) = (binding_addr, parsed.host_str()) {
            builder = builder.resolve(host, addr);
        }
        builder
            .build()
            .context("build workspace-binding HTTP client")
    }

    pub fn with_client(
        client: reqwest::Client,
        endpoint_url: String,
        host_token: Zeroizing<String>,
    ) -> Self {
        Self {
            client,
            endpoint_url,
            host_token,
        }
    }

    pub fn new(
        binding_url: String,
        binding_addr: Option<SocketAddr>,
        binding_roots_pem: Option<Vec<u8>>,
        host_token: Zeroizing<String>,
    ) -> Result<Self> {
        let client = Self::build_client(&binding_url, binding_addr, binding_roots_pem.as_deref())?;
        let endpoint_url = format!(
            "{}{}",
            binding_url.trim_end_matches('/'),
            ISSUE_SANDBOX_API_TOKEN_PATH
        );
        Ok(Self::with_client(client, endpoint_url, host_token))
    }
}

#[async_trait]
impl SandboxApiTokenSource for WorkspaceBindingTokenSource {
    async fn issue(&self) -> Result<IssuedSandboxApiToken, SandboxApiMintError> {
        let resp = self
            .client
            .post(&self.endpoint_url)
            .header(
                AUTHORIZATION,
                format!("Bearer {}", self.host_token.as_str()),
            )
            .header(CONTENT_TYPE, "application/json")
            .header("connect-protocol-version", "1")
            .body("{}")
            .send()
            .await
            .map_err(|_| SandboxApiMintError::Unavailable)?;

        let status = resp.status();
        let body = resp
            .bytes()
            .await
            .map_err(|_| SandboxApiMintError::Unavailable)?;
        if !status.is_success() {
            if let Ok(err) = serde_json::from_slice::<WireConnectError>(&body)
                && err.code == "failed_precondition"
            {
                return Err(SandboxApiMintError::Disabled);
            }
            return Err(SandboxApiMintError::Unavailable);
        }

        let mut parsed: WireIssueSandboxApiTokenResponse =
            serde_json::from_slice(&body).map_err(|_| SandboxApiMintError::Unavailable)?;
        let token = Zeroizing::new(std::mem::take(&mut parsed.token));
        let now = now_unix_secs();
        if !token.starts_with("cwsb_")
            || parsed.expires_at <= now
            || parsed.environment_id.is_empty()
            || parsed.org_id.is_empty()
            || parsed.server_url.is_empty()
        {
            return Err(SandboxApiMintError::Unavailable);
        }

        Ok(IssuedSandboxApiToken {
            token,
            issued_at: now,
            expires_at: parsed.expires_at,
            environment_id: parsed.environment_id,
            org_id: parsed.org_id,
            server_url: parsed.server_url,
            capabilities: parsed.capabilities,
        })
    }
}

fn read_optional_roots(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) if !bytes.is_empty() => Ok(Some(bytes)),
        Ok(_) => Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("read extra roots {}", path.display())),
    }
}

#[derive(Clone, Debug, Serialize)]
struct SelfContextPayload {
    environment_id: String,
    org_id: String,
    server_url: String,
    capabilities: Vec<String>,
}

struct CachedGrant {
    grant: Option<IssuedSandboxApiToken>,
    disabled_until: Option<Instant>,
}

struct TokenCache {
    source: Arc<dyn SandboxApiTokenSource>,
    state: Mutex<CachedGrant>,
}

impl TokenCache {
    fn new(source: Arc<dyn SandboxApiTokenSource>) -> Self {
        Self {
            source,
            state: Mutex::new(CachedGrant {
                grant: None,
                disabled_until: None,
            }),
        }
    }

    async fn get(&self, force_refresh: bool) -> Result<IssuedSandboxApiToken, SandboxApiMintError> {
        let mut guard = self.state.lock().await;
        let now_unix = now_unix_secs();
        if !force_refresh {
            if let Some(until) = guard.disabled_until
                && Instant::now() < until
            {
                return Err(SandboxApiMintError::Disabled);
            }
            if let Some(grant) = guard.grant.as_ref()
                && !is_stale(grant, now_unix)
            {
                return Ok(grant.clone());
            }
        }
        match self.source.issue().await {
            Ok(fresh) => {
                guard.disabled_until = None;
                guard.grant = Some(fresh.clone());
                Ok(fresh)
            }
            Err(SandboxApiMintError::Disabled) => {
                guard.grant = None;
                guard.disabled_until = Some(Instant::now() + DISABLED_BACKOFF);
                Err(SandboxApiMintError::Disabled)
            }
            Err(SandboxApiMintError::Unavailable) => {
                if !force_refresh
                    && let Some(grant) = guard.grant.as_ref()
                    && grant.expires_at > now_unix + 5
                {
                    return Ok(grant.clone());
                }
                guard.grant = None;
                Err(SandboxApiMintError::Unavailable)
            }
        }
    }

    async fn invalidate(&self) {
        let mut guard = self.state.lock().await;
        guard.grant = None;
    }
}

fn is_stale(grant: &IssuedSandboxApiToken, now_unix: i64) -> bool {
    let lifetime = grant.expires_at.saturating_sub(grant.issued_at).max(1);
    let stale_at = grant.issued_at.saturating_add(lifetime / 2);
    now_unix >= stale_at || grant.expires_at <= now_unix + 5
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

#[derive(Clone)]
struct ProxyState {
    tokens: Arc<TokenCache>,
    api_addr: Option<SocketAddr>,
    extra_roots_pem: Option<Vec<u8>>,
    upstream_clients: SharedUpstreamClients,
}

impl ProxyState {
    fn new(
        source: Arc<dyn SandboxApiTokenSource>,
        api_addr: Option<SocketAddr>,
        extra_roots_pem: Option<Vec<u8>>,
        upstream_clients: SharedUpstreamClients,
    ) -> Self {
        Self {
            tokens: Arc::new(TokenCache::new(source)),
            api_addr,
            extra_roots_pem,
            upstream_clients,
        }
    }

    async fn client_for(
        &self,
        base_url: &reqwest::Url,
    ) -> Result<(reqwest::Client, String), String> {
        let scheme = base_url.scheme();
        let host = base_url
            .host_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| "sandbox server URL has no host".to_owned())?;
        let (target_origin, resolve_override) = match self.api_addr {
            Some(addr) => {
                let effective_scheme = if addr.port() == 443 { "https" } else { scheme };
                let origin = match (effective_scheme, addr.port()) {
                    ("https", 443) | ("http", 80) => format!("{effective_scheme}://{host}"),
                    (_, port) => format!("{effective_scheme}://{host}:{port}"),
                };
                (origin, Some((host.to_owned(), addr)))
            }
            None => (base_url.origin().ascii_serialization(), None),
        };

        let mut guard = self.upstream_clients.lock().await;
        if let Some(client) = guard.get(&target_origin) {
            return Ok((client.clone(), target_origin));
        }

        let mut builder = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(UPSTREAM_CONNECT_TIMEOUT)
            .timeout(UPSTREAM_CONNECT_TIMEOUT)
            .tcp_nodelay(true)
            .pool_max_idle_per_host(32);
        if target_origin.starts_with("http://") {
            builder = builder.http2_prior_knowledge();
        }
        if let Some(pem) = self.extra_roots_pem.as_deref() {
            for cert in reqwest::Certificate::from_pem_bundle(pem)
                .map_err(|e| format!("parse deployment extra roots: {e}"))?
            {
                builder = builder.add_root_certificate(cert);
            }
        }
        if let Some((resolve_host, addr)) = resolve_override {
            builder = builder.resolve(&resolve_host, addr);
        }
        let client = builder
            .build()
            .map_err(|e| format!("build upstream HTTP client: {e}"))?;
        guard.insert(target_origin.clone(), client.clone());
        Ok((client, target_origin))
    }
}

/// Serves HTTP/1.1 + HTTP/2 (`h2c`) sandbox API requests on `listener` until
/// `shutdown` becomes `true`.
pub async fn serve_listener(
    listener: UnixListener,
    source: Arc<dyn SandboxApiTokenSource>,
    api_addr: Option<SocketAddr>,
    extra_roots_pem: Option<Vec<u8>>,
    shutdown: watch::Receiver<bool>,
) {
    serve_listener_with_pool(
        listener,
        source,
        api_addr,
        extra_roots_pem,
        Arc::new(Mutex::new(std::collections::HashMap::new())),
        None,
        shutdown,
    )
    .await;
}

async fn serve_listener_with_pool(
    listener: UnixListener,
    source: Arc<dyn SandboxApiTokenSource>,
    api_addr: Option<SocketAddr>,
    extra_roots_pem: Option<Vec<u8>>,
    upstream_clients: SharedUpstreamClients,
    peer_policy: Option<ApiProxyPeerPolicy>,
    mut shutdown: watch::Receiver<bool>,
) {
    let state = Arc::new(ProxyState::new(
        source,
        api_addr,
        extra_roots_pem,
        upstream_clients,
    ));
    let permits = Arc::new(Semaphore::new(HOSTED_API_PROXY_MAX_CONNS));

    loop {
        let accepted = tokio::select! {
            _ = shutdown.wait_for(|stopped| *stopped) => break,
            res = listener.accept() => res,
        };
        let Ok((stream, _)) = accepted else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        #[cfg(target_os = "linux")]
        if let Some(policy) = peer_policy {
            match stream.peer_cred() {
                Ok(cred) if policy.allows(cred.uid()) => {}
                Ok(cred) => {
                    tracing::warn!(
                        peer_uid = cred.uid(),
                        ?policy,
                        "rejected unauthorized SO_PEERCRED uid on vsock:7785 api proxy"
                    );
                    drop(stream);
                    continue;
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        ?policy,
                        "failed reading SO_PEERCRED on vsock:7785 api proxy; rejecting connection"
                    );
                    drop(stream);
                    continue;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        let _ = peer_policy;
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let state = Arc::clone(&state);
        let mut conn_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let io = TokioIo::new(stream);
            let builder = auto::Builder::new(TokioExecutor::new());
            let service = service_fn(move |req: Request<Incoming>| {
                let state = Arc::clone(&state);
                async move { Ok::<_, std::convert::Infallible>(handle_request(state, req).await) }
            });
            let conn = builder.serve_connection(io, service);
            tokio::pin!(conn);
            tokio::select! {
                _ = conn_shutdown.wait_for(|stopped| *stopped) => {
                    conn.as_mut().graceful_shutdown();
                }
                _ = &mut conn => {}
            }
        });
    }
}

async fn handle_request(state: Arc<ProxyState>, req: Request<Incoming>) -> Response<Body> {
    let method = req.method().clone();
    let uri = req.uri().clone();
    let path = uri.path();

    if method == Method::GET && path == SANDBOX_API_SELF_PATH && uri.query().is_none() {
        return handle_self_context(&state).await;
    }

    if method != Method::POST || uri.query().is_some() || !is_allowed_rpc_path(path) {
        return json_error(
            StatusCode::FORBIDDEN,
            "permission_denied",
            "path not allowed on sandbox API socket",
        );
    }

    let guest_headers = req.headers().clone();
    let body = Body::new(req.into_body());
    let body_bytes = match axum::body::to_bytes(body, MAX_REQUEST_BODY_BYTES).await {
        Ok(bytes) => bytes,
        Err(_) => {
            return json_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "resource_exhausted",
                "sandbox API request body exceeds limit",
            );
        }
    };

    forward_with_retry(&state, path, &guest_headers, body_bytes).await
}

async fn handle_self_context(state: &ProxyState) -> Response<Body> {
    let grant = match state.tokens.get(false).await {
        Ok(grant) => grant,
        Err(SandboxApiMintError::Disabled) => {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "failed_precondition",
                "in-sandbox API authentication is not enabled for this sandbox",
            );
        }
        Err(SandboxApiMintError::Unavailable) => {
            return json_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "unavailable",
                "sandbox API authentication is temporarily unavailable",
            );
        }
    };
    let payload = SelfContextPayload {
        environment_id: grant.environment_id,
        org_id: grant.org_id,
        server_url: grant.server_url,
        capabilities: grant.capabilities,
    };
    let bytes = match serde_json::to_vec(&payload) {
        Ok(bytes) => Bytes::from(bytes),
        Err(_) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "encode sandbox self context",
            );
        }
    };
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn forward_with_retry(
    state: &ProxyState,
    path: &str,
    guest_headers: &HeaderMap,
    body_bytes: Bytes,
) -> Response<Body> {
    for attempt in 0..2 {
        let force_refresh = attempt > 0;
        let grant = match state.tokens.get(force_refresh).await {
            Ok(grant) => grant,
            Err(SandboxApiMintError::Disabled) => {
                return json_error(
                    StatusCode::FORBIDDEN,
                    "failed_precondition",
                    "in-sandbox API authentication is not enabled for this sandbox",
                );
            }
            Err(SandboxApiMintError::Unavailable) => {
                return json_error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "unavailable",
                    "sandbox API authentication is temporarily unavailable",
                );
            }
        };

        let Ok(base_url) = reqwest::Url::parse(&grant.server_url) else {
            return json_error(
                StatusCode::BAD_GATEWAY,
                "unavailable",
                "sandbox server URL is invalid",
            );
        };
        let (client, target_origin) = match state.client_for(&base_url).await {
            Ok(pair) => pair,
            Err(message) => {
                tracing::warn!(error = %message, "metal-worker API proxy upstream client failed");
                return json_error(StatusCode::BAD_GATEWAY, "unavailable", &message);
            }
        };
        let upstream_url = format!("{target_origin}{path}");
        let mut headers = sanitized_request_headers(guest_headers);
        let Ok(bearer) = HeaderValue::from_str(&format!("Bearer {}", grant.token.as_str())) else {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal",
                "invalid sandbox token header",
            );
        };
        headers.insert(AUTHORIZATION, bearer);

        let upstream = match client
            .post(&upstream_url)
            .headers(headers)
            .body(body_bytes.clone())
            .send()
            .await
        {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    path,
                    "metal-worker sandbox API proxy upstream request failed"
                );
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "unavailable",
                    "could not reach the Codewire API",
                );
            }
        };

        let status = upstream.status();
        if status == StatusCode::UNAUTHORIZED && attempt == 0 {
            state.tokens.invalidate().await;
            continue;
        }
        let upstream_headers = upstream.headers().clone();
        let resp_bytes = match upstream.bytes().await {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    path,
                    "metal-worker sandbox API proxy failed reading upstream body"
                );
                return json_error(
                    StatusCode::BAD_GATEWAY,
                    "unavailable",
                    "failed reading response from Codewire API",
                );
            }
        };

        let mut response = Response::new(Body::from(resp_bytes));
        *response.status_mut() = status;
        for (name, value) in &upstream_headers {
            if !is_hop_by_hop(name) {
                response.headers_mut().append(name.clone(), value.clone());
            }
        }
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        return response;
    }

    json_error(
        StatusCode::UNAUTHORIZED,
        "unauthenticated",
        "sandbox API token was refused",
    )
}

/// Strict allowlist for Connect/gRPC RPC paths forwarded from the guest.
pub fn is_allowed_rpc_path(path: &str) -> bool {
    if path.len() > MAX_PATH_BYTES || !path.starts_with("/codewire.v1.") {
        return false;
    }
    if path.contains("..") || path.contains("//") || path.contains('%') || path.contains('\\') {
        return false;
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return false;
    }
    path.bytes().filter(|&b| b == b'/').count() == 2 && !path.ends_with('/')
}

/// Strips guest-controlled auth, cookie, host, forwarding, hop-by-hop, and
/// internal `x-codewire-*` headers before forwarding upstream.
pub fn sanitized_request_headers(guest: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in guest {
        let lower = name.as_str();
        if is_hop_by_hop(name)
            || lower == "authorization"
            || lower == "proxy-authorization"
            || lower == "cookie"
            || lower == "host"
            || lower == "forwarded"
            || lower.starts_with("x-forwarded-")
            || lower.starts_with("x-codewire-")
            || lower == "x-real-ip"
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response<Body> {
    let body = serde_json::json!({
        "code": code,
        "message": message,
    })
    .to_string();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::Router;
    use axum::routing::post;

    use super::*;

    struct CountingSource {
        server_url: String,
        calls: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl SandboxApiTokenSource for CountingSource {
        async fn issue(&self) -> Result<IssuedSandboxApiToken, SandboxApiMintError> {
            let n = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            let now = now_unix_secs();
            Ok(IssuedSandboxApiToken {
                token: Zeroizing::new(format!("cwsb_metal_token_{n}")),
                issued_at: now,
                expires_at: now + 300,
                environment_id: "env-metal-1".into(),
                org_id: "org-metal-1".into(),
                server_url: self.server_url.clone(),
                capabilities: vec!["self-read".into()],
            })
        }
    }

    #[test]
    fn rpc_path_allowlist_matches_pod_runtime_parity() {
        assert!(is_allowed_rpc_path(
            "/codewire.v1.EnvironmentService/GetEnvironment"
        ));
        assert!(is_allowed_rpc_path("/codewire.v1.PortService/ListPorts"));

        for rejected in [
            "/",
            "/oauth/token",
            "/codewire.admin.v1.AdminService/GetOverview",
            "/codewire.internal.v1.WorkspaceBindingService/IssueSandboxApiToken",
            "/codewire.v1.EnvironmentService/GetEnvironment/extra",
            "/codewire.v1.EnvironmentService/..%2fadmin",
            "/codewire.v1.EnvironmentService/",
            "/codewire.v1.EnvironmentService",
        ] {
            assert!(!is_allowed_rpc_path(rejected), "should reject {rejected}");
        }
    }

    #[tokio::test]
    async fn metal_vsock_7785_proxy_serves_self_strips_headers_rejects_bad_paths_and_refreshes() {
        let upstream_calls = Arc::new(AtomicUsize::new(0));
        let seen_auth = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_cookie = Arc::new(Mutex::new(Vec::<bool>::new()));

        let uc = Arc::clone(&upstream_calls);
        let sa = Arc::clone(&seen_auth);
        let sc = Arc::clone(&seen_cookie);
        let app = Router::new().route(
            "/codewire.v1.EnvironmentService/GetEnvironment",
            post(move |headers: HeaderMap| {
                let uc = Arc::clone(&uc);
                let sa = Arc::clone(&sa);
                let sc = Arc::clone(&sc);
                async move {
                    let call = uc.fetch_add(1, Ordering::SeqCst);
                    let auth = headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default()
                        .to_owned();
                    sa.lock().await.push(auth);
                    sc.lock().await.push(headers.contains_key("cookie"));
                    if call == 0 {
                        (StatusCode::UNAUTHORIZED, r#"{"code":"unauthenticated"}"#)
                    } else {
                        (StatusCode::OK, r#"{"ok":true}"#)
                    }
                }
            }),
        );

        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock upstream");
        let addr = tcp.local_addr().expect("local addr");
        let server_task = tokio::spawn(async move {
            axum::serve(tcp, app).await.expect("serve mock upstream");
        });

        let dir = tempfile::tempdir().expect("tempdir");
        let vsock_socket = dir.path().join("vsock.sock");
        let mint_calls = Arc::new(AtomicUsize::new(0));
        let server_url = format!("http://127.0.0.1:{}", addr.port());
        let calls_for_factory = Arc::clone(&mint_calls);
        let cfg = MetalApiProxyConfig::with_source_factory(
            None,
            None,
            Arc::new(move |_vm_id, _tok| {
                Ok(Arc::new(CountingSource {
                    server_url: server_url.clone(),
                    calls: Arc::clone(&calls_for_factory),
                }))
            }),
        );

        let handle = spawn_vm_api_proxy(
            &cfg,
            "sandbox-metal-1",
            &vsock_socket,
            0,
            0,
            Zeroizing::new("cwmv2.sandbox-api.sandbox-metal-1.secret".into()),
        )
        .expect("spawn vsock:7785 proxy");
        let expected_path = dir.path().join("vsock.sock_7785");
        assert_eq!(handle.socket_path(), expected_path.as_path());
        assert!(expected_path.exists());

        let client = reqwest::Client::builder()
            .unix_socket(expected_path.clone())
            .no_proxy()
            .build()
            .expect("unix client");

        // 1. Self context endpoint returns live metadata from mint grant.
        let self_resp = client
            .get(format!("http://localhost{SANDBOX_API_SELF_PATH}"))
            .send()
            .await
            .expect("self context");
        assert_eq!(self_resp.status(), StatusCode::OK);
        let self_json: serde_json::Value = self_resp.json().await.expect("parse self json");
        assert_eq!(self_json["environment_id"], "env-metal-1");
        assert_eq!(self_json["org_id"], "org-metal-1");
        assert_eq!(self_json["capabilities"], serde_json::json!(["self-read"]));

        // 2. Non-v1 path is rejected locally with 403 without calling upstream.
        let denied = client
            .post("http://localhost/codewire.admin.v1.AdminService/GetOverview")
            .body("{}")
            .send()
            .await
            .expect("denied admin call");
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 0);

        // 3. Allowed v1 call strips forged auth/cookie, refreshes once on 401,
        // and succeeds with the host-injected cwsb_ token.
        let rpc_resp = client
            .post("http://localhost/codewire.v1.EnvironmentService/GetEnvironment")
            .header("authorization", "Bearer guest-forged")
            .header("cookie", "codewire.session_token=stolen")
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .expect("rpc call");
        assert_eq!(rpc_resp.status(), StatusCode::OK);
        assert_eq!(mint_calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            *seen_auth.lock().await,
            vec!["Bearer cwsb_metal_token_1", "Bearer cwsb_metal_token_2"]
        );
        assert_eq!(*seen_cookie.lock().await, vec![false, false]);

        handle.shutdown();
        assert!(!expected_path.exists());
        server_task.abort();
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn bind_host_api_proxy_listener_refuses_symlink_and_rejects_mismatched_so_peercred() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"untouched").expect("write victim");
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).expect("chmod victim");

        let vsock_socket = dir.path().join("vsock.sock");
        let symlink_path = host_api_proxy_socket_path(&vsock_socket);
        std::os::unix::fs::symlink(&victim, &symlink_path).expect("symlink");

        let err = bind_host_api_proxy_listener(&vsock_socket, 200_000, 200_000)
            .expect_err("must refuse symlink at vsock.sock_7785");
        assert!(
            err.to_string().contains("symlink"),
            "unexpected error: {err:#}"
        );
        assert_eq!(fs::read(&victim).expect("read victim"), b"untouched");
        assert_eq!(
            fs::metadata(&victim).expect("meta").permissions().mode() & 0o777,
            0o644
        );
        fs::remove_file(&symlink_path).expect("remove test symlink");

        // Now bind a real listener with a deliberately mismatched SO_PEERCRED
        // allowed UID and verify our connection is immediately closed/rejected.
        let (listener, sock_path) =
            bind_host_api_proxy_listener(&vsock_socket, 200_000, 200_000).expect("bind");
        let cfg = MetalApiProxyConfig::with_source_factory(
            None,
            None,
            Arc::new(|_vm_id, _tok| {
                Ok(Arc::new(CountingSource {
                    server_url: "http://127.0.0.1:1".to_owned(),
                    calls: Arc::new(AtomicUsize::new(0)),
                }))
            }),
        );
        // Verify OwnerOrRoot policy semantics for cross-tenant UID rejection.
        assert!(ApiProxyPeerPolicy::OwnerOrRoot(200_000).allows(200_000));
        assert!(ApiProxyPeerPolicy::OwnerOrRoot(200_000).allows(0));
        assert!(!ApiProxyPeerPolicy::OwnerOrRoot(200_000).allows(200_001));

        let mismatched_uid = crate::fs_guard::current_euid().saturating_add(1);
        let handle = spawn_vm_api_proxy_from_listener(
            &cfg,
            "sandbox-peercred-test",
            listener,
            sock_path.clone(),
            Zeroizing::new("cwmv2.sandbox-api.test.secret".into()),
            true,
            Some(ApiProxyPeerPolicy::Exact(mismatched_uid)),
        )
        .expect("spawn proxy with mismatched peer uid");

        let client = reqwest::Client::builder()
            .unix_socket(sock_path)
            .no_proxy()
            .build()
            .expect("unix client");
        let res = client
            .get(format!("http://localhost{SANDBOX_API_SELF_PATH}"))
            .send()
            .await;
        assert!(
            res.is_err(),
            "connection with mismatched SO_PEERCRED UID must be rejected"
        );
        handle.shutdown();
    }
}
