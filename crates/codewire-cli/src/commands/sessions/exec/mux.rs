//! Short-lived per-environment local tailnet SSH multiplexer for `cw exec`
//! (#6790).
//!
//! Back-to-back `cw --cloud exec` calls reuse one live `EnvironmentTailnet`
//! connection over an owner-only Unix socket (`0600` inside a `0700`
//! `PrivateRoot` from `codewire_local_vmm::socket_dir`), opening one SSH exec
//! channel per command while WireGuard upgrades in place from DERP to direct
//! UDP.
//!
//! Safety boundaries:
//! - Both client and worker verify `PrivateRoot` ownership/permissions and OS
//!   peer credentials (`peer_cred()?.uid() == current_uid()`) before exchanging
//!   any frame, plus constant-time verification of `auth_digest_hex` (which
//!   hashes the OAuth credentials file contents or static bearer token).
//! - Enforces both a 60 s idle timeout and a hard 60 s max-age from connection
//!   establishment (`SPEC.md` "Authority reuse limits"), retiring the socket so
//!   new commands open a fresh session while active channels drain cleanly.
//! - Each warm channel open spawns an off-critical-path coordinator `EXEC`
//!   access touch so Sandbox audit counts and `last` timestamps stay exact
//!   (#6189, #6775) and mid-window revocations close the mux immediately.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use codewire_client::tailnet_session::{EnvironmentTailnet, ShellEvent};
use codewire_cw_release::sha256::Sha256;
use codewire_local_vmm::socket_dir::{
    PrivateRoot, SocketIdentity, current_uid, set_socket_private,
};
use codewire_proto::codewire::v1::{RunRequest, RunResponse, run_request, run_response};
use rustix::fs::{FlockOperation, Mode};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex as AsyncMutex, Notify, OnceCell};
use zeroize::Zeroizing;

use super::{ExecArgs, RunStream, declared_working_dir, drive, run_start, ssh_line};
use crate::commands::{codewire_client, display_client_error};
use crate::config::{self, ResolvedPlatformConfig};

const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_IDLE_TIMEOUT: Duration = DEFAULT_IDLE_TIMEOUT;
const HARD_MAX_LIFETIME: Duration = Duration::from_secs(60);
const SOCKET_WATCH_INTERVAL: Duration = Duration::from_secs(1);
const WARM_AUDIT_TIMEOUT: Duration = Duration::from_secs(5);
const BOOTSTRAP_MAX_BYTES: usize = 64 * 1024;
const BOOTSTRAP_READ_LIMIT: u64 = 64 * 1024 + 1;
const MAX_FRAME_BYTES: usize = 1024 * 1024;
const SPAWN_READY_TIMEOUT: Duration = Duration::from_secs(5);
const MUX_SOCKET_PREFIX: &str = "xmux-";

const TAG_OPEN: u8 = 0x01;
const TAG_STDIN: u8 = 0x02;
const TAG_CLOSE_STDIN: u8 = 0x03;
const TAG_RESIZE: u8 = 0x04;

const TAG_STARTED: u8 = 0x11;
const TAG_STDOUT: u8 = 0x12;
const TAG_STDERR: u8 = 0x13;
const TAG_EXIT: u8 = 0x14;
const TAG_UNAVAILABLE: u8 = 0x15;
const TAG_ERROR: u8 = 0x16;
const TAG_CONNECT_FAILED: u8 = 0x17;

const ALLOWED_WORKER_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "XDG_RUNTIME_DIR",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CW_TAILNET_PEER_TIMEOUT",
    "CW_TAILNET_DIAL_TIMEOUT",
    "CW_TAILNET_DIRECT_WAIT",
    "CW_EXEC_MUX_IDLE",
    "CW_EXEC_MUX_MAX_AGE",
];

#[derive(Serialize, Deserialize)]
struct MuxBootstrap {
    config_dir: PathBuf,
    socket_path: PathBuf,
    server_url: String,
    org_id: String,
    environment_id: String,
    auth_digest_hex: String,
    oauth_credentials_path: Option<PathBuf>,
    session_token: Zeroizing<String>,
    used_config_token: bool,
}

#[derive(Serialize, Deserialize)]
struct MuxOpenRequest {
    auth_digest_hex: String,
    workdir: Option<String>,
    env: BTreeMap<String, String>,
    command: Vec<String>,
    allocate_tty: bool,
    term: String,
    columns: u32,
    rows: u32,
}

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct MuxConnectFailure {
    hard_refusal: bool,
    not_running_refusal: bool,
    message: String,
    next_step: Option<String>,
}

impl MuxConnectFailure {
    fn from_connect_error(error: anyhow::Error) -> Self {
        match crate::commands::refusal::coordinator_answer(&error) {
            Some(answer) if !crate::commands::refusal::is_refusal(&answer) => Self {
                hard_refusal: true,
                not_running_refusal: false,
                next_step: crate::error_report::next_step(&answer),
                message: format!("{answer:#}"),
            },
            Some(answer) => Self {
                hard_refusal: false,
                not_running_refusal: true,
                next_step: crate::error_report::next_step(&answer),
                message: format!("{answer:#}"),
            },
            None => Self {
                hard_refusal: false,
                not_running_refusal: false,
                next_step: crate::error_report::next_step(&error),
                message: format!("{error:#}"),
            },
        }
    }

    pub(crate) async fn explain(
        self,
        client: &codewire_client::CodewireClient,
        org_id: &str,
        environment_id: &str,
        given: Option<&str>,
    ) -> anyhow::Error {
        let attach_step = |err: anyhow::Error, step: Option<String>| match step {
            Some(step) => crate::error_report::with_next_step(err, step),
            None => err,
        };
        if self.hard_refusal {
            return attach_step(anyhow::anyhow!("{}", self.message), self.next_step);
        }
        let base = if self.not_running_refusal {
            crate::commands::refusal::typed(codewire_client::ClientError::new(
                codewire_client::ErrorCode::FailedPrecondition,
                "environment must be running",
            ))
        } else {
            attach_step(anyhow::anyhow!("{}", self.message), self.next_step)
        };
        crate::commands::explain_by_state(client, org_id, environment_id, given, base).await
    }
}

pub(crate) enum MuxOutcome {
    Executed(i32),
    ConnectFailed(MuxConnectFailure),
    Fallback,
}

/// Remove all `cw exec` mux sockets and cached target names belonging to
/// `config_dir` (called on `cw login` and `cw logout`). Workers notice their
/// unlinked socket identity and exit cleanly.
pub(crate) fn forget_all(config_dir: &Path) {
    super::name_cache::forget_all(config_dir);
    let dir = codewire_local_vmm::socket_dir::predicted(config_dir);
    let Ok(root) = PrivateRoot::open(&dir) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if let Some(text) = name.to_str()
            && text.starts_with(MUX_SOCKET_PREFIX)
        {
            // Best-effort logout/login socket cleanup; concurrent removal is benign.
            let _ = root.remove_private_socket(Path::new(text));
        }
    }
}

/// Whether a warm mux socket file currently exists for this target and auth
/// context. Used to widen the fast path for unplaced `cw exec` without
/// risking local-vs-cloud ambiguity on cold runs.
pub(super) fn has_warm_socket(
    config_dir: &Path,
    platform: &ResolvedPlatformConfig,
    org_id: &str,
    environment_id: &str,
) -> bool {
    if !mux_enabled() {
        return false;
    }
    let Some(digest) = auth_digest_hex(
        config_dir,
        &platform.server_url,
        org_id,
        environment_id,
        platform,
    ) else {
        return false;
    };
    let dir = codewire_local_vmm::socket_dir::predicted(config_dir);
    PrivateRoot::open(&dir).is_ok() && dir.join(socket_name(&digest)).exists()
}

pub(super) fn mux_enabled() -> bool {
    if std::env::var_os("CW_DERP_ONLY").is_some()
        || std::env::var_os("CW_TAILNET_SUPPRESS_PEER_DIRECT_UDP").is_some()
        || std::env::var_os("CW_TAILNET_EXPECTED_TRANSPORT").is_some_and(|value| !value.is_empty())
    {
        return false;
    }
    match std::env::var("CW_EXEC_MUX") {
        Ok(value) => !matches!(
            value.trim().to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
        Err(_) => true,
    }
}

fn idle_timeout() -> Duration {
    configured_duration("CW_EXEC_MUX_IDLE", DEFAULT_IDLE_TIMEOUT, MAX_IDLE_TIMEOUT)
}

fn max_lifetime() -> Duration {
    configured_duration("CW_EXEC_MUX_MAX_AGE", HARD_MAX_LIFETIME, HARD_MAX_LIFETIME)
}

fn configured_duration(var: &str, default: Duration, ceiling: Duration) -> Duration {
    std::env::var(var)
        .ok()
        .and_then(|raw| parse_duration(&raw))
        .filter(|duration| !duration.is_zero())
        .map(|duration| duration.min(ceiling))
        .unwrap_or(default)
}

fn parse_duration(raw: &str) -> Option<Duration> {
    let raw = raw.trim();
    if let Some(ms) = raw.strip_suffix("ms") {
        ms.trim().parse::<u64>().ok().map(Duration::from_millis)
    } else if let Some(secs) = raw.strip_suffix('s') {
        secs.trim().parse::<u64>().ok().map(Duration::from_secs)
    } else {
        raw.parse::<u64>().ok().map(Duration::from_secs)
    }
}

fn auth_digest_hex(
    config_dir: &Path,
    server_url: &str,
    org_id: &str,
    environment_id: &str,
    platform: &ResolvedPlatformConfig,
) -> Option<String> {
    let normalized_server = config::normalize_server_url(server_url);
    let account_bytes = std::fs::read(config_dir.join(config::ACCOUNT_FILE)).unwrap_or_default();
    let account_hash = format!("{:x}", Sha256::digest(&account_bytes));
    let auth_part = match &platform.oauth_credentials_path {
        Some(path) => {
            let oauth_bytes = Zeroizing::new(std::fs::read(path).ok()?);
            let oauth_hash = format!("{:x}", Sha256::digest(&oauth_bytes));
            format!(
                "oauth:{}:{account_hash}:{oauth_hash}:{}",
                path.display(),
                platform.session_token
            )
        }
        None => format!(
            "token:{}:{}",
            platform.used_config_token, platform.session_token
        ),
    };
    let material = Zeroizing::new(format!(
        "cw-exec-mux-v1\0{}\0{normalized_server}\0{org_id}\0{environment_id}\0{auth_part}",
        config_dir.display()
    ));
    Some(format!("{:x}", Sha256::digest(material.as_bytes())))
}

fn socket_name(digest_hex: &str) -> String {
    let short = &digest_hex[..24.min(digest_hex.len())];
    format!("{MUX_SOCKET_PREFIX}{short}.sock")
}

fn lock_name(digest_hex: &str) -> String {
    let short = &digest_hex[..24.min(digest_hex.len())];
    format!(".{MUX_SOCKET_PREFIX}{short}.lock")
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn debug_mux(phase: &str, started: Instant) {
    if std::env::var_os("CW_DEBUG_TAILNET").is_some() {
        eprintln!(
            "cw tailnet: phase={phase} elapsed_ms={}",
            started.elapsed().as_millis()
        );
    }
}

fn stream_belongs_to_uid(stream: &UnixStream, expected_uid: u32) -> bool {
    stream
        .peer_cred()
        .is_ok_and(|cred| cred.uid() == expected_uid)
}

async fn connect_verified_owner_socket(
    dir: &Path,
    file_name: &str,
) -> Option<(PrivateRoot, UnixStream)> {
    let root = PrivateRoot::open(dir).ok()?;
    let stream = UnixStream::connect(dir.join(file_name)).await.ok()?;
    if !stream_belongs_to_uid(&stream, current_uid()) {
        return None;
    }
    Some((root, stream))
}

fn ensure_private_config_dir(config_dir: &Path) -> io::Result<()> {
    if !config_dir.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(config_dir)?;
    }
    Ok(())
}

fn acquire_spawn_lock(dir: &Path, lock_file: &str) -> io::Result<std::fs::File> {
    let _ = PrivateRoot::open(dir).map_err(io::Error::other)?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join(lock_file))?;
    rustix::fs::flock(&file, FlockOperation::LockExclusive).map_err(io::Error::from)?;
    Ok(file)
}

/// Try running `args` through an existing or newly spawned local mux worker.
pub(super) async fn try_exec_via_mux(
    config_dir: &Path,
    platform: &ResolvedPlatformConfig,
    org_id: &str,
    environment_id: &str,
    args: &ExecArgs,
    env: &BTreeMap<String, String>,
) -> anyhow::Result<MuxOutcome> {
    if !mux_enabled() {
        return Ok(MuxOutcome::Fallback);
    }
    let Some(digest) = auth_digest_hex(
        config_dir,
        &platform.server_url,
        org_id,
        environment_id,
        platform,
    ) else {
        return Ok(MuxOutcome::Fallback);
    };
    let sock_file = socket_name(&digest);
    let predicted_dir = codewire_local_vmm::socket_dir::predicted(config_dir);

    let hit_started = Instant::now();
    if let Some((root, stream)) = connect_verified_owner_socket(&predicted_dir, &sock_file).await {
        match run_over_mux_stream(stream, &digest, args, env).await? {
            MuxAttempt::StartedAndFinished(code) => {
                debug_mux("mux_hit", hit_started);
                return Ok(MuxOutcome::Executed(code));
            }
            MuxAttempt::ConnectFailed(failure) => {
                // Stale failed worker socket cleanup; worker also unlinks on exit.
                let _ = root.remove_private_socket(Path::new(&sock_file));
                return Ok(MuxOutcome::ConnectFailed(failure));
            }
            MuxAttempt::Unavailable => {
                // Retired or closed worker socket cleanup before spawning its replacement.
                let _ = root.remove_private_socket(Path::new(&sock_file));
            }
        }
    }

    let spawn_started = Instant::now();
    if ensure_private_config_dir(config_dir).is_err() {
        return Ok(MuxOutcome::Fallback);
    }
    let Ok(prepared_dir) = codewire_local_vmm::socket_dir::prepare(config_dir) else {
        return Ok(MuxOutcome::Fallback);
    };

    // Serialize cold worker creation per target so concurrent callers share one
    // worker instead of superseding each other's newly bound socket.
    let spawn_stream = {
        let lock_file = lock_name(&digest);
        let dir_for_lock = prepared_dir.clone();
        let lock_guard =
            tokio::task::spawn_blocking(move || acquire_spawn_lock(&dir_for_lock, &lock_file))
                .await
                .ok()
                .and_then(Result::ok);
        if let Some((_, existing)) = connect_verified_owner_socket(&prepared_dir, &sock_file).await
        {
            drop(lock_guard);
            existing
        } else {
            let sock_path = prepared_dir.join(&sock_file);
            if spawn_mux_worker(
                config_dir,
                &sock_path,
                &digest,
                platform,
                org_id,
                environment_id,
            )
            .await
            .is_err()
            {
                return Ok(MuxOutcome::Fallback);
            }
            let Some((_, fresh)) = connect_verified_owner_socket(&prepared_dir, &sock_file).await
            else {
                return Ok(MuxOutcome::Fallback);
            };
            drop(lock_guard);
            fresh
        }
    };

    match run_over_mux_stream(spawn_stream, &digest, args, env).await? {
        MuxAttempt::StartedAndFinished(code) => {
            debug_mux("mux_cold", spawn_started);
            Ok(MuxOutcome::Executed(code))
        }
        MuxAttempt::ConnectFailed(failure) => Ok(MuxOutcome::ConnectFailed(failure)),
        MuxAttempt::Unavailable => Ok(MuxOutcome::Fallback),
    }
}

enum MuxAttempt {
    StartedAndFinished(i32),
    ConnectFailed(MuxConnectFailure),
    Unavailable,
}

async fn run_over_mux_stream(
    mut stream: UnixStream,
    auth_digest: &str,
    args: &ExecArgs,
    env: &BTreeMap<String, String>,
) -> anyhow::Result<MuxAttempt> {
    let start = run_start(args, BTreeMap::new(), "")?;
    let open = MuxOpenRequest {
        auth_digest_hex: auth_digest.to_owned(),
        workdir: args.workdir.clone(),
        env: env.clone(),
        command: args.command.clone(),
        allocate_tty: args.tty,
        term: start.term,
        columns: start.columns,
        rows: start.rows,
    };
    let payload = serde_json::to_vec(&open).context("encode mux open request")?;
    if write_frame(&mut stream, TAG_OPEN, &payload).await.is_err() {
        return Ok(MuxAttempt::Unavailable);
    }
    match read_frame(&mut stream).await {
        Ok(Some((TAG_STARTED, _))) => {}
        Ok(Some((TAG_CONNECT_FAILED, bytes))) => {
            if let Ok(failure) = serde_json::from_slice::<MuxConnectFailure>(&bytes) {
                return Ok(MuxAttempt::ConnectFailed(failure));
            }
            return Ok(MuxAttempt::Unavailable);
        }
        Ok(Some((TAG_UNAVAILABLE, _))) | Ok(None) | Err(_) => {
            return Ok(MuxAttempt::Unavailable);
        }
        Ok(Some((TAG_ERROR, bytes))) => {
            anyhow::bail!("{}", String::from_utf8_lossy(&bytes));
        }
        Ok(Some((other, _))) => {
            anyhow::bail!("unexpected mux handshake tag {other:#x}");
        }
    }

    let (read_half, write_half) = stream.into_split();
    let mux_stream = ClientMuxRunStream {
        reader: read_half,
        writer: AsyncMutex::new(write_half),
    };
    let code = drive(mux_stream, args.tty).await?;
    Ok(MuxAttempt::StartedAndFinished(code))
}

struct ClientMuxRunStream {
    reader: tokio::net::unix::OwnedReadHalf,
    writer: AsyncMutex<tokio::net::unix::OwnedWriteHalf>,
}

impl RunStream for ClientMuxRunStream {
    async fn send(&self, request: RunRequest) -> anyhow::Result<()> {
        let mut writer = self.writer.lock().await;
        match request.input {
            Some(run_request::Input::Stdin(bytes)) => {
                write_frame(&mut *writer, TAG_STDIN, &bytes).await
            }
            Some(run_request::Input::CloseStdin(_)) => {
                write_frame(&mut *writer, TAG_CLOSE_STDIN, &[]).await
            }
            Some(run_request::Input::Resize(size)) => {
                let mut buf = [0u8; 8];
                buf[..4].copy_from_slice(&size.columns.to_be_bytes());
                buf[4..].copy_from_slice(&size.rows.to_be_bytes());
                write_frame(&mut *writer, TAG_RESIZE, &buf).await
            }
            _ => Ok(()),
        }
    }

    async fn next_output(&mut self) -> anyhow::Result<Option<RunResponse>> {
        match read_frame(&mut self.reader).await? {
            Some((TAG_STDOUT, bytes)) => Ok(Some(RunResponse {
                event: Some(run_response::Event::Stdout(bytes)),
                ..Default::default()
            })),
            Some((TAG_STDERR, bytes)) => Ok(Some(RunResponse {
                event: Some(run_response::Event::Stderr(bytes)),
                ..Default::default()
            })),
            Some((TAG_EXIT, bytes)) if bytes.len() == 4 => {
                let code = i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
                Ok(Some(RunResponse {
                    event: Some(run_response::Event::ExitCode(code)),
                    ..Default::default()
                }))
            }
            Some((TAG_ERROR, bytes)) => {
                anyhow::bail!("{}", String::from_utf8_lossy(&bytes));
            }
            Some((other, _)) => anyhow::bail!("unexpected mux output tag {other:#x}"),
            None => Ok(None),
        }
    }
}

async fn spawn_mux_worker(
    config_dir: &Path,
    socket_path: &Path,
    auth_digest: &str,
    platform: &ResolvedPlatformConfig,
    org_id: &str,
    environment_id: &str,
) -> anyhow::Result<()> {
    let exe = std::env::current_exe().context("locate cw executable")?;
    let bootstrap = MuxBootstrap {
        config_dir: config_dir.to_path_buf(),
        socket_path: socket_path.to_path_buf(),
        server_url: platform.server_url.clone(),
        org_id: org_id.to_owned(),
        environment_id: environment_id.to_owned(),
        auth_digest_hex: auth_digest.to_owned(),
        oauth_credentials_path: platform.oauth_credentials_path.clone(),
        session_token: Zeroizing::new(if platform.oauth_credentials_path.is_some() {
            String::new()
        } else {
            platform.session_token.clone()
        }),
        used_config_token: platform.used_config_token,
    };
    let encoded = Zeroizing::new(serde_json::to_vec(&bootstrap).context("encode mux bootstrap")?);

    let mut std_cmd = crate::process::command(exe, &[]);
    std_cmd
        .arg("__exec-mux")
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .process_group(0);
    for key in ALLOWED_WORKER_ENV {
        if let Some(value) = std::env::var_os(key) {
            std_cmd.env(key, value);
        }
    }

    let mut child = tokio::process::Command::from(std_cmd)
        .spawn()
        .context("spawn cw __exec-mux")?;
    {
        let mut stdin = child.stdin.take().context("mux child stdin")?;
        stdin.write_all(&encoded).await?;
        stdin.shutdown().await?;
    }
    let mut stdout = child.stdout.take().context("mux child stdout")?;
    let mut ack = [0u8; 3];
    tokio::time::timeout(SPAWN_READY_TIMEOUT, stdout.read_exact(&mut ack))
        .await
        .context("timed out waiting for cw __exec-mux socket")?
        .context("cw __exec-mux exited before binding")?;
    anyhow::ensure!(&ack == b"ok\n", "unexpected cw __exec-mux ack");
    tokio::spawn(async move {
        // Reap short-lived workers; background workers outlive this process and
        // are reaped by init.
        let _ = child.wait().await;
    });
    Ok(())
}

fn redirect_stdin_stdout_to_devnull() -> io::Result<()> {
    let devnull = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    let fd = devnull.as_raw_fd();
    // SAFETY: `devnull` is an open file descriptor for the duration of both
    // `dup2` calls, and replacing standard input/output (0 and 1) detaches the
    // background worker's bootstrap pipes without touching other descriptors.
    unsafe {
        if libc::dup2(fd, libc::STDIN_FILENO) < 0 || libc::dup2(fd, libc::STDOUT_FILENO) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Entrypoint for `cw __exec-mux`.
pub(crate) async fn run_worker() -> anyhow::Result<()> {
    // Already in its own process group from `process_group(0)`; `setsid` may
    // return `EPERM` when already a group leader, which is expected.
    let _ = rustix::process::setsid();
    let _ = rustix::process::umask(Mode::RWXG | Mode::RWXO);

    let mut raw = Zeroizing::new(Vec::new());
    tokio::io::stdin()
        .take(BOOTSTRAP_READ_LIMIT)
        .read_to_end(&mut raw)
        .await
        .context("read mux bootstrap")?;
    anyhow::ensure!(
        raw.len() <= BOOTSTRAP_MAX_BYTES,
        "mux bootstrap exceeds limit"
    );
    let bootstrap: MuxBootstrap = serde_json::from_slice(&raw).context("decode mux bootstrap")?;
    drop(raw);

    let deployment_ca = match config::load_platform_config(&bootstrap.config_dir) {
        Ok(saved) if config::same_server_url(&saved.server_url, &bootstrap.server_url) => saved
            .deployment_ca
            .as_ref()
            .map(|pinned| config::load_deployment_ca(&bootstrap.config_dir, pinned))
            .transpose()
            .context("load pinned deployment CA")?,
        _ => None,
    };
    let platform = match &bootstrap.oauth_credentials_path {
        Some(path) => ResolvedPlatformConfig::oauth_credentials(
            bootstrap.server_url.clone(),
            path.clone(),
            None,
        ),
        None => ResolvedPlatformConfig::static_token(
            bootstrap.server_url.clone(),
            (*bootstrap.session_token).clone(),
            bootstrap.used_config_token,
            None,
        ),
    }
    .with_deployment_ca(deployment_ca);
    let client = codewire_client(&platform)?;

    let parent_dir = bootstrap
        .socket_path
        .parent()
        .context("mux socket path has no parent")?;
    let parent_root = PrivateRoot::open(parent_dir).context("open private mux socket directory")?;
    let staging_name = format!(
        ".xmux-{}-{:x}.sock",
        std::process::id(),
        rand::random::<u32>()
    );
    let staging = parent_dir.join(&staging_name);
    parent_root
        .remove_private_socket(Path::new(&staging_name))
        .context("clear staging mux socket")?;
    let listener = UnixListener::bind(&staging).context("bind staging mux socket")?;
    set_socket_private(&staging).context("set staging mux socket mode 0600")?;
    std::fs::rename(&staging, &bootstrap.socket_path).context("publish mux socket")?;
    let bound_identity = SocketIdentity::capture(&bootstrap.socket_path)
        .context("capture published mux socket identity")?;

    {
        let mut stdout = tokio::io::stdout();
        stdout.write_all(b"ok\n").await?;
        stdout.flush().await?;
    }
    redirect_stdin_stdout_to_devnull().context("redirect worker stdio to /dev/null")?;

    let state = Arc::new(WorkerState {
        socket_path: bootstrap.socket_path,
        bound_identity,
        owner_uid: current_uid(),
        max_lifetime: max_lifetime(),
        auth_digest_hex: bootstrap.auth_digest_hex,
        oauth_credentials_path: bootstrap.oauth_credentials_path,
        client,
        org_id: bootstrap.org_id,
        environment_id: bootstrap.environment_id,
        connected: OnceCell::new(),
        connected_notify: Notify::new(),
        channel_opens: AtomicUsize::new(0),
        active_channels: AtomicUsize::new(0),
        active_audits: AtomicUsize::new(0),
        audit_refusal: OnceLock::new(),
        activity: Notify::new(),
        audit_done: Notify::new(),
        retire: Notify::new(),
        shutdown: Notify::new(),
    });

    {
        let worker = Arc::clone(&state);
        tokio::spawn(async move {
            // Pre-warm tailnet + project-spec while the caller dials the local socket;
            // any failure is stored in `OnceCell` and reported to the caller.
            let _ = worker.ensure_connected().await;
        });
    }

    run_worker_accept_loop(listener, &state).await;
    drain_worker_before_exit(&state).await;
    Ok(())
}

async fn run_worker_accept_loop(listener: UnixListener, state: &Arc<WorkerState>) {
    let idle = idle_timeout();
    let mut watch_tick = tokio::time::interval(SOCKET_WATCH_INTERVAL);
    watch_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_idle_since = Instant::now();

    loop {
        if state.expired_max_age() || state.hard_revoked() {
            break;
        }
        if state.active_channels.load(Ordering::Acquire) > 0 {
            last_idle_since = Instant::now();
        }
        let remaining_idle = idle.saturating_sub(last_idle_since.elapsed());
        if state.active_channels.load(Ordering::Acquire) == 0 && remaining_idle.is_zero() {
            break;
        }
        let max_age_sleep = async {
            match state.remaining_lifetime() {
                Some(remaining) => tokio::time::sleep(remaining).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { break; };
                if !stream_belongs_to_uid(&stream, state.owner_uid) {
                    continue;
                }
                state.active_channels.fetch_add(1, Ordering::AcqRel);
                let worker = Arc::clone(state);
                tokio::spawn(async move {
                    // Per-stream I/O errors affect only that caller's Unix connection.
                    let _ = handle_client_stream(worker.clone(), stream).await;
                    if worker.active_channels.fetch_sub(1, Ordering::AcqRel) == 1 {
                        worker.activity.notify_waiters();
                    }
                });
            }
            () = state.connected_notify.notified() => {}
            () = state.activity.notified() => {
                last_idle_since = Instant::now();
            }
            () = state.retire.notified() => {
                break;
            }
            () = state.shutdown.notified() => {
                break;
            }
            () = max_age_sleep => {
                break;
            }
            _ = watch_tick.tick() => {
                if !state.socket_still_ours() {
                    break;
                }
                if let Some(Ok(session)) = state.connected.get()
                    && session.tailnet.is_closed()
                {
                    break;
                }
            }
            () = tokio::time::sleep(remaining_idle.max(Duration::from_millis(50))),
                if state.active_channels.load(Ordering::Acquire) == 0 =>
            {
                if state.active_channels.load(Ordering::Acquire) == 0
                    && last_idle_since.elapsed() >= idle
                {
                    break;
                }
            }
        }
    }
}

async fn drain_worker_before_exit(state: &WorkerState) {
    state.unlink_if_ours();

    // When superseded or retired at the 60 s authority bound (without revocation
    // or credential removal), let already-admitted channels finish cleanly.
    while state.active_channels.load(Ordering::Acquire) > 0 && !state.hard_revoked() {
        tokio::select! {
            () = state.activity.notified() => {}
            () = state.shutdown.notified() => break,
            () = tokio::time::sleep(Duration::from_millis(25)) => {}
        }
    }

    let audit_deadline = Instant::now() + WARM_AUDIT_TIMEOUT;
    while state.active_audits.load(Ordering::Acquire) > 0 && Instant::now() < audit_deadline {
        tokio::select! {
            () = state.audit_done.notified() => {}
            () = tokio::time::sleep(Duration::from_millis(25)) => {}
        }
    }

    if let Some(Ok(session)) = state.connected.get() {
        session.tailnet.close(Duration::from_secs(1)).await;
    }
}

struct ConnectedSession {
    tailnet: EnvironmentTailnet,
    default_dir: String,
    connected_at: Instant,
}

struct WorkerState {
    socket_path: PathBuf,
    bound_identity: SocketIdentity,
    owner_uid: u32,
    max_lifetime: Duration,
    auth_digest_hex: String,
    oauth_credentials_path: Option<PathBuf>,
    client: codewire_client::CodewireClient,
    org_id: String,
    environment_id: String,
    connected: OnceCell<Result<ConnectedSession, MuxConnectFailure>>,
    connected_notify: Notify,
    channel_opens: AtomicUsize,
    active_channels: AtomicUsize,
    active_audits: AtomicUsize,
    audit_refusal: OnceLock<codewire_client::ClientError>,
    activity: Notify,
    audit_done: Notify,
    retire: Notify,
    shutdown: Notify,
}

impl WorkerState {
    fn credentials_present(&self) -> bool {
        self.oauth_credentials_path
            .as_ref()
            .is_none_or(|path| path.exists())
    }

    fn hard_revoked(&self) -> bool {
        !self.credentials_present()
            || self.audit_refusal.get().is_some()
            || self
                .connected
                .get()
                .and_then(|res| res.as_ref().ok())
                .is_some_and(|session| session.tailnet.refusal().is_some())
    }

    fn expired_max_age(&self) -> bool {
        self.connected
            .get()
            .and_then(|res| res.as_ref().ok())
            .is_some_and(|session| session.connected_at.elapsed() >= self.max_lifetime)
    }

    fn remaining_lifetime(&self) -> Option<Duration> {
        let session = self.connected.get()?.as_ref().ok()?;
        Some(
            self.max_lifetime
                .saturating_sub(session.connected_at.elapsed()),
        )
    }

    fn socket_still_ours(&self) -> bool {
        self.credentials_present() && self.bound_identity.revalidate(&self.socket_path).is_ok()
    }

    fn unlink_if_ours(&self) {
        if self.bound_identity.revalidate(&self.socket_path).is_ok()
            && let (Some(parent), Some(name)) =
                (self.socket_path.parent(), self.socket_path.file_name())
            && let Ok(root) = PrivateRoot::open(parent)
        {
            // Best-effort removal of our own verified socket entry.
            let _ = root.remove_private_socket(Path::new(name));
        }
    }

    fn refusal(&self) -> Option<codewire_client::ClientError> {
        self.audit_refusal.get().cloned().or_else(|| {
            self.connected
                .get()
                .and_then(|res| res.as_ref().ok())
                .and_then(|session| session.tailnet.refusal())
        })
    }

    async fn ensure_connected(&self) -> Result<&ConnectedSession, &MuxConnectFailure> {
        self.connected
            .get_or_init(|| async {
                let connect_fut = async {
                    EnvironmentTailnet::connect_exec(
                        &self.client,
                        &self.org_id,
                        &self.environment_id,
                    )
                    .await
                    .context("reach the environment over its tailnet")
                };
                let dir_fut =
                    declared_working_dir(&self.client, &self.org_id, &self.environment_id);
                let (connected, default_dir) = tokio::join!(connect_fut, dir_fut);
                match connected {
                    Ok(tailnet) => {
                        let session = ConnectedSession {
                            tailnet,
                            default_dir,
                            connected_at: Instant::now(),
                        };
                        self.connected_notify.notify_waiters();
                        Ok(session)
                    }
                    Err(error) => {
                        let failure = MuxConnectFailure::from_connect_error(error);
                        self.shutdown.notify_waiters();
                        Err(failure)
                    }
                }
            })
            .await
            .as_ref()
    }
}

fn spawn_warm_exec_audit(state: &Arc<WorkerState>) {
    state.active_audits.fetch_add(1, Ordering::AcqRel);
    let worker = Arc::clone(state);
    tokio::spawn(async move {
        if let Err(Some(refusal)) = EnvironmentTailnet::record_warm_exec_access(
            &worker.client,
            &worker.org_id,
            &worker.environment_id,
            WARM_AUDIT_TIMEOUT,
        )
        .await
        {
            // First refusal wins; subsequent ones carry the same revocation state.
            let _ = worker.audit_refusal.set(refusal);
            worker.unlink_if_ours();
            worker.shutdown.notify_waiters();
            if let Some(Ok(session)) = worker.connected.get() {
                session.tailnet.close(Duration::from_secs(1)).await;
            }
        }
        if worker.active_audits.fetch_sub(1, Ordering::AcqRel) == 1 {
            worker.audit_done.notify_waiters();
        }
    });
}

async fn handle_client_stream(
    state: Arc<WorkerState>,
    mut stream: UnixStream,
) -> anyhow::Result<()> {
    let Some((TAG_OPEN, open_bytes)) = read_frame(&mut stream).await? else {
        return Ok(());
    };
    let open: MuxOpenRequest = match serde_json::from_slice(&open_bytes) {
        Ok(open) => open,
        Err(_) => {
            // Caller falls back if it disconnects before reading `TAG_UNAVAILABLE`.
            let _ = write_frame(&mut stream, TAG_UNAVAILABLE, &[]).await;
            return Ok(());
        }
    };
    if !state.credentials_present()
        || !constant_time_eq(
            open.auth_digest_hex.as_bytes(),
            state.auth_digest_hex.as_bytes(),
        )
    {
        state.unlink_if_ours();
        state.shutdown.notify_waiters();
        // Caller falls back and resolves fresh auth state.
        let _ = write_frame(&mut stream, TAG_UNAVAILABLE, &[]).await;
        return Ok(());
    }
    if !state.socket_still_ours() {
        state.retire.notify_waiters();
        // Superseded worker rejects new opens so callers connect to the replacement.
        let _ = write_frame(&mut stream, TAG_UNAVAILABLE, &[]).await;
        return Ok(());
    }

    let session = match state.ensure_connected().await {
        Ok(session) => session,
        Err(failure) => {
            state.unlink_if_ours();
            state.shutdown.notify_waiters();
            if let Ok(encoded) = serde_json::to_vec(failure) {
                // Best-effort delivery of the structured connect failure before exit.
                let _ = write_frame(&mut stream, TAG_CONNECT_FAILED, &encoded).await;
            }
            return Ok(());
        }
    };
    if state.expired_max_age() || state.hard_revoked() || session.tailnet.is_closed() {
        state.unlink_if_ours();
        state.retire.notify_waiters();
        // Caller seamlessly spawns a fresh worker for the next 60 s window.
        let _ = write_frame(&mut stream, TAG_UNAVAILABLE, &[]).await;
        return Ok(());
    }

    let exec_args = ExecArgs {
        org: None,
        environment: None,
        workdir: open.workdir,
        env: Vec::new(),
        tty: open.allocate_tty,
        command: open.command,
    };
    let tty = open
        .allocate_tty
        .then_some((open.term.as_str(), open.columns, open.rows));
    let mut shell = match session
        .tailnet
        .exec(&ssh_line(&exec_args, &open.env, &session.default_dir), tty)
        .await
    {
        Ok(shell) => shell,
        Err(error) => {
            if session.tailnet.is_closed() {
                state.unlink_if_ours();
                state.retire.notify_waiters();
                // Closed tailnet triggers transparent caller reconnect.
                let _ = write_frame(&mut stream, TAG_UNAVAILABLE, &[]).await;
            } else {
                let msg = format!("{error:#}");
                // Best-effort error delivery if caller is still connected.
                let _ = write_frame(&mut stream, TAG_ERROR, msg.as_bytes()).await;
            }
            return Ok(());
        }
    };

    if state.channel_opens.fetch_add(1, Ordering::AcqRel) > 0 {
        spawn_warm_exec_audit(&state);
    }

    write_frame(&mut stream, TAG_STARTED, &[]).await?;
    bridge_channel_io(&state, &mut shell, stream).await
}

async fn bridge_channel_io(
    state: &WorkerState,
    shell: &mut codewire_client::tailnet_session::InteractiveShell,
    stream: UnixStream,
) -> anyhow::Result<()> {
    let (mut client_read, mut client_write) = stream.into_split();
    let input = &shell.input;
    let client_to_ssh = async {
        let mut forward = true;
        while let Ok(Some((tag, payload))) = read_frame(&mut client_read).await {
            if !forward {
                continue;
            }
            match tag {
                TAG_STDIN => {
                    if input.write(&payload).await.is_err() {
                        forward = false;
                    }
                }
                TAG_CLOSE_STDIN => {
                    // Remote process may have already exited before stdin EOF arrived.
                    let _ = input.close().await;
                    forward = false;
                }
                TAG_RESIZE if payload.len() == 8 => {
                    let cols = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                    let rows = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                    if input.resize(cols, rows).await.is_err() {
                        forward = false;
                    }
                }
                _ => forward = false,
            }
        }
    };
    tokio::pin!(client_to_ssh);

    let mut exited = false;
    loop {
        tokio::select! {
            () = &mut client_to_ssh => {
                // Client disconnected early (e.g. Ctrl-C): close this SSH channel
                // at once so the daemon terminates the command's process group.
                let _ = input.close_channel().await;
                return Ok(());
            }
            event = shell.output.next() => match event {
                Some(ShellEvent::Stdout(bytes)) => {
                    if write_frame(&mut client_write, TAG_STDOUT, &bytes).await.is_err() {
                        // Caller closed stdout pipe; close the SSH channel to stop output.
                        let _ = input.close_channel().await;
                        return Ok(());
                    }
                }
                Some(ShellEvent::Stderr(bytes)) => {
                    if write_frame(&mut client_write, TAG_STDERR, &bytes).await.is_err() {
                        // Caller closed stderr pipe; close the SSH channel to stop output.
                        let _ = input.close_channel().await;
                        return Ok(());
                    }
                }
                Some(ShellEvent::Exit(code)) => {
                    exited = true;
                    let code_i32 = i32::from_ne_bytes(code.to_ne_bytes());
                    // Best-effort exit code delivery before closing the local stream.
                    let _ = write_frame(&mut client_write, TAG_EXIT, &code_i32.to_be_bytes()).await;
                    break;
                }
                None => break,
            }
        }
    }

    // Channel has finished; ignore close error if the SSH connection ended simultaneously.
    let _ = input.close_channel().await;
    if let Some(refused) = state.refusal() {
        state.unlink_if_ours();
        state.shutdown.notify_waiters();
        let msg = format!("{:#}", display_client_error(refused));
        // Best-effort refusal delivery to the caller.
        let _ = write_frame(&mut client_write, TAG_ERROR, msg.as_bytes()).await;
    } else if !exited {
        // Cleanly signal EOF so `drive_with_io` reports an ended connection.
        let _ = client_write.shutdown().await;
    }
    Ok(())
}

async fn write_frame<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    tag: u8,
    payload: &[u8],
) -> anyhow::Result<()> {
    let total = payload
        .len()
        .checked_add(1)
        .and_then(|len| u32::try_from(len).ok())
        .context("mux frame too large")?;
    let mut header = [0u8; 5];
    header[..4].copy_from_slice(&total.to_be_bytes());
    header[4] = tag;
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await?;
    Ok(())
}

async fn read_frame<R: tokio::io::AsyncRead + Unpin>(
    reader: &mut R,
) -> anyhow::Result<Option<(u8, Vec<u8>)>> {
    let mut len_bytes = [0u8; 4];
    match reader.read_exact(&mut len_bytes).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let total = usize::try_from(u32::from_be_bytes(len_bytes)).unwrap_or(usize::MAX);
    if total == 0 || total > MAX_FRAME_BYTES + 1 {
        anyhow::bail!("invalid mux frame length {total}");
    }
    let mut body = vec![0u8; total];
    reader.read_exact(&mut body).await?;
    let tag = body[0];
    body.drain(..1);
    Ok(Some((tag, body)))
}

#[cfg(test)]
mod tests;
