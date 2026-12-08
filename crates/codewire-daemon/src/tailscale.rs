//! Managed unprivileged userspace Tailscale client for hosted Sandboxes (#5741).
//!
//! Runs `tailscaled` strictly in `--tun=userspace-networking --state=mem:` mode
//! with loopback-only proxies (`127.0.0.1:1055` SOCKS5, `127.0.0.1:1056` HTTP)
//! and `--shields-up`. Never enables Tailscale SSH, exit nodes, subnet route
//! advertisement, Serve, or Funnel.
//!
//! For OIDC Workload Identity Federation (`oidc_wif`), mints a short-lived
//! ES256 JWT through the Sandbox's [`IdentityTokens`] cache, writes it `0600`
//! into `/dev/shm/cw-tailscale/id.jwt`, invokes `tailscale up --client-id=...
//! --id-token=file:...`, and deletes the JWT file immediately whether `up`
//! succeeds or fails.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use codewire_daemon_proto::{TAILSCALE_HTTP_PROXY_PORT, TAILSCALE_SOCKS5_PROXY_PORT};
use serde::Deserialize;
use tokio::process::{Child, Command};
use tokio::sync::{Notify, watch};

mod route_table;
pub use route_table::{Ipv4Cidr, TAILSCALE_CGNAT, TailscaleRouteTable, route_table_receiver};

use crate::access::{TailscaleAuth, TailscaleDesired, TailscaleTarget, WorkspaceAccessGrant};
use crate::identity_socket::{IdentityRefusal, IdentityTokenSource, IdentityTokens};

static ACCESS_REFRESH: OnceLock<Arc<Notify>> = OnceLock::new();

/// Shared wakeup handle notified by `DaemonService.RefreshWorkspaceAccess` so
/// `AccessGrants::keep_fresh_with_trigger` refreshes immediately on live edits.
pub fn access_refresh_notify() -> Arc<Notify> {
    Arc::clone(ACCESS_REFRESH.get_or_init(|| Arc::new(Notify::new())))
}

/// Trigger an immediate `RefreshAccess` round-trip in the hosted daemon.
pub fn notify_access_refresh() {
    access_refresh_notify().notify_one();
}

const RUNTIME_DIR: &str = "/dev/shm/cw-tailscale";
const SOCKET_NAME: &str = "tailscaled.sock";
const JWT_FILE_NAME: &str = "id.jwt";
const SOCKET_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_FAST_INTERVAL: Duration = Duration::from_secs(2);
const POLL_STEADY_INTERVAL: Duration = Duration::from_secs(15);
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);
const WIF_UP_TIMEOUT: Duration = Duration::from_secs(35);
// Warm-pool Sandboxes can run `tailscale up` before hosted egress DNS finishes
// switching from the warm-pool locked policy to the Sandbox's policy.
const WIF_TRANSIENT_RETRY_DELAYS: &[Duration] = &[Duration::from_secs(2), Duration::from_secs(4)];

/// Observed Tailscale runtime state sent back to orchestration via
/// `WorkspaceBindingService.ReportTailscaleStatus`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TailscaleStatusUpdate {
    pub generation: u64,
    pub status: &'static str,
    pub tailnet_name: Option<String>,
    pub tailscale_ip: Option<String>,
    pub magic_dns: Option<String>,
    pub auth_url: Option<String>,
    pub transport: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

impl TailscaleStatusUpdate {
    fn simple(generation: u64, status: &'static str) -> Self {
        Self {
            generation,
            status,
            tailnet_name: None,
            tailscale_ip: None,
            magic_dns: None,
            auth_url: None,
            transport: None,
            error_code: None,
            error_message: None,
        }
    }

    fn error(generation: u64, code: &str, message: impl Into<String>) -> Self {
        Self {
            generation,
            status: "error",
            tailnet_name: None,
            tailscale_ip: None,
            magic_dns: None,
            auth_url: None,
            transport: None,
            error_code: Some(code.to_owned()),
            error_message: Some(truncate_message(&message.into(), 500)),
        }
    }
}

/// Control-plane sink for reporting managed Tailscale state transitions.
pub trait TailscaleStatusReporter: Send + Sync + 'static {
    fn report_tailscale_status<'a>(
        &'a self,
        report: TailscaleStatusUpdate,
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
}

/// Build the `tailscale` CLI arguments for `tailscale up`.
/// Security invariant: always passes `--shields-up`, never `--ssh`,
/// `--advertise-exit-node`, `--advertise-routes`, `serve`, or `funnel`.
pub fn build_tailscale_up_args(
    socket_path: &Path,
    target: &TailscaleTarget,
    id_token_file: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![
        format!("--socket={}", socket_path.display()),
        "up".to_owned(),
    ];
    if let Some(control_url) = target.control_url.as_deref() {
        args.push(format!("--login-server={control_url}"));
    }
    if target.auth_mode == TailscaleAuth::OidcWif {
        if let Some(client_id) = target.client_id.as_deref() {
            args.push(format!(
                "--client-id={client_id}?ephemeral=true&preauthorized=true"
            ));
        }
        if let Some(path) = id_token_file {
            args.push(format!("--id-token=file:{}", path.display()));
        }
        if let Some(tag) = target.tag.as_deref() {
            args.push(format!("--advertise-tags={tag}"));
        }
        args.push("--timeout=30s".to_owned());
    } else {
        args.push("--timeout=10m".to_owned());
    }
    args.push("--shields-up".to_owned());
    if target.accept_routes {
        args.push("--accept-routes".to_owned());
    }
    if !target.hostname.is_empty() {
        args.push(format!("--hostname={}", target.hostname));
    }
    args
}

/// Build the `tailscaled` CLI arguments for unprivileged userspace mode.
pub fn build_tailscaled_args(socket_path: &Path) -> Vec<String> {
    vec![
        "--tun=userspace-networking".to_owned(),
        "--state=mem:".to_owned(),
        format!("--socket={}", socket_path.display()),
        format!("--outbound-http-proxy-listen=127.0.0.1:{TAILSCALE_HTTP_PROXY_PORT}"),
        format!("--socks5-server=127.0.0.1:{TAILSCALE_SOCKS5_PROXY_PORT}"),
    ]
}

#[derive(Deserialize)]
struct RawTailscaleStatus {
    #[serde(rename = "BackendState", default)]
    backend_state: String,
    #[serde(rename = "AuthURL", default)]
    auth_url: Option<String>,
    // `tailscale status --json` emits `"TailscaleIPs": null` before login completes.
    #[serde(rename = "TailscaleIPs", default)]
    tailscale_ips: Option<Vec<String>>,
    #[serde(rename = "CurrentTailnet", default)]
    current_tailnet: Option<RawCurrentTailnet>,
    #[serde(rename = "Self", default)]
    self_node: Option<RawSelfNode>,
}

#[derive(Deserialize)]
struct RawCurrentTailnet {
    #[serde(rename = "Name", default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct RawSelfNode {
    #[serde(rename = "DNSName", default)]
    dns_name: Option<String>,
    #[serde(rename = "Relay", default)]
    relay: Option<String>,
}

/// Parse `tailscale status --json` output into a status report for `generation`.
pub fn parse_tailscale_status_json(
    generation: u64,
    raw_json: &str,
) -> Option<TailscaleStatusUpdate> {
    let parsed: RawTailscaleStatus = serde_json::from_str(raw_json).ok()?;
    let tailnet_name = parsed
        .current_tailnet
        .and_then(|t| t.name)
        .map(|name| name.trim().to_owned())
        .filter(|s| !s.is_empty());
    let tailscale_ip = parsed
        .tailscale_ips
        .unwrap_or_default()
        .into_iter()
        .map(|ip| ip.trim().to_owned())
        .find(|ip| !ip.is_empty());
    let magic_dns = parsed
        .self_node
        .as_ref()
        .and_then(|node| node.dns_name.as_deref())
        .map(|name| name.trim().trim_end_matches('.').to_owned())
        .filter(|s| !s.is_empty());
    let transport = parsed.self_node.as_ref().map(|node| {
        let relay = node.relay.as_deref().unwrap_or("").trim();
        if relay.is_empty() {
            "Direct".to_owned()
        } else {
            format!("DERP ({relay})")
        }
    });
    let auth_url = parsed
        .auth_url
        .as_deref()
        .map(str::trim)
        .filter(|trimmed| trimmed.starts_with("https://") && trimmed.len() <= 1024)
        .map(ToOwned::to_owned);

    match parsed.backend_state.as_str() {
        "Running" => Some(TailscaleStatusUpdate {
            generation,
            status: "connected",
            tailnet_name,
            tailscale_ip,
            magic_dns,
            auth_url: None,
            transport,
            error_code: None,
            error_message: None,
        }),
        "NeedsLogin" => {
            if auth_url.is_some() {
                Some(TailscaleStatusUpdate {
                    generation,
                    status: "needs_login",
                    tailnet_name,
                    tailscale_ip: None,
                    magic_dns: None,
                    auth_url,
                    transport: None,
                    error_code: None,
                    error_message: None,
                })
            } else {
                Some(TailscaleStatusUpdate::simple(generation, "starting"))
            }
        }
        "NeedsMachineAuth" => Some(TailscaleStatusUpdate {
            generation,
            status: "needs_approval",
            tailnet_name,
            tailscale_ip,
            magic_dns,
            auth_url: None,
            transport: None,
            error_code: None,
            error_message: None,
        }),
        "Starting" | "NoState" | "Stopped" => {
            Some(TailscaleStatusUpdate::simple(generation, "starting"))
        }
        _ => None,
    }
}

struct ManagedTailscaled {
    runtime_dir: PathBuf,
    socket_path: PathBuf,
    accept_routes: bool,
    tailscaled: Child,
    interactive_up: Option<Child>,
}

impl ManagedTailscaled {
    async fn stop(mut self) {
        route_table::publish_route_table(TailscaleRouteTable::default());
        if let Some(mut up) = self.interactive_up.take() {
            let _ = up.kill().await;
            let _ = up.wait().await;
        }
        // Best-effort clean logout so ephemeral nodes leave the tailnet promptly.
        let _ = tokio::time::timeout(
            LOGOUT_TIMEOUT,
            Command::new("tailscale")
                .arg(format!("--socket={}", self.socket_path.display()))
                .arg("logout")
                .output(),
        )
        .await;
        let _ = self.tailscaled.kill().await;
        let _ = self.tailscaled.wait().await;
        let _ = tokio::fs::remove_dir_all(&self.runtime_dir).await;
    }
}

/// Follow the workspace access grant's `tailscale` configuration until `shutdown`.
pub async fn serve<S, R>(
    mut grants: watch::Receiver<WorkspaceAccessGrant>,
    identity_tokens: Arc<IdentityTokens<S>>,
    reporter: Arc<R>,
    mut shutdown: watch::Receiver<bool>,
) where
    S: IdentityTokenSource,
    R: TailscaleStatusReporter,
{
    let mut managed: Option<ManagedTailscaled> = None;
    let mut last_applied: Option<(TailscaleDesired, u64)> = None;
    let mut last_reported: Option<TailscaleStatusUpdate> = None;
    let mut active_generation: Option<u64> = None;

    loop {
        let current_target = grants.borrow_and_update().tailscale().cloned();
        let desired_key = current_target
            .as_ref()
            .map(|t| (t.desired_state, t.generation));

        if desired_key != last_applied {
            last_applied = desired_key;
            last_reported = None;
            if let Some(running) = managed.take() {
                running.stop().await;
            }
            active_generation = None;

            match current_target {
                None => {}
                Some(target) if target.desired_state == TailscaleDesired::Disconnected => {
                    report_if_changed(
                        reporter.as_ref(),
                        &mut last_reported,
                        TailscaleStatusUpdate::simple(target.generation, "disconnected"),
                    )
                    .await;
                }
                Some(target) => {
                    report_if_changed(
                        reporter.as_ref(),
                        &mut last_reported,
                        TailscaleStatusUpdate::simple(target.generation, "starting"),
                    )
                    .await;
                    match start_tailscale(&target, &identity_tokens).await {
                        Ok(running) => {
                            managed = Some(running);
                            active_generation = Some(target.generation);
                        }
                        Err((code, message)) => {
                            report_if_changed(
                                reporter.as_ref(),
                                &mut last_reported,
                                TailscaleStatusUpdate::error(target.generation, &code, message),
                            )
                            .await;
                        }
                    }
                }
            }
        }

        if let (Some(running), Some(generation)) = (managed.as_mut(), active_generation) {
            // Check if tailscaled exited unexpectedly.
            if let Ok(Some(exit)) = running.tailscaled.try_wait() {
                tracing::warn!(%exit, "managed tailscaled exited unexpectedly");
                let dead = managed.take();
                active_generation = None;
                if let Some(dead) = dead {
                    dead.stop().await;
                }
                report_if_changed(
                    reporter.as_ref(),
                    &mut last_reported,
                    TailscaleStatusUpdate::error(
                        generation,
                        "tailscaled_exited",
                        format!("tailscaled exited ({exit})"),
                    ),
                )
                .await;
            } else if let Some((update, raw_status)) =
                query_status_raw(&running.socket_path, generation).await
            {
                if update.status == "connected" {
                    let netmap = query_netmap_json(&running.socket_path).await;
                    let table = TailscaleRouteTable::from_status_and_netmap(
                        running.socket_path.clone(),
                        SocketAddr::from((Ipv4Addr::LOCALHOST, TAILSCALE_SOCKS5_PROXY_PORT)),
                        running.accept_routes,
                        &raw_status,
                        netmap.as_deref(),
                    )
                    .unwrap_or_default();
                    route_table::publish_route_table(table);
                } else {
                    route_table::publish_route_table(TailscaleRouteTable::default());
                }
                report_if_changed(reporter.as_ref(), &mut last_reported, update).await;
            }
        }

        let wait_interval = match last_reported.as_ref().map(|r| r.status) {
            Some("connected") => POLL_STEADY_INTERVAL,
            _ if managed.is_some() => POLL_FAST_INTERVAL,
            _ => Duration::from_secs(3600),
        };

        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    if let Some(running) = managed.take() {
                        running.stop().await;
                    }
                    return;
                }
            }
            changed = grants.changed() => {
                if changed.is_err() {
                    if let Some(running) = managed.take() {
                        running.stop().await;
                    }
                    return;
                }
            }
            () = tokio::time::sleep(wait_interval), if managed.is_some() => {}
        }
    }
}

async fn report_if_changed<R: TailscaleStatusReporter>(
    reporter: &R,
    last: &mut Option<TailscaleStatusUpdate>,
    update: TailscaleStatusUpdate,
) {
    if last.as_ref() == Some(&update) {
        return;
    }
    match reporter.report_tailscale_status(update.clone()).await {
        Ok(()) => *last = Some(update),
        Err(error) => {
            tracing::warn!(error = %error, "failed to report Tailscale status to orchestration");
        }
    }
}

async fn start_tailscale<S: IdentityTokenSource>(
    target: &TailscaleTarget,
    identity_tokens: &IdentityTokens<S>,
) -> Result<ManagedTailscaled, (String, String)> {
    let runtime_dir = PathBuf::from(RUNTIME_DIR);
    let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
    prepare_private_dir(&runtime_dir)
        .await
        .map_err(|e| ("runtime_dir_error".to_owned(), e))?;
    let socket_path = runtime_dir.join(SOCKET_NAME);

    let mut tailscaled = Command::new("tailscaled")
        .args(build_tailscaled_args(&socket_path))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| {
            let code = if error.kind() == std::io::ErrorKind::NotFound {
                "tailscale_binary_missing"
            } else {
                "tailscaled_spawn_failed"
            };
            (
                code.to_owned(),
                format!("could not start tailscaled: {error}"),
            )
        })?;

    if !wait_for_socket(&socket_path, &mut tailscaled, SOCKET_WAIT_TIMEOUT).await {
        let _ = tailscaled.kill().await;
        let _ = tailscaled.wait().await;
        let _ = tokio::fs::remove_dir_all(&runtime_dir).await;
        return Err((
            "tailscaled_start_timeout".to_owned(),
            "tailscaled did not create its control socket within 10s".to_owned(),
        ));
    }

    let mut managed = ManagedTailscaled {
        runtime_dir: runtime_dir.clone(),
        socket_path: socket_path.clone(),
        accept_routes: target.accept_routes,
        tailscaled,
        interactive_up: None,
    };

    match target.auth_mode {
        TailscaleAuth::OidcWif => {
            let audience = target.audience.as_deref().ok_or_else(|| {
                (
                    "invalid_config".to_owned(),
                    "missing OIDC audience for workload identity federation".to_owned(),
                )
            })?;
            let token = match identity_tokens.token(audience).await {
                Ok(token) => token,
                Err(refusal) => {
                    managed.stop().await;
                    return Err((refusal.name().to_owned(), refusal_message(refusal)));
                }
            };
            let jwt_path = runtime_dir.join(JWT_FILE_NAME);
            let args = build_tailscale_up_args(&socket_path, target, Some(&jwt_path));
            let up_outcome = run_wif_up_with_retry(WIF_TRANSIENT_RETRY_DELAYS, || async {
                if let Err(error) = write_private_file(&jwt_path, token.token.as_bytes()).await {
                    return Err(("jwt_write_failed".to_owned(), error, false));
                }
                let up_result = tokio::time::timeout(
                    WIF_UP_TIMEOUT,
                    Command::new("tailscale").args(&args).output(),
                )
                .await;
                // Always delete the one-shot JWT file immediately after `tailscale up`.
                let _ = tokio::fs::remove_file(&jwt_path).await;

                match up_result {
                    Ok(Ok(output)) if output.status.success() => Ok(()),
                    Ok(Ok(output)) => {
                        // Check if the node actually registered and is awaiting machine approval.
                        if let Some(status) = query_status(&socket_path, target.generation).await
                            && matches!(status.status, "connected" | "needs_approval")
                        {
                            return Ok(());
                        }
                        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                        let detail = if stderr.is_empty() {
                            format!("tailscale up exited with {}", output.status)
                        } else {
                            stderr
                        };
                        let retryable = is_transient_tailscale_up_error(&detail);
                        Err(("tailscale_up_failed".to_owned(), detail, retryable))
                    }
                    Ok(Err(error)) => Err((
                        "tailscale_cli_failed".to_owned(),
                        format!("could not run tailscale up: {error}"),
                        false,
                    )),
                    Err(_) => {
                        // Timed out — check if waiting on machine approval before failing.
                        if let Some(status) = query_status(&socket_path, target.generation).await
                            && matches!(status.status, "connected" | "needs_approval")
                        {
                            return Ok(());
                        }
                        Err((
                            "tailscale_up_timeout".to_owned(),
                            "tailscale up timed out waiting to join the tailnet".to_owned(),
                            false,
                        ))
                    }
                }
            })
            .await;

            match up_outcome {
                Ok(()) => Ok(managed),
                Err(error) => {
                    managed.stop().await;
                    Err(error)
                }
            }
        }
        TailscaleAuth::Interactive => {
            let args = build_tailscale_up_args(&socket_path, target, None);
            let child = Command::new("tailscale")
                .args(&args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|error| {
                    (
                        "tailscale_cli_failed".to_owned(),
                        format!("could not run tailscale up: {error}"),
                    )
                })?;
            managed.interactive_up = Some(child);
            Ok(managed)
        }
    }
}

async fn query_status(socket_path: &Path, generation: u64) -> Option<TailscaleStatusUpdate> {
    query_status_raw(socket_path, generation)
        .await
        .map(|(update, _)| update)
}

async fn query_status_raw(
    socket_path: &Path,
    generation: u64,
) -> Option<(TailscaleStatusUpdate, String)> {
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("tailscale")
            .arg(format!("--socket={}", socket_path.display()))
            .arg("status")
            .arg("--json")
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let update = parse_tailscale_status_json(generation, &stdout)?;
    Some((update, stdout))
}

async fn query_netmap_json(socket_path: &Path) -> Option<String> {
    let output = tokio::time::timeout(
        Duration::from_secs(5),
        Command::new("tailscale")
            .arg(format!("--socket={}", socket_path.display()))
            .arg("debug")
            .arg("netmap")
            .output(),
    )
    .await
    .ok()?
    .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

async fn wait_for_socket(socket_path: &Path, child: &mut Child, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if tokio::fs::metadata(socket_path).await.is_ok() {
            return true;
        }
        if matches!(child.try_wait(), Ok(Some(_))) {
            return false;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn prepare_private_dir(path: &Path) -> Result<(), String> {
    tokio::fs::create_dir_all(path)
        .await
        .map_err(|e| format!("create {}: {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .await
            .map_err(|e| format!("chmod {}: {e}", path.display()))?;
    }
    Ok(())
}

async fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use tokio::io::AsyncWriteExt;
        let mut opts = tokio::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true).mode(0o600);
        let mut file = opts
            .open(path)
            .await
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        file.write_all(bytes)
            .await
            .map_err(|e| format!("write {}: {e}", path.display()))?;
        file.flush()
            .await
            .map_err(|e| format!("flush {}: {e}", path.display()))?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::fs::write(path, bytes)
            .await
            .map_err(|e| format!("write {}: {e}", path.display()))
    }
}

fn refusal_message(refusal: IdentityRefusal) -> String {
    match refusal {
        IdentityRefusal::IdentityStopped => {
            "Sandbox OIDC minting is stopped for this organization or Sandbox".to_owned()
        }
        IdentityRefusal::InvalidTarget => {
            "Tailscale OIDC audience is not registered or this Sandbox is not in the required identity group".to_owned()
        }
        IdentityRefusal::IdentityUnavailable => {
            "Sandbox OIDC identity minting is not enabled on this deployment".to_owned()
        }
        IdentityRefusal::ResourceExhausted => {
            "Sandbox OIDC token minting rate limit exceeded".to_owned()
        }
        IdentityRefusal::KeyNotYetPublished => {
            "Organization OIDC signing key is not published yet; retry shortly".to_owned()
        }
        other => format!("could not mint Sandbox OIDC token ({})", other.name()),
    }
}

fn is_transient_tailscale_up_error(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    [
        "no such host",
        "temporary failure in name resolution",
        "i/o timeout",
        "connection refused",
        "network is unreachable",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

async fn run_wif_up_with_retry<F, Fut>(
    retry_delays: &[Duration],
    mut attempt: F,
) -> Result<(), (String, String)>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<(), (String, String, bool)>>,
{
    let mut retries = retry_delays.iter().copied();
    loop {
        match attempt().await {
            Ok(()) => return Ok(()),
            Err((code, detail, true)) => {
                if let Some(delay) = retries.next() {
                    tracing::warn!(
                        error = %detail,
                        delay_secs = delay.as_secs(),
                        "transient tailscale up failure during boot; retrying"
                    );
                    tokio::time::sleep(delay).await;
                    continue;
                }
                return Err((code, detail));
            }
            Err((code, detail, false)) => return Err((code, detail)),
        }
    }
}

fn truncate_message(input: &str, max_chars: usize) -> String {
    input.trim().chars().take(max_chars).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wif_target(control_url: Option<&str>, accept_routes: bool) -> TailscaleTarget {
        TailscaleTarget {
            desired_state: TailscaleDesired::Connected,
            generation: 1,
            provider: if control_url.is_some() {
                "headscale".into()
            } else {
                "tailscale".into()
            },
            control_url: control_url.map(ToOwned::to_owned),
            auth_mode: TailscaleAuth::OidcWif,
            client_id: Some("k12345CNTRL".into()),
            audience: Some("https://api.tailscale.com/k12345CNTRL".into()),
            tag: Some("tag:cw-vm".into()),
            accept_routes,
            hostname: "api-refactor".into(),
        }
    }

    #[test]
    fn wif_args_include_shields_up_ephemeral_and_never_enable_ssh_or_exit_node() {
        let socket = Path::new("/dev/shm/cw-tailscale/tailscaled.sock");
        let jwt = Path::new("/dev/shm/cw-tailscale/id.jwt");
        let args = build_tailscale_up_args(socket, &wif_target(None, true), Some(jwt));
        assert!(args.contains(&"--shields-up".to_owned()));
        assert!(args.contains(&"--accept-routes".to_owned()));
        assert!(
            args.contains(&"--client-id=k12345CNTRL?ephemeral=true&preauthorized=true".to_owned())
        );
        assert!(args.contains(&"--id-token=file:/dev/shm/cw-tailscale/id.jwt".to_owned()));
        assert!(args.contains(&"--advertise-tags=tag:cw-vm".to_owned()));
        assert!(args.contains(&"--hostname=api-refactor".to_owned()));
        assert!(!args.iter().any(|a| a.starts_with("--login-server=")));
        for forbidden in [
            "--ssh",
            "--advertise-exit-node",
            "--advertise-routes",
            "serve",
            "funnel",
        ] {
            assert!(
                !args.iter().any(|a| a.contains(forbidden)),
                "forbidden arg {forbidden} present in {args:?}"
            );
        }
    }

    #[test]
    fn headscale_wif_args_pass_login_server() {
        let socket = Path::new("/dev/shm/cw-tailscale/tailscaled.sock");
        let jwt = Path::new("/dev/shm/cw-tailscale/id.jwt");
        let args = build_tailscale_up_args(
            socket,
            &wif_target(Some("https://headscale.example.com"), false),
            Some(jwt),
        );
        assert!(args.contains(&"--login-server=https://headscale.example.com".to_owned()));
        assert!(!args.contains(&"--accept-routes".to_owned()));
        assert!(args.contains(&"--shields-up".to_owned()));
    }

    #[test]
    fn tailscaled_args_bind_loopback_proxies_and_userspace_mem_state() {
        let socket = Path::new("/dev/shm/cw-tailscale/tailscaled.sock");
        let args = build_tailscaled_args(socket);
        assert!(args.contains(&"--tun=userspace-networking".to_owned()));
        assert!(args.contains(&"--state=mem:".to_owned()));
        assert!(args.contains(&"--socks5-server=127.0.0.1:1055".to_owned()));
        assert!(args.contains(&"--outbound-http-proxy-listen=127.0.0.1:1056".to_owned()));
    }

    #[test]
    fn parses_running_needs_login_and_needs_approval_status_json() {
        let running = r#"{
            "BackendState": "Running",
            "TailscaleIPs": ["100.64.0.42", "fd7a:115c::42"],
            "CurrentTailnet": {"Name": "corp.ts.net"},
            "Self": {"DNSName": "api-refactor.corp.ts.net.", "Relay": "fra"}
        }"#;
        let parsed = parse_tailscale_status_json(3, running).unwrap();
        assert_eq!(parsed.generation, 3);
        assert_eq!(parsed.status, "connected");
        assert_eq!(parsed.tailnet_name.as_deref(), Some("corp.ts.net"));
        assert_eq!(parsed.tailscale_ip.as_deref(), Some("100.64.0.42"));
        assert_eq!(
            parsed.magic_dns.as_deref(),
            Some("api-refactor.corp.ts.net")
        );
        assert_eq!(parsed.transport.as_deref(), Some("DERP (fra)"));

        let login = r#"{
            "BackendState": "NeedsLogin",
            "AuthURL": "https://login.tailscale.com/a/abc123"
        }"#;
        let parsed = parse_tailscale_status_json(4, login).unwrap();
        assert_eq!(parsed.status, "needs_login");
        assert_eq!(
            parsed.auth_url.as_deref(),
            Some("https://login.tailscale.com/a/abc123")
        );

        let approval = r#"{
            "BackendState": "NeedsMachineAuth",
            "CurrentTailnet": {"Name": "corp.ts.net"}
        }"#;
        let parsed = parse_tailscale_status_json(5, approval).unwrap();
        assert_eq!(parsed.status, "needs_approval");
    }

    #[test]
    fn parses_needs_login_with_null_tailscale_ips_and_null_tailnet() {
        let login = r#"{
            "BackendState": "NeedsLogin",
            "AuthURL": "https://login.tailscale.com/a/gddf07f697d61d676",
            "TailscaleIPs": null,
            "CurrentTailnet": null,
            "Self": {"DNSName": "", "Relay": ""}
        }"#;
        let parsed = parse_tailscale_status_json(6, login).unwrap();
        assert_eq!(parsed.generation, 6);
        assert_eq!(parsed.status, "needs_login");
        assert_eq!(
            parsed.auth_url.as_deref(),
            Some("https://login.tailscale.com/a/gddf07f697d61d676")
        );
        assert!(parsed.tailscale_ip.is_none());
        assert!(parsed.tailnet_name.is_none());
    }

    #[tokio::test]
    async fn wif_retry_recovers_after_transient_dns_error() {
        let attempts = std::sync::atomic::AtomicUsize::new(0);
        let result = run_wif_up_with_retry(
            &[Duration::from_millis(1), Duration::from_millis(1)],
            || {
                let n = attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    if n == 0 {
                        let detail =
                            "dial tcp: lookup headscale.example.test on 192.0.2.1:53: no such host";
                        Err((
                            "tailscale_up_failed".to_owned(),
                            detail.to_owned(),
                            is_transient_tailscale_up_error(detail),
                        ))
                    } else {
                        Ok(())
                    }
                }
            },
        )
        .await;
        assert!(result.is_ok());
        assert_eq!(attempts.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn wif_retry_does_not_retry_non_transient_error_and_bounds_transient_attempts() {
        let non_transient_attempts = std::sync::atomic::AtomicUsize::new(0);
        let non_transient = run_wif_up_with_retry(
            &[Duration::from_millis(1), Duration::from_millis(1)],
            || {
                non_transient_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async {
                    let detail = "failed to exchange JWT: invalid_grant";
                    Err((
                        "tailscale_up_failed".to_owned(),
                        detail.to_owned(),
                        is_transient_tailscale_up_error(detail),
                    ))
                }
            },
        )
        .await;
        assert!(non_transient.is_err());
        assert_eq!(
            non_transient_attempts.load(std::sync::atomic::Ordering::SeqCst),
            1
        );

        let transient_attempts = std::sync::atomic::AtomicUsize::new(0);
        let exhausted = run_wif_up_with_retry(
            &[Duration::from_millis(1), Duration::from_millis(1)],
            || {
                transient_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async {
                    let detail = "lookup headscale.example.test on 192.0.2.1:53: no such host";
                    Err((
                        "tailscale_up_failed".to_owned(),
                        detail.to_owned(),
                        is_transient_tailscale_up_error(detail),
                    ))
                }
            },
        )
        .await;
        assert!(exhausted.is_err());
        assert_eq!(
            transient_attempts.load(std::sync::atomic::Ordering::SeqCst),
            3
        );
    }
}
