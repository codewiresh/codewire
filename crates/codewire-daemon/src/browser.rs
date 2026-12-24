//! The environment's managed Chromium browser (`browser.cdp.v1`,
//! `docs/dev/SANDBOX-BROWSER.md`): headless or headed Chromium on the
//! workload's loopback port 9222, run as the reserved durable session
//! [`BROWSER_SESSION_NAME`].
//!
//! Under `ProcessExecution::Runc`, the daemon runs outside the workload
//! container, writes nothing to `workload_root`, and stopping a durable
//! session kills only its launcher process; retained stopped sessions also
//! reuse their original `command` on restart. The daemon therefore launches a
//! constant inline launcher script and feeds validated options on stdin.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use codewire_daemon_proto::daemon::v1;
use codewire_daemon_proto::{
    BROWSER_DEBUG_PORT, BROWSER_SESSION_NAME, extract_cdp_browser_ws_path,
    validate_browser_proxy_server, validate_browser_viewport,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::sync::Mutex;
use tokio::time::Instant;
use tonic::Status;

use crate::Config;
use crate::durable_session::{SessionEngine, SessionError};
use crate::forward::WorkloadSockets;

const START_TIMEOUT: Duration = Duration::from_secs(10);
const START_POLL: Duration = Duration::from_millis(25);
const PROBE_TIMEOUT: Duration = Duration::from_millis(500);
const RESIZE_TIMEOUT: Duration = Duration::from_secs(2);
const LAUNCHED_LINE: &[u8] = b"codewire-browser: launched";
const OUTPUT_READ_LIMIT: u64 = 64 * 1024;
const MAX_VERSION_BODY_BYTES: usize = 16 * 1024;
const MAX_LIST_BODY_BYTES: usize = 64 * 1024;
const MAX_HEADER_BYTES: usize = 8 * 1024;

/// Constant in-workload launcher script. Reads a single tab-delimited config
/// line on stdin (`headless\twidth\theight\tport\tproxy`), creates a private
/// `0700` runtime directory under `/tmp`, attaches `setpriv --pdeathsig TERM`
/// to Chromium and a directory sweeper so `SIGKILL` of the launcher tears down
/// the browser and removes its profile directory.
const BROWSER_LAUNCHER_SCRIPT: &str = r#"set -euo pipefail
chromium_bin=$1
headless=''
width=''
height=''
port=''
bind_addr=''
proxy=''
IFS=$'\t' read -r -t 10 headless width height port bind_addr proxy || true
if [[ "$headless" != 0 && "$headless" != 1 ]] || [[ ! "$width" =~ ^[0-9]+$ ]] || [[ ! "$height" =~ ^[0-9]+$ ]] || [[ ! "$port" =~ ^[0-9]+$ ]]; then
  echo 'codewire-browser: invalid launch config on standard input' >&2
  exit 1
fi
if [[ -z "$bind_addr" ]]; then
  bind_addr='127.0.0.1'
fi
runtime_dir=$(mktemp -d /tmp/codewire-browser.XXXXXX)
readonly runtime_dir
readonly with_launcher=(setpriv --pdeathsig TERM)
args=(
  "--remote-debugging-port=$port"
  "--remote-debugging-address=$bind_addr"
  "--user-data-dir=$runtime_dir/profile"
  "--window-size=${width},${height}"
  "--disable-dev-shm-usage"
  "--no-first-run"
  "--no-default-browser-check"
  "--disable-sync"
  "--disable-extensions"
  "--disable-default-apps"
  "--mute-audio"
  "--password-store=basic"
  "--use-mock-keychain"
  "--disable-background-networking"
  "--disable-component-update"
  "--disable-background-timer-throttling"
  "--disable-backgrounding-occluded-windows"
  "--disable-renderer-backgrounding"
  "--disable-ipc-flooding-protection"
  "--metrics-recording-only"
  "--no-pings"
)
if [[ "$headless" == 1 ]]; then
  args=("--headless=new" "${args[@]}")
fi
if [[ -n "$proxy" ]]; then
  args+=("--proxy-server=$proxy")
fi
args+=("about:blank")
browser_pid=''
finish() {
  if [[ -n "$browser_pid" ]]; then
    kill "$browser_pid" 2>/dev/null || true
    wait "$browser_pid" 2>/dev/null || true
  fi
  rm -rf -- "$runtime_dir"
}
trap finish EXIT
trap 'exit 143' TERM INT HUP
"${with_launcher[@]}" "$chromium_bin" "${args[@]}" &
browser_pid=$!
"${with_launcher[@]}" bash -c '
  runtime=$1
  child=$2
  cleanup() {
    for _ in $(seq 20); do
      kill -0 "$child" 2>/dev/null || break
      sleep 0.1
    done
    rm -rf -- "$runtime"
    exit 0
  }
  trap cleanup TERM
  setpriv --pdeathsig KILL sleep infinity &
  wait
' sweep "$runtime_dir" "$browser_pid" &
sleep 0.02
if ! kill -0 "$browser_pid" 2>/dev/null; then
  wait "$browser_pid"
  exit 1
fi
echo 'codewire-browser: launched'
wait "$browser_pid"
"#;

/// Where the workspace image keeps Chromium and which loopback port it opens.
#[derive(Clone, Debug)]
pub(crate) struct Layout {
    pub(crate) chromium: String,
    pub(crate) port: u16,
    pub(crate) start_timeout: Duration,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            chromium: "/usr/bin/chromium".into(),
            port: BROWSER_DEBUG_PORT,
            start_timeout: START_TIMEOUT,
        }
    }
}

/// Validated launch parameters parsed once from `StartBrowserRequest`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LaunchOptions {
    headless: bool,
    viewport_width: u32,
    viewport_height: u32,
    proxy_server: Option<String>,
}

impl LaunchOptions {
    fn from_request(request: &v1::StartBrowserRequest) -> Result<Self, Status> {
        let headless = request.headless.unwrap_or(true);
        let (viewport_width, viewport_height) =
            validate_browser_viewport(request.viewport_width, request.viewport_height)
                .map_err(|error| Status::invalid_argument(error.to_string()))?;
        let proxy_server = validate_browser_proxy_server(&request.proxy_server)
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        Ok(Self {
            headless,
            viewport_width,
            viewport_height,
            proxy_server,
        })
    }

    fn stdin_line(&self, port: u16, bind_addr: &str) -> Vec<u8> {
        let headless_flag = u8::from(self.headless);
        let proxy = self.proxy_server.as_deref().unwrap_or("");
        format!(
            "{headless_flag}\t{}\t{}\t{port}\t{bind_addr}\t{proxy}\n",
            self.viewport_width, self.viewport_height
        )
        .into_bytes()
    }
}

struct Running {
    session_id: String,
    headless: bool,
    viewport_width: u32,
    viewport_height: u32,
    _cdp_proxy: Option<cdp_proxy::CdpLoopbackProxy>,
}

/// An unbound headless Chromium pre-warmed before a `preload: "browser"`
/// warm-pool VM pauses under `WARM_IDLE_PAUSE_GRACE` (#7566).
///
/// Owns its own credential-free `SessionEngine` so no pre-bind session state
/// leaks into the bound daemon's `SessionEngine`. Dropping it cancels its
/// private engine and tears down Chromium automatically.
pub struct PrewarmedBrowser {
    engine: SessionEngine,
    session_id: String,
    port: u16,
    viewport_width: u32,
    viewport_height: u32,
    _cdp_proxy: Option<cdp_proxy::CdpLoopbackProxy>,
    _cancel_on_drop: tokio_util::sync::DropGuard,
}

impl PrewarmedBrowser {
    /// Launches headless Chromium (`1280x720`, `about:blank`) using the default
    /// workload layout and waits until `/json/version` and `/json/list` confirm
    /// a live page target.
    pub async fn start(config: &Config) -> Result<Self, Status> {
        Self::start_with_layout(config, Layout::default()).await
    }

    pub(crate) async fn start_with_layout(config: &Config, layout: Layout) -> Result<Self, Status> {
        let port = layout.port;
        let engine = SessionEngine::new(
            config,
            crate::credential_bridge::CredentialBridge::new(None),
        );
        let cancel_on_drop = engine.cancel_on_drop();
        let launcher = Browser::new(config, engine.clone(), WorkloadSockets::default(), layout);
        match launcher.start(v1::StartBrowserRequest::default()).await {
            Ok(started) => {
                let (session_id, cdp_proxy) = {
                    let mut slot = launcher.inner.slot.lock().await;
                    let running = slot
                        .current
                        .take()
                        .ok_or_else(|| Status::internal("pre-warmed browser missing session id"))?;
                    (running.session_id, running._cdp_proxy)
                };
                let running = started.running.unwrap_or_default();
                Ok(Self {
                    engine,
                    session_id,
                    port,
                    viewport_width: running.viewport_width,
                    viewport_height: running.viewport_height,
                    _cdp_proxy: cdp_proxy,
                    _cancel_on_drop: cancel_on_drop,
                })
            }
            Err(error) => {
                let _ = engine.shutdown().await;
                Err(error)
            }
        }
    }

    async fn observe_running(
        &self,
        viewport_width: u32,
        viewport_height: u32,
    ) -> Option<v1::Browser> {
        let session = self.engine.get(&self.session_id).await.ok()?;
        if !is_live(&session) {
            return None;
        }
        Some(v1::Browser {
            state: v1::BrowserState::Running as i32,
            unavailable_reason: String::new(),
            running: Some(v1::BrowserRunning {
                port: u32::from(self.port),
                headless: true,
                viewport_width,
                viewport_height,
                started_at: session.started_at,
            }),
        })
    }

    /// Stops Chromium cleanly and shuts down the private prewarm engine.
    pub async fn shutdown(self) {
        let _ = self.engine.stop(&self.session_id).await;
        let _ = self.engine.shutdown().await;
    }
}

struct AdoptedPrewarm {
    prewarm: PrewarmedBrowser,
    /// True until the first `StartBrowser` after bind claims/configures this
    /// pre-warmed instance. Once false, subsequent `StartBrowser` calls remain
    /// strictly idempotent.
    untouched: bool,
    viewport_width: u32,
    viewport_height: u32,
}

#[derive(Default)]
struct BrowserSlot {
    current: Option<Running>,
    prewarmed: Option<AdoptedPrewarm>,
}

struct Inner {
    config: Config,
    engine: SessionEngine,
    sockets: WorkloadSockets,
    layout: Layout,
    /// Held across a start and a stop, so one runs at a time.
    slot: Mutex<BrowserSlot>,
    /// A start is in flight: a reader answers `starting` instead of waiting.
    starting: AtomicBool,
}

#[derive(Clone)]
pub(crate) struct Browser {
    inner: Arc<Inner>,
}

impl Browser {
    pub(crate) fn new(
        config: &Config,
        engine: SessionEngine,
        sockets: WorkloadSockets,
        layout: Layout,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                config: config.clone(),
                engine,
                sockets,
                layout,
                slot: Mutex::new(BrowserSlot::default()),
                starting: AtomicBool::new(false),
            }),
        }
    }

    /// Adopts a browser pre-warmed prior to binding so `GetBrowser`,
    /// `StartBrowser`, and `StopBrowser` reuse it seamlessly without restarting
    /// Chromium.
    pub(crate) fn adopt_prewarmed(&self, prewarm: PrewarmedBrowser) {
        let viewport_width = prewarm.viewport_width;
        let viewport_height = prewarm.viewport_height;
        let adopted = AdoptedPrewarm {
            prewarm,
            untouched: true,
            viewport_width,
            viewport_height,
        };
        // Called once during service construction before requests arrive.
        let mut slot = self
            .inner
            .slot
            .try_lock()
            .expect("browser slot is uncontended during service construction");
        slot.prewarmed = Some(adopted);
    }

    /// Stops and shuts down any adopted pre-warmed browser on daemon shutdown.
    pub(crate) async fn shutdown_prewarmed(&self) {
        let prewarm = {
            let mut slot = self.inner.slot.lock().await;
            slot.prewarmed.take().map(|adopted| adopted.prewarm)
        };
        if let Some(prewarm) = prewarm {
            prewarm.shutdown().await;
        }
    }

    /// Whether `session` is the managed browser's, which the generic session
    /// API neither launches, restarts nor writes to.
    pub(crate) fn owns(session: &v1::SessionRecord) -> bool {
        session.name == BROWSER_SESSION_NAME
    }

    pub(crate) async fn get(&self) -> Result<v1::Browser, Status> {
        if let Err(reason) = self.available() {
            return Ok(unavailable(reason));
        }
        if self.inner.starting.load(Ordering::Acquire) {
            return Ok(in_state(v1::BrowserState::Starting));
        }
        let mut slot = self.inner.slot.lock().await;
        Ok(self.observe(&mut slot).await)
    }

    /// Starts the managed browser, or returns the one already running. Runs to
    /// completion even if the caller disconnects so a launcher is never left
    /// orphaned.
    pub(crate) async fn start(
        &self,
        request: v1::StartBrowserRequest,
    ) -> Result<v1::Browser, Status> {
        let options = LaunchOptions::from_request(&request)?;
        self.available().map_err(|reason| {
            Status::failed_precondition(format!(
                "this environment's image has no browser: {reason}"
            ))
        })?;
        let browser = self.clone();
        tokio::spawn(async move { browser.start_recorded(options).await })
            .await
            .map_err(unfinished)?
    }

    async fn start_recorded(&self, options: LaunchOptions) -> Result<v1::Browser, Status> {
        let mut slot = self.inner.slot.lock().await;
        let existing = self.observe(&mut slot).await;
        if existing.state == v1::BrowserState::Running as i32 {
            if let Some(adopted) = slot.prewarmed.as_mut()
                && adopted.untouched
            {
                if options.headless && options.proxy_server.is_none() {
                    if options.viewport_width == adopted.viewport_width
                        && options.viewport_height == adopted.viewport_height
                    {
                        adopted.untouched = false;
                        return Ok(existing);
                    }
                    match self
                        .resize_window_loopback(options.viewport_width, options.viewport_height)
                        .await
                    {
                        Ok(()) => {
                            adopted.viewport_width = options.viewport_width;
                            adopted.viewport_height = options.viewport_height;
                            adopted.untouched = false;
                            return Ok(self.observe(&mut slot).await);
                        }
                        Err(reason) => {
                            tracing::warn!(
                                reason,
                                width = options.viewport_width,
                                height = options.viewport_height,
                                "pre-warmed browser viewport resize failed; falling back to fresh launch"
                            );
                        }
                    }
                } else if !options.headless && !self.inner.engine.display().is_running() {
                    return Err(Status::failed_precondition(
                        "start the desktop before starting a headed browser",
                    ));
                }
                // Either headed/proxy was requested on an untouched prewarmed
                // browser, or loopback resize failed: tear down the prewarmed
                // browser cleanly and launch fresh with the requested options.
                if let Some(old) = slot.prewarmed.take() {
                    old.prewarm.shutdown().await;
                }
            } else {
                return Ok(existing);
            }
        }
        if !options.headless && !self.inner.engine.display().is_running() {
            return Err(Status::failed_precondition(
                "start the desktop before starting a headed browser",
            ));
        }
        self.inner.starting.store(true, Ordering::Release);
        let started = self.launch(&options).await;
        self.inner.starting.store(false, Ordering::Release);
        let (running, browser) = started?;
        slot.current = Some(running);
        Ok(browser)
    }

    /// Stops the managed browser. Finishes even if the caller disconnects.
    pub(crate) async fn stop(&self) -> Result<v1::Browser, Status> {
        if let Err(reason) = self.available() {
            return Ok(unavailable(reason));
        }
        let browser = self.clone();
        tokio::spawn(async move {
            let mut slot = browser.inner.slot.lock().await;
            if let Some(adopted) = slot.prewarmed.take() {
                adopted.prewarm.shutdown().await;
            }
            if let Some(running) = slot.current.as_ref() {
                browser.end(&running.session_id).await?;
            }
            slot.current = None;
            Ok(in_state(v1::BrowserState::Stopped))
        })
        .await
        .map_err(unfinished)?
    }

    /// Stops the session `session_id`, which carries the browser's name.
    pub(crate) async fn stop_session(&self, session_id: &str) -> Result<v1::SessionRecord, Status> {
        self.stop().await?;
        let engine = &self.inner.engine;
        let session = engine.get(session_id).await.map_err(status)?;
        if is_live(&session) {
            return engine.stop(session_id).await.map_err(status);
        }
        Ok(session)
    }

    fn available(&self) -> Result<(), String> {
        let path = &self.inner.layout.chromium;
        let seen = self.inner.config.process_execution.workload_path(path);
        // Accept a regular file or symlink beneath workload_root without
        // following symlinks across the container root boundary.
        let present = std::fs::symlink_metadata(&seen)
            .is_ok_and(|found| found.is_file() || found.file_type().is_symlink());
        if !present {
            return Err(format!("chromium ({path}) is not in the image"));
        }
        Ok(())
    }

    async fn observe(&self, slot: &mut BrowserSlot) -> v1::Browser {
        if let Some(adopted) = slot.prewarmed.as_ref() {
            if let Some(view) = adopted
                .prewarm
                .observe_running(adopted.viewport_width, adopted.viewport_height)
                .await
            {
                return view;
            }
            if let Some(dead) = slot.prewarmed.take() {
                dead.prewarm.shutdown().await;
            }
        }
        if let Some(running) = slot.current.as_ref() {
            if let Ok(session) = self.inner.engine.get(&running.session_id).await
                && is_live(&session)
            {
                return self.running_view(&session, running);
            }
            slot.current = None;
        }
        in_state(v1::BrowserState::Stopped)
    }

    async fn launch(&self, options: &LaunchOptions) -> Result<(Running, v1::Browser), Status> {
        let allowed_uid = match &self.inner.config.process_execution {
            crate::execution::ProcessExecution::Runc(runc) => runc.uid,
            _ => crate::loopback_peer::current_euid(),
        };
        let cdp_proxy = match cdp_proxy::CdpLoopbackProxy::try_start_ipv4_to_ipv6(
            &self.inner.config,
            &self.inner.sockets,
            self.inner.layout.port,
            allowed_uid,
        )
        .await
        {
            Ok(proxy) => proxy,
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    port = self.inner.layout.port,
                    "failed to start peer-UID CDP loopback proxy; falling back to direct loopback"
                );
                None
            }
        };
        let bind_addr = if cdp_proxy.is_some() {
            "::1"
        } else {
            "127.0.0.1"
        };
        let session = self.launch_session().await?;
        let session_id = session.session_id.clone();
        let started = async {
            let line = options.stdin_line(self.inner.layout.port, bind_addr);
            self.inner
                .engine
                .browser_input(&session_id, line)
                .await
                .map_err(status)?;
            self.wait_until_ready(&session).await
        }
        .await;
        match started {
            Ok(session) => {
                let running = Running {
                    session_id,
                    headless: options.headless,
                    viewport_width: options.viewport_width,
                    viewport_height: options.viewport_height,
                    _cdp_proxy: cdp_proxy,
                };
                let view = self.running_view(&session, &running);
                Ok((running, view))
            }
            Err(refusal) => {
                drop(cdp_proxy);
                // Best effort: the refusal is what the caller needs, and a
                // launcher that already ended has nothing left to stop.
                let _ = self.end(&session_id).await;
                Err(refusal)
            }
        }
    }

    fn launcher_command(&self) -> Vec<String> {
        vec![
            "/bin/bash".into(),
            "-c".into(),
            BROWSER_LAUNCHER_SCRIPT.into(),
            BROWSER_SESSION_NAME.into(),
            self.inner.layout.chromium.clone(),
        ]
    }

    async fn launch_session(&self) -> Result<v1::SessionRecord, Status> {
        let engine = &self.inner.engine;
        let command = self.launcher_command();
        let retained = engine
            .list()
            .await
            .map_err(status)?
            .into_iter()
            .find(Self::owns);
        match retained {
            None => engine
                .launch(v1::LaunchSessionRequest {
                    command,
                    name: BROWSER_SESSION_NAME.into(),
                    ..Default::default()
                })
                .await
                .map_err(status),
            Some(session) if session.command == command && !session.pty => {
                engine.restart(&session.session_id).await.map_err(status)
            }
            Some(_) => Err(Status::failed_precondition(format!(
                "a session named {BROWSER_SESSION_NAME} that is not the browser is in the way; \
                 the browser can start once that session is stopped and its record is gone"
            ))),
        }
    }

    async fn wait_until_ready(
        &self,
        launched: &v1::SessionRecord,
    ) -> Result<v1::SessionRecord, Status> {
        let engine = &self.inner.engine;
        let port = self.inner.layout.port;
        let start_timeout = self.inner.layout.start_timeout;
        let deadline = Instant::now() + start_timeout;
        // A restarted session's earlier output is not this start's.
        let output_start = launched.output_end_offset;
        loop {
            let session = engine.get(&launched.session_id).await.map_err(status)?;
            if !is_live(&session) {
                return Err(ended_start(&session, port));
            }
            if self
                .said_launched(&launched.session_id, output_start)
                .await?
                && self.cdp_ready().await
            {
                // Confirm the browser's own session stayed live across the
                // probe so a rogue listener on port 9222 never reads as ready.
                let confirmed = engine.get(&launched.session_id).await.map_err(status)?;
                if !is_live(&confirmed) {
                    return Err(ended_start(&confirmed, port));
                }
                return Ok(confirmed);
            }
            if Instant::now() >= deadline {
                return Err(Status::deadline_exceeded(format!(
                    "the browser was not ready within {} seconds",
                    start_timeout.as_secs()
                )));
            }
            tokio::time::sleep(START_POLL).await;
        }
    }

    async fn said_launched(&self, session_id: &str, offset: u64) -> Result<bool, Status> {
        let output = self
            .inner
            .engine
            .read_output(v1::ReadSessionOutputRequest {
                session_id: session_id.to_owned(),
                offset,
                limit: OUTPUT_READ_LIMIT,
                allow_history_gap: true,
            })
            .await
            .map_err(status)?;
        let printed: Vec<u8> = output
            .chunks
            .into_iter()
            .flat_map(|chunk| chunk.data)
            .collect();
        Ok(printed
            .split(|byte| *byte == b'\n')
            .any(|line| line == LAUNCHED_LINE))
    }

    /// Probes `127.0.0.1:{port}` for both a valid `/json/version` browser WS
    /// path and at least one `"type": "page"` target in `/json/list`, returning
    /// `(ws_path, page_target_id)`.
    async fn cdp_targets(&self) -> Option<(String, String)> {
        let port = self.inner.layout.port;
        let version_body = self
            .http_get_loopback("/json/version", MAX_VERSION_BODY_BYTES)
            .await
            .ok()?;
        let version_json = serde_json::from_slice::<Value>(&version_body).ok()?;
        let ws_url = version_json
            .get("webSocketDebuggerUrl")
            .and_then(Value::as_str)?;
        let ws_path = extract_cdp_browser_ws_path(ws_url, port)?.to_owned();
        let list_body = self
            .http_get_loopback("/json/list", MAX_LIST_BODY_BYTES)
            .await
            .ok()?;
        let targets = serde_json::from_slice::<Value>(&list_body).ok()?;
        let target_id = targets.as_array()?.iter().find_map(|entry| {
            (entry.get("type").and_then(Value::as_str) == Some("page"))
                .then(|| entry.get("id").and_then(Value::as_str))
                .flatten()
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
        })?;
        Some((ws_path, target_id))
    }

    async fn cdp_ready(&self) -> bool {
        self.cdp_targets().await.is_some()
    }

    /// Resizes the pre-warmed browser's window persistently via loopback CDP
    /// `Browser.getWindowForTarget` + `Browser.setWindowBounds`.
    async fn resize_window_loopback(&self, width: u32, height: u32) -> Result<(), &'static str> {
        let port = self.inner.layout.port;
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        tokio::time::timeout(RESIZE_TIMEOUT, async {
            let (ws_path, target_id) = self
                .cdp_targets()
                .await
                .ok_or("CDP /json/version or /json/list unavailable")?;
            let mut stream = self
                .inner
                .sockets
                .connect(&self.inner.config, target)
                .await
                .map_err(|_| "failed connecting to workload loopback CDP port")?;
            cdp_resize::resize_browser_window(
                &mut stream,
                port,
                &ws_path,
                &target_id,
                width,
                height,
            )
            .await
        })
        .await
        .map_err(|_| "loopback CDP window resize timed out")?
    }

    async fn http_get_loopback(&self, path: &str, max_body: usize) -> Result<Vec<u8>, ()> {
        let port = self.inner.layout.port;
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let request =
            format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
        tokio::time::timeout(PROBE_TIMEOUT, async {
            let mut stream = self
                .inner
                .sockets
                .connect(&self.inner.config, target)
                .await
                .map_err(|_| ())?;
            read_http_ok_response(&mut stream, request.as_bytes(), max_body).await
        })
        .await
        .map_err(|_| ())?
    }

    async fn end(&self, session_id: &str) -> Result<(), Status> {
        match self.inner.engine.stop(session_id).await {
            Ok(_) | Err(SessionError::NotFound(_)) => Ok(()),
            Err(error) => Err(status(error)),
        }
    }

    fn running_view(&self, session: &v1::SessionRecord, running: &Running) -> v1::Browser {
        v1::Browser {
            state: v1::BrowserState::Running as i32,
            unavailable_reason: String::new(),
            running: Some(v1::BrowserRunning {
                port: u32::from(self.inner.layout.port),
                headless: running.headless,
                viewport_width: running.viewport_width,
                viewport_height: running.viewport_height,
                started_at: session.started_at,
            }),
        }
    }
}

async fn read_http_ok_response<S>(
    stream: &mut S,
    request: &[u8],
    max_body: usize,
) -> Result<Vec<u8>, ()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    stream.write_all(request).await.map_err(|_| ())?;
    stream.flush().await.map_err(|_| ())?;
    let max_total = MAX_HEADER_BYTES.saturating_add(max_body);
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let read = stream.read(&mut chunk).await.map_err(|_| ())?;
        if read == 0 {
            return parse_http_ok_body(&raw, max_body, true).and_then(|opt| opt.ok_or(()));
        }
        if raw.len().saturating_add(read) > max_total {
            return Err(());
        }
        raw.extend_from_slice(&chunk[..read]);
        // Chromium's CDP HTTP server ignores `Connection: close` on HTTP/1.1
        // and keeps the socket open after sending `Content-Length` bytes, so
        // return as soon as a framed response is complete.
        if let Some(body) = parse_http_ok_body(&raw, max_body, false)? {
            return Ok(body);
        }
    }
}

fn parse_http_ok_body(raw: &[u8], max_body: usize, eof: bool) -> Result<Option<Vec<u8>>, ()> {
    let Some(header_end) = raw.windows(4).position(|window| window == b"\r\n\r\n") else {
        if eof || raw.len() > MAX_HEADER_BYTES {
            return Err(());
        }
        return Ok(None);
    };
    if header_end > MAX_HEADER_BYTES {
        return Err(());
    }
    let header_text = std::str::from_utf8(&raw[..header_end]).map_err(|_| ())?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().ok_or(())?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().ok_or(())?;
    let code = status_parts.next().ok_or(())?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") || code != "200" {
        return Err(());
    }
    let mut chunked = false;
    let mut content_length: Option<usize> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        } else if name.eq_ignore_ascii_case("content-length") {
            let parsed = value.parse::<usize>().map_err(|_| ())?;
            if parsed > max_body {
                return Err(());
            }
            if let Some(existing) = content_length
                && existing != parsed
            {
                return Err(());
            }
            content_length = Some(parsed);
        }
    }
    let body = &raw[header_end + 4..];
    if chunked {
        match decode_chunked_body(body, max_body) {
            Some(decoded) => Ok(Some(decoded)),
            None if eof => Err(()),
            None => Ok(None),
        }
    } else if let Some(expected) = content_length {
        if body.len() >= expected {
            Ok(Some(body[..expected].to_vec()))
        } else if eof {
            Err(())
        } else {
            Ok(None)
        }
    } else if eof {
        if body.len() <= max_body {
            Ok(Some(body.to_vec()))
        } else {
            Err(())
        }
    } else {
        Ok(None)
    }
}

fn decode_chunked_body(mut rest: &[u8], max_body: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let crlf = rest.windows(2).position(|window| window == b"\r\n")?;
        let size_line = std::str::from_utf8(&rest[..crlf]).ok()?;
        let size_hex = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(size_hex, 16).ok()?;
        rest = &rest[crlf + 2..];
        if chunk_len == 0 {
            return Some(out);
        }
        if out.len().saturating_add(chunk_len) > max_body || rest.len() < chunk_len + 2 {
            return None;
        }
        out.extend_from_slice(&rest[..chunk_len]);
        if &rest[chunk_len..chunk_len + 2] != b"\r\n" {
            return None;
        }
        rest = &rest[chunk_len + 2..];
    }
}

fn in_state(state: v1::BrowserState) -> v1::Browser {
    v1::Browser {
        state: state as i32,
        unavailable_reason: String::new(),
        running: None,
    }
}

fn unavailable(reason: String) -> v1::Browser {
    v1::Browser {
        state: v1::BrowserState::Unavailable as i32,
        unavailable_reason: reason,
        running: None,
    }
}

fn status(error: SessionError) -> Status {
    crate::durable_session::status_from_session_error(error)
}

fn ended_start(session: &v1::SessionRecord, port: u16) -> Status {
    if session.status_message == crate::durable_session::LAUNCH_PROJECTION_DENIED {
        return Status::aborted(format!(
            "the browser did not start: the environment denied its launch ({})",
            session.status_message
        ));
    }
    Status::failed_precondition(format!(
        "the browser did not start ({}); another process may hold port {port}",
        session.status_message
    ))
}

fn is_live(session: &v1::SessionRecord) -> bool {
    session.state == v1::SessionLifecycleState::Starting as i32
        || session.state == v1::SessionLifecycleState::Running as i32
}

fn unfinished(error: tokio::task::JoinError) -> Status {
    Status::internal(format!("the browser's task did not finish: {error}"))
}

mod cdp_proxy;
mod cdp_resize;
#[cfg(test)]
mod lifecycle_tests;
#[cfg(test)]
mod service_tests;
