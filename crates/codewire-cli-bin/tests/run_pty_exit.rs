//! PTY-driven CLI journeys for foreground `cw run` and `cw attach` at a
//! terminal (#6355; `docs/journeys/cloud-sandbox.md`, `sandbox-run-exec`, and
//! `docs/journeys/snapshots-and-forks.md`):
//! - `cw run ENV -- cmd` at a terminal returns when `cmd` ends, with `cmd`'s
//!   exit status (0 or non-zero), prints the ended hint line, restores terminal
//!   termios, and keeps the session listed with its saved output;
//! - `cw run --tty ENV -- bash` forwards PTY input and returns with the shell's
//!   exit status when the shell exits;
//! - detaching with `Ctrl+B d` while a foreground run is still running leaves
//!   the session running;
//! - `cw attach` to an exited session stays attached until `Ctrl+C` and offers
//!   `Ctrl+B r` to restart it.
#![cfg(any(target_os = "linux", target_os = "macos"))]
// A test reports failure by panicking, so it may unwrap.
#![allow(clippy::unwrap_used)]

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsRawFd as _, FromRawFd as _};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use buffa::Message;
use codewire_proto::codewire::v1 as proto;
use connectrpc::{
    ConnectError, InboundStream, RequestContext, ServiceRequest, ServiceResult, ServiceStream,
};
use futures::StreamExt as _;
use tokio::sync::mpsc;

const API_KEY: &str = "cw_synthetic_run_pty_exit_key";
const ORG: &str = "5d0c6b9a-2f41-4e8a-9c3b-7a1e2d3c4b5f";
const ENVIRONMENT: &str = "8e2f1a3b-5c4d-4e6f-9a8b-0c1d2e3f4a5b";
const HANG_GUARD: Duration = Duration::from_secs(30);

#[derive(Clone)]
struct StoredSession {
    id: String,
    name: String,
    command: Vec<String>,
    pty: bool,
    state: proto::EnvironmentSessionState,
    exit_code: Option<i32>,
    output: Vec<u8>,
    launch_generation: u64,
    interactive_shell: bool,
    hold_open: bool,
    resizes: Vec<(u32, u32)>,
}

#[derive(Default)]
struct Fixture {
    next_id: usize,
    sessions: Vec<StoredSession>,
}

impl Fixture {
    fn find(&self, session_id: &str) -> Option<&StoredSession> {
        self.sessions.iter().find(|s| s.id == session_id)
    }

    fn find_mut(&mut self, session_id: &str) -> Option<&mut StoredSession> {
        self.sessions.iter_mut().find(|s| s.id == session_id)
    }
}

impl StoredSession {
    fn to_proto(&self) -> proto::EnvironmentSession {
        proto::EnvironmentSession {
            session_id: self.id.clone(),
            name: self.name.clone(),
            command: self.command.clone(),
            working_dir: "/workspace".into(),
            pty: self.pty,
            state: self.state.into(),
            exit_code: self.exit_code,
            output_end_offset: self.output.len() as u64,
            launch_generation: self.launch_generation,
            ..Default::default()
        }
    }
}

fn output_chunk(offset: u64, data: &[u8]) -> proto::AttachSessionResponse {
    proto::AttachSessionResponse {
        event: Some(proto::attach_session_response::Event::Output(Box::new(
            proto::EnvironmentSessionOutputChunk {
                offset,
                next_offset: offset + data.len() as u64,
                data: data.to_vec(),
                ..Default::default()
            },
        ))),
        ..Default::default()
    }
}

fn status_frame(session: &StoredSession) -> proto::AttachSessionResponse {
    proto::AttachSessionResponse {
        event: Some(proto::attach_session_response::Event::Status(Box::new(
            proto::AttachSessionStatus {
                session: Some(session.to_proto()).into(),
                ..Default::default()
            },
        ))),
        ..Default::default()
    }
}

struct SessionService {
    state: Arc<Mutex<Fixture>>,
}

#[allow(refining_impl_trait)]
impl proto::EnvironmentSessionService for SessionService {
    async fn launch_session(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, proto::LaunchSessionRequest>,
    ) -> ServiceResult<proto::LaunchSessionResponse> {
        let req = request.view();
        let command: Vec<String> = req.command.iter().map(|s| (*s).to_owned()).collect();
        let mut fixture = self.state.lock().unwrap();
        fixture.next_id += 1;
        let id = format!("session-11111111-1111-4111-8111-{:012}", fixture.next_id);
        let joined = command.join(" ");
        let (state, exit_code, output, interactive_shell, hold_open) =
            if command.first().map(String::as_str) == Some("bash") {
                (
                    proto::EnvironmentSessionState::Running,
                    None,
                    b"guest$ ".to_vec(),
                    true,
                    false,
                )
            } else if command.first().map(String::as_str) == Some("sleep") {
                (
                    proto::EnvironmentSessionState::Running,
                    None,
                    b"live-ready\r\n".to_vec(),
                    false,
                    true,
                )
            } else if joined.contains("exit 3") {
                (
                    proto::EnvironmentSessionState::Running,
                    Some(3),
                    b"hi\r\n".to_vec(),
                    false,
                    false,
                )
            } else {
                (
                    proto::EnvironmentSessionState::Running,
                    Some(0),
                    b"before\r\n".to_vec(),
                    false,
                    false,
                )
            };
        let stored = StoredSession {
            id,
            name: req.name.to_owned(),
            command,
            pty: req.pty,
            state,
            exit_code,
            output,
            launch_generation: 1,
            interactive_shell,
            hold_open,
            resizes: Vec::new(),
        };
        let view = stored.to_proto();
        fixture.sessions.push(stored);
        connectrpc::Response::ok(proto::LaunchSessionResponse {
            session: Some(view).into(),
            ..Default::default()
        })
    }

    async fn list_sessions(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, proto::ListSessionsRequest>,
    ) -> ServiceResult<proto::ListSessionsResponse> {
        let sessions = self
            .state
            .lock()
            .unwrap()
            .sessions
            .iter()
            .map(StoredSession::to_proto)
            .collect();
        connectrpc::Response::ok(proto::ListSessionsResponse {
            sessions,
            ..Default::default()
        })
    }

    async fn get_session(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, proto::GetSessionRequest>,
    ) -> ServiceResult<proto::GetSessionResponse> {
        let id = request.view().session_id;
        let session = self
            .state
            .lock()
            .unwrap()
            .find(id)
            .map(StoredSession::to_proto)
            .ok_or_else(|| ConnectError::not_found("session not found"))?;
        connectrpc::Response::ok(proto::GetSessionResponse {
            session: Some(session).into(),
            ..Default::default()
        })
    }

    async fn stop_session(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, proto::StopSessionRequest>,
    ) -> ServiceResult<proto::StopSessionResponse> {
        Err(ConnectError::unimplemented("unused"))
    }

    async fn restart_session(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, proto::RestartSessionRequest>,
    ) -> ServiceResult<proto::RestartSessionResponse> {
        let id = request.view().session_id;
        let mut fixture = self.state.lock().unwrap();
        let session = fixture
            .find_mut(id)
            .ok_or_else(|| ConnectError::not_found("session not found"))?;
        session.launch_generation += 1;
        session.state = proto::EnvironmentSessionState::Running;
        session.output = b"restarted\r\n".to_vec();
        let view = session.to_proto();
        connectrpc::Response::ok(proto::RestartSessionResponse {
            session: Some(view).into(),
            ..Default::default()
        })
    }

    async fn send_session_input(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, proto::SendSessionInputRequest>,
    ) -> ServiceResult<proto::SendSessionInputResponse> {
        Err(ConnectError::unimplemented("unused"))
    }

    async fn read_session_output(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, proto::ReadSessionOutputRequest>,
    ) -> ServiceResult<proto::ReadSessionOutputResponse> {
        let req = request.view();
        let fixture = self.state.lock().unwrap();
        let session = fixture
            .find(req.session_id)
            .ok_or_else(|| ConnectError::not_found("session not found"))?;
        let start = usize::try_from(req.offset)
            .unwrap()
            .min(session.output.len());
        let data = session.output[start..].to_vec();
        let chunks = if data.is_empty() {
            Vec::new()
        } else {
            vec![proto::EnvironmentSessionOutputChunk {
                offset: start as u64,
                next_offset: session.output.len() as u64,
                data,
                ..Default::default()
            }]
        };
        connectrpc::Response::ok(proto::ReadSessionOutputResponse {
            chunks,
            next_offset: session.output.len() as u64,
            eof: true,
            retained_start_offset: 0,
            history_gap: false,
            ..Default::default()
        })
    }

    async fn attach_session(
        &self,
        _ctx: RequestContext,
        mut requests: InboundStream<proto::AttachSessionRequest>,
    ) -> ServiceResult<ServiceStream<proto::AttachSessionResponse>> {
        let Some(Ok(first)) = requests.next().await else {
            return Err(ConnectError::invalid_argument("missing attach open"));
        };
        let first = first.to_owned_message();
        let Some(proto::attach_session_request::Input::Open(open)) = first.input else {
            return Err(ConnectError::invalid_argument("first message must be open"));
        };
        let session_id = open.session_id;
        let offset = usize::try_from(open.output_offset).unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        drive_session_stream(Arc::clone(&self.state), session_id, offset, requests, tx);
        let stream = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        connectrpc::Response::stream_ok(stream)
    }
}

fn drive_session_stream(
    state: Arc<Mutex<Fixture>>,
    session_id: String,
    offset: usize,
    mut requests: InboundStream<proto::AttachSessionRequest>,
    tx: mpsc::UnboundedSender<Result<proto::AttachSessionResponse, ConnectError>>,
) {
    tokio::spawn(async move {
        let (interactive_shell, hold_open) = {
            let mut fixture = state.lock().unwrap();
            let Some(session) = fixture.find_mut(&session_id) else {
                let _ = tx.send(Err(ConnectError::not_found("session not found")));
                return;
            };
            let start = offset.min(session.output.len());
            if start < session.output.len() {
                let _ = tx.send(Ok(output_chunk(start as u64, &session.output[start..])));
            }
            if !session.interactive_shell && !session.hold_open {
                session.state = proto::EnvironmentSessionState::Exited;
                if session.exit_code.is_none() {
                    session.exit_code = Some(0);
                }
                let _ = tx.send(Ok(status_frame(session)));
                return;
            }
            let _ = tx.send(Ok(status_frame(session)));
            (session.interactive_shell, session.hold_open)
        };

        let mut typed = Vec::new();
        while let Some(Ok(message)) = requests.next().await {
            let message = message.to_owned_message();
            match message.input {
                Some(proto::attach_session_request::Input::Resize(resize)) => {
                    if let Some(session) = state.lock().unwrap().find_mut(&session_id) {
                        session.resizes.push((resize.columns, resize.rows));
                    }
                }
                Some(proto::attach_session_request::Input::Detach(_)) if hold_open => {
                    return;
                }
                Some(proto::attach_session_request::Input::Stdin(bytes)) if interactive_shell => {
                    handle_shell_bytes(&state, &session_id, &bytes, &mut typed, &tx);
                }
                Some(proto::attach_session_request::Input::StdinAt(input)) if interactive_shell => {
                    handle_shell_bytes(&state, &session_id, &input.data, &mut typed, &tx);
                }
                _ => {}
            }
        }
    });
}

fn handle_shell_bytes(
    state: &Arc<Mutex<Fixture>>,
    session_id: &str,
    bytes: &[u8],
    typed: &mut Vec<u8>,
    tx: &mpsc::UnboundedSender<Result<proto::AttachSessionResponse, ConnectError>>,
) {
    typed.extend_from_slice(bytes);
    let line = String::from_utf8_lossy(typed);
    let Some(rest) = line.strip_prefix("exit ") else {
        return;
    };
    if !rest.contains(['\r', '\n']) {
        return;
    }
    let code: i32 = rest.trim_matches(['\r', '\n', ' ']).parse().unwrap_or(0);
    let mut fixture = state.lock().unwrap();
    let Some(session) = fixture.find_mut(session_id) else {
        return;
    };
    let echo = format!("exit {code}\r\n");
    let offset = session.output.len() as u64;
    session.output.extend_from_slice(echo.as_bytes());
    session.state = proto::EnvironmentSessionState::Exited;
    session.exit_code = Some(code);
    let _ = tx.send(Ok(output_chunk(offset, echo.as_bytes())));
    let _ = tx.send(Ok(status_frame(session)));
}

fn proto_response(message: impl Message) -> Response {
    (
        [("content-type", "application/proto")],
        message.encode_to_vec(),
    )
        .into_response()
}

fn environment() -> proto::Environment {
    proto::Environment {
        id: ENVIRONMENT.into(),
        org_id: ORG.into(),
        created_by: "user-run-pty".into(),
        r#type: "sandbox".into(),
        name: "app".into(),
        state: proto::EnvironmentState::Running.into(),
        desired_state: proto::DesiredState::Started.into(),
        setup_complete: true,
        ..Default::default()
    }
}

async fn unary_platform(uri: Uri, _body: Bytes) -> Response {
    match uri.path() {
        "/codewire.v1.OrganizationService/ListOrganizations" => {
            proto_response(proto::ListOrganizationsResponse {
                organizations: vec![proto::OrganizationMembership {
                    organization: Some(proto::Organization {
                        id: ORG.into(),
                        name: "Run Pty Org".into(),
                        slug: "run-pty-org".into(),
                        ..Default::default()
                    })
                    .into(),
                    role: proto::OrgRole::Owner.into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
        }
        "/codewire.v1.EnvironmentService/ListEnvironments" => {
            proto_response(proto::ListEnvironmentsResponse {
                environments: vec![environment()],
                ..Default::default()
            })
        }
        "/codewire.v1.EnvironmentService/GetEnvironment" => {
            proto_response(proto::GetEnvironmentResponse {
                environment: Some(environment()).into(),
                ..Default::default()
            })
        }
        other => (
            StatusCode::NOT_IMPLEMENTED,
            [("content-type", "application/json")],
            format!(r#"{{"code":"unimplemented","message":"not in this fixture: {other}"}}"#),
        )
            .into_response(),
    }
}

async fn spawn_server(state: Arc<Mutex<Fixture>>) -> (String, tokio::task::JoinHandle<()>) {
    let app = connectrpc::Router::new()
        .add_service(Arc::new(SessionService { state }))
        .into_axum_router()
        .route(
            "/codewire.v1.OrganizationService/ListOrganizations",
            axum::routing::post(unary_platform),
        )
        .route(
            "/codewire.v1.EnvironmentService/ListEnvironments",
            axum::routing::post(unary_platform),
        )
        .route(
            "/codewire.v1.EnvironmentService/GetEnvironment",
            axum::routing::post(unary_platform),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (url, task)
}

struct PtyProcess {
    child: Child,
    master: File,
    slave: File,
    before: libc::termios,
    output: Vec<u8>,
}

impl PtyProcess {
    fn spawn(url: &str, root: &Path, args: &[&str]) -> Self {
        let (mut master, mut slave) = (-1, -1);
        let size = libc::winsize {
            ws_row: 24,
            ws_col: 80,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        // SAFETY: both descriptor pointers live for the call; null name,
        // termios and window pointers select the OS defaults.
        let opened = unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        assert_eq!(opened, 0);
        // SAFETY: openpty returned two distinct owned file descriptors.
        let (master, slave) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
        // SAFETY: slave is a live PTY descriptor and size points to a live winsize.
        let sized = unsafe { libc::ioctl(slave.as_raw_fd(), libc::TIOCSWINSZ as _, &size) };
        assert_eq!(sized, 0);
        // SAFETY: master is a live owned descriptor and F_GETFL takes no pointer.
        let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(flags, -1);
        // SAFETY: master is live; F_SETFL sets non-blocking mode on this PTY only.
        let set =
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
        assert_ne!(set, -1);
        let before = terminal_state(&slave);

        let mut command = Command::new(env!("CARGO_BIN_EXE_cw"));
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", root)
            .env("CW_CONFIG_DIR", root.join("config"))
            .env("CW_MESH_DATA_DIR", root.join("mesh"))
            .env("CODEWIRE_LOCAL_CREDENTIAL_ROOT", root.join("credentials"))
            .env("TERM", "xterm-256color")
            .env("NO_COLOR", "1")
            .env("CODEWIRE_API_KEY", API_KEY)
            .env("CW_SSH_TRANSPORT", "websocket")
            .current_dir(root)
            .args(["--server", url])
            .args(args)
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::from(slave.try_clone().unwrap()));
        // SAFETY: setsid and TIOCSCTTY are async-signal-safe syscalls that make
        // the new PTY slave this child's controlling foreground terminal.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let child = command.spawn().unwrap();
        Self {
            child,
            master,
            slave,
            before,
            output: Vec::new(),
        }
    }

    fn drain(&mut self) {
        let mut buffer = [0_u8; 8192];
        loop {
            match self.master.read(&mut buffer) {
                Ok(0) => break,
                Ok(n) => self.output.extend_from_slice(&buffer[..n]),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                // Linux returns EIO on the master once every slave handle closes;
                // we keep one slave open for termios checks, so any other error fails.
                Err(err) => panic!("read PTY master: {err}"),
            }
        }
    }

    fn wait_for_text(&mut self, needle: &str) {
        let deadline = Instant::now() + HANG_GUARD;
        loop {
            self.drain();
            if String::from_utf8_lossy(&self.output).contains(needle) {
                return;
            }
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "cw exited before printing {needle:?}:\n{}",
                String::from_utf8_lossy(&self.output)
            );
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {needle:?}:\n{}",
                String::from_utf8_lossy(&self.output)
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn send(&mut self, bytes: &[u8]) {
        self.master.write_all(bytes).unwrap();
        self.master.flush().unwrap();
    }

    fn wait_exit(mut self) -> (Option<i32>, String) {
        let deadline = Instant::now() + HANG_GUARD;
        let code = loop {
            self.drain();
            if let Some(status) = self.child.try_wait().unwrap() {
                self.drain();
                break status.code();
            }
            assert!(
                Instant::now() < deadline,
                "cw stayed attached instead of returning:\n{}",
                String::from_utf8_lossy(&self.output)
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_termios_restored(&self.before, &terminal_state(&self.slave));
        (code, String::from_utf8_lossy(&self.output).into_owned())
    }
}

impl Drop for PtyProcess {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn terminal_state(file: &File) -> libc::termios {
    let mut state = std::mem::MaybeUninit::uninit();
    // SAFETY: state points to writable termios storage and file is a live PTY fd.
    let rc = unsafe { libc::tcgetattr(file.as_raw_fd(), state.as_mut_ptr()) };
    assert_eq!(rc, 0);
    // SAFETY: tcgetattr succeeded and initialized state.
    unsafe { state.assume_init() }
}

fn assert_termios_restored(before: &libc::termios, after: &libc::termios) {
    assert_eq!(before.c_iflag, after.c_iflag);
    assert_eq!(before.c_oflag, after.c_oflag);
    assert_eq!(before.c_cflag, after.c_cflag);
    let local_flags = |flags: libc::tcflag_t| {
        #[cfg(target_os = "macos")]
        {
            flags & !libc::PENDIN
        }
        #[cfg(not(target_os = "macos"))]
        {
            flags
        }
    };
    assert_eq!(local_flags(before.c_lflag), local_flags(after.c_lflag));
    assert_eq!(before.c_cc, after.c_cc);
}

async fn run_piped_cw(url: &str, root: &Path, args: &[&str]) -> Output {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_cw"));
    command
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", root)
        .env("CW_CONFIG_DIR", root.join("config"))
        .env("CW_MESH_DATA_DIR", root.join("mesh"))
        .env("CODEWIRE_LOCAL_CREDENTIAL_ROOT", root.join("credentials"))
        .env("NO_COLOR", "1")
        .env("CODEWIRE_API_KEY", API_KEY)
        .current_dir(root)
        .args(["--server", url])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    tokio::time::timeout(HANG_GUARD, command.spawn().unwrap().wait_with_output())
        .await
        .expect("piped cw timed out")
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_cw_run_at_a_terminal_returns_with_command_status_and_retains_output() {
    let state = Arc::new(Mutex::new(Fixture::default()));
    let (url, server) = spawn_server(Arc::clone(&state)).await;
    let root = tempfile::tempdir().unwrap();

    // Non-zero exit: `cw run app -- sh -c 'echo hi; exit 3'` returns 3 without Ctrl+C.
    let (code, screen) = PtyProcess::spawn(
        &url,
        root.path(),
        &["--cloud", "run", "app", "--", "sh", "-c", "echo hi; exit 3"],
    )
    .wait_exit();
    assert_eq!(code, Some(3), "{screen}");
    assert!(screen.contains("hi"), "{screen}");
    assert!(
        screen.contains(
            "Exited with status 3 · Output: cw --cloud logs app --session sh · Restart: cw --cloud restart app --session sh"
        ),
        "{screen}"
    );
    assert!(
        !screen.contains("Ctrl+B r restarts, Ctrl+C leaves"),
        "foreground cw run must not wait on the cw attach prompt:\n{screen}"
    );
    assert!(
        !screen.contains("session exited with code 3"),
        "interactive foreground run exits with the command's status without a top-level error:\n{screen}"
    );

    // Zero exit (`snapshots-and-forks.md` Driving-it shape): returns 0 without Ctrl+C.
    let (code, screen) = PtyProcess::spawn(
        &url,
        root.path(),
        &["--cloud", "run", "app", "--", "cat", "/workspace/marker"],
    )
    .wait_exit();
    assert_eq!(code, Some(0), "{screen}");
    assert!(screen.contains("before"), "{screen}");
    assert!(
        screen.contains(
            "Exited · Output: cw --cloud logs app --session cat · Restart: cw --cloud restart app --session cat"
        ),
        "{screen}"
    );

    // Both sessions remain listed and their saved output remains readable.
    let listed = run_piped_cw(&url, root.path(), &["--cloud", "ls", "app"]).await;
    let ls_out = String::from_utf8_lossy(&listed.stdout);
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    assert!(
        ls_out.contains("sh") && ls_out.contains("Exited"),
        "{ls_out}"
    );
    assert!(
        ls_out.contains("cat") && ls_out.contains("Exited"),
        "{ls_out}"
    );

    let logs = run_piped_cw(
        &url,
        root.path(),
        &["--cloud", "logs", "app", "--session", "sh"],
    )
    .await;
    assert!(
        logs.status.success(),
        "{}",
        String::from_utf8_lossy(&logs.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&logs.stdout), "hi\r\n");

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreground_cw_run_tty_shell_returns_when_the_shell_exits() {
    let state = Arc::new(Mutex::new(Fixture::default()));
    let (url, server) = spawn_server(Arc::clone(&state)).await;
    let root = tempfile::tempdir().unwrap();

    let mut pty = PtyProcess::spawn(
        &url,
        root.path(),
        &["--cloud", "run", "--tty", "app", "--", "bash"],
    );
    pty.wait_for_text("guest$ ");
    pty.send(b"exit 4\r");
    let (code, screen) = pty.wait_exit();
    assert_eq!(code, Some(4), "{screen}");
    assert!(
        screen.contains(
            "Exited with status 4 · Output: cw --cloud logs app --session bash · Restart: cw --cloud restart app --session bash"
        ),
        "{screen}"
    );
    let resizes = state.lock().unwrap().sessions[0].resizes.clone();
    assert!(
        resizes.contains(&(80, 24)),
        "expected initial 80x24 PTY resize, got {resizes:?}"
    );

    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctrl_b_d_detaches_running_cw_run_and_cw_attach_keeps_ctrl_b_r_on_exited_session() {
    let state = Arc::new(Mutex::new(Fixture::default()));
    let (url, server) = spawn_server(Arc::clone(&state)).await;
    let root = tempfile::tempdir().unwrap();

    // Detaching with Ctrl+B d while a foreground `cw run` command runs is unchanged.
    let mut live = PtyProcess::spawn(
        &url,
        root.path(),
        &[
            "--cloud", "run", "--name", "live", "app", "--", "sleep", "60",
        ],
    );
    live.wait_for_text("live-ready");
    live.send(b"\x02d");
    let (code, screen) = live.wait_exit();
    assert_eq!(code, Some(0), "{screen}");
    assert!(
        screen.contains(
            "Detached from app/live; it keeps running. Reconnect: cw --cloud attach app --session live"
        ),
        "{screen}"
    );
    assert_eq!(
        state.lock().unwrap().sessions[0].state,
        proto::EnvironmentSessionState::Running
    );
    let listed = run_piped_cw(&url, root.path(), &["--cloud", "ls", "app"]).await;
    let ls_out = String::from_utf8_lossy(&listed.stdout);
    assert!(
        listed.status.success(),
        "{}",
        String::from_utf8_lossy(&listed.stderr)
    );
    assert!(
        ls_out.contains("live") && ls_out.contains("Running"),
        "{ls_out}"
    );

    // Next, create an exited session and attach to it with `cw attach`.
    let (exit_code, _) = PtyProcess::spawn(
        &url,
        root.path(),
        &[
            "--cloud",
            "run",
            "--name",
            "sh",
            "app",
            "--",
            "sh",
            "-c",
            "echo hi; exit 3",
        ],
    )
    .wait_exit();
    assert_eq!(exit_code, Some(3));

    let mut attached = PtyProcess::spawn(
        &url,
        root.path(),
        &["--cloud", "attach", "app", "--session", "sh"],
    );
    attached.wait_for_text("[cw] session exited; Ctrl+B r restarts, Ctrl+C leaves");
    assert!(
        attached.child.try_wait().unwrap().is_none(),
        "cw attach to an exited session must stay open for Ctrl+B r"
    );

    // Ctrl+B r restarts the exited session; Ctrl+C then leaves cleanly.
    attached.send(b"\x02r");
    attached.wait_for_text("restarted");
    attached.send(b"\x03");
    let (attach_code, attach_screen) = attached.wait_exit();
    assert_eq!(attach_code, Some(0), "{attach_screen}");
    assert_eq!(
        state
            .lock()
            .unwrap()
            .sessions
            .iter()
            .find(|s| s.name == "sh")
            .unwrap()
            .launch_generation,
        2
    );

    server.abort();
}
