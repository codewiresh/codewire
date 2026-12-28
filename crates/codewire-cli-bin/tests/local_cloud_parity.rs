//! Representative local-and-cloud CLI parity suite (#4717,
//! `docs/dev/CLI-PARITY.md`).
//!
//! Runs a representative set of `cw` commands across inventory, lifecycle,
//! create/run/exec, network policy, secrets, snapshots, and placement-refusing
//! commands in both `--local` and `--cloud` against an isolated real local
//! supervisor and a synthetic ConnectRPC cloud server. Normalizes only the
//! placement word (`local`/`cloud`) and fails on any unintended difference in
//! exit code, stdout, or stderr.
#![cfg(any(target_os = "linux", target_os = "macos"))]
// A test reports failure by panicking, so it may unwrap.
#![allow(clippy::unwrap_used)]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::{Router, body::Bytes, extract::State};
use buffa::Message as _;
use codewire_client as rpc;
use codewire_local_vmm::supervisor_client::NativeSupervisorClient;

const API_KEY: &str = "cw_synthetic_parity_key";
const ORG: &str = "0b6f3f4e-6a3c-4d1b-9a55-1f2e3d4c5b6b";

#[derive(Default)]
struct CloudState {
    environments: Vec<rpc::Environment>,
    deleted_ids: Vec<String>,
}

fn proto(message: impl buffa::Message) -> Response {
    (
        [("content-type", "application/proto")],
        message.encode_to_vec(),
    )
        .into_response()
}

fn connect_error(status: StatusCode, code: &str, message: &str) -> Response {
    let body = serde_json::json!({
        "code": code,
        "message": message,
    });
    (
        status,
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

async fn cloud_platform(
    State(state): State<Arc<Mutex<CloudState>>>,
    uri: Uri,
    body: Bytes,
) -> Response {
    match uri.path() {
        "/codewire.v1.OrganizationService/ListOrganizations" => {
            proto(rpc::ListOrganizationsResponse {
                organizations: vec![rpc::OrganizationMembership {
                    organization: Some(rpc::Organization {
                        id: ORG.into(),
                        name: "Parity Org".into(),
                        slug: "parity-org".into(),
                        ..Default::default()
                    })
                    .into(),
                    role: rpc::OrgRole::Owner.into(),
                    ..Default::default()
                }],
                ..Default::default()
            })
        }
        "/codewire.v1.EnvironmentService/ListEnvironments" => {
            let environments = state.lock().unwrap().environments.clone();
            proto(rpc::ListEnvironmentsResponse {
                environments,
                ..Default::default()
            })
        }
        "/codewire.v1.EnvironmentService/GetEnvironment" => {
            let request = rpc::GetEnvironmentRequest::decode_from_slice(&body).unwrap_or_default();
            let found = state
                .lock()
                .unwrap()
                .environments
                .iter()
                .find(|env| env.id == request.environment_id || env.name == request.environment_id)
                .cloned();
            match found {
                Some(environment) => proto(rpc::GetEnvironmentResponse {
                    environment: Some(environment).into(),
                    ..Default::default()
                }),
                None => connect_error(StatusCode::NOT_FOUND, "not_found", "environment not found"),
            }
        }
        "/codewire.v1.EnvironmentService/DeleteEnvironment" => {
            let request =
                rpc::DeleteEnvironmentRequest::decode_from_slice(&body).unwrap_or_default();
            let mut guard = state.lock().unwrap();
            let before = guard.environments.len();
            guard
                .environments
                .retain(|env| env.id != request.environment_id);
            if guard.environments.len() == before {
                return connect_error(StatusCode::NOT_FOUND, "not_found", "environment not found");
            }
            guard.deleted_ids.push(request.environment_id);
            proto(rpc::DeleteEnvironmentResponse::default())
        }
        "/codewire.v1.NetworkPolicyService/ListNetworkPolicies" => {
            proto(rpc::ListNetworkPoliciesResponse::default())
        }
        "/codewire.v1.SnapshotService/ListSnapshots" => {
            proto(rpc::ListSnapshotsResponse::default())
        }
        "/codewire.v1.SnapshotService/GetSnapshot"
        | "/codewire.v1.SnapshotService/DeleteSnapshot" => {
            connect_error(StatusCode::NOT_FOUND, "not_found", "snapshot not found")
        }
        "/codewire.v1.SecretService/ListSecretProjects" => {
            proto(rpc::ListSecretProjectsResponse::default())
        }
        "/codewire.v1.SecretService/ListSecrets" => proto(rpc::ListSecretsResponse::default()),
        _ => connect_error(
            StatusCode::NOT_IMPLEMENTED,
            "unimplemented",
            &format!("not in parity fixture: {}", uri.path()),
        ),
    }
}

async fn start_cloud_server(
    state: Arc<Mutex<CloudState>>,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().fallback(cloud_platform).with_state(state);
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (url, task)
}

struct SocketDirCleanup {
    directory: PathBuf,
}

impl Drop for SocketDirCleanup {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

struct OwnedSupervisor {
    child: Child,
    _socket_cleanup: SocketDirCleanup,
}

impl Drop for OwnedSupervisor {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct OwnedCredentialAuthority {
    binary: PathBuf,
    root: PathBuf,
    _socket_cleanup: SocketDirCleanup,
}

impl Drop for OwnedCredentialAuthority {
    fn drop(&mut self) {
        let cred_root = self.root.join("credentials");
        if cred_root.exists() {
            let _ = Command::new(&self.binary)
                .env_clear()
                .env("HOME", &self.root)
                .env("XDG_RUNTIME_DIR", self.root.join("run"))
                .env("PATH", "/usr/bin:/bin")
                .env("CW_CONFIG_DIR", self.root.join("platform"))
                .env("CW_MESH_DATA_DIR", self.root.join("mesh"))
                .env("CODEWIRE_LOCAL_CREDENTIAL_ROOT", &cred_root)
                .arg("__local-credential-authority-probe")
                .arg("--root")
                .arg(&cred_root)
                .arg("--shutdown")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .output();
        }
    }
}

async fn start_local_credential_authority(root: &Path, binary: &Path) -> OwnedCredentialAuthority {
    let cred_root = root.join("credentials");
    let sockets = codewire_local_vmm::socket_dir::predicted(&cred_root);
    let owned = OwnedCredentialAuthority {
        binary: binary.to_path_buf(),
        root: root.to_path_buf(),
        _socket_cleanup: SocketDirCleanup { directory: sockets },
    };
    let mut last_failure = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let output = tokio::process::Command::new(binary)
            .env_clear()
            .env("HOME", root)
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env("PATH", "/usr/bin:/bin")
            .env("CW_CONFIG_DIR", root.join("platform"))
            .env("CW_MESH_DATA_DIR", root.join("mesh"))
            .env("CODEWIRE_LOCAL_CREDENTIAL_ROOT", &cred_root)
            .arg("__local-credential-authority-probe")
            .arg("--root")
            .arg(&cred_root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output()
            .await
            .unwrap();
        if output.status.success() {
            return owned;
        }
        last_failure = format!("status={}: {}", output.status, text(&output.stderr));
    }
    panic!("local credential authority did not become ready: {last_failure}");
}

/// Canonical path to the built `cw` binary. Nextest test archives may override
/// `CARGO_BIN_EXE_cw` at runtime or expose it via a symlink; canonicalizing
/// ensures the supervisor's `argv[0]` matches `/proc/<pid>/exe` under Linux
/// peer admission.
fn cw_bin() -> PathBuf {
    let path = std::env::var_os("CARGO_BIN_EXE_cw")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_cw")));
    fs::canonicalize(&path).unwrap_or(path)
}

async fn start_local_supervisor(root: &Path, binary: &Path) -> OwnedSupervisor {
    let state_root = root.join("state");
    let sockets = codewire_local_vmm::socket_dir::predicted(&state_root);
    let socket = sockets.join("supervisor.sock");
    let mut args = vec!["__native-supervisor".to_owned()];
    for (flag, value) in [
        ("--root", state_root),
        ("--artifact-root", root.join("artifacts")),
        ("--artifact-lock", root.join("artifacts.lock")),
        ("--mesh-data-dir", root.join("mesh")),
        ("--platform-config-dir", root.join("platform")),
        ("--credential-authority-root", root.join("credentials")),
    ] {
        args.push(flag.to_owned());
        args.push(value.to_string_lossy().into_owned());
    }
    let child = Command::new(binary)
        .env_clear()
        .env("HOME", root)
        .env("XDG_RUNTIME_DIR", root.join("run"))
        .env("PATH", "/usr/bin:/bin")
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut owned = OwnedSupervisor {
        child,
        _socket_cleanup: SocketDirCleanup { directory: sockets },
    };
    let deadline = tokio::time::Instant::from_std(Instant::now() + Duration::from_secs(30));
    tokio::time::timeout_at(deadline, async {
        loop {
            assert!(
                owned.child.try_wait().unwrap().is_none(),
                "local supervisor exited before readiness"
            );
            if NativeSupervisorClient::connect(&socket).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("local supervisor readiness timed out");
    owned
}

struct ParityHarness {
    _authority: OwnedCredentialAuthority,
    _supervisor: OwnedSupervisor,
    root: tempfile::TempDir,
    binary: PathBuf,
    cloud_url: String,
    cloud_task: tokio::task::JoinHandle<()>,
}

impl Drop for ParityHarness {
    fn drop(&mut self) {
        self.cloud_task.abort();
    }
}

impl ParityHarness {
    async fn start(cloud_state: Arc<Mutex<CloudState>>) -> Self {
        let parent = fs::canonicalize("/tmp").unwrap();
        let root = tempfile::Builder::new()
            .prefix("cw-parity-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(parent)
            .unwrap();
        let runtime_dir = root.path().join("run");
        fs::create_dir_all(&runtime_dir).unwrap();
        fs::set_permissions(&runtime_dir, fs::Permissions::from_mode(0o700)).unwrap();
        // Use the owner-only file store so the test never depends on a host
        // Secret Service / D-Bus session in headless CI containers.
        let mesh_dir = root.path().join("mesh");
        fs::create_dir_all(&mesh_dir).unwrap();
        fs::set_permissions(&mesh_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mesh_config = mesh_dir.join("config.toml");
        fs::write(&mesh_config, "local_credential_store = \"file\"\n").unwrap();
        fs::set_permissions(&mesh_config, fs::Permissions::from_mode(0o600)).unwrap();
        let binary = cw_bin();
        let supervisor = start_local_supervisor(root.path(), &binary).await;
        let authority = start_local_credential_authority(root.path(), &binary).await;
        let (cloud_url, cloud_task) = start_cloud_server(cloud_state).await;
        Self {
            _authority: authority,
            _supervisor: supervisor,
            root,
            binary,
            cloud_url,
            cloud_task,
        }
    }

    async fn run(&self, placement: &str, args: &[&str]) -> Output {
        let root = self.root.path();
        let mut command = tokio::process::Command::new(&self.binary);
        command
            .env_clear()
            .env("HOME", root)
            .env("XDG_RUNTIME_DIR", root.join("run"))
            .env("PATH", "/usr/bin:/bin")
            .env("CW_CONFIG_DIR", root.join("platform"))
            .env("CW_MESH_DATA_DIR", root.join("mesh"))
            .env("CODEWIRE_NATIVE_STATE_ROOT", root.join("state"))
            .env("CODEWIRE_NATIVE_ARTIFACT_ROOT", root.join("artifacts"))
            .env("CODEWIRE_NATIVE_ARTIFACT_LOCK", root.join("artifacts.lock"))
            .env("CODEWIRE_LOCAL_CREDENTIAL_ROOT", root.join("credentials"))
            .env("NO_COLOR", "1")
            .current_dir(root)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if placement == "--cloud" {
            command
                .env("CODEWIRE_API_KEY", API_KEY)
                .env("CODEWIRE_SERVER_URL", &self.cloud_url);
        }
        command.arg(placement).args(args);
        tokio::time::timeout(
            Duration::from_secs(30),
            command.spawn().unwrap().wait_with_output(),
        )
        .await
        .expect("cw timed out")
        .unwrap()
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Normalizes ONLY the placement nouns and flags so any other difference in
/// stdout or stderr causes the parity assertion to fail.
fn normalize_placement(output: &str, placement: &str, local_default_group: Option<&str>) -> String {
    let (flag, lower, title) = match placement {
        "--local" => ("--local", "local", "Local"),
        "--cloud" => ("--cloud", "cloud", "Cloud"),
        other => panic!("unexpected placement {other}"),
    };
    let mut normalized = output
        .replace(flag, "--<placement>")
        .replace(title, "<Placement>")
        .replace(lower, "<placement>");
    // Local is the default store for `cw policy` and `cw snapshot`, so local
    // hints intentionally omit `--local` while cloud hints include `--cloud`
    // (docs/dev/CLI-PARITY.md).
    if let Some(group) = local_default_group {
        normalized = normalized.replace(
            &format!("`cw --<placement> {group}"),
            &format!("`cw {group}"),
        );
    }
    normalized
}

async fn check_parity(
    harness: &ParityHarness,
    args: &[&str],
    expected_exit: i32,
    local_default_group: Option<&str>,
) -> Option<String> {
    let local = harness.run("--local", args).await;
    let cloud = harness.run("--cloud", args).await;

    let local_code = local.status.code();
    let cloud_code = cloud.status.code();
    let local_stdout = text(&local.stdout);
    let cloud_stdout = text(&cloud.stdout);
    let local_stderr = text(&local.stderr);
    let cloud_stderr = text(&cloud.stderr);

    let mut problems = Vec::new();
    if local_code != Some(expected_exit) {
        problems.push(format!(
            "  --local exit {local_code:?} != {expected_exit} (stdout={local_stdout:?}, stderr={local_stderr:?})"
        ));
    }
    if cloud_code != Some(expected_exit) {
        problems.push(format!(
            "  --cloud exit {cloud_code:?} != {expected_exit} (stdout={cloud_stdout:?}, stderr={cloud_stderr:?})"
        ));
    }
    let norm_local_out = normalize_placement(&local_stdout, "--local", local_default_group);
    let norm_cloud_out = normalize_placement(&cloud_stdout, "--cloud", local_default_group);
    if norm_local_out != norm_cloud_out {
        problems.push(format!(
            "  stdout diverged:\n    --local: {local_stdout:?}\n    --cloud: {cloud_stdout:?}"
        ));
    }
    let norm_local_err = normalize_placement(&local_stderr, "--local", local_default_group);
    let norm_cloud_err = normalize_placement(&cloud_stderr, "--cloud", local_default_group);
    if norm_local_err != norm_cloud_err {
        problems.push(format!(
            "  stderr diverged:\n    --local: {local_stderr:?}\n    --cloud: {cloud_stderr:?}"
        ));
    }
    if problems.is_empty() {
        None
    } else {
        Some(format!("{args:?}:\n{}", problems.join("\n")))
    }
}

/// Runs a representative set of commands across inventory, lifecycle,
/// create/run/exec, network policy, secrets, snapshots, and placement-refusing
/// commands in both placements and fails on any unintended difference (#4717).
#[tokio::test]
async fn representative_commands_behave_the_same_in_local_and_cloud() {
    let cloud_state = Arc::new(Mutex::new(CloudState::default()));
    let harness = ParityHarness::start(cloud_state).await;

    let cases: &[(&[&str], i32, Option<&str>)] = &[
        // Inventory
        (&["ls"], 0, None),
        (&["ls", "--output", "json"], 0, None),
        (&["info", "parity-missing"], 3, None),
        (&["use"], 1, None),
        // Lifecycle
        (&["start", "parity-missing"], 3, None),
        (&["stop", "parity-missing"], 3, None),
        (&["rm", "parity-missing", "--yes"], 3, None),
        (&["rm", "parity-missing", "--if-exists"], 0, None),
        (&["prune"], 0, None),
        (&["prune", "--dry-run"], 0, None),
        // Create, run, exec
        (&["create", "--cpu", "lots"], 1, None),
        (&["exec"], 1, None),
        (&["exec", "npm", "test", "--in", "app"], 1, None),
        (&["run"], 1, None),
        // Network policy
        (&["policy", "ls", "--output", "json"], 0, None),
        (&["policy", "check", "open", "example.com:443"], 0, None),
        (
            &[
                "policy",
                "check",
                "open",
                "example.com:443",
                "--output",
                "json",
            ],
            0,
            None,
        ),
        (&["policy", "check", "locked", "example.com:443"], 0, None),
        (
            &[
                "policy",
                "check",
                "locked",
                "example.com:443",
                "--output",
                "json",
            ],
            0,
            None,
        ),
        (
            &["policy", "create", "open", "--allow", "example.com:443"],
            1,
            None,
        ),
        (
            &["policy", "create", "bad", "--allow", "127.0.0.1:80"],
            1,
            None,
        ),
        (&["policy", "create"], 1, None),
        (&["policy", "delete", "open"], 1, Some("policy")),
        // Secrets
        (&["secrets", "list"], 1, None),
        (
            &["secrets", "--user", "--project", "parity", "list"],
            2,
            None,
        ),
        (&["secrets", "projects", "create", "bad name"], 2, None),
        (&["secrets", "--user", "set", "bad-key"], 2, None),
        (
            &["secrets", "projects", "delete", "parity-missing"],
            1,
            None,
        ),
        // Snapshots
        (&["snapshot", "ls", "--output", "json"], 0, None),
        (
            &["snapshot", "inspect", "parity-missing"],
            1,
            Some("snapshot"),
        ),
        (&["snapshot", "rm", "parity-missing"], 1, Some("snapshot")),
        // Placement-refusing commands
        (&["init"], 1, None),
        (&["current"], 1, None),
        (&["whoami"], 1, None),
    ];

    let mut failures = Vec::new();
    for (args, expected_exit, local_default_group) in cases {
        if let Some(failure) =
            check_parity(&harness, args, *expected_exit, *local_default_group).await
        {
            failures.push(failure);
        }
    }
    assert!(
        failures.is_empty(),
        "local/cloud parity failures:\n{}",
        failures.join("\n\n")
    );

    // Cloud-only commands accept `--cloud` as an explicit no-op and refuse
    // `--local` with a clear explanation (#9006).
    let cloud_cost = harness.run("--cloud", &["cost", "-o", "json"]).await;
    assert_eq!(
        cloud_cost.status.code(),
        Some(0),
        "cw --cloud cost -o json stderr: {}",
        text(&cloud_cost.stderr)
    );
    let local_cost = harness.run("--local", &["cost", "-o", "json"]).await;
    let local_cost_stderr = text(&local_cost.stderr);
    assert_eq!(local_cost.status.code(), Some(1), "{local_cost_stderr}");
    assert!(
        local_cost_stderr.contains("`cw cost` targets Codewire Cloud only; --local does not apply"),
        "{local_cost_stderr}"
    );

    // A1: cloud-only create options refused locally say "local environments",
    // never "native local preview".
    let local_ttl = harness.run("--local", &["create", "--ttl", "1h"]).await;
    let stderr = text(&local_ttl.stderr);
    assert_eq!(local_ttl.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("Local environments do not support: --ttl"),
        "{stderr}"
    );
    assert!(
        !stderr.to_ascii_lowercase().contains("native")
            && !stderr.to_ascii_lowercase().contains("preview"),
        "{stderr}"
    );
}

/// L5 + L7: `cw prune --cloud` previews stuck environments on `--dry-run`,
/// refuses without `--yes` when noninteractive, and deletes only matching
/// unprotected environments on `--yes`.
#[tokio::test]
async fn cloud_prune_selects_stuck_environments_and_enforces_confirmation() {
    let cloud_state = Arc::new(Mutex::new(CloudState {
        environments: vec![
            rpc::Environment {
                id: "11111111-abcd-4000-9000-000000000001".into(),
                name: "parity-stuck".into(),
                state: rpc::EnvironmentState::Error.into(),
                ..Default::default()
            },
            rpc::Environment {
                id: "22222222-abcd-4000-9000-000000000002".into(),
                name: "parity-protected".into(),
                state: rpc::EnvironmentState::Creating.into(),
                protected: true,
                ..Default::default()
            },
            rpc::Environment {
                id: "33333333-abcd-4000-9000-000000000003".into(),
                name: "parity-running".into(),
                state: rpc::EnvironmentState::Running.into(),
                ..Default::default()
            },
        ],
        deleted_ids: Vec::new(),
    }));
    let harness = ParityHarness::start(cloud_state.clone()).await;

    let dry_run = harness.run("--cloud", &["prune", "--dry-run"]).await;
    assert_eq!(dry_run.status.code(), Some(0), "{}", text(&dry_run.stderr));
    let dry_stdout = text(&dry_run.stdout);
    assert!(dry_stdout.contains("parity-stuck"), "{dry_stdout}");
    assert!(!dry_stdout.contains("parity-running"), "{dry_stdout}");
    assert!(!dry_stdout.contains("parity-protected"), "{dry_stdout}");
    assert!(
        dry_stdout.contains("Would prune 1 environments (dry run)."),
        "{dry_stdout}"
    );
    assert!(
        text(&dry_run.stderr).contains("Skipped 1 protected environment(s)."),
        "{}",
        text(&dry_run.stderr)
    );
    assert!(cloud_state.lock().unwrap().deleted_ids.is_empty());

    let no_yes = harness.run("--cloud", &["prune"]).await;
    assert_eq!(no_yes.status.code(), Some(1));
    assert!(
        text(&no_yes.stderr).contains("add `--yes` to prune"),
        "{}",
        text(&no_yes.stderr)
    );
    assert!(cloud_state.lock().unwrap().deleted_ids.is_empty());

    let confirmed = harness.run("--cloud", &["prune", "--yes"]).await;
    assert_eq!(
        confirmed.status.code(),
        Some(0),
        "{}",
        text(&confirmed.stderr)
    );
    let confirmed_stdout = text(&confirmed.stdout);
    assert!(
        confirmed_stdout.contains("Deleted 11111111-abcd-4000-9000-000000000001 (parity-stuck)."),
        "{confirmed_stdout}"
    );
    assert!(
        confirmed_stdout.contains("Pruned 1 environments."),
        "{confirmed_stdout}"
    );
    assert_eq!(
        cloud_state.lock().unwrap().deleted_ids,
        ["11111111-abcd-4000-9000-000000000001"]
    );
}
