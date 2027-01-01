//! Chaos Scenario 1 (#9227): Real OS `SIGKILL` of live `cw-metal-worker`
//! subprocesses mid-create, mid-resize, and mid-adopt while `cw-metal-holder`
//! keeps multi-tenant VMs and holder-owned `vsock.sock_7785` listeners alive.

use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use codewire_metal_worker::api_proxy::{
    MetalApiProxyConfig, SANDBOX_API_SELF_PATH, host_api_proxy_socket_path,
};
use codewire_metal_worker::control_manifest::ControlManifestStore;
use codewire_metal_worker::holder_client::HolderBridge;
use codewire_metal_worker::manager::MetalVmManager;
use codewire_metal_worker::memory_budget::DEFAULT_WORKER_MEMORY_HEADROOM_MIB;
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{
    AttestRequest, AttestTokenKind, NodeCapacity, ResizeVmRequest, VmPhase, VmRecord,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UnixStream};

use crate::common::{
    CHAOS_RUNTIME_SHA, ChaosHolderVmmBackend, MockChApiControl, RunningHolder, TenantTokenSource,
    base_worker_config, cold_boot_req, is_pid_alive, new_chaos_cgroups, spawn_mock_ch_api,
};

pub const SUBPROCESS_ENV_SENTINEL: &str = "CW_CHAOS_SUBPROCESS";
const WORKER_AUTH_TOKEN: &str = "cw-chaos-worker-bearer-token";

/// Child OS process body executed when `CW_CHAOS_SUBPROCESS=1`.
/// Connects to the parent's live `HolderServer`, runs `adopt_from_holder()`,
/// serves the real `cw-metal-worker` HTTP control API, and writes its bound
/// `127.0.0.1:<port>` address to `CW_CHAOS_READY_FILE`.
pub fn run_worker_subprocess() {
    let state_root = PathBuf::from(std::env::var("CW_CHAOS_STATE_ROOT").expect("STATE_ROOT"));
    let holder_sock = PathBuf::from(std::env::var("CW_CHAOS_HOLDER_SOCK").expect("HOLDER_SOCK"));
    let ready_file = PathBuf::from(std::env::var("CW_CHAOS_READY_FILE").expect("READY_FILE"));
    let pause_vm = std::env::var("CW_CHAOS_PAUSE_LAUNCH_VM").ok();
    let pause_marker = std::env::var("CW_CHAOS_PAUSE_LAUNCH_MARKER")
        .ok()
        .map(PathBuf::from);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build subprocess runtime");

    rt.block_on(async move {
        let holder =
            Arc::new(HolderBridge::connect(holder_sock).expect("subprocess connect holder"));
        let mut backend = ChaosHolderVmmBackend::new(Arc::clone(&holder), CHAOS_RUNTIME_SHA);
        if let (Some(vm_id), Some(marker)) = (pause_vm, pause_marker) {
            backend = backend.with_pause_launch(vm_id, marker);
        }
        let proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
            None,
            None,
            Arc::new(|vm_id, _tok| {
                let org_id = if vm_id.contains("beta") {
                    "org-beta".to_owned()
                } else {
                    "org-alpha".to_owned()
                };
                Ok(Arc::new(TenantTokenSource {
                    env_id: format!("env-{vm_id}"),
                    org_id,
                }))
            }),
        ));
        let manager = Arc::new(
            MetalVmManager::new(
                base_worker_config("chaos-node-1", &state_root, 16),
                new_chaos_cgroups(),
                Arc::new(InMemoryNetnsManager::default()),
                Arc::new(backend),
            )
            .expect("init subprocess MetalVmManager")
            .with_holder(Arc::clone(&holder))
            .with_runtime_artifact_sha256(CHAOS_RUNTIME_SHA.to_owned())
            .with_sandbox_api_proxy(proxy_cfg),
        );

        let _report = manager
            .adopt_from_holder()
            .await
            .expect("subprocess adopt_from_holder");

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind subprocess HTTP API");
        let addr = listener.local_addr().expect("local addr");
        let router = build_router(ServerState {
            manager,
            auth_token: Arc::new(WORKER_AUTH_TOKEN.to_owned()),
        });
        std::fs::write(&ready_file, addr.to_string()).expect("write ready_file");
        let _ = axum::serve(listener, router).await;
    });
}

struct WorkerChild {
    child: Child,
    base_url: String,
}

impl WorkerChild {
    async fn spawn(
        state_root: &Path,
        holder_sock: &Path,
        ready_file: &Path,
        pause_launch: Option<(&str, &Path)>,
        wait_ready: bool,
    ) -> Self {
        let _ = std::fs::remove_file(ready_file);
        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = Command::new(exe);
        cmd.arg("--exact")
            .arg("chaos_worker_subprocess_entrypoint")
            .arg("--nocapture")
            .env(SUBPROCESS_ENV_SENTINEL, "1")
            .env("CW_CHAOS_STATE_ROOT", state_root)
            .env("CW_CHAOS_HOLDER_SOCK", holder_sock)
            .env("CW_CHAOS_READY_FILE", ready_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some((vm_id, marker)) = pause_launch {
            cmd.env("CW_CHAOS_PAUSE_LAUNCH_VM", vm_id)
                .env("CW_CHAOS_PAUSE_LAUNCH_MARKER", marker);
        }
        let child = cmd.spawn().expect("spawn chaos worker subprocess");
        let base_url = if wait_ready {
            let addr = wait_for_file_text(ready_file, Duration::from_secs(10)).await;
            format!("http://{addr}")
        } else {
            String::new()
        };
        Self { child, base_url }
    }

    fn sigkill_and_reap(&mut self) {
        let pid = self.child.id();
        // SAFETY: sending `SIGKILL` to a child PID we own is memory-safe.
        let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        assert_eq!(rc, 0, "SIGKILL to chaos worker pid={pid} failed");
        let status = self.child.wait().expect("wait sigkilled child");
        assert_eq!(
            status.signal(),
            Some(libc::SIGKILL),
            "expected child pid={pid} to terminate by SIGKILL, got {status:?}"
        );
    }
}

impl Drop for WorkerChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn wait_for_file_text(path: &Path, timeout: Duration) -> String {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(path)
            && !text.trim().is_empty()
        {
            return text.trim().to_owned();
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("timed out waiting for marker file {}", path.display());
}

async fn wait_holder_vm_absent(holder: &HolderBridge, vm_id: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let inv = holder.adopt_inventory().expect("inventory");
        if !inv.vms.iter().any(|entry| entry.vm_id == vm_id) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("orphan VM {vm_id} still present in holder inventory after {timeout:?}");
}

async fn http_create_vm(
    client: &reqwest::Client,
    base_url: &str,
    vm_id: &str,
    org_id: &str,
) -> VmRecord {
    let resp = client
        .post(format!("{base_url}/v1/vms"))
        .bearer_auth(WORKER_AUTH_TOKEN)
        .json(&cold_boot_req(vm_id, org_id, 2, 512, Vec::new()))
        .send()
        .await
        .expect("POST /v1/vms");
    assert!(
        resp.status().is_success(),
        "POST /v1/vms failed with {}",
        resp.status()
    );
    resp.json::<VmRecord>().await.expect("decode VmRecord")
}

async fn http_list_vms(client: &reqwest::Client, base_url: &str) -> Vec<VmRecord> {
    client
        .get(format!("{base_url}/v1/vms"))
        .bearer_auth(WORKER_AUTH_TOKEN)
        .send()
        .await
        .expect("GET /v1/vms")
        .error_for_status()
        .expect("GET /v1/vms 200")
        .json()
        .await
        .expect("decode vm list")
}

async fn http_capacity(client: &reqwest::Client, base_url: &str) -> NodeCapacity {
    client
        .get(format!("{base_url}/v1/capacity"))
        .bearer_auth(WORKER_AUTH_TOKEN)
        .send()
        .await
        .expect("GET /v1/capacity")
        .error_for_status()
        .expect("GET /v1/capacity 200")
        .json()
        .await
        .expect("decode NodeCapacity")
}

async fn http_destroy_vm(client: &reqwest::Client, base_url: &str, vm_id: &str) {
    let resp = client
        .delete(format!("{base_url}/v1/vms/{vm_id}"))
        .bearer_auth(WORKER_AUTH_TOKEN)
        .send()
        .await
        .expect("DELETE /v1/vms");
    assert!(
        resp.status().is_success(),
        "DELETE /v1/vms/{vm_id} failed with {}",
        resp.status()
    );
}

async fn send_buffered_vsock_self_request(proxy_sock: &Path) -> UnixStream {
    let mut stream = UnixStream::connect(proxy_sock)
        .await
        .expect("guest connect to holder-owned vsock.sock_7785 during crash window");
    let http_req = format!(
        "GET {SANDBOX_API_SELF_PATH} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(http_req.as_bytes())
        .await
        .expect("write buffered guest request");
    stream
}

async fn assert_vsock_reply_for_org(
    mut stream: UnixStream,
    expected_org: &str,
    forbidden_org: &str,
) {
    let mut reply = String::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_string(&mut reply))
        .await
        .expect("vsock proxy reply within timeout")
        .expect("read proxy reply");
    assert!(
        reply.starts_with("HTTP/1.1 200 OK"),
        "expected HTTP 200 from reattached vsock proxy, got: {reply}"
    );
    assert!(
        reply.contains(expected_org) && !reply.contains(forbidden_org),
        "proxy response must preserve tenant isolation ({expected_org} only): {reply}"
    );
}

async fn run_sigkill_mid_create_phase(
    tmp: &Path,
    state_root: &Path,
    holder_sock: &Path,
    parent_holder: &HolderBridge,
    client: &reqwest::Client,
    alpha_proxy_sock: &Path,
) -> (WorkerChild, VmRecord, u32, u32) {
    let mid_create_marker = tmp.join("mid-create.entered");
    let mut worker_1 = WorkerChild::spawn(
        state_root,
        holder_sock,
        &tmp.join("w1.ready"),
        Some(("vm-mid-create", &mid_create_marker)),
        true,
    )
    .await;

    let alpha_rec = http_create_vm(client, &worker_1.base_url, "vm-alpha-1", "org-alpha").await;
    let beta_rec = http_create_vm(client, &worker_1.base_url, "vm-beta-1", "org-beta").await;
    assert_eq!(alpha_rec.phase, VmPhase::Running);
    assert_eq!(beta_rec.phase, VmPhase::Running);
    assert_ne!(
        alpha_rec.uid, beta_rec.uid,
        "distinct tenants must get distinct UID slots"
    );

    let inv_before = parent_holder.adopt_inventory().expect("holder inventory");
    let alpha_pid = inv_before
        .vms
        .iter()
        .find(|v| v.vm_id == "vm-alpha-1")
        .expect("vm-alpha-1 in holder")
        .supervisor_pid;
    let beta_pid = inv_before
        .vms
        .iter()
        .find(|v| v.vm_id == "vm-beta-1")
        .expect("vm-beta-1 in holder")
        .supervisor_pid;
    assert!(is_pid_alive(alpha_pid) && is_pid_alive(beta_pid));

    // Trigger mid-create pause and send real OS SIGKILL to Worker #1.
    let w1_url = worker_1.base_url.clone();
    let create_client = client.clone();
    let mid_create_req = tokio::spawn(async move {
        let _ = create_client
            .post(format!("{w1_url}/v1/vms"))
            .bearer_auth(WORKER_AUTH_TOKEN)
            .json(&cold_boot_req(
                "vm-mid-create",
                "org-alpha",
                2,
                512,
                Vec::new(),
            ))
            .send()
            .await;
    });
    let orphan_pid: u32 = wait_for_file_text(&mid_create_marker, Duration::from_secs(5))
        .await
        .parse()
        .expect("orphan pid");
    assert!(is_pid_alive(orphan_pid));

    worker_1.sigkill_and_reap();
    let _ = mid_create_req.await;
    assert!(is_pid_alive(alpha_pid) && is_pid_alive(beta_pid));

    // Buffer guest traffic on vsock.sock_7785 while no worker is running.
    let buffered_guest = send_buffered_vsock_self_request(alpha_proxy_sock).await;
    let worker_2 =
        WorkerChild::spawn(state_root, holder_sock, &tmp.join("w2.ready"), None, true).await;

    wait_holder_vm_absent(parent_holder, "vm-mid-create", Duration::from_secs(5)).await;
    assert!(
        !is_pid_alive(orphan_pid),
        "half-created orphan VM PID must be reaped after Worker #2 adoption"
    );
    assert_vsock_reply_for_org(buffered_guest, "org-alpha", "org-beta").await;
    (worker_2, alpha_rec, alpha_pid, beta_pid)
}

struct SigkillHarness<'a> {
    tmp: &'a Path,
    state_root: &'a Path,
    holder_sock: &'a Path,
    client: &'a reqwest::Client,
    alpha_ch: &'a MockChApiControl,
    beta_ch: &'a MockChApiControl,
    alpha_pid: u32,
    beta_pid: u32,
}

async fn run_sigkill_mid_resize_and_adopt_phases(
    harness: &SigkillHarness<'_>,
    mut worker_2: WorkerChild,
    alpha_rec: &VmRecord,
) -> WorkerChild {
    let SigkillHarness {
        tmp,
        state_root,
        holder_sock,
        client,
        alpha_ch,
        beta_ch,
        alpha_pid,
        beta_pid,
    } = *harness;
    // Phase C: Real OS SIGKILL mid-resize.
    alpha_ch.pause_on_resize.store(true, Ordering::Release);
    let w2_url = worker_2.base_url.clone();
    let resize_client = client.clone();
    let alpha_pod_uid = alpha_rec.pod_uid().to_owned();
    let mid_resize_req = tokio::spawn(async move {
        let _ = resize_client
            .post(format!("{w2_url}/v1/vms/vm-alpha-1/resize"))
            .bearer_auth(WORKER_AUTH_TOKEN)
            .json(&ResizeVmRequest {
                vcpus: 4,
                memory_mib: 1024,
                expected_incarnation_uid: Some(alpha_pod_uid),
            })
            .send()
            .await;
    });
    let resize_entered = alpha_ch
        .resize_entered_file
        .as_ref()
        .expect("resize_entered_file");
    let _ = wait_for_file_text(resize_entered, Duration::from_secs(5)).await;

    worker_2.sigkill_and_reap();
    std::fs::write(&alpha_ch.release_file, b"go").expect("release alpha resize");
    let _ = mid_resize_req.await;
    alpha_ch.pause_on_resize.store(false, Ordering::Release);
    assert!(is_pid_alive(alpha_pid) && is_pid_alive(beta_pid));

    // Worker #3 adopts cleanly (0 stuck transitional states) and succeeds a fresh resize.
    let mut worker_3 =
        WorkerChild::spawn(state_root, holder_sock, &tmp.join("w3.ready"), None, true).await;
    let vms_w3 = http_list_vms(client, &worker_3.base_url).await;
    assert_eq!(vms_w3.len(), 2);
    assert!(vms_w3.iter().all(|v| v.phase == VmPhase::Running));

    let resized: VmRecord = client
        .post(format!("{}/v1/vms/vm-alpha-1/resize", worker_3.base_url))
        .bearer_auth(WORKER_AUTH_TOKEN)
        .json(&ResizeVmRequest {
            vcpus: 4,
            memory_mib: 1024,
            expected_incarnation_uid: Some(alpha_rec.pod_uid().to_owned()),
        })
        .send()
        .await
        .expect("post-recovery resize")
        .error_for_status()
        .expect("post-recovery resize 200")
        .json()
        .await
        .expect("decode resized record");
    assert_eq!(resized.resources.vcpus, 4);
    assert_eq!(resized.resources.memory_mib, 1024);

    // Phase D: Real OS SIGKILL mid-adopt.
    worker_3.sigkill_and_reap();
    beta_ch.pause_on_info.store(true, Ordering::Release);
    let mut worker_4 =
        WorkerChild::spawn(state_root, holder_sock, &tmp.join("w4.ready"), None, false).await;
    let info_entered = beta_ch
        .info_entered_file
        .as_ref()
        .expect("info_entered_file");
    let _ = wait_for_file_text(info_entered, Duration::from_secs(5)).await;
    worker_4.sigkill_and_reap();
    std::fs::write(&beta_ch.release_file, b"go").expect("release beta info");
    beta_ch.pause_on_info.store(false, Ordering::Release);
    assert!(is_pid_alive(alpha_pid) && is_pid_alive(beta_pid));

    WorkerChild::spawn(state_root, holder_sock, &tmp.join("w5.ready"), None, true).await
}

#[tokio::test]
async fn chaos_sigkill_worker_mid_create_resize_and_adopt_preserves_live_vms_and_zero_leaks() {
    let started = Instant::now();
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");

    let alpha_dir = state_root.join("vms").join("vm-alpha-1");
    let beta_dir = state_root.join("vms").join("vm-beta-1");
    let alpha_ch = MockChApiControl::with_entered_files(
        512 * 1024 * 1024,
        tmp.path().join("alpha.resize.entered"),
        tmp.path().join("alpha.info.entered"),
        tmp.path().join("alpha.release"),
    );
    let beta_ch = MockChApiControl::with_entered_files(
        512 * 1024 * 1024,
        tmp.path().join("beta.resize.entered"),
        tmp.path().join("beta.info.entered"),
        tmp.path().join("beta.release"),
    );
    let _alpha_ch_srv = spawn_mock_ch_api(alpha_dir.join("ch.sock"), Arc::clone(&alpha_ch));
    let _beta_ch_srv = spawn_mock_ch_api(beta_dir.join("ch.sock"), Arc::clone(&beta_ch));

    let holder = RunningHolder::start(tmp.path());
    let parent_holder =
        Arc::new(HolderBridge::connect(holder.socket_path.clone()).expect("parent holder"));
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");
    let alpha_proxy_sock = host_api_proxy_socket_path(&alpha_dir.join("vsock.sock"));

    let (worker_2, alpha_rec, alpha_pid, beta_pid) = run_sigkill_mid_create_phase(
        tmp.path(),
        &state_root,
        &holder.socket_path,
        &parent_holder,
        &client,
        &alpha_proxy_sock,
    )
    .await;

    let harness = SigkillHarness {
        tmp: tmp.path(),
        state_root: &state_root,
        holder_sock: &holder.socket_path,
        client: &client,
        alpha_ch: &alpha_ch,
        beta_ch: &beta_ch,
        alpha_pid,
        beta_pid,
    };
    let mut worker_5 =
        run_sigkill_mid_resize_and_adopt_phases(&harness, worker_2, &alpha_rec).await;

    // Verify post-rollout adoption, cross-tenant attestation denial, and guest proxy continuity.
    let vms_w5 = http_list_vms(&client, &worker_5.base_url).await;
    assert_eq!(vms_w5.len(), 2);
    assert!(vms_w5.iter().all(|v| v.phase == VmPhase::Running));

    let cross_attest = client
        .post(format!("{}/v1/attest", worker_5.base_url))
        .bearer_auth(WORKER_AUTH_TOKEN)
        .json(&AttestRequest {
            vm_id: "vm-beta-1".to_owned(),
            token_kind: AttestTokenKind::Daemon,
            daemon_token: "cwmv2.daemon.vm-alpha-1.secret".to_owned(),
            presented_epoch: None,
        })
        .send()
        .await
        .expect("cross-tenant attest");
    assert!(!cross_attest.status().is_success());

    let post_stream = send_buffered_vsock_self_request(&alpha_proxy_sock).await;
    assert_vsock_reply_for_org(post_stream, "org-alpha", "org-beta").await;

    // Tear down both VMs and verify 0 leaks across worker, holder, OS PIDs, and disk manifests.
    http_destroy_vm(&client, &worker_5.base_url, "vm-alpha-1").await;
    http_destroy_vm(&client, &worker_5.base_url, "vm-beta-1").await;

    let cap_after = http_capacity(&client, &worker_5.base_url).await;
    assert_eq!(cap_after.active_vms, 0);
    assert_eq!(cap_after.used_vcpus, 0);
    assert_eq!(
        cap_after.used_memory_mib,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB
    );
    assert!(cap_after.active_vms_by_org.is_empty());

    let final_inv = parent_holder
        .adopt_inventory()
        .expect("final holder inventory");
    assert!(
        final_inv.vms.is_empty(),
        "leaked holder VMs: {:?}",
        final_inv.vms
    );
    assert!(!is_pid_alive(alpha_pid) && !is_pid_alive(beta_pid));

    let manifests = ControlManifestStore::new(&state_root)
        .expect("manifest store")
        .list_all()
        .expect("list manifests");
    assert!(manifests.is_empty(), "leaked manifests: {manifests:?}");

    worker_5.sigkill_and_reap();
    assert!(started.elapsed() < Duration::from_secs(30));
}
