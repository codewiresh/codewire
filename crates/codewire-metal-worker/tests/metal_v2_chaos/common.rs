//! Shared test harness primitives for the Metal V2 chaos suite (#9227).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use async_trait::async_trait;
use codewire_metal_holder::peer_auth::PeerAuthPolicy;
use codewire_metal_holder::protocol::{ProcessSpec, SpawnVmRequest, VmRole};
use codewire_metal_holder::server::linux::{HolderConfig, HolderServer, ShutdownHandle};
use codewire_metal_worker::api_proxy::{
    IssuedSandboxApiToken, SandboxApiMintError, SandboxApiTokenSource, host_api_proxy_socket_path,
};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::ch_api;
use codewire_metal_worker::control_manifest::ControlManifestStore;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::holder_client::{HolderBridge, HolderVmMetadata};
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::memory_budget::{
    DEFAULT_WORKER_MEMORY_HEADROOM_MIB, WorkerMemoryPressure,
};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources, VmVolumeAttachment};
use codewire_metal_worker::uid_pool::DEFAULT_UID_BASE;
use codewire_metal_worker::vmm::{
    AdoptedVmmRegistration, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;
use zeroize::Zeroizing;

pub const CHAOS_RUNTIME_SHA: &str =
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

/// Real `cw-metal-holder` Unix socket server running in a dedicated thread for
/// the duration of a chaos scenario.
pub struct RunningHolder {
    pub socket_path: PathBuf,
    shutdown: ShutdownHandle,
    thread: Option<thread::JoinHandle<()>>,
}

impl RunningHolder {
    pub fn start(dir: &Path) -> Self {
        let socket_path = dir.join("holder.sock");
        let holder_cg_dir = dir.join("holder-cgroup");
        std::fs::create_dir_all(&holder_cg_dir).expect("create holder-cgroup");
        std::fs::write(holder_cg_dir.join("memory.current"), "134217728\n")
            .expect("write memory.current");
        std::fs::write(holder_cg_dir.join("memory.max"), "34359738368\n")
            .expect("write memory.max");
        std::fs::write(
            holder_cg_dir.join("memory.pressure"),
            "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .expect("write memory.pressure");
        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let uid = unsafe { libc::geteuid() };
        let config = HolderConfig {
            socket_path: socket_path.clone(),
            cgroup_root: Some(holder_cg_dir),
            peer_auth: PeerAuthPolicy::for_uid(uid),
        };
        let mut server = HolderServer::bind(config).expect("bind HolderServer");
        let shutdown = server.shutdown_handle().expect("shutdown handle");
        let handle = thread::spawn(move || {
            let _ = server.run();
        });
        Self {
            socket_path,
            shutdown,
            thread: Some(handle),
        }
    }
}

impl Drop for RunningHolder {
    fn drop(&mut self) {
        let _ = self.shutdown.trigger();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

/// Returns `true` when `pid` is currently alive and not a zombie/dead process.
pub fn is_pid_alive(pid: u32) -> bool {
    let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    let Some(rparen) = stat.rfind(')') else {
        return false;
    };
    let state = stat
        .get(rparen + 1..)
        .and_then(|rest| rest.split_whitespace().next());
    !matches!(state, Some("Z" | "X" | "x"))
}

/// Deterministic tenant-scoped token issuer for `vsock.sock_7785` proxy tests.
pub struct TenantTokenSource {
    pub env_id: String,
    pub org_id: String,
}

#[async_trait]
impl SandboxApiTokenSource for TenantTokenSource {
    async fn issue(&self) -> Result<IssuedSandboxApiToken, SandboxApiMintError> {
        Ok(IssuedSandboxApiToken {
            token: Zeroizing::new(format!("cwsb_chaos_{}", self.org_id)),
            issued_at: 1_700_000_000,
            expires_at: 1_900_000_000,
            environment_id: self.env_id.clone(),
            org_id: self.org_id.clone(),
            server_url: "https://api.example.invalid".to_owned(),
            capabilities: vec!["read".to_owned()],
        })
    }
}

/// Controllable mock Cloud Hypervisor API socket supporting `GET /api/v1/vm.info`
/// and `PUT /api/v1/vm.resize`, plus optional pause gates so the parent test
/// can deliver a real `SIGKILL` deterministically mid-resize or mid-adopt.
pub struct MockChApiControl {
    pub memory_actual_size: AtomicU64,
    pub pause_on_resize: AtomicBool,
    pub pause_on_info: AtomicBool,
    pub resize_hits: AtomicU32,
    pub info_hits: AtomicU32,
    pub resize_entered_file: Option<PathBuf>,
    pub info_entered_file: Option<PathBuf>,
    pub release_file: PathBuf,
}

impl MockChApiControl {
    pub fn new(initial_memory_bytes: u64, release_file: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            memory_actual_size: AtomicU64::new(initial_memory_bytes),
            pause_on_resize: AtomicBool::new(false),
            pause_on_info: AtomicBool::new(false),
            resize_hits: AtomicU32::new(0),
            info_hits: AtomicU32::new(0),
            resize_entered_file: None,
            info_entered_file: None,
            release_file,
        })
    }

    pub fn with_entered_files(
        initial_memory_bytes: u64,
        resize_entered_file: PathBuf,
        info_entered_file: PathBuf,
        release_file: PathBuf,
    ) -> Arc<Self> {
        Arc::new(Self {
            memory_actual_size: AtomicU64::new(initial_memory_bytes),
            pause_on_resize: AtomicBool::new(false),
            pause_on_info: AtomicBool::new(false),
            resize_hits: AtomicU32::new(0),
            info_hits: AtomicU32::new(0),
            resize_entered_file: Some(resize_entered_file),
            info_entered_file: Some(info_entered_file),
            release_file,
        })
    }
}

pub fn spawn_mock_ch_api(
    socket_path: PathBuf,
    ctrl: Arc<MockChApiControl>,
) -> tokio::task::JoinHandle<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent).expect("create ch.sock parent");
    }
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind mock ch.sock");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let ctrl = Arc::clone(&ctrl);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let first_line = req_text.lines().next().unwrap_or("");
                if first_line.starts_with("PUT /api/v1/vm.resize ") {
                    ctrl.resize_hits.fetch_add(1, Ordering::AcqRel);
                    if ctrl.pause_on_resize.load(Ordering::Acquire) {
                        if let Some(marker) = &ctrl.resize_entered_file {
                            let _ = std::fs::write(marker, b"resize-entered");
                        }
                        wait_until_file_exists(&ctrl.release_file, Duration::from_secs(15)).await;
                    }
                    if let Some(body_start) = req_text.find("\r\n\r\n")
                        && let Ok(val) =
                            serde_json::from_str::<serde_json::Value>(&req_text[body_start + 4..])
                        && let Some(ram) = val.get("desired_ram").and_then(|v| v.as_u64())
                    {
                        ctrl.memory_actual_size.store(ram, Ordering::Release);
                    }
                    let resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                if first_line.starts_with("GET /api/v1/vm.info ") {
                    ctrl.info_hits.fetch_add(1, Ordering::AcqRel);
                    if ctrl.pause_on_info.load(Ordering::Acquire) {
                        if let Some(marker) = &ctrl.info_entered_file {
                            let _ = std::fs::write(marker, b"info-entered");
                        }
                        wait_until_file_exists(&ctrl.release_file, Duration::from_secs(15)).await;
                    }
                    let mem = ctrl.memory_actual_size.load(Ordering::Acquire);
                    let body = format!(r#"{{"state":"Running","memory_actual_size":{mem}}}"#);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    return;
                }
                let resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    })
}

async fn wait_until_file_exists(path: &Path, timeout: Duration) {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Real `HolderServer`-backed `VmmBackend` usable without root `CAP_SETUID`:
/// spawns real `/bin/sleep` processes inside `cw-metal-holder`, binds real
/// holder-owned `vsock.sock_7785` listeners, and speaks to each VM's `ch.sock`
/// for `vm.resize` and `vm.info`.
pub struct ChaosHolderVmmBackend {
    holder: Arc<HolderBridge>,
    runtime_sha: String,
    spawned: Mutex<HashMap<String, HolderVmMetadata>>,
    pause_launch_vm_id: Option<String>,
    pause_launch_marker: Option<PathBuf>,
}

impl ChaosHolderVmmBackend {
    pub fn new(holder: Arc<HolderBridge>, runtime_sha: impl Into<String>) -> Self {
        Self {
            holder,
            runtime_sha: runtime_sha.into(),
            spawned: Mutex::new(HashMap::new()),
            pause_launch_vm_id: None,
            pause_launch_marker: None,
        }
    }

    pub fn with_pause_launch(mut self, vm_id: String, marker_file: PathBuf) -> Self {
        self.pause_launch_vm_id = Some(vm_id);
        self.pause_launch_marker = Some(marker_file);
        self
    }
}

#[async_trait]
impl VmmBackend for ChaosHolderVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        std::fs::create_dir_all(&spec.vm_state_dir).map_err(WorkerError::Io)?;
        let vsock_api_socket_path = if spec.confidential.is_some() {
            None
        } else {
            Some(host_api_proxy_socket_path(
                &spec.vm_state_dir.join("vsock.sock"),
            ))
        };
        let resp = self
            .holder
            .spawn_vm_async(SpawnVmRequest {
                vm_id: spec.vm_id.clone(),
                role: VmRole::Workload,
                supervisor: ProcessSpec {
                    program: PathBuf::from("/bin/sleep"),
                    args: vec!["120".to_owned()],
                    env: Vec::new(),
                    working_dir: spec.vm_state_dir.clone(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: None,
                direct_udp_port: None,
                vsock_api_socket_path,
                capture_stdio: false,
                pipe_stdin: false,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: Some(self.runtime_sha.clone()),
                image_disk_build_id: None,
            })
            .await?;

        let metadata = HolderVmMetadata {
            holder_vm_id: None,
            holder_vm_token: resp.holder_vm_token,
            supervisor_pid: resp.supervisor_pid,
            supervisor_start_ticks: resp.supervisor_start_ticks,
            launcher_pid: resp.launcher_pid,
            launcher_start_ticks: resp.launcher_start_ticks,
            cgroup_path: resp.cgroup_path,
        };
        self.spawned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(spec.vm_id.clone(), metadata);

        // If configured to pause this VM mid-create, signal the parent harness
        // and block until killed by SIGKILL (so the holder owns an orphan VM
        // with no finalized control manifest).
        if self.pause_launch_vm_id.as_deref() == Some(spec.vm_id.as_str()) {
            if let Some(marker) = &self.pause_launch_marker {
                let _ = std::fs::write(marker, format!("{}", resp.supervisor_pid));
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }

        Ok(VmmHandle {
            pid: resp.supervisor_pid,
            api_socket: spec.vm_state_dir.join("ch.sock"),
        })
    }

    async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn snapshot(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _destination_dir: &Path,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn receive_migration(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _receiver_url: &ch_api::MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn send_migration(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _destination_url: &ch_api::MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        Ok(MigrationTransferStats {
            bytes_transferred: 0,
            transfer_duration_ms: 0,
            sparse_pagemap_enabled: true,
        })
    }

    async fn stop(&self, vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        let _ = self
            .holder
            .teardown_vm_async(vm_id.to_owned(), Some(2_000))
            .await;
        self.spawned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(vm_id);
        Ok(())
    }

    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.stop(vm_id, handle).await
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }

    fn holder_vm_metadata(&self, vm_id: &str) -> Option<HolderVmMetadata> {
        self.spawned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .cloned()
    }

    fn register_adopted_vm(&self, vm_id: &str, adopted: AdoptedVmmRegistration) {
        self.spawned
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), adopted.metadata);
    }
}

pub fn new_chaos_cgroups() -> Arc<InMemoryCgroupManager> {
    let cgroups = Arc::new(InMemoryCgroupManager::with_memory_limit_mib(32_768));
    cgroups.set_worker_memory_pressure(WorkerMemoryPressure {
        memory_current_mib: Some(128),
        memory_psi_some_avg10_bps: Some(0),
    });
    cgroups
}

pub fn base_worker_config(node_name: &str, state_root: &Path, max_vms: u32) -> WorkerConfig {
    WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: state_root.to_path_buf(),
        kernel_path: state_root.join("vmlinux"),
        snapshot_root: state_root.join("snapshots"),
        total_vcpus: 32,
        total_memory_mib: 32_768,
        max_vms,
        uid_base: DEFAULT_UID_BASE,
    }
}

pub fn cold_boot_req(
    vm_id: &str,
    org_id: &str,
    vcpus: u32,
    memory_mib: u32,
    volumes: Vec<VmVolumeAttachment>,
) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: org_id.to_owned(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus,
            memory_mib,
            disk_gib: 10,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: format!("cwmv2.daemon.{vm_id}.secret"),
        egress_token: format!("cwmv2.egress.{vm_id}.secret"),
        sandbox_api_token: Some(format!("cwmv2.sandbox-api.{vm_id}.secret")),
        image_digest: None,
        image_ref: None,
        virtual_ip: None,
        tenant_vni: None,
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes,
        vmm_backend: Default::default(),
    }
}

/// Assert strict zero-leak invariants on an idle `MetalVmManager` after chaos
/// teardown: 0 active VMs, 0 vCPU/RAM reservations, 0 quarantined UIDs,
/// 0 cgroups, 0 netns, and 0 persisted control manifests on disk.
pub fn assert_zero_manager_leaks(
    manager: &MetalVmManager,
    cgroups: &InMemoryCgroupManager,
    netns: &InMemoryNetnsManager,
    state_root: &Path,
) {
    assert!(
        manager.list_vms().is_empty(),
        "expected 0 active VMs, found {:?}",
        manager.list_vms()
    );
    let cap = manager.capacity();
    assert_eq!(cap.active_vms, 0, "leaked active_vms count");
    assert_eq!(cap.used_vcpus, 0, "leaked used_vcpus");
    assert_eq!(
        cap.used_memory_mib, DEFAULT_WORKER_MEMORY_HEADROOM_MIB,
        "leaked used_memory_mib above idle worker headroom"
    );
    assert!(
        cap.active_vms_by_org.is_empty(),
        "leaked active_vms_by_org: {:?}",
        cap.active_vms_by_org
    );
    assert_eq!(
        manager.quarantined_uid_count(),
        0,
        "unexpected quarantined UIDs after clean teardown"
    );
    assert_eq!(cgroups.active_count(), 0, "leaked cgroups");
    assert_eq!(netns.active_count(), 0, "leaked netns entries");

    if let Ok(Some(store)) = ControlManifestStore::open_existing(state_root) {
        let manifests = store.list_all().expect("list remaining manifests");
        assert!(
            manifests.is_empty(),
            "leaked control manifests on disk: {:?}",
            manifests.iter().map(|m| &m.vm_id).collect::<Vec<_>>()
        );
    }
}
