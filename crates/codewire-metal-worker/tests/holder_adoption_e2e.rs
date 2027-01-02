//! End-to-end integration tests for zero-disruption `cw-metal-worker` restart
//! and re-adoption against a live `cw-metal-holder` (#8109, Phase 1 PR 1.3).

#![cfg(target_os = "linux")]

use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use async_trait::async_trait;
use codewire_metal_holder::peer_auth::PeerAuthPolicy;
use codewire_metal_holder::protocol::{ProcessSpec, SpawnVmRequest, VmRole};
use codewire_metal_holder::server::linux::{HolderConfig, HolderServer, ShutdownHandle};
use codewire_metal_worker::api_proxy::{
    IssuedSandboxApiToken, MetalApiProxyConfig, SANDBOX_API_SELF_PATH, SandboxApiMintError,
    SandboxApiTokenSource, host_api_proxy_socket_path,
};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::control_manifest::{
    CONTROL_MANIFEST_SCHEMA_VERSION, ControlManifestStore, VmControlManifest,
};
use codewire_metal_worker::credentials::ScopedVmCredentials;
use codewire_metal_worker::direct_udp::{DirectUdpConfig, DirectUdpPortPool};
use codewire_metal_worker::holder_client::{HolderBridge, HolderVmmBackend};
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::memory_budget::{
    DEFAULT_WORKER_MEMORY_HEADROOM_MIB, vm_proportional_memory_footprint_mib,
};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::tap_ebpf::{TapIsolationConfig, TapIsolationEnforcer};
use codewire_metal_worker::types::{
    AttestRequest, AttestTokenKind, LaunchMode, VmPhase, VmResources,
};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use zeroize::Zeroizing;

const CURRENT_RUNTIME_SHA: &str =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const STALE_RUNTIME_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

struct RunningHolder {
    socket_path: PathBuf,
    shutdown: ShutdownHandle,
    thread: Option<thread::JoinHandle<()>>,
}

impl RunningHolder {
    fn start(dir: &Path) -> Self {
        let socket_path = dir.join("holder.sock");
        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let uid = unsafe { libc::geteuid() };
        let config = HolderConfig {
            socket_path: socket_path.clone(),
            cgroup_root: None,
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

struct MockTokenSource {
    env_id: String,
    org_id: String,
}

#[async_trait]
impl SandboxApiTokenSource for MockTokenSource {
    async fn issue(&self) -> Result<IssuedSandboxApiToken, SandboxApiMintError> {
        Ok(IssuedSandboxApiToken {
            token: Zeroizing::new("cwsb_test_token".to_owned()),
            issued_at: 1_700_000_000,
            expires_at: 1_900_000_000,
            environment_id: self.env_id.clone(),
            org_id: self.org_id.clone(),
            server_url: "https://api.example.invalid".to_owned(),
            capabilities: vec!["read".to_owned()],
        })
    }
}

fn spawn_mock_ch_api(
    socket_path: PathBuf,
    state: &'static str,
    memory_actual_size: u64,
) -> tokio::task::JoinHandle<()> {
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent).expect("create ch.sock parent");
    }
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind mock ch.sock");
    tokio::spawn(async move {
        let body = format!(r#"{{"state":"{state}","memory_actual_size":{memory_actual_size}}}"#);
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let mut buf = [0_u8; 2048];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    })
}

fn is_pid_alive(pid: u32) -> bool {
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

fn build_manager(
    state_root: &Path,
    holder: Arc<HolderBridge>,
    direct_udp_pool: Arc<DirectUdpPortPool>,
    api_proxy_cfg: Arc<MetalApiProxyConfig>,
) -> MetalVmManager {
    let config = WorkerConfig {
        node_name: "metal-adopt-test".to_owned(),
        state_root: state_root.to_path_buf(),
        kernel_path: state_root.join("vmlinux"),
        snapshot_root: state_root.join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 16_384,
        max_vms: 64,
        uid_base: 200_000,
    };
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let netns = Arc::new(InMemoryNetnsManager::default());
    let vmm = Arc::new(
        HolderVmmBackend::new(Arc::clone(&holder), PathBuf::from("/bin/sleep"))
            .with_require_existing_artifacts(false),
    );
    MetalVmManager::new(config, cgroups, netns, vmm)
        .expect("init MetalVmManager")
        .with_holder(holder)
        .with_runtime_artifact_sha256(CURRENT_RUNTIME_SHA.to_owned())
        .with_direct_udp_pool(direct_udp_pool)
        .with_sandbox_api_proxy(api_proxy_cfg)
}

#[tokio::test]
async fn worker_restart_adopts_live_vms_preserves_confidential_invariants_and_tears_down_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");

    let running_holder = RunningHolder::start(tmp.path());
    let holder_bridge_1 = Arc::new(
        HolderBridge::connect(running_holder.socket_path.clone()).expect("connect holder"),
    );

    // --- Spawn a standard VM, a confidential SEV-SNP VM, and two warm standbys in cw-metal-holder ---
    let std_vm_dir = state_root.join("vms").join("vm-std-1");
    std::fs::create_dir_all(&std_vm_dir).expect("create std vm dir");
    let std_vsock = std_vm_dir.join("vsock.sock");
    let std_api_proxy_sock = host_api_proxy_socket_path(&std_vsock);
    let std_ch_sock = std_vm_dir.join("ch.sock");
    let _std_ch_server = spawn_mock_ch_api(std_ch_sock.clone(), "Running", 512 * 1024 * 1024);

    let std_spawn = holder_bridge_1
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-std-1".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: std_vm_dir.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: Some(45_101),
            vsock_api_socket_path: Some(std_api_proxy_sock.clone()),
            capture_stdio: true,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
        })
        .expect("spawn vm-std-1 in holder");

    let conf_vm_dir = state_root.join("vms").join("vm-conf-1");
    std::fs::create_dir_all(&conf_vm_dir).expect("create conf vm dir");
    let conf_ch_sock = conf_vm_dir.join("ch.sock");
    let _conf_ch_server = spawn_mock_ch_api(conf_ch_sock.clone(), "Running", 1024 * 1024 * 1024);

    let conf_spawn = holder_bridge_1
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-conf-1".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: conf_vm_dir.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            // Intentionally set a direct_udp_port in holder to verify adoption
            // strips it unconditionally for confidential SEV-SNP VMs.
            direct_udp_port: Some(45_102),
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
        })
        .expect("spawn vm-conf-1 in holder");

    // Digest-matching standby and digest-mismatched standby.
    let standby_match = holder_bridge_1
        .spawn_vm(SpawnVmRequest {
            vm_id: "standby-match".to_owned(),
            role: VmRole::Standby,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: state_root.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: Some("img-v2".to_owned()),
        })
        .expect("spawn standby-match");
    let standby_stale = holder_bridge_1
        .spawn_vm(SpawnVmRequest {
            vm_id: "standby-stale".to_owned(),
            role: VmRole::Standby,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: state_root.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(STALE_RUNTIME_SHA.to_owned()),
            image_disk_build_id: Some("img-v1".to_owned()),
        })
        .expect("spawn standby-stale");

    // Materialize scoped credentials + worker-only control manifests.
    let std_creds = ScopedVmCredentials::materialize_with_sandbox_api_token(
        &std_vm_dir,
        "daemon-secret-std",
        "egress-secret-std",
        Some("cwmv2.sandbox-api.vm-std-1.secret"),
        200_000,
        200_000,
    )
    .expect("materialize std creds");
    let conf_creds = ScopedVmCredentials::materialize(
        &conf_vm_dir,
        "daemon-secret-conf",
        "egress-secret-conf",
        200_001,
        200_001,
    )
    .expect("materialize conf creds");

    let store = ControlManifestStore::new(&state_root).expect("manifest store");
    store
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: "vm-std-1".to_owned(),
            environment_id: "env-std-1".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-std-1".to_owned(),
            pod_uid: "claim-std-1".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            dedicated_cpu: true,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: None,
            holder_vm_token: Some(std_spawn.holder_vm_token.clone()),
            supervisor_pid: Some(std_spawn.supervisor_pid),
            supervisor_start_ticks: None,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: Some(std_spawn.supervisor_pid),
            ch_start_ticks: Some(std_spawn.supervisor_start_ticks),
            uid_slot: 0,
            uid: 200_000,
            gid: 200_000,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: state_root.join("cg/vm-std-1"),
            netns_path: None,
            ch_api_socket: Some(std_ch_sock.clone()),
            vsock_socket: Some(std_vsock.clone()),
            disk_path: Some(std_vm_dir.join("workspace.raw")),
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            runtime_dir_name: None,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 512,
                disk_gib: 10,
            },
            baseline_cpu_quota_us: 200_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 128,
            direct_udp_port: Some(45_101),
            tenant_vni: 1001,
            virtual_ip: Ipv4Addr::new(10, 240, 0, 10),
            credentials: std_creds.persisted_hashes(),
        })
        .expect("write std manifest");

    store
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: "vm-conf-1".to_owned(),
            environment_id: "env-conf-1".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-conf-1".to_owned(),
            pod_uid: "claim-conf-1".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: true,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: None,
            holder_vm_token: Some(conf_spawn.holder_vm_token.clone()),
            supervisor_pid: Some(conf_spawn.supervisor_pid),
            supervisor_start_ticks: None,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: Some(conf_spawn.supervisor_pid),
            ch_start_ticks: Some(conf_spawn.supervisor_start_ticks),
            uid_slot: 1,
            uid: 200_001,
            gid: 200_001,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: state_root.join("cg/vm-conf-1"),
            netns_path: None,
            ch_api_socket: Some(conf_ch_sock.clone()),
            vsock_socket: Some(conf_vm_dir.join("vsock.sock")),
            disk_path: Some(conf_vm_dir.join("workspace.raw")),
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            runtime_dir_name: None,
            resources: VmResources {
                vcpus: 4,
                memory_mib: 1024,
                disk_gib: 20,
            },
            baseline_cpu_quota_us: 400_000,
            throttled_cpu_percent: None,
            quarantined: false,
            // Deliberately non-zero in manifest to prove re-adoption clamps to 0.
            balloon_target_mib: 256,
            direct_udp_port: Some(45_102),
            tenant_vni: 1002,
            virtual_ip: Ipv4Addr::new(10, 240, 0, 11),
            credentials: conf_creds.persisted_hashes(),
        })
        .expect("write conf manifest");

    // --- Worker #1 adopts, verifies live state, then gracefully detaches (simulating SIGTERM) ---
    let udp_cfg = DirectUdpConfig {
        advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10)),
        bind_ip: Ipv4Addr::LOCALHOST,
        port_start: 45_100,
        port_end: 45_199,
    };
    let proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
        None,
        None,
        Arc::new(|vm_id, _tok| {
            Ok(Arc::new(MockTokenSource {
                env_id: format!("env-{vm_id}"),
                org_id: "org-1".to_owned(),
            }))
        }),
    ));
    let pool_1 = DirectUdpPortPool::new(udp_cfg.clone()).expect("udp pool 1");
    let worker_1 = build_manager(
        &state_root,
        Arc::clone(&holder_bridge_1),
        Arc::clone(&pool_1),
        Arc::clone(&proxy_cfg),
    );
    let report_1 = worker_1
        .adopt_from_holder()
        .await
        .expect("worker_1 adopt_from_holder");
    assert_eq!(report_1.adopted_vms, vec!["vm-conf-1", "vm-std-1"]);
    assert_eq!(report_1.adopted_standbys, vec!["standby-match"]);
    assert_eq!(report_1.draining_mismatched_standbys, vec!["standby-stale"]);

    // Wait briefly for the background drain task to tear down the stale standby.
    tokio::time::timeout(Duration::from_secs(5), async {
        while is_pid_alive(standby_stale.supervisor_pid) {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("stale standby should be asynchronously drained");
    assert!(
        is_pid_alive(standby_match.supervisor_pid),
        "digest-matching standby must remain alive"
    );

    // Graceful SIGTERM detach on Worker #1: flushes manifests, flips readyz to
    // 503, detaches api_proxy without unlinking vsock.sock_7785, closes holder.sock.
    let flushed = worker_1.graceful_detach_from_holder();
    assert_eq!(flushed, 2);
    assert!(
        !worker_1.warm_pool_readiness().ready,
        "readyz must flip to false after graceful detach"
    );
    drop(worker_1);

    // Both workload VMs and the matching standby survive Worker #1 exit untouched.
    assert!(is_pid_alive(std_spawn.supervisor_pid));
    assert!(is_pid_alive(conf_spawn.supervisor_pid));
    assert!(is_pid_alive(standby_match.supervisor_pid));
    assert!(
        std_api_proxy_sock.exists(),
        "holder-owned vsock.sock_7785 must not be unlinked on graceful detach"
    );

    // Connect a guest client to vsock.sock_7785 WHILE NO WORKER IS RUNNING:
    // kernel socket backlog buffers the connection with zero ECONNREFUSED.
    let mut buffered_guest = UnixStream::connect(&std_api_proxy_sock)
        .await
        .expect("guest connect to holder-owned vsock.sock_7785 during worker restart");
    let http_req = format!(
        "GET {SANDBOX_API_SELF_PATH} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    );
    buffered_guest
        .write_all(http_req.as_bytes())
        .await
        .expect("write buffered guest request");

    // --- Worker #2 starts fresh against the same state_root and holder.sock ---
    let holder_bridge_2 = Arc::new(
        HolderBridge::connect(running_holder.socket_path.clone()).expect("reconnect holder"),
    );
    let pool_2 = DirectUdpPortPool::new(udp_cfg).expect("udp pool 2");
    let tap_ebpf_2 = Arc::new(
        TapIsolationEnforcer::new(TapIsolationConfig::for_node("metal-adopt-test"))
            .expect("tap_ebpf 2"),
    );
    let worker_2 = build_manager(
        &state_root,
        Arc::clone(&holder_bridge_2),
        Arc::clone(&pool_2),
        Arc::clone(&proxy_cfg),
    )
    .with_tap_isolation(Arc::clone(&tap_ebpf_2));
    let report_2 = worker_2
        .adopt_from_holder()
        .await
        .expect("worker_2 adopt_from_holder");
    assert_eq!(report_2.adopted_vms, vec!["vm-conf-1", "vm-std-1"]);
    assert_eq!(report_2.adopted_standbys, vec!["standby-match"]);
    assert!(report_2.draining_mismatched_standbys.is_empty());
    assert!(report_2.skipped_manifests.is_empty());
    // F-02: every adopted VM must re-attach TapIsolationEnforcer state.
    assert!(
        tap_ebpf_2.policy_for_vm("vm-std-1").is_some(),
        "adopted vm-std-1 must be re-attached to TapIsolationEnforcer"
    );
    assert!(
        tap_ebpf_2.policy_for_vm("vm-conf-1").is_some(),
        "adopted vm-conf-1 must be re-attached to TapIsolationEnforcer"
    );

    // Buffered guest request over vsock.sock_7785 is served by Worker #2 with 0 drops!
    let mut response_buf = String::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        buffered_guest.read_to_string(&mut response_buf),
    )
    .await
    .expect("read buffered vsock:7785 response")
    .expect("read response bytes");
    assert!(
        response_buf.starts_with("HTTP/1.1 200 OK"),
        "reattached vsock:7785 proxy must serve buffered guest request, got: {response_buf:?}"
    );
    assert!(response_buf.contains("env-vm-std-1"));

    // Verify UidPool, WorkerMemoryBudget, and DirectUdpPortPool re-hydration.
    let cap = worker_2.capacity();
    assert_eq!(cap.active_vms, 2);
    assert_eq!(cap.used_vcpus, 6);
    assert_eq!(
        cap.reserved_vcpus, 6,
        "adopted dedicated_cpu (2) + confidential (4) VMs must re-hydrate reserved_vcpus"
    );
    let expected_mem = DEFAULT_WORKER_MEMORY_HEADROOM_MIB
        + vm_proportional_memory_footprint_mib(512)
        + vm_proportional_memory_footprint_mib(1024);
    assert_eq!(cap.used_memory_mib, expected_mem);
    // Only vm-std-1 holds a direct-UDP lease; vm-conf-1 is confidential.
    assert_eq!(pool_2.active_leases(), 1);
    assert!(
        pool_2.reserve_adopted(45_101).is_err(),
        "adopted direct-UDP port 45101 must already be reserved"
    );

    // Verify confidential SEV-SNP invariants on vm-conf-1.
    let conf_rec = worker_2.get_vm("vm-conf-1").expect("get vm-conf-1");
    assert!(conf_rec.confidential);
    assert!(conf_rec.direct_udp_endpoint.is_none());
    assert!(
        worker_2
            .is_vm_confidential("vm-conf-1")
            .expect("is_vm_confidential"),
        "adopted confidential VM must keep connect/ssh refusal invariant"
    );
    let std_rec = worker_2.get_vm("vm-std-1").expect("get vm-std-1");
    assert!(!std_rec.confidential);
    assert!(
        std_rec.dedicated_cpu,
        "adopted VM must preserve dedicated_cpu from VmControlManifest"
    );
    assert!(
        store
            .read("vm-std-1")
            .expect("read refreshed std manifest")
            .expect("refreshed std manifest present")
            .dedicated_cpu,
        "refreshed manifest persisted after adoption must preserve dedicated_cpu"
    );
    assert_eq!(
        std_rec.direct_udp_endpoint.as_deref(),
        Some("198.51.100.10:45101")
    );

    // Verify constant-time attestation against salted hashes survives restart.
    let attest_ok = worker_2
        .attest_vm(&AttestRequest {
            vm_id: "vm-std-1".to_owned(),
            token_kind: AttestTokenKind::Daemon,
            daemon_token: "daemon-secret-std".to_owned(),
            presented_epoch: None,
        })
        .expect("attest vm-std-1");
    assert_eq!(attest_ok.record.vm_id, "vm-std-1");
    let attest_bad = worker_2.attest_vm(&AttestRequest {
        vm_id: "vm-std-1".to_owned(),
        token_kind: AttestTokenKind::Daemon,
        daemon_token: "wrong-token".to_owned(),
        presented_epoch: None,
    });
    assert!(attest_bad.is_err(), "wrong daemon token must be rejected");

    // Verify clean teardown via Worker #2 destroys holder-managed VMs and frees accounting.
    worker_2
        .destroy_vm("vm-std-1")
        .await
        .expect("destroy vm-std-1");
    worker_2
        .destroy_vm("vm-conf-1")
        .await
        .expect("destroy vm-conf-1");

    assert!(!is_pid_alive(std_spawn.supervisor_pid));
    assert!(!is_pid_alive(conf_spawn.supervisor_pid));
    assert_eq!(worker_2.capacity().active_vms, 0);
    assert_eq!(worker_2.capacity().used_vcpus, 0);
    assert_eq!(worker_2.capacity().reserved_vcpus, 0);
    assert_eq!(
        worker_2.capacity().used_memory_mib,
        DEFAULT_WORKER_MEMORY_HEADROOM_MIB
    );
    assert_eq!(pool_2.active_leases(), 0);
    assert!(
        store.read("vm-std-1").expect("read std").is_none(),
        "control manifest must be removed on destroy"
    );
    assert!(
        store.read("vm-conf-1").expect("read conf").is_none(),
        "control manifest must be removed on destroy"
    );

    // Clean up matching standby before holder shutdown.
    let _ = holder_bridge_2.teardown_vm("standby-match", Some(1_000));
}

#[tokio::test]
async fn adopted_vm_drains_over_64kib_stdio_without_pipe_deadlock() {
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    let vm_dir = state_root.join("vms").join("vm-noisy-stdio");
    std::fs::create_dir_all(&vm_dir).expect("create vm dir");

    let running_holder = RunningHolder::start(tmp.path());
    let holder = Arc::new(
        HolderBridge::connect(running_holder.socket_path.clone()).expect("connect holder"),
    );

    let ch_sock = vm_dir.join("ch.sock");
    let _ch_server = spawn_mock_ch_api(ch_sock.clone(), "Running", 256 * 1024 * 1024);
    let done_marker = vm_dir.join("stdio-done.marker");

    // Emit 256 KiB to stdout and 256 KiB to stderr (4x the 64 KiB Linux pipe
    // buffer). Without asynchronous draining of adopted_log_fds, this blocks
    // forever in the kernel and never writes done_marker.
    let script = format!(
        "dd if=/dev/zero bs=1024 count=256 2>/dev/null | tr '\\0' 'A'; \
         dd if=/dev/zero bs=1024 count=256 2>/dev/null | tr '\\0' 'B' >&2; \
         touch '{}'; sleep 60",
        done_marker.display()
    );
    let spawned = holder
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-noisy-stdio".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), script],
                env: Vec::new(),
                working_dir: vm_dir.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: true,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
        })
        .expect("spawn noisy vm");

    let creds = ScopedVmCredentials::materialize(
        &vm_dir,
        "daemon-secret-noisy",
        "egress-secret-noisy",
        200_010,
        200_010,
    )
    .expect("materialize creds");
    let store = ControlManifestStore::new(&state_root).expect("manifest store");
    store
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: "vm-noisy-stdio".to_owned(),
            environment_id: "env-noisy".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-noisy".to_owned(),
            pod_uid: "claim-noisy".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: None,
            holder_vm_token: Some(spawned.holder_vm_token),
            supervisor_pid: Some(spawned.supervisor_pid),
            supervisor_start_ticks: None,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: Some(spawned.supervisor_pid),
            ch_start_ticks: Some(spawned.supervisor_start_ticks),
            uid_slot: 10,
            uid: 200_010,
            gid: 200_010,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: state_root.join("cg/vm-noisy-stdio"),
            netns_path: None,
            ch_api_socket: Some(ch_sock),
            vsock_socket: Some(vm_dir.join("vsock.sock")),
            disk_path: None,
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            runtime_dir_name: None,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 256,
                disk_gib: 10,
            },
            baseline_cpu_quota_us: 100_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 1010,
            virtual_ip: Ipv4Addr::new(10, 240, 0, 20),
            credentials: creds.persisted_hashes(),
        })
        .expect("write noisy manifest");

    let udp_cfg = DirectUdpConfig {
        advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11)),
        bind_ip: Ipv4Addr::LOCALHOST,
        port_start: 45_200,
        port_end: 45_299,
    };
    let proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
        None,
        None,
        Arc::new(|vm_id, _tok| {
            Ok(Arc::new(MockTokenSource {
                env_id: format!("env-{vm_id}"),
                org_id: "org-1".to_owned(),
            }))
        }),
    ));
    let pool = DirectUdpPortPool::new(udp_cfg).expect("udp pool");
    let worker = build_manager(&state_root, Arc::clone(&holder), pool, proxy_cfg);

    let report = worker.adopt_from_holder().await.expect("adopt noisy vm");
    assert_eq!(report.adopted_vms, vec!["vm-noisy-stdio"]);

    tokio::time::timeout(Duration::from_secs(5), async {
        while !done_marker.exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("VM writing >64 KiB stdout+stderr must not deadlock once adopted");

    worker
        .destroy_vm("vm-noisy-stdio")
        .await
        .expect("destroy noisy vm");
}

#[tokio::test]
async fn adopt_reconciles_dead_manifests_orphan_holder_vms_and_drains_adopted_standbys() {
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");

    let running_holder = RunningHolder::start(tmp.path());
    let holder = Arc::new(
        HolderBridge::connect(running_holder.socket_path.clone()).expect("connect holder"),
    );

    // 1. Orphan workload VM in holder with NO control manifest.
    let orphan_spawn = holder
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-orphan-1".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: state_root.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
        })
        .expect("spawn orphan");

    // 2. Digest-matching standby in holder.
    let standby_spawn = holder
        .spawn_vm(SpawnVmRequest {
            vm_id: "standby-reconcile-1".to_owned(),
            role: VmRole::Standby,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: state_root.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
        })
        .expect("spawn standby");

    // 3. Dead (Stopped) manifest and stale (Running, missing in holder) manifest.
    let store = ControlManifestStore::new(&state_root).expect("manifest store");
    let dead_dir = state_root.join("vms").join("vm-dead-manifest");
    std::fs::create_dir_all(&dead_dir).expect("mkdir dead");
    let dead_creds =
        ScopedVmCredentials::materialize(&dead_dir, "d1", "e1", 200_020, 200_020).expect("creds");
    store
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: "vm-dead-manifest".to_owned(),
            environment_id: "env-dead".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-dead".to_owned(),
            pod_uid: "claim-dead".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Stopped,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: None,
            holder_vm_token: None,
            supervisor_pid: None,
            supervisor_start_ticks: None,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: None,
            ch_start_ticks: None,
            uid_slot: 20,
            uid: 200_020,
            gid: 200_020,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: state_root.join("cg/vm-dead-manifest"),
            netns_path: None,
            ch_api_socket: None,
            vsock_socket: None,
            disk_path: None,
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: None,
            runtime_dir_name: None,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 256,
                disk_gib: 10,
            },
            baseline_cpu_quota_us: 100_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 1020,
            virtual_ip: Ipv4Addr::new(10, 240, 0, 30),
            credentials: dead_creds.persisted_hashes(),
        })
        .expect("write dead manifest");

    let stale_dir = state_root.join("vms").join("vm-stale-missing");
    std::fs::create_dir_all(&stale_dir).expect("mkdir stale");
    let stale_creds =
        ScopedVmCredentials::materialize(&stale_dir, "d2", "e2", 200_021, 200_021).expect("creds");
    store
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: "vm-stale-missing".to_owned(),
            environment_id: "env-stale".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-stale".to_owned(),
            pod_uid: "claim-stale".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: None,
            holder_vm_token: Some("hvm-gone".to_owned()),
            supervisor_pid: Some(999_999),
            supervisor_start_ticks: None,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: Some(999_999),
            ch_start_ticks: Some(12345),
            uid_slot: 21,
            uid: 200_021,
            gid: 200_021,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: state_root.join("cg/vm-stale-missing"),
            netns_path: None,
            ch_api_socket: None,
            vsock_socket: None,
            disk_path: None,
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: None,
            runtime_dir_name: None,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 256,
                disk_gib: 10,
            },
            baseline_cpu_quota_us: 100_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 1021,
            virtual_ip: Ipv4Addr::new(10, 240, 0, 31),
            credentials: stale_creds.persisted_hashes(),
        })
        .expect("write stale manifest");

    let udp_cfg = DirectUdpConfig {
        advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)),
        bind_ip: Ipv4Addr::LOCALHOST,
        port_start: 45_300,
        port_end: 45_399,
    };
    let proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
        None,
        None,
        Arc::new(|vm_id, _tok| {
            Ok(Arc::new(MockTokenSource {
                env_id: format!("env-{vm_id}"),
                org_id: "org-1".to_owned(),
            }))
        }),
    ));
    let pool = DirectUdpPortPool::new(udp_cfg).expect("udp pool");
    let worker = build_manager(&state_root, Arc::clone(&holder), pool, proxy_cfg);

    let report = worker.adopt_from_holder().await.expect("adopt reconcile");
    assert_eq!(report.orphan_holder_vms, vec!["vm-orphan-1"]);
    assert_eq!(report.adopted_standbys, vec!["standby-reconcile-1"]);
    assert_eq!(report.skipped_manifests.len(), 2);

    // Dead and stale manifests must be cleaned up from disk.
    assert!(
        store.read("vm-dead-manifest").expect("read dead").is_none(),
        "dead manifest must be removed during adoption"
    );
    assert!(
        store
            .read("vm-stale-missing")
            .expect("read stale")
            .is_none(),
        "stale manifest absent from holder must be removed during adoption"
    );

    // Orphan holder VM must be torn down asynchronously.
    tokio::time::timeout(Duration::from_secs(5), async {
        while is_pid_alive(orphan_spawn.supervisor_pid) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("orphan holder VM must be torn down on adoption");

    // Consuming unclaimed adopted standbys drains the list and tears them down.
    let drained = worker.drain_unclaimed_adopted_standbys().await;
    assert_eq!(drained, 1);
    assert!(worker.adopted_standbys().is_empty());
    tokio::time::timeout(Duration::from_secs(5), async {
        while is_pid_alive(standby_spawn.supervisor_pid) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("unclaimed adopted standby must be torn down when drained");
}

#[tokio::test]
async fn holder_vsock_api_socket_keeps_single_inode_without_double_bind() {
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    let vm_dir = state_root.join("vms").join("vm-single-bind");
    std::fs::create_dir_all(&vm_dir).expect("create vm dir");

    let running_holder = RunningHolder::start(tmp.path());
    let holder = Arc::new(
        HolderBridge::connect(running_holder.socket_path.clone()).expect("connect holder"),
    );
    let vsock_sock = vm_dir.join("vsock.sock");
    let api_sock = host_api_proxy_socket_path(&vsock_sock);
    let ch_sock = vm_dir.join("ch.sock");
    let _ch_server = spawn_mock_ch_api(ch_sock.clone(), "Running", 256 * 1024 * 1024);

    let spawned = holder
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-single-bind".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: vm_dir.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: Some(api_sock.clone()),
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
        })
        .expect("spawn vm-single-bind");
    let original_ino = std::fs::metadata(&api_sock)
        .expect("original api_sock metadata")
        .ino();

    let creds = ScopedVmCredentials::materialize_with_sandbox_api_token(
        &vm_dir,
        "daemon-sb",
        "egress-sb",
        Some("cwmv2.sandbox-api.vm-single-bind.secret"),
        200_030,
        200_030,
    )
    .expect("materialize creds");
    let store = ControlManifestStore::new(&state_root).expect("manifest store");
    store
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: "vm-single-bind".to_owned(),
            environment_id: "env-single-bind".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-sb".to_owned(),
            pod_uid: "claim-sb".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: None,
            holder_vm_token: Some(spawned.holder_vm_token),
            supervisor_pid: Some(spawned.supervisor_pid),
            supervisor_start_ticks: None,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: Some(spawned.supervisor_pid),
            ch_start_ticks: Some(spawned.supervisor_start_ticks),
            uid_slot: 30,
            uid: 200_030,
            gid: 200_030,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: state_root.join("cg/vm-single-bind"),
            netns_path: None,
            ch_api_socket: Some(ch_sock),
            vsock_socket: Some(vsock_sock),
            disk_path: None,
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            runtime_dir_name: None,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 256,
                disk_gib: 10,
            },
            baseline_cpu_quota_us: 100_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 1030,
            virtual_ip: Ipv4Addr::new(10, 240, 0, 40),
            credentials: creds.persisted_hashes(),
        })
        .expect("write manifest");

    let udp_cfg = DirectUdpConfig {
        advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 13)),
        bind_ip: Ipv4Addr::LOCALHOST,
        port_start: 45_400,
        port_end: 45_499,
    };
    let proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
        None,
        None,
        Arc::new(|vm_id, _tok| {
            Ok(Arc::new(MockTokenSource {
                env_id: format!("env-{vm_id}"),
                org_id: "org-1".to_owned(),
            }))
        }),
    ));
    let pool = DirectUdpPortPool::new(udp_cfg).expect("udp pool");
    let worker = build_manager(&state_root, Arc::clone(&holder), pool, proxy_cfg);

    let report = worker.adopt_from_holder().await.expect("adopt");
    assert_eq!(report.adopted_vms, vec!["vm-single-bind"]);
    assert_eq!(
        std::fs::metadata(&api_sock)
            .expect("api_sock after adopt")
            .ino(),
        original_ino,
        "vsock.sock_7785 inode must remain identical after adoption (no unlink/rebind)"
    );

    worker
        .destroy_vm("vm-single-bind")
        .await
        .expect("destroy vm-single-bind");
}

#[cfg(feature = "hosted-guest")]
#[tokio::test]
async fn hosted_guest_vmm_backend_wires_holder_bridge_for_adopt_and_teardown() {
    use codewire_metal_worker::hosted_guest::{
        CW_METAL_GUEST_RUNTIME_ROOT_ENV, CW_METAL_IMAGE_DISK_BUILD_ID_ENV,
        CW_METAL_IMAGE_DISK_ID_ENV, CW_METAL_PLATFORM_PEERS_ENV, CW_METAL_WORKSPACE_IMAGE_ENV,
        HostedGuestVmmBackend,
    };
    use codewire_metal_worker::vmm::VmmBackend as _;

    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    let runtime_root = tmp.path().join("runtime");
    let vm_dir = state_root.join("vms").join("vm-hosted-holder-1");
    std::fs::create_dir_all(&runtime_root).expect("mkdir runtime");
    std::fs::create_dir_all(&vm_dir).expect("mkdir vm_dir");

    // SAFETY: No other test in this integration test binary reads or mutates
    // `CW_METAL_GUEST_RUNTIME_ROOT` or hosted-guest env vars.
    unsafe {
        std::env::set_var(CW_METAL_GUEST_RUNTIME_ROOT_ENV, &runtime_root);
        std::env::set_var(CW_METAL_WORKSPACE_IMAGE_ENV, "ghcr.io/codewire/test:latest");
        std::env::set_var(CW_METAL_IMAGE_DISK_ID_ENV, "img-disk-test");
        std::env::set_var(CW_METAL_IMAGE_DISK_BUILD_ID_ENV, "img-build-test");
        std::env::set_var(CW_METAL_PLATFORM_PEERS_ENV, "127.0.0.1:8087");
    }

    let running_holder = RunningHolder::start(tmp.path());
    let holder = Arc::new(
        HolderBridge::connect(running_holder.socket_path.clone()).expect("connect holder"),
    );

    let hosted = Arc::new(
        HostedGuestVmmBackend::from_env(state_root.clone())
            .expect("from_env")
            .expect("hosted backend enabled")
            .with_holder(Arc::clone(&holder)),
    );
    assert!(hosted.holder().is_some());

    let ch_sock = vm_dir.join("ch.sock");
    let vsock_sock = vm_dir.join("vsock.sock");
    let _ch_server = spawn_mock_ch_api(ch_sock.clone(), "Running", 512 * 1024 * 1024);

    let spawned = holder
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-hosted-holder-1".to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: vm_dir.clone(),
                uid: None,
                gid: None,
            },
            launcher: Some(ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: vm_dir.clone(),
                uid: None,
                gid: None,
            }),
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: true,
            pipe_stdin: true,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: Some("img-build-test".to_owned()),
        })
        .expect("spawn hosted-holder vm");

    let creds = ScopedVmCredentials::materialize(
        &vm_dir,
        "daemon-hosted-1",
        "egress-hosted-1",
        200_040,
        200_040,
    )
    .expect("materialize creds");
    let store = ControlManifestStore::new(&state_root).expect("manifest store");
    store
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: "vm-hosted-holder-1".to_owned(),
            environment_id: "env-hosted-1".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-hosted-1".to_owned(),
            pod_uid: "claim-hosted-1".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: None,
            holder_vm_token: Some(spawned.holder_vm_token.clone()),
            supervisor_pid: Some(spawned.supervisor_pid),
            supervisor_start_ticks: None,
            launcher_pid: spawned.launcher_pid,
            launcher_start_ticks: None,
            ch_pid: Some(spawned.supervisor_pid),
            ch_start_ticks: Some(spawned.supervisor_start_ticks),
            uid_slot: 40,
            uid: 200_040,
            gid: 200_040,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: state_root.join("cg/vm-hosted-holder-1"),
            netns_path: None,
            ch_api_socket: Some(ch_sock),
            vsock_socket: Some(vsock_sock.clone()),
            disk_path: None,
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            runtime_dir_name: None,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 512,
                disk_gib: 10,
            },
            baseline_cpu_quota_us: 200_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 1040,
            virtual_ip: Ipv4Addr::new(10, 240, 0, 50),
            credentials: creds.persisted_hashes(),
        })
        .expect("write manifest");

    let config = WorkerConfig {
        node_name: "metal-hosted-adopt-test".to_owned(),
        state_root: state_root.clone(),
        kernel_path: state_root.join("vmlinux"),
        snapshot_root: state_root.join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 16_384,
        max_vms: 64,
        uid_base: 200_000,
    };
    let manager = MetalVmManager::new(
        config,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&hosted) as Arc<dyn codewire_metal_worker::vmm::VmmBackend>,
    )
    .expect("init manager")
    .with_holder(Arc::clone(&holder))
    .with_runtime_artifact_sha256(CURRENT_RUNTIME_SHA.to_owned());

    let report = manager
        .adopt_from_holder()
        .await
        .expect("adopt into HostedGuestVmmBackend");
    assert_eq!(report.adopted_vms, vec!["vm-hosted-holder-1"]);

    // HostedGuestVmmBackend must resolve adopted VM's holder metadata, PIDs, and vsock socket.
    let meta = hosted
        .holder_vm_metadata("vm-hosted-holder-1")
        .expect("holder_vm_metadata for adopted hosted VM");
    assert_eq!(meta.holder_vm_token, spawned.holder_vm_token);
    assert_eq!(meta.supervisor_pid, spawned.supervisor_pid);
    assert_eq!(meta.launcher_pid, spawned.launcher_pid);
    assert_eq!(
        hosted.supervisor_pid("vm-hosted-holder-1"),
        Some(spawned.supervisor_pid)
    );
    assert_eq!(
        hosted
            .vsock_socket("vm-hosted-holder-1")
            .map(|(_, s, u)| (s, u)),
        Some((vsock_sock, 200_040))
    );

    // Destroying the adopted VM via MetalVmManager tears down both supervisor
    // and launcher inside cw-metal-holder.
    manager
        .destroy_vm("vm-hosted-holder-1")
        .await
        .expect("destroy adopted hosted VM");
    assert!(!is_pid_alive(spawned.supervisor_pid));
    if let Some(lpid) = spawned.launcher_pid {
        assert!(!is_pid_alive(lpid));
    }
    assert!(
        holder
            .adopt_inventory()
            .expect("inventory after destroy")
            .vms
            .is_empty()
    );
}

#[tokio::test]
async fn create_vm_degrades_to_relay_when_direct_udp_pool_exhausted() {
    use codewire_metal_worker::direct_udp::DIRECT_UDP_RELAY_FALLBACK_METRIC;
    use codewire_metal_worker::types::CreateVmRequest;
    use codewire_metal_worker::vmm::InProcessVmmBackend;

    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    let probe = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("probe free port");
    let single_port = probe
        .local_addr()
        .expect("local addr")
        .port()
        .clamp(1024, u16::MAX - 1);
    drop(probe);

    let pool = DirectUdpPortPool::new(DirectUdpConfig {
        advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42)),
        bind_ip: Ipv4Addr::LOCALHOST,
        port_start: single_port,
        port_end: single_port,
    })
    .expect("single-port direct-UDP pool");

    let config = WorkerConfig {
        node_name: "metal-udp-fallback-test".to_owned(),
        state_root: state_root.clone(),
        kernel_path: state_root.join("vmlinux"),
        snapshot_root: state_root.join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 16_384,
        max_vms: 16,
        uid_base: 200_000,
    };
    let manager = MetalVmManager::new(
        config,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::default()),
    )
    .expect("init manager")
    .with_direct_udp_pool(Arc::clone(&pool));

    let make_req = |idx: u8| CreateVmRequest {
        vm_id: format!("vm-udp-{idx}"),
        environment_id: format!("env-udp-{idx}"),
        organization_id: "org-1".to_owned(),
        claim_uid: format!("claim-udp-{idx}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 512,
            disk_gib: 10,
        },
        launch_mode: LaunchMode::ColdBoot,
        image_digest: None,
        image_ref: None,
        daemon_token: format!("daemon-token-{idx}"),
        egress_token: format!("egress-token-{idx}"),
        sandbox_api_token: None,
        tenant_vni: Some(2000 + u32::from(idx)),
        virtual_ip: Some(Ipv4Addr::new(10, 240, 1, idx)),
        migration_epoch: None,
        dedicated_cpu: false,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
        inline_binding: None,
    };

    // VM #1 takes the only direct-UDP port in the pool.
    let vm1 = manager.create_vm(make_req(1)).await.expect("create vm1");
    assert_eq!(
        vm1.direct_udp_endpoint.as_deref(),
        Some(format!("198.51.100.42:{single_port}")).as_deref()
    );
    assert_eq!(pool.active_leases(), 1);
    assert_eq!(pool.relay_fallback_total(), 0);

    // VM #2 must NOT fail with CapacityExhausted; it degrades gracefully to
    // DERP/UDP-relay (direct_udp_endpoint = None) and increments the metric.
    let vm2 = manager
        .create_vm(make_req(2))
        .await
        .expect("create vm2 must degrade gracefully to relay");
    assert!(
        vm2.direct_udp_endpoint.is_none(),
        "degraded VM must have no direct_udp_endpoint"
    );
    assert_eq!(pool.active_leases(), 1);
    assert_eq!(pool.relay_fallback_total(), 1);

    let metrics = manager.render_metrics().expect("render metrics");
    assert!(
        metrics.contains(&format!("{DIRECT_UDP_RELAY_FALLBACK_METRIC} 1")),
        "expected relay fallback metric in Prometheus output, got:\n{metrics}"
    );
}

#[tokio::test]
async fn parallel_adoption_completes_healthy_vms_quickly_despite_wedged_vm() {
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");

    let running_holder = RunningHolder::start(tmp.path());
    let holder = Arc::new(
        HolderBridge::connect(running_holder.socket_path.clone()).expect("connect holder"),
    );
    let store = ControlManifestStore::new(&state_root).expect("manifest store");

    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut mock_servers = Vec::new();
    let healthy_count: u32 = 6;
    let mut expected_adopted = Vec::new();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));

    // Spawn 6 healthy VMs whose mock ch.sock takes 120ms each to reply, plus 1
    // wedged VM whose mock ch.sock accepts connections and never replies.
    for idx in 0..healthy_count {
        let vm_id = format!("vm-par-{idx:02}");
        expected_adopted.push(vm_id.clone());
        let vm_dir = state_root.join("vms").join(&vm_id);
        std::fs::create_dir_all(&vm_dir).expect("mkdir vm_dir");
        let ch_sock = vm_dir.join("ch.sock");
        let _ = std::fs::remove_file(&ch_sock);
        let listener = UnixListener::bind(&ch_sock).expect("bind healthy ch.sock");
        let in_flight_srv = Arc::clone(&in_flight);
        let max_in_flight_srv = Arc::clone(&max_in_flight);
        mock_servers.push(tokio::spawn(async move {
            let body = r#"{"state":"Running","memory_actual_size":268435456}"#;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let in_flight_conn = Arc::clone(&in_flight_srv);
                let max_in_flight_conn = Arc::clone(&max_in_flight_srv);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    let current = in_flight_conn.fetch_add(1, Ordering::AcqRel) + 1;
                    max_in_flight_conn.fetch_max(current, Ordering::AcqRel);
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    in_flight_conn.fetch_sub(1, Ordering::AcqRel);
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        }));

        let spawned = holder
            .spawn_vm(SpawnVmRequest {
                vm_id: vm_id.clone(),
                role: VmRole::Workload,
                supervisor: ProcessSpec {
                    program: PathBuf::from("/bin/sleep"),
                    args: vec!["60".to_owned()],
                    env: Vec::new(),
                    working_dir: vm_dir.clone(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: None,
                direct_udp_port: None,
                vsock_api_socket_path: None,
                capture_stdio: false,
                pipe_stdin: false,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
                image_disk_build_id: None,
            })
            .expect("spawn healthy vm");

        let uid = 200_000 + idx;
        let creds = ScopedVmCredentials::materialize(&vm_dir, "d", "e", uid, uid)
            .expect("materialize creds");
        store
            .write_atomic(&VmControlManifest {
                schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
                vm_id,
                environment_id: format!("env-par-{idx}"),
                organization_id: "org-1".to_owned(),
                claim_uid: format!("claim-par-{idx}"),
                pod_uid: format!("claim-par-{idx}"),
                incarnation_uid: None,
                phase: VmPhase::Running,
                launch_mode: LaunchMode::ColdBoot,
                confidential: false,
                dedicated_cpu: false,
                nested_kvm: false,
                vmm_backend: Default::default(),
                migration_epoch: 1,
                created_at: OffsetDateTime::now_utc(),
                holder_vm_id: None,
                holder_vm_token: Some(spawned.holder_vm_token),
                supervisor_pid: Some(spawned.supervisor_pid),
                supervisor_start_ticks: None,
                launcher_pid: None,
                launcher_start_ticks: None,
                ch_pid: Some(spawned.supervisor_pid),
                ch_start_ticks: Some(spawned.supervisor_start_ticks),
                uid_slot: idx,
                uid,
                gid: uid,
                vmm_uid: None,
                vmm_gid: None,
                cgroup_path: state_root.join(format!("cg/vm-par-{idx:02}")),
                netns_path: None,
                ch_api_socket: Some(ch_sock),
                vsock_socket: Some(vm_dir.join("vsock.sock")),
                disk_path: None,
                dm_thin_lv: None,
                attached_volumes: Vec::new(),
                runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
                runtime_dir_name: None,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 256,
                    disk_gib: 10,
                },
                baseline_cpu_quota_us: 100_000,
                throttled_cpu_percent: None,
                quarantined: false,
                balloon_target_mib: 0,
                direct_udp_port: None,
                tenant_vni: 1100 + idx,
                virtual_ip: Ipv4Addr::new(10, 240, 2, u8::try_from(idx + 1).unwrap()),
                credentials: creds.persisted_hashes(),
            })
            .expect("write healthy manifest");
    }

    // Spawn 1 wedged VM whose ch.sock accepts and stalls indefinitely.
    let wedged_id = "vm-par-wedged".to_owned();
    let wedged_dir = state_root.join("vms").join(&wedged_id);
    std::fs::create_dir_all(&wedged_dir).expect("mkdir wedged_dir");
    let wedged_sock = wedged_dir.join("ch.sock");
    let wedged_listener = UnixListener::bind(&wedged_sock).expect("bind wedged ch.sock");
    mock_servers.push(tokio::spawn(async move {
        let mut held_streams = Vec::new();
        while let Ok((stream, _)) = wedged_listener.accept().await {
            held_streams.push(stream);
        }
    }));
    let wedged_spawn = holder
        .spawn_vm(SpawnVmRequest {
            vm_id: wedged_id.clone(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: wedged_dir.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
        })
        .expect("spawn wedged vm");
    let wedged_creds = ScopedVmCredentials::materialize(&wedged_dir, "d", "e", 200_020, 200_020)
        .expect("materialize wedged creds");
    store
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: wedged_id.clone(),
            environment_id: "env-wedged".to_owned(),
            organization_id: "org-1".to_owned(),
            claim_uid: "claim-wedged".to_owned(),
            pod_uid: "claim-wedged".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: None,
            holder_vm_token: Some(wedged_spawn.holder_vm_token),
            supervisor_pid: Some(wedged_spawn.supervisor_pid),
            supervisor_start_ticks: None,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: Some(wedged_spawn.supervisor_pid),
            ch_start_ticks: Some(wedged_spawn.supervisor_start_ticks),
            uid_slot: 20,
            uid: 200_020,
            gid: 200_020,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: state_root.join("cg/vm-par-wedged"),
            netns_path: None,
            ch_api_socket: Some(wedged_sock),
            vsock_socket: Some(wedged_dir.join("vsock.sock")),
            disk_path: None,
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            runtime_dir_name: None,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 256,
                disk_gib: 10,
            },
            baseline_cpu_quota_us: 100_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 1120,
            virtual_ip: Ipv4Addr::new(10, 240, 2, 20),
            credentials: wedged_creds.persisted_hashes(),
        })
        .expect("write wedged manifest");

    let udp_cfg = DirectUdpConfig {
        advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 12)),
        bind_ip: Ipv4Addr::LOCALHOST,
        port_start: 45_300,
        port_end: 45_399,
    };
    let proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
        None,
        None,
        Arc::new(|vm_id, _tok| {
            Ok(Arc::new(MockTokenSource {
                env_id: format!("env-{vm_id}"),
                org_id: "org-1".to_owned(),
            }))
        }),
    ));
    let pool = DirectUdpPortPool::new(udp_cfg).expect("udp pool");
    let worker = build_manager(&state_root, Arc::clone(&holder), pool, proxy_cfg);

    let per_vm_timeout = Duration::from_secs(1);
    let started = std::time::Instant::now();
    let report = worker
        .adopt_from_holder_with_timeout(per_vm_timeout)
        .await
        .expect("parallel adopt_from_holder_with_timeout");
    let elapsed = started.elapsed();

    assert_eq!(report.adopted_vms, expected_adopted);
    assert_eq!(report.skipped_manifests.len(), 1);
    assert_eq!(report.skipped_manifests[0].0, wedged_id);
    // Directly prove concurrent fan-out independent of wall-clock jitter on
    // contended CI shards, and also bound total wall time well below serial
    // N * per_vm_timeout (7s) with generous CPU-contention headroom.
    let observed_max_in_flight = max_in_flight.load(Ordering::Acquire);
    assert!(
        observed_max_in_flight >= 2,
        "expected parallel adoption to probe healthy VMs concurrently, max_in_flight={observed_max_in_flight}"
    );
    let serial_timeout_budget = per_vm_timeout * healthy_count;
    assert!(
        elapsed < serial_timeout_budget,
        "parallel adoption with {per_vm_timeout:?} per-VM timeout should complete well below serial {serial_timeout_budget:?}, took {elapsed:?}"
    );

    for vm_id in &expected_adopted {
        worker.destroy_vm(vm_id).await.expect("destroy adopted vm");
    }
    for handle in mock_servers {
        handle.abort();
    }
}

#[tokio::test]
async fn holder_adoption_succeeds_across_separate_pid_namespaces_and_fails_closed() {
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixListener as StdUnixListener;

    use codewire_metal_holder::protocol::{
        AdoptInventoryResponse, AdoptedVmEntry, ErrorCode, HealthResponse, HolderRequest,
        HolderResponse, PROTOCOL_VERSION, ReattachFdsResponse, TeardownVmResponse,
    };
    use codewire_metal_holder::wire::linux::{recv_frame_with_fds, send_frame_with_fds};

    // Synthetic PIDs belonging to cw-metal-vmm-holder's separate Pod PID
    // namespace; neither PID exists in cw-metal-worker's /proc.
    let remote_live_pid = u32::MAX - 100;
    let remote_mismatch_pid = u32::MAX - 101;
    assert!(
        !Path::new(&format!("/proc/{remote_live_pid}")).exists(),
        "remote_live_pid must not exist in worker /proc"
    );
    assert!(
        !Path::new(&format!("/proc/{remote_mismatch_pid}")).exists(),
        "remote_mismatch_pid must not exist in worker /proc"
    );

    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    let socket_path = tmp.path().join("mock-holder-pidns.sock");

    let live_vm_dir = state_root.join("vms").join("vm-remote-pidns");
    let live_ch_sock = live_vm_dir.join("ch.sock");
    let _live_ch_task = spawn_mock_ch_api(live_ch_sock.clone(), "Running", 512 * 1024 * 1024);

    let mismatch_vm_dir = state_root.join("vms").join("vm-remote-ticks-mismatch");
    let mismatch_ch_sock = mismatch_vm_dir.join("ch.sock");
    let _mismatch_ch_task =
        spawn_mock_ch_api(mismatch_ch_sock.clone(), "Running", 512 * 1024 * 1024);

    let dead_vm_dir = state_root.join("vms").join("vm-remote-dead");
    std::fs::create_dir_all(&dead_vm_dir).expect("mkdir dead vm dir");

    let inventory = AdoptInventoryResponse {
        vms: vec![
            AdoptedVmEntry {
                vm_id: "vm-remote-pidns".to_owned(),
                holder_vm_token: "hvm-remote-1".to_owned(),
                role: VmRole::Workload,
                supervisor_pid: remote_live_pid,
                supervisor_start_ticks: 987_654,
                launcher_pid: None,
                launcher_start_ticks: None,
                ch_pid: Some(remote_live_pid),
                ch_start_ticks: Some(987_654),
                uid: None,
                cgroup_path: Some(state_root.join("cg/vm-remote-pidns")),
                direct_udp_port: None,
                has_vsock_api_fd: false,
                has_log_fds: false,
                runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
                image_disk_build_id: None,
                tearing_down: false,
            },
            AdoptedVmEntry {
                vm_id: "vm-remote-ticks-mismatch".to_owned(),
                holder_vm_token: "hvm-remote-2".to_owned(),
                role: VmRole::Workload,
                supervisor_pid: remote_mismatch_pid,
                supervisor_start_ticks: 111_111,
                launcher_pid: None,
                launcher_start_ticks: None,
                ch_pid: Some(remote_mismatch_pid),
                ch_start_ticks: Some(111_111),
                uid: None,
                cgroup_path: Some(state_root.join("cg/vm-remote-ticks-mismatch")),
                direct_udp_port: None,
                has_vsock_api_fd: false,
                has_log_fds: false,
                runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
                image_disk_build_id: None,
                tearing_down: false,
            },
        ],
    };

    let listener = StdUnixListener::bind(&socket_path).expect("bind mock holder socket");
    let server_inventory = inventory.clone();
    let _mock_holder_thread = thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let inv = server_inventory.clone();
            thread::spawn(move || {
                while let Ok(Some((payload, _fds))) = recv_frame_with_fds(stream.as_fd()) {
                    let req: HolderRequest =
                        serde_json::from_slice(&payload).expect("decode HolderRequest");
                    let resp = match req {
                        HolderRequest::Ping => HolderResponse::Pong(HealthResponse {
                            protocol_version: PROTOCOL_VERSION,
                            min_protocol_version: Some(1),
                            max_protocol_version: Some(PROTOCOL_VERSION),
                            binary_sha256: None,
                            capabilities: codewire_metal_holder::protocol::advertised_capabilities(
                            ),
                            holder_pid: 1,
                            uptime_secs: 10,
                            live_vms: inv.vms.len(),
                            ready: true,
                        }),
                        HolderRequest::AdoptInventory => {
                            HolderResponse::AdoptInventory(inv.clone())
                        }
                        HolderRequest::ReattachFds(r) => {
                            HolderResponse::ReattachFds(ReattachFdsResponse {
                                vm_id: r.vm_id,
                                holder_vm_token: "hvm-remote-1".to_owned(),
                                fds: Vec::new(),
                            })
                        }
                        HolderRequest::TeardownVm(r) => {
                            HolderResponse::TeardownVm(TeardownVmResponse {
                                vm_id: r.vm_id,
                                exited_cleanly: true,
                                cgroup_killed: true,
                            })
                        }
                        _ => HolderResponse::Error {
                            code: ErrorCode::InvalidRequest,
                            message: "unexpected request in mock holder".to_owned(),
                        },
                    };
                    let bytes = serde_json::to_vec(&resp).expect("encode HolderResponse");
                    if send_frame_with_fds(stream.as_fd(), &bytes, &[]).is_err() {
                        break;
                    }
                }
            });
        }
    });

    let store = ControlManifestStore::new(&state_root).expect("manifest store");
    let write_manifest = |vm_id: &str,
                          token: &str,
                          pid: u32,
                          ticks: u64,
                          uid_slot: u32,
                          vm_dir: &Path,
                          ch_sock: Option<PathBuf>| {
        let uid = 200_000 + uid_slot;
        let creds = ScopedVmCredentials::materialize(vm_dir, "d", "e", uid, uid).expect("creds");
        store
            .write_atomic(&VmControlManifest {
                schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
                vm_id: vm_id.to_owned(),
                environment_id: format!("env-{vm_id}"),
                organization_id: "org-1".to_owned(),
                claim_uid: format!("claim-{vm_id}"),
                pod_uid: format!("claim-{vm_id}"),
                incarnation_uid: None,
                phase: VmPhase::Running,
                launch_mode: LaunchMode::ColdBoot,
                confidential: false,
                dedicated_cpu: false,
                nested_kvm: false,
                vmm_backend: Default::default(),
                migration_epoch: 1,
                created_at: OffsetDateTime::now_utc(),
                holder_vm_id: None,
                holder_vm_token: Some(token.to_owned()),
                supervisor_pid: Some(pid),
                supervisor_start_ticks: None,
                launcher_pid: None,
                launcher_start_ticks: None,
                ch_pid: Some(pid),
                ch_start_ticks: Some(ticks),
                uid_slot,
                uid,
                gid: uid,
                vmm_uid: None,
                vmm_gid: None,
                cgroup_path: state_root.join("cg").join(vm_id),
                netns_path: None,
                ch_api_socket: ch_sock,
                vsock_socket: Some(vm_dir.join("vsock.sock")),
                disk_path: Some(vm_dir.join("workspace.raw")),
                dm_thin_lv: None,
                attached_volumes: Vec::new(),
                runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
                runtime_dir_name: None,
                resources: VmResources {
                    vcpus: 2,
                    memory_mib: 512,
                    disk_gib: 10,
                },
                baseline_cpu_quota_us: 200_000,
                throttled_cpu_percent: None,
                quarantined: false,
                balloon_target_mib: 0,
                direct_udp_port: None,
                tenant_vni: 1050 + uid_slot,
                virtual_ip: Ipv4Addr::new(10, 240, 0, 60 + uid_slot as u8),
                credentials: creds.persisted_hashes(),
            })
            .expect("write manifest");
    };

    write_manifest(
        "vm-remote-pidns",
        "hvm-remote-1",
        remote_live_pid,
        987_654,
        50,
        &live_vm_dir,
        Some(live_ch_sock),
    );
    write_manifest(
        "vm-remote-ticks-mismatch",
        "hvm-remote-2",
        remote_mismatch_pid,
        987_654,
        51,
        &mismatch_vm_dir,
        Some(mismatch_ch_sock),
    );
    write_manifest(
        "vm-remote-dead",
        "hvm-remote-3",
        u32::MAX - 102,
        555_555,
        52,
        &dead_vm_dir,
        None,
    );

    let holder = Arc::new(HolderBridge::connect(socket_path).expect("connect mock holder"));
    let udp_cfg = DirectUdpConfig {
        advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 15)),
        bind_ip: Ipv4Addr::LOCALHOST,
        port_start: 45_500,
        port_end: 45_599,
    };
    let proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
        None,
        None,
        Arc::new(|vm_id, _tok| {
            Ok(Arc::new(MockTokenSource {
                env_id: format!("env-{vm_id}"),
                org_id: "org-1".to_owned(),
            }))
        }),
    ));
    let pool = DirectUdpPortPool::new(udp_cfg).expect("udp pool");
    let worker = build_manager(&state_root, holder, pool, proxy_cfg);

    let report = worker
        .adopt_from_holder()
        .await
        .expect("adopt_from_holder across separate PID namespaces");

    // 1. Live VM in holder's separate PID namespace must be adopted even though
    //    its PID does not exist in cw-metal-worker's /proc.
    assert_eq!(report.adopted_vms, vec!["vm-remote-pidns"]);
    assert_eq!(worker.capacity().active_vms, 1);

    // 2. Starttime mismatch and holder-reported dead VM must both fail closed.
    let mismatch_skip = report
        .skipped_manifests
        .iter()
        .find(|(id, _)| id == "vm-remote-ticks-mismatch")
        .expect("ticks-mismatch manifest must be skipped");
    assert!(
        mismatch_skip.1.contains("ch_start_ticks mismatch"),
        "unexpected mismatch skip reason: {}",
        mismatch_skip.1
    );

    let dead_skip = report
        .skipped_manifests
        .iter()
        .find(|(id, _)| id == "vm-remote-dead")
        .expect("dead VM absent from holder inventory must be skipped");
    assert!(
        dead_skip.1.contains("not present in holder inventory"),
        "unexpected dead skip reason: {}",
        dead_skip.1
    );

    assert!(
        store
            .read("vm-remote-ticks-mismatch")
            .expect("read mismatch")
            .is_none(),
        "rejected mismatch manifest must be removed"
    );
    assert!(
        store.read("vm-remote-dead").expect("read dead").is_none(),
        "dead manifest must be removed"
    );
}

#[tokio::test]
async fn hosted_guest_adoption_preserves_ch_start_ticks_vsock_path_and_api_proxy() {
    use codewire_metal_holder::protocol::BindVsockApiRequest;

    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");

    let running_holder = RunningHolder::start(tmp.path());
    let holder = Arc::new(
        HolderBridge::connect(running_holder.socket_path.clone()).expect("connect holder"),
    );

    // Spawn a hosted-guest-shaped VM in cw-metal-holder: supervisor + launcher,
    // where launcher forks a child process (simulating Cloud Hypervisor) so
    // `ch_pid != supervisor_pid` and `ch_start_ticks != supervisor_start_ticks`.
    let vm_id = "vm-hosted-adopt-1";
    let vm_dir = state_root.join("vms").join(vm_id);
    std::fs::create_dir_all(&vm_dir).expect("create vm dir");
    let ch_sock = vm_dir.join("ch.sock");
    let _ch_server = spawn_mock_ch_api(ch_sock.clone(), "Running", 512 * 1024 * 1024);

    // Real hosted-guest vsock.sock lives under `<holder_socket_dir>/s/cw-<uid>/<inc>/vsock/vsock.sock`,
    // NOT under `<vm_state_dir>/vsock.sock`.
    let uid = 200_007_u32;
    let hosted_vsock_dir = tmp
        .path()
        .join("s")
        .join(format!("cw-{uid}"))
        .join("abcdef0123456789/vms/v1/vsock");
    std::fs::create_dir_all(&hosted_vsock_dir).expect("create hosted vsock dir");
    let hosted_vsock_sock = hosted_vsock_dir.join("vsock.sock");
    let hosted_api_proxy_sock = host_api_proxy_socket_path(&hosted_vsock_sock);

    let spawn_resp = holder
        .spawn_vm(SpawnVmRequest {
            vm_id: vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: vm_dir.clone(),
                uid: None,
                gid: None,
            },
            launcher: Some(ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                // Use absolute `/bin/sleep` (holder clears env/PATH) and `& wait`
                // so every POSIX shell forks a real child instead of tail-execing.
                args: vec!["-c".to_owned(), "/bin/sleep 60 & wait".to_owned()],
                env: Vec::new(),
                working_dir: vm_dir.clone(),
                uid: None,
                gid: None,
            }),
            cgroup_limits: None,
            direct_udp_port: None,
            // Matches hosted_guest.rs: vsock_api_socket_path is None at SpawnVm time
            // and bound post-boot via BindVsockApi once vsock.sock exists.
            vsock_api_socket_path: None,
            capture_stdio: true,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
        })
        .expect("spawn hosted-guest VM in holder");

    // Wait for launcher `/bin/sh -c "/bin/sleep 60 & wait"` to fork its child
    // so holder reports ch_pid/ch_start_ticks.
    let mut status = None;
    let mut last_status = None;
    for _ in 0..250 {
        let s = holder.vm_status(vm_id).expect("vm_status");
        if s.ch_pid.is_some() && s.ch_start_ticks.is_some() {
            status = Some(s);
            break;
        }
        last_status = Some(s);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let status = status.unwrap_or_else(|| {
        panic!("launcher child (CH) must be visible in holder VmStatus (last={last_status:?})")
    });
    let ch_pid = status.ch_pid.expect("ch_pid");
    let ch_start_ticks = status.ch_start_ticks.expect("ch_start_ticks");
    assert_ne!(ch_pid, spawn_resp.supervisor_pid);

    // Bind holder-owned `<vsock.sock>_7785` post-boot via BindVsockApi.
    let bind_resp = holder
        .bind_vsock_api(BindVsockApiRequest {
            vm_id: vm_id.to_owned(),
            vsock_api_socket_path: hosted_api_proxy_sock.clone(),
            uid: None,
            gid: None,
        })
        .expect("bind_vsock_api");
    assert!(bind_resp.bound);

    let creds = ScopedVmCredentials::materialize_with_sandbox_api_token(
        &vm_dir,
        "d-tok",
        "e-tok",
        Some("host-api-tok-hosted"),
        uid,
        uid,
    )
    .expect("materialize creds");

    let store = ControlManifestStore::new(&state_root).expect("manifest store");
    store
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: vm_id.to_owned(),
            environment_id: "env-hosted-1".to_owned(),
            organization_id: "org-hosted-1".to_owned(),
            claim_uid: "claim-hosted-1".to_owned(),
            pod_uid: "pod-hosted-1".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: Default::default(),
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: None,
            holder_vm_token: Some(spawn_resp.holder_vm_token.clone()),
            supervisor_pid: Some(spawn_resp.supervisor_pid),
            supervisor_start_ticks: Some(spawn_resp.supervisor_start_ticks),
            launcher_pid: spawn_resp.launcher_pid,
            launcher_start_ticks: spawn_resp.launcher_start_ticks,
            ch_pid: Some(ch_pid),
            ch_start_ticks: Some(ch_start_ticks),
            uid_slot: 7,
            uid,
            gid: uid,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: state_root.join("cg").join(vm_id),
            netns_path: None,
            ch_api_socket: Some(ch_sock),
            vsock_socket: Some(hosted_vsock_sock.clone()),
            disk_path: Some(vm_dir.join("workspace.raw")),
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            runtime_dir_name: None,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 512,
                disk_gib: 10,
            },
            baseline_cpu_quota_us: 200_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 42,
            virtual_ip: Ipv4Addr::new(10, 200, 0, 7),
            credentials: creds.persisted_hashes(),
        })
        .expect("write hosted-guest manifest");

    // Simulate worker restart with a fresh HolderBridge and MetalVmManager.
    let holder_2 = Arc::new(
        HolderBridge::connect(running_holder.socket_path.clone()).expect("reconnect holder"),
    );
    let udp_cfg = DirectUdpConfig {
        advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 16)),
        bind_ip: Ipv4Addr::LOCALHOST,
        port_start: 45_600,
        port_end: 45_699,
    };
    let proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
        None,
        None,
        Arc::new(|vm_id, _tok| {
            Ok(Arc::new(MockTokenSource {
                env_id: format!("env-{vm_id}"),
                org_id: "org-hosted-1".to_owned(),
            }))
        }),
    ));
    let pool = DirectUdpPortPool::new(udp_cfg).expect("udp pool");
    let worker = build_manager(&state_root, Arc::clone(&holder_2), pool, proxy_cfg);

    let report = worker
        .adopt_from_holder()
        .await
        .expect("adopt hosted-guest VM");
    assert_eq!(report.adopted_vms, vec![vm_id]);
    assert!(report.skipped_manifests.is_empty());

    // Refreshed manifest must preserve ch_start_ticks, supervisor_start_ticks,
    // and the real hosted-guest vsock.sock path (NOT vm_state_dir/vsock.sock).
    let refreshed = store
        .read(vm_id)
        .expect("read refreshed manifest")
        .expect("refreshed manifest must exist");
    assert_eq!(refreshed.ch_pid, Some(ch_pid));
    assert_eq!(refreshed.ch_start_ticks, Some(ch_start_ticks));
    assert_eq!(
        refreshed.supervisor_start_ticks,
        Some(spawn_resp.supervisor_start_ticks)
    );
    assert_eq!(
        refreshed.vsock_socket.as_deref(),
        Some(hosted_vsock_sock.as_path()),
        "adoption must preserve real per-UID vsock.sock path, not vm_state_dir/vsock.sock"
    );

    // vsock:7785 api_proxy must be alive on the real hosted-guest socket path.
    let mut stream = UnixStream::connect(&hosted_api_proxy_sock)
        .await
        .expect("connect adopted hosted-guest vsock:7785 api_proxy");
    let req = format!(
        "GET {SANDBOX_API_SELF_PATH} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer host-api-tok-hosted\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write api_proxy request");
    let mut resp_buf = Vec::new();
    stream
        .read_to_end(&mut resp_buf)
        .await
        .expect("read api_proxy response");
    let resp_str = String::from_utf8_lossy(&resp_buf);
    assert!(
        resp_str.starts_with("HTTP/1.1 200"),
        "expected 200 OK from adopted hosted-guest api_proxy, got: {resp_str}"
    );

    holder_2
        .teardown_vm(vm_id, Some(0))
        .expect("cleanup hosted-guest vm");
}

#[tokio::test]
async fn split_pid_namespace_delegates_uid_quarantine_and_vmm_liveness_to_holder() {
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixListener as StdUnixListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    use codewire_metal_holder::protocol::{
        AdoptInventoryResponse, AdoptedVmEntry, ErrorCode, HealthResponse, HolderRequest,
        HolderResponse, PROTOCOL_VERSION, TeardownVmResponse, VmStatusResponse,
    };
    use codewire_metal_holder::wire::linux::{recv_frame_with_fds, send_frame_with_fds};
    use codewire_metal_worker::vmm::{VmmBackend as _, VmmHandle};

    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");
    let socket_path = tmp.path().join("mock-holder-split.sock");

    // PIDs that cannot exist in cw-metal-worker's /proc (separate PID namespace).
    let remote_vm_pid = u32::MAX - 200;
    let remote_orphan_pid = u32::MAX - 201;
    let orphan_uid = 200_042_u32;
    let vm_alive = Arc::new(AtomicBool::new(true));
    let vm_alive_srv = Arc::clone(&vm_alive);

    let inventory = AdoptInventoryResponse {
        vms: vec![AdoptedVmEntry {
            vm_id: "vm-orphan-remote-uid".to_owned(),
            holder_vm_token: "hvm-orphan-1".to_owned(),
            role: VmRole::Workload,
            supervisor_pid: remote_orphan_pid,
            supervisor_start_ticks: 777_777,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: None,
            ch_start_ticks: None,
            uid: Some(orphan_uid),
            cgroup_path: None,
            direct_udp_port: None,
            has_vsock_api_fd: false,
            has_log_fds: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
            tearing_down: false,
        }],
    };

    let listener = StdUnixListener::bind(&socket_path).expect("bind mock holder");
    let _srv = thread::spawn(move || {
        while let Ok((stream, _)) = listener.accept() {
            let inv = inventory.clone();
            let alive = Arc::clone(&vm_alive_srv);
            thread::spawn(move || {
                while let Ok(Some((payload, _fds))) = recv_frame_with_fds(stream.as_fd()) {
                    let req: HolderRequest =
                        serde_json::from_slice(&payload).expect("decode HolderRequest");
                    let resp = match req {
                        HolderRequest::Ping => HolderResponse::Pong(HealthResponse {
                            protocol_version: PROTOCOL_VERSION,
                            min_protocol_version: Some(1),
                            max_protocol_version: Some(PROTOCOL_VERSION),
                            binary_sha256: None,
                            capabilities: codewire_metal_holder::protocol::advertised_capabilities(
                            ),
                            holder_pid: 1,
                            uptime_secs: 5,
                            live_vms: inv.vms.len(),
                            ready: true,
                        }),
                        HolderRequest::AdoptInventory => {
                            HolderResponse::AdoptInventory(inv.clone())
                        }
                        HolderRequest::VmStatus(r) => {
                            let is_live =
                                r.vm_id == "vm-remote-live" && alive.load(Ordering::Acquire);
                            HolderResponse::VmStatus(VmStatusResponse {
                                vm_id: r.vm_id,
                                alive: is_live,
                                supervisor_alive: is_live,
                                launcher_alive: None,
                                ch_pid: None,
                                ch_start_ticks: None,
                                uid: Some(orphan_uid),
                            })
                        }
                        HolderRequest::TeardownVm(r) => {
                            HolderResponse::TeardownVm(TeardownVmResponse {
                                vm_id: r.vm_id,
                                exited_cleanly: true,
                                cgroup_killed: true,
                            })
                        }
                        _ => HolderResponse::Error {
                            code: ErrorCode::InvalidRequest,
                            message: "unexpected request".to_owned(),
                        },
                    };
                    let bytes = serde_json::to_vec(&resp).expect("encode HolderResponse");
                    if send_frame_with_fds(stream.as_fd(), &bytes, &[]).is_err() {
                        break;
                    }
                }
            });
        }
    });

    let holder = Arc::new(HolderBridge::connect(socket_path).expect("connect mock holder"));
    let vmm = HolderVmmBackend::new(Arc::clone(&holder), PathBuf::from("/bin/sleep"))
        .with_require_existing_artifacts(false);
    let remote_handle = VmmHandle {
        pid: remote_vm_pid,
        api_socket: state_root.join("vms/vm-remote-live/ch.sock"),
    };

    // HolderVmmBackend::is_vmm_exited must delegate to holder VmStatus instead
    // of reading /proc/<remote_vm_pid>/stat in worker's PID namespace.
    assert!(
        !vmm.is_vmm_exited("vm-remote-live", &remote_handle),
        "live VM in holder PID ns must NOT be reported exited even though PID is absent in worker /proc"
    );
    vm_alive.store(false, Ordering::Release);
    assert!(
        vmm.is_vmm_exited("vm-remote-live", &remote_handle),
        "exited VM reported by holder VmStatus must be reported exited"
    );

    // Adoption must quarantine orphan UID from AdoptedVmEntry.uid even though
    // remote_orphan_pid does not exist in worker's /proc.
    let udp_cfg = DirectUdpConfig {
        advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 17)),
        bind_ip: Ipv4Addr::LOCALHOST,
        port_start: 45_700,
        port_end: 45_799,
    };
    let proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
        None,
        None,
        Arc::new(|vm_id, _tok| {
            Ok(Arc::new(MockTokenSource {
                env_id: format!("env-{vm_id}"),
                org_id: "org-1".to_owned(),
            }))
        }),
    ));
    let pool = DirectUdpPortPool::new(udp_cfg).expect("udp pool");
    let worker = build_manager(&state_root, holder, pool, proxy_cfg);
    let report = worker.adopt_from_holder().await.expect("adopt");
    assert_eq!(report.orphan_holder_vms, vec!["vm-orphan-remote-uid"]);
}

#[tokio::test]
async fn stop_start_refreshes_holder_identity_for_worker_restart_adoption() {
    use std::sync::Mutex;

    use codewire_metal_worker::holder_client::HolderVmMetadata;
    use codewire_metal_worker::types::CreateVmRequest;
    use codewire_metal_worker::vmm::{
        AdoptedVmmRegistration, VmmBackend, VmmHandle, VmmLaunchSpec,
    };

    /// Minimal `VmmBackend` backed by a real `HolderBridge` that spawns
    /// `/bin/sleep 60` (without `setuid`, so non-root tests run cleanly under
    /// `noexec /tmp`) and exposes real `holder_vm_metadata` on every `launch`.
    struct TestHolderSleepVmm {
        holder: Arc<HolderBridge>,
        spawned: Mutex<std::collections::HashMap<String, HolderVmMetadata>>,
    }

    #[async_trait]
    impl VmmBackend for TestHolderSleepVmm {
        async fn launch(
            &self,
            spec: &VmmLaunchSpec,
        ) -> Result<VmmHandle, codewire_metal_worker::error::WorkerError> {
            let resp = self
                .holder
                .spawn_vm_async(SpawnVmRequest {
                    vm_id: spec.vm_id.clone(),
                    role: VmRole::Workload,
                    supervisor: ProcessSpec {
                        program: PathBuf::from("/bin/sleep"),
                        args: vec!["60".to_owned()],
                        env: Vec::new(),
                        working_dir: spec.vm_state_dir.clone(),
                        uid: None,
                        gid: None,
                    },
                    launcher: None,
                    cgroup_limits: None,
                    direct_udp_port: None,
                    vsock_api_socket_path: None,
                    capture_stdio: false,
                    pipe_stdin: false,
                    launcher_fd_env_var: None,
                    launcher_isolate_netns: false,
                    runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
                    image_disk_build_id: None,
                })
                .await?;
            self.spawned.lock().unwrap().insert(
                spec.vm_id.clone(),
                HolderVmMetadata {
                    holder_vm_id: None,
                    holder_vm_token: resp.holder_vm_token,
                    supervisor_pid: resp.supervisor_pid,
                    supervisor_start_ticks: resp.supervisor_start_ticks,
                    launcher_pid: resp.launcher_pid,
                    launcher_start_ticks: resp.launcher_start_ticks,
                    cgroup_path: resp.cgroup_path,
                },
            );
            Ok(VmmHandle {
                pid: resp.supervisor_pid,
                api_socket: spec.vm_state_dir.join("ch.sock"),
            })
        }

        async fn stop(
            &self,
            vm_id: &str,
            _handle: &VmmHandle,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            self.holder
                .teardown_vm_async(vm_id.to_owned(), Some(0))
                .await?;
            self.spawned.lock().unwrap().remove(vm_id);
            Ok(())
        }

        async fn destroy(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            self.stop(vm_id, handle).await
        }

        async fn pause(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            Ok(())
        }

        async fn resume(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            Ok(())
        }

        async fn snapshot(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination: &Path,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            Ok(())
        }

        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            Ok(())
        }

        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
        ) -> Result<
            codewire_metal_worker::vmm::MigrationTransferStats,
            codewire_metal_worker::error::WorkerError,
        > {
            Ok(codewire_metal_worker::vmm::MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: false,
            })
        }

        async fn counters(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
        ) -> Result<
            codewire_metal_worker::ch_api::VmCounters,
            codewire_metal_worker::error::WorkerError,
        > {
            Ok(codewire_metal_worker::ch_api::VmCounters::default())
        }

        fn verify_pagemap(&self) -> Result<bool, codewire_metal_worker::error::WorkerError> {
            Ok(true)
        }

        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }

        fn holder_vm_metadata(&self, vm_id: &str) -> Option<HolderVmMetadata> {
            self.spawned.lock().unwrap().get(vm_id).cloned()
        }

        fn register_adopted_vm(&self, vm_id: &str, adopted: AdoptedVmmRegistration) {
            self.spawned
                .lock()
                .unwrap()
                .insert(vm_id.to_owned(), adopted.metadata);
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");

    let holder_cg_dir = tmp.path().join("holder-cgroup");
    std::fs::create_dir_all(&holder_cg_dir).expect("mkdir holder-cgroup");
    std::fs::write(
        holder_cg_dir.join("memory.current"),
        format!("{}\n", 512 * 1024 * 1024_u64),
    )
    .expect("write memory.current");
    std::fs::write(
        holder_cg_dir.join("memory.max"),
        format!("{}\n", 16_384 * 1024 * 1024_u64),
    )
    .expect("write memory.max");
    std::fs::write(
        holder_cg_dir.join("memory.pressure"),
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    )
    .expect("write memory.pressure");
    let worker_cg_dir = tmp.path().join("worker-cgroup");
    std::fs::create_dir_all(&worker_cg_dir).expect("mkdir worker-cgroup");
    let socket_path = tmp.path().join("holder.sock");
    // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
    let self_uid = unsafe { libc::geteuid() };
    let mut holder_server = HolderServer::bind(HolderConfig {
        socket_path: socket_path.clone(),
        cgroup_root: Some(holder_cg_dir),
        peer_auth: PeerAuthPolicy::for_uid(self_uid),
    })
    .expect("bind HolderServer");
    let holder_shutdown = holder_server.shutdown_handle().expect("shutdown handle");
    let holder_thread = thread::spawn(move || {
        let _ = holder_server.run();
    });
    let make_worker = |holder: Arc<HolderBridge>, port_start: u16| {
        let config = WorkerConfig {
            node_name: "metal-stop-start-test".to_owned(),
            state_root: state_root.clone(),
            kernel_path: state_root.join("vmlinux"),
            snapshot_root: state_root.join("snapshots"),
            total_vcpus: 16,
            total_memory_mib: 16_384,
            max_vms: 64,
            uid_base: 200_000,
        };
        let cgroups = Arc::new(
            codewire_metal_worker::cgroup::LinuxCgroupV2Manager::new(worker_cg_dir.clone())
                .with_holder(Arc::clone(&holder)),
        );
        let netns = Arc::new(InMemoryNetnsManager::default());
        let vmm = Arc::new(TestHolderSleepVmm {
            holder: Arc::clone(&holder),
            spawned: Mutex::new(std::collections::HashMap::new()),
        });
        let udp_cfg = DirectUdpConfig {
            advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 18)),
            bind_ip: Ipv4Addr::LOCALHOST,
            port_start,
            port_end: port_start + 50,
        };
        let pool = DirectUdpPortPool::new(udp_cfg).expect("udp pool");
        MetalVmManager::new(config, cgroups, netns, vmm)
            .expect("init MetalVmManager")
            .with_holder(holder)
            .with_runtime_artifact_sha256(CURRENT_RUNTIME_SHA.to_owned())
            .with_direct_udp_pool(pool)
    };

    let holder_1 = Arc::new(HolderBridge::connect(socket_path.clone()).expect("connect holder 1"));
    let worker_1 = make_worker(Arc::clone(&holder_1), 45_800);

    let vm_id = "vm-stop-start-adopt-1";
    worker_1
        .create_vm(CreateVmRequest {
            vm_id: vm_id.to_owned(),
            environment_id: "env-ss-1".to_owned(),
            organization_id: "org-ss-1".to_owned(),
            claim_uid: "claim-ss-1".to_owned(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 512,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            image_digest: None,
            image_ref: None,
            daemon_token: "daemon-ss-1".to_owned(),
            egress_token: "egress-ss-1".to_owned(),
            sandbox_api_token: None,
            tenant_vni: Some(2100),
            virtual_ip: Some(Ipv4Addr::new(10, 240, 2, 1)),
            migration_epoch: None,
            dedicated_cpu: false,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
            inline_binding: None,
        })
        .await
        .expect("create vm");

    let store = ControlManifestStore::new(&state_root).expect("manifest store");
    let before_stop = store
        .read(vm_id)
        .expect("read manifest before stop")
        .expect("manifest must exist before stop");
    let old_token = before_stop
        .holder_vm_token
        .clone()
        .expect("initial holder_vm_token");
    let old_pid = before_stop.supervisor_pid.expect("initial supervisor_pid");

    // Stop and restart the VM; start_vm spawns a brand new holder process group
    // with a fresh holder_vm_token, supervisor_pid, and start_ticks.
    worker_1.stop_vm(vm_id).await.expect("stop vm");
    worker_1.start_vm(vm_id).await.expect("start vm");

    let after_start = store
        .read(vm_id)
        .expect("read manifest after start")
        .expect("manifest must exist after start");
    assert_ne!(
        after_start.holder_vm_token.as_deref(),
        Some(old_token.as_str()),
        "start_vm must refresh holder_vm_token in persisted control manifest"
    );
    assert_ne!(
        after_start.supervisor_pid,
        Some(old_pid),
        "start_vm must refresh supervisor_pid in persisted control manifest"
    );
    assert!(
        after_start.supervisor_start_ticks.is_some(),
        "start_vm must record refreshed supervisor_start_ticks"
    );

    // Detach worker 1 cleanly and adopt from a fresh worker 2 with the same UDP port range.
    let flushed = worker_1.graceful_detach_from_holder();
    assert_eq!(flushed, 1);
    drop(worker_1);

    let ch_sock = after_start
        .ch_api_socket
        .clone()
        .unwrap_or_else(|| state_root.join("vms").join(vm_id).join("ch.sock"));
    let _ch_server = spawn_mock_ch_api(ch_sock, "Running", 512 * 1024 * 1024);

    let holder_2 = Arc::new(HolderBridge::connect(socket_path.clone()).expect("connect holder 2"));
    let worker_2 = make_worker(Arc::clone(&holder_2), 45_800);
    let report = worker_2
        .adopt_from_holder()
        .await
        .expect("adopt restarted VM after worker restart");
    assert!(
        report.skipped_manifests.is_empty(),
        "stop->start VM must adopt cleanly without identity mismatch: {:?}",
        report.skipped_manifests
    );
    assert_eq!(report.adopted_vms, vec![vm_id]);

    holder_2.teardown_vm(vm_id, Some(0)).expect("cleanup vm");
    let _ = holder_shutdown.trigger();
    let _ = holder_thread.join();
}

#[tokio::test]
async fn holder_warm_standby_claim_persists_holder_vm_id_binds_vsock_api_and_survives_worker_restart()
 {
    use std::collections::VecDeque;
    use std::sync::Mutex;

    use codewire_metal_worker::holder_client::HolderVmMetadata;
    use codewire_metal_worker::types::CreateVmRequest;
    use codewire_metal_worker::vmm::{
        AdoptedVmmRegistration, VmmBackend, VmmHandle, VmmLaunchSpec,
    };

    struct TestHolderStandbyVmm {
        holder: Arc<HolderBridge>,
        ready_standbys: Mutex<VecDeque<(String, HolderVmMetadata)>>,
        active: Mutex<std::collections::HashMap<String, HolderVmMetadata>>,
    }

    #[async_trait]
    impl VmmBackend for TestHolderStandbyVmm {
        async fn launch(
            &self,
            spec: &VmmLaunchSpec,
        ) -> Result<VmmHandle, codewire_metal_worker::error::WorkerError> {
            std::fs::create_dir_all(&spec.vm_state_dir).expect("create vm state dir");
            let (standby_id, meta) = self
                .ready_standbys
                .lock()
                .unwrap()
                .pop_front()
                .expect("pre-spawned holder standby must be ready for claim");
            assert!(
                standby_id.starts_with("standby-"),
                "standby holder id must differ from workload vm_id"
            );
            let pid = meta.supervisor_pid;
            self.active.lock().unwrap().insert(spec.vm_id.clone(), meta);
            Ok(VmmHandle {
                pid,
                api_socket: spec.vm_state_dir.join("ch.sock"),
            })
        }

        async fn stop(
            &self,
            vm_id: &str,
            _handle: &VmmHandle,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            let holder_id = self
                .active
                .lock()
                .unwrap()
                .remove(vm_id)
                .and_then(|m| m.holder_vm_id)
                .unwrap_or_else(|| vm_id.to_owned());
            self.holder.teardown_vm_async(holder_id, Some(0)).await?;
            Ok(())
        }

        async fn destroy(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            self.stop(vm_id, handle).await
        }

        async fn pause(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            Ok(())
        }

        async fn resume(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            Ok(())
        }

        async fn snapshot(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination: &Path,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            Ok(())
        }

        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
        ) -> Result<(), codewire_metal_worker::error::WorkerError> {
            Ok(())
        }

        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination_url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
        ) -> Result<
            codewire_metal_worker::vmm::MigrationTransferStats,
            codewire_metal_worker::error::WorkerError,
        > {
            Ok(codewire_metal_worker::vmm::MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: false,
            })
        }

        async fn counters(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
        ) -> Result<
            codewire_metal_worker::ch_api::VmCounters,
            codewire_metal_worker::error::WorkerError,
        > {
            Ok(codewire_metal_worker::ch_api::VmCounters::default())
        }

        fn verify_pagemap(&self) -> Result<bool, codewire_metal_worker::error::WorkerError> {
            Ok(true)
        }

        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }

        fn holder_vm_metadata(&self, vm_id: &str) -> Option<HolderVmMetadata> {
            self.active.lock().unwrap().get(vm_id).cloned()
        }

        fn register_adopted_vm(&self, vm_id: &str, adopted: AdoptedVmmRegistration) {
            self.active
                .lock()
                .unwrap()
                .insert(vm_id.to_owned(), adopted.metadata);
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");

    let holder_cg_dir = tmp.path().join("holder-cgroup");
    std::fs::create_dir_all(&holder_cg_dir).expect("mkdir holder-cgroup");
    std::fs::write(
        holder_cg_dir.join("memory.current"),
        format!("{}\n", 512 * 1024 * 1024_u64),
    )
    .expect("write memory.current");
    std::fs::write(
        holder_cg_dir.join("memory.max"),
        format!("{}\n", 16_384 * 1024 * 1024_u64),
    )
    .expect("write memory.max");
    std::fs::write(
        holder_cg_dir.join("memory.pressure"),
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    )
    .expect("write memory.pressure");
    let worker_cg_dir = tmp.path().join("worker-cgroup");
    std::fs::create_dir_all(&worker_cg_dir).expect("mkdir worker-cgroup");
    let socket_path = tmp.path().join("holder.sock");
    // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
    let self_uid = unsafe { libc::geteuid() };
    let mut holder_server = HolderServer::bind(HolderConfig {
        socket_path: socket_path.clone(),
        cgroup_root: Some(holder_cg_dir),
        peer_auth: PeerAuthPolicy::for_uid(self_uid),
    })
    .expect("bind HolderServer");
    let holder_shutdown = holder_server.shutdown_handle().expect("shutdown handle");
    let holder_thread = thread::spawn(move || {
        let _ = holder_server.run();
    });
    let holder_1 = Arc::new(HolderBridge::connect(socket_path.clone()).expect("connect holder 1"));

    // Pre-spawn a holder-backed warm standby under `VmRole::Standby` with a
    // distinct `standby-*` holder VM ID.
    let standby_holder_id = "standby-claim-test-1";
    let standby_resp = holder_1
        .spawn_vm(SpawnVmRequest {
            vm_id: standby_holder_id.to_owned(),
            role: VmRole::Standby,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: state_root.clone(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: true,
            pipe_stdin: true,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(CURRENT_RUNTIME_SHA.to_owned()),
            image_disk_build_id: Some("img-v2".to_owned()),
        })
        .expect("spawn holder warm standby");

    let standby_meta = HolderVmMetadata {
        holder_vm_id: Some(standby_holder_id.to_owned()),
        holder_vm_token: standby_resp.holder_vm_token.clone(),
        supervisor_pid: standby_resp.supervisor_pid,
        supervisor_start_ticks: standby_resp.supervisor_start_ticks,
        launcher_pid: standby_resp.launcher_pid,
        launcher_start_ticks: standby_resp.launcher_start_ticks,
        cgroup_path: standby_resp.cgroup_path.clone(),
    };

    let make_worker =
        |holder: Arc<HolderBridge>, standbys: Vec<(String, HolderVmMetadata)>, port_start: u16| {
            let config = WorkerConfig {
                node_name: "metal-standby-claim-test".to_owned(),
                state_root: state_root.clone(),
                kernel_path: state_root.join("vmlinux"),
                snapshot_root: state_root.join("snapshots"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 64,
                uid_base: 200_000,
            };
            let cgroups = Arc::new(
                codewire_metal_worker::cgroup::LinuxCgroupV2Manager::new(worker_cg_dir.clone())
                    .with_holder(Arc::clone(&holder)),
            );
            let netns = Arc::new(InMemoryNetnsManager::default());
            let vmm = Arc::new(TestHolderStandbyVmm {
                holder: Arc::clone(&holder),
                ready_standbys: Mutex::new(standbys.into()),
                active: Mutex::new(std::collections::HashMap::new()),
            });
            let udp_cfg = DirectUdpConfig {
                advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 19)),
                bind_ip: Ipv4Addr::LOCALHOST,
                port_start,
                port_end: port_start + 50,
            };
            let pool = DirectUdpPortPool::new(udp_cfg).expect("udp pool");
            let api_proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
                None,
                None,
                Arc::new(|vm_id, _tok| {
                    Ok(Arc::new(MockTokenSource {
                        env_id: format!("env-{vm_id}"),
                        org_id: "org-standby-claim-1".to_owned(),
                    }))
                }),
            ));
            MetalVmManager::new(config, cgroups, netns, vmm)
                .expect("init MetalVmManager")
                .with_holder(holder)
                .with_runtime_artifact_sha256(CURRENT_RUNTIME_SHA.to_owned())
                .with_direct_udp_pool(pool)
                .with_sandbox_api_proxy(api_proxy_cfg)
        };

    let worker_1 = make_worker(
        Arc::clone(&holder_1),
        vec![(standby_holder_id.to_owned(), standby_meta)],
        45_900,
    );

    let vm_id = "vm-claimed-from-standby-1";
    worker_1
        .create_vm(CreateVmRequest {
            vm_id: vm_id.to_owned(),
            environment_id: "env-standby-claim-1".to_owned(),
            organization_id: "org-standby-claim-1".to_owned(),
            claim_uid: "claim-standby-1".to_owned(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 512,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            image_digest: None,
            image_ref: None,
            daemon_token: "daemon-standby-1".to_owned(),
            egress_token: "egress-standby-1".to_owned(),
            sandbox_api_token: Some("cwmv2.sandbox-api.standby-claim.secret".to_owned()),
            tenant_vni: Some(2200),
            virtual_ip: Some(Ipv4Addr::new(10, 240, 3, 1)),
            migration_epoch: None,
            dedicated_cpu: false,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
            inline_binding: None,
        })
        .await
        .expect("create_vm claiming holder warm standby");

    // Verify BindVsockApi bound `<vsock_socket>_7785` on the underlying
    // `standby-*` holder VM entry (surviving worker restart via SCM_RIGHTS).
    let reattached = holder_1
        .reattach_fds(standby_holder_id)
        .expect("reattach fds on claimed standby");
    assert!(
        reattached.vsock_api_listener.is_some(),
        "BindVsockApi must bind vsock:7785 listener on underlying standby holder_vm_id"
    );

    // Verify the persisted control manifest records `holder_vm_id`.
    let store = ControlManifestStore::new(&state_root).expect("manifest store");
    let manifest = store
        .read(vm_id)
        .expect("read manifest")
        .expect("manifest must exist");
    assert_eq!(
        manifest.holder_vm_id.as_deref(),
        Some(standby_holder_id),
        "persisted manifest must record underlying standby holder_vm_id"
    );
    assert_eq!(
        manifest.holder_vm_token.as_deref(),
        Some(standby_resp.holder_vm_token.as_str())
    );

    // Gracefully detach worker 1 and restart worker 2 against the same holder.
    assert_eq!(worker_1.graceful_detach_from_holder(), 1);
    drop(worker_1);

    let ch_sock = manifest
        .ch_api_socket
        .clone()
        .unwrap_or_else(|| state_root.join("vms").join(vm_id).join("ch.sock"));
    let _ch_server = spawn_mock_ch_api(ch_sock, "Running", 512 * 1024 * 1024);

    let holder_2 = Arc::new(HolderBridge::connect(socket_path.clone()).expect("connect holder 2"));
    let worker_2 = make_worker(Arc::clone(&holder_2), Vec::new(), 45_900);
    let report = worker_2
        .adopt_from_holder()
        .await
        .expect("adopt claimed standby across worker restart");
    assert_eq!(
        report.adopted_vms,
        vec![vm_id.to_owned()],
        "claimed warm standby must be re-adopted as a live workload VM"
    );
    assert!(
        report.adopted_standbys.is_empty(),
        "claimed warm standby must NOT be misclassified as an unclaimed standby: {:?}",
        report.adopted_standbys
    );
    assert!(
        report.skipped_manifests.is_empty(),
        "claimed warm standby must have zero skipped manifests: {:?}",
        report.skipped_manifests
    );
    assert!(
        report.orphan_holder_vms.is_empty(),
        "claimed warm standby must have zero orphan holder VMs: {:?}",
        report.orphan_holder_vms
    );
    assert_eq!(worker_2.drain_unclaimed_adopted_standbys().await, 0);
    assert!(
        is_pid_alive(standby_resp.supervisor_pid),
        "claimed standby supervisor must remain alive across worker restart"
    );

    // Destroying the adopted VM must tear down the underlying `standby-*`
    // entry in `cw-metal-holder` cleanly with zero orphan leak.
    worker_2
        .destroy_vm(vm_id)
        .await
        .expect("destroy adopted claimed-standby VM");
    let inventory_after_destroy = holder_2.adopt_inventory().expect("inventory after destroy");
    assert!(
        inventory_after_destroy.vms.is_empty(),
        "destroying adopted claimed-standby VM must leave zero VMs in holder: {:?}",
        inventory_after_destroy.vms
    );

    let _ = holder_shutdown.trigger();
    let _ = holder_thread.join();
}

#[tokio::test]
async fn unclaimed_holder_warm_standbys_adopt_and_drain_cleanly_on_worker_restart() {
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");

    let holder_cg_dir = tmp.path().join("holder-cgroup");
    std::fs::create_dir_all(&holder_cg_dir).expect("mkdir holder-cgroup");
    std::fs::write(
        holder_cg_dir.join("memory.current"),
        format!("{}\n", 512 * 1024 * 1024_u64),
    )
    .expect("write memory.current");
    std::fs::write(
        holder_cg_dir.join("memory.max"),
        format!("{}\n", 16_384 * 1024 * 1024_u64),
    )
    .expect("write memory.max");
    std::fs::write(
        holder_cg_dir.join("memory.pressure"),
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    )
    .expect("write memory.pressure");
    let worker_cg_dir = tmp.path().join("worker-cgroup");
    std::fs::create_dir_all(&worker_cg_dir).expect("mkdir worker-cgroup");
    let socket_path = tmp.path().join("holder.sock");
    // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
    let self_uid = unsafe { libc::geteuid() };
    let mut holder_server = HolderServer::bind(HolderConfig {
        socket_path: socket_path.clone(),
        cgroup_root: Some(holder_cg_dir),
        peer_auth: PeerAuthPolicy::for_uid(self_uid),
    })
    .expect("bind HolderServer");
    let holder_shutdown = holder_server.shutdown_handle().expect("shutdown handle");
    let holder_thread = thread::spawn(move || {
        let _ = holder_server.run();
    });
    let holder_1 = Arc::new(HolderBridge::connect(socket_path.clone()).expect("connect holder 1"));

    let spawn_standby = |vm_id: &str, runtime_sha: &str| {
        holder_1
            .spawn_vm(SpawnVmRequest {
                vm_id: vm_id.to_owned(),
                role: VmRole::Standby,
                supervisor: ProcessSpec {
                    program: PathBuf::from("/bin/sleep"),
                    args: vec!["60".to_owned()],
                    env: Vec::new(),
                    working_dir: state_root.clone(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: None,
                direct_udp_port: None,
                vsock_api_socket_path: None,
                capture_stdio: true,
                pipe_stdin: true,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: Some(runtime_sha.to_owned()),
                image_disk_build_id: Some("img-v2".to_owned()),
            })
            .expect("spawn unclaimed standby")
    };

    let match_resp = spawn_standby("standby-unclaimed-match", CURRENT_RUNTIME_SHA);
    let stale_resp = spawn_standby("standby-unclaimed-stale", STALE_RUNTIME_SHA);
    assert!(is_pid_alive(match_resp.supervisor_pid));
    assert!(is_pid_alive(stale_resp.supervisor_pid));
    holder_1.close();

    let holder_2 = Arc::new(HolderBridge::connect(socket_path.clone()).expect("connect holder 2"));
    let udp_pool = DirectUdpPortPool::new(DirectUdpConfig {
        advertise_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        bind_ip: Ipv4Addr::LOCALHOST,
        port_start: 45_960,
        port_end: 45_990,
    })
    .expect("udp pool");
    let api_proxy_cfg = Arc::new(MetalApiProxyConfig::with_source_factory(
        None,
        None,
        Arc::new(|vm_id, _tok| {
            Ok(Arc::new(MockTokenSource {
                env_id: format!("env-{vm_id}"),
                org_id: "org-unused".to_owned(),
            }))
        }),
    ));
    let worker_2 = build_manager(&state_root, Arc::clone(&holder_2), udp_pool, api_proxy_cfg);

    let report = worker_2
        .adopt_from_holder()
        .await
        .expect("adopt unclaimed standbys");
    assert_eq!(report.adopted_standbys, vec!["standby-unclaimed-match"]);
    assert_eq!(
        report.draining_mismatched_standbys,
        vec!["standby-unclaimed-stale"]
    );
    assert!(report.orphan_holder_vms.is_empty());

    // Draining unclaimed adopted standbys awaits teardown to completion so
    // `start_warm_pool()` can refill cleanly with zero orphan leak.
    let drained = worker_2.drain_unclaimed_adopted_standbys().await;
    assert_eq!(drained, 1);

    let mut inventory_empty = false;
    for _ in 0..50 {
        if holder_2
            .adopt_inventory()
            .expect("inventory after drain")
            .vms
            .is_empty()
        {
            inventory_empty = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        inventory_empty,
        "all unclaimed and mismatched standbys must be torn down with zero orphan leak"
    );

    let _ = holder_shutdown.trigger();
    let _ = holder_thread.join();
}
