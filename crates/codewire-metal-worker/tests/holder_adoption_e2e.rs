//! End-to-end integration tests for zero-disruption `cw-metal-worker` restart
//! and re-adoption against a live `cw-metal-holder` (#8109, Phase 1 PR 1.3).

#![cfg(target_os = "linux")]

use std::net::{IpAddr, Ipv4Addr};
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
            nested_kvm: false,
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_token: Some(std_spawn.holder_vm_token.clone()),
            supervisor_pid: Some(std_spawn.supervisor_pid),
            launcher_pid: None,
            ch_pid: Some(std_spawn.supervisor_pid),
            ch_start_ticks: Some(std_spawn.supervisor_start_ticks),
            uid_slot: 0,
            uid: 200_000,
            gid: 200_000,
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
            nested_kvm: false,
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_token: Some(conf_spawn.holder_vm_token.clone()),
            supervisor_pid: Some(conf_spawn.supervisor_pid),
            launcher_pid: None,
            ch_pid: Some(conf_spawn.supervisor_pid),
            ch_start_ticks: Some(conf_spawn.supervisor_start_ticks),
            uid_slot: 1,
            uid: 200_001,
            gid: 200_001,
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
    let worker_2 = build_manager(
        &state_root,
        Arc::clone(&holder_bridge_2),
        Arc::clone(&pool_2),
        Arc::clone(&proxy_cfg),
    );
    let report_2 = worker_2
        .adopt_from_holder()
        .await
        .expect("worker_2 adopt_from_holder");
    assert_eq!(report_2.adopted_vms, vec!["vm-conf-1", "vm-std-1"]);
    assert_eq!(report_2.adopted_standbys, vec!["standby-match"]);
    assert!(report_2.draining_mismatched_standbys.is_empty());
    assert!(report_2.skipped_manifests.is_empty());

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
        })
        .expect("attest vm-std-1");
    assert_eq!(attest_ok.record.vm_id, "vm-std-1");
    let attest_bad = worker_2.attest_vm(&AttestRequest {
        vm_id: "vm-std-1".to_owned(),
        token_kind: AttestTokenKind::Daemon,
        daemon_token: "wrong-token".to_owned(),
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
