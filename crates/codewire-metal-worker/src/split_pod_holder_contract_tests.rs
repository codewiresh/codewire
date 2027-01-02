//! Hermetic split-Pod `cw-metal-holder` contract tests (#8109, #9183, #9191,
//! #9192, #9194).
//!
//! Spins up a real `cw-metal-holder` UDS server with its own cgroup root that
//! is absent from the worker's local cgroup root and verifies the four
//! cross-Pod boundary invariants end-to-end in `<5 s`:
//!
//! (a) Universal warm-pool standby claim for a shape larger than `1c/1G`
//!     invokes `UpdateCgroup` on the holder with the standby's `holder_vm_id`
//!     strictly BEFORE `PUT /api/v1/vm.resize` (never `None`-short-circuited
//!     and never writing worker-local cgroupfs).
//! (b) Live resize (`MetalVmManager::resize_vm`) on a claimed holder-mode warm
//!     standby routes cgroup updates via `UpdateCgroup` RPC without local FS
//!     `ENOENT`.
//! (c) Two fresh `WarmPoolState` instances (simulating a worker restart after
//!     adoption) never collide on `<state_root>/r/w*` engine-root directories,
//!     and `prepare_engine_root_dir` fails closed on `AlreadyExists`.
//! (d) `ProvisioningGuard::drop` after holder launch holds `uid_slot` until
//!     async holder teardown completes (never releasing UID early while the VM
//!     is alive, and quarantining `uid_slot` if holder teardown fails).
//! (f) Split-Pod Hibernate -> Restore (`stop_supervisor_child_with_timeout`
//!     with 360 s hibernate grace): `TeardownVm` signals only the supervisor
//!     first so the companion VMM launcher stays alive until hibernate capture
//!     finishes, concurrent `HolderBridge` RPCs are never blocked behind
//!     hibernate teardown, and the subsequent restore launch observes preserved
//!     RAM/tmp/disk checkpoint state.

use std::collections::HashSet;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use codewire_metal_holder::peer_auth::PeerAuthPolicy;
use codewire_metal_holder::protocol::{CgroupLimits, ProcessSpec, SpawnVmRequest, VmRole};
use codewire_metal_holder::server::linux::{HolderConfig, HolderServer, ShutdownHandle};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;

use crate::cgroup::{
    CgroupHandle, CgroupManager, DEFAULT_CPU_PERIOD_US, DEFAULT_VMM_PIDS_MAX, LinuxCgroupV2Manager,
    cgroup_memory_high_bytes, cgroup_memory_max_bytes,
};
use crate::ch_api::MigrationTransportUrl;
use crate::credentials::ScopedVmCredentials;
use crate::error::WorkerError;
use crate::holder_client::{HolderBridge, HolderVmMetadata};
use crate::hosted_guest::{HostedGuestVmmBackend, WarmPoolState};
use crate::hosted_guest_warm_pool::{
    UNIVERSAL_WARM_POOL_BASE_SHAPE, standby_holder_cgroup_handle,
    trigger_standby_cgroup_and_resize_for_claim,
};
use crate::manager::{ManagedVm, MetalVmManager, ProvisioningGuard, ShardSlot, WorkerConfig};
use crate::manager_sleep::DirectSleepTracker;
use crate::netns::InMemoryNetnsManager;
use crate::types::{LaunchMode, ResizeVmRequest, VmPhase, VmRecord, VmResources};
use crate::vmm::{
    InProcessVmmBackend, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec,
};

struct SplitPodHolderFixture {
    dir: TempDir,
    holder_cgroup_root: PathBuf,
    worker_cgroup_root: PathBuf,
    bridge: Arc<HolderBridge>,
    shutdown: Option<ShutdownHandle>,
    server_thread: Option<thread::JoinHandle<()>>,
}

impl SplitPodHolderFixture {
    fn start() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let holder_cgroup_root = dir.path().join("holder-pod-cgroup");
        let worker_cgroup_root = dir.path().join("worker-pod-cgroup");
        std::fs::create_dir_all(&holder_cgroup_root).expect("create holder cgroup root");
        std::fs::create_dir_all(&worker_cgroup_root).expect("create worker cgroup root");
        // Seed root cgroup memory telemetry files in the holder's temp cgroupfs
        // so `GetMemoryTelemetry` RPC succeeds for admission checks in holder mode.
        std::fs::write(holder_cgroup_root.join("memory.current"), "536870912\n")
            .expect("seed holder memory.current");
        std::fs::write(holder_cgroup_root.join("memory.max"), "34359738368\n")
            .expect("seed holder memory.max");

        let socket_path = dir.path().join("holder.sock");
        // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
        let uid = unsafe { libc::geteuid() };
        let mut server = HolderServer::bind(HolderConfig {
            socket_path: socket_path.clone(),
            cgroup_root: Some(holder_cgroup_root.clone()),
            peer_auth: PeerAuthPolicy::for_uid(uid),
        })
        .expect("bind real HolderServer");
        let shutdown = server.shutdown_handle().expect("shutdown handle");
        let server_thread = thread::spawn(move || {
            let _ = server.run();
        });

        let bridge = Arc::new(HolderBridge::connect(socket_path).expect("connect HolderBridge"));
        Self {
            dir,
            holder_cgroup_root,
            worker_cgroup_root,
            bridge,
            shutdown: Some(shutdown),
            server_thread: Some(server_thread),
        }
    }

    fn spawn_standby(&self, holder_vm_id: &str, res: VmResources) -> (u32, PathBuf, String) {
        let spawned = self
            .bridge
            .spawn_vm(SpawnVmRequest {
                vm_id: holder_vm_id.to_owned(),
                role: VmRole::Standby,
                supervisor: ProcessSpec {
                    program: PathBuf::from("/bin/sleep"),
                    args: vec!["30".to_owned()],
                    env: Vec::new(),
                    working_dir: self.dir.path().to_path_buf(),
                    uid: None,
                    gid: None,
                },
                launcher: None,
                cgroup_limits: Some(CgroupLimits {
                    cpu_quota_us: u64::from(res.vcpus) * DEFAULT_CPU_PERIOD_US,
                    cpu_period_us: DEFAULT_CPU_PERIOD_US,
                    memory_max_bytes: cgroup_memory_max_bytes(res.memory_mib),
                    memory_high_bytes: Some(cgroup_memory_high_bytes(res.memory_mib)),
                    pids_max: DEFAULT_VMM_PIDS_MAX,
                    io_weight: None,
                }),
                direct_udp_port: None,
                vsock_api_socket_path: None,
                capture_stdio: false,
                pipe_stdin: false,
                launcher_fd_env_var: None,
                launcher_isolate_netns: false,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
            })
            .expect("spawn standby in holder");
        let real_cg_dir = spawned
            .cgroup_path
            .expect("holder must create per-standby cgroup");
        assert!(
            real_cg_dir.starts_with(&self.holder_cgroup_root),
            "holder cgroup must live under holder_cgroup_root"
        );
        (spawned.supervisor_pid, real_cg_dir, spawned.holder_vm_token)
    }

    /// Build a split-Pod cgroup path that ends in `vm-<holder_vm_id>` but does
    /// NOT exist in the worker Pod's local filesystem.
    fn unmounted_worker_cgroup_path(&self, holder_vm_id: &str) -> PathBuf {
        let p = self
            .dir
            .path()
            .join("not-in-worker-pod")
            .join("cgroup")
            .join(format!("vm-{holder_vm_id}"));
        assert!(
            !p.exists(),
            "test precondition: split-Pod holder cgroup path must not exist locally"
        );
        p
    }

    fn worker_cgroup_manager(&self) -> Arc<LinuxCgroupV2Manager> {
        Arc::new(
            LinuxCgroupV2Manager::new(self.worker_cgroup_root.clone())
                .with_holder(Arc::clone(&self.bridge)),
        )
    }

    fn assert_worker_cgroup_root_untouched(&self) {
        let entries: Vec<_> = std::fs::read_dir(&self.worker_cgroup_root)
            .expect("read worker_cgroup_root")
            .collect();
        assert!(
            entries.is_empty(),
            "worker must never write to local worker_cgroup_root in holder mode, found {entries:?}"
        );
    }

    fn stop_server(&mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.trigger();
        }
        if let Some(thread) = self.server_thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for SplitPodHolderFixture {
    fn drop(&mut self) {
        self.stop_server();
    }
}

fn assert_holder_cgroup_limits(cg_dir: &Path, expected: VmResources) {
    let expected_cpu_max = format!(
        "{} {}\n",
        u64::from(expected.vcpus) * DEFAULT_CPU_PERIOD_US,
        DEFAULT_CPU_PERIOD_US
    );
    let expected_mem_max = format!("{}\n", cgroup_memory_max_bytes(expected.memory_mib));
    let expected_mem_high = format!("{}\n", cgroup_memory_high_bytes(expected.memory_mib));

    assert_eq!(
        std::fs::read_to_string(cg_dir.join("cpu.max")).expect("read holder cpu.max"),
        expected_cpu_max,
        "holder cpu.max mismatch"
    );
    assert_eq!(
        std::fs::read_to_string(cg_dir.join("memory.max")).expect("read holder memory.max"),
        expected_mem_max,
        "holder memory.max mismatch"
    );
    assert_eq!(
        std::fs::read_to_string(cg_dir.join("memory.high")).expect("read holder memory.high"),
        expected_mem_high,
        "holder memory.high mismatch"
    );
}

/// Contract (a): Universal warm-pool standby claim for a shape larger than
/// `1c/1G` must derive a non-`None` `CgroupHandle` from holder metadata and
/// invoke `UpdateCgroup` on `cw-metal-holder` with the standby's `holder_vm_id`
/// strictly BEFORE `PUT /api/v1/vm.resize`, never touching worker-local
/// cgroupfs.
#[tokio::test]
async fn contract_a_universal_warm_standby_claim_updates_holder_cgroup_before_vm_resize() {
    let fx = SplitPodHolderFixture::start();
    let standby_holder_vm_id = "standby-contract-claim-a";
    let base_res = VmResources {
        vcpus: UNIVERSAL_WARM_POOL_BASE_SHAPE.vcpus,
        memory_mib: UNIVERSAL_WARM_POOL_BASE_SHAPE.memory_mib,
        disk_gib: UNIVERSAL_WARM_POOL_BASE_SHAPE.disk_gib,
    };
    let (sup_pid, real_holder_cg_dir, token) = fx.spawn_standby(standby_holder_vm_id, base_res);
    assert_holder_cgroup_limits(&real_holder_cg_dir, base_res);

    let unmounted_worker_path = fx.unmounted_worker_cgroup_path(standby_holder_vm_id);
    let holder_meta = HolderVmMetadata {
        holder_vm_id: Some(standby_holder_vm_id.to_owned()),
        holder_vm_token: token,
        supervisor_pid: sup_pid,
        supervisor_start_ticks: 1,
        launcher_pid: None,
        launcher_start_ticks: None,
        cgroup_path: Some(unmounted_worker_path.clone()),
    };

    // Production helper must NEVER short-circuit to None for a holder standby.
    let standby_cg =
        standby_holder_cgroup_handle(Some(&holder_meta), UNIVERSAL_WARM_POOL_BASE_SHAPE)
            .expect("holder standby must produce a CgroupHandle for claim resize");
    assert_eq!(standby_cg.path, unmounted_worker_path);

    let target = VmResources {
        vcpus: 4,
        memory_mib: 4_096,
        disk_gib: UNIVERSAL_WARM_POOL_BASE_SHAPE.disk_gib,
    };

    // Mock Cloud Hypervisor API socket that checks the holder's real cgroupfs
    // files at the exact moment `PUT /api/v1/vm.resize` arrives.
    let ch_sock = fx.dir.path().join("ch-claim-a.sock");
    let listener = UnixListener::bind(&ch_sock).expect("bind mock CH socket");
    let resize_observed_updated_cgroup = Arc::new(AtomicBool::new(false));
    let resize_calls = Arc::new(AtomicUsize::new(0));
    let real_cg_srv = real_holder_cg_dir.clone();
    let unmounted_srv = unmounted_worker_path.clone();
    let observed_srv = Arc::clone(&resize_observed_updated_cgroup);
    let calls_srv = Arc::clone(&resize_calls);

    let ch_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let real_cg = real_cg_srv.clone();
            let unmounted = unmounted_srv.clone();
            let observed = Arc::clone(&observed_srv);
            let calls = Arc::clone(&calls_srv);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("PUT /api/v1/vm.resize ") {
                        assert_holder_cgroup_limits(&real_cg, target);
                        assert!(
                            !unmounted.exists(),
                            "worker must never create local cgroupfs path before vm.resize"
                        );
                        observed.store(true, Ordering::Release);
                        calls.fetch_add(1, Ordering::AcqRel);
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    } else if req.starts_with("GET /api/v1/vm.info ") {
                        let target_bytes = u64::from(target.memory_mib) * 1024 * 1024;
                        let payload =
                            format!(r#"{{"state":"Running","memory_actual_size":{target_bytes}}}"#);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                }
            });
        }
    });

    let cgroups: Arc<dyn CgroupManager> = fx.worker_cgroup_manager();
    let triggered = trigger_standby_cgroup_and_resize_for_claim(
        Some(standby_cg),
        Some(cgroups),
        Some(&ch_sock),
        UNIVERSAL_WARM_POOL_BASE_SHAPE,
        target,
        Duration::from_secs(2),
    )
    .await
    .expect("universal standby claim cgroup update + vm.resize must succeed");
    let target_ram = triggered
        .pending_ram_bytes
        .expect("RAM grow must return pending convergence target");
    crate::ch_api::wait_for_memory_actual_size(&ch_sock, target_ram, Duration::from_secs(2))
        .await
        .expect("virtio-mem convergence must succeed");
    let updated_cg = triggered
        .updated_cgroup
        .expect("updated CgroupHandle must be returned");

    assert_eq!(resize_calls.load(Ordering::Acquire), 1);
    assert!(
        resize_observed_updated_cgroup.load(Ordering::Acquire),
        "UpdateCgroup RPC must land on holder BEFORE PUT /api/v1/vm.resize"
    );
    assert_eq!(updated_cg.path, unmounted_worker_path);
    assert_eq!(
        updated_cg.cpu_quota_us,
        u64::from(target.vcpus) * DEFAULT_CPU_PERIOD_US
    );
    assert_eq!(
        updated_cg.memory_max_bytes,
        cgroup_memory_max_bytes(target.memory_mib)
    );
    assert_holder_cgroup_limits(&real_holder_cg_dir, target);
    assert!(!unmounted_worker_path.exists());
    fx.assert_worker_cgroup_root_untouched();

    ch_server.abort();
    fx.bridge
        .teardown_vm(standby_holder_vm_id, Some(1_000))
        .expect("teardown standby");
}

/// Minimal `VmmBackend` for Contract (b) that records `resize()` calls and
/// verifies holder cgroup limits were updated via RPC before `vmm.resize`.
struct HolderContractResizeVmm {
    real_holder_cg_dir: PathBuf,
    unmounted_worker_path: PathBuf,
    expected_pre_resize_limits: Mutex<Option<VmResources>>,
    resize_calls: AtomicUsize,
}

#[async_trait]
impl VmmBackend for HolderContractResizeVmm {
    async fn launch(&self, _spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        unreachable!("Contract (b) inserts a claimed standby directly into the shard")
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
        _receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn send_migration(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        Ok(MigrationTransferStats {
            bytes_transferred: 0,
            transfer_duration_ms: 0,
            sparse_pagemap_enabled: false,
        })
    }

    async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn resize(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        _desired_vcpus: Option<u32>,
        _desired_memory_mib: Option<u32>,
    ) -> Result<(), WorkerError> {
        self.resize_calls.fetch_add(1, Ordering::AcqRel);
        if let Some(expected) = *self
            .expected_pre_resize_limits
            .lock()
            .expect("lock expected_pre_resize_limits")
        {
            assert_holder_cgroup_limits(&self.real_holder_cg_dir, expected);
        }
        assert!(
            !self.unmounted_worker_path.exists(),
            "worker must never touch local cgroupfs during live resize"
        );
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }
}

/// Contract (b): Live `MetalVmManager::resize_vm` on a claimed holder-mode
/// warm standby whose `CgroupHandle.path` is NOT present on the worker Pod's
/// local filesystem must route all cgroup updates via `UpdateCgroup` RPC
/// without hitting local FS `ENOENT`.
#[tokio::test]
async fn contract_b_live_resize_on_claimed_holder_standby_routes_via_update_cgroup_rpc() {
    let fx = SplitPodHolderFixture::start();
    let standby_holder_vm_id = "standby-contract-resize-b";
    let workload_vm_id = "sandbox-claimed-standby-b";
    let initial_res = VmResources {
        vcpus: 2,
        memory_mib: 2_048,
        disk_gib: 32,
    };
    let (sup_pid, real_holder_cg_dir, token) = fx.spawn_standby(standby_holder_vm_id, initial_res);
    let unmounted_worker_path = fx.unmounted_worker_cgroup_path(standby_holder_vm_id);

    let vmm = Arc::new(HolderContractResizeVmm {
        real_holder_cg_dir: real_holder_cg_dir.clone(),
        unmounted_worker_path: unmounted_worker_path.clone(),
        expected_pre_resize_limits: Mutex::new(None),
        resize_calls: AtomicUsize::new(0),
    });

    let state_root = fx.dir.path().join("state");
    let snapshot_root = fx.dir.path().join("snapshots");
    std::fs::create_dir_all(&state_root).expect("state_root");
    std::fs::create_dir_all(&snapshot_root).expect("snapshot_root");
    let manager = MetalVmManager::new(
        WorkerConfig {
            node_name: "metal-split-pod-contract-b".to_owned(),
            state_root: state_root.clone(),
            kernel_path: fx.dir.path().join("vmlinux"),
            snapshot_root,
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 16,
            uid_base: 210_000,
        },
        fx.worker_cgroup_manager(),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm) as Arc<dyn VmmBackend>,
    )
    .expect("create MetalVmManager")
    .with_holder(Arc::clone(&fx.bridge));

    let uid_slot = manager.uid_pool.allocate().expect("allocate uid_slot");
    let vm_state_dir = state_root.join("vms").join(workload_vm_id);
    std::fs::create_dir_all(&vm_state_dir).expect("vm_state_dir");
    let credentials = ScopedVmCredentials::materialize(
        &vm_state_dir,
        "daemon-tok-b",
        "egress-tok-b",
        uid_slot.uid,
        uid_slot.gid,
    )
    .expect("materialize credentials");

    let initial_cgroup = CgroupHandle {
        path: unmounted_worker_path.clone(),
        cpu_quota_us: u64::from(initial_res.vcpus) * DEFAULT_CPU_PERIOD_US,
        cpu_period_us: DEFAULT_CPU_PERIOD_US,
        memory_max_bytes: cgroup_memory_max_bytes(initial_res.memory_mib),
        pids_max: DEFAULT_VMM_PIDS_MAX,
    };
    let record = VmRecord {
        vm_id: workload_vm_id.to_owned(),
        environment_id: "env-contract-b".to_owned(),
        organization_id: "org-contract-b".to_owned(),
        claim_uid: "claim-contract-b".to_owned(),
        incarnation_uid: None,
        operation_generation: 1,
        node_name: "metal-split-pod-contract-b".to_owned(),
        phase: VmPhase::Running,
        resources: initial_res,
        burst_vcpus: None,
        uid: uid_slot.uid,
        gid: uid_slot.gid,
        cgroup_path: unmounted_worker_path.display().to_string(),
        netns_name: "cw-test-b".to_owned(),
        guest_ip: "10.200.0.10".to_owned(),
        virtual_ip: Ipv4Addr::new(10, 200, 0, 10),
        worker_ip: None,
        tenant_vni: 10,
        migration_epoch: 1,
        daemon_addr: "10.200.0.10:7777".to_owned(),
        ssh_addr: "10.200.0.10:22".to_owned(),
        shared_memory_disabled: true,
        pagemap_verified: true,
        image_digest: None,
        image_ref: None,
        created_at: OffsetDateTime::now_utc(),
        stopped_at: None,
        inline_bound: true,
        inline_interception: None,
        host_public_key_openssh: None,
        defaults_generation: None,
        daemon_ready: true,
        restore_generation: None,
        confidential: false,
        dedicated_cpu: true,
        nested_kvm: false,
        vmm_backend: Default::default(),
        desired_resources: None,
        transport_zone: None,
        direct_udp_endpoint: None,
    };

    manager
        .vcpu_accounting
        .record_adopted(initial_res.vcpus, true);
    manager
        .used_memory_mib
        .fetch_add(initial_res.memory_mib, Ordering::AcqRel);
    {
        let mut shard = manager
            .shard_for(workload_vm_id)
            .lock()
            .expect("lock shard");
        shard.insert(
            workload_vm_id.to_owned(),
            ShardSlot::Ready(Box::new(ManagedVm {
                record,
                uid_slot,
                cgroup: initial_cgroup,
                baseline_cpu_quota_us: u64::from(initial_res.vcpus) * DEFAULT_CPU_PERIOD_US,
                throttled_cpu_percent: None,
                quarantined: false,
                netns: None,
                vmm: Some(VmmHandle {
                    pid: sup_pid,
                    api_socket: fx.dir.path().join("ch-b.sock"),
                }),
                credentials,
                vm_state_dir,
                launch_mode: LaunchMode::ColdBoot,
                pending_migration: None,
                uffd_session: None,
                restore_generation: None,
                stopping: false,
                replacing: false,
                dedicated_cpu: true,
                confidential: None,
                direct_sleep: DirectSleepTracker::default(),
                api_proxy: None,
                direct_udp: None,
                balloon_target_mib: 0,
                last_fstrim_at: None,
                last_fstrim_io_sample: None,
                holder_vm_id: Some(standby_holder_vm_id.to_owned()),
                holder_vm_token: Some(token),
                supervisor_pid: Some(sup_pid),
                supervisor_start_ticks: Some(1),
                launcher_pid: None,
                launcher_start_ticks: None,
                ch_start_ticks: None,
                runtime_dir_name: None,
                net_egress_generation: None,
                adopted_log_fds: None,
            })),
        );
    }

    // 1. Live grow 2c/2048M -> 4c/4096M: UpdateCgroup must apply 4c/4096M on
    //    the holder BEFORE vmm.resize runs, with zero local FS ENOENT.
    let grown = VmResources {
        vcpus: 4,
        memory_mib: 4_096,
        disk_gib: 32,
    };
    *vmm.expected_pre_resize_limits
        .lock()
        .expect("lock expected_pre_resize_limits") = Some(grown);
    let rec = manager
        .resize_vm(
            workload_vm_id,
            ResizeVmRequest {
                vcpus: grown.vcpus,
                memory_mib: grown.memory_mib,
                expected_incarnation_uid: None,
            },
        )
        .await
        .expect("live grow resize on claimed holder standby must route via UpdateCgroup RPC");
    assert_eq!(rec.resources, grown);
    assert_eq!(vmm.resize_calls.load(Ordering::Acquire), 1);
    assert_holder_cgroup_limits(&real_holder_cg_dir, grown);

    // 2. Live shrink 4c/4096M -> 2c/1024M: UpdateCgroup must lower limits on
    //    the holder AFTER vmm.resize runs, still never touching local cgroupfs.
    let shrunk = VmResources {
        vcpus: 2,
        memory_mib: 1_024,
        disk_gib: 32,
    };
    *vmm.expected_pre_resize_limits
        .lock()
        .expect("lock expected_pre_resize_limits") = Some(grown);
    let rec = manager
        .resize_vm(
            workload_vm_id,
            ResizeVmRequest {
                vcpus: shrunk.vcpus,
                memory_mib: shrunk.memory_mib,
                expected_incarnation_uid: None,
            },
        )
        .await
        .expect("live shrink resize on claimed holder standby must route via UpdateCgroup RPC");
    assert_eq!(rec.resources, shrunk);
    assert_eq!(vmm.resize_calls.load(Ordering::Acquire), 2);
    assert_holder_cgroup_limits(&real_holder_cg_dir, shrunk);

    assert!(!unmounted_worker_path.exists());
    fx.assert_worker_cgroup_root_untouched();

    fx.bridge
        .teardown_vm(standby_holder_vm_id, Some(1_000))
        .expect("teardown standby");
}

/// Contract (c): Two fresh `WarmPoolState` instances (simulating a worker
/// restart after adopting existing VMs) must never collide on
/// `<state_root>/r/w*` engine-root directories, and `prepare_engine_root_dir`
/// must fail closed on `AlreadyExists`.
#[test]
fn contract_c_warm_pool_restart_engine_root_isolation_and_fail_closed_already_exists() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_root = dir.path().join("state");

    // Simulate two independent worker incarnations starting from fresh state.
    let pool_before_restart = WarmPoolState::new_for_test(210_000);
    let pool_after_restart = WarmPoolState::new_for_test(210_000);

    let mut before_names = HashSet::new();
    let mut after_names = HashSet::new();
    for _ in 0..64 {
        let name_a = pool_before_restart.allocate_standby_engine_root_name();
        let name_b = pool_after_restart.allocate_standby_engine_root_name();
        for name in [&name_a, &name_b] {
            assert!(
                name.starts_with('w') && name.len() == 13,
                "engine-root name must stay compact w<12-hex> for sun_path headroom, got {name}"
            );
        }
        assert!(
            before_names.insert(name_a),
            "intra-process standby engine-root name collision"
        );
        assert!(
            after_names.insert(name_b),
            "post-restart standby engine-root name collision"
        );
    }
    assert!(
        before_names.is_disjoint(&after_names),
        "fresh WarmPoolState after worker restart must never collide with pre-restart w* dirs"
    );

    let backend = HostedGuestVmmBackend::new_for_test(&state_root);
    let dir_name = pool_before_restart.allocate_standby_engine_root_name();
    let engine_root = state_root.join("r").join(&dir_name);
    // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
    let uid = unsafe { libc::geteuid() };
    // SAFETY: `getegid` has no preconditions and cannot fail on Linux.
    let gid = unsafe { libc::getegid() };

    backend
        .prepare_engine_root_dir(&engine_root, uid, gid)
        .expect("initial prepare_engine_root_dir must succeed");
    assert!(engine_root.is_dir());

    let err = backend
        .prepare_engine_root_dir(&engine_root, uid, gid)
        .expect_err("prepare_engine_root_dir must fail closed on AlreadyExists");
    let msg = err.to_string();
    assert!(
        msg.contains("File exists") || msg.contains("AlreadyExists"),
        "expected AlreadyExists error, got: {msg}"
    );
}

/// Contract (d): `ProvisioningGuard::drop` after holder launch must hold
/// `uid_slot` until async holder teardown completes (never releasing the UID
/// synchronously while the VM is still alive in the holder), release it once
/// teardown succeeds, and quarantine it if holder teardown fails.
#[tokio::test]
async fn contract_d_provisioning_guard_drop_holds_uid_slot_until_async_holder_teardown_completes() {
    let mut fx = SplitPodHolderFixture::start();
    let standby_holder_vm_id = "standby-contract-guard-d";
    let base_res = VmResources {
        vcpus: 1,
        memory_mib: 1_024,
        disk_gib: 32,
    };
    let (sup_pid, _real_cg, _token) = fx.spawn_standby(standby_holder_vm_id, base_res);

    // Single-slot UidPool (`max_vms: 1`) makes early release vs deferred
    // release directly observable via `uid_pool.allocate()`.
    let manager = MetalVmManager::new(
        WorkerConfig {
            node_name: "metal-split-pod-contract-d".to_owned(),
            state_root: fx.dir.path().join("state-d"),
            kernel_path: fx.dir.path().join("vmlinux"),
            snapshot_root: fx.dir.path().join("snapshots-d"),
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 1,
            uid_base: 215_000,
        },
        Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::default()),
    )
    .expect("manager")
    .with_holder(Arc::clone(&fx.bridge));

    let uid_slot = manager.uid_pool.allocate().expect("allocate sole uid_slot");
    let original_uid = uid_slot.uid;
    {
        let mut guard = ProvisioningGuard::new(&manager, "sandbox-aborted-d".to_owned());
        guard.slot_reserved = false;
        guard.uid_slot = Some(uid_slot);
        guard.launched_vmm = Some(VmmHandle {
            pid: sup_pid,
            api_socket: fx.dir.path().join("ch-d.sock"),
        });
        guard.holder_vm_id = Some(standby_holder_vm_id.to_owned());
        // Drop without defusing on a Tokio runtime: schedules async holder
        // teardown and transfers `uid_slot` into the teardown task.
    }

    // Immediately after Drop (before yielding to the current_thread executor):
    // the VM is still alive in the holder AND `uid_slot` MUST still be held.
    let status_before_yield = fx
        .bridge
        .vm_status(standby_holder_vm_id)
        .expect("vm_status before teardown task runs");
    assert!(
        status_before_yield.alive,
        "precondition: holder VM is still alive before async teardown runs"
    );
    assert!(
        manager.uid_pool.allocate().is_err(),
        "ProvisioningGuard::drop must NOT release uid_slot while holder VM is still alive"
    );

    // Yield and wait for the spawned async holder teardown task to complete.
    let deadline = Instant::now() + Duration::from_secs(3);
    let reallocated = loop {
        tokio::task::yield_now().await;
        if let Ok(slot) = manager.uid_pool.allocate() {
            break slot;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for ProvisioningGuard async teardown to release uid_slot"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert_eq!(
        reallocated.uid, original_uid,
        "uid_slot must be returned to the pool once holder teardown succeeds"
    );
    let status_after = fx
        .bridge
        .vm_status(standby_holder_vm_id)
        .expect("vm_status after teardown");
    assert!(
        !status_after.alive,
        "holder VM must already be dead by the time uid_slot is released"
    );
    assert!(
        fx.bridge
            .adopt_inventory()
            .expect("adopt_inventory")
            .vms
            .is_empty(),
        "holder must have zero leaked VMs after ProvisioningGuard rollback"
    );

    // Fail-closed quarantine check: when holder TeardownVm fails (holder
    // unreachable), `uid_slot` must be quarantined and never reallocated.
    fx.stop_server();
    {
        let mut guard = ProvisioningGuard::new(&manager, "sandbox-aborted-d2".to_owned());
        guard.slot_reserved = false;
        guard.uid_slot = Some(reallocated);
        guard.launched_vmm = Some(VmmHandle {
            pid: 999_999,
            api_socket: fx.dir.path().join("ch-d2.sock"),
        });
        guard.holder_vm_id = Some("standby-unreachable-d2".to_owned());
    }
    // Give the async teardown task time to observe the holder RPC error and
    // quarantine the slot.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        manager.uid_pool.allocate().is_err(),
        "failed holder teardown in ProvisioningGuard::drop must quarantine uid_slot"
    );
}

/// Contract (e): Non-warm golden-snapshot restore for a target shape larger
/// than `1c/1G/32G` (`4c/8G/120G`) in split-Pod holder mode spawns its
/// `VmRole::Workload` supervisor with holder cgroup limits already sized to
/// the target shape BEFORE `PUT /api/v1/vm.resize` and
/// `PUT /api/v1/vm.resize-disk`, leaves worker-local cgroupfs untouched, and
/// tears down the holder VM cleanly on rollback so fallback `ColdBoot` can
/// reuse the same `vm_id`.
#[tokio::test]
async fn contract_e_golden_restore_workload_holder_cgroup_and_rollback() {
    let fx = SplitPodHolderFixture::start();
    let vm_id = "sandbox-golden-contract-e";
    let target = VmResources {
        vcpus: 4,
        memory_mib: 8_192,
        disk_gib: 120,
    };

    // 1. Spawn the workload in the real `HolderServer` with target cgroup
    //    limits (mirroring `HostedGuestVmmBackend::spawn_workload_supervisor`
    //    called by `try_restore_golden_snapshot`).
    let spawned = fx
        .bridge
        .spawn_vm(SpawnVmRequest {
            vm_id: vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                env: Vec::new(),
                working_dir: fx.dir.path().to_path_buf(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: Some(CgroupLimits {
                cpu_quota_us: u64::from(target.vcpus) * DEFAULT_CPU_PERIOD_US,
                cpu_period_us: DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: cgroup_memory_max_bytes(target.memory_mib),
                memory_high_bytes: Some(cgroup_memory_high_bytes(target.memory_mib)),
                pids_max: DEFAULT_VMM_PIDS_MAX,
                io_weight: None,
            }),
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("spawn golden-restore workload in holder");
    let real_holder_cg_dir = spawned
        .cgroup_path
        .expect("holder must create per-VM cgroup for golden-restore workload");
    assert!(real_holder_cg_dir.starts_with(&fx.holder_cgroup_root));
    assert_holder_cgroup_limits(&real_holder_cg_dir, target);

    // 2. Drive `resize_standby_for_claim` (the exact post-restore resize path
    //    in `try_restore_golden_snapshot`) from `UNIVERSAL_WARM_POOL_BASE_SHAPE`
    //    (1c/1G/32G) up to `target` (4c/8G/120G) against a mock CH API socket,
    //    asserting holder cgroupfs ALREADY holds target limits on both
    //    `vm.resize` and `vm.resize-disk`.
    let ch_sock = fx.dir.path().join("ch-golden-e.sock");
    let listener = UnixListener::bind(&ch_sock).expect("bind mock CH socket");
    let compute_resized = Arc::new(AtomicBool::new(false));
    let disk_resized = Arc::new(AtomicBool::new(false));
    let real_cg_srv = real_holder_cg_dir.clone();
    let compute_srv = Arc::clone(&compute_resized);
    let disk_srv = Arc::clone(&disk_resized);

    let ch_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let real_cg = real_cg_srv.clone();
            let compute = Arc::clone(&compute_srv);
            let disk = Arc::clone(&disk_srv);
            tokio::spawn(async move {
                let mut buf = vec![0_u8; 4096];
                while let Ok(n) = stream.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("PUT /api/v1/vm.resize ") {
                        assert_holder_cgroup_limits(&real_cg, target);
                        compute.store(true, Ordering::Release);
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    } else if req.starts_with("PUT /api/v1/vm.resize-disk ") {
                        assert_holder_cgroup_limits(&real_cg, target);
                        disk.store(true, Ordering::Release);
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    } else if req.starts_with("GET /api/v1/vm.info ") {
                        let target_bytes = u64::from(target.memory_mib) * 1024 * 1024;
                        let payload =
                            format!(r#"{{"state":"Running","memory_actual_size":{target_bytes}}}"#);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                            payload.len(),
                            payload
                        );
                        let _ = stream.write_all(resp.as_bytes()).await;
                    }
                }
            });
        }
    });

    crate::hosted_guest_warm_pool::resize_standby_for_claim(
        &ch_sock,
        UNIVERSAL_WARM_POOL_BASE_SHAPE,
        target,
        Duration::from_secs(2),
    )
    .await
    .expect("golden-restore compute + disk resize must succeed under holder cgroup");

    assert!(
        compute_resized.load(Ordering::Acquire),
        "golden restore to 4c/8G must invoke PUT /api/v1/vm.resize"
    );
    assert!(
        disk_resized.load(Ordering::Acquire),
        "golden restore to 120G must invoke PUT /api/v1/vm.resize-disk"
    );
    fx.assert_worker_cgroup_root_untouched();

    ch_server.abort();

    // 3. Simulate rollback teardown after a failed golden restore: holder
    //    teardown must complete cleanly and leave zero leaked VMs so fallback
    //    ColdBoot can immediately reuse `vm_id`.
    fx.bridge
        .teardown_vm_async(vm_id.to_owned(), Some(1_000))
        .await
        .expect("holder teardown on golden-restore rollback");
    assert!(
        fx.bridge
            .adopt_inventory()
            .expect("adopt_inventory")
            .vms
            .is_empty(),
        "holder must have zero leaked VMs after golden-restore rollback"
    );
    let cold_fallback = fx
        .bridge
        .spawn_vm(SpawnVmRequest {
            vm_id: vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                env: Vec::new(),
                working_dir: fx.dir.path().to_path_buf(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: Some(CgroupLimits {
                cpu_quota_us: u64::from(target.vcpus) * DEFAULT_CPU_PERIOD_US,
                cpu_period_us: DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: cgroup_memory_max_bytes(target.memory_mib),
                memory_high_bytes: Some(cgroup_memory_high_bytes(target.memory_mib)),
                pids_max: DEFAULT_VMM_PIDS_MAX,
                io_weight: None,
            }),
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("fallback ColdBoot must cleanly reuse vm_id after golden-restore teardown");
    assert!(cold_fallback.supervisor_pid > 0);
    fx.bridge
        .teardown_vm(vm_id, Some(1_000))
        .expect("teardown fallback cold boot");
}

/// Contract (f): Split-Pod Hibernate -> Restore via `HolderBridge` +
/// `stop_supervisor_child_with_timeout(..., 360 s)`.
///
/// Proves across a real `HolderServer` boundary that:
/// 1. `TeardownVm` delivers `SIGTERM` only to the supervisor while keeping the
///    companion VMM netns launcher alive until the supervisor finishes
///    capturing the hibernate checkpoint and flushing disk state.
/// 2. Concurrent `HolderBridge::ping` succeeds immediately while the 360 s
///    hibernate teardown is in flight (no shared-mutex head-of-line blocking).
/// 3. The companion launcher is cleanly reaped after supervisor exit with zero
///    leaked inventory, and a subsequent restore launch observes preserved
///    checkpoint RAM + `/tmp` + `/dev/shm` + disk state.
#[tokio::test]
async fn contract_f_split_pod_hibernate_teardown_preserves_launcher_state_for_restore() {
    use crate::hosted_guest_launcher::{SupervisorChild, stop_supervisor_child_with_timeout};

    let fx = SplitPodHolderFixture::start();
    let engine_root = fx.dir.path().join("engine-hib-f");
    let ckpt_dir = engine_root.join("checkpoints");
    std::fs::create_dir_all(&ckpt_dir).expect("create checkpoints dir");

    let sup_ready = fx.dir.path().join("sup-f.ready");
    let launcher_ready = fx.dir.path().join("launcher-f.ready");
    let launcher_alive = fx.dir.path().join("launcher-f.alive");
    let launcher_killed_early = fx.dir.path().join("launcher-f.killed_early");
    let sup_exiting = fx.dir.path().join("sup-f.exiting");
    let ckpt_mem = ckpt_dir.join("memory.bin");
    let disk_state = engine_root.join("state.raw");
    let hib_record = ckpt_dir.join("hibernate-record.json");
    let restore_verified = fx.dir.path().join("restore-f.verified");

    // Companion launcher simulates `__metal-vmm-launcher` + Cloud Hypervisor
    // (`PR_SET_PDEATHSIG(SIGKILL)`): if SIGTERM arrives before supervisor sets
    // `sup_exiting`, it records `launcher_killed_early` and drops `launcher_alive`.
    let launcher_script = format!(
        "touch '{ready}' '{alive}'; \
         trap \"if [ ! -f '{sup_exiting}' ]; then touch '{early}'; fi; rm -f '{alive}'; exit 0\" TERM; \
         while :; do sleep 0.05; done",
        ready = launcher_ready.display(),
        alive = launcher_alive.display(),
        sup_exiting = sup_exiting.display(),
        early = launcher_killed_early.display(),
    );

    // Supervisor simulates `__metal-hosted-supervisor` armed for hibernate:
    // on SIGTERM, it takes 350 ms to snapshot RAM + flush disk while verifying
    // the companion VMM launcher is still alive, writes the checkpoint files,
    // emits `vm-hibernate-record`, marks `sup_exiting`, and exits 0.
    let sup_script = format!(
        "touch '{ready}'; \
         trap \"sleep 0.35; \
               if [ -f '{alive}' ]; then \
                 printf 'pid=ALIVE tmp=OK shm=OK' > '{mem}'; \
                 printf 'disk=OK' > '{disk}'; \
                 printf '{{\\\"event\\\":\\\"hibernated\\\",\\\"restore_generation\\\":1}}' > '{rec}'; \
               fi; \
               touch '{sup_exiting}'; exit 0\" TERM; \
         while :; do sleep 0.05; done",
        ready = sup_ready.display(),
        alive = launcher_alive.display(),
        mem = ckpt_mem.display(),
        disk = disk_state.display(),
        rec = hib_record.display(),
        sup_exiting = sup_exiting.display(),
    );

    let vm_id = "sandbox-hibernate-contract-f";
    let spawned = fx
        .bridge
        .spawn_vm(SpawnVmRequest {
            vm_id: vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), sup_script],
                env: Vec::new(),
                working_dir: engine_root.clone(),
                uid: None,
                gid: None,
            },
            launcher: Some(ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), launcher_script],
                env: Vec::new(),
                working_dir: engine_root.clone(),
                uid: None,
                gid: None,
            }),
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("spawn hibernate workload in holder");

    let ready_deadline = Instant::now() + Duration::from_secs(3);
    while (!sup_ready.exists() || !launcher_ready.exists()) && Instant::now() < ready_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(sup_ready.exists(), "supervisor did not arm TERM trap");
    assert!(launcher_ready.exists(), "launcher did not arm TERM trap");

    let metadata = HolderVmMetadata {
        holder_vm_id: None,
        holder_vm_token: spawned.holder_vm_token,
        supervisor_pid: spawned.supervisor_pid,
        supervisor_start_ticks: spawned.supervisor_start_ticks,
        launcher_pid: spawned.launcher_pid,
        launcher_start_ticks: spawned.launcher_start_ticks,
        cgroup_path: spawned.cgroup_path,
    };
    let child = SupervisorChild::from_holder_for_test(
        Arc::clone(&fx.bridge),
        vm_id.to_owned(),
        metadata,
        None,
        None,
    );

    // Run production `stop_supervisor_child_with_timeout` with the full 360 s
    // hibernate timeout while concurrently pinging the holder through the same
    // `HolderBridge` to prove zero shared-mutex head-of-line blocking.
    let stop_task = tokio::spawn(stop_supervisor_child_with_timeout(
        child,
        Duration::from_secs(360),
    ));
    tokio::time::sleep(Duration::from_millis(80)).await;
    let ping_bridge = Arc::clone(&fx.bridge);
    let ping_started = Instant::now();
    let ping_resp = tokio::task::spawn_blocking(move || ping_bridge.ping())
        .await
        .expect("ping task join")
        .expect("concurrent HolderBridge::ping during hibernate teardown");
    let ping_elapsed = ping_started.elapsed();
    assert!(ping_resp.ready);
    assert!(
        ping_elapsed < Duration::from_millis(200),
        "HolderBridge::teardown_vm must not stall concurrent RPCs (ping took {ping_elapsed:?})"
    );

    let stopped = stop_task.await.expect("stop task join");
    assert!(
        stopped,
        "stop_supervisor_child_with_timeout must succeed cleanly on hibernate"
    );
    assert!(
        !launcher_killed_early.exists(),
        "companion VMM launcher must NEVER receive SIGTERM while supervisor is still hibernating"
    );
    assert!(
        !launcher_alive.exists(),
        "companion VMM launcher must be reaped after supervisor exits"
    );
    assert_eq!(
        std::fs::read_to_string(&ckpt_mem).unwrap_or_default(),
        "pid=ALIVE tmp=OK shm=OK",
        "hibernate RAM/tmp/shm checkpoint must be preserved"
    );
    assert_eq!(
        std::fs::read_to_string(&disk_state).unwrap_or_default(),
        "disk=OK",
        "flushed workspace disk state must be preserved"
    );
    assert!(
        std::fs::read_to_string(&hib_record)
            .unwrap_or_default()
            .contains("\"hibernated\""),
        "hibernate-record.json must record hibernated event"
    );
    assert!(
        fx.bridge
            .adopt_inventory()
            .expect("adopt_inventory after hibernate")
            .vms
            .is_empty(),
        "holder inventory must be empty after hibernate teardown"
    );

    // Phase 2 (Restore): spawn the restored VM in the same holder + engine_root
    // and verify it observes the preserved checkpoint and disk state rather
    // than falling back to cold boot.
    let restore_script = format!(
        "if [ -f '{rec}' ] && [ \"$(cat '{mem}')\" = 'pid=ALIVE tmp=OK shm=OK' ] \
            && [ \"$(cat '{disk}')\" = 'disk=OK' ]; then \
           printf 'restored=OK' > '{out}'; \
         fi; \
         sleep 30",
        rec = hib_record.display(),
        mem = ckpt_mem.display(),
        disk = disk_state.display(),
        out = restore_verified.display(),
    );
    fx.bridge
        .spawn_vm(SpawnVmRequest {
            vm_id: vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), restore_script],
                env: Vec::new(),
                working_dir: engine_root,
                uid: None,
                gid: None,
            },
            launcher: Some(ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                env: Vec::new(),
                working_dir: fx.dir.path().to_path_buf(),
                uid: None,
                gid: None,
            }),
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("spawn restored workload in holder");

    let restore_deadline = Instant::now() + Duration::from_secs(3);
    while !restore_verified.exists() && Instant::now() < restore_deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        std::fs::read_to_string(&restore_verified).unwrap_or_default(),
        "restored=OK",
        "restored VM must observe preserved hibernate checkpoint and disk state"
    );

    fx.bridge
        .teardown_vm(vm_id, Some(0))
        .expect("cleanup restored vm");
}

/// Contract (g): Split-Pod holder warm-standby `virtio-blk` persistent volume
/// hot-attach (`PUT /api/v1/vm.add-disk`) and synchronous teardown cleanup
/// (#9197).
///
/// Proves end-to-end across a real `cw-metal-holder` UDS server + `VolumeStore`
/// + `ChApiClient::add_volume_disk` that:
/// 1. Persistent volumes are hard-linked into the standby's private
///    `<engine_root>/volumes/<id>.raw` directory (never exposing shared
///    `<state_root>/volumes` to `vm.add-disk` or Landlock).
/// 2. `ChApiClient::add_volume_disk` accepts `<engine_root>/volumes/<id>.raw`
///    and rejects `<state_root>/volumes/<id>.raw` outside the per-VM boundary.
/// 3. Writes through the hot-attached path persist to canonical
///    `<state_root>/volumes/<id>.raw` (same inode, `nlink == 2`).
/// 4. On holder `TeardownVm` + `cleanup_staged_warm_attach_volumes` +
///    `VolumeStore::detach_all_for_vm`, the holder exits cleanly, the per-VM
///    hard link is unlinked synchronously (`nlink == 1`), canonical bytes stay
///    intact, and the volume can immediately be reattached to a second VM.
#[tokio::test]
async fn split_pod_holder_warm_volume_hot_attach_and_teardown_cleanup() {
    use std::os::unix::fs::MetadataExt as _;

    let fx = SplitPodHolderFixture::start();
    let state_root = fx.dir.path().join("state");
    std::fs::create_dir_all(&state_root).expect("create state_root");

    let store = crate::volumes::VolumeStore::new(&state_root, None).expect("init VolumeStore");
    store
        .ensure_volume(&crate::volumes::EnsureVolumeRequest {
            volume_id: "vol-hot-1".to_owned(),
            organization_id: "org-test".to_owned(),
            size_gib: 1,
            source_volume_id: None,
        })
        .expect("ensure persistent volume");

    let vm1_state_dir = state_root.join("vms/vm-hot-1");
    std::fs::create_dir_all(&vm1_state_dir).expect("create vm1 state dir");
    let uid = crate::fs_guard::current_euid();
    let prepared = store
        .attach_for_vm(
            "vm-hot-1",
            &vm1_state_dir,
            0,
            "vol-hot-1",
            "org-test",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            uid,
            uid,
        )
        .expect("attach volume to vm-hot-1");
    let canonical_path = state_root.join("volumes/vol-hot-1.raw");
    assert_eq!(prepared.host_path, canonical_path);
    assert_eq!(
        std::fs::symlink_metadata(&canonical_path)
            .expect("canonical stat")
            .nlink(),
        1
    );

    // Spawn a real holder-mode warm standby with its own private engine_root
    // and private `<engine_root>/volumes` directory.
    let standby_engine_root = state_root.join("r/w0-hotvol1");
    std::fs::create_dir_all(&standby_engine_root).expect("create standby engine_root");
    let hotplug_dir =
        crate::hosted_guest_volumes::prepare_vm_hotplug_volumes_dir(&standby_engine_root, uid, uid)
            .expect("prepare per-VM hotplug volumes dir");

    let holder_vm_id = "standby-hot-vol-1";
    let (_pid, _cg_path, _returned_id) = fx.spawn_standby(
        holder_vm_id,
        VmResources {
            vcpus: UNIVERSAL_WARM_POOL_BASE_SHAPE.vcpus,
            memory_mib: UNIVERSAL_WARM_POOL_BASE_SHAPE.memory_mib,
            disk_gib: UNIVERSAL_WARM_POOL_BASE_SHAPE.disk_gib,
        },
    );

    let extra_volumes = vec![crate::vmm::VmmExtraVolume {
        volume_id: prepared.volume_id.clone(),
        host_path: prepared.host_path.clone(),
        serial: prepared.serial.clone(),
        mount_path: prepared.mount_path.clone(),
        read_only: prepared.read_only,
        direct_io: prepared.direct_io,
    }];
    let staged = crate::hosted_guest_volumes::stage_warm_attach_volumes(
        &extra_volumes,
        &state_root.join("volumes"),
        &standby_engine_root,
        uid,
        uid,
    )
    .expect("stage persistent volume into private standby hotplug dir");
    assert_eq!(staged.len(), 1);
    assert_eq!(staged[0].path, hotplug_dir.join("vol-hot-1.raw"));
    assert_eq!(
        std::fs::symlink_metadata(&canonical_path)
            .expect("canonical stat after stage")
            .nlink(),
        2,
        "staged hard link must share inode with canonical volume"
    );

    // Serve a mock Cloud Hypervisor API socket capturing `PUT /api/v1/vm.add-disk`.
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&standby_engine_root, std::fs::Permissions::from_mode(0o700))
        .expect("chmod standby engine_root 0700");
    let ch_api_sock = standby_engine_root.join("ch-api.sock");
    let listener = UnixListener::bind(&ch_api_sock).expect("bind mock CH API socket");
    std::fs::set_permissions(&ch_api_sock, std::fs::Permissions::from_mode(0o600))
        .expect("chmod mock CH API socket 0600");
    let captured_req = Arc::new(Mutex::new(String::new()));
    let captured_req_bg = Arc::clone(&captured_req);
    let server_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap_or(0);
            *captured_req_bg.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    let ch_client =
        codewire_local_vmm::ch_api::ChApiClient::new(&ch_api_sock).expect("create ChApiClient");
    // Fail-closed: attempting to hotplug the shared `<state_root>/volumes` path
    // against the per-VM `<engine_root>/volumes` allowlist must be refused.
    let shared_disk = codewire_local_vmm::cloud_hypervisor::ExtraVolumeDisk {
        path: canonical_path.clone(),
        serial: "CWVOL0".to_owned(),
        mount_path: "/mnt/data".to_owned(),
        read_only: false,
        direct: false,
    };
    assert!(
        ch_client
            .add_volume_disk(&shared_disk, 0, &hotplug_dir)
            .await
            .is_err(),
        "vm.add-disk must reject canonical shared-dir path outside per-VM hotplug dir"
    );

    // Hot-attaching the staged per-VM hard-linked path succeeds.
    ch_client
        .add_volume_disk(&staged[0], 0, &hotplug_dir)
        .await
        .expect("vm.add-disk must accept staged per-VM volume path");
    server_task.await.expect("mock CH server task");

    let req_text = captured_req.lock().unwrap().clone();
    assert!(
        req_text.starts_with("PUT /api/v1/vm.add-disk HTTP/1.1\r\n"),
        "expected PUT /api/v1/vm.add-disk request, got: {req_text}"
    );
    assert!(
        req_text.contains(&staged[0].path.to_string_lossy().into_owned()),
        "vm.add-disk payload must reference per-VM staged volume path"
    );
    assert!(
        req_text.contains("\"lock_granularity\":\"Full\""),
        "vm.add-disk payload must preserve lock_granularity=Full"
    );

    // Simulate guest block writes via the staged hard-linked path.
    {
        use std::io::{Seek as _, SeekFrom, Write as _};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&staged[0].path)
            .expect("open staged volume for write");
        f.seek(SeekFrom::Start(0)).unwrap();
        f.write_all(b"HOT-ATTACH-PERSISTED").unwrap();
        f.sync_all().unwrap();
    }

    // Teardown holder VM, synchronously clean up staged hard links, and detach.
    fx.bridge
        .teardown_vm(holder_vm_id, Some(0))
        .expect("teardown holder standby");
    assert!(
        fx.bridge
            .adopt_inventory()
            .expect("adopt_inventory after teardown")
            .vms
            .is_empty(),
        "holder inventory must be empty after teardown"
    );
    crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(&standby_engine_root);
    assert!(
        !staged[0].path.exists(),
        "staged per-VM hard link must be unlinked synchronously on teardown"
    );
    assert_eq!(
        std::fs::symlink_metadata(&canonical_path)
            .expect("canonical stat after teardown")
            .nlink(),
        1,
        "canonical volume nlink must drop back to 1 after teardown cleanup"
    );
    store.detach_all_for_vm("vm-hot-1");

    // Reattach immediately to a second VM and verify persisted bytes survived.
    let vm2_state_dir = state_root.join("vms/vm-hot-2");
    std::fs::create_dir_all(&vm2_state_dir).expect("create vm2 state dir");
    let reattached = store
        .attach_for_vm(
            "vm-hot-2",
            &vm2_state_dir,
            0,
            "vol-hot-1",
            "org-test",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            uid,
            uid,
        )
        .expect("reattach volume to vm-hot-2 after teardown");
    let mut persisted = [0u8; 20];
    {
        use std::io::Read as _;
        std::fs::File::open(&reattached.host_path)
            .expect("open reattached volume")
            .read_exact(&mut persisted)
            .expect("read persisted bytes");
    }
    assert_eq!(&persisted, b"HOT-ATTACH-PERSISTED");
    store.detach_all_for_vm("vm-hot-2");
}

/// Contract (h): `ProvisioningGuard::drop` after `vmm.launch()` must NOT call
/// `volumes.detach_all_for_vm()` synchronously while `vmm.destroy()` runs in
/// the spawned async teardown task; detach must run strictly AFTER
/// `vmm.destroy()` (and its `cleanup_staged_warm_attach_volumes`) completes.
#[tokio::test]
async fn contract_h_provisioning_guard_drop_detaches_volumes_after_vmm_destroy() {
    use std::os::unix::fs::MetadataExt as _;

    struct BarrierDestroyVmm {
        engine_root: PathBuf,
        destroy_entered: Arc<tokio::sync::Notify>,
        allow_destroy_finish: Arc<tokio::sync::Notify>,
        volumes_slot: Arc<Mutex<Option<Arc<crate::volumes::VolumeStore>>>>,
        observed_attached_during_destroy: Arc<AtomicBool>,
        observed_nlink_before_cleanup: Arc<AtomicUsize>,
        canonical_path: PathBuf,
    }

    #[async_trait]
    impl VmmBackend for BarrierDestroyVmm {
        async fn launch(&self, _spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            unreachable!("not used in contract_h")
        }

        async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn destroy(&self, vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            self.destroy_entered.notify_one();
            self.allow_destroy_finish.notified().await;
            let attached_now = self
                .volumes_slot
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|v| v.has_attached_volumes_for_vm(vm_id));
            self.observed_attached_during_destroy
                .store(attached_now, Ordering::Release);
            let nlink_before = std::fs::symlink_metadata(&self.canonical_path)
                .map(|m| usize::try_from(m.nlink()).unwrap_or(0))
                .unwrap_or(0);
            self.observed_nlink_before_cleanup
                .store(nlink_before, Ordering::Release);
            crate::hosted_guest_volumes::cleanup_staged_warm_attach_volumes(&self.engine_root);
            Ok(())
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
            _snapshot_dir: &Path,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn resize(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _desired_vcpus: Option<u32>,
            _desired_memory_mib: Option<u32>,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: false,
            })
        }

        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _receiver_url: &MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let state_root = dir.path().join("state-h");
    let engine_root = state_root.join("r/w0-guard-h");
    std::fs::create_dir_all(&engine_root).expect("create engine_root");
    let canonical_path = state_root.join("volumes/vol-guard-h.raw");

    let destroy_entered = Arc::new(tokio::sync::Notify::new());
    let allow_destroy_finish = Arc::new(tokio::sync::Notify::new());
    let volumes_slot = Arc::new(Mutex::new(None));
    let observed_attached_during_destroy = Arc::new(AtomicBool::new(false));
    let observed_nlink_before_cleanup = Arc::new(AtomicUsize::new(0));

    let vmm = Arc::new(BarrierDestroyVmm {
        engine_root: engine_root.clone(),
        destroy_entered: Arc::clone(&destroy_entered),
        allow_destroy_finish: Arc::clone(&allow_destroy_finish),
        volumes_slot: Arc::clone(&volumes_slot),
        observed_attached_during_destroy: Arc::clone(&observed_attached_during_destroy),
        observed_nlink_before_cleanup: Arc::clone(&observed_nlink_before_cleanup),
        canonical_path: canonical_path.clone(),
    });

    let manager = MetalVmManager::new(
        WorkerConfig {
            node_name: "metal-split-pod-contract-h".to_owned(),
            state_root: state_root.clone(),
            kernel_path: dir.path().join("vmlinux"),
            snapshot_root: dir.path().join("snapshots-h"),
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 2,
            uid_base: 216_000,
        },
        Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .expect("manager");
    *volumes_slot.lock().unwrap() = Some(Arc::clone(&manager.volumes));

    let vm_id = "sandbox-guard-h";
    let uid = crate::fs_guard::current_euid();
    manager
        .volumes
        .ensure_volume(&crate::volumes::EnsureVolumeRequest {
            volume_id: "vol-guard-h".to_owned(),
            organization_id: "org-test".to_owned(),
            size_gib: 1,
            source_volume_id: None,
        })
        .expect("ensure volume");
    let vm_state_dir = state_root.join("vms").join(vm_id);
    std::fs::create_dir_all(&vm_state_dir).expect("create vm state dir");
    let prepared = manager
        .volumes
        .attach_for_vm(
            vm_id,
            &vm_state_dir,
            0,
            "vol-guard-h",
            "org-test",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            uid,
            uid,
        )
        .expect("attach volume");
    crate::hosted_guest_volumes::prepare_vm_hotplug_volumes_dir(&engine_root, uid, uid)
        .expect("prepare hotplug dir");
    let extra_volumes = vec![crate::vmm::VmmExtraVolume {
        volume_id: prepared.volume_id,
        host_path: prepared.host_path,
        serial: prepared.serial,
        mount_path: prepared.mount_path,
        read_only: prepared.read_only,
        direct_io: prepared.direct_io,
    }];
    let _staged = crate::hosted_guest_volumes::stage_warm_attach_volumes(
        &extra_volumes,
        &state_root.join("volumes"),
        &engine_root,
        uid,
        uid,
    )
    .expect("stage hard link");
    assert_eq!(
        std::fs::symlink_metadata(&canonical_path)
            .expect("stat")
            .nlink(),
        2
    );

    let uid_slot = manager.uid_pool.allocate().expect("allocate uid_slot");
    {
        let mut guard = ProvisioningGuard::new(&manager, vm_id.to_owned());
        guard.slot_reserved = false;
        guard.uid_slot = Some(uid_slot);
        guard.volumes_attached = true;
        guard.launched_vmm = Some(VmmHandle {
            pid: 42_424,
            api_socket: dir.path().join("ch-h.sock"),
        });
    }

    // Wait until async teardown enters vmm.destroy().
    destroy_entered.notified().await;

    // While vmm.destroy() is still in flight, volume MUST remain attached (not
    // detached synchronously in Drop) so no second VM can steal it mid-teardown.
    assert!(
        manager.volumes.has_attached_volumes_for_vm(vm_id),
        "ProvisioningGuard::drop must NOT detach volumes synchronously before vmm.destroy() completes"
    );
    let vm2_state_dir = state_root.join("vms/sandbox-guard-h2");
    std::fs::create_dir_all(&vm2_state_dir).expect("create vm2 state dir");
    assert!(
        matches!(
            manager.volumes.attach_for_vm(
                "sandbox-guard-h2",
                &vm2_state_dir,
                0,
                "vol-guard-h",
                "org-test",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                uid,
                uid,
            ),
            Err(WorkerError::Conflict(_))
        ),
        "volume must stay locked until vmm.destroy() finishes"
    );

    // Release vmm.destroy() so it unlinks staged hard links and returns.
    allow_destroy_finish.notify_one();

    let deadline = Instant::now() + Duration::from_secs(3);
    while manager.volumes.has_attached_volumes_for_vm(vm_id) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for async teardown to detach volumes after vmm.destroy()"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(
        observed_attached_during_destroy.load(Ordering::Acquire),
        "volume must still be attached when vmm.destroy() runs"
    );
    assert_eq!(
        observed_nlink_before_cleanup.load(Ordering::Acquire),
        2,
        "staged hard link must still exist until vmm.destroy() cleans it up"
    );
    assert_eq!(
        std::fs::symlink_metadata(&canonical_path)
            .expect("stat after teardown")
            .nlink(),
        1,
        "canonical volume st_nlink must return to 1 after async teardown"
    );

    // Reattach to a second VM immediately succeeds once teardown completes.
    let reattached = manager
        .volumes
        .attach_for_vm(
            "sandbox-guard-h2",
            &vm2_state_dir,
            0,
            "vol-guard-h",
            "org-test",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            uid,
            uid,
        )
        .expect("reattach volume after async teardown");
    assert_eq!(reattached.volume_id, "vol-guard-h");
    manager.volumes.detach_all_for_vm("sandbox-guard-h2");
}

/// Contract (i): Adopting a live holder VM whose persisted `VmControlManifest`
/// lists `attached_volumes` restores `VolumeStore` ownership so the refreshed
/// manifest retains `attached_volumes`, double-attach is blocked, and
/// `destroy_vm_async` awaits `vmm.destroy()` + `detach_all_for_vm()`
/// synchronously before returning.
#[tokio::test]
async fn contract_i_adopted_vm_restores_attached_volumes_and_takes_sync_teardown() {
    struct DelayedDestroyVmm {
        destroyed: Arc<AtomicBool>,
    }

    #[async_trait]
    impl VmmBackend for DelayedDestroyVmm {
        async fn launch(&self, _spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            unreachable!("not used in contract_i")
        }

        async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            tokio::time::sleep(Duration::from_millis(50)).await;
            self.destroyed.store(true, Ordering::Release);
            Ok(())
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
            _snapshot_dir: &Path,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn resize(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _desired_vcpus: Option<u32>,
            _desired_memory_mib: Option<u32>,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: false,
            })
        }

        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _receiver_url: &MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }

        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }
    }

    let fx = SplitPodHolderFixture::start();
    let state_root = fx.dir.path().join("state-i");
    std::fs::create_dir_all(&state_root).expect("create state_root");

    let vm_id = "sandbox-adopt-vol-i";
    let res = VmResources {
        vcpus: 2,
        memory_mib: 2_048,
        disk_gib: 32,
    };
    let spawned = fx
        .bridge
        .spawn_vm(SpawnVmRequest {
            vm_id: vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                env: Vec::new(),
                working_dir: fx.dir.path().to_path_buf(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: Some(CgroupLimits {
                cpu_quota_us: u64::from(res.vcpus) * DEFAULT_CPU_PERIOD_US,
                cpu_period_us: DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: cgroup_memory_max_bytes(res.memory_mib),
                memory_high_bytes: Some(cgroup_memory_high_bytes(res.memory_mib)),
                pids_max: DEFAULT_VMM_PIDS_MAX,
                io_weight: None,
            }),
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("spawn workload in holder");

    // Mock Cloud Hypervisor `GET /api/v1/vm.info` returning Running state.
    let vm_state_dir = state_root.join("vms").join(vm_id);
    std::fs::create_dir_all(&vm_state_dir).expect("create vm_state_dir");
    let ch_api_socket = vm_state_dir.join("ch.sock");
    let listener = UnixListener::bind(&ch_api_socket).expect("bind mock ch.sock");
    let ch_server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let body = r#"{"state":"Running"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
        }
    });

    // Persist a control manifest for the live workload with an attached volume.
    let manifest_store =
        crate::control_manifest::ControlManifestStore::new(&state_root).expect("manifest store");
    let manifest = crate::control_manifest::VmControlManifest {
        schema_version: crate::control_manifest::CONTROL_MANIFEST_SCHEMA_VERSION,
        vm_id: vm_id.to_owned(),
        environment_id: "env-adopt-i".to_owned(),
        organization_id: "org-test".to_owned(),
        claim_uid: "claim-adopt-i".to_owned(),
        pod_uid: "pod-adopt-i".to_owned(),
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
        ch_pid: None,
        ch_start_ticks: None,
        uid_slot: 0,
        uid: 217_000,
        gid: 217_000,
        vmm_uid: None,
        vmm_gid: None,
        cgroup_path: spawned.cgroup_path.expect("holder cgroup path"),
        netns_path: None,
        ch_api_socket: Some(ch_api_socket),
        vsock_socket: Some(vm_state_dir.join("vsock.sock")),
        disk_path: Some(vm_state_dir.join("workspace.raw")),
        dm_thin_lv: None,
        attached_volumes: vec!["vol-adopt-i".to_owned()],
        runtime_artifact_sha256: None,
        runtime_dir_name: Some("w0-adopt-i".to_owned()),
        resources: res,
        baseline_cpu_quota_us: u64::from(res.vcpus) * DEFAULT_CPU_PERIOD_US,
        throttled_cpu_percent: None,
        quarantined: false,
        balloon_target_mib: 0,
        direct_udp_port: None,
        tenant_vni: 100,
        virtual_ip: Ipv4Addr::new(10, 200, 0, 10),
        credentials: ScopedVmCredentials::materialize(
            &vm_state_dir,
            "d-tok",
            "e-tok",
            crate::fs_guard::current_euid(),
            crate::fs_guard::current_euid(),
        )
        .expect("materialize credentials")
        .persisted_hashes(),
    };
    manifest_store
        .write_atomic(&manifest)
        .expect("persist manifest");

    let destroyed = Arc::new(AtomicBool::new(false));
    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-split-pod-contract-i".to_owned(),
                state_root: state_root.clone(),
                kernel_path: fx.dir.path().join("vmlinux"),
                snapshot_root: fx.dir.path().join("snapshots-i"),
                total_vcpus: 16,
                total_memory_mib: 32_768,
                max_vms: 4,
                uid_base: 217_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(DelayedDestroyVmm {
                destroyed: Arc::clone(&destroyed),
            }),
        )
        .expect("manager")
        .with_holder(Arc::clone(&fx.bridge)),
    );
    manager
        .volumes
        .ensure_volume(&crate::volumes::EnsureVolumeRequest {
            volume_id: "vol-adopt-i".to_owned(),
            organization_id: "org-test".to_owned(),
            size_gib: 1,
            source_volume_id: None,
        })
        .expect("ensure volume");

    let report = manager
        .adopt_from_holder()
        .await
        .expect("adopt_from_holder");
    ch_server.await.expect("mock ch server");
    assert_eq!(report.adopted_vms, vec![vm_id.to_owned()]);

    // 1. VolumeStore must have restored the adopted volume attachment.
    assert!(
        manager.volumes.has_attached_volumes_for_vm(vm_id),
        "adopted VM must restore attached_volumes in VolumeStore"
    );
    assert_eq!(
        manager.volumes.attached_volume_ids_for_vm(vm_id),
        vec!["vol-adopt-i".to_owned()]
    );

    // 2. Re-persisted control manifest on disk must retain attached_volumes.
    let reloaded = manifest_store
        .read(vm_id)
        .expect("read refreshed manifest")
        .expect("manifest exists");
    assert_eq!(reloaded.attached_volumes, vec!["vol-adopt-i".to_owned()]);

    // 3. Double-attach by another VM must fail with Conflict.
    let uid = crate::fs_guard::current_euid();
    let vm2_dir = state_root.join("vms/sandbox-other-i");
    std::fs::create_dir_all(&vm2_dir).expect("create vm2_dir");
    assert!(matches!(
        manager.volumes.attach_for_vm(
            "sandbox-other-i",
            &vm2_dir,
            0,
            "vol-adopt-i",
            "org-test",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            uid,
            uid,
        ),
        Err(WorkerError::Conflict(_))
    ));

    // 3b. Duplicate adoption of an already-tracked live VM must refuse cleanly
    //     WITHOUT detaching the live VM's volumes from VolumeStore.
    let dup_report = manager
        .adopt_from_holder()
        .await
        .expect("duplicate adopt_from_holder");
    assert!(
        dup_report.adopted_vms.is_empty(),
        "duplicate adopt_from_holder must not re-adopt already-live VM"
    );
    assert!(
        manager.volumes.has_attached_volumes_for_vm(vm_id),
        "duplicate adoption MUST NOT detach the live VM's volumes from VolumeStore"
    );
    assert!(
        matches!(
            manager.volumes.attach_for_vm(
                "sandbox-other-i",
                &vm2_dir,
                0,
                "vol-adopt-i",
                "org-test",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                uid,
                uid,
            ),
            Err(WorkerError::Conflict(_))
        ),
        "live VM volume must remain locked after duplicate adoption attempt"
    );

    // 4. destroy_vm_async must take the synchronous teardown path: vmm.destroy()
    //    AND volumes.detach_all_for_vm() must have completed BEFORE it returns.
    let existed = manager
        .destroy_vm_async(vm_id)
        .await
        .expect("destroy adopted vm");
    assert!(existed);
    assert!(
        destroyed.load(Ordering::Acquire),
        "adopted VM with attached volumes must await vmm.destroy() synchronously before destroy_vm_async returns"
    );
    assert!(
        !manager.volumes.has_attached_volumes_for_vm(vm_id),
        "adopted VM volumes must be detached before destroy_vm_async returns"
    );

    // Immediate reattach to another VM succeeds cleanly.
    let reattached = manager
        .volumes
        .attach_for_vm(
            "sandbox-other-i",
            &vm2_dir,
            0,
            "vol-adopt-i",
            "org-test",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            uid,
            uid,
        )
        .expect("reattach volume after sync destroy of adopted VM");
    assert_eq!(reattached.volume_id, "vol-adopt-i");
    manager.volumes.detach_all_for_vm("sandbox-other-i");

    fx.bridge
        .teardown_vm(vm_id, Some(0))
        .expect("cleanup holder process");
}

/// Contract (j): Mid-`launch()` cancellation (after `vm.add-disk` opened/flocked
/// the staged persistent volume inode, BEFORE `vmm.launch()` returns a
/// `VmmHandle`) must NOT release the `VolumeStore` lock synchronously in
/// `ProvisioningGuard::drop` while `SupervisorChild::drop` tears down the VMM
/// asynchronously. The volume stays locked until VMM teardown exits and
/// releases its `flock`, after which an immediate re-attach on another VM
/// succeeds cleanly.
#[tokio::test]
async fn contract_j_mid_launch_cancel_defers_volume_detach_until_dying_vmm_releases_flock() {
    use std::os::unix::fs::MetadataExt as _;

    use crate::hosted_guest_launcher::{AbortedLaunchTeardownMap, SupervisorChild};
    use crate::types::CreateVmRequest;

    // Part 1: Deterministic barrier proving `ProvisioningGuard::drop` (with
    // `launched_vmm == None`) holds `VolumeStore` lock until every aborted
    // launch teardown receiver signals completion.
    struct BarrierAbortedLaunchVmm {
        teardowns: AbortedLaunchTeardownMap,
    }

    #[async_trait]
    impl VmmBackend for BarrierAbortedLaunchVmm {
        async fn launch(&self, _spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            unreachable!("not used in barrier part")
        }
        async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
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
            _snapshot_dir: &Path,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn resize(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _desired_vcpus: Option<u32>,
            _desired_memory_mib: Option<u32>,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: false,
            })
        }
        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _receiver_url: &MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }
        fn take_aborted_launch_teardown(
            &self,
            vm_id: &str,
        ) -> Vec<tokio::sync::oneshot::Receiver<crate::vmm::AbortedLaunchTeardownResult>> {
            self.teardowns
                .lock()
                .unwrap()
                .remove(vm_id)
                .unwrap_or_default()
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let state_root = dir.path().join("state-j1");
    let teardowns: AbortedLaunchTeardownMap = Arc::default();
    let vmm = Arc::new(BarrierAbortedLaunchVmm {
        teardowns: Arc::clone(&teardowns),
    });
    let manager = MetalVmManager::new(
        WorkerConfig {
            node_name: "metal-split-pod-contract-j1".to_owned(),
            state_root: state_root.clone(),
            kernel_path: dir.path().join("vmlinux"),
            snapshot_root: dir.path().join("snapshots-j1"),
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 2,
            uid_base: 217_000,
        },
        Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .expect("manager j1");

    let uid = crate::fs_guard::current_euid();
    manager
        .volumes
        .ensure_volume(&crate::volumes::EnsureVolumeRequest {
            volume_id: "vol-j1".to_owned(),
            organization_id: "org-test".to_owned(),
            size_gib: 1,
            source_volume_id: None,
        })
        .expect("ensure vol-j1");
    let vm1_dir = state_root.join("vms/sandbox-j1");
    let vm2_dir = state_root.join("vms/sandbox-j1-other");
    std::fs::create_dir_all(&vm1_dir).expect("vm1 dir");
    std::fs::create_dir_all(&vm2_dir).expect("vm2 dir");
    manager
        .volumes
        .attach_for_vm(
            "sandbox-j1",
            &vm1_dir,
            0,
            "vol-j1",
            "org-test",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            uid,
            uid,
        )
        .expect("attach vol-j1");

    let (done_tx, done_rx) = tokio::sync::oneshot::channel();
    teardowns
        .lock()
        .unwrap()
        .insert("sandbox-j1".to_owned(), vec![done_rx]);

    let uid_slot = manager.uid_pool.allocate().expect("allocate uid_slot");
    {
        let mut guard = ProvisioningGuard::new(&manager, "sandbox-j1".to_owned());
        guard.slot_reserved = false;
        guard.uid_slot = Some(uid_slot);
        guard.volumes_attached = true;
        // `launched_vmm` stays `None`: simulates cancel mid-`vmm.launch()`.
    }

    // While the aborted launch's VMM teardown is still running, VolumeStore
    // MUST stay locked and reject any concurrent re-attach on another VM.
    tokio::task::yield_now().await;
    assert!(
        manager.volumes.has_attached_volumes_for_vm("sandbox-j1"),
        "ProvisioningGuard::drop must NOT detach volumes synchronously while mid-launch VMM teardown is running"
    );
    assert!(
        matches!(
            manager.volumes.attach_for_vm(
                "sandbox-j1-other",
                &vm2_dir,
                0,
                "vol-j1",
                "org-test",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                uid,
                uid,
            ),
            Err(WorkerError::Conflict(_))
        ),
        "second VM must see Conflict while dying VMM still holds staged volume"
    );

    // Signal confirmed VMM teardown exit; ProvisioningGuard's async task must
    // now release both the VolumeStore lock and the UID slot.
    let _ = done_tx.send(Ok(()));
    let deadline = Instant::now() + Duration::from_secs(3);
    while manager.volumes.has_attached_volumes_for_vm("sandbox-j1") {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for deferred VolumeStore detach after aborted launch teardown"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        manager.quarantined_uid_count(),
        0,
        "confirmed aborted-launch teardown must release uid_slot rather than quarantine it"
    );
    manager
        .volumes
        .attach_for_vm(
            "sandbox-j1-other",
            &vm2_dir,
            0,
            "vol-j1",
            "org-test",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            uid,
            uid,
        )
        .expect("re-attach must succeed once aborted VMM teardown finishes");
    manager.volumes.detach_all_for_vm("sandbox-j1-other");

    // Part 2: End-to-end real SplitPodHolder + `SupervisorChild::drop` + real
    // OS `flock` on the staged hard link inside a cancelled `create_vm` future.
    struct RealHolderMidLaunchCancelVmm {
        holder: Arc<HolderBridge>,
        state_root: PathBuf,
        teardowns: AbortedLaunchTeardownMap,
        flock_acquired: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl VmmBackend for RealHolderMidLaunchCancelVmm {
        async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            let uid = crate::fs_guard::current_euid();
            let engine_root = self.state_root.join("r/w0-cancel-j2");
            std::fs::create_dir_all(&engine_root).expect("create engine_root");
            crate::hosted_guest_volumes::prepare_vm_hotplug_volumes_dir(&engine_root, uid, uid)
                .expect("prepare hotplug dir");
            let volumes_dir = self.state_root.join("volumes");
            let staged = crate::hosted_guest_volumes::stage_warm_attach_volumes(
                &spec.extra_volumes,
                &volumes_dir,
                &engine_root,
                uid,
                uid,
            )
            .expect("stage hard link");
            let _staged_guard =
                crate::hosted_guest_volumes::StagedWarmAttachVolumesGuard::with_owner_rollback(
                    engine_root.clone(),
                    spec.extra_volumes.clone(),
                    volumes_dir,
                    spec.uid_slot.uid,
                    spec.uid_slot.gid,
                );

            let ready_marker = engine_root.join("flock-ready");
            let holder_vm_id = format!("standby-cancel-{}", spec.vm_id);
            let resp = self
                .holder
                .spawn_vm(SpawnVmRequest {
                    vm_id: holder_vm_id.clone(),
                    role: VmRole::Standby,
                    supervisor: ProcessSpec {
                        program: PathBuf::from("/bin/sh"),
                        args: vec![
                            "-c".to_owned(),
                            "exec 9<>\"$1\" && flock -x 9 && touch \"$2\" && exec sleep 30"
                                .to_owned(),
                            "sh".to_owned(),
                            staged[0].path.to_string_lossy().into_owned(),
                            ready_marker.to_string_lossy().into_owned(),
                        ],
                        env: Vec::new(),
                        working_dir: engine_root.clone(),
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
                    runtime_artifact_sha256: None,
                    image_disk_build_id: None,
                })
                .expect("spawn flock-holding holder vm");

            let mut child = SupervisorChild::from_holder_for_test(
                Arc::clone(&self.holder),
                holder_vm_id.clone(),
                crate::holder_client::HolderVmMetadata {
                    holder_vm_id: Some(holder_vm_id),
                    holder_vm_token: resp.holder_vm_token,
                    supervisor_pid: resp.supervisor_pid,
                    supervisor_start_ticks: resp.supervisor_start_ticks,
                    launcher_pid: resp.launcher_pid,
                    launcher_start_ticks: resp.launcher_start_ticks,
                    cgroup_path: resp.cgroup_path,
                },
                None,
                None,
            );
            child.arm_drop_teardown_for_test();
            child.bind_aborted_launch_teardown(
                spec.vm_id.clone(),
                Arc::clone(&self.teardowns),
                None,
            );

            // Wait until the holder process actually holds `flock(LOCK_EX)` on
            // the staged volume inode before signaling readiness for cancel.
            let deadline = Instant::now() + Duration::from_secs(5);
            while !ready_marker.exists() {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for holder process to acquire flock"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            self.flock_acquired.notify_one();

            // Hang mid-launch so the caller cancels `create_vm` before
            // `launch()` ever returns a `VmmHandle`.
            let _keep_alive = child;
            std::future::pending::<()>().await;
            unreachable!()
        }
        async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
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
            _snapshot_dir: &Path,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn resize(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _desired_vcpus: Option<u32>,
            _desired_memory_mib: Option<u32>,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: false,
            })
        }
        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _receiver_url: &MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }
        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }
        fn uses_host_disk_artifact(&self) -> bool {
            false
        }
        fn take_aborted_launch_teardown(
            &self,
            vm_id: &str,
        ) -> Vec<tokio::sync::oneshot::Receiver<crate::vmm::AbortedLaunchTeardownResult>> {
            self.teardowns
                .lock()
                .unwrap()
                .remove(vm_id)
                .unwrap_or_default()
        }
    }

    let fx = SplitPodHolderFixture::start();
    let state_root_2 = fx.dir.path().join("state-j2");
    let teardowns_2: AbortedLaunchTeardownMap = Arc::default();
    let flock_acquired = Arc::new(tokio::sync::Notify::new());
    let vmm_2 = Arc::new(RealHolderMidLaunchCancelVmm {
        holder: Arc::clone(&fx.bridge),
        state_root: state_root_2.clone(),
        teardowns: Arc::clone(&teardowns_2),
        flock_acquired: Arc::clone(&flock_acquired),
    });
    let manager_2 = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-split-pod-contract-j2".to_owned(),
                state_root: state_root_2.clone(),
                kernel_path: fx.dir.path().join("vmlinux"),
                snapshot_root: fx.dir.path().join("snapshots-j2"),
                total_vcpus: 16,
                total_memory_mib: 32_768,
                max_vms: 4,
                uid_base: 218_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm_2,
        )
        .expect("manager j2"),
    );

    let vm_id_2 = "sandbox-cancel-j2";
    let vol_id_2 = "vol-cancel-j2";
    manager_2
        .volumes
        .ensure_volume(&crate::volumes::EnsureVolumeRequest {
            volume_id: vol_id_2.to_owned(),
            organization_id: "org-test".to_owned(),
            size_gib: 1,
            source_volume_id: None,
        })
        .expect("ensure vol-cancel-j2");

    let req = CreateVmRequest {
        vm_id: vm_id_2.to_owned(),
        environment_id: "env-cancel-j2".to_owned(),
        organization_id: "org-test".to_owned(),
        claim_uid: "22222222-2222-2222-2222-222222222222".to_owned(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 32,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "daemon-tok-j2".to_owned(),
        egress_token: "egress-tok-j2".to_owned(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        virtual_ip: None,
        tenant_vni: None,
        migration_epoch: None,
        inline_binding: None,
        dedicated_cpu: false,
        confidential: None,
        nested_kvm: false,
        volumes: vec![crate::types::VmVolumeAttachment {
            volume_id: vol_id_2.to_owned(),
            size_gib: 1,
            mount_path: "/mnt/data".to_owned(),
            serial: "CWVOL0".to_owned(),
            read_only: false,
        }],
        vmm_backend: Default::default(),
    };

    let mgr_bg = Arc::clone(&manager_2);
    let mut create_handle = tokio::spawn(async move { mgr_bg.create_vm(req).await });
    tokio::select! {
        _ = flock_acquired.notified() => {}
        res = &mut create_handle => {
            panic!("create_vm returned early before acquiring staged volume flock: {res:?}");
        }
        _ = tokio::time::sleep(Duration::from_secs(10)) => {
            create_handle.abort();
            panic!("timed out waiting for RealHolderMidLaunchCancelVmm to acquire staged volume flock");
        }
    }

    // Confirm the holder child currently holds an exclusive OS `flock` on the
    // canonical volume inode via its staged hard link.
    let canonical_path_2 = state_root_2.join(format!("volumes/{vol_id_2}.raw"));
    let probe_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&canonical_path_2)
        .expect("open canonical volume");
    assert!(
        probe_file.try_lock().is_err(),
        "holder VMM must hold exclusive flock on staged volume inode before cancel"
    );

    // Cancel `create_vm` mid-`launch()` before any `VmmHandle` is returned.
    create_handle.abort();
    let _ = create_handle.await;

    // Wait for deferred `VolumeStore` release triggered after holder teardown exits.
    let deadline = Instant::now() + Duration::from_secs(5);
    while manager_2.volumes.has_attached_volumes_for_vm(vm_id_2) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for VolumeStore detach after mid-launch holder cancel"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // The exact moment `VolumeStore` unlocks the volume, the dying VMM MUST
    // already have exited and released its OS `flock` (zero retry loop!).
    probe_file.try_lock().expect(
        "canonical volume flock must ALREADY be released before VolumeStore unlocks the volume",
    );
    drop(probe_file);
    assert_eq!(
        std::fs::symlink_metadata(&canonical_path_2)
            .expect("stat canonical volume")
            .nlink(),
        1,
        "staged hard link must be unlinked (st_nlink == 1)"
    );
    assert!(
        fx.bridge
            .adopt_inventory_async()
            .await
            .expect("holder inventory")
            .vms
            .is_empty(),
        "holder must have zero leaked VMs after mid-launch cancel"
    );

    // Immediate re-attach on another VM succeeds cleanly.
    let vm2_dir_2 = state_root_2.join("vms/sandbox-reattach-j2");
    std::fs::create_dir_all(&vm2_dir_2).expect("vm2 dir");
    let reattached = manager_2
        .volumes
        .attach_for_vm(
            "sandbox-reattach-j2",
            &vm2_dir_2,
            0,
            vol_id_2,
            "org-test",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            uid,
            uid,
        )
        .expect("re-attach volume on second VM after mid-launch cancel");
    assert_eq!(reattached.volume_id, vol_id_2);
    manager_2.volumes.detach_all_for_vm("sandbox-reattach-j2");
}

/// Contract K: Failed or unconfirmed split-Pod holder teardown during
/// mid-launch cancel MUST quarantine the UID slot, pass `false` to
/// `on_vm_cgroup_destroyed`, and RETAIN the `VolumeStore` attachment lock even
/// when worker-local cgroup destruction succeeds.
#[tokio::test]
async fn contract_k_mid_launch_cancel_failed_holder_teardown_quarantines_uid_and_retains_volume_lock()
 {
    use crate::hosted_guest_launcher::{AbortedLaunchTeardownMap, SupervisorChild};
    use crate::vmm::{AbortedLaunchTeardownError, AbortedLaunchTeardownResult};

    struct RecordingAbortedLaunchVmm {
        teardowns: AbortedLaunchTeardownMap,
        cgroup_destroyed_calls: Mutex<Vec<(String, bool)>>,
    }

    #[async_trait]
    impl VmmBackend for RecordingAbortedLaunchVmm {
        async fn launch(&self, _spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            unreachable!("not used in contract k")
        }
        async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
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
            _snapshot_dir: &Path,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn resize(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _desired_vcpus: Option<u32>,
            _desired_memory_mib: Option<u32>,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: false,
            })
        }
        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _receiver_url: &MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(true)
        }
        fn on_vm_cgroup_destroyed(&self, vm_id: &str, cgroup_destroyed: bool) {
            self.cgroup_destroyed_calls
                .lock()
                .unwrap()
                .push((vm_id.to_owned(), cgroup_destroyed));
        }
        fn take_aborted_launch_teardown(
            &self,
            vm_id: &str,
        ) -> Vec<tokio::sync::oneshot::Receiver<AbortedLaunchTeardownResult>> {
            self.teardowns
                .lock()
                .unwrap()
                .remove(vm_id)
                .unwrap_or_default()
        }
    }

    // Part 1: Explicit HolderTeardownFailed error and dropped-sender (unconfirmed)
    // cases must both quarantine the UID slot and retain the VolumeStore lock.
    let dir = tempfile::tempdir().expect("tempdir");
    let state_root = dir.path().join("state-k1");
    let teardowns: AbortedLaunchTeardownMap = Arc::default();
    let vmm = Arc::new(RecordingAbortedLaunchVmm {
        teardowns: Arc::clone(&teardowns),
        cgroup_destroyed_calls: Mutex::new(Vec::new()),
    });
    let cgroups = Arc::new(crate::cgroup::InMemoryCgroupManager::default());
    let manager = MetalVmManager::new(
        WorkerConfig {
            node_name: "metal-split-pod-contract-k1".to_owned(),
            state_root: state_root.clone(),
            kernel_path: dir.path().join("vmlinux"),
            snapshot_root: dir.path().join("snapshots-k1"),
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 2,
            uid_base: 219_000,
        },
        Arc::clone(&cgroups) as Arc<dyn crate::cgroup::CgroupManager>,
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm) as Arc<dyn VmmBackend>,
    )
    .expect("manager k1");

    let uid = crate::fs_guard::current_euid();
    for (vm_id, vol_id, send_err) in [
        ("sandbox-k1-err", "vol-k1-err", true),
        ("sandbox-k1-drop", "vol-k1-drop", false),
    ] {
        manager
            .volumes
            .ensure_volume(&crate::volumes::EnsureVolumeRequest {
                volume_id: vol_id.to_owned(),
                organization_id: "org-test".to_owned(),
                size_gib: 1,
                source_volume_id: None,
            })
            .expect("ensure volume");
        let vm_dir = state_root.join(format!("vms/{vm_id}"));
        let other_dir = state_root.join(format!("vms/{vm_id}-other"));
        std::fs::create_dir_all(&vm_dir).expect("vm dir");
        std::fs::create_dir_all(&other_dir).expect("other dir");
        manager
            .volumes
            .attach_for_vm(
                vm_id,
                &vm_dir,
                0,
                vol_id,
                "org-test",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                uid,
                uid,
            )
            .expect("attach volume");

        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        teardowns
            .lock()
            .unwrap()
            .insert(vm_id.to_owned(), vec![done_rx]);

        let cg = cgroups
            .create(
                vm_id,
                VmResources {
                    vcpus: 1,
                    memory_mib: 1_024,
                    disk_gib: 32,
                },
            )
            .expect("create worker placeholder cgroup");
        let uid_slot = manager.uid_pool.allocate().expect("allocate uid_slot");
        {
            let mut guard = ProvisioningGuard::new(&manager, vm_id.to_owned());
            guard.slot_reserved = false;
            guard.uid_slot = Some(uid_slot);
            guard.cgroup = Some(cg);
            guard.volumes_attached = true;
        }

        if send_err {
            let _ = done_tx.send(Err(AbortedLaunchTeardownError::HolderTeardownFailed {
                holder_vm_id: format!("holder-{vm_id}"),
                reason: "holder socket closed".to_owned(),
            }));
        } else {
            drop(done_tx);
        }

        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if vmm
                .cgroup_destroyed_calls
                .lock()
                .unwrap()
                .iter()
                .any(|(id, _)| id == vm_id)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for ProvisioningGuard rollback completion for {vm_id}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert!(
            vmm.cgroup_destroyed_calls
                .lock()
                .unwrap()
                .contains(&(vm_id.to_owned(), false)),
            "failed/unconfirmed teardown for {vm_id} must report false to on_vm_cgroup_destroyed"
        );
        assert!(
            manager.volumes.has_attached_volumes_for_vm(vm_id),
            "failed/unconfirmed teardown for {vm_id} must retain VolumeStore lock"
        );
        assert!(
            matches!(
                manager.volumes.attach_for_vm(
                    &format!("{vm_id}-other"),
                    &other_dir,
                    0,
                    vol_id,
                    "org-test",
                    1,
                    "CWVOL0",
                    "/mnt/data",
                    false,
                    uid,
                    uid,
                ),
                Err(WorkerError::Conflict(_))
            ),
            "second VM must get Conflict when failed teardown retained VolumeStore lock for {vm_id}"
        );
    }

    assert_eq!(
        manager.quarantined_uid_count(),
        2,
        "both failed and unconfirmed teardowns must quarantine their UID slots"
    );
    assert!(
        manager.uid_pool.allocate().is_err(),
        "all UID slots are quarantined and must not be reallocated"
    );

    // Part 2: End-to-end real `SupervisorChild::drop` (Holder mode) wired into
    // `ProvisioningGuard::drop` when the holder socket is unreachable.
    let dir_2 = tempfile::tempdir().expect("tempdir 2");
    let state_root_2 = dir_2.path().join("state-k2");
    let teardowns_2: AbortedLaunchTeardownMap = Arc::default();
    let vmm_2 = Arc::new(RecordingAbortedLaunchVmm {
        teardowns: Arc::clone(&teardowns_2),
        cgroup_destroyed_calls: Mutex::new(Vec::new()),
    });
    let cgroups_2 = Arc::new(crate::cgroup::InMemoryCgroupManager::default());
    let unreachable_bridge = Arc::new(HolderBridge::for_test(
        dir_2.path().join("dead-holder.sock"),
    ));
    let manager_2 = MetalVmManager::new(
        WorkerConfig {
            node_name: "metal-split-pod-contract-k2".to_owned(),
            state_root: state_root_2.clone(),
            kernel_path: dir_2.path().join("vmlinux"),
            snapshot_root: dir_2.path().join("snapshots-k2"),
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 1,
            uid_base: 220_000,
        },
        Arc::clone(&cgroups_2) as Arc<dyn crate::cgroup::CgroupManager>,
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm_2) as Arc<dyn VmmBackend>,
    )
    .expect("manager k2")
    .with_holder(Arc::clone(&unreachable_bridge));

    let vm_id_2 = "sandbox-k2-holder-down";
    let vol_id_2 = "vol-k2-holder-down";
    manager_2
        .volumes
        .ensure_volume(&crate::volumes::EnsureVolumeRequest {
            volume_id: vol_id_2.to_owned(),
            organization_id: "org-test".to_owned(),
            size_gib: 1,
            source_volume_id: None,
        })
        .expect("ensure vol k2");
    let vm2_dir = state_root_2.join(format!("vms/{vm_id_2}"));
    let vm2_other_dir = state_root_2.join("vms/sandbox-k2-other");
    std::fs::create_dir_all(&vm2_dir).expect("vm2 dir");
    std::fs::create_dir_all(&vm2_other_dir).expect("vm2 other dir");
    manager_2
        .volumes
        .attach_for_vm(
            vm_id_2,
            &vm2_dir,
            0,
            vol_id_2,
            "org-test",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            uid,
            uid,
        )
        .expect("attach vol k2");

    let cg_2 = cgroups_2
        .create(
            vm_id_2,
            VmResources {
                vcpus: 1,
                memory_mib: 1_024,
                disk_gib: 32,
            },
        )
        .expect("create worker placeholder cgroup k2");
    let slot_2 = manager_2
        .uid_pool
        .allocate()
        .expect("allocate sole uid slot k2");

    // Simulate drop order on mid-launch cancel: inner `SupervisorChild` drops
    // first (registering its failed holder teardown in `teardowns_2`), followed
    // immediately by outer `ProvisioningGuard`.
    {
        let mut guard = ProvisioningGuard::new(&manager_2, vm_id_2.to_owned());
        guard.slot_reserved = false;
        guard.uid_slot = Some(slot_2);
        guard.cgroup = Some(cg_2);
        guard.volumes_attached = true;

        let mut child = SupervisorChild::from_holder_for_test(
            Arc::clone(&unreachable_bridge),
            "holder-vm-k2".to_owned(),
            crate::holder_client::HolderVmMetadata {
                holder_vm_id: Some("holder-vm-k2".to_owned()),
                holder_vm_token: "tok-k2".to_owned(),
                supervisor_pid: 42_009,
                supervisor_start_ticks: 1,
                launcher_pid: None,
                launcher_start_ticks: None,
                cgroup_path: None,
            },
            None,
            None,
        );
        child.arm_drop_teardown_for_test();
        child.bind_aborted_launch_teardown(vm_id_2.to_owned(), Arc::clone(&teardowns_2), None);
        drop(child);
    }

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if vmm_2
            .cgroup_destroyed_calls
            .lock()
            .unwrap()
            .iter()
            .any(|(id, _)| id == vm_id_2)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for ProvisioningGuard rollback after failed holder SupervisorChild drop"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert!(
        vmm_2
            .cgroup_destroyed_calls
            .lock()
            .unwrap()
            .contains(&(vm_id_2.to_owned(), false)),
        "failed holder SupervisorChild drop must report false to on_vm_cgroup_destroyed"
    );
    assert_eq!(
        manager_2.quarantined_uid_count(),
        1,
        "failed holder teardown must quarantine the sole UID slot even when worker cgroup destroy succeeds"
    );
    assert!(
        manager_2.uid_pool.allocate().is_err(),
        "quarantined UID slot must never be reallocated to another VM"
    );
    assert!(
        manager_2.volumes.has_attached_volumes_for_vm(vm_id_2),
        "failed holder teardown must retain the VolumeStore lock"
    );
    assert!(
        matches!(
            manager_2.volumes.attach_for_vm(
                "sandbox-k2-other",
                &vm2_other_dir,
                0,
                vol_id_2,
                "org-test",
                1,
                "CWVOL0",
                "/mnt/data",
                false,
                uid,
                uid,
            ),
            Err(WorkerError::Conflict(_))
        ),
        "second VM must see Conflict when holder teardown failed during mid-launch cancel"
    );
}

/// Contract (l): a warm-claimed VM whose live VMM runs under a warm-pool
/// standby UID (`210_025`, distinct from its regular UID slot `12` / `200_012`)
/// MUST:
/// 1. Persist `vmm_uid`/`vmm_gid` (`210_025`) in the worker-only control
///    manifest alongside its regular `uid_slot` (`12` / `200_012`).
/// 2. Re-adopt cleanly after `cw-metal-worker` restart even against an older
///    `cw-metal-holder` whose `AdoptInventory` omits the standby UID,
///    preserving `owner_uid == 210_025` for `SO_PEERCRED` verification (and
///    rejecting any other UID), while reserving `210_025` in
///    `warm_pool.uid_pool` (preventing standby UID collision) AND reserving
///    regular slot `12` (`200_012`) in `manager.uid_pool`.
/// 3. Refuse a colliding duplicate adoption targeting the same standby UID
///    `210_025` fail-closed without corrupting the live VM.
/// 4. Release BOTH standby UID `210_025` and regular slot `12` (`200_012`)
///    cleanly on `destroy_vm` with zero leaks.
/// 5. Backward-compatibly adopt a pre-fix legacy manifest on disk (no
///    `vmm_uid`/`vmm_gid`) via its tamper-isolated `cw-210025` socket paths
///    and upgrade the refreshed manifest on disk to persist `vmm_uid`.
#[tokio::test]
async fn contract_l_adopted_warm_standby_preserves_standby_uid_reserves_verifies_peercred_and_releases_on_delete()
 {
    use std::os::unix::net::UnixListener as StdUnixListener;

    let fx = SplitPodHolderFixture::start();
    let state_root = fx.dir.path().join("state-l");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");

    let regular_slot = crate::uid_pool::UidSlot {
        slot_index: 12,
        uid: 200_012,
        gid: 200_012,
    };
    let standby_uid: u32 = 210_025;
    let vm_id = "vm-standby-uid-l";
    let standby_holder_id = "standby-contract-uid-l";
    let res = VmResources {
        vcpus: 2,
        memory_mib: 1_024,
        disk_gib: 32,
    };

    // Spawn the live standby in the real split-Pod HolderServer under VmRole::Standby.
    let (sup_pid, holder_cg, holder_token) = fx.spawn_standby(standby_holder_id, res);

    // Prepare per-UID socket layout `<holder_s>/cw-210025/h/vms/v/{api.sock,vsock/vsock.sock}`
    // matching HostedGuestVmmBackend's real production layout.
    let sock_dir = fx.dir.path().join(format!("s/cw-{standby_uid}/h/vms/v"));
    let vsock_dir = sock_dir.join("vsock");
    std::fs::create_dir_all(&vsock_dir).expect("create vsock dir");
    let ch_api_socket = sock_dir.join("api.sock");
    let vsock_socket = vsock_dir.join("vsock.sock");

    let vm_state_dir = state_root.join("vms").join(vm_id);
    std::fs::create_dir_all(&vm_state_dir).expect("create vm state dir");
    let self_uid = crate::fs_guard::current_euid();
    let creds = crate::credentials::ScopedVmCredentials::materialize(
        &vm_state_dir,
        "daemon-tok-l",
        "egress-tok-l",
        self_uid,
        self_uid,
    )
    .expect("materialize credentials");

    // Helper: spawn a minimal Cloud Hypervisor `GET /api/v1/vm.info` responder
    // serving `n` requests on `api_socket`.
    let spawn_mock_vm_info = |api_socket: PathBuf, requests: usize| {
        let _ = std::fs::remove_file(&api_socket);
        let listener = StdUnixListener::bind(&api_socket).expect("bind mock ch api");
        tokio::task::spawn_blocking(move || {
            use std::io::{Read as _, Write as _};
            let body = r#"{"state":"Running","memory_actual_size":1073741824}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            for _ in 0..requests {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0_u8; 512];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        })
    };

    // --- Part 1: Persist manifest with distinct standby vmm_uid (210_025) ---
    let manifest_store =
        crate::control_manifest::ControlManifestStore::new(&state_root).expect("manifest store");
    let manifest = crate::control_manifest::VmControlManifest {
        schema_version: crate::control_manifest::CONTROL_MANIFEST_SCHEMA_VERSION,
        vm_id: vm_id.to_owned(),
        environment_id: "env-standby-l".to_owned(),
        organization_id: "org-standby-l".to_owned(),
        claim_uid: "claim-standby-l".to_owned(),
        pod_uid: "pod-standby-l".to_owned(),
        incarnation_uid: None,
        phase: VmPhase::Running,
        launch_mode: LaunchMode::ColdBoot,
        confidential: false,
        dedicated_cpu: false,
        nested_kvm: false,
        vmm_backend: Default::default(),
        migration_epoch: 1,
        created_at: OffsetDateTime::now_utc(),
        holder_vm_id: Some(standby_holder_id.to_owned()),
        holder_vm_token: Some(holder_token.clone()),
        supervisor_pid: Some(sup_pid),
        supervisor_start_ticks: None,
        launcher_pid: None,
        launcher_start_ticks: None,
        ch_pid: None,
        ch_start_ticks: None,
        uid_slot: regular_slot.slot_index,
        uid: regular_slot.uid,
        gid: regular_slot.gid,
        vmm_uid: Some(standby_uid),
        vmm_gid: Some(standby_uid),
        cgroup_path: holder_cg.clone(),
        netns_path: None,
        ch_api_socket: Some(ch_api_socket.clone()),
        vsock_socket: Some(vsock_socket.clone()),
        disk_path: Some(vm_state_dir.join("workspace.raw")),
        dm_thin_lv: None,
        attached_volumes: Vec::new(),
        runtime_artifact_sha256: None,
        runtime_dir_name: Some("wstandbyuidl".to_owned()),
        resources: res,
        baseline_cpu_quota_us: u64::from(res.vcpus) * DEFAULT_CPU_PERIOD_US,
        throttled_cpu_percent: None,
        quarantined: false,
        balloon_target_mib: 0,
        direct_udp_port: None,
        tenant_vni: 112,
        virtual_ip: Ipv4Addr::new(10, 240, 0, 12),
        credentials: creds.persisted_hashes(),
    };
    manifest_store
        .write_atomic(&manifest)
        .expect("persist standby-uid manifest");

    // --- Part 2: Restart into Worker 2 with real HostedGuestVmmBackend + WarmPoolState ---
    let warm_pool = Arc::new(WarmPoolState::new_for_test_with_capacity(210_000, 64));
    let hosted_vmm = Arc::new(
        HostedGuestVmmBackend::new_for_test(&state_root)
            .with_holder(Arc::clone(&fx.bridge))
            .with_test_warm_pool(Arc::clone(&warm_pool)),
    );
    let worker_2 = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-split-pod-contract-l".to_owned(),
                state_root: state_root.clone(),
                kernel_path: fx.dir.path().join("vmlinux"),
                snapshot_root: fx.dir.path().join("snapshots-l"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 64,
                uid_base: 200_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::clone(&hosted_vmm) as Arc<dyn VmmBackend>,
        )
        .expect("worker_2")
        .with_holder(Arc::clone(&fx.bridge)),
    );

    let ch_task = spawn_mock_vm_info(ch_api_socket.clone(), 1);
    let report = worker_2
        .adopt_from_holder()
        .await
        .expect("adopt_from_holder");
    ch_task.await.expect("mock vm.info task");

    assert_eq!(report.adopted_vms, vec![vm_id.to_owned()]);
    assert!(
        report.skipped_manifests.is_empty(),
        "expected zero skipped manifests: {:?}",
        report.skipped_manifests
    );

    // Adopted VmmBackend must resolve the standby UID (210_025), never 200_012.
    let (_vsock_root, resolved_sock, resolved_owner_uid) = hosted_vmm
        .vsock_socket(vm_id)
        .expect("adopted VM must register vsock_socket");
    assert_eq!(resolved_sock, vsock_socket);
    assert_eq!(
        resolved_owner_uid, standby_uid,
        "adopted warm-claimed VM must retain standby UID 210025 instead of regular slot 200012"
    );

    // Standby UID 210_025 MUST be reserved in warm_pool.uid_pool so no newly
    // spawned warm standby can ever collide with the adopted VM.
    assert!(
        warm_pool
            .uid_pool()
            .reserve_uid_if_in_range(standby_uid)
            .is_none(),
        "standby UID 210025 must remain reserved in warm_pool.uid_pool across restart"
    );
    // Regular slot 12 (200_012) MUST also remain reserved in manager.uid_pool.
    assert!(
        worker_2.uid_pool.reserve_slot(regular_slot).is_err(),
        "regular uid_slot 12 (200012) must remain reserved while adopted VM is live"
    );
    // A colliding second VM attempting to reserve the same standby UID fails closed.
    assert!(
        hosted_vmm
            .reserve_adopted_standby_uid("vm-colliding-l", standby_uid)
            .is_err(),
        "duplicate reservation of an in-use standby UID must fail closed"
    );

    // Refreshed control manifest on disk must persist vmm_uid/vmm_gid == 210_025.
    let refreshed = manifest_store
        .read(vm_id)
        .expect("read refreshed manifest")
        .expect("refreshed manifest must exist");
    assert_eq!(refreshed.vmm_uid, Some(standby_uid));
    assert_eq!(refreshed.vmm_gid, Some(standby_uid));
    assert_eq!(refreshed.uid, regular_slot.uid);

    // Verify live SO_PEERCRED enforcement on the adopted VM's vsock target:
    // accepts the expected peer UID and rejects any mismatched UID.
    let vsock_target = worker_2
        .vm_vsock_target(vm_id)
        .expect("resolve adopted VM vsock target");
    assert_eq!(vsock_target.socket_path, vsock_socket);
    let (client_stream, _server_stream) = tokio::net::UnixStream::pair().expect("unix stream pair");
    crate::fs_guard::verify_unix_stream_peer_uid(&client_stream, vsock_target.expected_uid)
        .expect("SO_PEERCRED must accept matching peer UID");
    let mismatch_err = crate::fs_guard::verify_unix_stream_peer_uid(
        &client_stream,
        vsock_target.expected_uid.wrapping_add(1),
    )
    .expect_err("SO_PEERCRED must reject any mismatched peer UID");
    assert!(
        mismatch_err
            .to_string()
            .contains("Unix socket peer UID mismatch"),
        "unexpected SO_PEERCRED error: {mismatch_err}"
    );

    // --- Part 3: Delete adopted VM and verify BOTH UIDs release cleanly ---
    worker_2
        .destroy_vm(vm_id)
        .await
        .expect("destroy adopted warm-claimed VM");

    // Standby UID 210_025 MUST be cleanly released back to warm_pool.uid_pool.
    let re_reserved_standby = warm_pool
        .uid_pool()
        .reserve_uid_if_in_range(standby_uid)
        .expect("standby UID 210025 must be released cleanly on VM deletion");
    assert_eq!(re_reserved_standby.uid, standby_uid);
    warm_pool.uid_pool().release(re_reserved_standby);

    // Regular UID slot 12 (200_012) MUST also be cleanly released (no leak).
    let re_reserved_regular = worker_2
        .uid_pool
        .reserve_slot(regular_slot)
        .expect("regular uid_slot 12 (200012) must be released cleanly on VM deletion");
    assert_eq!(re_reserved_regular, regular_slot);
    worker_2.uid_pool.release(re_reserved_regular);

    let inv_after_destroy = fx
        .bridge
        .adopt_inventory()
        .expect("inventory after destroy");
    assert!(
        inv_after_destroy.vms.is_empty(),
        "holder must have zero VMs remaining after destroy: {:?}",
        inv_after_destroy.vms
    );

    // --- Part 4: Backward compatibility with pre-fix legacy manifest (no vmm_uid) ---
    let legacy_vm_id = "vm-standby-legacy-l";
    let legacy_holder_id = "standby-contract-legacy-l";
    let (legacy_sup_pid, legacy_cg, legacy_token) = fx.spawn_standby(legacy_holder_id, res);
    let legacy_state_dir = state_root.join("vms").join(legacy_vm_id);
    std::fs::create_dir_all(&legacy_state_dir).expect("create legacy vm dir");
    let legacy_creds = crate::credentials::ScopedVmCredentials::materialize(
        &legacy_state_dir,
        "daemon-tok-legacy",
        "egress-tok-legacy",
        self_uid,
        self_uid,
    )
    .expect("materialize legacy credentials");

    let legacy_manifest = crate::control_manifest::VmControlManifest {
        vm_id: legacy_vm_id.to_owned(),
        holder_vm_id: Some(legacy_holder_id.to_owned()),
        holder_vm_token: Some(legacy_token),
        supervisor_pid: Some(legacy_sup_pid),
        vmm_uid: None,
        vmm_gid: None,
        cgroup_path: legacy_cg,
        disk_path: Some(legacy_state_dir.join("workspace.raw")),
        credentials: legacy_creds.persisted_hashes(),
        ..manifest
    };
    manifest_store
        .write_atomic(&legacy_manifest)
        .expect("persist legacy manifest without vmm_uid");

    let ch_task_legacy = spawn_mock_vm_info(ch_api_socket, 1);
    let legacy_report = worker_2
        .adopt_from_holder()
        .await
        .expect("adopt legacy standby manifest");
    ch_task_legacy.await.expect("mock legacy vm.info task");
    assert_eq!(legacy_report.adopted_vms, vec![legacy_vm_id.to_owned()]);

    // Legacy manifest recovery MUST reconstruct owner_uid == 210_025, reserve it,
    // and upgrade the refreshed manifest on disk to persist vmm_uid == Some(210_025).
    assert_eq!(
        hosted_vmm.vsock_socket(legacy_vm_id).map(|(_, _, uid)| uid),
        Some(standby_uid),
        "legacy pre-fix manifest must recover standby UID 210025 from cw-210025 socket path"
    );
    assert!(
        warm_pool
            .uid_pool()
            .reserve_uid_if_in_range(standby_uid)
            .is_none(),
        "legacy adopted standby UID 210025 must be reserved in warm_pool.uid_pool"
    );
    let upgraded = manifest_store
        .read(legacy_vm_id)
        .expect("read upgraded manifest")
        .expect("upgraded manifest must exist");
    assert_eq!(
        upgraded.vmm_uid,
        Some(standby_uid),
        "refreshed manifest after legacy adoption must persist vmm_uid"
    );

    worker_2
        .destroy_vm(legacy_vm_id)
        .await
        .expect("destroy legacy adopted VM");
    assert!(
        warm_pool
            .uid_pool()
            .reserve_uid_if_in_range(standby_uid)
            .is_some(),
        "legacy adopted standby UID 210025 must release cleanly on VM deletion"
    );
    assert!(
        worker_2.uid_pool.reserve_slot(regular_slot).is_ok(),
        "legacy adopted regular uid_slot 12 must release cleanly on VM deletion"
    );
}

/// Contract (m): cancelling `create_vm` mid-launch with an attached volume MUST
/// hold BOTH the per-`vm_id` provisioning slot AND the `VolumeStore` lock until
/// the dying VMM's aborted-launch teardown confirms exit, blocking an immediate
/// same-`vm_id` retry (such as a fallback from inline create to cold boot)
/// from racing on the canonical volume file or flock.
#[tokio::test]
async fn contract_m_cancelled_launch_keeps_provisioning_slot_and_volume_lock_until_dying_vmm_exits()
{
    use crate::hosted_guest_launcher::AbortedLaunchTeardownMap;
    use crate::vmm::AbortedLaunchTeardownResult;

    struct BlockingAbortedLaunchVmm {
        entered_launch: Arc<tokio::sync::Notify>,
        teardown_tx: Mutex<Option<tokio::sync::oneshot::Sender<AbortedLaunchTeardownResult>>>,
        teardowns: AbortedLaunchTeardownMap,
        allow_second_launch: std::sync::atomic::AtomicBool,
    }

    #[async_trait]
    impl VmmBackend for BlockingAbortedLaunchVmm {
        async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            if self
                .allow_second_launch
                .load(std::sync::atomic::Ordering::Acquire)
            {
                return Ok(VmmHandle {
                    pid: 44_444,
                    api_socket: spec.vm_state_dir.join("ch.sock"),
                });
            }
            let (tx, rx) = tokio::sync::oneshot::channel();
            *self.teardown_tx.lock().unwrap() = Some(tx);
            self.teardowns
                .lock()
                .unwrap()
                .entry(spec.vm_id.clone())
                .or_default()
                .push(rx);
            self.entered_launch.notify_one();
            std::future::pending::<Result<VmmHandle, WorkerError>>().await
        }
        async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
            Ok(())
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
            _snapshot_dir: &Path,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn resize(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _desired_vcpus: Option<u32>,
            _desired_memory_mib: Option<u32>,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        async fn send_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _destination: &MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            Ok(MigrationTransferStats {
                bytes_transferred: 0,
                transfer_duration_ms: 0,
                sparse_pagemap_enabled: false,
            })
        }
        async fn receive_migration(
            &self,
            _vm_id: &str,
            _handle: &VmmHandle,
            _receiver_url: &MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            Ok(())
        }
        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            Ok(false)
        }
        fn take_aborted_launch_teardown(
            &self,
            vm_id: &str,
        ) -> Vec<tokio::sync::oneshot::Receiver<AbortedLaunchTeardownResult>> {
            self.teardowns
                .lock()
                .unwrap()
                .remove(vm_id)
                .unwrap_or_default()
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let kernel_path = dir.path().join("vmlinux");
    std::fs::write(&kernel_path, b"fake-kernel").expect("write fake kernel");
    let state_root = dir.path().join("state-m");
    let entered = Arc::new(tokio::sync::Notify::new());
    let vmm = Arc::new(BlockingAbortedLaunchVmm {
        entered_launch: Arc::clone(&entered),
        teardown_tx: Mutex::new(None),
        teardowns: Arc::default(),
        allow_second_launch: std::sync::atomic::AtomicBool::new(false),
    });
    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-contract-m".to_owned(),
                state_root: state_root.clone(),
                kernel_path,
                snapshot_root: dir.path().join("snapshots-m"),
                total_vcpus: 16,
                total_memory_mib: 32_768,
                max_vms: 4,
                uid_base: 230_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::clone(&vmm) as Arc<dyn VmmBackend>,
        )
        .expect("manager m"),
    );

    let vm_id = "sandbox-contract-m";
    let vol_id = "vol-contract-m";
    let make_req = || crate::types::CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: "env-contract-m".to_owned(),
        organization_id: "org-test".to_owned(),
        claim_uid: "33333333-3333-3333-3333-333333333333".to_owned(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 32,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "daemon-tok-m".to_owned(),
        egress_token: "egress-tok-m".to_owned(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        virtual_ip: None,
        tenant_vni: None,
        migration_epoch: None,
        inline_binding: None,
        dedicated_cpu: false,
        confidential: None,
        nested_kvm: false,
        volumes: vec![crate::types::VmVolumeAttachment {
            volume_id: vol_id.to_owned(),
            size_gib: 1,
            mount_path: "/mnt/data".to_owned(),
            serial: "CWVOL0".to_owned(),
            read_only: false,
        }],
        vmm_backend: Default::default(),
    };

    let mgr_bg = Arc::clone(&manager);
    let req_1 = make_req();
    let mut handle = tokio::spawn(async move { mgr_bg.create_vm(req_1).await });
    tokio::select! {
        _ = entered.notified() => {}
        res = &mut handle => {
            panic!("attempt 1 exited before entering VMM launch: {res:?}");
        }
    }

    // Cancel attempt 1 mid-launch while its dying VMM teardown is still pending.
    handle.abort();
    let _ = handle.await;
    tokio::task::yield_now().await;

    // While the dying VMM has not yet confirmed exit, an immediate same-vm_id
    // retry MUST be rejected with AlreadyExists (provisioning slot held) AND a
    // peer VM requesting the same volume MUST be rejected with Conflict
    // (VolumeStore lock held).
    assert!(
        manager.volumes.has_attached_volumes_for_vm(vm_id),
        "VolumeStore lock must remain held while aborted-launch teardown is pending"
    );
    vmm.allow_second_launch
        .store(true, std::sync::atomic::Ordering::Release);
    let retry_while_dying = manager.create_vm(make_req()).await;
    assert!(
        matches!(retry_while_dying, Err(WorkerError::AlreadyExists(_))),
        "same-vm_id retry while dying VMM is still running must get AlreadyExists, got: {retry_while_dying:?}"
    );
    let mut peer_req = make_req();
    peer_req.vm_id = "sandbox-contract-m-peer".to_owned();
    let peer_while_dying = manager.create_vm(peer_req).await;
    assert!(
        matches!(peer_while_dying, Err(WorkerError::Conflict(_))),
        "peer VM attaching same volume while dying VMM is still running must get Conflict, got: {peer_while_dying:?}"
    );

    // Confirm dying VMM exit -> deferred rollback releases VolumeStore lock and
    // provisioning slot so the retry succeeds cleanly.
    let tx = vmm
        .teardown_tx
        .lock()
        .unwrap()
        .take()
        .expect("teardown sender");
    tx.send(Ok(())).expect("signal teardown complete");

    let deadline = Instant::now() + Duration::from_secs(3);
    while manager.volumes.has_attached_volumes_for_vm(vm_id) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for VolumeStore lock release after dying VMM exited"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Retry with the exact same vm_id + volume_id now succeeds cleanly.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match manager.create_vm(make_req()).await {
            Ok(rec) => {
                assert_eq!(rec.vm_id, vm_id);
                break;
            }
            Err(WorkerError::AlreadyExists(_) | WorkerError::Conflict(_))
                if Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            other => panic!("expected retry after dying VMM exit to succeed, got: {other:?}"),
        }
    }
    manager.destroy_vm(vm_id).await.expect("cleanup vm");
}

/// Contract (n): an explicit post-launch error in `create_vm` (e.g. fail-closed
/// kernel TC attach after `vmm.launch()` succeeds) MUST synchronously tear down
/// the VMM, remove `ShardSlot::Launching`, and release the `VolumeStore` lock
/// before returning `Err`, so an immediate `get_vm` observes `NotFound` and an
/// immediate retry with the same volume succeeds without racing background drop
/// tasks.
#[tokio::test]
async fn contract_n_explicit_post_launch_error_rolls_back_slot_and_volume_synchronously() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kernel_path = dir.path().join("vmlinux");
    std::fs::write(&kernel_path, b"fake-kernel").expect("write fake kernel");

    let tc = Arc::new(crate::net_egress::InMemoryTcBackend::new());
    tc.set_fail_install(Some("CAP_NET_ADMIN missing".to_owned()));
    let shaper = Arc::new(
        crate::net_egress::NetworkEgressShaper::new(
            crate::net_egress::NetworkEgressConfig {
                limits: crate::net_egress::NetworkEgressLimits::default(),
                fail_closed: true,
                enabled: true,
            },
            Arc::clone(&tc) as Arc<dyn crate::net_egress::TcQdiscBackend>,
        )
        .expect("shaper"),
    );
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_tap_interface(
        "sandbox-contract-n",
        crate::vmm::VmTapInterface::IfIndex(99),
    );
    let manager = MetalVmManager::new(
        WorkerConfig {
            node_name: "metal-contract-n".to_owned(),
            state_root: dir.path().join("state-n"),
            snapshot_root: dir.path().join("snapshots-n"),
            kernel_path,
            total_vcpus: 16,
            total_memory_mib: 32_768,
            max_vms: 4,
            uid_base: 231_000,
        },
        Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .expect("manager n")
    .with_net_egress_shaper(shaper);

    let vm_id = "sandbox-contract-n";
    let vol_id = "vol-contract-n";
    let make_req = || crate::types::CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: "env-contract-n".to_owned(),
        organization_id: "org-test".to_owned(),
        claim_uid: "44444444-4444-4444-4444-444444444444".to_owned(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 1,
            memory_mib: 1_024,
            disk_gib: 32,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "daemon-tok-n".to_owned(),
        egress_token: "egress-tok-n".to_owned(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        virtual_ip: None,
        tenant_vni: None,
        migration_epoch: None,
        inline_binding: None,
        dedicated_cpu: false,
        confidential: None,
        nested_kvm: false,
        volumes: vec![crate::types::VmVolumeAttachment {
            volume_id: vol_id.to_owned(),
            size_gib: 1,
            mount_path: "/mnt/data".to_owned(),
            serial: "CWVOL0".to_owned(),
            read_only: false,
        }],
        vmm_backend: Default::default(),
    };

    let err = manager.create_vm(make_req()).await.unwrap_err();
    assert!(err.to_string().contains("CAP_NET_ADMIN"));
    // Without yielding or sleeping: shard slot, volume lock, and capacity must
    // already be released synchronously before create_vm returned Err.
    assert!(
        manager.get_vm(vm_id).is_err(),
        "get_vm immediately after post-launch Err must return NotFound"
    );
    assert!(
        !manager.volumes.has_attached_volumes_for_vm(vm_id),
        "VolumeStore lock must be released synchronously on clean post-launch Err rollback"
    );
    assert_eq!(manager.capacity().active_vms, 0);

    // Clear the fail-closed error and verify an immediate retry succeeds.
    tc.set_fail_install(None);
    let rec = manager
        .create_vm(make_req())
        .await
        .expect("immediate retry after clean post-launch rollback must succeed");
    assert_eq!(rec.vm_id, vm_id);
    manager.destroy_vm(vm_id).await.expect("cleanup vm");
}

#[tokio::test]
async fn destroy_vm_async_confidential_retains_volume_lock_when_vmm_destroy_fails() {
    struct FailDestroyVmm {
        inner: InProcessVmmBackend,
    }

    #[async_trait::async_trait]
    impl crate::vmm::VmmBackend for FailDestroyVmm {
        async fn launch(
            &self,
            spec: &crate::vmm::VmmLaunchSpec,
        ) -> Result<crate::vmm::VmmHandle, crate::error::WorkerError> {
            self.inner.launch(spec).await
        }
        async fn pause(
            &self,
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.pause(vm_id, handle).await
        }
        async fn resume(
            &self,
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.resume(vm_id, handle).await
        }
        async fn snapshot(
            &self,
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
            destination_dir: &Path,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.snapshot(vm_id, handle, destination_dir).await
        }
        async fn receive_migration(
            &self,
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
            url: &crate::ch_api::MigrationTransportUrl,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.receive_migration(vm_id, handle, url).await
        }
        async fn send_migration(
            &self,
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
            url: &crate::ch_api::MigrationTransportUrl,
        ) -> Result<crate::vmm::MigrationTransferStats, crate::error::WorkerError> {
            self.inner.send_migration(vm_id, handle, url).await
        }
        async fn stop(
            &self,
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.stop(vm_id, handle).await
        }
        async fn destroy(
            &self,
            _vm_id: &str,
            _handle: &crate::vmm::VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            Err(crate::error::WorkerError::Vmm(
                "simulated confidential VMM destroy failure".to_owned(),
            ))
        }
        fn verify_pagemap(&self) -> Result<bool, crate::error::WorkerError> {
            self.inner.verify_pagemap()
        }
        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }
    }

    let dir = tempfile::tempdir().expect("tempdir");
    let kernel_path = dir.path().join("vmlinux");
    let igvm_path = dir.path().join("stage0.igvm");
    std::fs::write(&kernel_path, b"fake-kernel").expect("write kernel");
    std::fs::write(&igvm_path, b"fake-igvm").expect("write igvm");

    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-conf-p1".to_owned(),
                state_root: dir.path().join("state"),
                snapshot_root: dir.path().join("snapshots"),
                kernel_path,
                total_vcpus: 16,
                total_memory_mib: 32_768,
                max_vms: 4,
                uid_base: 232_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(FailDestroyVmm {
                inner: InProcessVmmBackend::new(),
            }),
        )
        .expect("manager")
        .with_sev_snp_capable(true)
        .expect("sev-snp")
        .with_igvm_path(igvm_path),
    );

    let vm_id = "vm-conf-fail-destroy";
    let conf = crate::confidential::ConfidentialLaunchSpec::from_init_data(
        "version = \"0.1.0\"\n".to_owned(),
        None,
    )
    .expect("confidential spec");
    let rec = manager
        .create_vm(crate::types::CreateVmRequest {
            vm_id: vm_id.to_owned(),
            environment_id: "env-conf".to_owned(),
            organization_id: "org-conf".to_owned(),
            claim_uid: "55555555-5555-5555-5555-555555555555".to_owned(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 1_024,
                disk_gib: 32,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "dtok-conf".to_owned(),
            egress_token: "etok-conf".to_owned(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            inline_binding: None,
            dedicated_cpu: false,
            confidential: Some(conf),
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create confidential vm");

    // Simulate a volume lock held under `vm_id` to prove the confidential
    // destroy_vm_async branch honors `vmm_destroyed` and retains the lock when
    // VMM teardown fails.
    let vm_state_dir = dir.path().join("state").join("vms").join(vm_id);
    manager
        .volumes
        .attach_for_vm(
            vm_id,
            &vm_state_dir,
            0,
            "vol-conf-fenced",
            "org-conf",
            1,
            "CWVOL0",
            "/mnt/data",
            false,
            rec.uid,
            rec.uid,
        )
        .expect("attach volume lock");

    assert!(manager.destroy_vm_async(vm_id).await.unwrap());
    assert!(
        manager.volumes.has_attached_volumes_for_vm(vm_id),
        "confidential destroy_vm_async must retain VolumeStore lock when VMM destroy fails"
    );
    assert_eq!(
        manager.quarantined_uid_count(),
        1,
        "confidential destroy_vm_async must quarantine UID slot when VMM destroy fails"
    );
    manager.volumes.detach_all_for_vm(vm_id);
}

/// Contract (r): a standby-claimed VM that was stopped and restarted
/// (`VmRole::Workload`, `holder_vm_id == None`, `entry.vm_id == manifest.vm_id`,
/// running under its warm-pool standby UID `210_020` while `uid_slot.uid` is
/// `200_001`) MUST survive `cw-metal-worker` restart + `adopt_from_holder` even
/// from a pre-`vmm_uid` manifest, retain `vmm_uid == Some(210_020)` across
/// `stop_vm`, and release both UIDs on `destroy_vm`. Conversely, a genuine
/// foreign UID mismatch (e.g. another tenant's regular slot `200_099`) MUST
/// fail closed, quarantine both UIDs, and tear down the mismatched holder VM.
#[tokio::test]
async fn contract_r_restarted_standby_workload_survives_adopt_and_foreign_uid_fails_closed() {
    use std::os::unix::net::UnixListener as StdUnixListener;

    let fx = SplitPodHolderFixture::start();
    let state_root = fx.dir.path().join("state-r");
    std::fs::create_dir_all(state_root.join("vms")).expect("create vms dir");

    let regular_slot = crate::uid_pool::UidSlot {
        slot_index: 1,
        uid: 200_001,
        gid: 200_001,
    };
    let standby_uid: u32 = 210_020;
    let vm_id = "sandbox-restarted-standby-r";
    let res = VmResources {
        vcpus: 2,
        memory_mib: 1_024,
        disk_gib: 32,
    };

    // Spawn a real holder VM under `VmRole::Workload` with `entry.vm_id == vm_id`
    // (the exact holder shape produced after `stop_vm -> start_vm` on a VM
    // originally claimed from a warm standby).
    let spawned = fx
        .bridge
        .spawn_vm(SpawnVmRequest {
            vm_id: vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                env: Vec::new(),
                working_dir: fx.dir.path().to_path_buf(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: Some(CgroupLimits {
                cpu_quota_us: u64::from(res.vcpus) * DEFAULT_CPU_PERIOD_US,
                cpu_period_us: DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: cgroup_memory_max_bytes(res.memory_mib),
                memory_high_bytes: Some(cgroup_memory_high_bytes(res.memory_mib)),
                pids_max: DEFAULT_VMM_PIDS_MAX,
                io_weight: None,
            }),
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("spawn restarted standby workload in holder");
    let holder_cg = spawned
        .cgroup_path
        .clone()
        .expect("holder workload cgroup path");

    let sock_dir = fx.dir.path().join(format!("s/cw-{standby_uid}/h/vms/v"));
    let vsock_dir = sock_dir.join("vsock");
    std::fs::create_dir_all(&vsock_dir).expect("create vsock dir");
    let ch_api_socket = sock_dir.join("api.sock");
    let vsock_socket = vsock_dir.join("vsock.sock");

    let vm_state_dir = state_root.join("vms").join(vm_id);
    std::fs::create_dir_all(&vm_state_dir).expect("create vm state dir");
    let self_uid = crate::fs_guard::current_euid();
    let creds = crate::credentials::ScopedVmCredentials::materialize(
        &vm_state_dir,
        "daemon-tok-r",
        "egress-tok-r",
        self_uid,
        self_uid,
    )
    .expect("materialize credentials");

    let spawn_mock_vm_info = |api_socket: PathBuf, requests: usize| {
        let _ = std::fs::remove_file(&api_socket);
        let listener = StdUnixListener::bind(&api_socket).expect("bind mock ch api");
        tokio::task::spawn_blocking(move || {
            use std::io::{Read as _, Write as _};
            let body = r#"{"state":"Running","memory_actual_size":1073741824}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            for _ in 0..requests {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut buf = [0_u8; 512];
                    let _ = stream.read(&mut buf);
                    let _ = stream.write_all(resp.as_bytes());
                }
            }
        })
    };

    // Persist a pre-`vmm_uid` manifest with `holder_vm_id: None`, `vmm_uid: None`,
    // `uid: 200_001`, and `cw-210020` socket paths — reproducing the exact live
    // deploy-survival failure mode.
    let manifest_store =
        crate::control_manifest::ControlManifestStore::new(&state_root).expect("manifest store");
    let manifest = crate::control_manifest::VmControlManifest {
        schema_version: crate::control_manifest::CONTROL_MANIFEST_SCHEMA_VERSION,
        vm_id: vm_id.to_owned(),
        environment_id: "env-restarted-r".to_owned(),
        organization_id: "org-restarted-r".to_owned(),
        claim_uid: "claim-restarted-r".to_owned(),
        pod_uid: "pod-restarted-r".to_owned(),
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
        launcher_pid: None,
        launcher_start_ticks: None,
        ch_pid: None,
        ch_start_ticks: None,
        uid_slot: regular_slot.slot_index,
        uid: regular_slot.uid,
        gid: regular_slot.gid,
        vmm_uid: None,
        vmm_gid: None,
        cgroup_path: holder_cg,
        netns_path: None,
        ch_api_socket: Some(ch_api_socket.clone()),
        vsock_socket: Some(vsock_socket.clone()),
        disk_path: Some(vm_state_dir.join("workspace.raw")),
        dm_thin_lv: None,
        attached_volumes: Vec::new(),
        runtime_artifact_sha256: None,
        runtime_dir_name: Some("w1a2b3c4d5e6".to_owned()),
        resources: res,
        baseline_cpu_quota_us: u64::from(res.vcpus) * DEFAULT_CPU_PERIOD_US,
        throttled_cpu_percent: None,
        quarantined: false,
        balloon_target_mib: 0,
        direct_udp_port: None,
        tenant_vni: 101,
        virtual_ip: Ipv4Addr::new(10, 240, 0, 1),
        credentials: creds.persisted_hashes(),
    };
    manifest_store
        .write_atomic(&manifest)
        .expect("persist restarted standby manifest");

    let warm_pool = Arc::new(WarmPoolState::new_for_test_with_capacity(210_000, 64));
    let hosted_vmm = Arc::new(
        HostedGuestVmmBackend::new_for_test(&state_root)
            .with_holder(Arc::clone(&fx.bridge))
            .with_test_warm_pool(Arc::clone(&warm_pool)),
    );
    let worker_2 = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-split-pod-contract-r".to_owned(),
                state_root: state_root.clone(),
                kernel_path: fx.dir.path().join("vmlinux"),
                snapshot_root: fx.dir.path().join("snapshots-r"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 64,
                uid_base: 200_000,
            },
            Arc::new(crate::cgroup::InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::clone(&hosted_vmm) as Arc<dyn VmmBackend>,
        )
        .expect("worker_2")
        .with_holder(Arc::clone(&fx.bridge)),
    );

    // Part 1: Worker restart adopts the restarted standby-claimed VM cleanly
    // instead of rejecting it as a non-standby UID mismatch and killing it.
    let ch_task = spawn_mock_vm_info(ch_api_socket.clone(), 1);
    let report = worker_2
        .adopt_from_holder()
        .await
        .expect("adopt restarted standby workload");
    ch_task.await.expect("mock vm.info task");

    assert_eq!(report.adopted_vms, vec![vm_id.to_owned()]);
    assert!(
        report.skipped_manifests.is_empty(),
        "restarted standby workload must not be skipped: {:?}",
        report.skipped_manifests
    );
    assert_eq!(hosted_vmm.vmm_owner_uid(vm_id), Some(standby_uid));
    assert_eq!(
        hosted_vmm.vsock_socket(vm_id).map(|(_, _, uid)| uid),
        Some(standby_uid)
    );
    assert!(
        warm_pool
            .uid_pool()
            .reserve_uid_if_in_range(standby_uid)
            .is_none(),
        "adopted standby UID 210020 must be reserved in warm_pool.uid_pool"
    );
    assert!(
        worker_2.uid_pool.reserve_slot(regular_slot).is_err(),
        "regular uid_slot 1 (200001) must remain reserved"
    );
    let refreshed = manifest_store
        .read(vm_id)
        .expect("read refreshed manifest")
        .expect("refreshed manifest must exist");
    assert_eq!(refreshed.vmm_uid, Some(standby_uid));
    assert_eq!(refreshed.vmm_gid, Some(standby_uid));
    assert_eq!(refreshed.holder_vm_id, None);

    // Part 2: `stop_vm` MUST preserve `vmm_uid == Some(210_020)` in the
    // persisted Stopped manifest even after the live vsock socket is gone,
    // and `destroy_vm` MUST release BOTH `210_020` and `200_001` cleanly.
    worker_2
        .stop_vm(vm_id)
        .await
        .expect("stop adopted restarted standby VM");
    assert_eq!(
        hosted_vmm.vmm_owner_uid(vm_id),
        Some(standby_uid),
        "stopped standby-claimed VM must retain its standby vmm_owner_uid for next start_vm"
    );
    let stopped_manifest = manifest_store
        .read(vm_id)
        .expect("read stopped manifest")
        .expect("stopped manifest must exist");
    assert_eq!(stopped_manifest.phase, VmPhase::Stopped);
    assert_eq!(
        stopped_manifest.vmm_uid,
        Some(standby_uid),
        "stopped manifest must preserve standby vmm_uid across stop_vm"
    );
    assert_eq!(stopped_manifest.vmm_gid, Some(standby_uid));

    worker_2
        .destroy_vm(vm_id)
        .await
        .expect("destroy stopped restarted standby VM");
    let re_standby = warm_pool
        .uid_pool()
        .reserve_uid_if_in_range(standby_uid)
        .expect("standby UID 210020 must be released cleanly on destroy_vm");
    warm_pool.uid_pool().release(re_standby);
    let re_regular = worker_2
        .uid_pool
        .reserve_slot(regular_slot)
        .expect("regular uid_slot 1 (200001) must be released cleanly on destroy_vm");
    worker_2.uid_pool.release(re_regular);

    // Part 3: Negative fail-closed test — a genuine foreign UID mismatch
    // (regular-pool UID `200_099` != `uid_slot.uid = 200_002`, outside the
    // warm-pool standby range) MUST be rejected by `adopt_from_holder`,
    // quarantined, and torn down from `cw-metal-holder`.
    let foreign_vm_id = "sandbox-foreign-uid-r";
    let foreign_slot = crate::uid_pool::UidSlot {
        slot_index: 2,
        uid: 200_002,
        gid: 200_002,
    };
    let foreign_uid: u32 = 200_099;
    assert!(
        hosted_vmm
            .reserve_adopted_standby_uid("vm-foreign-range-check", foreign_uid)
            .is_err(),
        "reserve_adopted_standby_uid must fail closed for UIDs outside warm_pool range"
    );

    let spawned_foreign = fx
        .bridge
        .spawn_vm(SpawnVmRequest {
            vm_id: foreign_vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["30".to_owned()],
                env: Vec::new(),
                working_dir: fx.dir.path().to_path_buf(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: Some(CgroupLimits {
                cpu_quota_us: u64::from(res.vcpus) * DEFAULT_CPU_PERIOD_US,
                cpu_period_us: DEFAULT_CPU_PERIOD_US,
                memory_max_bytes: cgroup_memory_max_bytes(res.memory_mib),
                memory_high_bytes: Some(cgroup_memory_high_bytes(res.memory_mib)),
                pids_max: DEFAULT_VMM_PIDS_MAX,
                io_weight: None,
            }),
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
        })
        .expect("spawn foreign-UID workload in holder");
    let foreign_sock_dir = fx.dir.path().join(format!("s/cw-{foreign_uid}/h/vms/v"));
    std::fs::create_dir_all(foreign_sock_dir.join("vsock")).expect("create foreign vsock dir");
    let foreign_ch_api = foreign_sock_dir.join("api.sock");
    let foreign_vsock = foreign_sock_dir.join("vsock/vsock.sock");
    let foreign_state_dir = state_root.join("vms").join(foreign_vm_id);
    std::fs::create_dir_all(&foreign_state_dir).expect("create foreign vm dir");
    let foreign_creds = crate::credentials::ScopedVmCredentials::materialize(
        &foreign_state_dir,
        "daemon-tok-foreign",
        "egress-tok-foreign",
        self_uid,
        self_uid,
    )
    .expect("materialize foreign credentials");

    let foreign_manifest = crate::control_manifest::VmControlManifest {
        vm_id: foreign_vm_id.to_owned(),
        holder_vm_id: None,
        holder_vm_token: Some(spawned_foreign.holder_vm_token),
        supervisor_pid: Some(spawned_foreign.supervisor_pid),
        uid_slot: foreign_slot.slot_index,
        uid: foreign_slot.uid,
        gid: foreign_slot.gid,
        vmm_uid: None,
        vmm_gid: None,
        cgroup_path: spawned_foreign
            .cgroup_path
            .expect("foreign holder cgroup path"),
        ch_api_socket: Some(foreign_ch_api.clone()),
        vsock_socket: Some(foreign_vsock),
        disk_path: Some(foreign_state_dir.join("workspace.raw")),
        runtime_dir_name: Some("2-deadbeef".to_owned()),
        credentials: foreign_creds.persisted_hashes(),
        ..manifest
    };
    manifest_store
        .write_atomic(&foreign_manifest)
        .expect("persist foreign UID manifest");

    let ch_task_foreign = spawn_mock_vm_info(foreign_ch_api, 1);
    let foreign_report = worker_2
        .adopt_from_holder()
        .await
        .expect("adopt with foreign UID mismatch");
    ch_task_foreign.await.expect("mock foreign vm.info task");

    assert!(
        foreign_report.adopted_vms.is_empty(),
        "foreign UID workload must never be adopted: {:?}",
        foreign_report.adopted_vms
    );
    assert_eq!(foreign_report.skipped_manifests.len(), 1);
    assert_eq!(foreign_report.skipped_manifests[0].0, foreign_vm_id);
    assert!(
        foreign_report.skipped_manifests[0]
            .1
            .contains("outside warm-pool standby range"),
        "expected fail-closed foreign UID reason, got: {}",
        foreign_report.skipped_manifests[0].1
    );
    assert!(
        worker_2.uid_pool.reserve_slot(foreign_slot).is_err(),
        "rejected foreign-UID manifest's regular uid_slot must be quarantined"
    );
    assert!(
        manifest_store
            .read(foreign_vm_id)
            .expect("read rejected manifest")
            .is_none(),
        "stale manifest for foreign-UID VM must be removed on rejection"
    );

    // Wait briefly for the spawned holder cleanup task to tear down the
    // rejected foreign-UID holder VM.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let inv = fx.bridge.adopt_inventory().expect("poll holder inventory");
            if inv.vms.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("rejected foreign-UID holder VM must be torn down cleanly");
}
