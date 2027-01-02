//! Regression tests for adversarial wave-audit findings P0-3, P1-1, P1-2, and
//! P1-7 on TC egress shaping and teardown (#8109, #9243, #9244).

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::net_egress::{
    InMemoryTcBackend, NetworkEgressConfig, NetworkEgressLimits, NetworkEgressShaper,
    TcQdiscBackend,
};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};
use codewire_metal_worker::vmm::{
    InProcessVmmBackend, MigrationTransferStats, VmTapInterface, VmmBackend, VmmHandle,
    VmmLaunchSpec,
};
use tokio::sync::Notify;

fn test_resources(vcpus: u32) -> VmResources {
    VmResources {
        vcpus,
        memory_mib: 1_024,
        disk_gib: 32,
    }
}

fn create_req(vm_id: &str) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-test".to_owned(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: test_resources(2),
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: format!("daemon-{vm_id}"),
        egress_token: format!("egress-{vm_id}"),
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
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

/// P1-2 (unit): generation-fenced `begin_vm_teardown` + `detach_vm_generation`
/// preserves both the dying VM's TC filter during teardown and a newly
/// recreated same-`vm_id` VM's TC filter when the stale teardown finishes.
#[test]
fn p1_2_net_egress_stale_generation_detach_never_strips_recreated_vm_tc_filter() {
    let backend = Arc::new(InMemoryTcBackend::new());
    let shaper = NetworkEgressShaper::new(
        NetworkEgressConfig::default(),
        Arc::clone(&backend) as Arc<dyn TcQdiscBackend>,
    )
    .expect("shaper");

    let (shaping_1, gen_1) = shaper
        .attach_vm_with_generation("vm-race", test_resources(2))
        .expect("attach gen 1");
    shaper
        .attach_vm_host_egress_uid("vm-race", 7, 225_001)
        .expect("install gen 1 tc filter");
    assert_eq!(backend.installed_for_host_uid(7, 225_001), Some(shaping_1));

    // Begin teardown of gen 1: filter for UID 225_001 must stay intact while
    // gen 1's VMM is still tearing down asynchronously.
    assert!(shaper.begin_vm_teardown("vm-race", gen_1));
    assert_eq!(backend.installed_for_host_uid(7, 225_001), Some(shaping_1));

    // Recreate same vm_id with gen 2 and a fresh UID 225_002 before gen 1
    // finishes teardown.
    let (shaping_2, gen_2) = shaper
        .attach_vm_with_generation("vm-race", test_resources(4))
        .expect("attach gen 2");
    assert_ne!(gen_1, gen_2);
    shaper
        .attach_vm_host_egress_uid("vm-race", 7, 225_002)
        .expect("install gen 2 tc filter");
    assert_eq!(
        backend.installed_for_host_uid(7, 225_001),
        Some(shaping_1),
        "recreating same vm_id must not prematurely strip dying gen 1 filter"
    );
    assert_eq!(backend.installed_for_host_uid(7, 225_002), Some(shaping_2));

    // Gen 1 finishes teardown -> removes ONLY UID 225_001, leaving gen 2 intact.
    assert!(shaper.detach_vm_generation("vm-race", gen_1));
    assert_eq!(backend.installed_for_host_uid(7, 225_001), None);
    assert_eq!(
        backend.installed_for_host_uid(7, 225_002),
        Some(shaping_2),
        "stale gen 1 teardown must never strip recreated gen 2 TC filter"
    );
    let active = shaper
        .attached_for("vm-race")
        .expect("gen 2 must stay attached");
    assert_eq!(active.generation, gen_2);
    assert_eq!(active.owner_uid, Some(225_002));
    assert!(active.kernel_attached);

    // Direct stale detach without begin_vm_teardown also returns false and
    // leaves gen 2 untouched.
    assert!(!shaper.detach_vm_generation("vm-race", gen_1));
    assert_eq!(backend.installed_for_host_uid(7, 225_002), Some(shaping_2));

    // Detaching the live gen 2 cleans up cleanly.
    assert!(shaper.detach_vm_generation("vm-race", gen_2));
    assert_eq!(backend.installed_for_host_uid(7, 225_002), None);
    assert!(shaper.attached_for("vm-race").is_none());
}

/// P1-2 (manager end-to-end): an async `destroy_vm_async` closure finishing
/// after the same `vm_id` has been recreated removes only instance 1's TC
/// egress filter and never strips instance 2's filter.
#[tokio::test]
async fn p1_2_destroy_vm_async_stale_closure_never_strips_recreated_same_vm_id_tc_filter() {
    struct GatedDestroyVmm {
        inner: InProcessVmmBackend,
        uid_by_vm: Mutex<HashMap<String, u32>>,
        destroy_calls: AtomicUsize,
        first_destroy_entered: Arc<Notify>,
        allow_first_destroy: Arc<Notify>,
    }

    #[async_trait::async_trait]
    impl VmmBackend for GatedDestroyVmm {
        async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            self.uid_by_vm
                .lock()
                .expect("lock uid_by_vm")
                .insert(spec.vm_id.clone(), spec.uid_slot.uid);
            self.inner.launch(spec).await
        }
        async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
            self.inner.stop(vm_id, handle).await
        }
        async fn pause(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
            self.inner.pause(vm_id, handle).await
        }
        async fn resume(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
            self.inner.resume(vm_id, handle).await
        }
        async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
            if self.destroy_calls.fetch_add(1, Ordering::AcqRel) == 0 {
                self.first_destroy_entered.notify_waiters();
                self.allow_first_destroy.notified().await;
            }
            self.inner.destroy(vm_id, handle).await
        }
        async fn snapshot(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            destination_dir: &Path,
        ) -> Result<(), WorkerError> {
            self.inner.snapshot(vm_id, handle, destination_dir).await
        }
        async fn receive_migration(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            self.inner.receive_migration(vm_id, handle, url).await
        }
        async fn send_migration(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            self.inner.send_migration(vm_id, handle, url).await
        }
        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            self.inner.verify_pagemap()
        }
        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }
        fn tap_interface(&self, vm_id: &str) -> Option<VmTapInterface> {
            let owner_uid = self
                .uid_by_vm
                .lock()
                .expect("lock uid_by_vm")
                .get(vm_id)
                .copied()?;
            Some(VmTapInterface::HostEgressUidIfIndex {
                ifindex: 7,
                owner_uid,
            })
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let kernel = tmp.path().join("vmlinux");
    std::fs::write(&kernel, b"fake-kernel").expect("write kernel");

    let first_entered = Arc::new(Notify::new());
    let allow_first = Arc::new(Notify::new());
    let vmm = Arc::new(GatedDestroyVmm {
        inner: InProcessVmmBackend::new(),
        uid_by_vm: Mutex::new(HashMap::new()),
        destroy_calls: AtomicUsize::new(0),
        first_destroy_entered: Arc::clone(&first_entered),
        allow_first_destroy: Arc::clone(&allow_first),
    });
    let tc = Arc::new(InMemoryTcBackend::new());
    let shaper = Arc::new(
        NetworkEgressShaper::new(
            NetworkEgressConfig {
                limits: NetworkEgressLimits::default(),
                fail_closed: true,
                enabled: true,
            },
            Arc::clone(&tc) as Arc<dyn TcQdiscBackend>,
        )
        .expect("shaper"),
    );

    let manager = Arc::new(
        MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-p1-2".to_owned(),
                state_root: tmp.path().join("state"),
                snapshot_root: tmp.path().join("snapshots"),
                kernel_path: kernel,
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 8,
                uid_base: 225_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .expect("manager")
        .with_net_egress_shaper(shaper),
    );

    let vm_id = "vm-recreate-race";
    let first_rec = manager
        .create_vm(create_req(vm_id))
        .await
        .expect("create instance 1");
    let uid_1 = first_rec.uid;
    assert!(
        tc.installed_for_host_uid(7, uid_1).is_some(),
        "instance 1 TC filter must be installed on uid {uid_1}"
    );

    // Start async destroy of instance 1; its VMM teardown blocks on `allow_first`.
    assert!(
        manager
            .destroy_vm_async(vm_id)
            .await
            .expect("destroy_vm_async")
    );
    tokio::time::timeout(Duration::from_secs(2), first_entered.notified())
        .await
        .expect("async destroy entered vmm.destroy");
    assert!(
        tc.installed_for_host_uid(7, uid_1).is_some(),
        "instance 1 TC filter must remain installed while vmm.destroy is in flight"
    );

    // Recreate the exact same vm_id while instance 1 is still tearing down!
    let second_rec = manager
        .create_vm(create_req(vm_id))
        .await
        .expect("recreate instance 2 with same vm_id");
    let uid_2 = second_rec.uid;
    assert_ne!(uid_1, uid_2, "recreated VM must get a distinct UID");
    assert!(
        tc.installed_for_host_uid(7, uid_1).is_some(),
        "recreating instance 2 must NOT strip still-tearing-down instance 1 TC filter"
    );
    assert!(
        tc.installed_for_host_uid(7, uid_2).is_some(),
        "instance 2 TC filter must be installed on uid {uid_2}"
    );

    // Unblock instance 1's async teardown and wait for uid_1's filter to clear.
    allow_first.notify_waiters();
    let deadline = Instant::now() + Duration::from_secs(3);
    while tc.installed_for_host_uid(7, uid_1).is_some() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for instance 1 TC filter cleanup"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Instance 2's TC filter and shaper attachment MUST remain completely intact!
    assert!(
        tc.installed_for_host_uid(7, uid_2).is_some(),
        "stale async teardown of instance 1 must NEVER strip recreated instance 2 TC filter"
    );
    let attached_2 = manager
        .net_egress_shaper()
        .attached_for(vm_id)
        .expect("instance 2 must remain attached in NetworkEgressShaper");
    assert_eq!(attached_2.owner_uid, Some(uid_2));
    assert!(attached_2.kernel_attached);

    manager.destroy_vm(vm_id).await.expect("cleanup instance 2");
    assert!(tc.installed_for_host_uid(7, uid_2).is_none());
}

#[cfg(target_os = "linux")]
mod linux_holder_audit_tests {
    use std::collections::{HashMap, HashSet};
    use std::net::Ipv4Addr;
    use std::os::fd::AsFd as _;
    use std::os::unix::net::UnixListener as StdUnixListener;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use codewire_metal_holder::protocol::{
        AdoptInventoryResponse, AdoptedVmEntry, ClearVmEgressShapingResponse, ErrorCode,
        HealthResponse, HolderRequest, HolderResponse, MIN_SUPPORTED_PROTOCOL_VERSION,
        MemoryTelemetryResponse, PROTOCOL_VERSION, ReattachFdsResponse, SetVmEgressShapingResponse,
        TeardownVmResponse, VmRole, advertised_capabilities_for_hotswap,
    };
    use codewire_metal_holder::wire::linux::{recv_frame_with_fds, send_frame_with_fds};
    use codewire_metal_worker::cgroup::{
        DEFAULT_CPU_PERIOD_US, InMemoryCgroupManager, LinuxCgroupV2Manager,
    };
    use codewire_metal_worker::control_manifest::{
        CONTROL_MANIFEST_SCHEMA_VERSION, ControlManifestStore, VmControlManifest,
    };
    use codewire_metal_worker::credentials::ScopedVmCredentials;
    use codewire_metal_worker::error::WorkerError;
    use codewire_metal_worker::holder_client::HolderBridge;
    use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
    use codewire_metal_worker::net_egress::{NetworkEgressConfig, NetworkEgressShaper};
    use codewire_metal_worker::netns::InMemoryNetnsManager;
    use codewire_metal_worker::runtime_cache::{
        RuntimeArtifactCache, run_startup_runtime_cache_gc,
    };
    use codewire_metal_worker::types::{LaunchMode, VmPhase};
    use codewire_metal_worker::vmm::{
        AdoptedVmmRegistration, InProcessVmmBackend, MigrationTransferStats, VmTapInterface,
        VmmBackend, VmmHandle, VmmLaunchSpec,
    };
    use time::OffsetDateTime;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::UnixListener as TokioUnixListener;

    use super::{create_req, test_resources};

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum HolderEvent {
        TeardownVm {
            vm_id: String,
            grace_timeout_ms: Option<u64>,
        },
        SetEgress {
            owner_uid: u32,
        },
        ClearEgress {
            owner_uid: u32,
        },
    }

    struct TeardownGate {
        released: Mutex<bool>,
        cv: Condvar,
    }

    impl TeardownGate {
        fn new() -> Self {
            Self {
                released: Mutex::new(false),
                cv: Condvar::new(),
            }
        }
        fn wait(&self) {
            let mut g = self.released.lock().expect("lock gate");
            while !*g {
                g = self.cv.wait(g).expect("wait gate");
            }
        }
        fn release(&self) {
            let mut g = self.released.lock().expect("lock gate");
            *g = true;
            self.cv.notify_all();
        }
    }

    struct MockHolderState {
        inventory: Vec<AdoptedVmEntry>,
        fail_teardown_vms: HashSet<String>,
        gated_teardown_vms: HashMap<String, Arc<TeardownGate>>,
        events: Vec<HolderEvent>,
    }

    struct MockHolderServer {
        state: Arc<Mutex<MockHolderState>>,
        shutdown: Arc<AtomicBool>,
        sock_path: PathBuf,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl MockHolderServer {
        fn start(sock_path: PathBuf, state: Arc<Mutex<MockHolderState>>) -> Self {
            let listener = StdUnixListener::bind(&sock_path).expect("bind mock holder");
            listener.set_nonblocking(true).expect("set nonblocking");
            let shutdown = Arc::new(AtomicBool::new(false));
            let shutdown_bg = Arc::clone(&shutdown);
            let state_bg = Arc::clone(&state);
            let handle = std::thread::spawn(move || {
                while !shutdown_bg.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let st = Arc::clone(&state_bg);
                            let sd = Arc::clone(&shutdown_bg);
                            std::thread::spawn(move || {
                                let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
                                while !sd.load(Ordering::Acquire) {
                                    match recv_frame_with_fds(stream.as_fd()) {
                                        Ok(Some((payload, _))) => {
                                            let req: HolderRequest =
                                                serde_json::from_slice(&payload)
                                                    .expect("decode HolderRequest");
                                            let resp = handle_req(&st, req);
                                            let encoded = serde_json::to_vec(&resp)
                                                .expect("encode HolderResponse");
                                            if send_frame_with_fds(stream.as_fd(), &encoded, &[])
                                                .is_err()
                                            {
                                                break;
                                            }
                                        }
                                        Ok(None) => break,
                                        Err(codewire_metal_holder::error::HolderError::Io(
                                            ref e,
                                        )) if matches!(
                                            e.kind(),
                                            std::io::ErrorKind::WouldBlock
                                                | std::io::ErrorKind::TimedOut
                                        ) =>
                                        {
                                            continue;
                                        }
                                        Err(_) => break,
                                    }
                                }
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                state,
                shutdown,
                sock_path,
                handle: Some(handle),
            }
        }

        fn events(&self) -> Vec<HolderEvent> {
            self.state.lock().expect("lock state").events.clone()
        }
    }

    impl Drop for MockHolderServer {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            let _ = std::os::unix::net::UnixStream::connect(&self.sock_path);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn handle_req(state: &Arc<Mutex<MockHolderState>>, req: HolderRequest) -> HolderResponse {
        match req {
            HolderRequest::Ping => {
                let live_vms = state.lock().expect("lock").inventory.len();
                HolderResponse::Pong(HealthResponse {
                    protocol_version: PROTOCOL_VERSION,
                    min_protocol_version: Some(MIN_SUPPORTED_PROTOCOL_VERSION),
                    max_protocol_version: Some(PROTOCOL_VERSION),
                    binary_sha256: None,
                    capabilities: advertised_capabilities_for_hotswap(false),
                    holder_pid: std::process::id(),
                    uptime_secs: 1,
                    live_vms,
                    ready: true,
                })
            }
            HolderRequest::AdoptInventory => {
                let vms = state.lock().expect("lock").inventory.clone();
                HolderResponse::AdoptInventory(AdoptInventoryResponse { vms })
            }
            HolderRequest::ReattachFds(r) => HolderResponse::ReattachFds(ReattachFdsResponse {
                vm_id: r.vm_id.clone(),
                holder_vm_token: format!("tok-{}", r.vm_id),
                fds: Vec::new(),
            }),
            HolderRequest::TeardownVm(r) => {
                let (gate, fail) = {
                    let mut g = state.lock().expect("lock");
                    g.events.push(HolderEvent::TeardownVm {
                        vm_id: r.vm_id.clone(),
                        grace_timeout_ms: r.grace_timeout_ms,
                    });
                    (
                        g.gated_teardown_vms.get(&r.vm_id).cloned(),
                        g.fail_teardown_vms.contains(&r.vm_id),
                    )
                };
                if let Some(gate) = gate {
                    gate.wait();
                }
                if fail {
                    return HolderResponse::Error {
                        code: ErrorCode::Internal,
                        message: format!("injected holder teardown failure for {}", r.vm_id),
                    };
                }
                HolderResponse::TeardownVm(TeardownVmResponse {
                    vm_id: r.vm_id,
                    exited_cleanly: true,
                    cgroup_killed: true,
                })
            }
            HolderRequest::SetVmEgressShaping(r) => {
                state
                    .lock()
                    .expect("lock")
                    .events
                    .push(HolderEvent::SetEgress {
                        owner_uid: r.owner_uid,
                    });
                HolderResponse::SetVmEgressShaping(SetVmEgressShapingResponse {
                    ifname: r.ifname.unwrap_or_else(|| "eth0".to_owned()),
                    ifindex: 7,
                    owner_uid: r.owner_uid,
                })
            }
            HolderRequest::ClearVmEgressShaping(r) => {
                state
                    .lock()
                    .expect("lock")
                    .events
                    .push(HolderEvent::ClearEgress {
                        owner_uid: r.owner_uid,
                    });
                HolderResponse::ClearVmEgressShaping(ClearVmEgressShapingResponse {
                    owner_uid: r.owner_uid,
                    removed: true,
                })
            }
            HolderRequest::GetMemoryTelemetry => {
                HolderResponse::MemoryTelemetry(MemoryTelemetryResponse {
                    memory_current_bytes: Some(512 * 1024 * 1024),
                    memory_max_bytes: Some(16 * 1024 * 1024 * 1024),
                    memory_psi_some_avg10_bps: Some(0),
                    memory_psi_full_avg10_bps: Some(0),
                    vms: Vec::new(),
                })
            }
            other => HolderResponse::Error {
                code: ErrorCode::InvalidRequest,
                message: format!("unexpected mock holder request: {other:?}"),
            },
        }
    }

    struct SplitPodTestVmm {
        inner: InProcessVmmBackend,
        uid_by_vm: Mutex<HashMap<String, u32>>,
        fail_destroy: bool,
    }

    #[async_trait::async_trait]
    impl VmmBackend for SplitPodTestVmm {
        async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
            self.uid_by_vm
                .lock()
                .expect("lock")
                .insert(spec.vm_id.clone(), spec.uid_slot.uid);
            self.inner.launch(spec).await
        }
        async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
            self.inner.stop(vm_id, handle).await
        }
        async fn pause(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
            self.inner.pause(vm_id, handle).await
        }
        async fn resume(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
            self.inner.resume(vm_id, handle).await
        }
        async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
            if self.fail_destroy {
                return Err(WorkerError::Vmm(format!(
                    "simulated split-Pod VMM destroy failure for {vm_id}"
                )));
            }
            self.inner.destroy(vm_id, handle).await
        }
        async fn snapshot(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            destination_dir: &Path,
        ) -> Result<(), WorkerError> {
            self.inner.snapshot(vm_id, handle, destination_dir).await
        }
        async fn receive_migration(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
        ) -> Result<(), WorkerError> {
            self.inner.receive_migration(vm_id, handle, url).await
        }
        async fn send_migration(
            &self,
            vm_id: &str,
            handle: &VmmHandle,
            url: &codewire_metal_worker::ch_api::MigrationTransportUrl,
        ) -> Result<MigrationTransferStats, WorkerError> {
            self.inner.send_migration(vm_id, handle, url).await
        }
        fn verify_pagemap(&self) -> Result<bool, WorkerError> {
            self.inner.verify_pagemap()
        }
        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }
        fn tap_interface(&self, vm_id: &str) -> Option<VmTapInterface> {
            let owner_uid = self.uid_by_vm.lock().expect("lock").get(vm_id).copied()?;
            Some(VmTapInterface::HostEgressUid {
                ifname: String::new(),
                owner_uid,
            })
        }
        fn register_adopted_vm(&self, vm_id: &str, adopted: AdoptedVmmRegistration) {
            self.uid_by_vm
                .lock()
                .expect("lock")
                .insert(vm_id.to_owned(), adopted.owner_uid);
        }
        fn unregister_adopted_vm(&self, vm_id: &str) {
            self.uid_by_vm.lock().expect("lock").remove(vm_id);
        }
    }

    async fn spawn_mock_ch_vm_info(ch_sock: PathBuf) -> tokio::task::JoinHandle<()> {
        let listener = TokioUnixListener::bind(&ch_sock).expect("bind mock ch.sock");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept ch vm.info");
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            let body = r#"{"state":"Running"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.expect("write resp");
        })
    }

    fn build_manifest(
        state_root: &Path,
        vm_id: &str,
        uid_slot: u32,
        uid: u32,
        cgroup_path: PathBuf,
        ch_api_socket: PathBuf,
        runtime_sha: Option<String>,
    ) -> VmControlManifest {
        use std::os::unix::fs::MetadataExt as _;
        let vm_state_dir = state_root.join("vms").join(vm_id);
        std::fs::create_dir_all(&vm_state_dir).expect("mkdir vm_state_dir");
        let euid = std::fs::metadata(&vm_state_dir)
            .expect("stat vm_state_dir")
            .uid();
        let res = test_resources(2);
        VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: vm_id.to_owned(),
            environment_id: format!("env-{vm_id}"),
            organization_id: "org-test".to_owned(),
            claim_uid: format!("claim-{vm_id}"),
            pod_uid: format!("pod-{vm_id}"),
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
            holder_vm_token: Some(format!("tok-{vm_id}")),
            supervisor_pid: Some(4000 + uid_slot),
            supervisor_start_ticks: Some(12345),
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: None,
            ch_start_ticks: None,
            uid_slot,
            uid,
            gid: uid,
            vmm_uid: Some(uid),
            vmm_gid: Some(uid),
            cgroup_path,
            netns_path: None,
            ch_api_socket: Some(ch_api_socket),
            vsock_socket: Some(vm_state_dir.join("vsock.sock")),
            disk_path: None,
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: runtime_sha,
            runtime_dir_name: Some(format!("w-{vm_id}")),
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
                euid,
                euid,
            )
            .expect("materialize creds")
            .persisted_hashes(),
        }
    }

    /// P0-3: in split-Pod mode, `LinuxCgroupV2Manager::destroy` hits `NotFound`
    /// on holder-namespace cgroup paths and returns `Ok(())`. When VMM/holder
    /// teardown fails across `destroy_vm`, `destroy_vm_async` (standard), or
    /// `destroy_vm_async` (confidential), TC egress MUST NOT be stripped.
    #[tokio::test]
    async fn p0_3_split_pod_failed_teardown_with_missing_local_cgroup_retains_tc_egress() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_root = tmp.path().join("state");
        let sock_path = tmp.path().join("holder.sock");
        let kernel = tmp.path().join("vmlinux");
        let igvm = tmp.path().join("stage0.igvm");
        std::fs::write(&kernel, b"fake-kernel").expect("write kernel");
        std::fs::write(&igvm, b"fake-igvm").expect("write igvm");

        // Case A: Adopted split-Pod VM whose holder-namespace cgroup path does
        // NOT exist in the worker Pod (so LinuxCgroupV2Manager::destroy gets
        // ENOENT -> Ok(())), and holder TeardownVm fails during `destroy_vm`.
        let ch_sock = state_root.join("vms/vm-p03-sync/ch.sock");
        let holder_only_cgroup = tmp.path().join("nonexistent-holder-cgroup-ns/vm-p03-sync");
        let store = ControlManifestStore::new(&state_root).expect("store");
        let manifest = build_manifest(
            &state_root,
            "vm-p03-sync",
            2,
            223_002,
            holder_only_cgroup.clone(),
            ch_sock.clone(),
            None,
        );
        store.write_atomic(&manifest).expect("write manifest");
        let ch_srv = spawn_mock_ch_vm_info(ch_sock).await;

        let holder_state = Arc::new(Mutex::new(MockHolderState {
            inventory: vec![AdoptedVmEntry {
                vm_id: "vm-p03-sync".to_owned(),
                holder_vm_token: "tok-vm-p03-sync".to_owned(),
                role: VmRole::Workload,
                supervisor_pid: 4002,
                supervisor_start_ticks: 12345,
                launcher_pid: None,
                launcher_start_ticks: None,
                ch_pid: None,
                ch_start_ticks: None,
                uid: Some(223_002),
                cgroup_path: Some(holder_only_cgroup),
                direct_udp_port: None,
                has_vsock_api_fd: false,
                has_log_fds: false,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
                tearing_down: false,
            }],
            fail_teardown_vms: HashSet::from(["vm-p03-sync".to_owned()]),
            gated_teardown_vms: HashMap::new(),
            events: Vec::new(),
        }));
        let mock = MockHolderServer::start(sock_path.clone(), holder_state);
        let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect mock holder"));
        let shaper = Arc::new(
            NetworkEgressShaper::new_linux_with_holder(
                NetworkEgressConfig::default(),
                Arc::clone(&bridge),
            )
            .expect("shaper"),
        );
        // Use REAL LinuxCgroupV2Manager::with_holder so destroy() genuinely
        // executes fs::remove_dir on the missing holder cgroup path -> NotFound -> Ok(()).
        let worker_cgroup_root = tmp.path().join("worker-cg");
        std::fs::create_dir_all(&worker_cgroup_root).expect("mkdir worker-cg");
        let cgroups = Arc::new(
            LinuxCgroupV2Manager::new(worker_cgroup_root).with_holder(Arc::clone(&bridge)),
        );

        let manager = Arc::new(
            MetalVmManager::new(
                WorkerConfig {
                    node_name: "metal-p03".to_owned(),
                    state_root,
                    snapshot_root: tmp.path().join("snapshots"),
                    kernel_path: kernel.clone(),
                    total_vcpus: 16,
                    total_memory_mib: 16_384,
                    max_vms: 16,
                    uid_base: 223_000,
                },
                cgroups,
                Arc::new(InMemoryNetnsManager::default()),
                Arc::new(SplitPodTestVmm {
                    inner: InProcessVmmBackend::new(),
                    uid_by_vm: Mutex::new(HashMap::new()),
                    fail_destroy: true,
                }),
            )
            .expect("manager")
            .with_holder(Arc::clone(&bridge))
            .with_net_egress_shaper(shaper)
            .with_sev_snp_capable(true)
            .expect("sev-snp")
            .with_igvm_path(igvm),
        );

        let report = manager.adopt_from_holder().await.expect("adopt");
        ch_srv.await.expect("join ch");
        assert_eq!(report.adopted_vms, vec!["vm-p03-sync"]);

        // 1. destroy_vm fails VMM + holder teardown; LinuxCgroupV2Manager::destroy
        //    returns Ok(()) on NotFound -> ClearVmEgressShaping MUST NOT run!
        manager
            .destroy_vm("vm-p03-sync")
            .await
            .expect("destroy_vm returns Ok after quarantining");
        assert_eq!(manager.quarantined_uid_count(), 1);
        assert!(
            !mock
                .events()
                .iter()
                .any(|e| matches!(e, HolderEvent::ClearEgress { owner_uid: 223_002 })),
            "P0-3: destroy_vm must NOT strip TC egress when holder teardown failed; events={:?}",
            mock.events()
        );

        // 2. Standard destroy_vm_async fails VMM destroy while local cgroup
        //    destroy returns Ok(()) -> ClearVmEgressShaping MUST NOT run!
        let rec_async = manager
            .create_vm(create_req("vm-p03-async"))
            .await
            .expect("create vm-p03-async");
        let async_uid = rec_async.uid;
        assert!(
            manager
                .destroy_vm_async("vm-p03-async")
                .await
                .expect("destroy_vm_async")
        );
        let deadline = Instant::now() + Duration::from_secs(3);
        while manager.quarantined_uid_count() < 2 {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for async teardown UID quarantine"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !mock.events().iter().any(
                |e| matches!(e, HolderEvent::ClearEgress { owner_uid } if *owner_uid == async_uid)
            ),
            "P0-3: destroy_vm_async must NOT strip TC egress when VMM destroy failed; events={:?}",
            mock.events()
        );

        // 3. Confidential destroy_vm_async fails VMM destroy while local cgroup
        //    destroy returns Ok(()) -> ClearVmEgressShaping MUST NOT run!
        let mut conf_req = create_req("vm-p03-conf");
        conf_req.confidential = Some(
            codewire_metal_worker::confidential::ConfidentialLaunchSpec::from_init_data(
                "version = \"0.1.0\"\n".to_owned(),
                None,
            )
            .expect("confidential spec"),
        );
        let rec_conf = manager
            .create_vm(conf_req)
            .await
            .expect("create vm-p03-conf");
        let conf_uid = rec_conf.uid;
        assert!(
            manager
                .destroy_vm_async("vm-p03-conf")
                .await
                .expect("confidential destroy_vm_async")
        );
        assert_eq!(manager.quarantined_uid_count(), 3);
        assert!(
            !mock.events().iter().any(
                |e| matches!(e, HolderEvent::ClearEgress { owner_uid } if *owner_uid == conf_uid)
            ),
            "P0-3: confidential destroy_vm_async must NOT strip TC egress when VMM destroy failed; events={:?}",
            mock.events()
        );
    }

    /// P1-1: worker restart during in-flight holder teardown must quarantine
    /// tearing-down VM UIDs, keep TC egress intact until coalesced `TeardownVm`
    /// succeeds (with `grace_timeout_ms: None`), and pin `runtime_artifact_sha256`
    /// during startup runtime-cache GC.
    #[tokio::test]
    async fn p1_1_manager_adopt_and_runtime_cache_gc_preserve_tearing_down_uid_tc_egress_and_digest()
     {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_root = tmp.path().join("state");
        let sock_path = tmp.path().join("holder-p1-1.sock");

        // Stage two runtime-cache bundles: one referenced ONLY by the
        // tearing-down VM, and one truly unreferenced stale bundle.
        let cache = RuntimeArtifactCache::new(&state_root);
        let src_td = tmp.path().join("src-td");
        let src_stale = tmp.path().join("src-stale");
        std::fs::create_dir_all(&src_td).expect("mkdir src-td");
        std::fs::create_dir_all(&src_stale).expect("mkdir src-stale");
        std::fs::write(src_td.join("cloud-hypervisor"), b"ch-tearing-down-v1").expect("write");
        std::fs::write(src_stale.join("cloud-hypervisor"), b"ch-stale-v0").expect("write");
        let td_bundle = cache.stage_from_dir(&src_td).expect("stage td bundle");
        let stale_bundle = cache
            .stage_from_dir(&src_stale)
            .expect("stage stale bundle");

        // Write a live control manifest for `vm-td-manifest` (mid-teardown in
        // holder) while `vm-td-nomanifest` already had its manifest removed.
        let store = ControlManifestStore::new(&state_root).expect("store");
        let td_manifest = build_manifest(
            &state_root,
            "vm-td-manifest",
            5,
            224_005,
            state_root.join("cg/vm-td-manifest"),
            state_root.join("vms/vm-td-manifest/ch.sock"),
            Some(td_bundle.sha256.clone()),
        );
        store.write_atomic(&td_manifest).expect("write manifest");

        let gate_manifest = Arc::new(TeardownGate::new());
        let gate_nomanifest = Arc::new(TeardownGate::new());
        let mut gates = HashMap::new();
        gates.insert("vm-td-manifest".to_owned(), Arc::clone(&gate_manifest));
        gates.insert("vm-td-nomanifest".to_owned(), Arc::clone(&gate_nomanifest));

        let holder_state = Arc::new(Mutex::new(MockHolderState {
            inventory: vec![
                AdoptedVmEntry {
                    vm_id: "vm-td-manifest".to_owned(),
                    holder_vm_token: "tok-vm-td-manifest".to_owned(),
                    role: VmRole::Workload,
                    supervisor_pid: 4005,
                    supervisor_start_ticks: 12345,
                    launcher_pid: None,
                    launcher_start_ticks: None,
                    ch_pid: None,
                    ch_start_ticks: None,
                    uid: Some(224_005),
                    cgroup_path: Some(state_root.join("cg/vm-td-manifest")),
                    direct_udp_port: None,
                    has_vsock_api_fd: false,
                    has_log_fds: false,
                    runtime_artifact_sha256: Some(td_bundle.sha256.clone()),
                    image_disk_build_id: None,
                    tearing_down: true,
                },
                AdoptedVmEntry {
                    vm_id: "vm-td-nomanifest".to_owned(),
                    holder_vm_token: "tok-vm-td-nomanifest".to_owned(),
                    role: VmRole::Workload,
                    supervisor_pid: 4006,
                    supervisor_start_ticks: 12346,
                    launcher_pid: None,
                    launcher_start_ticks: None,
                    ch_pid: None,
                    ch_start_ticks: None,
                    uid: Some(224_006),
                    cgroup_path: Some(state_root.join("cg/vm-td-nomanifest")),
                    direct_udp_port: None,
                    has_vsock_api_fd: false,
                    has_log_fds: false,
                    runtime_artifact_sha256: Some(td_bundle.sha256.clone()),
                    image_disk_build_id: None,
                    tearing_down: true,
                },
            ],
            fail_teardown_vms: HashSet::new(),
            gated_teardown_vms: gates,
            events: Vec::new(),
        }));
        let mock = MockHolderServer::start(sock_path.clone(), holder_state);
        let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect mock holder"));
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-p1-1".to_owned(),
                state_root,
                snapshot_root: tmp.path().join("snapshots"),
                kernel_path: tmp.path().join("vmlinux"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: 224_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("manager")
        .with_holder(Arc::clone(&bridge));

        let report = manager.adopt_from_holder().await.expect("adopt");
        assert!(report.adopted_vms.is_empty());
        assert!(report.orphan_holder_vms.is_empty());
        assert_eq!(
            report.tearing_down_holder_vms,
            vec!["vm-td-manifest", "vm-td-nomanifest"]
        );
        // Both tearing-down UIDs must be quarantined immediately so no new VM
        // can reuse them while teardown is in flight.
        assert_eq!(manager.quarantined_uid_count(), 2);

        // Wait until both coalesced TeardownVm RPCs arrive with grace=None.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let ev = mock.events();
            let saw_both = ev.contains(&HolderEvent::TeardownVm {
                vm_id: "vm-td-manifest".to_owned(),
                grace_timeout_ms: None,
            }) && ev.contains(&HolderEvent::TeardownVm {
                vm_id: "vm-td-nomanifest".to_owned(),
                grace_timeout_ms: None,
            });
            if saw_both {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected coalesced TeardownVm(grace=None) for both tearing-down VMs; events={ev:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // While teardown is still in flight, TC egress MUST NOT be cleared!
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert!(
            !mock
                .events()
                .iter()
                .any(|e| matches!(e, HolderEvent::ClearEgress { .. })),
            "P1-1: TC egress must remain intact while holder teardown is in flight; events={:?}",
            mock.events()
        );

        // Run startup runtime-cache GC with max_unreferenced=0: the bundle
        // referenced by the tearing-down VMs MUST survive while the stale bundle
        // is evicted!
        let gc = run_startup_runtime_cache_gc(
            bridge.adopt_inventory_async().await,
            manager.control_manifests(),
            None,
            Some(&cache),
            0,
        )
        .expect("startup runtime-cache GC");
        assert_eq!(gc.bare.expect("bare gc").removed, 1);
        assert!(
            td_bundle.dir.is_dir(),
            "P1-1: tearing-down VM runtime-cache bundle must stay pinned across startup GC"
        );
        assert!(
            !stale_bundle.dir.exists(),
            "unreferenced stale bundle should be evicted"
        );

        // Release both teardowns -> TC egress is NOW cleared for both UIDs.
        gate_manifest.release();
        gate_nomanifest.release();
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let ev = mock.events();
            let cleared_both = ev.contains(&HolderEvent::ClearEgress { owner_uid: 224_005 })
                && ev.contains(&HolderEvent::ClearEgress { owner_uid: 224_006 });
            if cleared_both {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "expected ClearEgress after teardowns completed; events={ev:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// P1-7: `spawn_holder_vm_cleanup` MUST NOT clear holder TC egress when
    /// `teardown_vm_async` returns `Err`, while still clearing TC egress when
    /// `teardown_vm_async` succeeds.
    #[tokio::test]
    async fn p1_7_manager_adopt_orphan_cleanup_teardown_failure_retains_holder_tc_egress() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_root = tmp.path().join("state");
        let sock_path = tmp.path().join("holder-p1-7.sock");

        let holder_state = Arc::new(Mutex::new(MockHolderState {
            inventory: vec![
                AdoptedVmEntry {
                    vm_id: "vm-orphan-fail".to_owned(),
                    holder_vm_token: "tok-orphan-fail".to_owned(),
                    role: VmRole::Workload,
                    supervisor_pid: 4009,
                    supervisor_start_ticks: 99991,
                    launcher_pid: None,
                    launcher_start_ticks: None,
                    ch_pid: None,
                    ch_start_ticks: None,
                    uid: Some(226_009),
                    cgroup_path: None,
                    direct_udp_port: None,
                    has_vsock_api_fd: false,
                    has_log_fds: false,
                    runtime_artifact_sha256: None,
                    image_disk_build_id: None,
                    tearing_down: false,
                },
                AdoptedVmEntry {
                    vm_id: "vm-orphan-ok".to_owned(),
                    holder_vm_token: "tok-orphan-ok".to_owned(),
                    role: VmRole::Workload,
                    supervisor_pid: 4010,
                    supervisor_start_ticks: 99992,
                    launcher_pid: None,
                    launcher_start_ticks: None,
                    ch_pid: None,
                    ch_start_ticks: None,
                    uid: Some(226_010),
                    cgroup_path: None,
                    direct_udp_port: None,
                    has_vsock_api_fd: false,
                    has_log_fds: false,
                    runtime_artifact_sha256: None,
                    image_disk_build_id: None,
                    tearing_down: false,
                },
            ],
            fail_teardown_vms: HashSet::from(["vm-orphan-fail".to_owned()]),
            gated_teardown_vms: HashMap::new(),
            events: Vec::new(),
        }));
        let mock = MockHolderServer::start(sock_path.clone(), holder_state);
        let bridge = Arc::new(HolderBridge::connect(sock_path).expect("connect mock holder"));
        let manager = MetalVmManager::new(
            WorkerConfig {
                node_name: "metal-p1-7".to_owned(),
                state_root,
                snapshot_root: tmp.path().join("snapshots"),
                kernel_path: tmp.path().join("vmlinux"),
                total_vcpus: 16,
                total_memory_mib: 16_384,
                max_vms: 16,
                uid_base: 226_000,
            },
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("manager")
        .with_holder(Arc::clone(&bridge));

        let report = manager.adopt_from_holder().await.expect("adopt");
        assert_eq!(
            report.orphan_holder_vms,
            vec!["vm-orphan-fail", "vm-orphan-ok"]
        );
        assert_eq!(manager.quarantined_uid_count(), 2);

        // Wait for both TeardownVm RPCs and for the succeeding orphan's ClearEgress.
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let ev = mock.events();
            let saw_fail_td = ev.iter().any(|e| {
                matches!(
                    e,
                    HolderEvent::TeardownVm { vm_id, .. } if vm_id == "vm-orphan-fail"
                )
            });
            let saw_ok_clear = ev.contains(&HolderEvent::ClearEgress { owner_uid: 226_010 });
            if saw_fail_td && saw_ok_clear {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for orphan cleanup events; events={ev:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Allow any buggy unconditional clear for vm-orphan-fail to fire if present.
        tokio::time::sleep(Duration::from_millis(60)).await;
        let events = mock.events();
        assert!(
            !events.contains(&HolderEvent::ClearEgress { owner_uid: 226_009 }),
            "P1-7: failed orphan TeardownVm must NOT clear holder TC egress; events={events:?}"
        );
        assert!(
            events.contains(&HolderEvent::ClearEgress { owner_uid: 226_010 }),
            "succeeding orphan TeardownVm must clear holder TC egress; events={events:?}"
        );
    }
}
