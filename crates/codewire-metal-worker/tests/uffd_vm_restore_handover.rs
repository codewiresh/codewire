//! Integration tests for #8538: direct `UffdBridge` handover into Cloud
//! Hypervisor `PUT /api/v1/vm.restore`, overlapped VMM spawn + manifest/hot-chunk
//! fetch, fail-closed `FatalFaultCallback` guest termination, and SEV-SNP
//! confidentiality boundaries.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use codewire_metal_worker::admission::{
    AdmissionDenyReason, VmAdmissionGate, VmAdmissionPolicy, VmAdmissionRequest,
};
use codewire_metal_worker::cgroup::{CgroupManager as _, InMemoryCgroupManager};
use codewire_metal_worker::ch_api::{self, MigrationTransportUrl};
use codewire_metal_worker::confidential::ConfidentialLaunchSpec;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};
use codewire_metal_worker::uffd::{
    ChunkDescriptor, ChunkManifest, UffdRegionMapping, probe_uffd_capability, sha256_hex,
    validate_uffd_regions,
};
use codewire_metal_worker::uffd_bridge::{
    UffdBridge, UffdBridgeMode, UffdFallbackPolicy, UffdHandoverAck, UffdHandoverMessage,
    UffdHandoverRequest, recv_msg_with_optional_fd, send_msg_with_optional_fd,
};
use codewire_metal_worker::uffd_r2::{
    InMemoryR2ObjectStore, R2AeadChunkSource, R2ObjectStore as _, encrypt_r2_chunk,
    generate_r2_base_nonce, generate_r2_dek, r2_chunk_object_key,
};
use codewire_metal_worker::uid_pool::{DEFAULT_UID_BASE, UidSlot};
use codewire_metal_worker::vmm::{
    CloudHypervisorArgs, DiskIoLimits, InProcessVmmBackend, MigrationTransferStats, VmmBackend,
    VmmHandle, VmmLaunchSpec,
};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, UnixListener};

const CHUNK_SIZE: u32 = 64 * 1024;
const TOTAL_CHUNKS: u32 = 16; // 1 MiB guest RAM
const TOTAL_MEM_BYTES: u64 = (CHUNK_SIZE as u64) * (TOTAL_CHUNKS as u64);

fn build_fixture(
    org_id: &str,
    snapshot_id: &str,
    present_indices: &[u32],
) -> (ChunkManifest, HashMap<u32, Vec<u8>>) {
    let mut descriptors = Vec::with_capacity(present_indices.len());
    let mut chunks = HashMap::with_capacity(present_indices.len());
    for &idx in present_indices {
        let fill = u8::try_from((idx % 251) + 1).expect("fill");
        let mut payload = vec![fill; CHUNK_SIZE as usize];
        payload[0..4].copy_from_slice(&idx.to_le_bytes());
        descriptors.push(ChunkDescriptor {
            chunk_index: idx,
            byte_len: CHUNK_SIZE,
            sha256_hex: sha256_hex(&payload),
        });
        chunks.insert(idx, payload);
    }
    let manifest = ChunkManifest {
        snapshot_id: snapshot_id.to_owned(),
        organization_id: org_id.to_owned(),
        total_memory_bytes: TOTAL_MEM_BYTES,
        chunk_size_bytes: CHUNK_SIZE,
        present_chunks: descriptors,
        hot_chunks: Vec::new(),
    };
    (manifest, chunks)
}

fn worker_config(node: &str, tmp: &Path) -> WorkerConfig {
    WorkerConfig {
        node_name: node.to_owned(),
        state_root: tmp.join("state"),
        kernel_path: tmp.join("vmlinux"),
        snapshot_root: tmp.join("snapshots"),
        total_vcpus: 64,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    }
}

/// Mock VMM backend with configurable launch delay, optional concurrency
/// barrier, and destroy counter to verify overlapped VMM spawn + manifest
/// fetch and fail-closed rollback.
struct DelayedLaunchVmmBackend {
    launch_delay: Duration,
    launch_barrier: Option<Arc<tokio::sync::Barrier>>,
    launched_count: AtomicU32,
    destroyed_count: AtomicU32,
}

impl DelayedLaunchVmmBackend {
    fn new(launch_delay: Duration) -> Self {
        Self {
            launch_delay,
            launch_barrier: None,
            launched_count: AtomicU32::new(0),
            destroyed_count: AtomicU32::new(0),
        }
    }

    fn with_launch_barrier(mut self, barrier: Arc<tokio::sync::Barrier>) -> Self {
        self.launch_barrier = Some(barrier);
        self
    }
}

#[async_trait]
impl VmmBackend for DelayedLaunchVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        let built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), spec)?;
        if let Some(barrier) = &self.launch_barrier {
            tokio::time::timeout(Duration::from_secs(10), barrier.wait())
                .await
                .expect("VMM spawn and manifest fetch must overlap concurrently");
        }
        if !self.launch_delay.is_zero() {
            tokio::time::sleep(self.launch_delay).await;
        }
        let n = self.launched_count.fetch_add(1, Ordering::AcqRel);
        Ok(VmmHandle {
            pid: 50_000 + n,
            api_socket: built.api_socket,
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
            sparse_pagemap_enabled: true,
        })
    }

    async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        self.destroyed_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        self.destroyed_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }

    fn uses_stream_transport(&self) -> bool {
        false
    }
}

#[test]
fn validate_uffd_regions_accepts_pci_hole_multi_region_and_rejects_invalid() {
    let total = 8 * 1024 * 1024_u64;
    let valid = vec![
        UffdRegionMapping {
            host_addr: 0x7f00_0000_0000,
            len: 3 * 1024 * 1024,
            snapshot_offset: 0,
        },
        UffdRegionMapping {
            host_addr: 0x7f00_1000_0000,
            len: 5 * 1024 * 1024,
            snapshot_offset: 3 * 1024 * 1024,
        },
    ];
    validate_uffd_regions(&valid, total).expect("valid two-region PCI hole layout");

    assert!(validate_uffd_regions(&[], total).is_err());

    // Unaligned host address rejected.
    let mut unaligned = valid.clone();
    unaligned[0].host_addr += 128;
    assert!(validate_uffd_regions(&unaligned, total).is_err());

    // Overlapping host range rejected.
    let overlap_host = vec![
        UffdRegionMapping {
            host_addr: 0x7f00_0000_0000,
            len: 0x2000,
            snapshot_offset: 0,
        },
        UffdRegionMapping {
            host_addr: 0x7f00_0000_1000,
            len: 0x2000,
            snapshot_offset: 0x2000,
        },
    ];
    assert!(validate_uffd_regions(&overlap_host, total).is_err());

    // Overlapping snapshot offset range rejected.
    let overlap_snap = vec![
        UffdRegionMapping {
            host_addr: 0x7f00_0000_0000,
            len: 0x2000,
            snapshot_offset: 0,
        },
        UffdRegionMapping {
            host_addr: 0x7f00_1000_0000,
            len: 0x2000,
            snapshot_offset: 0x1000,
        },
    ];
    assert!(validate_uffd_regions(&overlap_snap, total).is_err());

    // Exceeding total_memory_bytes rejected.
    assert!(validate_uffd_regions(&valid, total - 4096).is_err());
}

#[tokio::test]
async fn overlapped_uffd_wake_runs_vmm_spawn_and_manifest_hot_chunk_fetch_concurrently() {
    let token = "overlap-peer-tok";
    let tmp_src = tempfile::tempdir().expect("tmp_src");
    let tmp_dst = tempfile::tempdir().expect("tmp_dst");

    let src_mgr = Arc::new(
        MetalVmManager::new(
            worker_config("metal-src", tmp_src.path()),
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            Arc::new(InProcessVmmBackend::new()),
        )
        .expect("src mgr"),
    );
    let (manifest, chunks) = build_fixture("org-alpha", "snap-overlap-1", &[0, 3, 7, 15]);
    src_mgr
        .register_snapshot_chunks(manifest, chunks)
        .expect("register chunks");

    // Synchronize the first peer HTTP request (manifest fetch) and VMM launch
    // at a 2-party barrier: serial execution deadlocks and times out, while
    // overlapped execution releases both tasks deterministically regardless of
    // host CPU load.
    let overlap_barrier = Arc::new(tokio::sync::Barrier::new(2));
    let waited_once = Arc::new(AtomicBool::new(false));
    let overlap_observed = Arc::new(AtomicBool::new(false));
    let inner_router = build_router(ServerState {
        manager: Arc::clone(&src_mgr),
        auth_token: Arc::new(token.to_owned()),
    });
    let router_barrier = Arc::clone(&overlap_barrier);
    let router_overlap = Arc::clone(&overlap_observed);
    let delayed_router = inner_router.layer(axum::middleware::from_fn(
        move |req: axum::extract::Request, next: axum::middleware::Next| {
            let router_barrier = Arc::clone(&router_barrier);
            let waited_once = Arc::clone(&waited_once);
            let router_overlap = Arc::clone(&router_overlap);
            async move {
                if !waited_once.swap(true, Ordering::AcqRel) {
                    tokio::time::timeout(Duration::from_secs(10), router_barrier.wait())
                        .await
                        .expect("manifest fetch and VMM spawn must overlap concurrently");
                    router_overlap.store(true, Ordering::Release);
                }
                next.run(req).await
            }
        },
    ));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let peer_url = format!("http://{}", listener.local_addr().expect("addr"));
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, delayed_router).await;
    });

    let delayed_vmm =
        Arc::new(DelayedLaunchVmmBackend::new(Duration::ZERO).with_launch_barrier(overlap_barrier));
    let dst_mgr = MetalVmManager::new(
        worker_config("metal-dst", tmp_dst.path()),
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&delayed_vmm) as Arc<dyn VmmBackend>,
    )
    .expect("dst mgr")
    .with_peer_auth_token(token);

    dst_mgr
        .create_vm(CreateVmRequest {
            vm_id: "vm-overlap-1".into(),
            environment_id: "env-overlap-1".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-overlap-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 256,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-overlap-1".into(),
                peer_worker_url: Some(peer_url),
                r2_source: None,
            },
            daemon_token: "d-overlap".into(),
            egress_token: "e-overlap".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("overlapped create_vm");
    assert!(
        overlap_observed.load(Ordering::Acquire),
        "expected VMM spawn and manifest fetch to meet at the concurrency barrier"
    );
    // Hot chunk 0 was pre-warmed into the read-through cache during overlap.
    let stats = dst_mgr.vm_uffd_stats("vm-overlap-1").expect("uffd stats");
    assert!(stats.remote_fetches >= 1);

    dst_mgr.destroy_vm("vm-overlap-1").await.expect("destroy");
    server.abort();
}

#[tokio::test]
async fn overlapped_uffd_wake_destroys_spawned_vmm_when_manifest_fetch_fails() {
    let tmp = tempfile::tempdir().expect("tmp");
    let delayed_vmm = Arc::new(DelayedLaunchVmmBackend::new(Duration::from_millis(5)));
    let mgr = MetalVmManager::new(
        worker_config("metal-rb", tmp.path()),
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&delayed_vmm) as Arc<dyn VmmBackend>,
    )
    .expect("mgr");

    // Snapshot does not exist locally -> prepare_uffd_source fails while VMM
    // launch succeeds; manager must destroy the spawned VMM and release capacity.
    let err = mgr
        .create_vm(CreateVmRequest {
            vm_id: "vm-rb-1".into(),
            environment_id: "env-rb-1".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-rb-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 256,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-missing".into(),
                peer_worker_url: None,
                r2_source: None,
            },
            daemon_token: "d-rb".into(),
            egress_token: "e-rb".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect_err("missing snapshot must fail");
    assert!(matches!(err, WorkerError::NotFound(_)));
    assert_eq!(delayed_vmm.launched_count.load(Ordering::Acquire), 1);
    assert_eq!(delayed_vmm.destroyed_count.load(Ordering::Acquire), 1);
    assert_eq!(mgr.capacity().active_vms, 0);
}

#[cfg(target_os = "linux")]
struct RetainedMmap {
    ptr: *mut libc::c_void,
    len: usize,
}

#[cfg(target_os = "linux")]
// SAFETY: Owned anonymous mapping retained only until test teardown after UffdBridge shutdown.
unsafe impl Send for RetainedMmap {}

#[cfg(target_os = "linux")]
impl Drop for RetainedMmap {
    fn drop(&mut self) {
        // SAFETY: `ptr` was returned by `mmap` with length `len`.
        let _ = unsafe { libc::munmap(self.ptr, self.len) };
    }
}

#[cfg(target_os = "linux")]
struct MockExternalUffdChBackend {
    captured_restore_http: Arc<Mutex<Option<String>>>,
    captured_handover_op: Arc<Mutex<Option<String>>>,
    destroyed_count: Arc<AtomicU32>,
    attach_real_uffd: bool,
    retained_maps: Arc<Mutex<Vec<RetainedMmap>>>,
    server_tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

#[cfg(target_os = "linux")]
impl MockExternalUffdChBackend {
    fn new(attach_real_uffd: bool) -> Self {
        Self {
            captured_restore_http: Arc::new(Mutex::new(None)),
            captured_handover_op: Arc::new(Mutex::new(None)),
            destroyed_count: Arc::new(AtomicU32::new(0)),
            attach_real_uffd,
            retained_maps: Arc::new(Mutex::new(Vec::new())),
            server_tasks: Mutex::new(Vec::new()),
        }
    }
}

#[cfg(target_os = "linux")]
#[async_trait]
impl VmmBackend for MockExternalUffdChBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        let built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), spec)?;
        let listener = UnixListener::bind(&built.api_socket)
            .map_err(|err| WorkerError::Vmm(format!("bind mock ch.sock: {err}")))?;
        let captured_http = Arc::clone(&self.captured_restore_http);
        let captured_op = Arc::clone(&self.captured_handover_op);
        let retained_maps = Arc::clone(&self.retained_maps);
        let attach_real = self.attach_real_uffd;

        let task = tokio::spawn(async move {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            let mut buf = vec![0_u8; 8192];
            let Ok(n) = conn.read(&mut buf).await else {
                return;
            };
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            *captured_http.lock().unwrap_or_else(PoisonError::into_inner) = Some(req_text.clone());

            // Parse `uffd_socket` from the `PUT /api/v1/vm.restore` JSON body.
            let body = req_text.split_once("\r\n\r\n").map_or("", |(_, b)| b);
            let parsed: serde_json::Value =
                serde_json::from_str(body).unwrap_or_else(|_| serde_json::json!({}));
            let uffd_sock_path = parsed["uffd_socket"].as_str().unwrap_or("").to_owned();

            // Perform the VMM side of the `uffd.sock` SCM_RIGHTS handshake.
            let handover_ok = tokio::task::spawn_blocking(move || {
                use std::os::fd::AsRawFd as _;
                let stream = std::os::unix::net::UnixStream::connect(&uffd_sock_path).ok()?;
                let (req_bytes, dev_uffd) =
                    recv_msg_with_optional_fd(stream.as_raw_fd(), 4096).ok()?;
                let req: UffdHandoverRequest = serde_json::from_slice(&req_bytes).ok()?;
                *captured_op.lock().unwrap_or_else(PoisonError::into_inner) = Some(req.op);

                if !attach_real {
                    // Send a message without a uffd fd to test fail-closed handling.
                    let msg = serde_json::to_vec(&UffdHandoverMessage { regions: vec![] }).ok()?;
                    let _ = send_msg_with_optional_fd(stream.as_raw_fd(), &msg, None);
                    return Some(false);
                }

                // Allocate a real anonymous mapping and open uffd for this process
                // (preferring the /dev/userfaultfd fd supplied by cw-metal-worker
                // via SCM_RIGHTS so SYS_userfaultfd stays unused).
                let map_len = usize::try_from(TOTAL_MEM_BYTES).ok()?;
                // SAFETY: Anonymous private mapping of `map_len` bytes.
                let ptr = unsafe {
                    libc::mmap(
                        std::ptr::null_mut(),
                        map_len,
                        libc::PROT_READ | libc::PROT_WRITE,
                        libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                if ptr == libc::MAP_FAILED {
                    return Some(false);
                }
                const USERFAULTFD_IOC_NEW: libc::Ioctl = 0x0000_AA00_u32 as libc::Ioctl;
                let uffd_fd: libc::c_int = if let Some(dev_fd) = dev_uffd {
                    let flags = (libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_ulong;
                    // SAFETY: `USERFAULTFD_IOC_NEW` on the received `/dev/userfaultfd` fd.
                    let raw =
                        unsafe { libc::ioctl(dev_fd.as_raw_fd(), USERFAULTFD_IOC_NEW, flags) };
                    if raw >= 0 {
                        raw
                    } else {
                        // SAFETY: Unmap the mapping allocated above.
                        unsafe { libc::munmap(ptr, map_len) };
                        return Some(false);
                    }
                } else {
                    // SAFETY: SYS_userfaultfd with O_CLOEXEC | O_NONBLOCK.
                    let uffd_raw = unsafe {
                        libc::syscall(
                            libc::SYS_userfaultfd,
                            (libc::O_CLOEXEC | libc::O_NONBLOCK) as libc::c_long,
                        )
                    };
                    if uffd_raw < 0 {
                        // SAFETY: Unmap the mapping allocated above.
                        unsafe { libc::munmap(ptr, map_len) };
                        return Some(false);
                    }
                    libc::c_int::try_from(uffd_raw).ok()?
                };
                let half = TOTAL_MEM_BYTES / 2;
                let msg = UffdHandoverMessage {
                    regions: vec![
                        UffdRegionMapping {
                            host_addr: ptr as u64,
                            len: half,
                            snapshot_offset: 0,
                        },
                        UffdRegionMapping {
                            host_addr: (ptr as u64) + half,
                            len: half,
                            snapshot_offset: half,
                        },
                    ],
                };
                let payload = serde_json::to_vec(&msg).ok()?;
                send_msg_with_optional_fd(stream.as_raw_fd(), &payload, Some(uffd_fd)).ok()?;
                // SAFETY: Close our duplicate uffd fd after handing it to cw-metal-worker.
                unsafe { libc::close(uffd_fd) };
                let (ack_bytes, _) = recv_msg_with_optional_fd(stream.as_raw_fd(), 4096).ok()?;
                let ack: UffdHandoverAck = serde_json::from_slice(&ack_bytes).ok()?;
                // Touch a single page in region 2 (chunk 12) to trigger a real
                // demand fault while >80% of RAM chunks remain unfetched!
                let offset = 12 * (CHUNK_SIZE as usize);
                // SAFETY: `offset < map_len` and `cw-metal-worker` registered UFFD.
                let first_byte = unsafe { *ptr.cast::<u8>().add(offset) };
                // Retain the mapping until backend teardown (after UffdBridge shuts down)
                // so background prefetch never races with `munmap`.
                retained_maps
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(RetainedMmap { ptr, len: map_len });
                Some(ack.status == "ready" && first_byte == 12)
            })
            .await
            .ok()
            .flatten()
            .unwrap_or(false);

            let resp = if handover_ok {
                b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".as_slice()
            } else {
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 15\r\n\r\nhandover failed"
                    .as_slice()
            };
            let _ = conn.write_all(resp).await;
        });

        self.server_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(task);

        Ok(VmmHandle {
            pid: 60_001,
            api_socket: built.api_socket,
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
            sparse_pagemap_enabled: true,
        })
    }

    async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        self.destroyed_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        self.destroyed_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }

    fn uses_stream_transport(&self) -> bool {
        false
    }

    fn supports_external_uffd_restore(&self) -> bool {
        true
    }

    async fn restore_uffd(
        &self,
        _vm_id: &str,
        handle: &VmmHandle,
        source_dir: &Path,
        uffd_socket: &Path,
    ) -> Result<(), WorkerError> {
        ch_api::vm_restore_with_uffd(
            &handle.api_socket,
            source_dir,
            uffd_socket,
            true,
            Duration::from_secs(5),
        )
        .await
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn external_uffd_vm_restore_handover_wires_ch_api_and_scm_rights_end_to_end() {
    let tmp = tempfile::tempdir().expect("tmp");
    let kernel_uffd_ready = probe_uffd_capability().supported;
    let mock_ch = Arc::new(MockExternalUffdChBackend::new(kernel_uffd_ready));
    let mgr = MetalVmManager::new(
        worker_config("metal-ext-uffd", tmp.path()),
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&mock_ch) as Arc<dyn VmmBackend>,
    )
    .expect("mgr");

    let (manifest, chunks) = build_fixture("org-alpha", "snap-ext-1", &[0, 4, 8, 12, 15]);
    mgr.register_snapshot_chunks(manifest, chunks)
        .expect("register snapshot");

    let res = mgr
        .create_vm(CreateVmRequest {
            vm_id: "vm-ext-1".into(),
            environment_id: "env-ext-1".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-ext-1".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 256,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-ext-1".into(),
                peer_worker_url: None,
                r2_source: None,
            },
            daemon_token: "d-ext".into(),
            egress_token: "e-ext".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await;

    // In both kernel-UFFD and unprivileged-host modes, verify PUT /api/v1/vm.restore
    // and the uffd.sock SCM_RIGHTS handshake executed end-to-end.
    let captured_http = mock_ch
        .captured_restore_http
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .expect("PUT /api/v1/vm.restore must have been sent");
    assert!(captured_http.starts_with("PUT /api/v1/vm.restore HTTP/1.1\r\n"));
    assert!(captured_http.contains("\"memory_restore_mode\":\"ExternalUffd\""));
    assert!(captured_http.contains("\"prefault\":false"));
    assert!(captured_http.contains("\"resume\":true"));
    assert!(captured_http.contains("uffd.sock"));

    let captured_op = mock_ch
        .captured_handover_op
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
        .expect("VMM must have received UffdHandoverRequest over uffd.sock");
    assert_eq!(captured_op, "create_uffd");

    if kernel_uffd_ready {
        res.expect("external UFFD handover must succeed when kernel UFFD is available");
        assert_eq!(
            mgr.vm_uffd_bridge_mode("vm-ext-1").expect("mode"),
            UffdBridgeMode::ExternalKernelUffd
        );
        mgr.destroy_vm("vm-ext-1").await.expect("destroy");
    } else {
        // Without a uffd_fd attached, handover fails closed and destroys the VMM.
        let err = res.expect_err("handover without uffd_fd must fail closed");
        assert!(matches!(err, WorkerError::Uffd(_) | WorkerError::Vmm(_)));
        assert_eq!(mock_ch.destroyed_count.load(Ordering::Acquire), 1);
        assert_eq!(mgr.capacity().active_vms, 0);
    }
}

#[tokio::test]
async fn fatal_uffd_fault_callback_terminates_guest_fail_closed_on_tampered_r2_chunk() {
    let (manifest, chunks) = build_fixture("org-alpha", "snap-tamper-1", &[0, 5]);
    let dek = generate_r2_dek();
    let base_nonce = generate_r2_base_nonce();
    let store = Arc::new(InMemoryR2ObjectStore::new());
    let prefix = "snapshots";

    for desc in &manifest.present_chunks {
        let mut sealed = encrypt_r2_chunk(
            &dek,
            base_nonce,
            "org-alpha",
            "snap-tamper-1",
            desc,
            &chunks[&desc.chunk_index],
        )
        .expect("encrypt");
        if desc.chunk_index == 5 {
            // Corrupt AEAD ciphertext byte so decryption fails closed.
            let last = sealed.len() - 1;
            sealed[last] ^= 0xFF;
        }
        let key = r2_chunk_object_key(prefix, "org-alpha", "snap-tamper-1", desc.chunk_index)
            .expect("key");
        store.put_object(&key, sealed).await.expect("put object");
    }

    let r2_source =
        Arc::new(R2AeadChunkSource::new(store, manifest.clone(), dek, prefix).expect("r2 source"));
    let fatal_triggered = Arc::new(AtomicBool::new(false));
    let fatal_flag = Arc::clone(&fatal_triggered);

    let cap = probe_uffd_capability();
    let mut bridge = UffdBridge::start_with_capability_and_fault_handler(
        manifest,
        r2_source,
        0,
        UffdFallbackPolicy::InMemoryFallback,
        false,
        cap.clone(),
        Some(Arc::new(move |_reason| {
            fatal_flag.store(true, Ordering::Release);
        })),
    )
    .expect("start bridge");

    if cap.supported {
        let err = bridge
            .read_guest_bytes(5 * (CHUNK_SIZE as usize), CHUNK_SIZE as usize)
            .expect_err("tampered AEAD chunk must abort kernel UFFD bridge fail-closed");
        assert!(
            matches!(
                err,
                WorkerError::EpochFencingViolation(_) | WorkerError::Uffd(_)
            ),
            "expected AEAD/UFFD error, got: {err:?}"
        );
        assert!(fatal_triggered.load(Ordering::Acquire));
        assert!(bridge.fatal_error().is_some());
    } else {
        let err = bridge
            .handle_demand_fault(5 * u64::from(CHUNK_SIZE))
            .await
            .expect_err("tampered AEAD chunk must fail AEAD authentication");
        assert!(
            matches!(
                err,
                WorkerError::EpochFencingViolation(_) | WorkerError::Uffd(_)
            ),
            "expected AEAD/UFFD error, got: {err:?}"
        );
    }
    bridge.shutdown();
}

#[tokio::test]
async fn confidential_sev_snp_unconditionally_refuses_uffd_lazy_wake_at_every_layer() {
    let tmp = tempfile::tempdir().expect("tmp");
    let cfg = worker_config("metal-sev-snp", tmp.path());

    // 1. Admission gate returns ConfidentialForbiddenMode.
    let policy = VmAdmissionPolicy::from_worker_config(&cfg, false).with_sev_snp_capable(true);
    let gate = VmAdmissionGate::new(policy).expect("gate");
    let cg_mgr = InMemoryCgroupManager::default();
    let resources = VmResources {
        vcpus: 2,
        memory_mib: 2048,
        disk_gib: 20,
    };
    let cg = cg_mgr.create("vm-conf-uffd", resources).expect("cg");
    let spec = VmmLaunchSpec {
        vm_id: "vm-conf-uffd".into(),
        vm_state_dir: cfg.state_root.join("vms/vm-conf-uffd"),
        uid_slot: UidSlot {
            slot_index: 0,
            uid: DEFAULT_UID_BASE,
            gid: DEFAULT_UID_BASE,
        },
        resources,
        launch_mode: LaunchMode::UffdLazyWake {
            snapshot_id: "snap-1".into(),
            peer_worker_url: None,
            r2_source: None,
        },
        kernel_path: cfg.kernel_path.clone(),
        disk_path: cfg.state_root.join("vms/vm-conf-uffd/disk.raw"),
        snapshot_dir: Some(cfg.snapshot_root.join("snap-1")),
        netns_path: None,
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: Some(codewire_metal_worker::confidential::ConfidentialVmmSpec {
            igvm_path: tmp.path().join("stage0.igvm"),
            host_data_hex: "a".repeat(64),
            init_data_disk_path: cfg.state_root.join("vms/vm-conf-uffd/init_data.raw"),
        }),
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    };
    let deny = gate
        .admit(&VmAdmissionRequest::for_launch(
            &cfg.node_name,
            "org-alpha",
            &spec,
            &cg,
            DiskIoLimits::default(),
            CloudHypervisorArgs::derive_confinement_posture(
                Path::new("/usr/bin/cloud-hypervisor"),
                &spec,
                Some(DiskIoLimits::default()),
            ),
        ))
        .expect_err("confidential UffdLazyWake must be denied");
    assert!(matches!(
        deny,
        WorkerError::AdmissionDenied { reason, .. }
            if reason == AdmissionDenyReason::ConfidentialForbiddenMode.as_str()
    ));

    // 2. CloudHypervisorArgs::build refuses confidential UffdLazyWake.
    assert!(CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &spec).is_err());

    // 3. MetalVmManager::create_vm refuses confidential UffdLazyWake.
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);
    let mgr = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .expect("mgr")
    .with_igvm_path(PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm"));

    let err = mgr
        .create_vm(CreateVmRequest {
            vm_id: "vm-conf-uffd-mgr".into(),
            environment_id: "env-conf".into(),
            organization_id: "org-alpha".into(),
            claim_uid: "claim-conf".into(),
            operation_generation: 1,
            resources,
            launch_mode: LaunchMode::UffdLazyWake {
                snapshot_id: "snap-1".into(),
                peer_worker_url: None,
                r2_source: None,
            },
            daemon_token: "d-conf".into(),
            egress_token: "e-conf".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: None,
            tenant_vni: None,
            migration_epoch: None,
            dedicated_cpu: false,
            inline_binding: None,
            confidential: Some(ConfidentialLaunchSpec {
                host_data_hex: "a".repeat(64),
                init_data_toml: "version = \"0.1.0\"\n".into(),
                igvm_path: None,
            }),
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect_err("manager must refuse confidential UffdLazyWake");
    assert!(matches!(err, WorkerError::InvalidRequest(_)));
}

#[cfg(target_os = "linux")]
#[test]
fn bare_vmm_seccomp_filter_denies_sys_userfaultfd() {
    use codewire_confinement::metal_vmm::{
        MetalVmmIdentity, drop_to_unprivileged_identity, prepare_metal_vmm_syscall_filter,
    };

    const SUBPROCESS_ENV: &str = "CW_UFFD_SECCOMP_SUBPROCESS";

    if std::env::var_os(SUBPROCESS_ENV).is_some() {
        // SAFETY: `getuid`/`getgid` take no arguments and cannot fail.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let (target_uid, target_gid) = if uid == 0 || gid == 0 {
            (200_020, 200_020)
        } else {
            (uid, gid)
        };
        let identity =
            MetalVmmIdentity::new(target_uid, target_gid).expect("valid unprivileged id");
        let mut seccomp = prepare_metal_vmm_syscall_filter();
        drop_to_unprivileged_identity(identity).expect("drop to unprivileged identity");
        seccomp.install().expect("install VMM seccomp filter");

        // SAFETY: `SYS_userfaultfd` with flags `O_CLOEXEC` is intercepted by
        // the seccomp deny list and must fail with `EPERM` so the confined VMM
        // can never mint a UFFD via syscall (only via `USERFAULTFD_IOC_NEW` on
        // the `/dev/userfaultfd` fd passed over `SCM_RIGHTS`).
        let rc = unsafe { libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC) };
        assert_eq!(rc, -1, "SYS_userfaultfd must be denied inside confined VMM");
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM),
            "SYS_userfaultfd must fail with EPERM under VMM seccomp filter"
        );
        return;
    }

    let exe = std::env::current_exe().expect("current test binary");
    let status = std::process::Command::new(exe)
        .arg("--exact")
        .arg("bare_vmm_seccomp_filter_denies_sys_userfaultfd")
        .arg("--nocapture")
        .env(SUBPROCESS_ENV, "1")
        .status()
        .expect("spawn seccomp verification subprocess");
    assert!(
        status.success(),
        "seccomp SYS_userfaultfd deny subprocess failed: {status:?}"
    );
}
