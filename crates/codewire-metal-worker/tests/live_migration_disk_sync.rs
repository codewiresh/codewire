//! End-to-end dual-worker integration tests for two-pass local-NVMe disk delta
//! sync + `cwmig://` RAM stream + cryptographic epoch fencing (#8109 M2 PR #1).

use std::alloc::{GlobalAlloc, Layout, System};
use std::fs::{self, OpenOptions};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::ch_api::MigrationTransportUrl;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::migration::{
    AbortMigrationRequest, CommitMigrationRequest, DEFAULT_EPOCH_CERT_TTL_SECS, EpochAuthority,
    EpochIssueParams, PrepareMigrationRequest, QuiesceAndFenceRequest, SyncOverlayRouteRequest,
    TransferMigrationRequest,
};
use codewire_metal_worker::migration_disk::DISK_SYNC_BLOCK_BYTES;
use codewire_metal_worker::migration_tunnel::MigrationStreamKey;
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::overlay::{DEFAULT_GENEVE_PORT, derive_tenant_vni};
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmPhase, VmResources};
use codewire_metal_worker::vmm::{MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};

/// Counting wrapper around [`System`] so the 1 TiB sparse migration test can
/// measure exact live and peak Rust heap growth without glibc/jemalloc arena
/// retention or OS page-cache variance.
struct TrackingAllocator;

static HEAP_LIVE_BYTES: AtomicUsize = AtomicUsize::new(0);
static HEAP_PEAK_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Coordinates process-wide heap/RSS measurement when `cargo test` runs all
/// tests in this binary concurrently: sibling tests take a shared read lock,
/// while the 1 TiB memory-bound test takes an exclusive write lock.
static HEAP_MEASURE_LOCK: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

#[global_allocator]
static GLOBAL_ALLOC: TrackingAllocator = TrackingAllocator;

fn record_alloc(size: usize) {
    let live = HEAP_LIVE_BYTES
        .fetch_add(size, Ordering::Relaxed)
        .saturating_add(size);
    HEAP_PEAK_BYTES.fetch_max(live, Ordering::Relaxed);
}

fn record_dealloc(size: usize) {
    let mut cur = HEAP_LIVE_BYTES.load(Ordering::Relaxed);
    while let Err(next) = HEAP_LIVE_BYTES.compare_exchange_weak(
        cur,
        cur.saturating_sub(size),
        Ordering::Relaxed,
        Ordering::Relaxed,
    ) {
        cur = next;
    }
}

// SAFETY: Delegates directly to `std::alloc::System` with identical layout and
// pointer contracts, updating only lock-free atomic byte counters.
unsafe impl GlobalAlloc for TrackingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forwarding `alloc` with caller-validated `layout` to `System`.
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        record_dealloc(layout.size());
        // SAFETY: Forwarding `dealloc` with caller-validated `ptr`/`layout` to `System`.
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forwarding `alloc_zeroed` with caller-validated `layout` to `System`.
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            record_alloc(layout.size());
        }
        ptr
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: Forwarding `realloc` with caller-validated `ptr`/`layout`/`new_size` to `System`.
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            if new_size >= layout.size() {
                record_alloc(new_size - layout.size());
            } else {
                record_dealloc(layout.size() - new_size);
            }
        }
        new_ptr
    }
}

#[cfg(target_os = "linux")]
fn reset_heap_peak() -> usize {
    let live = HEAP_LIVE_BYTES.load(Ordering::SeqCst);
    HEAP_PEAK_BYTES.store(live, Ordering::SeqCst);
    live
}

#[cfg(target_os = "linux")]
fn trim_allocator() {
    #[cfg(target_env = "gnu")]
    {
        // SAFETY: `malloc_trim(0)` is a thread-safe glibc hint to release free
        // heap arenas back to the OS with no pointer arguments.
        let _ = unsafe { libc::malloc_trim(0) };
    }
}

#[cfg(target_os = "linux")]
fn assert_files_equal(left_path: &Path, right_path: &Path) {
    use std::io::Read as _;

    let mut left = fs::File::open(left_path).expect("open left file");
    let mut right = fs::File::open(right_path).expect("open right file");
    let left_len = left.metadata().expect("stat left").len();
    let right_len = right.metadata().expect("stat right").len();
    assert_eq!(left_len, right_len, "file lengths differ");

    let mut left_buf = vec![0u8; DISK_SYNC_BLOCK_BYTES];
    let mut right_buf = vec![0u8; DISK_SYNC_BLOCK_BYTES];
    let mut offset = 0u64;
    while offset < left_len {
        let to_read = usize::try_from((left_len - offset).min(DISK_SYNC_BLOCK_BYTES as u64))
            .expect("chunk size fits usize");
        left.read_exact(&mut left_buf[..to_read])
            .expect("read left chunk");
        right
            .read_exact(&mut right_buf[..to_read])
            .expect("read right chunk");
        assert_eq!(
            &left_buf[..to_read],
            &right_buf[..to_read],
            "file contents differ at offset {offset}"
        );
        offset += to_read as u64;
    }
}

/// Stream-speaking mock VMM (`uses_stream_transport() == true`) that bridges
/// real local Unix sockets (`migrate-tx.sock` / `migrate-rx.sock`) through
/// `cwmig://` AES-256-GCM tunnels and records pause/resume calls.
struct StreamSpeakingMockVmm {
    ram_payload: Vec<u8>,
    received_ram: Arc<Mutex<Vec<u8>>>,
    pause_calls: AtomicU32,
    resume_calls: AtomicU32,
    fail_send: AtomicBool,
}

impl StreamSpeakingMockVmm {
    fn new(ram_payload: Vec<u8>) -> Self {
        Self {
            ram_payload,
            received_ram: Arc::new(Mutex::new(Vec::new())),
            pause_calls: AtomicU32::new(0),
            resume_calls: AtomicU32::new(0),
            fail_send: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl VmmBackend for StreamSpeakingMockVmm {
    fn uses_stream_transport(&self) -> bool {
        true
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }

    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        if matches!(spec.launch_mode, LaunchMode::ReceiveMigration) {
            assert!(
                spec.disk_path.exists(),
                "ReceiveMigration must pre-create writable disk {} before VMM launch so Landlock O_PATH succeeds",
                spec.disk_path.display()
            );
        }
        fs::create_dir_all(&spec.vm_state_dir).map_err(WorkerError::Io)?;
        Ok(VmmHandle {
            pid: std::process::id(),
            api_socket: spec.vm_state_dir.join("ch.sock"),
        })
    }

    async fn pause(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        self.pause_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn resume(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        self.resume_calls.fetch_add(1, Ordering::SeqCst);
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
        receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        let MigrationTransportUrl::UnixSocket(sock_path) = receiver_url else {
            return Err(WorkerError::Migration("expected unix rx socket".into()));
        };
        if sock_path.exists() {
            let _ = fs::remove_file(sock_path);
        }
        let listener = UnixListener::bind(sock_path).map_err(WorkerError::Io)?;
        let (mut stream, _) = listener.accept().await.map_err(WorkerError::Io)?;
        let mut received = Vec::new();
        stream
            .read_to_end(&mut received)
            .await
            .map_err(WorkerError::Io)?;
        let _ = stream.shutdown().await;
        *self.received_ram.lock().expect("lock received_ram") = received;
        Ok(())
    }

    async fn send_migration(
        &self,
        _vm_id: &str,
        _handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        if self.fail_send.load(Ordering::SeqCst) {
            return Err(WorkerError::Migration("injected CH send failure".into()));
        }
        let MigrationTransportUrl::UnixSocket(sock_path) = destination_url else {
            return Err(WorkerError::Migration("expected unix tx socket".into()));
        };
        let mut stream = UnixStream::connect(sock_path)
            .await
            .map_err(WorkerError::Io)?;
        stream
            .write_all(&self.ram_payload)
            .await
            .map_err(WorkerError::Io)?;
        stream.shutdown().await.map_err(WorkerError::Io)?;
        Ok(MigrationTransferStats {
            bytes_transferred: self.ram_payload.len() as u64,
            transfer_duration_ms: 5,
            sparse_pagemap_enabled: true,
        })
    }

    async fn stop(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }
}

fn test_resources() -> VmResources {
    VmResources {
        vcpus: 2,
        memory_mib: 512,
        disk_gib: 10,
    }
}

fn build_worker(
    node_name: &str,
    state_root: PathBuf,
    vmm: Arc<dyn VmmBackend>,
    authority: &EpochAuthority,
) -> MetalVmManager {
    let kernel_path = state_root.join("vmlinux");
    fs::write(&kernel_path, b"test-vmlinux").expect("create test vmlinux");
    let cfg = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: state_root.clone(),
        kernel_path,
        snapshot_root: state_root.join("snapshots"),
        total_vcpus: 32,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: 200_000,
    };
    MetalVmManager::new_with_epoch_verifier(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
        Some(authority.verifier()),
    )
    .expect("create metal vm manager")
    .with_migration_tunnel_addrs(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    )
}

#[tokio::test]
async fn dual_worker_live_migration_syncs_nvme_disk_and_ram_over_cwmig() {
    let _shared = HEAP_MEASURE_LOCK.read().await;
    let authority = EpochAuthority::from_seed([7u8; 32]);
    let src_dir = tempfile::tempdir().expect("src dir");
    let dst_dir = tempfile::tempdir().expect("dst dir");

    let ram_bytes: Vec<u8> = (0..(128 * 1024 + 19))
        .map(|i| u8::try_from(i % 251).unwrap_or(0))
        .collect();
    let src_vmm = Arc::new(StreamSpeakingMockVmm::new(ram_bytes.clone()));
    let dst_vmm = Arc::new(StreamSpeakingMockVmm::new(Vec::new()));

    let src_mgr = build_worker(
        "metal-node-a",
        src_dir.path().to_path_buf(),
        Arc::clone(&src_vmm) as Arc<dyn VmmBackend>,
        &authority,
    );
    let dst_mgr = build_worker(
        "metal-node-b",
        dst_dir.path().to_path_buf(),
        Arc::clone(&dst_vmm) as Arc<dyn VmmBackend>,
        &authority,
    );

    let vm_id = "sandbox-m2-disk-sync";
    let org_id = "org-m2-test";
    let vni = derive_tenant_vni(org_id);
    let vip = Ipv4Addr::new(100, 96, 1, 42);

    let created = src_mgr
        .create_vm(CreateVmRequest {
            vm_id: vm_id.into(),
            environment_id: "env-m2-1".into(),
            organization_id: org_id.into(),
            claim_uid: "claim-m2-1".into(),
            operation_generation: 1,
            resources: test_resources(),
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "daemon-tok".into(),
            egress_token: "egress-tok".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(1),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create source VM");
    assert_eq!(created.phase, VmPhase::Running);

    // Populate source local-NVMe writable disk with sparse allocated data.
    let src_disk_path = src_dir.path().join("vms").join(vm_id).join("disk.raw");
    {
        let f = OpenOptions::new()
            .write(true)
            .open(&src_disk_path)
            .expect("open src disk");
        f.set_len(2 * 1024 * 1024).expect("set_len 2 MiB");
        f.write_all_at(&[0x5A; DISK_SYNC_BLOCK_BYTES], 0)
            .expect("write block 0");
        f.write_all_at(&[0xA5; DISK_SYNC_BLOCK_BYTES], 1024 * 1024)
            .expect("write block 16");
    }

    let stream_key_hex = MigrationStreamKey::generate().to_hex();
    let migration_id = "mig-dual-worker-1";

    // 1. Prepare target: returns both CH RAM and two-pass disk cwmig:// URLs.
    let prepared = dst_mgr
        .prepare_migration_target(PrepareMigrationRequest {
            migration_id: migration_id.into(),
            vm_id: vm_id.into(),
            environment_id: "env-m2-1".into(),
            organization_id: org_id.into(),
            claim_uid: "claim-m2-1".into(),
            operation_generation: 1,
            resources: test_resources(),
            launch_mode: LaunchMode::ReceiveMigration,
            source_node: "metal-node-a".into(),
            source_epoch: 1,
            target_epoch: 2,
            tenant_vni: vni,
            virtual_ip: vip,
            daemon_token: "daemon-tok".into(),
            egress_token: "egress-tok".into(),
            sandbox_api_token: Some("cwmv2.sandbox-api.sandbox-m2.secret".into()),
            host_public_key_openssh: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey".into()),
            image_digest: None,
            stream_key_hex: Some(stream_key_hex.clone()),
            sync_disk: true,
            dedicated_cpu: false,
        })
        .await
        .expect("prepare target");
    assert!(prepared.receiver_url.starts_with("cwmig://"));
    let disk_url = prepared
        .disk_receiver_url
        .clone()
        .expect("target must advertise disk_receiver_url for stream VMM");
    assert!(disk_url.starts_with("cwmig://"));

    // 2. Transfer source: Pass 1 live disk -> vm.pause -> Pass 2 dirty disk -> CH RAM.
    let transfer = src_mgr
        .transfer_migration_source(
            vm_id,
            TransferMigrationRequest {
                migration_id: migration_id.into(),
                expected_epoch: 1,
                destination_url: prepared.receiver_url.clone(),
                stream_key_hex: Some(stream_key_hex),
                disk_destination_url: Some(disk_url),
            },
        )
        .await
        .expect("transfer source");
    assert_eq!(transfer.bytes_transferred, ram_bytes.len() as u64);
    assert_eq!(transfer.disk_pass1_bytes, 2 * DISK_SYNC_BLOCK_BYTES as u64);
    assert_eq!(transfer.disk_pass2_dirty_bytes, 0);
    assert_eq!(src_vmm.pause_calls.load(Ordering::SeqCst), 1);

    // 3. Quiesce & fence source.
    let fence = src_mgr
        .quiesce_and_fence_source(
            vm_id,
            QuiesceAndFenceRequest {
                migration_id: migration_id.into(),
                expected_epoch: 1,
                target_node: "metal-node-b".into(),
            },
        )
        .await
        .expect("fence source");

    // 4. Overlay cutover on target with signed EpochCertificate(2).
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: vm_id.into(),
            organization_id: org_id.into(),
            tenant_vni: vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "metal-node-b".into(),
            previous_owner_node: Some("metal-node-a".into()),
            migration_id: migration_id.into(),
            now_unix_secs: now,
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue epoch cert");
    dst_mgr
        .sync_overlay_route(SyncOverlayRouteRequest {
            certificate: cert.clone(),
            owner_node_ip: Ipv4Addr::new(10, 240, 0, 2),
            geneve_port: DEFAULT_GENEVE_PORT,
        })
        .expect("sync overlay route");

    // 5. Commit on target: awaits both disk + RAM tasks and unpauses target.
    let committed = dst_mgr
        .commit_migration_target(
            vm_id,
            CommitMigrationRequest {
                migration_id: migration_id.into(),
                certificate: cert,
                source_fence_receipt: fence,
            },
        )
        .await
        .expect("commit target");
    assert!(committed.fenced_before_unpause);
    assert_eq!(committed.active_epoch, 2);
    assert_eq!(committed.record.phase, VmPhase::Running);
    assert_eq!(
        committed.record.host_public_key_openssh.as_deref(),
        Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey")
    );
    assert_eq!(dst_vmm.resume_calls.load(Ordering::SeqCst), 1);

    // Verify RAM stream + local-NVMe disk arrived bit-for-bit identically.
    assert_eq!(
        *dst_vmm.received_ram.lock().expect("lock received_ram"),
        ram_bytes
    );
    let dst_disk_path = dst_dir.path().join("vms").join(vm_id).join("disk.raw");
    let dst_disk_bytes = fs::read(&dst_disk_path).expect("read dst disk");
    assert_eq!(dst_disk_bytes.len(), 2 * 1024 * 1024);
    assert_eq!(
        &dst_disk_bytes[..DISK_SYNC_BLOCK_BYTES],
        &[0x5A; DISK_SYNC_BLOCK_BYTES]
    );
    assert_eq!(
        &dst_disk_bytes[1024 * 1024..1024 * 1024 + DISK_SYNC_BLOCK_BYTES],
        &[0xA5; DISK_SYNC_BLOCK_BYTES]
    );
}

#[tokio::test]
async fn pre_fence_transfer_failure_resumes_source_and_aborts_target_cleanly() {
    let _shared = HEAP_MEASURE_LOCK.read().await;
    let authority = EpochAuthority::from_seed([9u8; 32]);
    let src_dir = tempfile::tempdir().expect("src dir");
    let dst_dir = tempfile::tempdir().expect("dst dir");

    let src_vmm = Arc::new(StreamSpeakingMockVmm::new(vec![1u8; 4096]));
    src_vmm.fail_send.store(true, Ordering::SeqCst);
    let dst_vmm = Arc::new(StreamSpeakingMockVmm::new(Vec::new()));

    let src_mgr = build_worker(
        "metal-node-a",
        src_dir.path().to_path_buf(),
        Arc::clone(&src_vmm) as Arc<dyn VmmBackend>,
        &authority,
    );
    let dst_mgr = build_worker(
        "metal-node-b",
        dst_dir.path().to_path_buf(),
        Arc::clone(&dst_vmm) as Arc<dyn VmmBackend>,
        &authority,
    );

    let vm_id = "sandbox-m2-rollback";
    let org_id = "org-m2-rb";
    let vni = derive_tenant_vni(org_id);
    let vip = Ipv4Addr::new(100, 96, 2, 7);

    src_mgr
        .create_vm(CreateVmRequest {
            vm_id: vm_id.into(),
            environment_id: "env-m2-rb".into(),
            organization_id: org_id.into(),
            claim_uid: "claim-m2-rb".into(),
            operation_generation: 1,
            resources: test_resources(),
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "daemon-tok".into(),
            egress_token: "egress-tok".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(vni),
            migration_epoch: Some(1),
            dedicated_cpu: false,
            inline_binding: None,
            confidential: None,
            nested_kvm: false,
            volumes: Vec::new(),
            vmm_backend: Default::default(),
        })
        .await
        .expect("create source VM");

    let stream_key_hex = MigrationStreamKey::generate().to_hex();
    let migration_id = "mig-rollback-1";
    let prepared = dst_mgr
        .prepare_migration_target(PrepareMigrationRequest {
            migration_id: migration_id.into(),
            vm_id: vm_id.into(),
            environment_id: "env-m2-rb".into(),
            organization_id: org_id.into(),
            claim_uid: "claim-m2-rb".into(),
            operation_generation: 1,
            resources: test_resources(),
            launch_mode: LaunchMode::ReceiveMigration,
            source_node: "metal-node-a".into(),
            source_epoch: 1,
            target_epoch: 2,
            tenant_vni: vni,
            virtual_ip: vip,
            daemon_token: "daemon-tok".into(),
            egress_token: "egress-tok".into(),
            sandbox_api_token: Some("cwmv2.sandbox-api.sandbox-m2.secret".into()),
            host_public_key_openssh: Some("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey".into()),
            image_digest: None,
            stream_key_hex: Some(stream_key_hex.clone()),
            sync_disk: true,
            dedicated_cpu: false,
        })
        .await
        .expect("prepare target");

    let err = src_mgr
        .transfer_migration_source(
            vm_id,
            TransferMigrationRequest {
                migration_id: migration_id.into(),
                expected_epoch: 1,
                destination_url: prepared.receiver_url,
                stream_key_hex: Some(stream_key_hex),
                disk_destination_url: prepared.disk_receiver_url,
            },
        )
        .await
        .expect_err("injected CH send failure must fail transfer");
    assert!(matches!(err, WorkerError::Migration(_)));

    // Source was paused for Pass 2, then resumed cleanly on CH failure.
    assert_eq!(src_vmm.pause_calls.load(Ordering::SeqCst), 1);
    assert_eq!(src_vmm.resume_calls.load(Ordering::SeqCst), 1);
    let src_vm = src_mgr.get_vm(vm_id).expect("source VM still present");
    assert_eq!(src_vm.phase, VmPhase::Running);

    // Abort target cleans up both receive tasks and destroys staged VM.
    dst_mgr
        .abort_migration_target(
            vm_id,
            AbortMigrationRequest {
                migration_id: migration_id.into(),
            },
        )
        .await
        .expect("abort target");
    assert!(dst_mgr.get_vm(vm_id).is_err());
}

#[cfg(target_os = "linux")]
fn current_rss_bytes() -> u64 {
    let status = fs::read_to_string("/proc/self/status").expect("read /proc/self/status");
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kib: u64 = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            return kib.saturating_mul(1024);
        }
    }
    0
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn pass2_zeroed_blocks_punch_holes_and_shrink_target_st_blocks() {
    let _shared = HEAP_MEASURE_LOCK.read().await;
    use std::os::unix::fs::MetadataExt as _;
    use std::time::Duration;

    use codewire_metal_worker::disk_io::punch_hole_or_zero;
    use codewire_metal_worker::migration_disk::{
        SourceDiskPass1Session, start_target_disk_receive,
    };
    use codewire_metal_worker::migration_tunnel::MigrationStreamContext;

    let dir = tempfile::tempdir().expect("tempdir");
    let src_path = dir.path().join("src-punch.raw");
    let dst_path = dir.path().join("dst-punch.raw");

    // 16 MiB sparse disk with 4 MiB (64 contiguous 64 KiB blocks) allocated.
    let logical_size: u64 = 16 * 1024 * 1024;
    {
        let f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&src_path)
            .expect("create src");
        f.set_len(logical_size).expect("set_len");
        let block = vec![0x5Eu8; DISK_SYNC_BLOCK_BYTES];
        for blk in 0..64u64 {
            f.write_all_at(&block, blk * DISK_SYNC_BLOCK_BYTES as u64)
                .expect("write initial block");
        }
        f.sync_all().expect("sync src");
    }

    let key = MigrationStreamKey::generate();
    let ctx = MigrationStreamContext {
        migration_id: "mig-holepunch-1".into(),
        vm_id: "sandbox-holepunch-1".into(),
        target_epoch: 2,
    };
    let meta = fs::metadata(dir.path()).expect("stat dir");
    let (url, rx_task) = start_target_disk_receive(
        dst_path.clone(),
        meta.uid(),
        meta.gid(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        (0, 0),
        None,
        &key.to_hex(),
        ctx.clone(),
    )
    .await
    .expect("start target disk receive");
    let MigrationTransportUrl::EncryptedTunnel(addr) = url else {
        panic!("expected cwmig:// URL");
    };

    let session = SourceDiskPass1Session::run_pass1(addr, &src_path, None, key, ctx)
        .await
        .expect("pass 1");
    let blocks_after_pass1 = fs::metadata(&dst_path)
        .expect("stat dst after pass 1")
        .blocks();
    assert!(
        blocks_after_pass1 * 512 >= 3 * 1024 * 1024,
        "expected >= 3 MiB allocated on target after pass 1, got {} bytes",
        blocks_after_pass1 * 512
    );

    // Zero 2 MiB (32 contiguous 64 KiB blocks) between Pass 1 and Pass 2.
    {
        let f = OpenOptions::new()
            .write(true)
            .open(&src_path)
            .expect("open src");
        punch_hole_or_zero(&f, 1024 * 1024, 2 * 1024 * 1024).expect("zero src middle");
        f.sync_all().expect("sync src");
    }

    let tx_stats = session.finish_pass2(&src_path).await.expect("pass 2");
    let rx_stats = rx_task
        .wait_ready(Duration::from_secs(15))
        .await
        .expect("rx ready");

    assert_eq!(tx_stats.pass2_zeroed_blocks, 32);
    assert_eq!(rx_stats.pass2_zeroed_blocks, 32);

    let dst_meta = fs::metadata(&dst_path).expect("stat dst after pass 2");
    assert_eq!(dst_meta.len(), logical_size);
    let blocks_after_pass2 = dst_meta.blocks();
    assert!(
        blocks_after_pass2 < blocks_after_pass1,
        "expected target st_blocks to shrink after coalesced FALLOC_FL_PUNCH_HOLE ({} -> {})",
        blocks_after_pass1,
        blocks_after_pass2
    );
    let freed_bytes = blocks_after_pass1.saturating_sub(blocks_after_pass2) * 512;
    assert!(
        freed_bytes >= 1536 * 1024,
        "expected >= 1.5 MiB reclaimed on target, reclaimed only {freed_bytes} bytes"
    );

    assert_files_equal(&src_path, &dst_path);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn sparse_1_tib_migration_keeps_manifest_ram_and_rss_bounded() {
    let _exclusive = HEAP_MEASURE_LOCK.write().await;
    use std::os::unix::fs::MetadataExt as _;
    use std::time::Duration;

    use codewire_metal_worker::disk_io::punch_hole_or_zero;
    use codewire_metal_worker::migration_disk::{
        SourceDiskPass1Session, start_target_disk_receive,
    };
    use codewire_metal_worker::migration_disk_manifest::{Pass1Manifest, PresenceBitmap};
    use codewire_metal_worker::migration_tunnel::MigrationStreamContext;

    const ONE_TIB: u64 = 1024 * 1024 * 1024 * 1024;
    let blocks_1_tib = ONE_TIB / (DISK_SYNC_BLOCK_BYTES as u64);

    // Prove both manifest representations stay strictly bounded at 1 TiB
    // (2 MiB for 1-bit PresenceBitmap; <= 4 MiB for FullScan streaming file),
    // compared to the legacy 528 MiB Vec<Option<[u8; 32]>> allocation.
    let bitmap_1_tib = PresenceBitmap::new(blocks_1_tib).expect("1 TiB bitmap");
    assert_eq!(bitmap_1_tib.heap_bytes(), 2 * 1024 * 1024);
    drop(bitmap_1_tib);

    let dir = tempfile::tempdir().expect("tempdir");
    let stream_1_tib =
        Pass1Manifest::new_temp_file(blocks_1_tib, Some(dir.path())).expect("1 TiB stream");
    assert!(stream_1_tib.ram_bytes() <= 4 * 1024 * 1024);
    drop(stream_1_tib);

    let src_path = dir.path().join("src-1tib.raw");
    let dst_path = dir.path().join("dst-1tib.raw");

    // Sparse 1 TiB logical disk with 4 MiB allocated across low, mid, and tail
    // offsets: [0..2 MiB), [512 GiB..512 GiB + 1 MiB), [1 TiB - 1 MiB..1 TiB).
    let mid_off: u64 = 512 * 1024 * 1024 * 1024;
    let tail_off: u64 = ONE_TIB - 1024 * 1024;
    {
        let f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&src_path)
            .expect("create 1 TiB sparse src");
        f.set_len(ONE_TIB).expect("set_len 1 TiB");
        for i in 0..32u64 {
            f.write_all_at(
                &[0x11u8; DISK_SYNC_BLOCK_BYTES],
                i * DISK_SYNC_BLOCK_BYTES as u64,
            )
            .expect("write head");
        }
        for i in 0..16u64 {
            f.write_all_at(
                &[0x22u8; DISK_SYNC_BLOCK_BYTES],
                mid_off + i * DISK_SYNC_BLOCK_BYTES as u64,
            )
            .expect("write mid");
        }
        for i in 0..16u64 {
            f.write_all_at(
                &[0x33u8; DISK_SYNC_BLOCK_BYTES],
                tail_off + i * DISK_SYNC_BLOCK_BYTES as u64,
            )
            .expect("write tail");
        }
        f.sync_all().expect("sync 1 TiB src");
    }

    let key = MigrationStreamKey::generate();
    let ctx = MigrationStreamContext {
        migration_id: "mig-1tib-rss".into(),
        vm_id: "sandbox-1tib-rss".into(),
        target_epoch: 2,
    };
    let meta = fs::metadata(dir.path()).expect("stat dir");
    let (url, rx_task) = start_target_disk_receive(
        dst_path.clone(),
        meta.uid(),
        meta.gid(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        (0, 0),
        None,
        &key.to_hex(),
        ctx.clone(),
    )
    .await
    .expect("start target disk receive");
    let MigrationTransportUrl::EncryptedTunnel(addr) = url else {
        panic!("expected cwmig:// URL");
    };

    trim_allocator();
    let rss_before = current_rss_bytes();
    let heap_before = reset_heap_peak();
    let session = SourceDiskPass1Session::run_pass1(addr, &src_path, None, key, ctx)
        .await
        .expect("1 TiB pass 1");
    let manifest_ram = session.manifest_ram_bytes();
    assert!(
        manifest_ram <= 4 * 1024 * 1024,
        "1 TiB Pass-1 manifest exceeded 4 MiB RAM bound: {manifest_ram} bytes"
    );

    let blocks_after_pass1 = fs::metadata(&dst_path).expect("stat dst pass 1").blocks();

    // Punch 2 MiB ([0..1 MiB) and [512 GiB..512 GiB + 1 MiB)) and dirty the last block.
    {
        let f = OpenOptions::new()
            .write(true)
            .open(&src_path)
            .expect("open 1 TiB src");
        punch_hole_or_zero(&f, 0, 1024 * 1024).expect("punch head");
        punch_hole_or_zero(&f, mid_off, 1024 * 1024).expect("punch mid");
        f.write_all_at(&[0x99u8; 4096], ONE_TIB - DISK_SYNC_BLOCK_BYTES as u64)
            .expect("dirty tail block");
        f.sync_all().expect("sync 1 TiB src pass 2");
    }

    let tx_stats = session.finish_pass2(&src_path).await.expect("1 TiB pass 2");
    let rx_stats = rx_task
        .wait_ready(Duration::from_secs(30))
        .await
        .expect("1 TiB rx ready");
    let heap_peak_delta = HEAP_PEAK_BYTES
        .load(Ordering::SeqCst)
        .saturating_sub(heap_before);
    let heap_retained_delta = HEAP_LIVE_BYTES
        .load(Ordering::SeqCst)
        .saturating_sub(heap_before);
    trim_allocator();
    let rss_after = current_rss_bytes();
    let rss_delta = rss_after.saturating_sub(rss_before);

    assert_eq!(tx_stats.logical_bytes, ONE_TIB);
    assert_eq!(tx_stats.pass1_blocks_sent, 64);
    assert_eq!(tx_stats.pass2_zeroed_blocks, 32);
    assert_eq!(rx_stats.pass2_zeroed_blocks, 32);
    assert_eq!(tx_stats.pass2_dirty_blocks_sent, 1);

    // Deterministic allocator-tracked heap peak and post-migration retention
    // guard against regressions toward the legacy 528 MiB dense manifest
    // without flaking on glibc/jemalloc arena retention across parallel runs.
    assert!(
        heap_peak_delta < 32 * 1024 * 1024,
        "1 TiB migration peak heap delta {heap_peak_delta} bytes exceeded 32 MiB bound"
    );
    assert!(
        heap_retained_delta < 8 * 1024 * 1024,
        "1 TiB migration retained heap delta {heap_retained_delta} bytes exceeded 8 MiB bound"
    );
    // Keep a coarse trimmed-RSS backstop so non-Rust mmap/anon allocations
    // cannot bypass the heap guard while tolerating runner page-in jitter.
    assert!(
        rss_delta < 64 * 1024 * 1024,
        "1 TiB migration trimmed RSS delta {rss_delta} bytes exceeded 64 MiB bound (before={rss_before}, after={rss_after})"
    );

    let dst_meta = fs::metadata(&dst_path).expect("stat 1 TiB dst");
    assert_eq!(dst_meta.len(), ONE_TIB);
    assert!(
        dst_meta.blocks() < blocks_after_pass1,
        "expected 1 TiB target st_blocks to shrink after Pass-2 hole-punch ({} -> {})",
        blocks_after_pass1,
        dst_meta.blocks()
    );

    // Spot-check punched, preserved, and dirtied regions at 0, 512 GiB, and 1 TiB.
    let dst_file = fs::File::open(&dst_path).expect("open 1 TiB dst");
    let mut buf = [0u8; 4096];
    dst_file.read_exact_at(&mut buf, 0).expect("read 0");
    assert!(buf.iter().all(|&b| b == 0x00));
    dst_file
        .read_exact_at(&mut buf, 1024 * 1024)
        .expect("read 1 MiB");
    assert!(buf.iter().all(|&b| b == 0x11));
    dst_file
        .read_exact_at(&mut buf, mid_off)
        .expect("read 512 GiB");
    assert!(buf.iter().all(|&b| b == 0x00));
    dst_file
        .read_exact_at(&mut buf, ONE_TIB - DISK_SYNC_BLOCK_BYTES as u64)
        .expect("read tail dirty");
    assert!(buf.iter().all(|&b| b == 0x99));
}
