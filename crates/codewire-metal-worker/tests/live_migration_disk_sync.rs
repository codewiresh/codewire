//! End-to-end dual-worker integration tests for two-pass local-NVMe disk delta
//! sync + `cwmig://` RAM stream + cryptographic epoch fencing (#8109 M2 PR #1).

use std::fs::{self, OpenOptions};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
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
