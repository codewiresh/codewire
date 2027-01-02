//! Cross-boundary PR CI contract tests for multiplexed mTLS HTTP/2 cross-node
//! live migration (`cwmig-h2://` on a single shared port with `cwmig://`
//! dual-accept fallback).
//!
//! Proves:
//! 1. 32 concurrent RAM + two-pass disk live migrations complete over a single
//!    shared mTLS HTTP/2 listener with zero `AddrInUse`, bit-for-bit RAM and
//!    disk fidelity, and connection pooling across 4 persistent H2 connections.
//! 2. Strict per-stream `MigrationStreamKey` + `MigrationStreamContext`
//!    (`migration_id`, `vm_id`, `target_epoch`) AAD tamper rejection even when
//!    the caller holds a valid mTLS `PeerWorker` certificate, plus mTLS role
//!    enforcement rejecting non-peer certificates.
//! 3. Legacy `cwmig://` fallback so a mux-enabled worker interoperates cleanly
//!    with a legacy target worker during rolling upgrades.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::ch_api::{MigrationMuxKind, MigrationTransportUrl};
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::migration::{
    CommitMigrationRequest, DEFAULT_EPOCH_CERT_TTL_SECS, EpochAuthority, EpochIssueParams,
    PrepareMigrationRequest, QuiesceAndFenceRequest, TransferMigrationRequest,
};
use codewire_metal_worker::migration_disk::{
    DISK_SYNC_BLOCK_BYTES, SourceDiskPass1Session, start_target_disk_receive,
};
use codewire_metal_worker::migration_mux::{
    DEFAULT_MIGRATION_MUX_POOL_SIZE, MigrationMuxClientPool, MigrationMuxServer,
};
use codewire_metal_worker::migration_tunnel::{
    MigrationStreamContext, MigrationStreamKey, SourceMigrationTunnel,
};
use codewire_metal_worker::mtls::MtlsAuthorizer;
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::overlay::derive_tenant_vni;
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmPhase, VmResources};
use codewire_metal_worker::uffd_peer::PeerTlsConfig;
use codewire_metal_worker::vmm::{MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec};
use codewire_tls::ServerTlsFiles;
use codewire_tls::test_support::SyntheticPki;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};

/// Multi-VM stream-speaking mock VMM storing distinct per-VM RAM payloads so
/// 32+ concurrent migrations can run in parallel and be verified byte-for-byte.
struct ConcurrentStreamMockVmm {
    ram_by_vm: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    received_by_vm: Arc<Mutex<HashMap<String, Vec<u8>>>>,
}

impl ConcurrentStreamMockVmm {
    fn new() -> Self {
        Self {
            ram_by_vm: Arc::new(Mutex::new(HashMap::new())),
            received_by_vm: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn set_ram(&self, vm_id: &str, payload: Vec<u8>) {
        self.ram_by_vm
            .lock()
            .expect("lock ram_by_vm")
            .insert(vm_id.to_owned(), payload);
    }

    fn received_ram(&self, vm_id: &str) -> Option<Vec<u8>> {
        self.received_by_vm
            .lock()
            .expect("lock received_by_vm")
            .get(vm_id)
            .cloned()
    }
}

#[async_trait]
impl VmmBackend for ConcurrentStreamMockVmm {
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
        fs::create_dir_all(&spec.vm_state_dir).map_err(WorkerError::Io)?;
        Ok(VmmHandle {
            pid: std::process::id(),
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
        vm_id: &str,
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
        self.received_by_vm
            .lock()
            .expect("lock received_by_vm")
            .insert(vm_id.to_owned(), received);
        Ok(())
    }

    async fn send_migration(
        &self,
        vm_id: &str,
        _handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        let MigrationTransportUrl::UnixSocket(sock_path) = destination_url else {
            return Err(WorkerError::Migration("expected unix tx socket".into()));
        };
        let payload = self
            .ram_by_vm
            .lock()
            .expect("lock ram_by_vm")
            .get(vm_id)
            .cloned()
            .unwrap_or_default();
        let mut stream = UnixStream::connect(sock_path)
            .await
            .map_err(WorkerError::Io)?;
        stream.write_all(&payload).await.map_err(WorkerError::Io)?;
        stream.shutdown().await.map_err(WorkerError::Io)?;
        Ok(MigrationTransferStats {
            bytes_transferred: u64::try_from(payload.len()).unwrap_or(0),
            transfer_duration_ms: 1,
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

fn build_manager(
    node_name: &str,
    state_root: &Path,
    vmm: Arc<ConcurrentStreamMockVmm>,
    authority: &EpochAuthority,
) -> MetalVmManager {
    let config = WorkerConfig {
        node_name: node_name.to_owned(),
        state_root: state_root.to_path_buf(),
        kernel_path: state_root.join("vmlinux"),
        snapshot_root: state_root.join("snapshots"),
        total_vcpus: 128,
        total_memory_mib: 65_536,
        max_vms: 256,
        uid_base: 200_000,
    };
    MetalVmManager::new_with_epoch_verifier(
        config,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
        Some(authority.verifier()),
    )
    .expect("build test MetalVmManager")
    .with_migration_tunnel_addrs(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    )
}

fn write_sparse_disk(path: &Path, logical_bytes: u64, seed: u8) -> Vec<u8> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create disk parent");
    }
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .expect("create sparse disk");
    file.set_len(logical_bytes).expect("set logical disk size");

    let block0: Vec<u8> = (0..DISK_SYNC_BLOCK_BYTES)
        .map(|i| seed.wrapping_add(u8::try_from(i % 251).unwrap_or(0)))
        .collect();
    let block3: Vec<u8> = (0..DISK_SYNC_BLOCK_BYTES)
        .map(|i| {
            seed.wrapping_mul(3)
                .wrapping_add(u8::try_from(i % 197).unwrap_or(0))
        })
        .collect();
    file.write_all_at(&block0, 0).expect("write block 0");
    file.write_all_at(&block3, u64::try_from(3 * DISK_SYNC_BLOCK_BYTES).unwrap())
        .expect("write block 3");
    file.sync_all().expect("sync disk");
    fs::read(path).expect("read source disk")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_32_ram_and_disk_migrations_over_single_mux_port() {
    const CONCURRENCY: usize = 32;

    let pki = SyntheticPki::new("localhost");
    let (target_cert, target_key) = pki.peer_identity(
        "worker-target",
        vec!["127.0.0.1".into(), "cw-metal-worker-target".into()],
    );
    let (source_cert, source_key) = pki.peer_identity(
        "worker-source",
        vec!["127.0.0.1".into(), "cw-metal-worker-source".into()],
    );

    let target_tls_files = ServerTlsFiles::new(target_cert, target_key)
        .expect("target server tls files")
        .with_client_roots(pki.roots.clone())
        .expect("target client roots");
    let authorizer = MtlsAuthorizer::new(
        vec!["codewire-orchestration".into()],
        vec![
            "cw-metal-worker-source".into(),
            "cw-metal-worker-target".into(),
        ],
    )
    .expect("build authorizer");

    let mux_server = Arc::new(
        MigrationMuxServer::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            target_tls_files,
            authorizer,
        )
        .await
        .expect("bind single migration H2 mux listener"),
    );
    let mux_port = mux_server.advertise_addr().port();

    let source_peer_tls = PeerTlsConfig {
        ca_cert_path: pki.roots.clone(),
        client_cert_path: source_cert,
        client_key_path: source_key,
        server_dns_name: None,
    };
    let mux_client_pool = Arc::new(MigrationMuxClientPool::new(
        source_peer_tls,
        DEFAULT_MIGRATION_MUX_POOL_SIZE,
    ));

    let authority = Arc::new(EpochAuthority::generate());
    let src_dir = tempfile::tempdir().expect("src tempdir");
    let dst_dir = tempfile::tempdir().expect("dst tempdir");
    let src_vmm = Arc::new(ConcurrentStreamMockVmm::new());
    let dst_vmm = Arc::new(ConcurrentStreamMockVmm::new());

    let src_mgr = Arc::new(
        build_manager(
            "metal-src",
            src_dir.path(),
            Arc::clone(&src_vmm),
            &authority,
        )
        .with_migration_mux_client(Arc::clone(&mux_client_pool)),
    );
    let dst_mgr = Arc::new(
        build_manager(
            "metal-dst",
            dst_dir.path(),
            Arc::clone(&dst_vmm),
            &authority,
        )
        .with_migration_mux_server(Arc::clone(&mux_server)),
    );

    let org_id = "org-mux-scale-test";
    let tenant_vni = derive_tenant_vni(org_id);
    let logical_disk_bytes = u64::try_from(4 * DISK_SYNC_BLOCK_BYTES).unwrap();

    // Stage 32 live VMs on source with distinct RAM payloads and sparse disks.
    let mut expected_ram: Vec<(String, Vec<u8>)> = Vec::with_capacity(CONCURRENCY);
    let mut expected_disks: Vec<(String, Vec<u8>)> = Vec::with_capacity(CONCURRENCY);
    for idx in 0..CONCURRENCY {
        let vm_id = format!("sandbox-mux-{idx:02}");
        let vip = Ipv4Addr::new(10, 200, 1, u8::try_from(idx + 1).unwrap());
        let ram_payload: Vec<u8> = (0..(96 * 1024 + idx * 37))
            .map(|b| u8::try_from((b + idx * 13) % 251).unwrap_or(0))
            .collect();
        src_vmm.set_ram(&vm_id, ram_payload.clone());

        src_mgr
            .create_vm(CreateVmRequest {
                vm_id: vm_id.clone(),
                environment_id: format!("env-{idx:02}"),
                organization_id: org_id.to_owned(),
                claim_uid: format!("claim-{idx:02}"),
                operation_generation: 1,
                resources: VmResources {
                    vcpus: 1,
                    memory_mib: 256,
                    disk_gib: 1,
                },
                launch_mode: LaunchMode::ColdBoot,
                daemon_token: format!("daemon-tok-{idx:02}"),
                egress_token: format!("egress-tok-{idx:02}"),
                sandbox_api_token: None,
                image_digest: None,
                image_ref: None,
                virtual_ip: Some(vip),
                tenant_vni: Some(tenant_vni),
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

        let src_disk_path = src_dir.path().join("vms").join(&vm_id).join("disk.raw");
        let disk_bytes = write_sparse_disk(
            &src_disk_path,
            logical_disk_bytes,
            u8::try_from(idx + 1).unwrap(),
        );
        expected_ram.push((vm_id.clone(), ram_payload));
        expected_disks.push((vm_id, disk_bytes));
    }

    // Drive all 32 RAM + disk live migrations concurrently across worker
    // threads over the single H2 mux port so synchronous file I/O and TLS/AES
    // handshakes cannot starve the shared H2 connection drivers under CI load.
    let mut join_set = tokio::task::JoinSet::new();
    for idx in 0..CONCURRENCY {
        let src_mgr = Arc::clone(&src_mgr);
        let dst_mgr = Arc::clone(&dst_mgr);
        let authority = Arc::clone(&authority);
        join_set.spawn(async move {
            let vm_id = format!("sandbox-mux-{idx:02}");
            let migration_id = format!("mig-mux-{idx:02}");
            let vip = Ipv4Addr::new(10, 200, 1, u8::try_from(idx + 1).unwrap());
            let stream_key_hex = MigrationStreamKey::generate().to_hex();

            let prepared = dst_mgr
                .prepare_migration_target(PrepareMigrationRequest {
                    migration_id: migration_id.clone(),
                    vm_id: vm_id.clone(),
                    environment_id: format!("env-{idx:02}"),
                    organization_id: org_id.to_owned(),
                    claim_uid: format!("claim-{idx:02}"),
                    operation_generation: 1,
                    resources: VmResources {
                        vcpus: 1,
                        memory_mib: 256,
                        disk_gib: 1,
                    },
                    launch_mode: LaunchMode::ReceiveMigration,
                    source_node: "metal-src".into(),
                    source_epoch: 1,
                    target_epoch: 2,
                    tenant_vni,
                    virtual_ip: vip,
                    daemon_token: format!("daemon-tok-{idx:02}"),
                    egress_token: format!("egress-tok-{idx:02}"),
                    sandbox_api_token: None,
                    host_public_key_openssh: None,
                    image_digest: None,
                    stream_key_hex: Some(stream_key_hex.clone()),
                    sync_disk: true,
                    dedicated_cpu: false,
                })
                .await
                .expect("prepare mux target");

            assert_eq!(
                prepared.receiver_url,
                format!("cwmig-h2://127.0.0.1:{mux_port}/ram/{migration_id}")
            );
            assert_eq!(
                prepared.disk_receiver_url.as_deref(),
                Some(format!("cwmig-h2://127.0.0.1:{mux_port}/disk/{migration_id}").as_str())
            );

            let transferred = src_mgr
                .transfer_migration_source(
                    &vm_id,
                    TransferMigrationRequest {
                        migration_id: migration_id.clone(),
                        expected_epoch: 1,
                        destination_url: prepared.receiver_url,
                        stream_key_hex: Some(stream_key_hex),
                        disk_destination_url: prepared.disk_receiver_url,
                    },
                )
                .await
                .expect("transfer over H2 mux");
            assert!(transferred.bytes_transferred > 0);
            assert!(transferred.disk_bytes_transferred > 0);

            let fence = src_mgr
                .quiesce_and_fence_source(
                    &vm_id,
                    QuiesceAndFenceRequest {
                        migration_id: migration_id.clone(),
                        expected_epoch: 1,
                        target_node: "metal-dst".into(),
                    },
                )
                .await
                .expect("fence source");

            let cert = authority
                .issue_certificate(EpochIssueParams {
                    vm_id: vm_id.clone(),
                    organization_id: org_id.to_owned(),
                    tenant_vni,
                    virtual_ip: vip,
                    epoch: 2,
                    owner_node: "metal-dst".into(),
                    previous_owner_node: Some("metal-src".into()),
                    migration_id: migration_id.clone(),
                    now_unix_secs: OffsetDateTime::now_utc().unix_timestamp(),
                    ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
                })
                .expect("issue epoch cert");

            let committed = dst_mgr
                .commit_migration_target(
                    &vm_id,
                    CommitMigrationRequest {
                        migration_id,
                        certificate: cert,
                        source_fence_receipt: fence,
                    },
                )
                .await
                .expect("commit target");
            assert_eq!(committed.record.phase, VmPhase::Running);
            assert_eq!(committed.record.migration_epoch, 2);
        });
    }

    while let Some(res) = join_set.join_next().await {
        res.expect("concurrent migration task panicked");
    }

    // Verify all 32 VMs arrived with bit-for-bit identical RAM and disk.
    for (vm_id, expected) in &expected_ram {
        let actual = dst_vmm
            .received_ram(vm_id)
            .unwrap_or_else(|| panic!("missing received RAM for {vm_id}"));
        assert_eq!(&actual, expected, "RAM mismatch for {vm_id}");
    }
    for (vm_id, expected_disk) in &expected_disks {
        let target_disk_path = dst_dir.path().join("vms").join(vm_id).join("disk.raw");
        let actual_disk = fs::read(&target_disk_path)
            .unwrap_or_else(|e| panic!("read target disk for {vm_id}: {e}"));
        assert_eq!(&actual_disk, expected_disk, "disk mismatch for {vm_id}");
    }

    // All 64 concurrent streams (32 RAM + 32 disk) must multiplex over at most
    // the 4 pooled persistent H2 connections on the single shared mux port.
    let opened = mux_client_pool.connections_opened();
    assert!(
        (1..=u64::try_from(DEFAULT_MIGRATION_MUX_POOL_SIZE).unwrap()).contains(&opened),
        "expected 1..={DEFAULT_MIGRATION_MUX_POOL_SIZE} pooled H2 connections, got {opened}"
    );
    assert_eq!(mux_server.rejected_connections(), 0);
}

#[tokio::test]
async fn mux_rejects_aad_epoch_vm_id_key_tampering_and_unauthorized_mtls_peers() {
    let pki = SyntheticPki::new("localhost");
    let (target_cert, target_key) = pki.peer_identity(
        "worker-target",
        vec!["127.0.0.1".into(), "cw-metal-worker-target".into()],
    );
    let (source_cert, source_key) = pki.peer_identity(
        "worker-source",
        vec!["127.0.0.1".into(), "cw-metal-worker-source".into()],
    );
    let (control_cert, control_key) = pki.client_identity("codewire-orchestration");

    let target_tls_files = ServerTlsFiles::new(target_cert, target_key)
        .expect("target server tls files")
        .with_client_roots(pki.roots.clone())
        .expect("target client roots");
    let authorizer = MtlsAuthorizer::new(
        vec!["codewire-orchestration".into()],
        vec![
            "cw-metal-worker-source".into(),
            "cw-metal-worker-target".into(),
        ],
    )
    .expect("build authorizer");

    let mux_server = Arc::new(
        MigrationMuxServer::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            target_tls_files,
            authorizer,
        )
        .await
        .expect("bind migration H2 mux"),
    );
    let mux_addr = mux_server.advertise_addr();

    let peer_pool = MigrationMuxClientPool::new(
        PeerTlsConfig {
            ca_cert_path: pki.roots.clone(),
            client_cert_path: source_cert,
            client_key_path: source_key,
            server_dns_name: None,
        },
        2,
    );

    let dir = tempfile::tempdir().expect("tempdir");
    let meta = fs::metadata(dir.path()).expect("stat tempdir");

    // 1. Target epoch mismatch inside a valid mTLS PeerWorker RAM stream must fail closed.
    {
        let key = MigrationStreamKey::generate();
        let target_ctx = MigrationStreamContext {
            migration_id: "mig-tamper-epoch".into(),
            vm_id: "sandbox-victim".into(),
            target_epoch: 2,
        };
        let tampered_ctx = MigrationStreamContext {
            migration_id: "mig-tamper-epoch".into(),
            vm_id: "sandbox-victim".into(),
            target_epoch: 3,
        };
        let disk_path = dir.path().join("target-epoch.raw");
        let (_url, target_task) = start_target_disk_receive(
            disk_path,
            meta.uid(),
            meta.gid(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            (0, 0),
            Some(&mux_server),
            &key.to_hex(),
            target_ctx.clone(),
        )
        .await
        .expect("stage target disk receive");

        let src_disk = dir.path().join("src-epoch.raw");
        write_sparse_disk(&src_disk, u64::try_from(DISK_SYNC_BLOCK_BYTES).unwrap(), 7);

        let client_err = SourceDiskPass1Session::run_pass1_h2(
            &peer_pool,
            mux_addr,
            &target_ctx.migration_id,
            &src_disk,
            None,
            key,
            tampered_ctx,
        )
        .await
        .err()
        .expect("epoch mismatch must fail handshake");
        assert!(
            matches!(
                client_err,
                WorkerError::EpochFencingViolation(_) | WorkerError::Migration(_)
            ),
            "unexpected client error on epoch tamper: {client_err:?}"
        );
        let server_err = target_task
            .wait_ready(Duration::from_secs(5))
            .await
            .expect_err("target must reject tampered epoch");
        assert!(
            matches!(server_err, WorkerError::EpochFencingViolation(_)),
            "expected EpochFencingViolation on target, got {server_err:?}"
        );
    }

    // 2. Cross-VM `vm_id` mismatch inside a valid mTLS PeerWorker RAM stream must fail closed.
    {
        let key = MigrationStreamKey::generate();
        let target_ctx = MigrationStreamContext {
            migration_id: "mig-tamper-vmid".into(),
            vm_id: "sandbox-victim".into(),
            target_epoch: 2,
        };
        let tampered_ctx = MigrationStreamContext {
            migration_id: "mig-tamper-vmid".into(),
            vm_id: "sandbox-attacker".into(),
            target_epoch: 2,
        };
        let vmm = Arc::new(ConcurrentStreamMockVmm::new());
        let (_url, target_task) = codewire_metal_worker::migration_tunnel::start_target_receive(
            vmm,
            target_ctx.vm_id.clone(),
            Some(VmmHandle {
                pid: std::process::id(),
                api_socket: dir.path().join("ch.sock"),
            }),
            dir.path().to_path_buf(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            (0, 0),
            Some(&mux_server),
            Some(&key.to_hex()),
            target_ctx.clone(),
        )
        .await
        .expect("stage target RAM receive");
        let target_task = target_task.expect("stream-speaking VMM returns receive task");

        let tx_sock = dir.path().join("tamper-tx.sock");
        let client_err = SourceMigrationTunnel::connect_h2(
            &peer_pool,
            mux_addr,
            &target_ctx.migration_id,
            tx_sock.clone(),
            meta.uid(),
            meta.gid(),
            key,
            tampered_ctx,
        )
        .await
        .err()
        .expect("vm_id mismatch must fail handshake");
        assert!(
            matches!(
                client_err,
                WorkerError::EpochFencingViolation(_) | WorkerError::Migration(_)
            ),
            "unexpected client error on vm_id tamper: {client_err:?}"
        );
        let server_err = target_task
            .wait_ready(Duration::from_secs(5))
            .await
            .expect_err("target must reject tampered vm_id");
        assert!(
            matches!(server_err, WorkerError::EpochFencingViolation(_)),
            "expected EpochFencingViolation on target, got {server_err:?}"
        );
        assert!(!tx_sock.exists(), "ephemeral tx socket cleaned up on error");
    }

    // 3. Unauthorized mTLS role (ControlPlane cert on peer-only mux listener) must be rejected.
    {
        let control_pool = MigrationMuxClientPool::new(
            PeerTlsConfig {
                ca_cert_path: pki.roots.clone(),
                client_cert_path: control_cert,
                client_key_path: control_key,
                server_dns_name: None,
            },
            1,
        );
        let err = control_pool
            .open_stream(mux_addr, MigrationMuxKind::Ram, "mig-unauth")
            .await
            .err()
            .expect("control-plane cert must be rejected on peer-only mux listener");
        assert!(
            matches!(err, WorkerError::Migration(_) | WorkerError::Forbidden(_)),
            "unexpected error for unauthorized mTLS role: {err:?}"
        );
        assert!(
            mux_server.rejected_connections() >= 1,
            "server must record rejected unauthorized mTLS connection"
        );
    }
}

#[tokio::test]
async fn mux_enabled_source_falls_back_to_legacy_cwmig_target() {
    // Verify cwmig-h2:// URL parsing and rejection of malformed paths.
    let parsed_ram =
        MigrationTransportUrl::parse("cwmig-h2://10.0.0.5:9444/ram/mig-123").expect("parse ram");
    assert_eq!(
        parsed_ram.to_ch_url(),
        "cwmig-h2://10.0.0.5:9444/ram/mig-123"
    );
    let parsed_disk =
        MigrationTransportUrl::parse("cwmig-h2://10.0.0.5:9444/disk/mig-123").expect("parse disk");
    assert_eq!(
        parsed_disk.to_ch_url(),
        "cwmig-h2://10.0.0.5:9444/disk/mig-123"
    );
    assert!(MigrationTransportUrl::parse("cwmig-h2://10.0.0.5:9444/other/mig-123").is_err());
    assert!(MigrationTransportUrl::parse("cwmig-h2://10.0.0.5:9444/ram/../escape").is_err());

    let pki = SyntheticPki::new("localhost");
    let (source_cert, source_key) = pki.peer_identity(
        "worker-source-fallback",
        vec!["127.0.0.1".into(), "cw-metal-worker-source".into()],
    );
    let mux_client_pool = Arc::new(MigrationMuxClientPool::new(
        PeerTlsConfig {
            ca_cert_path: pki.roots.clone(),
            client_cert_path: source_cert,
            client_key_path: source_key,
            server_dns_name: None,
        },
        DEFAULT_MIGRATION_MUX_POOL_SIZE,
    ));

    let authority = EpochAuthority::generate();
    let src_dir = tempfile::tempdir().expect("src tempdir");
    let dst_dir = tempfile::tempdir().expect("dst tempdir");
    let src_vmm = Arc::new(ConcurrentStreamMockVmm::new());
    let dst_vmm = Arc::new(ConcurrentStreamMockVmm::new());

    // Source has H2 mux client enabled; target is legacy cwmig:// only (no mux server).
    let src_mgr = build_manager(
        "metal-src",
        src_dir.path(),
        Arc::clone(&src_vmm),
        &authority,
    )
    .with_migration_mux_client(Arc::clone(&mux_client_pool));
    let dst_mgr = build_manager(
        "metal-dst",
        dst_dir.path(),
        Arc::clone(&dst_vmm),
        &authority,
    );

    let vm_id = "sandbox-legacy-fallback";
    let org_id = "org-legacy-fallback";
    let tenant_vni = derive_tenant_vni(org_id);
    let vip = Ipv4Addr::new(10, 201, 0, 10);
    let ram_payload = vec![0xA5u8; 128 * 1024 + 77];
    src_vmm.set_ram(vm_id, ram_payload.clone());

    src_mgr
        .create_vm(CreateVmRequest {
            vm_id: vm_id.to_owned(),
            environment_id: "env-legacy".into(),
            organization_id: org_id.to_owned(),
            claim_uid: "claim-legacy".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 256,
                disk_gib: 1,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "daemon-tok-legacy".into(),
            egress_token: "egress-tok-legacy".into(),
            sandbox_api_token: None,
            image_digest: None,
            image_ref: None,
            virtual_ip: Some(vip),
            tenant_vni: Some(tenant_vni),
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

    let src_disk_path = src_dir.path().join("vms").join(vm_id).join("disk.raw");
    let expected_disk = write_sparse_disk(
        &src_disk_path,
        u64::try_from(4 * DISK_SYNC_BLOCK_BYTES).unwrap(),
        42,
    );

    let migration_id = "mig-legacy-fallback-1";
    let stream_key_hex = MigrationStreamKey::generate().to_hex();
    let prepared = dst_mgr
        .prepare_migration_target(PrepareMigrationRequest {
            migration_id: migration_id.to_owned(),
            vm_id: vm_id.to_owned(),
            environment_id: "env-legacy".into(),
            organization_id: org_id.to_owned(),
            claim_uid: "claim-legacy".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 256,
                disk_gib: 1,
            },
            launch_mode: LaunchMode::ReceiveMigration,
            source_node: "metal-src".into(),
            source_epoch: 1,
            target_epoch: 2,
            tenant_vni,
            virtual_ip: vip,
            daemon_token: "daemon-tok-legacy".into(),
            egress_token: "egress-tok-legacy".into(),
            sandbox_api_token: None,
            host_public_key_openssh: None,
            image_digest: None,
            stream_key_hex: Some(stream_key_hex.clone()),
            sync_disk: true,
            dedicated_cpu: false,
        })
        .await
        .expect("prepare legacy target");

    assert!(
        prepared.receiver_url.starts_with("cwmig://"),
        "legacy target must advertise cwmig://, got {}",
        prepared.receiver_url
    );
    assert!(
        prepared
            .disk_receiver_url
            .as_deref()
            .is_some_and(|u| u.starts_with("cwmig://")),
        "legacy target must advertise cwmig:// disk URL"
    );

    let transferred = src_mgr
        .transfer_migration_source(
            vm_id,
            TransferMigrationRequest {
                migration_id: migration_id.to_owned(),
                expected_epoch: 1,
                destination_url: prepared.receiver_url,
                stream_key_hex: Some(stream_key_hex),
                disk_destination_url: prepared.disk_receiver_url,
            },
        )
        .await
        .expect("transfer over legacy cwmig:// fallback");
    assert_eq!(
        transferred.bytes_transferred,
        u64::try_from(ram_payload.len()).unwrap()
    );
    assert!(transferred.disk_bytes_transferred > 0);
    assert_eq!(
        mux_client_pool.connections_opened(),
        0,
        "legacy cwmig:// fallback must not open H2 mux connections"
    );

    let fence = src_mgr
        .quiesce_and_fence_source(
            vm_id,
            QuiesceAndFenceRequest {
                migration_id: migration_id.to_owned(),
                expected_epoch: 1,
                target_node: "metal-dst".into(),
            },
        )
        .await
        .expect("fence source");
    let cert = authority
        .issue_certificate(EpochIssueParams {
            vm_id: vm_id.to_owned(),
            organization_id: org_id.to_owned(),
            tenant_vni,
            virtual_ip: vip,
            epoch: 2,
            owner_node: "metal-dst".into(),
            previous_owner_node: Some("metal-src".into()),
            migration_id: migration_id.to_owned(),
            now_unix_secs: OffsetDateTime::now_utc().unix_timestamp(),
            ttl_secs: DEFAULT_EPOCH_CERT_TTL_SECS,
        })
        .expect("issue epoch cert");
    let committed = dst_mgr
        .commit_migration_target(
            vm_id,
            CommitMigrationRequest {
                migration_id: migration_id.to_owned(),
                certificate: cert,
                source_fence_receipt: fence,
            },
        )
        .await
        .expect("commit legacy target");
    assert_eq!(committed.record.phase, VmPhase::Running);
    assert_eq!(
        dst_vmm.received_ram(vm_id).as_deref(),
        Some(ram_payload.as_slice())
    );
    let actual_disk = fs::read(dst_dir.path().join("vms").join(vm_id).join("disk.raw"))
        .expect("read target disk");
    assert_eq!(actual_disk, expected_disk);

    // Target dual-accept: bind a persistent H2 mux server on port P and verify
    // that legacy `cwmig://` target receive with port range `P..=P+16` skips P
    // cleanly without AddrInUse while both transports coexist on the same host.
    let (target_cert, target_key) = pki.peer_identity(
        "worker-dual-target",
        vec!["127.0.0.1".into(), "cw-metal-worker-dual".into()],
    );
    let target_tls_files = ServerTlsFiles::new(target_cert, target_key)
        .expect("dual target tls files")
        .with_client_roots(pki.roots.clone())
        .expect("dual target client roots");
    let authorizer = MtlsAuthorizer::new(
        vec!["codewire-orchestration".into()],
        vec![
            "cw-metal-worker-source".into(),
            "cw-metal-worker-dual".into(),
        ],
    )
    .expect("dual authorizer");
    let dual_mux = Arc::new(
        MigrationMuxServer::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            target_tls_files,
            authorizer,
        )
        .await
        .expect("bind dual-accept mux server"),
    );
    let mux_port = dual_mux.local_addr().port();
    let dual_port_range = (mux_port, mux_port.saturating_add(16));

    // Legacy cwmig:// target receive skips the occupied mux_port cleanly.
    let dual_dir = tempfile::tempdir().expect("dual tempdir");
    let dual_meta = fs::metadata(dual_dir.path()).expect("stat dual tempdir");
    let legacy_key = MigrationStreamKey::generate();
    let legacy_ctx = MigrationStreamContext {
        migration_id: "mig-dual-legacy-1".into(),
        vm_id: "sandbox-dual-legacy".into(),
        target_epoch: 2,
    };
    let (legacy_url, legacy_rx_task) = start_target_disk_receive(
        dual_dir.path().join("legacy-dst.raw"),
        dual_meta.uid(),
        dual_meta.gid(),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        dual_port_range,
        None,
        &legacy_key.to_hex(),
        legacy_ctx.clone(),
    )
    .await
    .expect("legacy disk receive coexists with H2 mux port");
    let MigrationTransportUrl::EncryptedTunnel(legacy_addr) = legacy_url else {
        panic!("expected legacy cwmig:// URL");
    };
    assert_ne!(
        legacy_addr.port(),
        mux_port,
        "legacy cwmig:// listener must skip occupied H2 mux port"
    );

    let legacy_src = dual_dir.path().join("legacy-src.raw");
    let legacy_bytes = write_sparse_disk(
        &legacy_src,
        u64::try_from(2 * DISK_SYNC_BLOCK_BYTES).unwrap(),
        99,
    );
    let pass1 =
        SourceDiskPass1Session::run_pass1(legacy_addr, &legacy_src, None, legacy_key, legacy_ctx)
            .await
            .expect("legacy pass1");
    pass1.finish_pass2(&legacy_src).await.expect("legacy pass2");
    legacy_rx_task
        .wait_ready(Duration::from_secs(5))
        .await
        .expect("legacy rx ready");
    assert_eq!(
        fs::read(dual_dir.path().join("legacy-dst.raw")).expect("read legacy dst"),
        legacy_bytes
    );

    // Verify client pool eviction removes cached peer entries cleanly.
    mux_client_pool.evict_peer(dual_mux.advertise_addr());
    assert_eq!(mux_client_pool.cached_peer_count(), 0);
}

#[tokio::test]
async fn migration_mux_client_preserves_peer_tls_server_name_for_dns_san_verification() {
    let pki = SyntheticPki::new("cw-metal-worker.codewire.internal");
    // Target certificate carries ONLY a DNS role SAN (no 127.0.0.1 IP SAN),
    // matching Production pods addressed by Pod IP with CW_METAL_TLS_PEER_SERVER_NAME.
    let (target_cert, target_key) = pki.peer_identity(
        "worker-dns-san-target",
        vec!["cw-metal-worker.codewire.internal".into()],
    );
    let (source_cert, source_key) = pki.peer_identity(
        "worker-dns-san-source",
        vec!["cw-metal-worker.codewire.internal".into()],
    );

    let target_tls_files = ServerTlsFiles::new(target_cert, target_key)
        .expect("target tls files")
        .with_client_roots(pki.roots.clone())
        .expect("target client roots");
    let authorizer = MtlsAuthorizer::new(
        vec!["codewire-orchestration".into()],
        vec!["cw-metal-worker.codewire.internal".into()],
    )
    .expect("authorizer");
    let mux_server = Arc::new(
        MigrationMuxServer::bind(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            0,
            target_tls_files,
            authorizer,
        )
        .await
        .expect("bind mux server"),
    );

    let (_url, _reg, rx_stream) = mux_server
        .register_stream(MigrationMuxKind::Ram, "mig-dns-san-1")
        .expect("register mux slot");

    // Without server_dns_name, dialing 127.0.0.1 must fail SAN verification.
    let no_san_pool = MigrationMuxClientPool::new(
        PeerTlsConfig {
            ca_cert_path: pki.roots.clone(),
            client_cert_path: source_cert.clone(),
            client_key_path: source_key.clone(),
            server_dns_name: None,
        },
        2,
    );
    let err = match no_san_pool
        .open_stream(
            mux_server.advertise_addr(),
            MigrationMuxKind::Ram,
            "mig-dns-san-1",
        )
        .await
    {
        Ok(_) => panic!("dialing IP without peer server_dns_name must fail SAN verification"),
        Err(err) => err,
    };
    assert!(
        matches!(err, WorkerError::Migration(_)),
        "expected migration TLS error, got {err:?}"
    );

    // Calling `with_server_name(None)` must NOT clobber `PeerTlsConfig.server_dns_name`.
    let role_san_pool = MigrationMuxClientPool::new(
        PeerTlsConfig {
            ca_cert_path: pki.roots.clone(),
            client_cert_path: source_cert,
            client_key_path: source_key,
            server_dns_name: Some("cw-metal-worker.codewire.internal".into()),
        },
        2,
    )
    .with_server_name(None);
    assert_eq!(
        role_san_pool.server_name(),
        Some("cw-metal-worker.codewire.internal")
    );

    let mut client_stream = role_san_pool
        .open_stream(
            mux_server.advertise_addr(),
            MigrationMuxKind::Ram,
            "mig-dns-san-1",
        )
        .await
        .expect("cwmig-h2:// handshake must succeed using PeerTlsConfig.server_dns_name");
    let mut server_stream = tokio::time::timeout(Duration::from_secs(5), rx_stream)
        .await
        .expect("accept timeout")
        .expect("accepted stream");

    client_stream
        .write_all(b"dns-san-ok")
        .await
        .expect("write payload");
    client_stream.shutdown().await.expect("shutdown write");
    let mut buf = Vec::new();
    server_stream
        .read_to_end(&mut buf)
        .await
        .expect("read payload");
    assert_eq!(buf, b"dns-san-ok");
}
