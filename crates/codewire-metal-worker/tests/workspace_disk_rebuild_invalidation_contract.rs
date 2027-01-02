//! Deterministic PR CI contract tests for workspace-disk build-id invalidation
//! across `cw-metal-worker` restarts and split-Pod `cw-metal-holder` upgrades
//! (#8109).

#![cfg(all(target_os = "linux", feature = "hosted-guest"))]

use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use codewire_local_vmm::image_disk::{
    CUSTOM_IMAGE_DISK_ID_SENTINEL, IMAGE_DISK_FORMAT_VERSION, ImageDiskError, ImageDiskRecord,
    admit_published, image_disk_id,
};
use codewire_local_vmm::pod_runtime::metal_guest::{
    GOLDEN_MANIFEST_FILE, GOLDEN_SNAPSHOT_SCHEMA_VERSION, GoldenSnapshotManifest,
};
use codewire_local_vmm::runner::CheckpointImageDisk;
use codewire_metal_holder::peer_auth::PeerAuthPolicy;
use codewire_metal_holder::protocol::{
    AdoptInventoryResponse, AdoptedVmEntry, ProcessSpec, SpawnVmRequest, VmRole,
};
use codewire_metal_holder::server::linux::{HolderConfig, HolderServer, ShutdownHandle};
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::control_manifest::{
    CONTROL_MANIFEST_SCHEMA_VERSION, ControlManifestStore, VmControlManifest,
};
use codewire_metal_worker::credentials::ScopedVmCredentials;
use codewire_metal_worker::holder_client::HolderBridge;
use codewire_metal_worker::hosted_guest::{
    CW_METAL_AUTO_GOLDEN_SNAPSHOT_ENV, CW_METAL_GUEST_RUNTIME_ROOT_ENV,
    CW_METAL_IMAGE_DISK_BUILD_ID_ENV, CW_METAL_IMAGE_DISK_ID_ENV, CW_METAL_PLATFORM_PEERS_ENV,
    CW_METAL_WORKSPACE_IMAGE_DIR_ENV, CW_METAL_WORKSPACE_IMAGE_ENV, HostedGuestVmmBackend,
};
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::types::{LaunchMode, VmPhase, VmResources, VmmBackend};
use codewire_metal_worker::workspace_image_cache::{
    WorkspaceImageCache, run_startup_workspace_image_cache_gc,
};
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixListener;

const RUNTIME_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const MANIFEST_SHA: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const BUILD_V0: &str = "00000000000000000000000000000000";
const BUILD_V1: &str = "1039be2ce9089fa62c5b29edd8bd13a2";
const BUILD_V2: &str = "d0de14a6f7a963272d0896c23cefcd51";
const CUSTOM_OCI_BUILD: &str = "abcdef0123456789abcdef0123456789";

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

fn spawn_mock_ch_api(socket_path: PathBuf) -> tokio::task::JoinHandle<()> {
    if let Some(parent) = socket_path.parent() {
        fs::create_dir_all(parent).expect("create ch.sock parent");
    }
    let _ = fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).expect("bind mock ch.sock");
    tokio::spawn(async move {
        let body = r#"{"state":"Running","memory_actual_size":536870912}"#;
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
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

fn write_published_workspace_disk(dir: &Path, disk_id: &str, build_id: &str, marker_byte: u8) {
    fs::create_dir_all(dir).expect("create published disk dir");
    let disk_bytes = 4096_u64 * 4;
    let payload = vec![marker_byte; usize::try_from(disk_bytes).expect("disk_bytes fits usize")];
    fs::write(dir.join("image.raw"), &payload).expect("write image.raw");
    let record = ImageDiskRecord {
        schema_version: 1,
        image_disk_id: disk_id.to_owned(),
        build_id: build_id.to_owned(),
        format_version: IMAGE_DISK_FORMAT_VERSION,
        architecture: "amd64".to_owned(),
        manifest_sha256: MANIFEST_SHA.to_owned(),
        disk_bytes,
        verity_data_blocks: None,
        verity_root_hash: None,
        verity_salt: None,
    };
    fs::write(
        dir.join("record.json"),
        serde_json::to_vec(&record).expect("encode record.json"),
    )
    .expect("write record.json");
    fs::write(
        dir.join("config.json"),
        br#"{"config":{"Env":["PATH=/usr/bin"]}}"#,
    )
    .expect("write config.json");
}

fn write_golden_bundle(
    golden_root: &Path,
    key: &str,
    workspace_image: &str,
    image_disk: Option<CheckpointImageDisk>,
) {
    let dir = golden_root.join(key);
    fs::create_dir_all(dir.join("vmm")).expect("mkdir golden vmm");
    fs::create_dir_all(dir.join("disks")).expect("mkdir golden disks");
    let config_bytes = b"{\"cpus\":1}";
    let state_bytes = b"{\"vcpus\":1}";
    let mem_bytes = vec![0x2a_u8; 4096];
    let manifest = GoldenSnapshotManifest {
        schema_version: GOLDEN_SNAPSHOT_SCHEMA_VERSION,
        key: key.to_owned(),
        vcpus: 1,
        memory_mib: 1024,
        disk_gib: 32,
        workspace_image: workspace_image.to_owned(),
        checkpoint_id: uuid::Uuid::new_v4(),
        source_environment_id: uuid::Uuid::new_v4(),
        source_generation: 1,
        config_sha256: format!("{:x}", Sha256::digest(config_bytes)),
        state_sha256: format!("{:x}", Sha256::digest(state_bytes)),
        memory_bytes: u64::try_from(mem_bytes.len()).expect("mem_bytes len fits u64"),
        setup_disk_bytes: None,
        vmm_sha256: "f".repeat(64),
        unified_disk: true,
        cw_runtime_catalog_generation: None,
        daemon_vsock_port: 7777,
        image_disk,
        prebooted_claim_uid: None,
        dm_thin_backed: false,
        state_bytes: Some(u64::try_from(state_bytes.len()).expect("state_bytes len fits u64")),
    };
    fs::write(
        dir.join(GOLDEN_MANIFEST_FILE),
        serde_json::to_vec(&manifest).expect("encode manifest"),
    )
    .expect("write manifest");
    fs::write(dir.join("vmm/config.json"), config_bytes).expect("write config.json");
    fs::write(dir.join("vmm/state.json"), state_bytes).expect("write state.json");
    fs::write(dir.join("vmm/memory-ranges"), &mem_bytes).expect("write memory-ranges");
    fs::set_permissions(
        dir.join(GOLDEN_MANIFEST_FILE),
        fs::Permissions::from_mode(0o400),
    )
    .expect("chmod manifest");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).expect("chmod golden dir");
}

#[tokio::test]
async fn split_pod_workspace_disk_rebuild_across_restart_invalidates_stale_state_and_preserves_adopted_vms()
 {
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    let runtime_root = tmp.path().join("runtime");
    fs::create_dir_all(&runtime_root).expect("mkdir runtime_root");

    let disk_id = image_disk_id("amd64", MANIFEST_SHA).expect("derive image_disk_id");
    let workspace_ref = format!("registry.example.test/codewire/workspace@sha256:{MANIFEST_SHA}");

    // 1. Simulate the pre-upgrade state:
    //    - `holder_image_dir` represents the OnDelete holder Pod's frozen
    //      `/image` mount still carrying BUILD_V1.
    //    - `worker_image_v2_dir` represents the rolled-out worker Pod's new
    //      `/image` mount carrying BUILD_V2.
    //    - `workspace-image-cache` holds previously staged BUILD_V0 and BUILD_V1
    //      plus a crashed `.staging-*` leftover.
    let holder_image_dir = tmp.path().join("holder-image-v1");
    let worker_image_v0_dir = tmp.path().join("worker-image-v0");
    let worker_image_v2_dir = tmp.path().join("worker-image-v2");
    write_published_workspace_disk(&worker_image_v0_dir, &disk_id, BUILD_V0, 0x10);
    write_published_workspace_disk(&holder_image_dir, &disk_id, BUILD_V1, 0x11);
    write_published_workspace_disk(&worker_image_v2_dir, &disk_id, BUILD_V2, 0x22);

    let pre_cache = WorkspaceImageCache::new(&state_root);
    let staged_v0 = pre_cache
        .stage_published(&worker_image_v0_dir, &disk_id, BUILD_V0)
        .expect("pre-stage v0");
    let staged_v1 = pre_cache
        .stage_published(&holder_image_dir, &disk_id, BUILD_V1)
        .expect("pre-stage v1");
    let leftover_staging = pre_cache.cache_root().join(".staging-abandoned-crash");
    fs::create_dir_all(&leftover_staging).expect("create leftover staging dir");

    // Seed golden snapshots on disk before restart:
    // - stale published workspace golden (BUILD_V1) -> MUST be evicted at startup
    // - corrupt golden directory (invalid manifest) -> MUST be evicted at startup
    // - custom OCI golden (CUSTOM_IMAGE_DISK_ID_SENTINEL) -> MUST be preserved
    let golden_root = state_root.join("golden");
    let stale_golden_key = "1".repeat(64);
    let corrupt_golden_key = "2".repeat(64);
    let custom_golden_key = "3".repeat(64);
    write_golden_bundle(
        &golden_root,
        &stale_golden_key,
        &workspace_ref,
        Some(CheckpointImageDisk {
            image_disk_id: disk_id.clone(),
            build_id: BUILD_V1.to_owned(),
        }),
    );
    fs::create_dir_all(golden_root.join(&corrupt_golden_key)).expect("mkdir corrupt golden");
    fs::write(
        golden_root
            .join(&corrupt_golden_key)
            .join(GOLDEN_MANIFEST_FILE),
        b"{not-json",
    )
    .expect("write corrupt manifest");
    write_golden_bundle(
        &golden_root,
        &custom_golden_key,
        "registry.example.test/custom/app:v1",
        Some(CheckpointImageDisk {
            image_disk_id: CUSTOM_IMAGE_DISK_ID_SENTINEL.to_owned(),
            build_id: CUSTOM_OCI_BUILD.to_owned(),
        }),
    );

    // Start live `cw-metal-holder` surviving across the worker restart with:
    // - one running BUILD_V1 workload VM (`vm-adopted-v1`)
    // - one stale BUILD_V1 warm standby (`standby-stale-v1`) on the SAME runtime SHA
    // - one fresh BUILD_V2 warm standby (`standby-fresh-v2`)
    let running_holder = RunningHolder::start(tmp.path());
    let holder = Arc::new(
        HolderBridge::connect(running_holder.socket_path.clone()).expect("connect holder"),
    );

    let adopted_vm_id = "vm-adopted-v1";
    let adopted_vm_dir = state_root.join("vms").join(adopted_vm_id);
    let adopted_r_dir = state_root.join("r").join("0-adopted1");
    fs::create_dir_all(&adopted_vm_dir).expect("mkdir adopted_vm_dir");
    fs::create_dir_all(&adopted_r_dir).expect("mkdir adopted_r_dir");
    fs::write(adopted_r_dir.join("sentinel.txt"), b"live-workload-state").expect("write sentinel");

    let ch_sock = adopted_vm_dir.join("ch.sock");
    let vsock_sock = adopted_vm_dir.join("vsock.sock");
    let _ch_server = spawn_mock_ch_api(ch_sock.clone());

    let spawned_workload = holder
        .spawn_vm(SpawnVmRequest {
            vm_id: adopted_vm_id.to_owned(),
            role: VmRole::Workload,
            supervisor: ProcessSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["60".to_owned()],
                env: Vec::new(),
                working_dir: adopted_vm_dir.clone(),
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
            runtime_artifact_sha256: Some(RUNTIME_SHA.to_owned()),
            image_disk_build_id: Some(BUILD_V1.to_owned()),
        })
        .expect("spawn live workload on build v1");

    let stale_standby_id = "standby-stale-v1";
    let _spawned_stale_standby = holder
        .spawn_vm(SpawnVmRequest {
            vm_id: stale_standby_id.to_owned(),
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
            runtime_artifact_sha256: Some(RUNTIME_SHA.to_owned()),
            image_disk_build_id: Some(BUILD_V1.to_owned()),
        })
        .expect("spawn stale standby on build v1");

    let fresh_standby_id = "standby-fresh-v2";
    let _spawned_fresh_standby = holder
        .spawn_vm(SpawnVmRequest {
            vm_id: fresh_standby_id.to_owned(),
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
            runtime_artifact_sha256: Some(RUNTIME_SHA.to_owned()),
            image_disk_build_id: Some(BUILD_V2.to_owned()),
        })
        .expect("spawn fresh standby on build v2");

    // Persist control manifest for the live adopted workload VM.
    let creds = ScopedVmCredentials::materialize(
        &adopted_vm_dir,
        "daemon-tok",
        "egress-tok",
        200_000,
        200_000,
    )
    .expect("materialize creds");
    let manifest_store = ControlManifestStore::new(&state_root).expect("manifest store");
    manifest_store
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: adopted_vm_id.to_owned(),
            environment_id: "env-adopted-v1".to_owned(),
            organization_id: "org-adopted-v1".to_owned(),
            claim_uid: "claim-adopted-v1".to_owned(),
            pod_uid: "claim-adopted-v1".to_owned(),
            incarnation_uid: None,
            phase: VmPhase::Running,
            launch_mode: LaunchMode::ColdBoot,
            confidential: false,
            dedicated_cpu: false,
            nested_kvm: false,
            vmm_backend: VmmBackend::CloudHypervisor,
            migration_epoch: 1,
            created_at: OffsetDateTime::now_utc(),
            holder_vm_id: Some(adopted_vm_id.to_owned()),
            holder_vm_token: Some(spawned_workload.holder_vm_token.clone()),
            supervisor_pid: Some(spawned_workload.supervisor_pid),
            supervisor_start_ticks: Some(spawned_workload.supervisor_start_ticks),
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: Some(spawned_workload.supervisor_pid),
            ch_start_ticks: Some(spawned_workload.supervisor_start_ticks),
            uid_slot: 0,
            uid: 200_000,
            gid: 200_000,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: PathBuf::from("/sys/fs/cgroup/cw-metal-worker.slice/vm-adopted-v1"),
            netns_path: None,
            ch_api_socket: Some(ch_sock),
            vsock_socket: Some(vsock_sock),
            disk_path: Some(adopted_vm_dir.join("workspace.raw")),
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: Some(RUNTIME_SHA.to_owned()),
            runtime_dir_name: Some("0-adopted1".to_owned()),
            resources: VmResources {
                vcpus: 1,
                memory_mib: 1024,
                disk_gib: 32,
            },
            baseline_cpu_quota_us: 100_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 100,
            virtual_ip: Ipv4Addr::new(10, 200, 0, 2),
            credentials: creds.persisted_hashes(),
        })
        .expect("write control manifest");

    // 2. Restart `cw-metal-worker` on BUILD_V2 against the surviving holder.
    // SAFETY: This test binary runs only this process-env test for hosted-guest vars.
    unsafe {
        std::env::set_var(CW_METAL_GUEST_RUNTIME_ROOT_ENV, &runtime_root);
        std::env::set_var(CW_METAL_WORKSPACE_IMAGE_DIR_ENV, &worker_image_v2_dir);
        std::env::set_var(CW_METAL_WORKSPACE_IMAGE_ENV, &workspace_ref);
        std::env::set_var(CW_METAL_IMAGE_DISK_ID_ENV, &disk_id);
        std::env::set_var(CW_METAL_IMAGE_DISK_BUILD_ID_ENV, BUILD_V2);
        std::env::set_var(CW_METAL_PLATFORM_PEERS_ENV, "127.0.0.1:8087");
        std::env::set_var(CW_METAL_AUTO_GOLDEN_SNAPSHOT_ENV, "true");
    }

    let mut hosted = HostedGuestVmmBackend::from_env(state_root.clone())
        .expect("from_env")
        .expect("hosted backend enabled")
        .with_holder(Arc::clone(&holder));

    // Verify startup golden snapshot invalidation evicted stale BUILD_V1 and
    // corrupt goldens, kept custom OCI golden, and never touched live workload.
    assert!(
        !golden_root.join(&stale_golden_key).exists(),
        "stale BUILD_V1 published golden snapshot must be evicted on startup"
    );
    assert!(
        !golden_root.join(&corrupt_golden_key).exists(),
        "corrupt golden snapshot dir must be evicted on startup"
    );
    assert!(
        golden_root
            .join(&custom_golden_key)
            .join(GOLDEN_MANIFEST_FILE)
            .is_file(),
        "custom OCI golden snapshot must survive default workspace-disk rebuild"
    );
    assert_eq!(
        fs::read(adopted_r_dir.join("sentinel.txt")).expect("live workload sentinel"),
        b"live-workload-state",
        "running adopted workload directory must never be touched"
    );

    // Stage BUILD_V2 workspace disk into shared `<state_root>/workspace-image-cache/`.
    let staged_v2 = hosted
        .stage_workspace_image_disk()
        .expect("stage BUILD_V2 workspace disk");
    assert!(!staged_v2.reused_existing);
    assert_eq!(staged_v2.build_id, BUILD_V2);
    assert_eq!(hosted.image_disk_dir(), staged_v2.dir.as_path());
    assert_eq!(
        fs::symlink_metadata(&staged_v2.dir)
            .expect("stat staged dir")
            .permissions()
            .mode()
            & 0o777,
        0o555
    );
    assert_eq!(
        fs::symlink_metadata(staged_v2.dir.join("image.raw"))
            .expect("stat staged image.raw")
            .permissions()
            .mode()
            & 0o777,
        0o444
    );

    // Re-running staging on restart reuses the sealed entry in O(1).
    let staged_v2_again = hosted
        .stage_workspace_image_disk()
        .expect("re-stage BUILD_V2 idempotent");
    assert!(staged_v2_again.reused_existing);
    assert_eq!(staged_v2_again.dir, staged_v2.dir);

    // Prove the split-Pod boundary fix:
    // - Holder's frozen `/image` (`holder_image_dir`, BUILD_V1) fails admission
    //   against BUILD_V2 with the exact production `BuildMismatch` error.
    let mismatch = admit_published(&holder_image_dir, &disk_id, BUILD_V2)
        .expect_err("frozen holder /image must fail admission for BUILD_V2");
    assert!(mismatch.is_build_mismatch());
    assert!(matches!(
        mismatch,
        ImageDiskError::BuildMismatch {
            ref expected,
            ref found,
            ..
        } if expected == BUILD_V2 && found == BUILD_V1
    ));

    // - Shared hostPath `hosted.image_disk_dir()` (`workspace-image-cache/...-v2`)
    //   admits cleanly against BUILD_V2 for both worker and holder supervisors!
    let admitted = admit_published(hosted.image_disk_dir(), &disk_id, BUILD_V2)
        .expect("staged shared workspace disk must admit cleanly for BUILD_V2");
    assert_eq!(admitted.record.build_id, BUILD_V2);

    // 3. Adopt from holder: running BUILD_V1 workload stays alive and adopted;
    //    stale BUILD_V1 standby is drained; fresh BUILD_V2 standby is adopted.
    let ws_cache = hosted
        .workspace_image_cache()
        .expect("workspace_image_cache active")
        .clone();
    let hosted = Arc::new(hosted);
    let worker_cfg = WorkerConfig {
        node_name: "test-node".to_owned(),
        state_root: state_root.clone(),
        kernel_path: runtime_root.join("kernel"),
        snapshot_root: state_root.join("snapshots"),
        total_vcpus: 8,
        total_memory_mib: 8192,
        max_vms: 32,
        uid_base: 200_000,
    };
    let manager = MetalVmManager::new(
        worker_cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        hosted.clone(),
    )
    .expect("create manager")
    .with_worker_ip(Ipv4Addr::LOCALHOST)
    .with_holder(Arc::clone(&holder))
    .with_runtime_artifact_sha256(RUNTIME_SHA.to_owned())
    .with_image_disk_build_id(BUILD_V2.to_owned());

    let report = manager
        .adopt_from_holder()
        .await
        .expect("adopt_from_holder");
    assert_eq!(report.adopted_vms, vec![adopted_vm_id.to_owned()]);
    assert_eq!(
        report.draining_mismatched_standbys,
        vec![stale_standby_id.to_owned()],
        "warm standby with stale BUILD_V1 must be drained even when runtime_artifact_sha256 matches"
    );
    assert_eq!(
        report.adopted_standbys,
        vec![fresh_standby_id.to_owned()],
        "warm standby matching both runtime SHA and BUILD_V2 must be adopted"
    );

    // Wait briefly for async drain of `standby-stale-v1` to complete in holder.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Confirm the adopted BUILD_V1 workload VM is still running undisturbed.
    let workload_status = holder
        .vm_status(adopted_vm_id)
        .expect("query adopted workload status");
    assert!(
        workload_status.alive,
        "adopted BUILD_V1 workload VM must remain alive after workspace-disk rebuild"
    );

    // 4. Verify fail-closed startup GC for `workspace-image-cache`:
    //    - Failed inventory query deletes nothing.
    let failed_gc = run_startup_workspace_image_cache_gc(
        Err(codewire_metal_worker::error::WorkerError::Vmm(
            "holder unavailable".into(),
        )),
        &ws_cache,
        BUILD_V2,
        0,
    );
    assert!(failed_gc.is_err());
    assert!(staged_v0.dir.exists());
    assert!(staged_v1.dir.exists());
    assert!(staged_v2.dir.exists());

    //    - Live inventory query retains BUILD_V2 (active) AND BUILD_V1 (live
    //      adopted workload VM), while evicting unreferenced BUILD_V0 and
    //      abandoned `.staging-*` directories.
    let inv = holder.adopt_inventory_async().await;
    let gc_report = run_startup_workspace_image_cache_gc(inv, &ws_cache, BUILD_V2, 0)
        .expect("startup workspace-image-cache GC");
    assert_eq!(gc_report.removed_staging, 1);
    assert_eq!(gc_report.removed, 1);
    assert!(!leftover_staging.exists());
    assert!(
        !staged_v0.dir.exists(),
        "unreferenced BUILD_V0 must be evicted"
    );
    assert!(
        staged_v1.dir.exists(),
        "BUILD_V1 referenced by live adopted workload VM must be retained"
    );
    assert!(staged_v2.dir.exists(), "active BUILD_V2 must be retained");

    // 5. Verify on-mismatch runtime golden invalidation removes a stale golden
    //    bundle from disk without touching live workload state.
    let runtime_stale_key = "4".repeat(64);
    write_golden_bundle(
        &golden_root,
        &runtime_stale_key,
        &workspace_ref,
        Some(CheckpointImageDisk {
            image_disk_id: disk_id.clone(),
            build_id: BUILD_V1.to_owned(),
        }),
    );
    assert!(golden_root.join(&runtime_stale_key).exists());
    assert!(hosted.invalidate_golden_snapshot(&runtime_stale_key, "simulated build mismatch"));
    assert!(
        !golden_root.join(&runtime_stale_key).exists(),
        "invalidated golden snapshot must be removed from disk"
    );
    assert!(!hosted.invalidate_golden_snapshot(&runtime_stale_key, "already removed"));
    assert!(adopted_r_dir.join("sentinel.txt").is_file());

    // Clean up spawned holder processes.
    let _ = holder.teardown_vm(adopted_vm_id, Some(0));
    let _ = holder.teardown_vm(fresh_standby_id, Some(0));
}

#[test]
fn workspace_image_cache_gc_fails_closed_when_live_workload_omits_build_id() {
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    let disk_id = image_disk_id("amd64", MANIFEST_SHA).expect("derive image_disk_id");

    let src_v1 = tmp.path().join("src-v1");
    let src_v2 = tmp.path().join("src-v2");
    write_published_workspace_disk(&src_v1, &disk_id, BUILD_V1, 0x11);
    write_published_workspace_disk(&src_v2, &disk_id, BUILD_V2, 0x22);

    let cache = WorkspaceImageCache::new(&state_root);
    let staged_v1 = cache
        .stage_published(&src_v1, &disk_id, BUILD_V1)
        .expect("stage v1");
    let staged_v2 = cache
        .stage_published(&src_v2, &disk_id, BUILD_V2)
        .expect("stage v2");

    // Simulate a legacy holder reporting a live workload VM without
    // `image_disk_build_id`: GC must fail closed and retain both staged builds.
    let legacy_inventory = AdoptInventoryResponse {
        vms: vec![AdoptedVmEntry {
            vm_id: "vm-legacy-workload".to_owned(),
            role: VmRole::Workload,
            holder_vm_token: "tok".to_owned(),
            supervisor_pid: 12345,
            supervisor_start_ticks: 1,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: None,
            ch_start_ticks: None,
            uid: Some(200_000),
            cgroup_path: None,
            direct_udp_port: None,
            has_vsock_api_fd: false,
            has_log_fds: false,
            runtime_artifact_sha256: None,
            image_disk_build_id: None,
            tearing_down: false,
        }],
    };
    let report = run_startup_workspace_image_cache_gc(Ok(legacy_inventory), &cache, BUILD_V2, 0)
        .expect("gc with unknown live workload build_id");
    assert!(report.skipped_unknown_live_build_ids);
    assert_eq!(report.removed, 0);
    assert!(staged_v1.dir.exists());
    assert!(staged_v2.dir.exists());
}

#[test]
fn workspace_image_cache_gc_fails_closed_when_claimed_standby_omits_or_corrupts_build_id() {
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    let disk_id = image_disk_id("amd64", MANIFEST_SHA).expect("derive image_disk_id");

    let src_v1 = tmp.path().join("src-v1");
    let src_v2 = tmp.path().join("src-v2");
    write_published_workspace_disk(&src_v1, &disk_id, BUILD_V1, 0x11);
    write_published_workspace_disk(&src_v2, &disk_id, BUILD_V2, 0x22);

    let cache = WorkspaceImageCache::new(&state_root);
    let staged_v1 = cache
        .stage_published(&src_v1, &disk_id, BUILD_V1)
        .expect("stage v1");
    let staged_v2 = cache
        .stage_published(&src_v2, &disk_id, BUILD_V2)
        .expect("stage v2");
    let leftover_staging = cache.cache_root().join(".staging-abandoned-standby-test");
    fs::create_dir_all(&leftover_staging).expect("create leftover staging dir");

    // Claimed warm-pool customer workloads retain `VmRole::Standby` in
    // `cw-metal-holder`. Against a legacy OnDelete holder omitting
    // `image_disk_build_id`, startup GC must fail closed and preserve both
    // staged build directories while still cleaning abandoned `.staging-*`.
    let claimed_standby_none = AdoptInventoryResponse {
        vms: vec![AdoptedVmEntry {
            vm_id: "standby-claimed-customer-vm".to_owned(),
            role: VmRole::Standby,
            holder_vm_token: "tok-standby".to_owned(),
            supervisor_pid: 23456,
            supervisor_start_ticks: 2,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: Some(23457),
            ch_start_ticks: Some(3),
            uid: Some(200_001),
            cgroup_path: None,
            direct_udp_port: None,
            has_vsock_api_fd: false,
            has_log_fds: false,
            runtime_artifact_sha256: Some(RUNTIME_SHA.to_owned()),
            image_disk_build_id: None,
            tearing_down: false,
        }],
    };
    let report =
        run_startup_workspace_image_cache_gc(Ok(claimed_standby_none), &cache, BUILD_V2, 0)
            .expect("gc with Standby-role VM omitting build_id");
    assert!(report.skipped_unknown_live_build_ids);
    assert_eq!(report.removed, 0);
    assert_eq!(report.removed_staging, 1);
    assert!(!leftover_staging.exists());
    assert!(
        staged_v1.dir.exists(),
        "claimed Standby-role VM build dir must be preserved when holder omits image_disk_build_id"
    );
    assert!(staged_v2.dir.exists());

    // An invalid (non-hex) `image_disk_build_id` on either `VmRole::Standby` or
    // `VmRole::Workload` must also fail closed rather than silently evicting.
    for role in [VmRole::Standby, VmRole::Workload] {
        let invalid_build_inventory = AdoptInventoryResponse {
            vms: vec![AdoptedVmEntry {
                vm_id: format!("vm-invalid-build-{role:?}"),
                role,
                holder_vm_token: "tok-invalid".to_owned(),
                supervisor_pid: 23458,
                supervisor_start_ticks: 4,
                launcher_pid: None,
                launcher_start_ticks: None,
                ch_pid: None,
                ch_start_ticks: None,
                uid: Some(200_002),
                cgroup_path: None,
                direct_udp_port: None,
                has_vsock_api_fd: false,
                has_log_fds: false,
                runtime_artifact_sha256: Some(RUNTIME_SHA.to_owned()),
                image_disk_build_id: Some("not-a-valid-build-id".to_owned()),
                tearing_down: false,
            }],
        };
        let invalid_report =
            run_startup_workspace_image_cache_gc(Ok(invalid_build_inventory), &cache, BUILD_V2, 0)
                .expect("gc with invalid build_id");
        assert!(invalid_report.skipped_unknown_live_build_ids);
        assert_eq!(invalid_report.removed, 0);
        assert!(staged_v1.dir.exists());
        assert!(staged_v2.dir.exists());
    }
}

#[test]
fn workspace_image_cache_verify_sealed_entry_enforces_0555_mode_and_no_symlink() {
    let tmp = TempDir::new().expect("tempdir");
    let state_root = tmp.path().join("state");
    let disk_id = image_disk_id("amd64", MANIFEST_SHA).expect("derive image_disk_id");

    let src_v2 = tmp.path().join("src-v2");
    write_published_workspace_disk(&src_v2, &disk_id, BUILD_V2, 0x22);

    let cache = WorkspaceImageCache::new(&state_root);
    let staged_v2 = cache
        .stage_published(&src_v2, &disk_id, BUILD_V2)
        .expect("stage v2");
    assert!(!staged_v2.reused_existing);

    // Strip group/other read+traverse bits (`0500` instead of `0555`):
    // in-place verification must fail, and re-staging from source must reject
    // reuse and restore exact `0555` permissions.
    fs::set_permissions(&staged_v2.dir, fs::Permissions::from_mode(0o500))
        .expect("chmod entry dir to 0500");
    assert!(
        cache
            .stage_published(&staged_v2.dir, &disk_id, BUILD_V2)
            .is_err(),
        "verify_sealed_entry must reject 0500 dir missing 0555 traverse bits"
    );
    let restaged = cache
        .stage_published(&src_v2, &disk_id, BUILD_V2)
        .expect("re-stage after 0500 dir rejection");
    assert!(
        !restaged.reused_existing,
        "0500 dir must not be reused as a valid sealed entry"
    );
    assert_eq!(
        fs::symlink_metadata(&restaged.dir)
            .expect("stat restaged dir")
            .permissions()
            .mode()
            & 0o7777,
        0o555
    );

    // A symlink at the entry path must always be refused without following it.
    let decoy_dir = tmp.path().join("decoy-v2");
    write_published_workspace_disk(&decoy_dir, &disk_id, BUILD_V2, 0x22);
    for file_name in ["image.raw", "record.json", "config.json"] {
        fs::set_permissions(decoy_dir.join(file_name), fs::Permissions::from_mode(0o444))
            .expect("chmod decoy file");
    }
    fs::set_permissions(&decoy_dir, fs::Permissions::from_mode(0o555)).expect("chmod decoy dir");

    fs::set_permissions(&restaged.dir, fs::Permissions::from_mode(0o755))
        .expect("make restaged dir writable for removal");
    fs::remove_dir_all(&restaged.dir).expect("remove restaged dir");
    std::os::unix::fs::symlink(&decoy_dir, &restaged.dir).expect("create symlink at entry_dir");

    assert!(
        cache.stage_published(&src_v2, &disk_id, BUILD_V2).is_err(),
        "stage_published must refuse symlink at workspace-image-cache entry"
    );
    assert!(
        cache
            .stage_published(&restaged.dir, &disk_id, BUILD_V2)
            .is_err(),
        "verify_sealed_entry must refuse symlink via open_dir_no_follow"
    );

    fs::set_permissions(&decoy_dir, fs::Permissions::from_mode(0o755))
        .expect("restore decoy dir perms for TempDir cleanup");
}
