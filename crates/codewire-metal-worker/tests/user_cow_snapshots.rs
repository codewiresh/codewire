#![allow(clippy::unwrap_used)]

//! Integration tests for Metal V2 user memory+disk CoW snapshot capture,
//! sub-second restore, fanout, strict tenant isolation, backward-compatible
//! disk-only fallback, and thin-LV + artifact cleanup.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use codewire_metal_worker::cgroup::InMemoryCgroupManager;
use codewire_metal_worker::ch_api::MigrationTransportUrl;
use codewire_metal_worker::dm_thin::{
    DmThinConfig, DmThinPool, LvmBinary, LvmCommandExecutor, LvmCommandOutput, snapshot_lv_name,
    vm_lv_name,
};
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::types::{
    CaptureClearingState, CaptureStageKind, CaptureVolumeMode, ClearCaptureRequest,
    CreateCaptureRequest, CreateVmRequest, LaunchMode, VmResources,
};
use codewire_metal_worker::uid_pool::UidSlot;
use codewire_metal_worker::vmm::{MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec};
use tempfile::TempDir;

const POD_VM_ID: &str = "5ead0001-0000-4000-8000-000000000001";

#[derive(Default)]
struct FakeLvmExecutor {
    calls: Mutex<Vec<(LvmBinary, Vec<String>)>>,
    lvs: Mutex<HashSet<String>>,
    readonly_lvs: Mutex<HashSet<String>>,
}

impl FakeLvmExecutor {
    fn has_lv(&self, lv: &str) -> bool {
        self.lvs.lock().unwrap().contains(lv)
    }

    fn is_readonly(&self, lv: &str) -> bool {
        self.readonly_lvs.lock().unwrap().contains(lv)
    }

    fn calls(&self) -> Vec<(LvmBinary, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }
}

impl LvmCommandExecutor for FakeLvmExecutor {
    fn run(&self, binary: LvmBinary, args: &[String]) -> Result<LvmCommandOutput, WorkerError> {
        self.calls.lock().unwrap().push((binary, args.to_vec()));
        match binary {
            LvmBinary::Lvs => {
                let target = args.last().cloned().unwrap_or_default();
                let lv = target.split('/').next_back().unwrap_or("").to_owned();
                if self.lvs.lock().unwrap().contains(&lv) {
                    Ok(LvmCommandOutput {
                        status_code: 0,
                        stdout: format!("{lv}\n"),
                        stderr: String::new(),
                    })
                } else {
                    Ok(LvmCommandOutput {
                        status_code: 5,
                        stdout: String::new(),
                        stderr: format!("Failed to find logical volume \"{target}\""),
                    })
                }
            }
            LvmBinary::LvCreate => {
                if let Some(pos) = args.iter().position(|a| a == "-n" || a == "--name") {
                    let lv = args[pos + 1].clone();
                    self.lvs.lock().unwrap().insert(lv.clone());
                    if args
                        .windows(2)
                        .any(|w| w[0] == "--permission" && w[1] == "r")
                    {
                        self.readonly_lvs.lock().unwrap().insert(lv);
                    }
                }
                Ok(LvmCommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            LvmBinary::LvRemove => {
                let target = args.last().cloned().unwrap_or_default();
                let lv = target.split('/').next_back().unwrap_or("").to_owned();
                let removed = self.lvs.lock().unwrap().remove(&lv);
                self.readonly_lvs.lock().unwrap().remove(&lv);
                if removed {
                    Ok(LvmCommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                } else {
                    Ok(LvmCommandOutput {
                        status_code: 5,
                        stdout: String::new(),
                        stderr: format!("Failed to find logical volume \"{target}\""),
                    })
                }
            }
            LvmBinary::LvResize | LvmBinary::DmSetup | LvmBinary::ThinDelta => {
                Ok(LvmCommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
        }
    }
}

struct CowSnapshotTestVmm {
    root: PathBuf,
    volumes: Mutex<HashMap<String, PathBuf>>,
    launched_specs: Mutex<HashMap<String, (PathBuf, Option<u64>)>>,
}

impl CowSnapshotTestVmm {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            volumes: Mutex::new(HashMap::new()),
            launched_specs: Mutex::new(HashMap::new()),
        }
    }
}

#[async_trait]
impl VmmBackend for CowSnapshotTestVmm {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        self.launched_specs.lock().unwrap().insert(
            spec.vm_id.clone(),
            (spec.disk_path.clone(), spec.restore_generation),
        );
        self.volumes
            .lock()
            .unwrap()
            .entry(spec.vm_id.clone())
            .or_insert_with(|| {
                let dir = self.root.join("hosted-vms").join(&spec.vm_id);
                fs::create_dir_all(&dir).unwrap();
                dir
            });
        Ok(VmmHandle {
            pid: 5151,
            api_socket: spec.vm_state_dir.join("ch.sock"),
        })
    }

    async fn pause(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn resume(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn snapshot(&self, _: &str, _: &VmmHandle, _: &Path) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn receive_migration(
        &self,
        _: &str,
        _: &VmmHandle,
        _: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn send_migration(
        &self,
        _: &str,
        _: &VmmHandle,
        _: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        Ok(MigrationTransferStats {
            bytes_transferred: 0,
            transfer_duration_ms: 0,
            sparse_pagemap_enabled: true,
        })
    }

    async fn stop(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    async fn destroy(&self, _: &str, _: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }

    fn vm_volume_root(&self, vm_id: &str) -> Option<PathBuf> {
        self.volumes.lock().unwrap().get(vm_id).cloned()
    }

    fn prepare_restored_volume_root(
        &self,
        vm_id: &str,
        _uid_slot: &UidSlot,
    ) -> Result<Option<PathBuf>, WorkerError> {
        let dir = self.root.join("hosted-vms").join(vm_id);
        fs::create_dir_all(&dir).map_err(WorkerError::Io)?;
        self.volumes
            .lock()
            .unwrap()
            .insert(vm_id.to_owned(), dir.clone());
        Ok(Some(dir))
    }

    fn cleanup_restored_volume_root(&self, vm_id: &str) {
        if let Some(dir) = self.volumes.lock().unwrap().remove(vm_id) {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

fn build_dm_thin_manager(
    dir: &TempDir,
) -> (
    MetalVmManager,
    Arc<CowSnapshotTestVmm>,
    Arc<FakeLvmExecutor>,
) {
    let vmm = Arc::new(CowSnapshotTestVmm::new(dir.path().to_path_buf()));
    let exec = Arc::new(FakeLvmExecutor::default());
    let pool = DmThinPool::with_executor(
        DmThinConfig::parse_pool_spec("cw-vg/thinpool")
            .unwrap()
            .with_dev_root(dir.path().join("dev"))
            .unwrap(),
        Arc::clone(&exec) as Arc<dyn LvmCommandExecutor>,
    )
    .without_host_device_permissions();
    let cfg = WorkerConfig {
        node_name: "metal-cow-test".into(),
        state_root: dir.path().join("state"),
        kernel_path: PathBuf::from("/var/lib/cw/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 32,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: 200_000,
    };
    let mgr = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::clone(&vmm) as Arc<dyn VmmBackend>,
    )
    .unwrap()
    .with_dm_thin_pool(Arc::new(pool));
    (mgr, vmm, exec)
}

fn sample_req(vm_id: &str, org_id: &str, launch_mode: LaunchMode) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.into(),
        environment_id: format!("env-{vm_id}"),
        organization_id: org_id.into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode,
        daemon_token: format!("tok-daemon-{vm_id}"),
        egress_token: format!("tok-egress-{vm_id}"),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        virtual_ip: Some(Ipv4Addr::new(100, 96, 1, 10)),
        tenant_vni: Some(77),
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

fn seed_live_checkpoint_in_engine_root(engine_root: &Path, generation: u64) {
    let rec_dir = engine_root.join("snapshot-checkpoint");
    fs::create_dir_all(&rec_dir).unwrap();
    fs::write(rec_dir.join("generation"), format!("{generation}\n")).unwrap();
    fs::write(
        rec_dir.join("record.json"),
        serde_json::json!({ "restore_generation": generation }).to_string(),
    )
    .unwrap();

    let ckpt_dir = engine_root
        .join("vms")
        .join(POD_VM_ID)
        .join("checkpoints")
        .join("snapshot");
    fs::create_dir_all(&ckpt_dir).unwrap();
    fs::write(ckpt_dir.join("config.json"), b"{\"cpus\":2}").unwrap();
    fs::write(ckpt_dir.join("state.json"), b"{\"paused\":true}").unwrap();
    fs::write(ckpt_dir.join("memory-ranges"), vec![0xab_u8; 64 * 1024]).unwrap();
}

#[tokio::test]
async fn dm_thin_user_cow_snapshot_capture_fanout_isolation_and_cleanup() {
    let dir = TempDir::new().unwrap();
    let (mgr, vmm, exec) = build_dm_thin_manager(&dir);

    // 1. Boot source VM on dm-thin and stage a host-verified live checkpoint.
    mgr.create_vm(sample_req("sandbox-src", "org-alpha", LaunchMode::ColdBoot))
        .await
        .unwrap();
    assert!(exec.has_lv(&vm_lv_name("sandbox-src").unwrap()));
    let src_root = vmm.vm_volume_root("sandbox-src").unwrap();
    seed_live_checkpoint_in_engine_root(&src_root, 11);

    // 2. Capture direct-kept memory+disk CoW snapshot.
    let kept = mgr
        .create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-src".into(),
            capture_name: "cw-snap-cow1".into(),
            organization_id: "org-alpha".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVmLiveCheckpoint,
        })
        .await
        .unwrap();
    assert!(kept.dm_thin_snapshot);
    assert_eq!(kept.stage, CaptureStageKind::Kept);
    let snap_lv = snapshot_lv_name("cw-snap-cow1").unwrap();
    assert!(exec.has_lv(&snap_lv));
    assert!(
        exec.is_readonly(&snap_lv),
        "kept dm-thin snapshot LV must be read-only"
    );

    // 3. Cross-tenant restore MUST fail closed before cloning any thin LV.
    let calls_before_cross = exec.calls().len();
    let err = mgr
        .create_vm(sample_req(
            "sandbox-evil",
            "org-beta",
            LaunchMode::CaptureRestore {
                capture_name: "cw-snap-cow1".into(),
                restore_generation: Some(11),
            },
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, WorkerError::EpochFencingViolation(_)));
    assert_eq!(
        exec.calls().len(),
        calls_before_cross,
        "cross-tenant restore must fail before invoking any LVM commands"
    );
    assert!(!exec.has_lv(&vm_lv_name("sandbox-evil").unwrap()));

    // 4. Fanout: restore 3 VMs from the same kept CoW snapshot in sub-second time.
    let fanout_started = Instant::now();
    for idx in 1..=3 {
        let vm_id = format!("sandbox-fanout-{idx}");
        mgr.create_vm(sample_req(
            &vm_id,
            "org-alpha",
            LaunchMode::CaptureRestore {
                capture_name: "cw-snap-cow1".into(),
                restore_generation: Some(11),
            },
        ))
        .await
        .unwrap();

        let vm_lv = vm_lv_name(&vm_id).unwrap();
        assert!(exec.has_lv(&vm_lv), "{vm_id} must receive a cloned thin LV");
        assert!(!exec.is_readonly(&vm_lv), "cloned VM LV must be writable");

        let (disk_path, restore_gen) = vmm
            .launched_specs
            .lock()
            .unwrap()
            .get(&vm_id)
            .cloned()
            .unwrap();
        assert!(disk_path.ends_with(&vm_lv));
        assert_eq!(restore_gen, Some(11));

        let restored_root = vmm.vm_volume_root(&vm_id).unwrap();
        assert_eq!(
            fs::read_to_string(restored_root.join("snapshot-checkpoint/generation")).unwrap(),
            "11\n"
        );
        let mem_path = restored_root
            .join("vms")
            .join(POD_VM_ID)
            .join("checkpoints/snapshot/memory-ranges");
        assert_eq!(fs::metadata(&mem_path).unwrap().len(), 64 * 1024);
        assert_eq!(
            fs::metadata(&mem_path).unwrap().permissions().mode() & 0o777,
            0o444
        );
    }
    let fanout_elapsed = fanout_started.elapsed();
    eprintln!(
        "metal-worker 3-way CoW fanout completed in {:.3}s",
        fanout_elapsed.as_secs_f64()
    );
    // Wall-clock fanout latency is sensitive to CPU contention on shared CI
    // runners in unoptimized debug builds; enforce the <1s ceiling only in
    // release builds while keeping all CoW staging, isolation, and cleanup
    // assertions unconditional.
    #[cfg(not(debug_assertions))]
    assert!(
        fanout_elapsed < Duration::from_secs(1),
        "3-way CoW fanout staging + launch should complete well under 1s (took {:.3}s)",
        fanout_elapsed.as_secs_f64()
    );

    // 5. Full delete cleans up both the capture directory and the thin snapshot LV.
    mgr.delete_capture("cw-snap-cow1", false).await.unwrap();
    assert!(mgr.get_capture("cw-snap-cow1").is_err());
    assert!(!exec.has_lv(&snap_lv));
}

#[tokio::test]
async fn dm_thin_clearing_pipeline_clones_and_cleans_up_raw_clear_and_kept_lvs() {
    let dir = TempDir::new().unwrap();
    let (mgr, _vmm, exec) = build_dm_thin_manager(&dir);
    let mgr = mgr.with_capture_clearer(Arc::new(|_dir, _mode| {
        Ok(Some("cleared logins=0 trees=0 ms=1".into()))
    }));

    mgr.create_vm(sample_req("sandbox-clr", "org-alpha", LaunchMode::ColdBoot))
        .await
        .unwrap();
    let raw = mgr
        .create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-clr".into(),
            capture_name: "cw-snap-clr1-raw".into(),
            organization_id: "org-alpha".into(),
            stage: CaptureStageKind::Raw,
            volume_mode: CaptureVolumeMode::StandardVm,
        })
        .await
        .unwrap();
    assert!(raw.dm_thin_snapshot);
    assert!(exec.has_lv(&snapshot_lv_name("cw-snap-clr1-raw").unwrap()));

    mgr.start_capture_clearing(
        "cw-snap-clr1",
        ClearCaptureRequest {
            volume_mode: CaptureVolumeMode::StandardVm,
        },
    )
    .unwrap();
    assert!(exec.has_lv(&snapshot_lv_name("cw-snap-clr1-clear").unwrap()));

    let mut succeeded = false;
    for _ in 0..50 {
        let rec = mgr.get_capture("cw-snap-clr1-clear").unwrap();
        if matches!(rec.clearing_state, CaptureClearingState::Succeeded { .. }) {
            succeeded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(succeeded);

    let kept = mgr.promote_capture("cw-snap-clr1").unwrap();
    assert!(kept.dm_thin_snapshot);
    let kept_lv = snapshot_lv_name("cw-snap-clr1").unwrap();
    assert!(exec.has_lv(&kept_lv));
    assert!(exec.is_readonly(&kept_lv));

    // Retaining kept removes raw and clear thin LVs while preserving kept.
    mgr.delete_capture("cw-snap-clr1", true).await.unwrap();
    assert!(!exec.has_lv(&snapshot_lv_name("cw-snap-clr1-raw").unwrap()));
    assert!(!exec.has_lv(&snapshot_lv_name("cw-snap-clr1-clear").unwrap()));
    assert!(exec.has_lv(&kept_lv));

    // Full delete removes kept thin LV too.
    mgr.delete_capture("cw-snap-clr1", false).await.unwrap();
    assert!(!exec.has_lv(&kept_lv));
}

#[tokio::test]
async fn legacy_disk_only_file_backed_snapshot_restores_cleanly_on_dm_thin_worker() {
    let dir = TempDir::new().unwrap();
    let (mgr, vmm, exec) = build_dm_thin_manager(&dir);

    // Write a legacy capture directory whose `capture-meta.json` predates
    // `dm_thin_snapshot` and contains only `state.raw` (no memory checkpoint).
    let legacy_dir = dir.path().join("snapshots").join("cw-snap-legacy1");
    let state_rel = PathBuf::from("runtime/vms")
        .join(POD_VM_ID)
        .join("disks/state.raw");
    fs::create_dir_all(legacy_dir.join(state_rel.parent().unwrap())).unwrap();
    fs::write(legacy_dir.join(&state_rel), b"legacy-disk-only-bytes").unwrap();
    fs::write(
        legacy_dir.join("capture-meta.json"),
        serde_json::json!({
            "capture_name": "cw-snap-legacy1",
            "source_vm_id": "sandbox-old",
            "organization_id": "org-alpha",
            "node_name": "metal-cow-test",
            "stage": "kept",
            "volume_mode": "standard-vm",
            "size_bytes": 22,
            "clearing_state": { "state": "not_started" },
            "already_exists": false
        })
        .to_string(),
    )
    .unwrap();

    let meta = mgr.get_capture("cw-snap-legacy1").unwrap();
    assert!(!meta.dm_thin_snapshot);

    mgr.create_vm(sample_req(
        "sandbox-from-legacy",
        "org-alpha",
        LaunchMode::CaptureRestore {
            capture_name: "cw-snap-legacy1".into(),
            restore_generation: None,
        },
    ))
    .await
    .unwrap();

    assert!(
        !exec.has_lv(&vm_lv_name("sandbox-from-legacy").unwrap()),
        "legacy file-backed capture must not clone a nonexistent dm-thin LV"
    );
    let restored_root = vmm.vm_volume_root("sandbox-from-legacy").unwrap();
    let staged_disk = restored_root
        .join("vms")
        .join(POD_VM_ID)
        .join("disks/state.raw");
    assert_eq!(fs::read(&staged_disk).unwrap(), b"legacy-disk-only-bytes");
    let (_, restore_gen) = vmm
        .launched_specs
        .lock()
        .unwrap()
        .get("sandbox-from-legacy")
        .cloned()
        .unwrap();
    assert_eq!(restore_gen, None);
}

#[tokio::test]
async fn sync_live_restore_http_query_returns_running_immediately_and_lazy_uffd_manifest_works() {
    use codewire_metal_worker::server::{ServerState, build_router};
    use codewire_metal_worker::types::VmPhase;

    let dir = TempDir::new().unwrap();
    let (mgr, vmm, _exec) = build_dm_thin_manager(&dir);
    let mgr = Arc::new(mgr);

    // Boot source VM and seed a live memory+disk checkpoint.
    mgr.create_vm(sample_req(
        "sandbox-sync-src",
        "org-alpha",
        LaunchMode::ColdBoot,
    ))
    .await
    .unwrap();
    let src_root = vmm.vm_volume_root("sandbox-sync-src").unwrap();
    seed_live_checkpoint_in_engine_root(&src_root, 19);

    // Direct-kept CoW capture returns without blocking on UFFD hashing, while
    // `get_snapshot_manifest` resolves lazily on demand and still enforces tenant isolation.
    let kept = mgr
        .create_capture(CreateCaptureRequest {
            source_vm_id: "sandbox-sync-src".into(),
            capture_name: "cw-snap-sync1".into(),
            organization_id: "org-alpha".into(),
            stage: CaptureStageKind::Kept,
            volume_mode: CaptureVolumeMode::StandardVmLiveCheckpoint,
        })
        .await
        .unwrap();
    assert_eq!(kept.stage, CaptureStageKind::Kept);

    let manifest = mgr
        .get_snapshot_manifest("org-alpha", "cw-snap-sync1")
        .expect("lazy on-demand UFFD manifest must succeed even if background indexing raced");
    assert_eq!(manifest.snapshot_id, "cw-snap-sync1");
    assert_eq!(manifest.total_memory_bytes, 64 * 1024);
    assert!(matches!(
        mgr.get_snapshot_manifest("org-beta", "cw-snap-sync1"),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // Serve the real HTTP router to verify `?sync_live_restore=true` vs default async mode.
    let app = build_router(ServerState {
        manager: Arc::clone(&mgr),
        auth_token: Arc::new("test-sync-token".to_owned()),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = reqwest::Client::new();
    let sync_resp = client
        .post(format!("http://{addr}/v1/vms?sync_live_restore=true"))
        .bearer_auth("test-sync-token")
        .json(&sample_req(
            "sandbox-sync-restore",
            "org-alpha",
            LaunchMode::CaptureRestore {
                capture_name: "cw-snap-sync1".into(),
                restore_generation: Some(19),
            },
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(sync_resp.status(), reqwest::StatusCode::CREATED);
    let sync_rec: codewire_metal_worker::types::VmRecord = sync_resp.json().await.unwrap();
    assert_eq!(
        sync_rec.phase,
        VmPhase::Running,
        "sync_live_restore=true must return Running synchronously without poll lag"
    );

    let async_resp = client
        .post(format!("http://{addr}/v1/vms"))
        .bearer_auth("test-sync-token")
        .json(&sample_req(
            "sandbox-async-restore",
            "org-alpha",
            LaunchMode::CaptureRestore {
                capture_name: "cw-snap-sync1".into(),
                restore_generation: Some(19),
            },
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(async_resp.status(), reqwest::StatusCode::CREATED);
    let async_rec: codewire_metal_worker::types::VmRecord = async_resp.json().await.unwrap();
    assert_eq!(
        async_rec.phase,
        VmPhase::Creating,
        "default live CaptureRestore without sync_live_restore must stay Creating for Temporal compatibility"
    );

    server.abort();
}
