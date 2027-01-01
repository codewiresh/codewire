use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::Cursor;
use std::os::unix::fs::FileExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::routing::{post, put};
use tempfile::tempdir;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use super::*;
use crate::cgroup::InMemoryCgroupManager;
use crate::disk_snapshot_cwds02::{Cwds02ParentHydrateSource, DISK_SNAPSHOT_MAGIC_V2};
use crate::disk_snapshot_r2::hydrate_sparse_disk_from_reader_with_parent;
use crate::manager::{MetalVmManager, WorkerConfig};
use crate::netns::InMemoryNetnsManager;
use crate::nvme_evictor::{FsSpaceProbe, FsSpaceStats, NvmeEvictorConfig, NvmePressureEvictor};
use crate::types::{CreateVmRequest, LaunchMode, VmResources};
use crate::vmm::{
    InProcessVmmBackend, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchSpec,
};

struct DiskBackedMockVmm {
    inner: InProcessVmmBackend,
    disks: Mutex<HashMap<String, PathBuf>>,
}

impl DiskBackedMockVmm {
    fn new() -> Self {
        Self {
            inner: InProcessVmmBackend::new(),
            disks: Mutex::new(HashMap::new()),
        }
    }

    fn register_disk(&self, vm_id: &str, path: PathBuf) {
        self.disks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(vm_id.to_owned(), path);
    }
}

#[async_trait]
impl VmmBackend for DiskBackedMockVmm {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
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
        receiver_url: &crate::ch_api::MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        self.inner
            .receive_migration(vm_id, handle, receiver_url)
            .await
    }

    async fn send_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_url: &crate::ch_api::MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        self.inner
            .send_migration(vm_id, handle, destination_url)
            .await
    }

    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.destroy(vm_id, handle).await
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        self.inner.verify_pagemap()
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        self.inner.requires_existing_artifact_paths()
    }

    fn uses_stream_transport(&self) -> bool {
        self.inner.uses_stream_transport()
    }

    fn writable_disk_path(&self, vm_id: &str) -> Option<PathBuf> {
        self.disks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(vm_id)
            .cloned()
    }
}

struct RecordingBackupHook {
    events: Mutex<Vec<IncrementalR2BackupHookEvent>>,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    delay: Duration,
    fail_all: bool,
    seq: AtomicUsize,
}

impl RecordingBackupHook {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            delay: Duration::ZERO,
            fail_all: false,
            seq: AtomicUsize::new(1),
        }
    }

    fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    fn failing() -> Self {
        Self {
            fail_all: true,
            ..Self::new()
        }
    }

    fn recorded_events(&self) -> Vec<IncrementalR2BackupHookEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn peak_concurrency(&self) -> usize {
        self.max_in_flight.load(Ordering::Acquire)
    }
}

#[async_trait]
impl PeriodicR2BackupHook for RecordingBackupHook {
    async fn on_backup_requested(
        &self,
        event: IncrementalR2BackupHookEvent,
    ) -> Result<IncrementalR2BackupHookOutcome, WorkerError> {
        let cur = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
        self.max_in_flight.fetch_max(cur, Ordering::AcqRel);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event.clone());
        self.in_flight.fetch_sub(1, Ordering::AcqRel);

        if self.fail_all {
            return Err(WorkerError::Vmm("simulated R2 outage".into()));
        }
        let n = self.seq.fetch_add(1, Ordering::AcqRel);
        let skipped = if event.parent_capture_name.is_some() {
            4 * 1024 * 1024
        } else {
            0
        };
        Ok(IncrementalR2BackupHookOutcome::Completed {
            capture_name: format!("cw-r2bak-{}-{n}", event.vm_id),
            ciphertext_bytes: 8_192,
            delta_bytes_skipped: skipped,
        })
    }
}

fn test_manager_with_vmm(
    dir: &tempfile::TempDir,
    vmm: Arc<dyn VmmBackend>,
    backup_cfg: PeriodicR2BackupConfig,
    hook: Arc<dyn PeriodicR2BackupHook>,
) -> MetalVmManager {
    let config = WorkerConfig {
        node_name: "metal-r2-backup-test".into(),
        state_root: dir.path().join("state"),
        kernel_path: dir.path().join("vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 32,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: 50_000,
    };
    MetalVmManager::new(
        config,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .expect("create manager")
    .with_periodic_r2_backup(backup_cfg, hook)
}

fn create_vm_request(vm_id: &str, env_id: &str) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.into(),
        environment_id: env_id.into(),
        organization_id: "org-r2-test".into(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 16,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "daemon-tok-test".into(),
        egress_token: "egress-tok-test".into(),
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
    }
}

#[test]
fn config_clamps_periodic_interval_to_15_to_30_minutes_and_defaults_enabled_when_r2_configured() {
    let default_cfg = PeriodicR2BackupConfig::from_raw(None, None, None, None, None, None);
    assert!(!default_cfg.enabled);
    assert_eq!(default_cfg.interval, Duration::from_secs(1_200));
    assert!(default_cfg.backup_on_stop);
    assert!(default_cfg.backup_on_hibernate);

    let r2_default = PeriodicR2BackupConfig::from_raw_with_default_enabled(
        None, None, None, None, None, None, true,
    );
    assert!(r2_default.enabled);
    assert_eq!(r2_default.interval, Duration::from_secs(1_200));
    assert_eq!(r2_default.poll_interval(), Duration::from_secs(300));

    let r2_explicit_off = PeriodicR2BackupConfig::from_raw_with_default_enabled(
        Some("false"),
        None,
        None,
        None,
        None,
        None,
        true,
    );
    assert!(!r2_explicit_off.enabled);

    let too_short =
        PeriodicR2BackupConfig::from_raw(Some("true"), Some("60"), None, None, Some("99"), None);
    assert!(too_short.enabled);
    assert_eq!(too_short.interval, Duration::from_secs(900));
    assert_eq!(too_short.max_concurrent, 8);
    assert_eq!(too_short.poll_interval(), Duration::from_secs(225));

    let too_long = PeriodicR2BackupConfig::from_raw(
        Some("1"),
        Some("7200"),
        Some("false"),
        Some("0"),
        Some("0"),
        Some("8388608"),
    );
    assert!(too_long.enabled);
    assert_eq!(too_long.interval, Duration::from_secs(1_800));
    assert!(!too_long.backup_on_stop);
    assert!(!too_long.backup_on_hibernate);
    assert_eq!(too_long.max_concurrent, 1);
    assert_eq!(too_long.min_dirty_bytes, 8 * 1024 * 1024);
}

#[test]
fn target_config_validates_url_and_dek_and_redacts_secrets_in_debug() {
    let dek = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let none = PeriodicR2BackupTargetConfig::from_env_lookup(None, |_| None).expect("unset");
    assert!(none.is_none());

    let missing_dek = PeriodicR2BackupTargetConfig::from_env_lookup(None, |k| match k {
        CW_METAL_R2_BACKUP_URL_ENV => Some("https://r2-gw.internal:8443".into()),
        _ => None,
    });
    assert!(missing_dek.is_err());

    let cfg = PeriodicR2BackupTargetConfig::from_env_lookup(
        Some(Arc::new("super-secret-r2-token".into())),
        |k| match k {
            CW_METAL_R2_BACKUP_URL_ENV => Some("https://r2-gw.internal:8443/".into()),
            CW_METAL_R2_BACKUP_DEK_HEX_ENV => Some(dek.into()),
            CW_METAL_R2_BACKUP_PREFIX_ENV => Some("/custom-prefix/".into()),
            _ => None,
        },
    )
    .expect("valid target")
    .expect("configured");
    assert_eq!(cfg.gateway_url, "https://r2-gw.internal:8443");
    assert_eq!(cfg.key_prefix, "custom-prefix");

    let rendered = format!("{cfg:?}");
    assert!(!rendered.contains(dek));
    assert!(!rendered.contains("super-secret-r2-token"));
    assert!(rendered.contains("[REDACTED]"));
}

#[test]
fn eligibility_enforces_persistent_named_confidential_cooldown_and_triggers() {
    let now = Instant::now();
    let cfg = PeriodicR2BackupConfig {
        enabled: true,
        ..PeriodicR2BackupConfig::default()
    };
    let mut target = SandboxBackupTarget {
        vm_id: "vm-named-1".into(),
        organization_id: "org-1".into(),
        persistent_or_named: true,
        confidential: false,
        phase: VmPhase::Running,
        last_backup_at: None,
        last_parent_capture_name: None,
    };

    assert_eq!(
        evaluate_backup_eligibility(&cfg, &target, BackupTrigger::Periodic, now),
        BackupEligibility::Eligible
    );
    assert_eq!(
        evaluate_backup_eligibility(&cfg, &target, BackupTrigger::OnStop, now),
        BackupEligibility::Eligible
    );
    assert_eq!(
        evaluate_backup_eligibility(&cfg, &target, BackupTrigger::OnHibernate, now),
        BackupEligibility::Eligible
    );

    target.last_backup_at = Some(now);
    assert_eq!(
        evaluate_backup_eligibility(
            &cfg,
            &target,
            BackupTrigger::Periodic,
            now + Duration::from_secs(300)
        ),
        BackupEligibility::CooldownActive
    );
    assert_eq!(
        evaluate_backup_eligibility(
            &cfg,
            &target,
            BackupTrigger::OnStop,
            now + Duration::from_secs(300)
        ),
        BackupEligibility::Eligible
    );

    target.persistent_or_named = false;
    assert_eq!(
        evaluate_backup_eligibility(&cfg, &target, BackupTrigger::OnStop, now),
        BackupEligibility::EphemeralSandbox
    );

    target.persistent_or_named = true;
    target.confidential = true;
    assert_eq!(
        evaluate_backup_eligibility(&cfg, &target, BackupTrigger::OnHibernate, now),
        BackupEligibility::ConfidentialExcluded
    );
}

#[tokio::test]
async fn manager_wires_periodic_stop_hibernate_skips_ephemeral_and_exposes_metrics() {
    let dir = tempdir().expect("tempdir");
    let vmm = Arc::new(DiskBackedMockVmm::new());
    let hook = Arc::new(RecordingBackupHook::new());
    let cfg = PeriodicR2BackupConfig {
        enabled: true,
        ..PeriodicR2BackupConfig::default()
    };
    let manager = test_manager_with_vmm(&dir, vmm, cfg, Arc::clone(&hook) as _);

    manager
        .create_vm(create_vm_request("sandbox-named-1", "env-named-1"))
        .await
        .expect("create persistent VM");
    manager
        .create_vm(create_vm_request("ephemeral-scratch-1", "ephemeral-env-1"))
        .await
        .expect("create ephemeral VM");
    manager
        .create_vm(create_vm_request("warm-standby-1", "env-standby-1"))
        .await
        .expect("create standby VM");

    // 1. Periodic tick backs up only the persistent/named VM, skipping ephemeral & standby.
    let report = manager.run_periodic_r2_backup_once().await;
    assert_eq!(report.candidates_considered, 1);
    assert_eq!(report.completed_vms, 1);
    assert_eq!(report.failed_vms, 0);
    assert!(!report.skipped_disk_pressure);

    // 2. Second immediate periodic tick skips due to 20m cooldown.
    let report2 = manager.run_periodic_r2_backup_once().await;
    assert_eq!(report2.candidates_considered, 0);

    // 3. Hibernate/suspend fires OnHibernate chained onto the periodic parent.
    manager
        .suspend_vm("sandbox-named-1")
        .await
        .expect("suspend persistent VM");

    // 4. Stop fires OnStop chained onto the hibernate parent, and skips ephemeral stop.
    manager
        .stop_vm("sandbox-named-1")
        .await
        .expect("stop persistent VM");
    manager
        .stop_vm("ephemeral-scratch-1")
        .await
        .expect("stop ephemeral VM");

    let events = hook.recorded_events();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].vm_id, "sandbox-named-1");
    assert_eq!(events[0].trigger, BackupTrigger::Periodic);
    assert_eq!(events[0].parent_capture_name, None);

    assert_eq!(events[1].vm_id, "sandbox-named-1");
    assert_eq!(events[1].trigger, BackupTrigger::OnHibernate);
    assert!(events[1].parent_capture_name.is_some());

    assert_eq!(events[2].vm_id, "sandbox-named-1");
    assert_eq!(events[2].trigger, BackupTrigger::OnStop);
    assert!(events[2].parent_capture_name.is_some());
    assert_ne!(events[1].parent_capture_name, events[2].parent_capture_name);

    // 5. Prometheus /metrics endpoint renders runs, bytes, skipped bytes, and duration histogram.
    let rendered = manager.render_metrics().expect("render metrics");
    assert!(rendered.contains(PERIODIC_R2_BACKUP_RUNS_TOTAL_METRIC));
    assert!(rendered.contains(PERIODIC_R2_BACKUP_DELTA_BYTES_TOTAL_METRIC));
    assert!(rendered.contains(PERIODIC_R2_BACKUP_SKIPPED_BYTES_TOTAL_METRIC));
    assert!(rendered.contains(PERIODIC_R2_BACKUP_DURATION_SECONDS_METRIC));
    assert_eq!(manager.periodic_r2_backup_metrics().runs_ok(), 3);

    // 6. Destroy cleans up tracker state.
    manager
        .destroy_vm("sandbox-named-1")
        .await
        .expect("destroy VM");
    assert!(
        manager
            .periodic_r2_backup_tracker()
            .last_backup_for_vm("sandbox-named-1")
            .is_none()
    );
}

#[tokio::test]
async fn manager_enforces_concurrency_limit_and_skips_under_disk_pressure_and_isolates_errors() {
    let dir = tempdir().expect("tempdir");
    let vmm = Arc::new(DiskBackedMockVmm::new());
    let hook = Arc::new(RecordingBackupHook::new().with_delay(Duration::from_millis(30)));
    let cfg = PeriodicR2BackupConfig {
        enabled: true,
        max_concurrent: 1,
        ..PeriodicR2BackupConfig::default()
    };
    let manager = test_manager_with_vmm(&dir, Arc::clone(&vmm) as _, cfg, Arc::clone(&hook) as _);

    for i in 1..=3 {
        manager
            .create_vm(create_vm_request(
                &format!("sandbox-conc-{i}"),
                &format!("env-conc-{i}"),
            ))
            .await
            .expect("create VM");
    }

    let report = manager.run_periodic_r2_backup_once().await;
    assert_eq!(report.completed_vms, 3);
    assert_eq!(
        hook.peak_concurrency(),
        1,
        "backup concurrency must never exceed max_concurrent=1"
    );

    // Under NVMe disk pressure, periodic pass skips without invoking the hook.
    struct ToggleableProbe(Arc<AtomicBool>);
    impl FsSpaceProbe for ToggleableProbe {
        fn probe(&self, _path: &Path) -> Result<FsSpaceStats, WorkerError> {
            let pressured = self.0.load(Ordering::Acquire);
            let total = 100 * 1024 * 1024 * 1024u64;
            let avail = if pressured {
                5 * 1024 * 1024 * 1024u64
            } else {
                80 * 1024 * 1024 * 1024u64
            };
            Ok(FsSpaceStats {
                total_bytes: total,
                available_bytes: avail,
            })
        }

        fn dev_id(&self, _path: &Path) -> Option<u64> {
            Some(1)
        }
    }
    let pressure_flag = Arc::new(AtomicBool::new(false));
    let pressured_evictor = Arc::new(NvmePressureEvictor::with_probe(
        NvmeEvictorConfig::default(),
        vec![dir.path().to_path_buf()],
        Arc::new(ToggleableProbe(Arc::clone(&pressure_flag))),
        manager.nvme_evictor_metrics(),
    ));
    let pressured_hook = Arc::new(RecordingBackupHook::new());
    let pressured_mgr = test_manager_with_vmm(
        &dir,
        Arc::clone(&vmm) as _,
        PeriodicR2BackupConfig {
            enabled: true,
            ..PeriodicR2BackupConfig::default()
        },
        Arc::clone(&pressured_hook) as _,
    )
    .with_nvme_evictor(pressured_evictor);
    pressured_mgr
        .create_vm(create_vm_request("sandbox-pressured-1", "env-pressured-1"))
        .await
        .expect("create VM");
    pressure_flag.store(true, Ordering::Release);
    let pressured_report = pressured_mgr.run_periodic_r2_backup_once().await;
    assert!(pressured_report.skipped_disk_pressure);
    assert!(pressured_hook.recorded_events().is_empty());
    assert_eq!(pressured_mgr.periodic_r2_backup_metrics().runs_skipped(), 1);

    // A failing backup hook must never fail stop_vm or suspend_vm.
    let failing_hook = Arc::new(RecordingBackupHook::failing());
    let failing_mgr = test_manager_with_vmm(
        &dir,
        vmm,
        PeriodicR2BackupConfig {
            enabled: true,
            ..PeriodicR2BackupConfig::default()
        },
        failing_hook,
    );
    failing_mgr
        .create_vm(create_vm_request("sandbox-fail-1", "env-fail-1"))
        .await
        .expect("create VM");
    failing_mgr
        .suspend_vm("sandbox-fail-1")
        .await
        .expect("suspend_vm must succeed despite R2 outage");
    failing_mgr
        .stop_vm("sandbox-fail-1")
        .await
        .expect("stop_vm must succeed despite R2 outage");
    assert_eq!(failing_mgr.periodic_r2_backup_metrics().runs_error(), 2);
}

#[derive(Clone)]
struct MockUploadedObject {
    path: String,
    auth: Option<String>,
    trigger: Option<String>,
    parent_capture: Option<String>,
    body: Vec<u8>,
}

#[derive(Default)]
struct MockR2GatewayState {
    uploads: Mutex<Vec<MockUploadedObject>>,
}

async fn mock_r2_put(
    State(state): State<Arc<MockR2GatewayState>>,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let auth = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let trigger = headers
        .get("x-cw-backup-trigger")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let parent_capture = headers
        .get("x-cw-parent-capture")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    state
        .uploads
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(MockUploadedObject {
            path: uri.path().to_owned(),
            auth,
            trigger,
            parent_capture,
            body: body.to_vec(),
        });
    StatusCode::OK
}

#[tokio::test]
async fn cwds02_r2_backup_hook_uploads_full_then_incremental_delta_and_hydrates_cleanly() {
    let dir = tempdir().expect("tempdir");
    let gw_state = Arc::new(MockR2GatewayState::default());
    let app = Router::new()
        .route("/{*path}", put(mock_r2_put))
        .with_state(Arc::clone(&gw_state));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dek_hex = "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff";
    let dek = decode_r2_dek_hex(dek_hex).expect("decode dek");
    let vmm = Arc::new(DiskBackedMockVmm::new());
    let disk_path = dir.path().join("sandbox-cwds02-1.raw");
    let disk_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&disk_path)
        .expect("create sparse disk");
    // 12 MiB sparse disk: chunk 0 and chunk 2 populated, chunk 1 sparse hole.
    disk_file.set_len(12 * 1024 * 1024).expect("set_len");
    disk_file
        .write_all_at(&[0xABu8; 64 * 1024], 0)
        .expect("write chunk 0");
    disk_file
        .write_all_at(&[0xCDu8; 64 * 1024], 8 * 1024 * 1024)
        .expect("write chunk 2");
    disk_file.sync_all().expect("sync");
    vmm.register_disk("sandbox-cwds02-1", disk_path.clone());

    let target = PeriodicR2BackupTargetConfig::new(
        format!("http://{addr}"),
        "metal-disk-backups",
        Zeroizing::new(dek_hex.to_owned()),
        Some(Arc::new("r2-test-token".into())),
    )
    .expect("target config");
    let cfg = PeriodicR2BackupConfig {
        enabled: true,
        min_dirty_bytes: 0,
        ..PeriodicR2BackupConfig::default()
    };
    let hook = Arc::new(
        Cwds02R2BackupHook::new(
            target,
            Arc::clone(&vmm) as _,
            dir.path().join("snapshots"),
            "metal-node-0".into(),
            cfg.min_dirty_bytes,
        )
        .expect("build hook"),
    );
    let manager = test_manager_with_vmm(&dir, vmm, cfg, hook);
    manager
        .create_vm(create_vm_request("sandbox-cwds02-1", "env-cwds02-1"))
        .await
        .expect("create VM");

    // 1. Periodic full CWDS02 backup.
    let report = manager.run_periodic_r2_backup_once().await;
    assert_eq!(report.completed_vms, 1);
    assert!(report.ciphertext_bytes_total > 0);

    // Mutate only chunk 2 so chunk 0 is unchanged and skipped via CWDS02 parent-delta.
    disk_file
        .write_all_at(&[0xEFu8; 64 * 1024], 8 * 1024 * 1024)
        .expect("mutate chunk 2");
    disk_file.sync_all().expect("sync");

    // 2. Stop triggers incremental CWDS02 backup chained onto backup #1.
    manager.stop_vm("sandbox-cwds02-1").await.expect("stop VM");

    let uploads = gw_state
        .uploads
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(uploads.len(), 2);
    assert_eq!(uploads[0].auth.as_deref(), Some("Bearer r2-test-token"));
    assert_eq!(uploads[0].trigger.as_deref(), Some("periodic"));
    assert!(uploads[0].parent_capture.is_none());
    assert!(uploads[0].body.starts_with(&DISK_SNAPSHOT_MAGIC_V2));
    assert!(
        uploads[0]
            .path
            .starts_with("/metal-disk-backups/org-r2-test/sandbox-cwds02-1/cw-r2bak-")
    );

    assert_eq!(uploads[1].trigger.as_deref(), Some("on_stop"));
    assert!(uploads[1].parent_capture.is_some());
    assert!(uploads[1].body.starts_with(&DISK_SNAPSHOT_MAGIC_V2));
    assert!(
        manager.periodic_r2_backup_metrics().skipped_bytes() >= 64 * 1024,
        "incremental backup must skip unchanged 64 KiB chunk 0 extent (skipped={})",
        manager.periodic_r2_backup_metrics().skipped_bytes()
    );

    // Hydrate backup #1 then hydrate incremental backup #2 against backup #1 and verify bytes!
    let cap1_name = uploads[0]
        .path
        .rsplit('/')
        .next()
        .expect("filename")
        .trim_end_matches(".cwds02");
    let cap2_name = uploads[1]
        .path
        .rsplit('/')
        .next()
        .expect("filename")
        .trim_end_matches(".cwds02");
    let hydrated_parent = dir.path().join("hydrated-parent.raw");
    hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&uploads[0].body),
        &hydrated_parent,
        "org-r2-test",
        cap1_name,
        &dek,
        None,
        None,
    )
    .expect("hydrate parent CWDS02");

    let hydrated_delta = dir.path().join("hydrated-delta.raw");
    let parent_src = Cwds02ParentHydrateSource {
        parent_disk_path: &hydrated_parent,
        digest_verify_key: Some(&dek),
    };
    hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&uploads[1].body),
        &hydrated_delta,
        "org-r2-test",
        cap2_name,
        &dek,
        Some(&parent_src),
        None,
    )
    .expect("hydrate incremental delta CWDS02");

    let hydrated_file = fs::File::open(&hydrated_delta).expect("open hydrated delta");
    let mut chunk0 = vec![0u8; 64 * 1024];
    let mut chunk2 = vec![0u8; 64 * 1024];
    hydrated_file
        .read_exact_at(&mut chunk0, 0)
        .expect("read chunk 0");
    hydrated_file
        .read_exact_at(&mut chunk2, 8 * 1024 * 1024)
        .expect("read chunk 2");
    assert!(chunk0.iter().all(|&b| b == 0xAB));
    assert!(chunk2.iter().all(|&b| b == 0xEF));

    server.abort();
}

#[tokio::test]
async fn spawn_periodic_r2_backup_loop_respects_enabled_flag_and_shutdown_signal() {
    let dir = tempdir().expect("tempdir");
    let vmm = Arc::new(DiskBackedMockVmm::new());
    let disabled_mgr = Arc::new(test_manager_with_vmm(
        &dir,
        Arc::clone(&vmm) as _,
        PeriodicR2BackupConfig::default(),
        Arc::new(NoopPeriodicR2BackupHook),
    ));
    let (_tx_disabled, rx_disabled) = tokio::sync::watch::channel(false);
    assert!(spawn_periodic_r2_backup_loop(disabled_mgr, rx_disabled).is_none());

    let enabled_mgr = Arc::new(test_manager_with_vmm(
        &dir,
        vmm,
        PeriodicR2BackupConfig {
            enabled: true,
            ..PeriodicR2BackupConfig::default()
        },
        Arc::new(RecordingBackupHook::new()),
    ));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let handle = spawn_periodic_r2_backup_loop(enabled_mgr, rx)
        .expect("enabled manager must spawn background loop");
    tx.send(true).expect("send shutdown");
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("loop must exit promptly on shutdown")
        .expect("loop task must not panic");
}

#[derive(Default)]
struct MockMultipartR2State {
    initiate_calls: Mutex<usize>,
    single_put_calls: Mutex<usize>,
    part_sizes: Mutex<Vec<usize>>,
    parts: Mutex<BTreeMap<usize, Vec<u8>>>,
    complete_calls: Mutex<usize>,
    abort_calls: Mutex<usize>,
    completed_objects: Mutex<Vec<MockUploadedObject>>,
}

async fn mock_mp_post(
    State(state): State<Arc<MockMultipartR2State>>,
    uri: Uri,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> (StatusCode, String) {
    if query.contains_key("uploads") {
        *state
            .initiate_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner) += 1;
        return (
            StatusCode::OK,
            "<InitiateMultipartUploadResult><UploadId>mp-periodic-1</UploadId></InitiateMultipartUploadResult>".to_owned(),
        );
    }
    if query.get("uploadId").map(String::as_str) == Some("mp-periodic-1") {
        let xml = String::from_utf8_lossy(&body);
        assert!(xml.contains("<CompleteMultipartUpload>"));
        let mut merged = Vec::new();
        {
            let parts = state.parts.lock().unwrap_or_else(PoisonError::into_inner);
            for bytes in parts.values() {
                merged.extend_from_slice(bytes);
            }
        }
        let auth = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let trigger = headers
            .get("x-cw-backup-trigger")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let parent_capture = headers
            .get("x-cw-parent-capture")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        state
            .completed_objects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(MockUploadedObject {
                path: uri.path().to_owned(),
                auth,
                trigger,
                parent_capture,
                body: merged,
            });
        *state
            .complete_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner) += 1;
        return (StatusCode::OK, String::new());
    }
    (StatusCode::BAD_REQUEST, String::new())
}

async fn mock_mp_put(
    State(state): State<Arc<MockMultipartR2State>>,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> (StatusCode, HeaderMap) {
    let mut headers = HeaderMap::new();
    if let (Some(part_num_str), Some(upload_id)) = (query.get("partNumber"), query.get("uploadId"))
    {
        assert_eq!(upload_id, "mp-periodic-1");
        let part_num: usize = part_num_str.parse().expect("valid partNumber");
        state
            .part_sizes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(body.len());
        state
            .parts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(part_num, body.to_vec());
        headers.insert(
            reqwest::header::ETAG,
            format!("\"etag-part-{part_num}\"").parse().unwrap(),
        );
        return (StatusCode::OK, headers);
    }
    *state
        .single_put_calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner) += 1;
    (StatusCode::OK, headers)
}

async fn mock_mp_delete(
    State(state): State<Arc<MockMultipartR2State>>,
    Query(query): Query<HashMap<String, String>>,
) -> StatusCode {
    if query.contains_key("uploadId") {
        *state
            .abort_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner) += 1;
        state
            .parts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        return StatusCode::NO_CONTENT;
    }
    StatusCode::BAD_REQUEST
}

#[tokio::test]
async fn cwds02_r2_backup_hook_streams_multipart_with_bounded_part_buffers() {
    let dir = tempdir().expect("tempdir");
    let mp_state = Arc::new(MockMultipartR2State::default());
    let app = Router::new()
        .route(
            "/{*path}",
            post(mock_mp_post).put(mock_mp_put).delete(mock_mp_delete),
        )
        .with_state(Arc::clone(&mp_state));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dek_hex = "223344556677889900aabbccddeeff11223344556677889900aabbccddeeff11";
    let dek = decode_r2_dek_hex(dek_hex).expect("decode dek");
    let vmm = Arc::new(DiskBackedMockVmm::new());
    let disk_path = dir.path().join("sandbox-mp-1.raw");
    // 512 KiB of incompressible random bytes so CWDS02 ciphertext spans >= 8
    // 64 KiB multipart parts without buffering the whole payload in RAM.
    let mut raw = vec![0u8; 512 * 1024];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
    fs::write(&disk_path, &raw).expect("write random disk");
    vmm.register_disk("sandbox-mp-1", disk_path);

    let part_limit = 64 * 1024usize;
    let target = PeriodicR2BackupTargetConfig::new(
        format!("http://{addr}"),
        "metal-disk-backups",
        Zeroizing::new(dek_hex.to_owned()),
        Some(Arc::new("mp-token".into())),
    )
    .expect("target config");
    let hook = Arc::new(
        Cwds02R2BackupHook::new(
            target,
            Arc::clone(&vmm) as _,
            dir.path().join("snapshots"),
            "metal-node-mp".into(),
            0,
        )
        .expect("build hook")
        .with_multipart_part_size_bytes(part_limit),
    );
    let outcome = hook
        .on_backup_requested(IncrementalR2BackupHookEvent {
            vm_id: "sandbox-mp-1".into(),
            organization_id: "org-r2-test".into(),
            trigger: BackupTrigger::Periodic,
            parent_capture_name: None,
        })
        .await
        .expect("streaming multipart periodic backup");

    let capture_name = match outcome {
        IncrementalR2BackupHookOutcome::Completed { capture_name, .. } => capture_name,
        other => panic!("expected Completed, got {other:?}"),
    };

    assert_eq!(*mp_state.initiate_calls.lock().unwrap(), 1);
    assert_eq!(*mp_state.complete_calls.lock().unwrap(), 1);
    assert_eq!(*mp_state.abort_calls.lock().unwrap(), 0);
    assert_eq!(*mp_state.single_put_calls.lock().unwrap(), 0);
    let part_sizes = mp_state.part_sizes.lock().unwrap().clone();
    assert!(
        part_sizes.len() >= 4,
        "expected >= 4 streamed parts, got {}",
        part_sizes.len()
    );
    assert!(
        part_sizes.iter().all(|&sz| sz <= part_limit),
        "every streamed part must stay within the bounded part size {part_limit}: {part_sizes:?}"
    );

    let completed = mp_state.completed_objects.lock().unwrap().clone();
    assert_eq!(completed.len(), 1);
    assert_eq!(completed[0].auth.as_deref(), Some("Bearer mp-token"));
    assert_eq!(completed[0].trigger.as_deref(), Some("periodic"));
    assert!(completed[0].body.starts_with(&DISK_SNAPSHOT_MAGIC_V2));

    let hydrated_path = dir.path().join("hydrated-mp.raw");
    hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&completed[0].body),
        &hydrated_path,
        "org-r2-test",
        &capture_name,
        &dek,
        None,
        None,
    )
    .expect("hydrate multipart periodic backup");
    assert_eq!(fs::read(&hydrated_path).expect("read hydrated"), raw);

    server.abort();
}

#[tokio::test]
async fn sparse_disk_min_dirty_bytes_ignores_holes_and_destroy_prunes_parent_digests() {
    let dir = tempdir().expect("tempdir");
    let gw_state = Arc::new(MockR2GatewayState::default());
    let app = Router::new()
        .route("/{*path}", put(mock_r2_put))
        .with_state(Arc::clone(&gw_state));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dek_hex = "3344556677889900aabbccddeeff11223344556677889900aabbccddeeff1122";
    let vmm = Arc::new(DiskBackedMockVmm::new());
    let disk_path = dir.path().join("sandbox-sparse-1.raw");
    let disk_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&disk_path)
        .expect("create sparse disk");
    // 32 MiB sparse disk with only 64 KiB allocated data (31.9+ MiB of sparse holes).
    disk_file.set_len(32 * 1024 * 1024).expect("set_len");
    disk_file
        .write_all_at(&[0x11u8; 64 * 1024], 0)
        .expect("write initial 64 KiB");
    disk_file.sync_all().expect("sync");
    vmm.register_disk("sandbox-sparse-1", disk_path);

    let min_dirty_bytes = 4 * 1024 * 1024u64;
    let target = PeriodicR2BackupTargetConfig::new(
        format!("http://{addr}"),
        "metal-disk-backups",
        Zeroizing::new(dek_hex.to_owned()),
        None,
    )
    .expect("target config");
    let cfg = PeriodicR2BackupConfig {
        enabled: true,
        min_dirty_bytes,
        ..PeriodicR2BackupConfig::default()
    };
    let hook = Arc::new(
        Cwds02R2BackupHook::new(
            target,
            Arc::clone(&vmm) as _,
            dir.path().join("snapshots"),
            "metal-node-sparse".into(),
            min_dirty_bytes,
        )
        .expect("build hook"),
    );
    let manager = test_manager_with_vmm(&dir, vmm, cfg, Arc::clone(&hook) as _);
    manager
        .create_vm(create_vm_request("sandbox-sparse-1", "env-sparse-1"))
        .await
        .expect("create VM");

    // 1. Initial periodic backup uploads full baseline and caches parent_digests.
    let report = manager.run_periodic_r2_backup_once().await;
    assert_eq!(report.completed_vms, 1);
    assert_eq!(gw_state.uploads.lock().unwrap().len(), 1);
    assert!(hook.has_parent_digests("sandbox-sparse-1"));
    assert_eq!(hook.cached_parent_digest_vm_count(), 1);
    let parent_capture = manager
        .periodic_r2_backup_tracker()
        .last_backup_for_vm("sandbox-sparse-1")
        .expect("tracked parent")
        .1;

    // 2. Write only 64 KiB of dirty data (well below 4 MiB min_dirty_bytes).
    // Sparse holes (~31.8 MiB) must NOT be counted as dirty bytes.
    disk_file
        .write_all_at(&[0x22u8; 64 * 1024], 16 * 1024 * 1024)
        .expect("write 64 KiB dirty");
    disk_file.sync_all().expect("sync");

    let skipped = hook
        .on_backup_requested(IncrementalR2BackupHookEvent {
            vm_id: "sandbox-sparse-1".into(),
            organization_id: "org-r2-test".into(),
            trigger: BackupTrigger::Periodic,
            parent_capture_name: Some(parent_capture.clone()),
        })
        .await
        .expect("below threshold periodic evaluation");
    assert_eq!(
        skipped,
        IncrementalR2BackupHookOutcome::Skipped {
            reason: "below_min_dirty_bytes",
        }
    );
    assert_eq!(
        gw_state.uploads.lock().unwrap().len(),
        1,
        "below-threshold periodic tick must not upload"
    );

    // 3. Write 5 MiB of dirty data (>= 4 MiB min_dirty_bytes) -> periodic backup uploads.
    let dirty_5mib = vec![0x33u8; 5 * 1024 * 1024];
    disk_file
        .write_all_at(&dirty_5mib, 16 * 1024 * 1024)
        .expect("write 5 MiB dirty");
    disk_file.sync_all().expect("sync");

    let uploaded = hook
        .on_backup_requested(IncrementalR2BackupHookEvent {
            vm_id: "sandbox-sparse-1".into(),
            organization_id: "org-r2-test".into(),
            trigger: BackupTrigger::Periodic,
            parent_capture_name: Some(parent_capture),
        })
        .await
        .expect("above threshold periodic backup");
    assert!(matches!(
        uploaded,
        IncrementalR2BackupHookOutcome::Completed { .. }
    ));
    assert_eq!(gw_state.uploads.lock().unwrap().len(), 2);

    // 4. Destroying the VM must prune parent_digests so memory does not leak.
    manager
        .destroy_vm("sandbox-sparse-1")
        .await
        .expect("destroy VM");
    assert!(
        !hook.has_parent_digests("sandbox-sparse-1"),
        "parent_digests entry must be pruned on VM destroy"
    );
    assert_eq!(hook.cached_parent_digest_vm_count(), 0);

    server.abort();
}

#[tokio::test]
async fn destroy_during_in_flight_backup_prevents_stale_state_and_cleans_staging() {
    let dir = tempdir().expect("tempdir");
    let put_entered = Arc::new(tokio::sync::Notify::new());
    let allow_put_finish = Arc::new(tokio::sync::Notify::new());
    let entered_for_srv = Arc::clone(&put_entered);
    let release_for_srv = Arc::clone(&allow_put_finish);

    let app = Router::new().route(
        "/{*path}",
        put(move |_body: Bytes| {
            let entered = Arc::clone(&entered_for_srv);
            let release = Arc::clone(&release_for_srv);
            async move {
                entered.notify_waiters();
                release.notified().await;
                StatusCode::OK
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let dek_hex = "44556677889900aabbccddeeff11223344556677889900aabbccddeeff112233";
    let vmm = Arc::new(DiskBackedMockVmm::new());
    let disk_path = dir.path().join("sandbox-destroy-race-1.raw");
    fs::write(&disk_path, vec![0x5Au8; 128 * 1024]).expect("write disk");
    vmm.register_disk("sandbox-destroy-race-1", disk_path);

    let snapshot_root = dir.path().join("snapshots");
    let target = PeriodicR2BackupTargetConfig::new(
        format!("http://{addr}"),
        "metal-disk-backups",
        Zeroizing::new(dek_hex.to_owned()),
        None,
    )
    .expect("target config");
    let cfg = PeriodicR2BackupConfig {
        enabled: true,
        min_dirty_bytes: 0,
        ..PeriodicR2BackupConfig::default()
    };
    let hook = Arc::new(
        Cwds02R2BackupHook::new(
            target,
            Arc::clone(&vmm) as _,
            snapshot_root.clone(),
            "metal-node-race".into(),
            0,
        )
        .expect("build hook"),
    );
    let manager = Arc::new(test_manager_with_vmm(
        &dir,
        Arc::clone(&vmm) as _,
        cfg.clone(),
        Arc::clone(&hook) as _,
    ));
    manager
        .create_vm(create_vm_request(
            "sandbox-destroy-race-1",
            "env-destroy-race-1",
        ))
        .await
        .expect("create VM");

    let mgr_for_backup = Arc::clone(&manager);
    let backup_task =
        tokio::spawn(async move { mgr_for_backup.run_periodic_r2_backup_once().await });

    // Wait until staging_dir is created and the HTTP PUT is in flight.
    tokio::time::timeout(Duration::from_secs(5), put_entered.notified())
        .await
        .expect("backup PUT must start");
    let vm_parent_dir = vm_backup_parent_dir(&snapshot_root, "sandbox-destroy-race-1");
    assert!(
        vm_parent_dir.exists(),
        "staging parent dir should exist while backup is in flight"
    );

    // Destroy the VM while the backup PUT is still in flight.
    manager
        .destroy_vm("sandbox-destroy-race-1")
        .await
        .expect("destroy VM mid-backup");

    // Let the in-flight PUT finish and run finalize_completed_backup + tracker update.
    allow_put_finish.notify_waiters();
    let report = backup_task.await.expect("backup task join");
    assert_eq!(report.skipped_vms, 1);
    assert_eq!(report.completed_vms, 0);
    assert!(
        !hook.has_parent_digests("sandbox-destroy-race-1"),
        "destroyed VM must not be re-inserted into parent_digests"
    );
    assert_eq!(hook.cached_parent_digest_vm_count(), 0);
    assert!(
        manager
            .periodic_r2_backup_tracker()
            .last_backup_for_vm("sandbox-destroy-race-1")
            .is_none(),
        "destroyed VM must not be re-inserted into periodic_r2_backup_tracker"
    );
    assert!(
        !vm_parent_dir.exists(),
        "staging directory must be deleted when VM is destroyed mid-flight"
    );

    // Also verify PeriodicR2BackupTracker itself rejects stale re-insertion even
    // when a custom hook returns Completed after destroy_vm ran mid-flight.
    struct BarrierCompletedHook {
        entered: Arc<tokio::sync::Notify>,
        release: Arc<tokio::sync::Notify>,
    }
    #[async_trait]
    impl PeriodicR2BackupHook for BarrierCompletedHook {
        async fn on_backup_requested(
            &self,
            event: IncrementalR2BackupHookEvent,
        ) -> Result<IncrementalR2BackupHookOutcome, WorkerError> {
            self.entered.notify_waiters();
            self.release.notified().await;
            Ok(IncrementalR2BackupHookOutcome::Completed {
                capture_name: format!("cw-r2bak-{}-stale", event.vm_id),
                ciphertext_bytes: 1024,
                delta_bytes_skipped: 0,
            })
        }
    }

    let hook_entered = Arc::new(tokio::sync::Notify::new());
    let hook_release = Arc::new(tokio::sync::Notify::new());
    let barrier_hook = Arc::new(BarrierCompletedHook {
        entered: Arc::clone(&hook_entered),
        release: Arc::clone(&hook_release),
    });
    let mgr2 = Arc::new(test_manager_with_vmm(&dir, vmm, cfg, barrier_hook));
    mgr2.create_vm(create_vm_request(
        "sandbox-tracker-race-1",
        "env-tracker-race-1",
    ))
    .await
    .expect("create VM 2");

    let mgr2_for_backup = Arc::clone(&mgr2);
    let task2 = tokio::spawn(async move { mgr2_for_backup.run_periodic_r2_backup_once().await });
    tokio::time::timeout(Duration::from_secs(5), hook_entered.notified())
        .await
        .expect("barrier hook must start");
    mgr2.destroy_vm("sandbox-tracker-race-1")
        .await
        .expect("destroy VM 2 mid-backup");
    hook_release.notify_waiters();
    let _ = task2.await.expect("task2 join");
    assert!(
        mgr2.periodic_r2_backup_tracker()
            .last_backup_for_vm("sandbox-tracker-race-1")
            .is_none(),
        "tracker must ignore Completed outcome for VM destroyed mid-flight"
    );

    server.abort();
}

#[tokio::test]
async fn quiesce_and_fence_source_cleans_up_periodic_r2_backup_state() {
    let dir = tempdir().expect("tempdir");
    let gw_state = Arc::new(MockR2GatewayState::default());
    let app = Router::new()
        .route("/{*path}", put(mock_r2_put))
        .with_state(Arc::clone(&gw_state));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let vm_id = "sandbox-fence-cleanup-1";
    let dek_hex = "44556677889900aabbccddeeff11223344556677889900aabbccddeeff112233";
    let vmm = Arc::new(DiskBackedMockVmm::new());
    let disk_path = dir.path().join(format!("{vm_id}.raw"));
    let disk_file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(&disk_path)
        .expect("create disk");
    disk_file.set_len(2 * 1024 * 1024).expect("set_len");
    disk_file
        .write_all_at(&[0x5Au8; 64 * 1024], 0)
        .expect("write data");
    disk_file.sync_all().expect("sync");
    vmm.register_disk(vm_id, disk_path);

    let target = PeriodicR2BackupTargetConfig::new(
        format!("http://{addr}"),
        "periodic-r2-fence",
        Zeroizing::new(dek_hex.to_owned()),
        None,
    )
    .expect("target config");
    let cfg = PeriodicR2BackupConfig {
        enabled: true,
        min_dirty_bytes: 0,
        ..PeriodicR2BackupConfig::default()
    };
    let hook = Arc::new(
        Cwds02R2BackupHook::new(
            target,
            Arc::clone(&vmm) as _,
            dir.path().join("snapshots"),
            "node-src".into(),
            0,
        )
        .expect("build hook"),
    );
    let manager = test_manager_with_vmm(&dir, vmm, cfg, Arc::clone(&hook) as _);
    manager
        .create_vm(create_vm_request(vm_id, "env-fence-cleanup-1"))
        .await
        .expect("create VM");

    let report = manager.run_periodic_r2_backup_once().await;
    assert_eq!(report.completed_vms, 1);
    assert!(hook.has_parent_digests(vm_id));
    assert!(
        manager
            .periodic_r2_backup_tracker()
            .last_backup_for_vm(vm_id)
            .is_some()
    );

    manager
        .quiesce_and_fence_source(
            vm_id,
            crate::migration::QuiesceAndFenceRequest {
                migration_id: "mig-fence-cleanup-1".into(),
                expected_epoch: 1,
                target_node: "node-dst".into(),
            },
        )
        .await
        .expect("quiesce_and_fence_source");

    assert!(
        !hook.has_parent_digests(vm_id),
        "quiesce_and_fence_source must clear parent_digests for fenced VM"
    );
    assert_eq!(hook.cached_parent_digest_vm_count(), 0);
    assert!(
        manager
            .periodic_r2_backup_tracker()
            .last_backup_for_vm(vm_id)
            .is_none(),
        "quiesce_and_fence_source must remove fenced VM from periodic_r2_backup_tracker"
    );

    server.abort();
}
