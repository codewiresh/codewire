use std::collections::BTreeSet;
use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use time::OffsetDateTime;

use super::{
    CONTROL_MANIFEST_SCHEMA_VERSION, ControlManifestStore, VmControlManifest,
    parse_proc_stat_start_ticks, read_proc_start_ticks,
};
use crate::cgroup::InMemoryCgroupManager;
use crate::credentials::ScopedVmCredentials;
use crate::manager::{MetalVmManager, WorkerConfig};
use crate::netns::InMemoryNetnsManager;
use crate::runtime_cache::RuntimeArtifactCache;
use crate::types::{CreateVmRequest, LaunchMode, VmPhase, VmResources};
use crate::vmm::InProcessVmmBackend;
use crate::vmm_teardown::{StartupScrubExclusions, scrub_orphaned_runtime_dirs_excluding};

fn sample_manifest(
    state_root: &Path,
    vm_id: &str,
    phase: VmPhase,
    creds: &ScopedVmCredentials,
    runtime_sha: Option<&str>,
) -> VmControlManifest {
    VmControlManifest {
        schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-test".to_owned(),
        claim_uid: format!("claim-{vm_id}"),
        pod_uid: format!("pod-{vm_id}"),
        incarnation_uid: Some(format!("inc-{vm_id}")),
        phase,
        launch_mode: LaunchMode::ColdBoot,
        confidential: false,
        dedicated_cpu: false,
        nested_kvm: false,
        vmm_backend: Default::default(),
        migration_epoch: 1,
        created_at: OffsetDateTime::now_utc(),
        holder_vm_id: None,
        holder_vm_token: Some("holder-tok-1".to_owned()),
        supervisor_pid: Some(1234),
        supervisor_start_ticks: Some(111_222),
        launcher_pid: Some(1235),
        launcher_start_ticks: Some(333_444),
        ch_pid: Some(1236),
        ch_start_ticks: Some(987_654),
        uid_slot: 3,
        uid: 200_003,
        gid: 200_003,
        vmm_uid: None,
        vmm_gid: None,
        cgroup_path: PathBuf::from(format!("/sys/fs/cgroup/cw-metal-worker.slice/vm-{vm_id}")),
        netns_path: Some(state_root.join("netns").join(vm_id)),
        ch_api_socket: Some(state_root.join("r/3-abcd1234/ch.sock")),
        vsock_socket: Some(state_root.join("vms").join(vm_id).join("vsock.sock")),
        disk_path: Some(state_root.join("vms").join(vm_id).join("workspace.raw")),
        dm_thin_lv: None,
        attached_volumes: vec!["vol-a".to_owned()],
        runtime_artifact_sha256: runtime_sha.map(str::to_owned),
        runtime_dir_name: Some("3-abcd1234".to_owned()),
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 10,
        },
        baseline_cpu_quota_us: 200_000,
        throttled_cpu_percent: None,
        quarantined: false,
        balloon_target_mib: 0,
        direct_udp_port: Some(61_001),
        tenant_vni: 42,
        virtual_ip: Ipv4Addr::new(10, 200, 0, 5),
        credentials: creds.persisted_hashes(),
    }
}

#[test]
fn atomic_write_overwrites_cleanly_enforces_0700_0600_and_ignores_crash_temps() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path();
    let vm_dir = state_root.join("vms/sbx-atomic");
    fs::create_dir_all(&vm_dir).unwrap();

    let creds = ScopedVmCredentials::materialize_with_sandbox_api_token(
        &vm_dir,
        "daemon-secret-atomic",
        "egress-secret-atomic",
        Some("sandbox-api-secret-atomic"),
        200_003,
        200_003,
    )
    .unwrap();

    let store = ControlManifestStore::new(state_root).unwrap();
    let control_mode = fs::metadata(state_root.join("control"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    let vms_mode = fs::metadata(store.vms_dir()).unwrap().permissions().mode() & 0o777;
    assert_eq!(control_mode, 0o700);
    assert_eq!(vms_mode, 0o700);

    let m1 = sample_manifest(state_root, "sbx-atomic", VmPhase::Creating, &creds, None);
    let path = store.write_atomic(&m1).unwrap();
    assert_eq!(path, state_root.join("control/vms/sbx-atomic.json"));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Overwrite atomically with Running phase and verify zero temp files remain.
    let mut m2 = m1.clone();
    m2.phase = VmPhase::Running;
    m2.migration_epoch = 2;
    store.write_atomic(&m2).unwrap();

    let entries: Vec<String> = fs::read_dir(store.vms_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["sbx-atomic.json".to_owned()]);

    // Simulate a crash fragment left behind as `.tmp-*` — list_all must ignore it
    // while keeping the authoritative committed manifest intact.
    fs::write(
        store.vms_dir().join(".tmp-sbx-atomic-crashed"),
        b"{truncated",
    )
    .unwrap();
    let loaded = store.list_all().unwrap();
    assert_eq!(loaded, vec![m2]);
}

#[test]
fn tamper_isolation_rejects_symlinks_hardlinks_permissive_modes_and_vm_dir_forgeries() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path();
    let vm_dir = state_root.join("vms/sbx-tamper");
    fs::create_dir_all(&vm_dir).unwrap();

    let creds =
        ScopedVmCredentials::materialize(&vm_dir, "d-tok-1", "e-tok-1", 200_003, 200_003).unwrap();
    let store = ControlManifestStore::new(state_root).unwrap();
    let manifest = sample_manifest(state_root, "sbx-tamper", VmPhase::Running, &creds, None);
    let path = store.write_atomic(&manifest).unwrap();

    // Manifest must NEVER live inside vms/<vm_id>/.
    assert!(!path.starts_with(state_root.join("vms")));
    assert!(!vm_dir.join("sbx-tamper.json").exists());

    // A compromised VMM planting a forged manifest inside vms/<vm_id>/ has zero effect.
    let mut forged = manifest.clone();
    forged.uid_slot = 0;
    forged.uid = 0;
    forged.confidential = true;
    forged.migration_epoch = 999;
    fs::write(
        vm_dir.join("sbx-tamper.json"),
        serde_json::to_vec(&forged).unwrap(),
    )
    .unwrap();
    let loaded = store.read("sbx-tamper").unwrap().unwrap();
    assert_eq!(loaded.uid_slot, 3);
    assert!(!loaded.confidential);
    assert_eq!(loaded.migration_epoch, 1);

    // Path traversal vm_id is rejected.
    assert!(store.manifest_path("../escape").is_err());

    // Overly permissive mode (0644) is rejected fail-closed.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(store.read("sbx-tamper").is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    // Hardlinked manifest (nlink == 2) is rejected fail-closed.
    let hardlink_alias = tmp.path().join("alias.json");
    fs::hard_link(&path, &hardlink_alias).unwrap();
    assert!(store.read("sbx-tamper").is_err());
    fs::remove_file(&hardlink_alias).unwrap();
    assert!(store.read("sbx-tamper").unwrap().is_some());

    // Symlinked manifest is rejected fail-closed.
    let outside = tmp.path().join("outside.json");
    fs::write(&outside, serde_json::to_vec(&manifest).unwrap()).unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&path).unwrap();
    std::os::unix::fs::symlink(&outside, &path).unwrap();
    assert!(store.read("sbx-tamper").is_err());

    // Mismatched vm_id inside JSON vs filename is rejected.
    fs::remove_file(&path).unwrap();
    let mut wrong_id = manifest.clone();
    wrong_id.vm_id = "sbx-other".to_owned();
    fs::write(&path, serde_json::to_vec(&wrong_id).unwrap()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(store.read("sbx-tamper").is_err());
}

#[test]
fn persisted_manifest_contains_zero_plaintext_secrets_and_verifies_salted_hashes() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path();
    let vm_dir_a = state_root.join("vms/sbx-sec-a");
    let vm_dir_b = state_root.join("vms/sbx-sec-b");
    fs::create_dir_all(&vm_dir_a).unwrap();
    fs::create_dir_all(&vm_dir_b).unwrap();

    let daemon_secret = "cw_daemon_super_secret_token_987654321";
    let egress_secret = "cw_egress_super_secret_token_123456789";
    let sandbox_api_secret = "cw_sandbox_api_secret_token_abcdef";

    let creds_a = ScopedVmCredentials::materialize_with_sandbox_api_token(
        &vm_dir_a,
        daemon_secret,
        egress_secret,
        Some(sandbox_api_secret),
        200_001,
        200_001,
    )
    .unwrap();
    let creds_b = ScopedVmCredentials::materialize_with_sandbox_api_token(
        &vm_dir_b,
        daemon_secret,
        egress_secret,
        Some(sandbox_api_secret),
        200_002,
        200_002,
    )
    .unwrap();

    // Distinct random salts ensure identical tokens never produce identical hashes.
    assert_ne!(
        creds_a.persisted_hashes().daemon_token,
        creds_b.persisted_hashes().daemon_token
    );
    assert_ne!(
        creds_a.persisted_hashes().egress_token,
        creds_b.persisted_hashes().egress_token
    );

    let store = ControlManifestStore::new(state_root).unwrap();
    let manifest = sample_manifest(state_root, "sbx-sec-a", VmPhase::Running, &creds_a, None);
    let path = store.write_atomic(&manifest).unwrap();
    let raw_json = fs::read_to_string(&path).unwrap();

    assert!(!raw_json.contains(daemon_secret));
    assert!(!raw_json.contains(egress_secret));
    assert!(!raw_json.contains(sandbox_api_secret));

    // Reconstructed credentials verify presented tokens in constant time.
    let reloaded = store.read("sbx-sec-a").unwrap().unwrap();
    let adopted_creds = ScopedVmCredentials::from_persisted_hashes(&vm_dir_a, reloaded.credentials);
    assert!(adopted_creds.verify_daemon_token(daemon_secret));
    assert!(adopted_creds.verify_egress_token(egress_secret));
    assert!(adopted_creds.verify_sandbox_api_token(sandbox_api_secret));
    assert!(!adopted_creds.verify_daemon_token("wrong-token"));
    assert!(!adopted_creds.verify_egress_token("wrong-token"));
    assert!(!adopted_creds.verify_sandbox_api_token("wrong-token"));
}

#[test]
fn runtime_cache_gc_retains_live_vm_artifacts_and_startup_scrub_excludes_live_vms() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let src_v1 = tmp.path().join("rt-v1");
    let src_v2 = tmp.path().join("rt-v2");
    fs::create_dir_all(&src_v1).unwrap();
    fs::create_dir_all(&src_v2).unwrap();
    fs::write(src_v1.join("vmlinux"), b"kernel-v1").unwrap();
    fs::write(src_v2.join("vmlinux"), b"kernel-v2").unwrap();

    let rt_cache = RuntimeArtifactCache::new(&state_root);
    let staged_v1 = rt_cache.stage_from_dir(&src_v1).unwrap();
    let staged_v2 = rt_cache.stage_from_dir(&src_v2).unwrap();

    let live_vm_dir = state_root.join("vms/sbx-live");
    let stopped_vm_dir = state_root.join("vms/sbx-stopped");
    let orphan_vm_dir = state_root.join("vms/sbx-orphan");
    let terminated_vm_dir = state_root.join("vms/sbx-terminated");
    fs::create_dir_all(&live_vm_dir).unwrap();
    fs::create_dir_all(&stopped_vm_dir).unwrap();
    fs::create_dir_all(&orphan_vm_dir).unwrap();
    fs::create_dir_all(&terminated_vm_dir).unwrap();

    let live_r_dir = state_root.join("r/3-abcd1234");
    let orphan_r_dir = state_root.join("r/9-deadbeef");
    let trash_dir = state_root.join("trash/old-delete");
    fs::create_dir_all(&live_r_dir).unwrap();
    fs::create_dir_all(&orphan_r_dir).unwrap();
    fs::create_dir_all(&trash_dir).unwrap();

    let creds =
        ScopedVmCredentials::materialize(&live_vm_dir, "d-live", "e-live", 200_003, 200_003)
            .unwrap();
    let store = ControlManifestStore::new(&state_root).unwrap();

    let live_manifest = sample_manifest(
        &state_root,
        "sbx-live",
        VmPhase::Running,
        &creds,
        Some(&staged_v1.sha256),
    );
    let mut stopped_manifest = sample_manifest(
        &state_root,
        "sbx-stopped",
        VmPhase::Stopped,
        &creds,
        Some(&staged_v2.sha256),
    );
    stopped_manifest.runtime_dir_name = None;
    let mut terminated_manifest = sample_manifest(
        &state_root,
        "sbx-terminated",
        VmPhase::Terminated,
        &creds,
        None,
    );
    terminated_manifest.runtime_dir_name = Some("9-deadbeef".to_owned());

    store.write_atomic(&live_manifest).unwrap();
    store.write_atomic(&stopped_manifest).unwrap();
    store.write_atomic(&terminated_manifest).unwrap();

    // Runtime-cache GC retains v1 (referenced by live VM) and reclaims v2 (only on Stopped VM).
    let refs = store.referenced_runtime_artifact_digests().unwrap();
    assert_eq!(refs, BTreeSet::from([staged_v1.sha256.clone()]));
    let gc_report = rt_cache.gc_unreferenced(&refs).unwrap();
    assert_eq!(gc_report.retained, 1);
    assert_eq!(gc_report.removed, 1);
    assert!(staged_v1.dir.is_dir());
    assert!(!staged_v2.dir.exists());

    // Startup scrub excludes live VM (both r/ and vms/) and stopped VM (vms/),
    // while removing orphan VM, terminated VM, orphan r/, and trash/.
    let manifests = store.list_all().unwrap();
    let exclusions = StartupScrubExclusions::from_control_manifests(&manifests, &state_root);
    let scrub_report = scrub_orphaned_runtime_dirs_excluding(&state_root, &exclusions).unwrap();
    assert_eq!(scrub_report.preserved_runtime_entries, 1);
    assert_eq!(scrub_report.removed_runtime_entries, 1);
    assert_eq!(scrub_report.preserved_vm_entries, 2);
    assert_eq!(scrub_report.removed_vm_entries, 2);
    assert_eq!(scrub_report.removed_trash_entries, 1);

    assert!(live_r_dir.is_dir());
    assert!(!orphan_r_dir.exists());
    assert!(live_vm_dir.is_dir());
    assert!(stopped_vm_dir.is_dir());
    assert!(!orphan_vm_dir.exists());
    assert!(!terminated_vm_dir.exists());
    assert!(store.manifest_path("sbx-live").unwrap().is_file());
    assert!(staged_v1.dir.is_dir());
}

#[tokio::test]
async fn manager_persists_control_manifest_across_phase_transitions_and_removes_on_destroy() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let snapshot_root = tmp.path().join("snapshots");
    fs::create_dir_all(&state_root).unwrap();
    fs::create_dir_all(&snapshot_root).unwrap();

    let cfg = WorkerConfig {
        node_name: "metal-test-node".to_owned(),
        state_root: state_root.clone(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root,
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 200_000,
    };
    let manager = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::default()),
    )
    .unwrap();

    let req = CreateVmRequest {
        vm_id: "sbx-lifecycle-1".to_owned(),
        environment_id: "env-lifecycle-1".to_owned(),
        organization_id: "org-lifecycle".to_owned(),
        claim_uid: "claim-lifecycle-1".to_owned(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 10,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "secret-daemon-lifecycle-token".to_owned(),
        egress_token: "secret-egress-lifecycle-token".to_owned(),
        sandbox_api_token: Some("secret-sandbox-api-lifecycle-token".to_owned()),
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
    };

    manager.create_vm(req).await.unwrap();
    let m_running = manager
        .control_manifests()
        .read("sbx-lifecycle-1")
        .unwrap()
        .expect("manifest must exist after create_vm");
    assert_eq!(m_running.phase, VmPhase::Running);
    assert!(
        m_running
            .credentials
            .daemon_token
            .verify("secret-daemon-lifecycle-token")
    );

    // Verify raw JSON on disk has zero plaintext secrets.
    let raw = fs::read_to_string(
        manager
            .control_manifests()
            .manifest_path("sbx-lifecycle-1")
            .unwrap(),
    )
    .unwrap();
    assert!(!raw.contains("secret-daemon-lifecycle-token"));
    assert!(!raw.contains("secret-egress-lifecycle-token"));
    assert!(!raw.contains("secret-sandbox-api-lifecycle-token"));

    manager.suspend_vm("sbx-lifecycle-1").await.unwrap();
    assert_eq!(
        manager
            .control_manifests()
            .read("sbx-lifecycle-1")
            .unwrap()
            .unwrap()
            .phase,
        VmPhase::Paused
    );

    manager.resume_vm("sbx-lifecycle-1").await.unwrap();
    assert_eq!(
        manager
            .control_manifests()
            .read("sbx-lifecycle-1")
            .unwrap()
            .unwrap()
            .phase,
        VmPhase::Running
    );

    manager.stop_vm("sbx-lifecycle-1").await.unwrap();
    assert_eq!(
        manager
            .control_manifests()
            .read("sbx-lifecycle-1")
            .unwrap()
            .unwrap()
            .phase,
        VmPhase::Stopped
    );

    manager.start_vm("sbx-lifecycle-1").await.unwrap();
    assert_eq!(
        manager
            .control_manifests()
            .read("sbx-lifecycle-1")
            .unwrap()
            .unwrap()
            .phase,
        VmPhase::Running
    );

    manager.destroy_vm("sbx-lifecycle-1").await.unwrap();
    assert!(
        manager
            .control_manifests()
            .read("sbx-lifecycle-1")
            .unwrap()
            .is_none(),
        "manifest must be removed on destroy_vm"
    );
}

#[test]
fn parses_proc_stat_start_ticks_with_spaces_and_parens_in_comm() {
    let line = "4242 (cloud (hypervisor) v55) S 1 4242 4242 0 -1 4194304 100 0 0 0 10 5 0 0 20 0 4 0 12345678 999999 100";
    assert_eq!(parse_proc_stat_start_ticks(line), Some(12_345_678));
    assert_eq!(parse_proc_stat_start_ticks("malformed"), None);
    #[cfg(target_os = "linux")]
    assert!(read_proc_start_ticks(std::process::id()).is_some());
}

#[tokio::test]
async fn control_manifest_persists_runtime_dir_name_from_vmm_volume_root() {
    use async_trait::async_trait;

    struct VolumeRootVmm {
        inner: InProcessVmmBackend,
        volume_root: PathBuf,
    }

    #[async_trait]
    impl crate::vmm::VmmBackend for VolumeRootVmm {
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
            receiver_url: &crate::ch_api::MigrationTransportUrl,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner
                .receive_migration(vm_id, handle, receiver_url)
                .await
        }
        async fn send_migration(
            &self,
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
            destination_url: &crate::ch_api::MigrationTransportUrl,
        ) -> Result<crate::vmm::MigrationTransferStats, crate::error::WorkerError> {
            self.inner
                .send_migration(vm_id, handle, destination_url)
                .await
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
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.destroy(vm_id, handle).await
        }
        fn verify_pagemap(&self) -> Result<bool, crate::error::WorkerError> {
            self.inner.verify_pagemap()
        }
        fn requires_existing_artifact_paths(&self) -> bool {
            self.inner.requires_existing_artifact_paths()
        }
        fn vm_volume_root(&self, _vm_id: &str) -> Option<PathBuf> {
            Some(self.volume_root.clone())
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let snapshot_root = tmp.path().join("snapshots");
    fs::create_dir_all(&state_root).unwrap();
    fs::create_dir_all(&snapshot_root).unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-test-node".to_owned(),
        state_root: state_root.clone(),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root,
        total_vcpus: 16,
        total_memory_mib: 32_768,
        max_vms: 32,
        uid_base: 200_000,
    };
    let manager = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(VolumeRootVmm {
            inner: InProcessVmmBackend::default(),
            volume_root: state_root.join("r").join("wdeadbeef1234"),
        }),
    )
    .unwrap();

    manager
        .create_vm(CreateVmRequest {
            vm_id: "sbx-rdir-1".to_owned(),
            environment_id: "env-rdir".to_owned(),
            organization_id: "org-rdir".to_owned(),
            claim_uid: "claim-rdir".to_owned(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            image_digest: None,
            image_ref: None,
            daemon_token: "daemon-tok".to_owned(),
            egress_token: "egress-tok".to_owned(),
            sandbox_api_token: None,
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
        .unwrap();

    let persisted = manager
        .control_manifests()
        .read("sbx-rdir-1")
        .unwrap()
        .expect("manifest must exist");
    assert_eq!(
        persisted.runtime_dir_name.as_deref(),
        Some("wdeadbeef1234"),
        "control manifest must persist the VM's actual runtime_dir_name"
    );
}

#[test]
fn vmm_uid_round_trips_and_deserializes_legacy_manifests_without_vmm_uid() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path();
    let vm_dir = state_root.join("vms/sbx-vmm-uid");
    fs::create_dir_all(&vm_dir).unwrap();
    let creds = ScopedVmCredentials::materialize_with_sandbox_api_token(
        &vm_dir,
        "daemon-secret",
        "egress-secret",
        None,
        crate::fs_guard::current_euid(),
        crate::fs_guard::current_euid(),
    )
    .unwrap();
    let store = ControlManifestStore::new(state_root).unwrap();

    // 1. Persisted standby vmm_uid/vmm_gid distinct from regular uid_slot round-trips.
    let mut manifest = sample_manifest(state_root, "sbx-vmm-uid", VmPhase::Running, &creds, None);
    manifest.uid_slot = 12;
    manifest.uid = 200_012;
    manifest.gid = 200_012;
    manifest.vmm_uid = Some(210_025);
    manifest.vmm_gid = Some(210_025);
    store.write_atomic(&manifest).unwrap();

    let loaded = store.read("sbx-vmm-uid").unwrap().expect("manifest");
    assert_eq!(loaded.uid, 200_012);
    assert_eq!(loaded.vmm_uid, Some(210_025));
    assert_eq!(loaded.vmm_gid, Some(210_025));
    assert_eq!(loaded.effective_vmm_uid(), 210_025);
    assert_eq!(loaded.effective_vmm_gid(), 210_025);

    // 2. Legacy manifest JSON on disk without `vmm_uid`/`vmm_gid` still parses cleanly.
    let mut raw: serde_json::Value = serde_json::to_value(&loaded).unwrap();
    let obj = raw.as_object_mut().unwrap();
    obj.remove("vmm_uid");
    obj.remove("vmm_gid");
    let legacy: VmControlManifest = serde_json::from_value(raw).unwrap();
    assert_eq!(legacy.vmm_uid, None);
    assert_eq!(legacy.vmm_gid, None);
    assert_eq!(legacy.effective_vmm_uid(), 200_012);
    assert_eq!(legacy.effective_vmm_gid(), 200_012);
}

#[tokio::test]
async fn create_vm_persists_distinct_standby_vmm_uid_in_control_manifest() {
    struct StandbyUidVmm {
        inner: InProcessVmmBackend,
        vsock_root: PathBuf,
        vsock_socket: PathBuf,
        standby_uid: u32,
    }

    #[async_trait::async_trait]
    impl crate::vmm::VmmBackend for StandbyUidVmm {
        async fn launch(
            &self,
            spec: &crate::vmm::VmmLaunchSpec,
        ) -> Result<crate::vmm::VmmHandle, crate::error::WorkerError> {
            self.inner.launch(spec).await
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
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.destroy(vm_id, handle).await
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
            destination: &Path,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner.snapshot(vm_id, handle, destination).await
        }
        async fn receive_migration(
            &self,
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
            destination_url: &crate::ch_api::MigrationTransportUrl,
        ) -> Result<(), crate::error::WorkerError> {
            self.inner
                .receive_migration(vm_id, handle, destination_url)
                .await
        }
        async fn send_migration(
            &self,
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
            destination_url: &crate::ch_api::MigrationTransportUrl,
        ) -> Result<crate::vmm::MigrationTransferStats, crate::error::WorkerError> {
            self.inner
                .send_migration(vm_id, handle, destination_url)
                .await
        }
        async fn counters(
            &self,
            vm_id: &str,
            handle: &crate::vmm::VmmHandle,
        ) -> Result<crate::ch_api::VmCounters, crate::error::WorkerError> {
            self.inner.counters(vm_id, handle).await
        }
        fn verify_pagemap(&self) -> Result<bool, crate::error::WorkerError> {
            self.inner.verify_pagemap()
        }
        fn requires_existing_artifact_paths(&self) -> bool {
            false
        }
        fn vsock_socket(&self, _vm_id: &str) -> Option<(PathBuf, PathBuf, u32)> {
            Some((
                self.vsock_root.clone(),
                self.vsock_socket.clone(),
                self.standby_uid,
            ))
        }
    }

    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().to_path_buf();
    let vsock_root = state_root.join("s/cw-210025/h/vms/v/vsock");
    let vsock_socket = vsock_root.join("vsock.sock");
    let cfg = WorkerConfig {
        node_name: "metal-vmm-uid".to_owned(),
        state_root: state_root.clone(),
        kernel_path: state_root.join("vmlinux"),
        snapshot_root: state_root.join("snapshots"),
        total_vcpus: 16,
        total_memory_mib: 16_384,
        max_vms: 32,
        uid_base: 200_000,
    };
    let manager = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(StandbyUidVmm {
            inner: InProcessVmmBackend::default(),
            vsock_root,
            vsock_socket: vsock_socket.clone(),
            standby_uid: 210_025,
        }),
    )
    .unwrap();

    manager
        .create_vm(CreateVmRequest {
            vm_id: "sbx-standby-uid-1".to_owned(),
            environment_id: "env-standby-uid".to_owned(),
            organization_id: "org-standby-uid".to_owned(),
            claim_uid: "claim-standby-uid".to_owned(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 1024,
                disk_gib: 10,
            },
            launch_mode: LaunchMode::ColdBoot,
            image_digest: None,
            image_ref: None,
            daemon_token: "daemon-tok".to_owned(),
            egress_token: "egress-tok".to_owned(),
            sandbox_api_token: None,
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
        .unwrap();

    let persisted = manager
        .control_manifests()
        .read("sbx-standby-uid-1")
        .unwrap()
        .expect("manifest must exist");
    assert_eq!(persisted.uid_slot, 0);
    assert_eq!(persisted.uid, 200_000);
    assert_eq!(persisted.vmm_uid, Some(210_025));
    assert_eq!(persisted.vmm_gid, Some(210_025));
    assert_eq!(
        persisted.vsock_socket.as_deref(),
        Some(vsock_socket.as_path())
    );
}

#[test]
fn control_manifest_persists_vmm_backend_and_defaults_legacy_json() {
    let tmp = tempfile::tempdir().unwrap();
    let vm_dir = tmp.path().join("vms/sbx-vmm-backend");
    fs::create_dir_all(&vm_dir).unwrap();
    let creds = ScopedVmCredentials::materialize_with_sandbox_api_token(
        &vm_dir,
        "daemon-secret",
        "egress-secret",
        None,
        200_003,
        200_003,
    )
    .unwrap();

    let mut manifest = sample_manifest(
        tmp.path(),
        "sbx-vmm-backend",
        VmPhase::Running,
        &creds,
        None,
    );
    manifest.vmm_backend = crate::types::VmmBackend::Wirevm;
    let json = serde_json::to_string(&manifest).unwrap();
    let roundtrip: VmControlManifest = serde_json::from_str(&json).unwrap();
    assert_eq!(roundtrip.vmm_backend, crate::types::VmmBackend::Wirevm);

    let mut legacy: serde_json::Value = serde_json::from_str(&json).unwrap();
    legacy.as_object_mut().unwrap().remove("vmm_backend");
    let decoded_legacy: VmControlManifest = serde_json::from_value(legacy).unwrap();
    assert_eq!(
        decoded_legacy.vmm_backend,
        crate::types::VmmBackend::CloudHypervisor
    );
}
