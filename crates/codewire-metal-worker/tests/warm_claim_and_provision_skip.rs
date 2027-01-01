#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use codewire_metal_worker::cgroup::{CgroupHandle, CgroupManager, InMemoryCgroupManager};
use codewire_metal_worker::ch_api::MigrationTransportUrl;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::types::{CreateVmRequest, LaunchMode, VmResources};
use codewire_metal_worker::vmm::{
    ClaimUidSelectedCallback, MigrationTransferStats, VmmBackend, VmmHandle, VmmLaunchOutcome,
    VmmLaunchSpec,
};

struct HostedStyleMockVmm {
    adopted_cgroup: Mutex<Option<CgroupHandle>>,
    seen_netns_paths: Mutex<Vec<Option<std::path::PathBuf>>>,
}

impl HostedStyleMockVmm {
    fn new(adopted_cgroup: Option<CgroupHandle>) -> Self {
        Self {
            adopted_cgroup: Mutex::new(adopted_cgroup),
            seen_netns_paths: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl VmmBackend for HostedStyleMockVmm {
    fn requires_existing_artifact_paths(&self) -> bool {
        false
    }

    fn uses_host_disk_artifact(&self) -> bool {
        false
    }

    fn uses_host_netns(&self) -> bool {
        false
    }

    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        Ok(VmmHandle {
            pid: 9041,
            api_socket: spec.vm_state_dir.join("ch-api.sock"),
        })
    }

    async fn launch_with_claim_uid(
        &self,
        spec: &VmmLaunchSpec,
        _on_claim_uid_selected: Option<ClaimUidSelectedCallback>,
    ) -> Result<VmmLaunchOutcome, WorkerError> {
        self.seen_netns_paths
            .lock()
            .unwrap()
            .push(spec.netns_path.clone());
        let adopted = self.adopted_cgroup.lock().unwrap().take();
        Ok(VmmLaunchOutcome {
            handle: VmmHandle {
                pid: 9041,
                api_socket: spec.vm_state_dir.join("ch-api.sock"),
            },
            claim_uid_override: None,
            tokens_ack: Default::default(),
            inline_binding_fallback: None,
            adopted_cgroup: adopted,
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
        Ok(())
    }

    async fn destroy(&self, _vm_id: &str, _handle: &VmmHandle) -> Result<(), WorkerError> {
        Ok(())
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        Ok(true)
    }
}

fn test_config(root: &Path) -> WorkerConfig {
    let kernel_path = root.join("vmlinux");
    std::fs::write(&kernel_path, b"fake-kernel").unwrap();
    let state_root = root.join("state");
    let snapshot_root = root.join("snapshots");
    std::fs::create_dir_all(&state_root).unwrap();
    std::fs::create_dir_all(&snapshot_root).unwrap();
    WorkerConfig {
        node_name: "metal-test-9041".into(),
        total_vcpus: 32,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: 200_000,
        kernel_path,
        state_root,
        snapshot_root,
    }
}

fn create_req(vm_id: &str) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.into(),
        environment_id: "env-9041".into(),
        organization_id: "org-9041".into(),
        claim_uid: "claim-9041".into(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 4_096,
            disk_gib: 120,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: format!("daemon-{vm_id}"),
        egress_token: format!("egress-{vm_id}"),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        tenant_vni: None,
        virtual_ip: None,
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

#[tokio::test]
async fn hosted_backend_skips_unused_disk_raw_and_host_netns_in_provision_vm() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let state_root = cfg.state_root.clone();
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let netns = Arc::new(InMemoryNetnsManager::default());
    let vmm = Arc::new(HostedStyleMockVmm::new(None));

    let mgr = MetalVmManager::new(
        cfg,
        Arc::clone(&cgroups) as Arc<dyn CgroupManager>,
        Arc::clone(&netns) as Arc<dyn codewire_metal_worker::netns::NetnsManager>,
        Arc::clone(&vmm) as Arc<dyn VmmBackend>,
    )
    .unwrap();

    let rec = mgr
        .create_vm(create_req("vm-skip-artifacts"))
        .await
        .unwrap();
    assert!(!state_root.join("vms/vm-skip-artifacts/disk.raw").exists());
    assert_eq!(netns.active_count(), 0);
    assert_eq!(vmm.seen_netns_paths.lock().unwrap().as_slice(), &[None]);
    assert!(rec.guest_ip.starts_with("100.64."));
    assert_eq!(rec.netns_name, "cw-vm-vm-skip-artifacts");

    mgr.destroy_vm("vm-skip-artifacts").await.unwrap();
    assert_eq!(netns.active_count(), 0);
    assert_eq!(cgroups.active_count(), 0);
}

#[tokio::test]
async fn warm_claim_adopts_standby_cgroup_in_place_and_cleans_up_preprovisioned_cgroup() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let netns = Arc::new(InMemoryNetnsManager::default());

    let standby_cg = cgroups
        .create(
            "warm-standby-42",
            VmResources {
                vcpus: 4,
                memory_mib: 4_096,
                disk_gib: 120,
            },
        )
        .unwrap();
    let vmm = Arc::new(HostedStyleMockVmm::new(Some(standby_cg.clone())));

    let mgr = MetalVmManager::new(
        cfg,
        Arc::clone(&cgroups) as Arc<dyn CgroupManager>,
        Arc::clone(&netns) as Arc<dyn codewire_metal_worker::netns::NetnsManager>,
        Arc::clone(&vmm) as Arc<dyn VmmBackend>,
    )
    .unwrap()
    .with_cpu_burst_max_vcpus(4);

    let rec = mgr.create_vm(create_req("vm-adopt-cg")).await.unwrap();
    assert_eq!(rec.cgroup_path, standby_cg.path.display().to_string());
    // Pre-provisioned `vm-adopt-cg` cgroup must have been removed immediately,
    // leaving only the adopted `warm-standby-42` cgroup active.
    assert_eq!(cgroups.active_count(), 1);
    assert!(cgroups.get(&standby_cg.path).is_some());

    mgr.destroy_vm("vm-adopt-cg").await.unwrap();
    assert_eq!(cgroups.active_count(), 0);
}

#[test]
fn admission_gate_allows_missing_disk_raw_when_host_disk_artifact_disabled_and_rejects_escape() {
    use codewire_metal_worker::admission::{
        VmAdmissionGate, VmAdmissionPolicy, VmAdmissionRequest, VmmConfinementPosture,
    };
    use codewire_metal_worker::uid_pool::UidSlot;
    use codewire_metal_worker::vmm::DiskIoLimits;

    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(dir.path());
    let vm_state_dir = cfg.state_root.join("vms/vm-hosted-admit");
    std::fs::create_dir_all(&vm_state_dir).unwrap();

    let cgroups = InMemoryCgroupManager::default();
    let cgroup = cgroups
        .create(
            "vm-hosted-admit",
            VmResources {
                vcpus: 2,
                memory_mib: 4_096,
                disk_gib: 120,
            },
        )
        .unwrap();

    let policy =
        VmAdmissionPolicy::from_worker_config(&cfg, true).with_require_host_disk_artifact(false);
    let gate = VmAdmissionGate::new(policy).unwrap();

    let make_spec = |disk_path: std::path::PathBuf| VmmLaunchSpec {
        vm_id: "vm-hosted-admit".into(),
        vm_state_dir: vm_state_dir.clone(),
        uid_slot: UidSlot {
            slot_index: 0,
            uid: cfg.uid_base,
            gid: cfg.uid_base,
        },
        resources: VmResources {
            vcpus: 2,
            memory_mib: 4_096,
            disk_gib: 120,
        },
        launch_mode: LaunchMode::ColdBoot,
        kernel_path: cfg.kernel_path.clone(),
        disk_path,
        snapshot_dir: None,
        netns_path: None,
        cgroup_path: Some(cgroup.path.clone()),
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    };

    // Missing `disk.raw` inside `vm_state_dir` is admitted when the backend
    // manages its own disks (`require_host_disk_artifact = false`).
    let ok_spec = make_spec(vm_state_dir.join("disk.raw"));
    let ok_req = VmAdmissionRequest::for_launch(
        &cfg.node_name,
        "org-9041",
        &ok_spec,
        &cgroup,
        DiskIoLimits::default(),
        VmmConfinementPosture::enforced(),
    );
    gate.admit(&ok_req)
        .expect("missing unused disk.raw admitted");

    // Path outside `vm_state_dir` must still be denied fail-closed.
    let bad_spec = make_spec(dir.path().join("outside-disk.raw"));
    let bad_req = VmAdmissionRequest::for_launch(
        &cfg.node_name,
        "org-9041",
        &bad_spec,
        &cgroup,
        DiskIoLimits::default(),
        VmmConfinementPosture::enforced(),
    );
    assert!(
        gate.admit(&bad_req).is_err(),
        "out-of-root disk_path must still fail closed"
    );
}
