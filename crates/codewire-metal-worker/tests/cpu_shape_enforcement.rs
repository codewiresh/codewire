//! Integration tests proving exact Metal V2 vCPU shape enforcement across
//! `sm` (1c), `md` (2c), `lg` (4c), and `xl` (8c) for guest vCPU topology,
//! Cloud Hypervisor CLI args, cgroup v2 `cpu.max`, `stop`/`start`, and live
//! `vm.resize` even when `with_cpu_burst_max_vcpus` is configured.

#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use codewire_metal_worker::cgroup::{CgroupManager, DEFAULT_CPU_PERIOD_US, InMemoryCgroupManager};
use codewire_metal_worker::ch_api::MigrationTransportUrl;
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::types::{
    CreateVmRequest, LaunchMode, ResizeVmRequest, VmPhase, VmResources,
};
use codewire_metal_worker::vmm::{
    CloudHypervisorArgs, InProcessVmmBackend, MigrationTransferStats, VmmBackend, VmmHandle,
    VmmLaunchSpec,
};

type RecordedResize = (String, Option<u32>, Option<u32>);

#[derive(Default)]
struct RecordingVmmBackend {
    inner: InProcessVmmBackend,
    launches: Mutex<Vec<(String, u32, Vec<String>)>>,
    resizes: Mutex<Vec<RecordedResize>>,
}

impl RecordingVmmBackend {
    fn launches(&self) -> Vec<(String, u32, Vec<String>)> {
        self.launches.lock().unwrap().clone()
    }

    fn resizes(&self) -> Vec<RecordedResize> {
        self.resizes.lock().unwrap().clone()
    }
}

#[async_trait]
impl VmmBackend for RecordingVmmBackend {
    async fn launch(&self, spec: &VmmLaunchSpec) -> Result<VmmHandle, WorkerError> {
        let cmd = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), spec)?;
        self.launches
            .lock()
            .unwrap()
            .push((spec.vm_id.clone(), spec.resources.vcpus, cmd.args));
        self.inner.launch(spec).await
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
        receiver_url: &MigrationTransportUrl,
    ) -> Result<(), WorkerError> {
        self.inner
            .receive_migration(vm_id, handle, receiver_url)
            .await
    }

    async fn send_migration(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        destination_url: &MigrationTransportUrl,
    ) -> Result<MigrationTransferStats, WorkerError> {
        self.inner
            .send_migration(vm_id, handle, destination_url)
            .await
    }

    fn verify_pagemap(&self) -> Result<bool, WorkerError> {
        self.inner.verify_pagemap()
    }

    fn requires_existing_artifact_paths(&self) -> bool {
        self.inner.requires_existing_artifact_paths()
    }

    async fn resize(
        &self,
        vm_id: &str,
        handle: &VmmHandle,
        desired_vcpus: Option<u32>,
        desired_memory_mib: Option<u32>,
    ) -> Result<(), WorkerError> {
        self.resizes
            .lock()
            .unwrap()
            .push((vm_id.to_owned(), desired_vcpus, desired_memory_mib));
        self.inner
            .resize(vm_id, handle, desired_vcpus, desired_memory_mib)
            .await
    }

    async fn stop(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.stop(vm_id, handle).await
    }

    async fn destroy(&self, vm_id: &str, handle: &VmmHandle) -> Result<(), WorkerError> {
        self.inner.destroy(vm_id, handle).await
    }
}

fn make_req(vm_id: &str, vcpus: u32, memory_mib: u32) -> CreateVmRequest {
    CreateVmRequest {
        vm_id: vm_id.to_owned(),
        environment_id: format!("env-{vm_id}"),
        organization_id: "org-shape-test".to_owned(),
        claim_uid: format!("claim-{vm_id}"),
        operation_generation: 1,
        resources: VmResources {
            vcpus,
            memory_mib,
            disk_gib: 120,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: format!("daemon-tok-{vm_id}"),
        egress_token: format!("egress-tok-{vm_id}"),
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

#[tokio::test]
async fn sm_md_lg_xl_enforce_exact_guest_vcpus_and_cgroup_quota_despite_burst_env() {
    let dir = tempfile::tempdir().unwrap();
    let cgroups = Arc::new(InMemoryCgroupManager::default());
    let vmm = Arc::new(RecordingVmmBackend::default());
    let manager = MetalVmManager::new(
        WorkerConfig {
            node_name: "metal-shape-node".into(),
            state_root: dir.path().join("state"),
            kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
            snapshot_root: dir.path().join("snapshots"),
            total_vcpus: 64,
            total_memory_mib: 131_072,
            max_vms: 64,
            uid_base: 220_000,
        },
        cgroups.clone() as Arc<dyn CgroupManager>,
        Arc::new(InMemoryNetnsManager::default()),
        vmm.clone() as Arc<dyn VmmBackend>,
    )
    .unwrap()
    // Simulate Dev (8) / Prod (16) CW_METAL_CPU_BURST_MAX_VCPUS settings.
    .with_cpu_burst_max_vcpus(16);

    let shapes = [
        ("sandbox-sm", 1_u32, 1_024_u32),
        ("sandbox-md", 2_u32, 8_192_u32),
        ("sandbox-lg", 4_u32, 8_192_u32),
        ("sandbox-xl", 8_u32, 16_384_u32),
    ];

    for (vm_id, vcpus, memory_mib) in shapes {
        let rec = manager
            .create_vm(make_req(vm_id, vcpus, memory_mib))
            .await
            .expect("create VM");
        assert_eq!(rec.phase, VmPhase::Running);
        assert_eq!(rec.resources.vcpus, vcpus);
        assert_eq!(
            rec.burst_vcpus, None,
            "{vm_id} must not receive unthrottled burst vCPUs"
        );

        let cg = cgroups
            .get(Path::new(&rec.cgroup_path))
            .expect("cgroup handle present");
        assert_eq!(
            cg.cpu_quota_us,
            u64::from(vcpus) * DEFAULT_CPU_PERIOD_US,
            "{vm_id} cgroup cpu.max quota must match exact requested vCPUs"
        );
        assert_eq!(cg.cpu_period_us, DEFAULT_CPU_PERIOD_US);
    }

    let launches = vmm.launches();
    assert_eq!(launches.len(), shapes.len());
    for ((vm_id, expected_vcpus, _), (got_id, got_vcpus, args)) in
        shapes.iter().zip(launches.iter())
    {
        assert_eq!(got_id, vm_id);
        assert_eq!(
            got_vcpus, expected_vcpus,
            "{vm_id} VMM launch spec must use exact requested vCPUs"
        );
        let expected_cpus_arg = format!("boot={expected_vcpus},max=32");
        assert!(
            args.windows(2)
                .any(|w| w[0] == "--cpus" && w[1] == expected_cpus_arg),
            "{vm_id} Cloud Hypervisor args must set --cpus {expected_cpus_arg}, got {args:?}"
        );
    }

    // Resizing sm (1) -> md (2) -> lg (4) -> xl (8) -> sm (1) must invoke
    // Cloud Hypervisor vm.resize and update cgroup cpu.max on every transition.
    for (target_vcpus, target_mem) in [(2, 8_192), (4, 8_192), (8, 16_384), (1, 1_024)] {
        let resized = manager
            .resize_vm(
                "sandbox-sm",
                ResizeVmRequest {
                    vcpus: target_vcpus,
                    memory_mib: target_mem,
                    expected_incarnation_uid: None,
                },
            )
            .await
            .expect("resize_vm");
        assert_eq!(resized.resources.vcpus, target_vcpus);
        assert_eq!(resized.burst_vcpus, None);
        let cg = cgroups
            .get(Path::new(&resized.cgroup_path))
            .expect("resized cgroup handle");
        assert_eq!(
            cg.cpu_quota_us,
            u64::from(target_vcpus) * DEFAULT_CPU_PERIOD_US
        );
    }

    let resize_vcpus: Vec<Option<u32>> = vmm.resizes().into_iter().map(|(_, v, _)| v).collect();
    assert_eq!(
        resize_vcpus,
        vec![Some(2), Some(4), Some(8), Some(1)],
        "every shape resize must issue an exact vm.resize vCPU transition"
    );

    // stop_vm -> start_vm on md (2c) must keep exact 2 vCPUs.
    manager.stop_vm("sandbox-md").await.expect("stop md");
    let restarted = manager.start_vm("sandbox-md").await.expect("start md");
    assert_eq!(restarted.resources.vcpus, 2);
    assert_eq!(restarted.burst_vcpus, None);
    let last_launch = vmm.launches().pop().unwrap();
    assert_eq!(last_launch.0, "sandbox-md");
    assert_eq!(last_launch.1, 2);
}
