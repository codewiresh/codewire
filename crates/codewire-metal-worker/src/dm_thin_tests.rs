use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::*;
use crate::admission::{
    AdmissionDenyReason, VmAdmissionGate, VmAdmissionPolicy, VmAdmissionRequest,
};
use crate::cgroup::InMemoryCgroupManager;
use crate::manager::{MetalVmManager, WorkerConfig};
use crate::netns::InMemoryNetnsManager;
use crate::types::{CreateVmRequest, LaunchMode, VmResources};
use crate::uid_pool::{DEFAULT_UID_BASE, UidSlot};
use crate::vmm::{
    CloudHypervisorArgs, DEFAULT_DISK_MAX_BW_BYTES_PER_SEC, DEFAULT_DISK_RATE_LIMITER_ARGS,
    DiskIoLimits, InProcessVmmBackend, VmmLaunchSpec,
};

#[derive(Default)]
struct MockLvmExecutor {
    calls: Mutex<Vec<(LvmBinary, Vec<String>)>>,
    existing_lvs: Mutex<HashSet<String>>,
    thin_ids: Mutex<std::collections::HashMap<String, u64>>,
    thin_delta_stdout: Mutex<String>,
    fail_next: Mutex<Option<(LvmBinary, i32, String)>>,
}

impl MockLvmExecutor {
    fn with_existing(lvs: &[&str]) -> Arc<Self> {
        let exec = Self::default();
        {
            let mut set = exec.existing_lvs.lock().unwrap();
            for lv in lvs {
                set.insert((*lv).to_owned());
            }
        }
        Arc::new(exec)
    }

    fn calls(&self) -> Vec<(LvmBinary, Vec<String>)> {
        self.calls.lock().unwrap().clone()
    }

    fn has_lv(&self, lv: &str) -> bool {
        self.existing_lvs.lock().unwrap().contains(lv)
    }
}

impl LvmCommandExecutor for MockLvmExecutor {
    fn run(&self, binary: LvmBinary, args: &[String]) -> Result<LvmCommandOutput, WorkerError> {
        self.calls.lock().unwrap().push((binary, args.to_vec()));
        let fail_match = {
            let mut guard = self.fail_next.lock().unwrap();
            if guard.as_ref().is_some_and(|(b, _, _)| *b == binary) {
                guard.take()
            } else {
                None
            }
        };
        if let Some((_, code, stderr)) = fail_match {
            return Ok(LvmCommandOutput {
                status_code: code,
                stdout: String::new(),
                stderr,
            });
        }
        match binary {
            LvmBinary::Lvs => {
                let target = args.last().map(String::as_str).unwrap_or("");
                let lv = target.split('/').nth(1).unwrap_or("");
                let asking_thin_id = args.windows(2).any(|w| w == ["-o", "thin_id"]);
                if asking_thin_id {
                    if let Some(id) = self.thin_ids.lock().unwrap().get(lv).copied() {
                        Ok(LvmCommandOutput {
                            status_code: 0,
                            stdout: format!("  {id}\n"),
                            stderr: String::new(),
                        })
                    } else {
                        Ok(LvmCommandOutput {
                            status_code: 5,
                            stdout: String::new(),
                            stderr: format!("Failed to find thin_id for \"{target}\""),
                        })
                    }
                } else if self.existing_lvs.lock().unwrap().contains(lv) {
                    Ok(LvmCommandOutput {
                        status_code: 0,
                        stdout: format!("  {lv}\n"),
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
                let lv_name = args
                    .windows(2)
                    .find_map(|w| (w[0] == "-n" || w[0] == "--name").then(|| w[1].clone()))
                    .unwrap_or_default();
                self.existing_lvs.lock().unwrap().insert(lv_name);
                Ok(LvmCommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                })
            }
            LvmBinary::LvRemove => {
                let target = args.last().map(String::as_str).unwrap_or("");
                let lv = target.split('/').nth(1).unwrap_or("");
                let removed = self.existing_lvs.lock().unwrap().remove(lv);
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
            LvmBinary::LvResize | LvmBinary::DmSetup => Ok(LvmCommandOutput {
                status_code: 0,
                stdout: String::new(),
                stderr: String::new(),
            }),
            LvmBinary::ThinDelta => Ok(LvmCommandOutput {
                status_code: 0,
                stdout: self.thin_delta_stdout.lock().unwrap().clone(),
                stderr: String::new(),
            }),
        }
    }
}

#[test]
fn pool_spec_and_lvm_name_sanitization_fail_closed() {
    let valid = DmThinConfig::parse_pool_spec("cw-vg0/thinpool_0").expect("valid pool spec");
    assert_eq!(valid.vg_name, "cw-vg0");
    assert_eq!(valid.pool_name, "thinpool_0");
    assert_eq!(valid.pool_target(), "cw-vg0/thinpool_0");
    assert_eq!(valid.vg_dev_dir(), PathBuf::from("/dev/cw-vg0"));

    // Reject shell injection, CLI flag injection, traversal, reserved LVM names, and malformed specs.
    for bad in [
        "",
        "no-slash",
        "a/b/c",
        "/thinpool",
        "vg/",
        "-vg/thinpool",
        "vg/-thinpool",
        "vg;rm -rf /",
        "vg/$(id)",
        "vg/pool`id`",
        "vg/pool|cat",
        "vg/pool&bg",
        "vg/pool name",
        "vg/pool\nname",
        "vg/pool\0name",
        "../etc/passwd",
        "vg/..pool",
        "vg/snapshot",
        "vg/pvmove",
        "vg/pool_tdata",
        "vg/pool_tmeta",
        "vg/pool_corig",
    ] {
        assert!(
            DmThinConfig::parse_pool_spec(bad).is_err(),
            "expected invalid pool spec {bad:?} to be rejected"
        );
    }

    // Long 64-char vm_id must hash-truncate into a valid <=64-char LV name.
    let long_id = format!("sbx-{}", "a".repeat(60));
    let lv = vm_lv_name(&long_id).expect("bounded long vm lv name");
    assert!(lv.len() <= MAX_LVM_NAME_LEN);
    assert!(lv.starts_with("cw-vm-"));
    validate_lvm_name(&lv, "lv").expect("derived LV name must pass strict validation");
}

#[test]
fn dm_thin_provisions_fresh_clones_template_reuses_existing_and_removes_idempotently() {
    let config = DmThinConfig::parse_pool_spec("cw-vg/thinpool").unwrap();
    let exec = MockLvmExecutor::with_existing(&["cw-tpl-20g"]);
    let pool = DmThinPool::with_executor(config, Arc::clone(&exec) as Arc<dyn LvmCommandExecutor>)
        .without_host_device_permissions();

    // 1. Fresh LV when no matching template exists (30G).
    let fresh = pool
        .ensure_vm_volume("sandbox-fresh", 30, 200_000, 200_000)
        .expect("provision fresh thin LV");
    assert_eq!(fresh.lv_name, "cw-vm-sandbox-fresh");
    assert_eq!(
        fresh.device_path,
        PathBuf::from("/dev/cw-vg/cw-vm-sandbox-fresh")
    );
    assert!(!fresh.cloned_from_template);
    assert!(!fresh.reused_existing);
    assert!(exec.has_lv("cw-vm-sandbox-fresh"));

    let calls = exec.calls();
    let create_call = calls
        .iter()
        .find(|(bin, _)| *bin == LvmBinary::LvCreate)
        .expect("lvcreate called");
    assert_eq!(
        create_call.1,
        vec![
            "--yes",
            "--type",
            "thin",
            "-V",
            "30G",
            "-T",
            "cw-vg/thinpool",
            "-n",
            "cw-vm-sandbox-fresh",
        ]
    );

    // 2. Instant O(1) CoW thin-snapshot clone when template LV `cw-tpl-20g` exists.
    let cloned = pool
        .ensure_vm_volume("sandbox-tpl", 20, 200_001, 200_001)
        .expect("clone from template thin LV");
    assert!(cloned.cloned_from_template);
    assert!(!cloned.reused_existing);
    let clone_call = exec
        .calls()
        .into_iter()
        .rev()
        .find(|(bin, _)| *bin == LvmBinary::LvCreate)
        .expect("snapshot lvcreate called");
    assert_eq!(
        clone_call.1,
        vec![
            "--yes",
            "--snapshot",
            "--ignoreactivationskip",
            "--activate",
            "y",
            "--name",
            "cw-vm-sandbox-tpl",
            "cw-vg/cw-tpl-20g",
        ]
    );

    // 3. Reusing an existing LV (stop -> start resume) issues zero lvcreate calls.
    let before_count = exec.calls().len();
    let reused = pool
        .ensure_vm_volume("sandbox-fresh", 30, 200_000, 200_000)
        .expect("reuse existing LV");
    assert!(reused.reused_existing);
    assert!(!reused.cloned_from_template);
    let after_calls = exec.calls();
    assert!(
        after_calls[before_count..]
            .iter()
            .all(|(bin, _)| *bin == LvmBinary::Lvs),
        "reusing existing LV must not invoke lvcreate"
    );

    // 4. Snapshot VM (read-only) and instant CoW clone into a new VM.
    let snap_dev = pool
        .snapshot_vm("sandbox-fresh", "snap-1", true)
        .expect("snapshot vm");
    assert_eq!(snap_dev, PathBuf::from("/dev/cw-vg/cw-snap-snap-1"));
    let snap_call = exec
        .calls()
        .into_iter()
        .rev()
        .find(|(bin, _)| *bin == LvmBinary::LvCreate)
        .expect("ro snapshot lvcreate");
    assert!(snap_call.1.windows(2).any(|w| w == ["--permission", "r"]));

    let forked = pool
        .clone_from_snapshot("snap-1", "sandbox-fork", 30, 200_002, 200_002)
        .expect("clone from snapshot");
    assert_eq!(
        forked.device_path,
        PathBuf::from("/dev/cw-vg/cw-vm-sandbox-fork")
    );
    assert!(forked.cloned_from_template);

    // 5. Grow-only resize.
    pool.resize_vm_volume("sandbox-fresh", 30, 60)
        .expect("grow LV");
    assert!(
        pool.resize_vm_volume("sandbox-fresh", 60, 60).is_err(),
        "equal size must fail closed"
    );
    assert!(
        pool.resize_vm_volume("sandbox-fresh", 60, 40).is_err(),
        "shrink must fail closed"
    );

    // 6. Remove is idempotent when already absent.
    pool.remove_vm_volume("sandbox-fresh").expect("remove LV");
    assert!(!exec.has_lv("cw-vm-sandbox-fresh"));
    pool.remove_vm_volume("sandbox-fresh")
        .expect("idempotent second remove");
}

#[test]
fn disk_io_limits_default_to_600_mib_and_parse_overrides_fail_closed() {
    let defaults = parse_disk_io_limits(None, None).expect("default limits");
    assert_eq!(defaults.max_bw_bytes_per_sec, 600 * 1024 * 1024);
    assert_eq!(
        defaults.max_bw_bytes_per_sec,
        DEFAULT_DISK_MAX_BW_BYTES_PER_SEC
    );
    assert_eq!(defaults.max_iops, 3_000);
    assert!(DEFAULT_DISK_RATE_LIMITER_ARGS.contains("bw_size=629145600"));

    let custom = parse_disk_io_limits(Some("1024"), Some("12000")).expect("custom limits");
    assert_eq!(custom.max_bw_bytes_per_sec, 1024 * 1024 * 1024);
    assert_eq!(custom.max_iops, 12_000);

    // Out-of-bounds and malformed values fail closed.
    assert!(parse_disk_io_limits(Some("0"), None).is_err());
    assert!(parse_disk_io_limits(Some("999999"), None).is_err());
    assert!(parse_disk_io_limits(Some("not-a-num"), None).is_err());
    assert!(parse_disk_io_limits(None, Some("10")).is_err());
    assert!(parse_disk_io_limits(None, Some("999999")).is_err());
}

#[test]
fn cloud_hypervisor_args_enable_direct_io_uring_and_600_mib_limiter_for_block_disks() {
    let spec = VmmLaunchSpec {
        vm_id: "sbx-dmthin".into(),
        vm_state_dir: PathBuf::from("/var/lib/cw-metal-worker/vms/sbx-dmthin"),
        uid_slot: UidSlot {
            slot_index: 0,
            uid: DEFAULT_UID_BASE,
            gid: DEFAULT_UID_BASE,
        },
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ColdBoot,
        kernel_path: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
        disk_path: PathBuf::from("/dev/cw-vg/cw-vm-sbx-dmthin"),
        snapshot_dir: None,
        netns_path: None,
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    };

    let built =
        CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &spec).expect("build");
    let disk_arg = built
        .args
        .windows(2)
        .find_map(|w| (w[0] == "--disk").then(|| w[1].as_str()))
        .expect("--disk arg");
    assert!(disk_arg.contains("path=/dev/cw-vg/cw-vm-sbx-dmthin"));
    assert!(disk_arg.contains("direct=on"));
    assert!(!disk_arg.contains("disable_io_uring"));
    assert!(disk_arg.contains("sparse=on"));
    assert!(disk_arg.contains("bw_size=629145600"));

    // File-backed fallback does not force direct=on.
    let mut file_spec = spec;
    file_spec.disk_path = PathBuf::from("/var/lib/cw-metal-worker/vms/sbx-dmthin/disk.raw");
    let file_built = CloudHypervisorArgs::build(Path::new("/usr/bin/cloud-hypervisor"), &file_spec)
        .expect("file-backed build");
    let file_disk_arg = file_built
        .args
        .windows(2)
        .find_map(|w| (w[0] == "--disk").then(|| w[1].as_str()))
        .expect("--disk arg");
    assert!(!file_disk_arg.contains("direct=on"));
    assert!(file_disk_arg.contains("bw_size=629145600"));
}

#[test]
fn admission_gate_admits_configured_dm_thin_vg_and_refuses_escapes() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-dmthin-test".into(),
        state_root: dir.path().join("state"),
        kernel_path: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 32,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };
    let policy = VmAdmissionPolicy::from_worker_config(&cfg, false)
        .with_trusted_dm_thin_vg_dir(PathBuf::from("/dev/cw-vg"));
    let gate = VmAdmissionGate::new(policy).unwrap();

    let vm_state_dir = cfg.state_root.join("vms").join("sbx-1");
    let uid_slot = UidSlot {
        slot_index: 0,
        uid: DEFAULT_UID_BASE,
        gid: DEFAULT_UID_BASE,
    };
    let resources = VmResources {
        vcpus: 2,
        memory_mib: 2048,
        disk_gib: 20,
    };
    let cgroup = crate::cgroup::CgroupHandle {
        path: PathBuf::from("/sys/fs/cgroup/cw-metal-worker.slice/vm-sbx-1"),
        cpu_quota_us: 200_000,
        cpu_period_us: crate::cgroup::DEFAULT_CPU_PERIOD_US,
        memory_max_bytes: crate::cgroup::cgroup_memory_max_bytes(resources.memory_mib),
        pids_max: crate::cgroup::DEFAULT_VMM_PIDS_MAX,
    };

    let make_spec = |disk_path: PathBuf| VmmLaunchSpec {
        vm_id: "sbx-1".into(),
        vm_state_dir: vm_state_dir.clone(),
        uid_slot,
        resources,
        launch_mode: LaunchMode::ColdBoot,
        kernel_path: cfg.kernel_path.clone(),
        disk_path,
        snapshot_dir: None,
        netns_path: None,
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    };

    let io_limits = DiskIoLimits::default();
    let ok_spec = make_spec(PathBuf::from("/dev/cw-vg/cw-vm-sbx-1"));
    let ok_posture = CloudHypervisorArgs::derive_confinement_posture(
        Path::new("/usr/bin/cloud-hypervisor"),
        &ok_spec,
        Some(io_limits),
    );
    let ok_req = VmAdmissionRequest::for_launch(
        &cfg.node_name,
        "org-1",
        &ok_spec,
        &cgroup,
        io_limits,
        ok_posture,
    );
    gate.admit(&ok_req)
        .expect("configured dm-thin LV must be admitted");

    // Wrong VG must be denied.
    let wrong_vg_spec = make_spec(PathBuf::from("/dev/other-vg/cw-vm-sbx-1"));
    let wrong_vg_req = VmAdmissionRequest::for_launch(
        &cfg.node_name,
        "org-1",
        &wrong_vg_spec,
        &cgroup,
        io_limits,
        ok_posture,
    );
    assert!(gate.admit(&wrong_vg_req).is_err());
    assert!(
        gate.metrics().count(
            crate::admission::AdmissionResult::Deny,
            AdmissionDenyReason::UntrustedRootfsPath.as_str()
        ) >= 1
    );

    // Path traversal inside configured VG must be denied.
    let traversal_spec = make_spec(PathBuf::from("/dev/cw-vg/../sda"));
    let traversal_req = VmAdmissionRequest::for_launch(
        &cfg.node_name,
        "org-1",
        &traversal_spec,
        &cgroup,
        io_limits,
        ok_posture,
    );
    assert!(gate.admit(&traversal_req).is_err());
}

#[tokio::test]
async fn manager_provisions_and_cleans_up_dm_thin_lv_with_fallback_when_unconfigured() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = WorkerConfig {
        node_name: "metal-dmthin-mgr".into(),
        state_root: dir.path().join("state"),
        kernel_path: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
        snapshot_root: dir.path().join("snapshots"),
        total_vcpus: 32,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: DEFAULT_UID_BASE,
    };

    let exec = MockLvmExecutor::with_existing(&["cw-snap-golden-1"]);
    let pool = Arc::new(
        DmThinPool::with_executor(
            DmThinConfig::parse_pool_spec("cw-vg/thinpool").unwrap(),
            Arc::clone(&exec) as Arc<dyn LvmCommandExecutor>,
        )
        .without_host_device_permissions(),
    );

    let manager = MetalVmManager::new(
        cfg.clone(),
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::new()),
    )
    .unwrap()
    .with_dm_thin_pool(Arc::clone(&pool));

    let req = CreateVmRequest {
        vm_id: "sbx-dmthin-1".into(),
        environment_id: "env-1".into(),
        organization_id: "org-1".into(),
        claim_uid: "claim-1".into(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "daemon-tok-1".into(),
        egress_token: "egress-tok-1".into(),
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
    };
    manager.create_vm(req).await.expect("create dm-thin VM");
    assert!(exec.has_lv("cw-vm-sbx-dmthin-1"));

    // Golden snapshot fork clones instantaneously from `cw-snap-golden-1`.
    let fork_req = CreateVmRequest {
        vm_id: "sbx-dmthin-fork".into(),
        environment_id: "env-2".into(),
        organization_id: "org-1".into(),
        claim_uid: "claim-2".into(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::GoldenSnapshotFork {
            snapshot_id: "golden-1".into(),
        },
        daemon_token: "daemon-tok-2".into(),
        egress_token: "egress-tok-2".into(),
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
    };
    manager
        .create_vm(fork_req)
        .await
        .expect("fork dm-thin VM from snapshot");
    assert!(exec.has_lv("cw-vm-sbx-dmthin-fork"));

    manager
        .destroy_vm("sbx-dmthin-1")
        .await
        .expect("destroy dm-thin VM");
    assert!(!exec.has_lv("cw-vm-sbx-dmthin-1"));
    manager
        .destroy_vm("sbx-dmthin-fork")
        .await
        .expect("destroy forked dm-thin VM");
    assert!(!exec.has_lv("cw-vm-sbx-dmthin-fork"));

    // Clean fallback when dm-thin is NOT configured (no LVM commands invoked).
    let file_manager = MetalVmManager::new(
        WorkerConfig {
            state_root: dir.path().join("state-file"),
            ..cfg
        },
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        Arc::new(InProcessVmmBackend::new()),
    )
    .unwrap();
    let calls_before = exec.calls().len();
    file_manager
        .create_vm(CreateVmRequest {
            vm_id: "sbx-file-1".into(),
            environment_id: "env-3".into(),
            organization_id: "org-1".into(),
            claim_uid: "claim-3".into(),
            operation_generation: 1,
            resources: VmResources {
                vcpus: 2,
                memory_mib: 2048,
                disk_gib: 20,
            },
            launch_mode: LaunchMode::ColdBoot,
            daemon_token: "daemon-tok-3".into(),
            egress_token: "egress-tok-3".into(),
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
        .expect("create file-backed fallback VM");
    assert_eq!(exec.calls().len(), calls_before);
}

#[test]
fn dm_thin_golden_volume_lifecycle_captures_publishes_clones_and_evicts() {
    assert!(golden_lv_name("short").is_err());
    assert!(golden_lv_name(&"z".repeat(64)).is_err());
    let digest = format!("{}{}", "ab".repeat(12), "0".repeat(40));
    let expected_golden_lv = golden_lv_name(&digest).unwrap();
    assert_eq!(expected_golden_lv, format!("cw-gld-{}", "ab".repeat(12)));

    let cfg = DmThinConfig::parse_pool_spec("cw-vg/thinpool").unwrap();
    let exec = Arc::new(MockLvmExecutor::default());
    let pool = DmThinPool::with_executor(cfg, exec.clone()).without_host_device_permissions();

    // 1. Capture temporary golden LV.
    let cap = pool
        .ensure_golden_capture_volume(7, 36, 220_007, 220_007)
        .unwrap();
    assert_eq!(cap.lv_name, "cw-gldcap-7");
    assert!(exec.has_lv("cw-gldcap-7"));

    // 2. Publish read-only golden LV and clean up temporary capture LV.
    let published = pool.publish_golden_volume(&cap.lv_name, &digest).unwrap();
    assert_eq!(
        published,
        PathBuf::from(format!("/dev/cw-vg/{expected_golden_lv}"))
    );
    assert!(pool.golden_volume_exists(&digest).unwrap());
    assert!(!exec.has_lv("cw-gldcap-7"));
    let publish_call = exec
        .calls()
        .into_iter()
        .find(|(bin, args)| *bin == LvmBinary::LvCreate && args.contains(&expected_golden_lv))
        .expect("publish lvcreate call");
    assert!(publish_call.1.contains(&"--permission".to_owned()));
    assert!(publish_call.1.contains(&"r".to_owned()));

    // 3. O(1) CoW clone into a fresh VM LV.
    let vm_vol = pool
        .clone_from_golden_volume(&digest, "sbx-oci-fast", 36, 200_001, 200_001)
        .unwrap();
    assert_eq!(vm_vol.lv_name, "cw-vm-sbx-oci-fast");
    assert!(vm_vol.cloned_from_template);
    assert!(exec.has_lv("cw-vm-sbx-oci-fast"));

    // 4. Evict golden LV cleanly.
    pool.remove_golden_volume(&digest).unwrap();
    assert!(!pool.golden_volume_exists(&digest).unwrap());
}

#[test]
fn dm_thin_delta_xml_reserves_and_releases_metadata_snap_even_on_failure() {
    let cfg = DmThinConfig::parse_pool_spec("cw-vg/thin-pool").unwrap();
    let exec = Arc::new(MockLvmExecutor::default());
    exec.thin_ids.lock().unwrap().insert("cw-mig-abc".into(), 7);
    exec.thin_ids
        .lock()
        .unwrap()
        .insert("cw-mig2-abc".into(), 11);
    *exec.thin_delta_stdout.lock().unwrap() =
        "<superblock data_block_size=\"128\"><diff left=\"7\" right=\"11\"><different begin=\"1\" length=\"2\"/></diff></superblock>"
            .to_owned();

    let pool = DmThinPool::with_executor(cfg, exec.clone()).without_host_device_permissions();
    assert_eq!(pool.pool_dm_name(), "cw--vg-thin--pool-tpool");
    assert_eq!(
        pool.pool_metadata_device_path(),
        PathBuf::from("/dev/mapper/cw--vg-thin--pool_tmeta")
    );

    let xml = pool
        .thin_delta_xml("cw-mig-abc", "cw-mig2-abc")
        .expect("thin_delta_xml");
    assert!(xml.contains("<different begin=\"1\" length=\"2\"/>"));

    let calls = exec.calls();
    assert!(calls.iter().any(|(bin, args)| {
        *bin == LvmBinary::DmSetup
            && args
                == &[
                    "message",
                    "cw--vg-thin--pool-tpool",
                    "0",
                    "reserve_metadata_snap",
                ]
    }));
    assert!(calls.iter().any(|(bin, args)| {
        *bin == LvmBinary::ThinDelta
            && args
                == &[
                    "--metadata-snap",
                    "--thin1",
                    "7",
                    "--thin2",
                    "11",
                    "/dev/mapper/cw--vg-thin--pool_tmeta",
                ]
    }));
    assert!(calls.iter().any(|(bin, args)| {
        *bin == LvmBinary::DmSetup
            && args
                == &[
                    "message",
                    "cw--vg-thin--pool-tpool",
                    "0",
                    "release_metadata_snap",
                ]
    }));

    // Verify metadata snapshot is STILL released when thin_delta fails.
    exec.calls.lock().unwrap().clear();
    *exec.fail_next.lock().unwrap() = Some((LvmBinary::ThinDelta, 1, "boom".into()));
    assert!(pool.thin_delta_xml("cw-mig-abc", "cw-mig2-abc").is_err());
    let fail_calls = exec.calls();
    assert!(fail_calls.iter().any(|(bin, args)| {
        *bin == LvmBinary::DmSetup
            && args
                == &[
                    "message",
                    "cw--vg-thin--pool-tpool",
                    "0",
                    "release_metadata_snap",
                ]
    }));
}

#[test]
fn dm_thin_delta_xml_serializes_concurrent_metadata_snap_reservations_across_pool_clones() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct StrictSingleSnapExecutor {
        active_snaps: AtomicUsize,
        max_concurrent_snaps: AtomicUsize,
    }

    impl LvmCommandExecutor for StrictSingleSnapExecutor {
        fn run(&self, binary: LvmBinary, args: &[String]) -> Result<LvmCommandOutput, WorkerError> {
            match binary {
                LvmBinary::Lvs => Ok(LvmCommandOutput {
                    status_code: 0,
                    stdout: "7\n".to_owned(),
                    stderr: String::new(),
                }),
                LvmBinary::DmSetup if args.iter().any(|a| a == "reserve_metadata_snap") => {
                    let now = self.active_snaps.fetch_add(1, Ordering::SeqCst) + 1;
                    self.max_concurrent_snaps.fetch_max(now, Ordering::SeqCst);
                    if now > 1 {
                        return Ok(LvmCommandOutput {
                            status_code: 1,
                            stdout: String::new(),
                            stderr: "device-mapper: message ioctl failed: Device or resource busy"
                                .to_owned(),
                        });
                    }
                    Ok(LvmCommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                LvmBinary::DmSetup if args.iter().any(|a| a == "release_metadata_snap") => {
                    self.active_snaps.fetch_sub(1, Ordering::SeqCst);
                    Ok(LvmCommandOutput {
                        status_code: 0,
                        stdout: String::new(),
                        stderr: String::new(),
                    })
                }
                LvmBinary::ThinDelta => {
                    std::thread::sleep(std::time::Duration::from_millis(15));
                    Ok(LvmCommandOutput {
                        status_code: 0,
                        stdout: "<superblock data_block_size=\"128\"/>".to_owned(),
                        stderr: String::new(),
                    })
                }
                _ => Ok(LvmCommandOutput {
                    status_code: 0,
                    stdout: String::new(),
                    stderr: String::new(),
                }),
            }
        }
    }

    let exec = Arc::new(StrictSingleSnapExecutor {
        active_snaps: AtomicUsize::new(0),
        max_concurrent_snaps: AtomicUsize::new(0),
    });
    let cfg = DmThinConfig::parse_pool_spec("cw-vg/thin-pool").unwrap();
    let pool = DmThinPool::with_executor(cfg, exec.clone()).without_host_device_permissions();

    let handles: Vec<_> = (0..4)
        .map(|i| {
            let p = pool.clone();
            std::thread::spawn(move || {
                p.thin_delta_xml(&format!("cw-mig-{i}"), &format!("cw-mig2-{i}"))
            })
        })
        .collect();

    for handle in handles {
        let xml = handle
            .join()
            .expect("thread panicked")
            .expect("serialized thin_delta_xml must not collide with EBUSY");
        assert!(xml.contains("data_block_size"));
    }
    assert_eq!(exec.max_concurrent_snaps.load(Ordering::SeqCst), 1);
    assert_eq!(exec.active_snaps.load(Ordering::SeqCst), 0);
}
