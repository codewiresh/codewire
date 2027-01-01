#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::Command;

use codewire_metal_worker::confidential::ConfidentialVmmSpec;
use codewire_metal_worker::types::{LaunchMode, VmResources};
use codewire_metal_worker::uid_pool::UidSlot;
use codewire_metal_worker::vmm::{
    CloudHypervisorArgs, DiskIoLimits, VmmExtraVolume, VmmLaunchSpec, virtio_blk_num_queues,
};

const SAMPLE_HOST_DATA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Exact Cloud Hypervisor v55.0 `--disk` option keys (from `cloud-hypervisor
/// v55.0.0 --help` / `vmm/src/config.rs`). Notably excludes `disable_io_uring`.
const CH_V55_DISK_KEYS: &[&str] = &[
    "path",
    "readonly",
    "direct",
    "iommu",
    "num_queues",
    "queue_size",
    "vhost_user",
    "socket",
    "bw_size",
    "bw_one_time_burst",
    "bw_refill_time",
    "bw_burst_rate",
    "bw_burst_seconds",
    "bw_burst_recharge_seconds",
    "ops_size",
    "ops_one_time_burst",
    "ops_refill_time",
    "ops_burst_rate",
    "ops_burst_seconds",
    "ops_burst_recharge_seconds",
    "id",
    "pci_segment",
    "pci_device_id",
    "rate_limit_group",
    "queue_affinity",
    "serial",
    "backing_files",
    "sparse",
    "image_type",
    "lock_granularity",
    "guest_block_size",
];

fn base_spec(launch_mode: LaunchMode) -> VmmLaunchSpec {
    VmmLaunchSpec {
        vm_id: "vm-contract-test".to_owned(),
        vm_state_dir: PathBuf::from("/var/lib/cw-metal/vm-contract-test"),
        uid_slot: UidSlot {
            slot_index: 1,
            uid: 200_001,
            gid: 200_001,
        },
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode,
        kernel_path: PathBuf::from("/opt/codewire/runtime/vmlinux"),
        disk_path: PathBuf::from("/var/lib/cw-metal/vm-contract-test/state.raw"),
        snapshot_dir: Some(PathBuf::from("/var/lib/cw-metal/vm-contract-test/snapshot")),
        netns_path: None,
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

fn all_metal_worker_command_vectors() -> Vec<(&'static str, Vec<String>)> {
    let ch = Path::new("/opt/codewire/runtime/artifacts/cloud-hypervisor");
    let mut cases = Vec::new();

    // 1. Standard ColdBoot (file-backed, inline rate limiter).
    let cold_file = CloudHypervisorArgs::build(ch, &base_spec(LaunchMode::ColdBoot)).unwrap();
    cases.push(("cold_boot_file_inline_limiter", cold_file.args));

    // 2. Standard ColdBoot (dm-thin block device, inline rate limiter).
    let mut dm_thin_spec = base_spec(LaunchMode::ColdBoot);
    dm_thin_spec.disk_path = PathBuf::from("/dev/cw-vg/cw-vm-contract");
    let cold_dm_thin = CloudHypervisorArgs::build(ch, &dm_thin_spec).unwrap();
    cases.push(("cold_boot_dm_thin_inline_limiter", cold_dm_thin.args));

    // 2b. Universal warm standby (1 vCPU boot, max=32 -> num_queues=1).
    let mut standby_1vcpu = base_spec(LaunchMode::ColdBoot);
    standby_1vcpu.resources.vcpus = 1;
    let standby_built = CloudHypervisorArgs::build(ch, &standby_1vcpu).unwrap();
    cases.push(("warm_standby_1vcpu_mq1", standby_built.args));

    // 2c. Multi-vCPU ColdBoot (8 vCPUs -> num_queues=4 clamped) with extra volume.
    let mut cold_8vcpu = dm_thin_spec.clone();
    cold_8vcpu.resources.vcpus = 8;
    cold_8vcpu.extra_volumes = vec![VmmExtraVolume {
        volume_id: "vol-contract-0".to_owned(),
        host_path: PathBuf::from("/var/lib/cw-metal/volumes/vol-contract-0.raw"),
        serial: "CWVOL0".to_owned(),
        mount_path: "/mnt/data".to_owned(),
        read_only: false,
        direct_io: true,
    }];
    let cold_8vcpu_built = CloudHypervisorArgs::build(ch, &cold_8vcpu).unwrap();
    cases.push(("cold_boot_8vcpu_mq4_with_volume", cold_8vcpu_built.args));

    // 3. Standard ColdBoot with explicit `--rate-limit-group`.
    let cold_rlg =
        CloudHypervisorArgs::build_with_io_limits(ch, &dm_thin_spec, DiskIoLimits::default())
            .unwrap();
    cases.push(("cold_boot_dm_thin_rate_limit_group", cold_rlg.args));

    // 4. Confidential AMD SEV-SNP ColdBoot (inline rate limiter & rate-limit-group).
    let mut sev_spec = base_spec(LaunchMode::ColdBoot);
    sev_spec.confidential = Some(ConfidentialVmmSpec {
        igvm_path: PathBuf::from("/opt/codewire/runtime/stage0.igvm"),
        host_data_hex: SAMPLE_HOST_DATA.to_owned(),
        init_data_disk_path: PathBuf::from("/var/lib/cw-metal/vm-contract-test/init-data.raw"),
    });
    let sev_inline = CloudHypervisorArgs::build(ch, &sev_spec).unwrap();
    cases.push(("confidential_sev_snp_inline_limiter", sev_inline.args));
    let sev_rlg =
        CloudHypervisorArgs::build_with_io_limits(ch, &sev_spec, DiskIoLimits::default()).unwrap();
    cases.push(("confidential_sev_snp_rate_limit_group", sev_rlg.args));

    // 5. CaptureRestore cold boot.
    let capture_restore = CloudHypervisorArgs::build(
        ch,
        &base_spec(LaunchMode::CaptureRestore {
            capture_name: "snap-1".to_owned(),
            restore_generation: Some(1),
        }),
    )
    .unwrap();
    cases.push(("capture_restore", capture_restore.args));

    // 6. GoldenSnapshotFork (`--restore ...`).
    let golden_fork = CloudHypervisorArgs::build(
        ch,
        &base_spec(LaunchMode::GoldenSnapshotFork {
            snapshot_id: "tmpl-1".to_owned(),
        }),
    )
    .unwrap();
    cases.push(("golden_snapshot_fork", golden_fork.args));

    // 7. ReceiveMigration (bare confined VMM).
    let recv_mig =
        CloudHypervisorArgs::build(ch, &base_spec(LaunchMode::ReceiveMigration)).unwrap();
    cases.push(("receive_migration", recv_mig.args));

    // 8. UffdLazyWake (bare confined VMM).
    let uffd = CloudHypervisorArgs::build(
        ch,
        &base_spec(LaunchMode::UffdLazyWake {
            snapshot_id: "snap-uffd".to_owned(),
            peer_worker_url: None,
            r2_source: None,
        }),
    )
    .unwrap();
    cases.push(("uffd_lazy_wake", uffd.args));

    cases
}

fn validate_disk_option_keys(args: &[String]) -> Result<(), String> {
    for pair in args.windows(2) {
        if pair[0] == "--disk" {
            for part in pair[1].split(',') {
                let (key, val) = part
                    .split_once('=')
                    .ok_or_else(|| format!("malformed --disk token {part:?} in {:?}", pair[1]))?;
                if !CH_V55_DISK_KEYS.contains(&key) {
                    return Err(format!("unknown Cloud Hypervisor v55.0 --disk key {key:?}"));
                }
                if val.is_empty() {
                    return Err(format!("empty value for --disk key {key:?}"));
                }
            }
        }
    }
    Ok(())
}

fn discover_ch_v55_binary() -> Option<PathBuf> {
    if let Ok(explicit) = std::env::var("CODEWIRE_CLOUD_HYPERVISOR_BIN")
        && !explicit.trim().is_empty()
    {
        let path = PathBuf::from(explicit);
        assert!(
            is_ch_v55(&path),
            "CODEWIRE_CLOUD_HYPERVISOR_BIN ({}) is not Cloud Hypervisor v55.0",
            path.display()
        );
        return Some(path);
    }
    let mut candidates = Vec::new();
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            candidates.push(dir.join("cloud-hypervisor"));
        }
    }
    if let Ok(xdg_cache) = std::env::var("XDG_CACHE_HOME")
        && !xdg_cache.trim().is_empty()
    {
        candidates.push(
            PathBuf::from(xdg_cache).join("codewire/local-vmm-v1/artifacts/cloud-hypervisor"),
        );
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        candidates.push(
            PathBuf::from(home).join(".cache/codewire/local-vmm-v1/artifacts/cloud-hypervisor"),
        );
    }
    candidates.push(PathBuf::from(
        "/opt/codewire/runtime/artifacts/cloud-hypervisor",
    ));
    candidates
        .into_iter()
        .find(|path| path.is_file() && is_ch_v55(path))
}

fn is_ch_v55(binary: &Path) -> bool {
    let Ok(output) = Command::new(binary).arg("--version").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let version = String::from_utf8_lossy(&output.stdout);
    matches!(
        version.trim(),
        "cloud-hypervisor v55.0" | "cloud-hypervisor v55.0.0"
    )
}

fn probe_real_binary(binary: &Path, args: &[String]) -> Result<(), String> {
    let mut probe = Vec::with_capacity(args.len());
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == "--api-socket" && idx + 1 < args.len() {
            probe.push("--api-socket".to_owned());
            let replacement = if args[idx + 1].starts_with("path=") {
                "path=/nonexistent/cw-ch-cli-contract/api.sock".to_owned()
            } else {
                "/nonexistent/cw-ch-cli-contract/api.sock".to_owned()
            };
            probe.push(replacement);
            idx += 2;
            continue;
        }
        if args[idx] == "--landlock-rules" && idx + 1 < args.len() {
            probe.push("--landlock-rules".to_owned());
            let rewritten = args[idx + 1]
                .split(',')
                .map(|part| {
                    if part.starts_with("path=") {
                        "path=/tmp"
                    } else {
                        part
                    }
                })
                .collect::<Vec<_>>()
                .join(",");
            probe.push(rewritten);
            idx += 2;
            continue;
        }
        probe.push(args[idx].clone());
        idx += 1;
    }

    let output = Command::new(binary)
        .args(&probe)
        .output()
        .map_err(|err| format!("failed to run {}: {err}", binary.display()))?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    for marker in [
        "Error parsing config",
        "Error parsing restore",
        "Error parsing --",
        "Unknown option:",
        "error: unexpected argument",
        "error: invalid value",
        "error: a value is required",
    ] {
        if combined.contains(marker) {
            return Err(format!("real cloud-hypervisor parse failure: {combined}"));
        }
    }
    if !combined.contains("CreateApiServerSocket") && !combined.contains("StartVmmThread") {
        return Err(format!(
            "real cloud-hypervisor did not reach CreateApiServerSocket: {combined}"
        ));
    }
    Ok(())
}

#[test]
fn all_metal_worker_cloud_hypervisor_args_match_v55_contract_and_real_binary() {
    let cases = all_metal_worker_command_vectors();
    let binary = discover_ch_v55_binary();

    for (name, args) in &cases {
        validate_disk_option_keys(args)
            .unwrap_or_else(|err| panic!("case {name} failed --disk key contract: {err}"));

        #[cfg(feature = "hosted-guest")]
        codewire_local_vmm::cloud_hypervisor::cli_contract::validate_args(args)
            .unwrap_or_else(|err| panic!("case {name} failed full v55.0 CLI contract: {err}"));

        if let Some(ref bin) = binary {
            probe_real_binary(bin, args).unwrap_or_else(|err| {
                panic!(
                    "real cloud-hypervisor ({}) rejected metal-worker case {name}: {err}",
                    bin.display()
                )
            });
        }
    }
}

#[test]
fn injected_disable_io_uring_is_rejected_on_metal_worker_args() {
    let ch = Path::new("/opt/codewire/runtime/artifacts/cloud-hypervisor");
    let mut args = CloudHypervisorArgs::build(ch, &base_spec(LaunchMode::ColdBoot))
        .unwrap()
        .args;
    let disk_idx = args
        .windows(2)
        .enumerate()
        .find_map(|(idx, pair)| (pair[0] == "--disk").then_some(idx + 1))
        .expect("ColdBoot must emit --disk");
    args[disk_idx].push_str(",disable_io_uring=off");

    let err = validate_disk_option_keys(&args).unwrap_err();
    assert!(
        err.contains("disable_io_uring"),
        "expected disable_io_uring error, got: {err}"
    );

    if let Some(bin) = discover_ch_v55_binary() {
        let bin_err = probe_real_binary(&bin, &args).unwrap_err();
        assert!(
            bin_err.contains("Unknown option: disable_io_uring"),
            "expected Unknown option: disable_io_uring from real binary, got: {bin_err}"
        );
    }
}

#[test]
fn virtio_blk_num_queues_matches_vcpus_clamped_to_4_and_standby_stays_compatible() {
    assert_eq!(virtio_blk_num_queues(0), 1);
    assert_eq!(virtio_blk_num_queues(1), 1);
    assert_eq!(virtio_blk_num_queues(2), 2);
    assert_eq!(virtio_blk_num_queues(3), 3);
    assert_eq!(virtio_blk_num_queues(4), 4);
    assert_eq!(virtio_blk_num_queues(8), 4);

    let ch = Path::new("/opt/codewire/runtime/artifacts/cloud-hypervisor");
    for (vcpus, expected) in [(1_u32, 1_u32), (2, 2), (4, 4), (8, 4)] {
        let mut spec = base_spec(LaunchMode::ColdBoot);
        spec.resources.vcpus = vcpus;
        spec.extra_volumes = vec![VmmExtraVolume {
            volume_id: "vol-mq".to_owned(),
            host_path: PathBuf::from("/var/lib/cw-metal/volumes/vol-mq.raw"),
            serial: "CWVOL0".to_owned(),
            mount_path: "/mnt/data".to_owned(),
            read_only: false,
            direct_io: true,
        }];
        let built = CloudHypervisorArgs::build(ch, &spec).unwrap();
        let disks: Vec<&str> = built
            .args
            .windows(2)
            .filter_map(|w| (w[0] == "--disk").then_some(w[1].as_str()))
            .collect();
        assert_eq!(disks.len(), 2);
        let needle = format!("num_queues={expected},");
        for disk in disks {
            assert!(
                disk.contains(&needle),
                "vcpus={vcpus} expected {needle} in --disk {disk}"
            );
        }
    }
}
