#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::path::PathBuf;

use codewire_local_vmm::artifact::CLOUD_HYPERVISOR_RELEASE;
use codewire_local_vmm::cloud_hypervisor::cli_contract::{
    CONTRACT_CLOUD_HYPERVISOR_RELEASE, CliContractError, discover_cloud_hypervisor_binary,
    validate_args, validate_os_args, verify_args_with_binary, verify_binary_help_matches_schema,
};
use codewire_local_vmm::cloud_hypervisor::{
    CloudHypervisorConfig, CommandSpec, ConfidentialSnpVmConfig, DiskRateLimiter,
    ExportCaptureVmConfig, ImageBuildVmConfig, OciPullVmConfig, VirtioFsConfig,
};
use codewire_vmm_guest_probe::hosted_control::{
    HostedDiskLayout, HostedEgressMode, HostedWorkspaceInit,
};

const SAMPLE_HOST_DATA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn base_standard_config() -> CloudHypervisorConfig {
    CloudHypervisorConfig {
        executable: PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
        kernel: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
        initramfs: PathBuf::from("/opt/codewire/runtime/artifacts/initramfs.cpio"),
        state_disk: PathBuf::from("/var/codewire/vm-1/state.raw"),
        state_disk_is_block: false,
        state_disk_direct: false,
        state_disk_io_uring: false,
        disk_rate_limiter: None,
        docker_disk: None,
        root_disk: Some(PathBuf::from("/var/codewire/vm-1/root.raw")),
        seed_disk: PathBuf::from("/var/codewire/vm-1/seed.raw"),
        setup_disk: None,
        cw_runtime_disk: None,
        image_disk: None,
        hosted_egress: None,
        hosted_workspace_init: None,
        hosted_disk_layout: HostedDiskLayout::Legacy,
        api_socket: PathBuf::from("/run/codewire/vm-1-api/api.sock"),
        event_monitor: PathBuf::from("/run/codewire/vm-1-event/event.sock"),
        vsock_socket: PathBuf::from("/run/codewire/vm-1-vsock/vsock.sock"),
        serial_log: PathBuf::from("/var/codewire/vm-1/serial.log"),
        vmm_log: PathBuf::from("/var/codewire/vm-1/vmm.log"),
        vsock_cid: 32,
        vcpus: 2,
        max_vcpus: None,
        memory_mib: 1024,
        memory_hotplug_mib: None,
        virtiofs: Vec::new(),
        checkpoint_dir: None,
        hotplug_volumes_dir: None,
        verbose_kernel_boot: false,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        erofs_layer_disks: Vec::new(),
    }
}

fn all_generated_command_vectors() -> Vec<(&'static str, Vec<String>)> {
    let mut cases = Vec::new();

    // 1. Local 3-disk standard VM.
    let local_3disk = base_standard_config().command().unwrap();
    cases.push((
        "local_standard_3disk",
        os_to_strings(local_3disk.arguments()),
    ));

    // 1b. Local 3-disk standard VM with opt-in nested KVM.
    let local_3disk_nested = base_standard_config()
        .with_nested_kvm(true)
        .command()
        .unwrap();
    cases.push((
        "local_standard_3disk_nested_kvm",
        os_to_strings(local_3disk_nested.arguments()),
    ));

    // 2. Hosted unified 1-disk on dm-thin block device with direct=on, io_uring flag
    //    retained for compatibility, custom DiskRateLimiter, balloon, hotplug, checkpoint.
    let mut hosted_dm_thin = base_standard_config();
    hosted_dm_thin.state_disk = PathBuf::from("/dev/cw-vg/cw-vm-contract");
    hosted_dm_thin.state_disk_is_block = true;
    hosted_dm_thin.state_disk_direct = true;
    hosted_dm_thin.state_disk_io_uring = true;
    hosted_dm_thin.disk_rate_limiter = Some(DiskRateLimiter::metal_default());
    hosted_dm_thin.root_disk = None;
    hosted_dm_thin.image_disk = Some(PathBuf::from("/var/codewire/images/base.raw"));
    hosted_dm_thin.cw_runtime_disk = Some(PathBuf::from("/opt/codewire/runtime/cw-runtime.raw"));
    hosted_dm_thin.hosted_egress = Some(HostedEgressMode::Broker);
    hosted_dm_thin.hosted_workspace_init = Some(HostedWorkspaceInit::Image);
    hosted_dm_thin.hosted_disk_layout = HostedDiskLayout::unified(SAMPLE_HOST_DATA).unwrap();
    hosted_dm_thin.max_vcpus = Some(8);
    hosted_dm_thin.memory_hotplug_mib = Some(2048);
    hosted_dm_thin.checkpoint_dir = Some(PathBuf::from("/var/codewire/vm-1/checkpoints"));
    let hosted_dm_thin_cmd = hosted_dm_thin.command().unwrap();
    cases.push((
        "hosted_unified_dm_thin_direct_hotplug_balloon",
        os_to_strings(hosted_dm_thin_cmd.arguments()),
    ));

    // 2b. Universal warm standby (boot=1, max=32 -> num_queues=1).
    let mut warm_standby = hosted_dm_thin.clone();
    warm_standby.vcpus = 1;
    warm_standby.max_vcpus = Some(32);
    let warm_standby_cmd = warm_standby.command().unwrap();
    cases.push((
        "hosted_universal_warm_standby_1vcpu_mq1",
        os_to_strings(warm_standby_cmd.arguments()),
    ));

    // 2c. Multi-vCPU cold boot (boot=8, max=32 -> num_queues=4 clamped) with extra volume.
    let mut cold_8vcpu = hosted_dm_thin.clone();
    cold_8vcpu.vcpus = 8;
    cold_8vcpu.max_vcpus = Some(32);
    cold_8vcpu.extra_volumes = vec![codewire_local_vmm::cloud_hypervisor::ExtraVolumeDisk {
        path: PathBuf::from("/var/codewire/volumes/vol-0.raw"),
        serial: "CWVOL0".to_owned(),
        mount_path: "/mnt/data".to_owned(),
        read_only: false,
        direct: true,
    }];
    let cold_8vcpu_cmd = cold_8vcpu.command().unwrap();
    cases.push((
        "hosted_cold_boot_8vcpu_mq4_with_volume",
        os_to_strings(cold_8vcpu_cmd.arguments()),
    ));

    // 3. Local VM with virtio-fs direct share and shared memory.
    let mut local_virtiofs = base_standard_config();
    local_virtiofs.state_disk_direct = true;
    local_virtiofs.state_disk_io_uring = true;
    local_virtiofs.virtiofs = vec![VirtioFsConfig {
        tag: "cw-direct-00".to_owned(),
        socket: PathBuf::from("/run/codewire/vm-1-fs/fs0.sock"),
    }];
    let local_virtiofs_cmd = local_virtiofs.command().unwrap();
    cases.push((
        "local_virtiofs_shared_memory_direct",
        os_to_strings(local_virtiofs_cmd.arguments()),
    ));

    // 4. Confidential AMD SEV-SNP VM.
    let sev_snp = ConfidentialSnpVmConfig {
        executable: PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
        igvm: PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm"),
        kernel: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinuz"),
        initramfs: PathBuf::from("/opt/codewire/runtime/artifacts/initramfs.cpio"),
        host_data_hex: SAMPLE_HOST_DATA.to_owned(),
        workspace_block_device: PathBuf::from("/dev/codewire-workspace"),
        init_data_disk: PathBuf::from("/codewire/run/init-data.raw"),
        seed_disk: Some(PathBuf::from("/codewire/run/seed.raw")),
        cw_runtime_disk: Some(PathBuf::from("/opt/codewire/runtime/cw-runtime.raw")),
        image_disk: Some(PathBuf::from("/image/image.raw")),
        hosted_workspace_init: Some(HostedWorkspaceInit::Image),
        api_socket: PathBuf::from("/run/codewire/snp-api/api.sock"),
        vsock_socket: PathBuf::from("/run/codewire/snp-vsock/vsock.sock"),
        vsock_cid: 42,
        vcpus: 4,
        memory_mib: 4096,
    }
    .command()
    .unwrap();
    cases.push(("confidential_sev_snp", os_to_strings(sev_snp.arguments())));

    // 5. Export capture helper VM.
    let export_capture = ExportCaptureVmConfig {
        executable: PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
        kernel: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
        initramfs: PathBuf::from("/opt/codewire/runtime/artifacts/initramfs.cpio"),
        seed_disk: PathBuf::from("/var/codewire/export/seed.raw"),
        state_disk: PathBuf::from("/var/codewire/export/state.raw"),
        api_socket: PathBuf::from("/run/codewire/export-api/api.sock"),
        vsock_socket: PathBuf::from("/run/codewire/export-vsock/vsock.sock"),
        vsock_cid: 43,
        vcpus: 2,
        memory_mib: 512,
    }
    .command()
    .unwrap();
    cases.push(("export_capture", os_to_strings(export_capture.arguments())));

    // 6. Image build helper VM.
    let image_build = ImageBuildVmConfig {
        executable: PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
        kernel: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
        initramfs: PathBuf::from("/opt/codewire/runtime/artifacts/initramfs.cpio"),
        seed_disk: PathBuf::from("/var/codewire/build/seed.raw"),
        setup_disk: PathBuf::from("/var/codewire/build/setup.raw"),
        image_disk: PathBuf::from("/var/codewire/build/image.raw"),
        api_socket: PathBuf::from("/run/codewire/build-api/api.sock"),
        vsock_socket: PathBuf::from("/run/codewire/build-vsock/vsock.sock"),
        vsock_cid: 44,
        vcpus: 4,
        memory_mib: 2048,
    }
    .command()
    .unwrap();
    cases.push(("image_build", os_to_strings(image_build.arguments())));

    // 7. OCI pull helper VM.
    let oci_pull = OciPullVmConfig {
        executable: PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
        kernel: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
        initramfs: PathBuf::from("/opt/codewire/runtime/artifacts/initramfs.cpio"),
        seed_disk: PathBuf::from("/var/codewire/pull/seed.raw"),
        cw_runtime_disk: PathBuf::from("/opt/codewire/runtime/cw-runtime.raw"),
        image_disk: PathBuf::from("/var/codewire/pull/image.raw"),
        api_socket: PathBuf::from("/run/codewire/pull-api/api.sock"),
        vsock_socket: PathBuf::from("/run/codewire/pull-vsock/vsock.sock"),
        vsock_cid: 45,
        vcpus: 2,
        memory_mib: 1024,
        snapshot_dir: None,
    }
    .command()
    .unwrap();
    cases.push(("oci_pull", os_to_strings(oci_pull.arguments())));

    // 8. OCI pull golden snapshot capture VM.
    let oci_pull_golden = OciPullVmConfig {
        executable: PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
        kernel: PathBuf::from("/opt/codewire/runtime/artifacts/vmlinux"),
        initramfs: PathBuf::from("/opt/codewire/runtime/artifacts/initramfs.cpio"),
        seed_disk: PathBuf::from("/var/codewire/pull/seed.raw"),
        cw_runtime_disk: PathBuf::from("/opt/codewire/runtime/cw-runtime.raw"),
        image_disk: PathBuf::from("/var/codewire/pull/image.raw"),
        api_socket: PathBuf::from("/run/codewire/pull-api/api.sock"),
        vsock_socket: PathBuf::from("/run/codewire/pull-vsock/vsock.sock"),
        vsock_cid: 46,
        vcpus: 4,
        memory_mib: 2048,
        snapshot_dir: Some(PathBuf::from("/var/codewire/pull/snapshot")),
    }
    .command()
    .unwrap();
    cases.push((
        "oci_pull_golden_capture",
        os_to_strings(oci_pull_golden.arguments()),
    ));

    // 9. Live-migration / same-node VMM-upgrade receiver (must include `--landlock`).
    let receive_migration = CommandSpec::receive_migration(
        PathBuf::from("/opt/codewire/runtime/artifacts/cloud-hypervisor"),
        std::path::Path::new("/run/codewire/vm-1-api/upgrade-api.sock"),
    )
    .unwrap();
    let recv_args = os_to_strings(receive_migration.arguments());
    assert!(
        recv_args.iter().any(|arg| arg == "--landlock"),
        "receive_migration must explicitly pass --landlock: {recv_args:?}"
    );
    cases.push(("receive_migration", recv_args));

    cases
}

fn os_to_strings(args: &[std::ffi::OsString]) -> Vec<String> {
    args.iter()
        .map(|arg| arg.to_str().expect("UTF-8 CLI arg").to_owned())
        .collect()
}

#[test]
fn all_local_vmm_commands_satisfy_pinned_cloud_hypervisor_v55_cli_contract() {
    assert_eq!(CONTRACT_CLOUD_HYPERVISOR_RELEASE, CLOUD_HYPERVISOR_RELEASE);

    let cases = all_generated_command_vectors();
    for (name, args) in &cases {
        validate_args(args).unwrap_or_else(|err| {
            panic!("case {name} failed static Cloud Hypervisor v55.0 CLI contract: {err}")
        });
        let os_args: Vec<std::ffi::OsString> = args.iter().map(Into::into).collect();
        validate_os_args(&os_args).unwrap_or_else(|err| {
            panic!("case {name} failed OsString Cloud Hypervisor v55.0 CLI contract: {err}")
        });
    }

    if let Some(binary) = discover_cloud_hypervisor_binary()
        .expect("CODEWIRE_CLOUD_HYPERVISOR_BIN must be valid if set")
    {
        verify_binary_help_matches_schema(&binary)
            .expect("static v55.0 option schema must match real cloud-hypervisor --help");
        for (name, args) in &cases {
            verify_args_with_binary(&binary, args).unwrap_or_else(|err| {
                panic!(
                    "real cloud-hypervisor ({}) rejected case {name}: {err}",
                    binary.display()
                )
            });
        }
    }
}

#[test]
fn injected_disable_io_uring_on_disk_is_rejected_by_contract_and_real_binary() {
    let mut args = os_to_strings(base_standard_config().command().unwrap().arguments());
    let disk_value = args
        .windows(2)
        .enumerate()
        .find_map(|(idx, pair)| (pair[0] == "--disk").then_some(idx + 1))
        .expect("generated command must contain --disk");
    args[disk_value].push_str(",disable_io_uring=off");

    let err = validate_args(&args).unwrap_err();
    assert_eq!(
        err,
        CliContractError::UnknownOptionKey {
            flag: "--disk".to_owned(),
            key: "disable_io_uring".to_owned(),
        }
    );

    if let Some(binary) = discover_cloud_hypervisor_binary()
        .expect("CODEWIRE_CLOUD_HYPERVISOR_BIN must be valid if set")
    {
        let bin_err = verify_args_with_binary(&binary, &args).unwrap_err();
        match bin_err {
            CliContractError::BinaryRejectedArgs { stderr } => {
                assert!(
                    stderr.contains("Unknown option: disable_io_uring"),
                    "expected Unknown option: disable_io_uring from real binary, got: {stderr}"
                );
            }
            other => panic!("expected BinaryRejectedArgs for disable_io_uring, got: {other:?}"),
        }
    }
}

#[test]
fn injected_num_queues_exceeding_boot_vcpus_is_rejected_by_contract_and_real_binary() {
    let mut cfg = base_standard_config();
    cfg.vcpus = 1;
    cfg.max_vcpus = Some(32);
    let mut args = os_to_strings(cfg.command().unwrap().arguments());
    let disk_value = args
        .windows(2)
        .enumerate()
        .find_map(|(idx, pair)| (pair[0] == "--disk").then_some(idx + 1))
        .expect("generated command must contain --disk");
    args[disk_value] = args[disk_value].replace("num_queues=1", "num_queues=4");

    let err = validate_args(&args).unwrap_err();
    assert_eq!(
        err,
        CliContractError::DiskQueuesExceedBootVcpus {
            num_queues: 4,
            boot_vcpus: 1,
        }
    );

    if let Some(binary) = discover_cloud_hypervisor_binary()
        .expect("CODEWIRE_CLOUD_HYPERVISOR_BIN must be valid if set")
    {
        let bin_err = verify_args_with_binary(&binary, &args).unwrap_err();
        match bin_err {
            CliContractError::BinaryRejectedArgs { stderr } => {
                assert!(
                    stderr.contains("Queue count (4) must not exceed boot vCPUs (1)"),
                    "expected queue count error from real binary, got: {stderr}"
                );
            }
            other => {
                panic!("expected BinaryRejectedArgs for num_queues > boot_vcpus, got: {other:?}")
            }
        }
    }
}
