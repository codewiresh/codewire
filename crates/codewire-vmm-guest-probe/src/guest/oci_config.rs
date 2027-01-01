//! The workspace container's OCI runtime configuration, written once per boot
//! before the container starts.

use super::*;

#[cfg(test)]
pub(super) fn workspace_oci_config(plan: &WorkspacePlan) -> Result<Vec<u8>> {
    workspace_oci_config_with_options(plan, false, false, false, false)
}

/// Defense-in-depth seccomp policy for non-root `standard` hosted workspace
/// containers (`docs/dev/SYSTEMD-WORKSPACE.md`, "The container is defense in
/// depth"): denies `AF_VSOCK` sockets (`socket` and `socketpair`) and 32-bit
/// `socketcall` on `x86_64` as lightweight accident defense in depth.
/// `io_uring` stays allowed here because the VM is the boundary.
///
/// Omitted when `allow_root` is true (root/systemd workspaces): Linux
/// `kernel/ptrace.c` unconditionally refuses `PTRACE_O_SUSPEND_SECCOMP`
/// whenever the caller has any seccomp filter loaded, which blocks in-VM CRIU
/// `criu dump`. On those VMs the KVM microVM is the security boundary and
/// `docker run --privileged` already reaches `AF_VSOCK`.
fn hosted_seccomp_policy() -> serde_json::Value {
    #[cfg(target_arch = "x86_64")]
    let architectures = ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"];
    #[cfg(target_arch = "aarch64")]
    let architectures = ["SCMP_ARCH_AARCH64", "SCMP_ARCH_ARM"];
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let architectures: [&str; 0] = [];

    let mut syscalls = vec![serde_json::json!({
        "names": ["socket", "socketpair"],
        "action": "SCMP_ACT_ERRNO",
        "errnoRet": libc::EAFNOSUPPORT,
        "args": [
            {
                "index": 0,
                "value": u64::try_from(libc::AF_VSOCK).unwrap_or(40),
                "op": "SCMP_CMP_EQ"
            }
        ]
    })];
    #[cfg(target_arch = "x86_64")]
    syscalls.push(serde_json::json!({
        "names": ["socketcall"],
        "action": "SCMP_ACT_ERRNO",
        "errnoRet": libc::EPERM
    }));

    serde_json::json!({
        "defaultAction": "SCMP_ACT_ALLOW",
        "architectures": architectures,
        "syscalls": syscalls
    })
}

/// With `workload_may_become_root` (Docker or systemd on), the container runs
/// without no-new-privileges and keeps `WORKLOAD_ROOT_CAPABILITIES` in its
/// bounding set, so a setuid `sudo` from the image works; every process it
/// starts inherits that. In image mode, its own init still holds only
/// `CAP_SETUID` and `CAP_SETGID`. Without it, the container and everything in
/// it keep no-new-privileges (`docs/dev/LINUX-LOCAL-VMS.md`, "Root and sudo in
/// a VM", #5464).
/// Linux block device major number for loop devices (`CONFIG_BLK_DEV_LOOP=y`).
const LOOP_DEVICE_MAJOR: i64 = 7;
/// Number of pre-created `/dev/loopN` nodes, matching `CONFIG_BLK_DEV_LOOP_MIN_COUNT=8`.
const INITIAL_LOOP_DEVICE_COUNT: i64 = 8;
/// Linux misc character device major/minor for `/dev/kvm` (`c 10:232`).
const KVM_DEVICE_MAJOR: i64 = 10;
const KVM_DEVICE_MINOR: i64 = 232;

/// The workspace container's standard devices and cgroup allowlist rules.
///
/// Includes `/dev/fuse` (`c 10:229`), `/dev/loop-control` (`c 10:237`), and
/// `/dev/loop*` (`b 7:*`) inside the KVM guest VM boundary so workloads can
/// mount FUSE filesystems (including `fuse-overlayfs`) and loop-backed images
/// without exposing any host or VM disk block devices.
fn standard_devices() -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let char_devices = [
        ("/dev/null", 1, 3, 0o666),
        ("/dev/zero", 1, 5, 0o666),
        ("/dev/full", 1, 7, 0o666),
        ("/dev/tty", 5, 0, 0o666),
        ("/dev/random", 1, 8, 0o666),
        ("/dev/urandom", 1, 9, 0o666),
        ("/dev/fuse", 10, 229, 0o666),
        ("/dev/loop-control", 10, 237, 0o660),
    ];
    let mut devices = char_devices
        .iter()
        .map(|(path, major, minor, mode)| {
            serde_json::json!({
                "path": path,
                "type": "c",
                "major": major,
                "minor": minor,
                "fileMode": mode,
                "uid": 0,
                "gid": 0
            })
        })
        .collect::<Vec<_>>();
    devices.extend((0..INITIAL_LOOP_DEVICE_COUNT).map(|minor| {
        serde_json::json!({
            "path": format!("/dev/loop{minor}"),
            "type": "b",
            "major": LOOP_DEVICE_MAJOR,
            "minor": minor,
            "fileMode": 0o660,
            "uid": 0,
            "gid": 0
        })
    }));

    let mut allowed_devices = char_devices
        .iter()
        .map(|(_, major, minor, _)| {
            serde_json::json!({
                "allow": true,
                "type": "c",
                "major": major,
                "minor": minor,
                "access": "rwm"
            })
        })
        .collect::<Vec<_>>();
    // Omitting `minor` in an OCI device rule allows all minors for major 7
    // (`b 7:* rwm`) so `/dev/loop-control` can allocate additional loop nodes
    // beyond the pre-created `/dev/loop0..7` while still denying every other
    // block device major.
    allowed_devices.push(serde_json::json!({
        "allow": true,
        "type": "b",
        "major": LOOP_DEVICE_MAJOR,
        "access": "rwm"
    }));
    (devices, allowed_devices)
}

fn apply_hosted_or_local_options(
    configuration: &mut serde_json::Value,
    hosted_active: bool,
    allow_root: bool,
    confidential: bool,
) -> Result<()> {
    if hosted_active {
        configuration["mounts"]
            .as_array_mut()
            .context("workspace mounts")?
            .extend(super::hosted::container_mounts_for(
                allow_root,
                confidential,
            ));
        // Omit the BPF filter on root/systemd containers so `Seccomp: 0`
        // allows CRIU's `PTRACE_O_SUSPEND_SECCOMP` (`docs/dev/SYSTEMD-WORKSPACE.md`).
        if !allow_root {
            configuration["linux"]["seccomp"] = hosted_seccomp_policy();
        }
    } else {
        // Local VM runtime directory (#6755, #7193): memory-backed
        // `/codewire/run` mounted read-only into the workspace container so
        // workload tools can connect to `/codewire/run/cw-api.sock` and
        // `/codewire/run/identity.sock` (0600, workload uid) and read
        // `/codewire/run/identity/<NAME>.jwt` (0600, workload uid) without
        // the workload being able to tamper with the directory or plant links.
        configuration["mounts"]
            .as_array_mut()
            .context("workspace mounts")?
            .push(serde_json::json!({
                "destination": "/codewire/run",
                "type": "none",
                "source": LOCAL_IDENTITY_RUN_PATH,
                "options": ["rbind", "ro", "nosuid", "nodev", "noexec"]
            }));
    }
    Ok(())
}

fn nested_kvm_active() -> bool {
    let command_line = fs::read_to_string("/proc/cmdline").unwrap_or_default();
    crate::hosted_control::nested_kvm_from_command_line(&command_line)
}

pub(super) fn workspace_oci_config_with_cw(
    plan: &WorkspacePlan,
    cw_asset: bool,
    workload_may_become_root: bool,
) -> Result<Vec<u8>> {
    workspace_oci_config_with_all_options(
        plan,
        cw_asset,
        workload_may_become_root,
        super::hosted::active(),
        super::systemd_init::active(),
        nested_kvm_active(),
        super::hosted::confidential(),
    )
}

#[cfg(test)]
fn workspace_oci_config_with_options(
    plan: &WorkspacePlan,
    cw_asset: bool,
    workload_may_become_root: bool,
    hosted_active: bool,
    systemd_workspace: bool,
) -> Result<Vec<u8>> {
    workspace_oci_config_with_all_options(
        plan,
        cw_asset,
        workload_may_become_root,
        hosted_active,
        systemd_workspace,
        false,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn workspace_oci_config_with_all_options(
    plan: &WorkspacePlan,
    cw_asset: bool,
    workload_may_become_root: bool,
    hosted_active: bool,
    systemd_workspace: bool,
    nested_kvm: bool,
    confidential: bool,
) -> Result<Vec<u8>> {
    let allow_root = workload_may_become_root || systemd_workspace;
    let delegated_cgroup2 = super::systemd_init::delegated_cgroup2_active(
        hosted_active,
        confidential,
        allow_root,
        systemd_workspace,
    );
    let bounding: Vec<&str> = if allow_root {
        codewire_daemon::execution::WORKLOAD_ROOT_CAPABILITIES.to_vec()
    } else {
        vec!["CAP_SETGID", "CAP_SETUID"]
    };
    let (effective, permitted): (Vec<&str>, Vec<&str>) = if delegated_cgroup2 {
        (bounding.clone(), bounding.clone())
    } else {
        (
            vec!["CAP_SETGID", "CAP_SETUID"],
            vec!["CAP_SETGID", "CAP_SETUID"],
        )
    };
    let args: Vec<&str> = if systemd_workspace {
        vec![CONTAINER_INIT_PATH, "workspace-init", "--systemd"]
    } else if delegated_cgroup2 {
        vec![CONTAINER_INIT_PATH, "workspace-init", "--cgroup2"]
    } else {
        vec![CONTAINER_INIT_PATH, "workspace-init"]
    };
    let mut env: Vec<String> = vec![
        "HOME=/root".to_owned(),
        "USER=root".to_owned(),
        "SHELL=/bin/sh".to_owned(),
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
        "LANG=C.UTF-8".to_owned(),
    ];
    if systemd_workspace {
        env.push("container=oci".to_owned());
    }
    if let Some(fd_map) = super::hosted_ingress::planned_hosted_fd_map(
        hosted_active,
        allow_root,
        confidential,
        super::hosted::broker(),
    ) {
        env.push(format!(
            "{}={fd_map}",
            super::hosted_ingress::CONTAINER_FD_MAP_ENV
        ));
    }
    let run_mount_size = if systemd_workspace {
        "size=64m"
    } else {
        "size=16m"
    };
    let (mut devices, mut allowed_devices) = standard_devices();
    // A hosted boot's own (broker mode's TUN device), none otherwise.
    let (hosted_devices, hosted_allowed) = super::hosted::container_devices();
    devices.extend(hosted_devices);
    allowed_devices.extend(hosted_allowed);
    if nested_kvm {
        devices.push(serde_json::json!({
            "path": "/dev/kvm",
            "type": "c",
            "major": KVM_DEVICE_MAJOR,
            "minor": KVM_DEVICE_MINOR,
            "fileMode": 0o666,
            "uid": 0,
            "gid": 0
        }));
        allowed_devices.push(serde_json::json!({
            "allow": true,
            "type": "c",
            "major": KVM_DEVICE_MAJOR,
            "minor": KVM_DEVICE_MINOR,
            "access": "rwm"
        }));
    }
    let mut configuration = serde_json::json!({
        "ociVersion": "1.2.0",
        "process": {
            "terminal": false,
            "user": { "uid": 0, "gid": 0 },
            "args": args,
            "env": env,
            "cwd": "/",
            "capabilities": {
                "bounding": bounding,
                "effective": effective,
                "inheritable": [],
                "permitted": permitted,
                "ambient": []
            },
            "rlimits": [
                { "type": "RLIMIT_NOFILE", "hard": 1048576, "soft": 1048576 }
            ],
            "noNewPrivileges": !allow_root
        },
        "root": { "path": "../merged", "readonly": false },
        "hostname": CONTAINER_HOSTNAME,
        "mounts": [
            { "destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"] },
            { "destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"] },
            { "destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"] },
            { "destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": ["nosuid", "nodev", "mode=1777", "size=50%"] },
            { "destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "nodev", "ro"] },
            { "destination": "/run", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "noexec", "nodev", "mode=0755", run_mount_size] },
            { "destination": CONTAINER_INIT_PATH, "type": "none", "source": INIT_PATH, "options": ["bind", "ro", "nosuid", "nodev", "exec"] },
            { "destination": CONTAINER_PLAN_PATH, "type": "none", "source": ACTIVE_WORKSPACE_PLAN_PATH, "options": ["bind", "ro", "nosuid", "nodev", "noexec"] },
            { "destination": CONTAINER_INSTALL_STATE_PATH, "type": "none", "source": INSTALL_STATE_PATH, "options": ["bind", "ro", "nosuid", "nodev", "noexec"] },
            { "destination": super::setup_capture::CONTAINER_SETUP_LOG_PATH, "type": "none", "source": super::setup_capture::GUEST_SETUP_LOG_PATH, "options": ["bind", "rw", "nosuid", "nodev", "noexec"] },
            { "destination": CONTAINER_MACHINE_ID_DESTINATION, "type": "none", "source": CONTAINER_MACHINE_ID_PATH, "options": ["bind", "ro", "nosuid", "nodev", "noexec"] },
            { "destination": CONTAINER_HOSTNAME_DESTINATION, "type": "none", "source": CONTAINER_HOSTNAME_PATH, "options": ["bind", "ro", "nosuid", "nodev", "noexec"] },
            { "destination": CONTAINER_HOSTS_DESTINATION, "type": "none", "source": CONTAINER_HOSTS_PATH, "options": ["bind", "ro", "nosuid", "nodev", "noexec"] },
            { "destination": CONTAINER_RESOLV_CONF_DESTINATION, "type": "none", "source": CONTAINER_RESOLV_CONF_PATH, "options": ["bind", "ro", "nosuid", "nodev", "noexec"] },
            { "destination": "/tmp", "type": "none", "source": super::workspace_tmp::WORKSPACE_TMP_PATH, "options": ["rbind", "rw", "nosuid", "nodev", "noatime", "nodiratime"] },
            { "destination": WORKSPACE_PATH, "type": "none", "source": PERSISTENT_WORKSPACE_PATH, "options": ["rbind", "rw", "nosuid", "nodev", "noatime", "nodiratime"] },
            { "destination": plan.identity.home, "type": "none", "source": HOME_MERGED_PATH, "options": ["rbind", "rw", "nosuid", "nodev", "noatime", "nodiratime"] },
            { "destination": crate::CODEX_GUEST_HOME_PATH, "type": "none", "source": PERSISTENT_CODEX_HOME_PATH, "options": ["rbind", "rw", "nosuid", "nodev", "noatime", "nodiratime"] },
            { "destination": CONTAINER_CONTROL_DESTINATION, "type": "none", "source": CONTAINER_CONTROL_PATH, "options": ["rbind", "ro", "nosuid", "nodev", "noexec"] },
            { "destination": CONTAINER_PROBE_DESTINATION, "type": "none", "source": PERSISTENT_PROBE_PATH, "options": ["rbind", "rw", "nosuid", "nodev", "noexec"] },
            { "destination": CONTAINER_DOCKER_RUNTIME_PATH, "type": "none", "source": DOCKER_RUNTIME_PATH, "options": ["rbind", "rw", "nosuid", "nodev", "noexec"] }
        ],
        "linux": {
            "rootfsPropagation": "rslave",
            "cgroupsPath": crate::workload_cgroup::WORKSPACE_CGROUPS_PATH,
            "resources": {
                "devices": std::iter::once(serde_json::json!({ "allow": false, "access": "rwm" }))
                    .chain(allowed_devices)
                    .collect::<Vec<_>>()
            },
            "namespaces": [
                { "type": "pid" },
                { "type": "network", "path": NETWORK_NAMESPACE_PATH },
                { "type": "ipc" },
                { "type": "uts" },
                { "type": "mount" }
            ],
            "devices": devices,
            "maskedPaths": [
                "/proc/acpi", "/proc/asound", "/proc/kcore", "/proc/keys",
                "/proc/latency_stats", "/proc/timer_list", "/proc/timer_stats",
                "/proc/sched_debug", "/sys/firmware", "/sys/devices/virtual/powercap"
            ],
            "readonlyPaths": [
                "/proc/bus", "/proc/fs", "/proc/irq", "/proc/sys", "/proc/sysrq-trigger"
            ]
        }
    });
    if cw_asset {
        configuration["process"]["env"] = serde_json::to_value(runtime_path_environment(
            &configuration["process"]["env"]
                .as_array()
                .context("workspace environment")?
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .context("workspace environment value")
                        .map(str::to_owned)
                })
                .collect::<Result<Vec<_>>>()?,
            true,
        ))?;
        configuration["mounts"]
            .as_array_mut()
            .context("workspace mounts")?
            .extend([
                serde_json::json!({
                    "destination": CW_RUNTIME_ROOT, "type": "none", "source": crate::cw_runtime_live::LIVE_RUNTIME_VIEW,
                    "options": ["bind", "ro", "nosuid", "nodev", "exec"]
                }),
                serde_json::json!({
                    "destination": crate::cw_runtime_live::LIVE_RUNTIME_LAUNCHER, "type": "none",
                    "source": format!("{}/cw", crate::cw_runtime_live::LIVE_RUNTIME_VIEW),
                    "options": ["bind", "ro", "nosuid", "nodev", "exec"]
                }),
            ]);
    }
    apply_hosted_or_local_options(&mut configuration, hosted_active, allow_root, confidential)?;
    if systemd_workspace {
        // Pre-mount `/run/lock` as its own bounded tmpfs mountpoint for
        // systemd's API filesystem setup (`docs/dev/SYSTEMD-WORKSPACE.md`).
        configuration["mounts"]
            .as_array_mut()
            .context("workspace mounts")?
            .push(serde_json::json!({
                "destination": "/run/lock",
                "type": "tmpfs",
                "source": "tmpfs",
                "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=8m"]
            }));
        // systemd mounts/reads `/proc` and `/sys` inside its own VM; per
        // `docs/dev/SYSTEMD-WORKSPACE.md`, the VM is the boundary and the
        // container masks are not re-applied on systemd's side.
        configuration["linux"]["maskedPaths"] = serde_json::json!([]);
        configuration["linux"]["readonlyPaths"] = serde_json::json!([]);
    }
    serde_json::to_vec(&configuration).context("encode workspace OCI configuration")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosted_container_gets_vsock_seccomp_filter_only_when_root_is_disallowed() {
        let plan = super::super::tests::test_workspace_plan();
        let hosted_non_root: serde_json::Value = serde_json::from_slice(
            &workspace_oci_config_with_options(&plan, true, false, true, false).unwrap(),
        )
        .unwrap();
        let syscalls = hosted_non_root["linux"]["seccomp"]["syscalls"]
            .as_array()
            .unwrap();
        assert_eq!(
            hosted_non_root["linux"]["seccomp"]["defaultAction"],
            "SCMP_ACT_ALLOW"
        );
        assert!(syscalls.iter().any(|rule| {
            rule["names"] == serde_json::json!(["socket", "socketpair"])
                && rule["args"][0]["value"] == serde_json::json!(40)
        }));
        #[cfg(target_arch = "x86_64")]
        assert!(syscalls.iter().any(|rule| {
            rule["names"] == serde_json::json!(["socketcall"])
                && rule["errnoRet"] == serde_json::json!(libc::EPERM)
        }));
        for name in ["io_uring_setup", "io_uring_enter", "io_uring_register"] {
            assert!(
                !syscalls.iter().any(|rule| {
                    rule["names"]
                        .as_array()
                        .is_some_and(|names| names.contains(&serde_json::json!(name)))
                }),
                "{name} must not be denied in the workspace container seccomp policy"
            );
        }
        // Hosted root/systemd containers omit seccomp (`Seccomp: 0`) so CRIU
        // can call `PTRACE_O_SUSPEND_SECCOMP` inside the microVM.
        for (may_become_root, systemd) in [(true, false), (false, true), (true, true)] {
            let hosted_root: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_options(&plan, true, may_become_root, true, systemd)
                    .unwrap(),
            )
            .unwrap();
            assert!(
                hosted_root["linux"].get("seccomp").is_none(),
                "hosted root/systemd container must omit seccomp (may_become_root={may_become_root}, systemd={systemd})"
            );
        }
        let local: serde_json::Value = serde_json::from_slice(
            &workspace_oci_config_with_options(&plan, true, false, false, false).unwrap(),
        )
        .unwrap();
        assert!(local["linux"].get("seccomp").is_none());
    }

    #[test]
    fn hosted_non_root_oci_config_omits_root_exec_mount_and_sets_no_new_privileges() {
        let plan = super::super::tests::test_workspace_plan();
        let non_root: serde_json::Value = serde_json::from_slice(
            &workspace_oci_config_with_options(&plan, true, false, true, false).unwrap(),
        )
        .unwrap();
        assert_eq!(non_root["process"]["noNewPrivileges"], true);
        assert!(non_root["linux"].get("seccomp").is_some());
        let non_root_mounts = non_root["mounts"].as_array().unwrap();
        assert!(
            non_root_mounts.iter().all(|mount| {
                mount["destination"] != codewire_daemon_proto::HOSTED_ROOT_EXEC_MOUNT_PATH
            }),
            "hosted allow_root=false container must not mount root-exec relay"
        );

        for (may_become_root, systemd) in [(true, false), (false, true), (true, true)] {
            let allow_root_cfg: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_options(&plan, true, may_become_root, true, systemd)
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(allow_root_cfg["process"]["noNewPrivileges"], false);
            let mounts = allow_root_cfg["mounts"].as_array().unwrap();
            assert!(
                mounts.iter().any(|mount| {
                    mount["destination"] == codewire_daemon_proto::HOSTED_ROOT_EXEC_MOUNT_PATH
                }),
                "hosted allow_root=true container must mount root-exec relay (may_become_root={may_become_root}, systemd={systemd})"
            );
        }
    }

    #[test]
    fn systemd_workspace_container_config_passes_flag_and_container_env() {
        let plan = super::super::tests::test_workspace_plan();
        let config: serde_json::Value = serde_json::from_slice(
            &workspace_oci_config_with_options(&plan, true, true, true, true).unwrap(),
        )
        .unwrap();
        assert_eq!(
            config["process"]["args"],
            serde_json::json!([CONTAINER_INIT_PATH, "workspace-init", "--systemd"])
        );
        assert!(
            config["process"]["env"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("container=oci"))
        );
        assert_eq!(config["process"]["noNewPrivileges"], false);
        assert!(config["linux"].get("seccomp").is_none());
    }

    #[test]
    fn local_systemd_workspace_config_sets_systemd_without_hosted_seccomp() {
        let plan = super::super::tests::test_workspace_plan();
        let config: serde_json::Value = serde_json::from_slice(
            &workspace_oci_config_with_options(&plan, true, false, false, true).unwrap(),
        )
        .unwrap();
        assert_eq!(
            config["process"]["args"],
            serde_json::json!([CONTAINER_INIT_PATH, "workspace-init", "--systemd"])
        );
        assert!(
            config["process"]["env"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("container=oci"))
        );
        assert_eq!(config["process"]["noNewPrivileges"], false);
        assert!(config["linux"].get("seccomp").is_none());
        let mounts = config["mounts"].as_array().unwrap();
        assert!(
            mounts
                .iter()
                .any(|mount| mount["destination"] == "/run/lock")
        );
        assert!(
            mounts
                .iter()
                .any(|mount| mount["destination"] == "/codewire/run")
        );

        // By contrast, a custom non-systemd local VM with `--no-docker`
        // (`workload_may_become_root = false, systemd_workspace = false`)
        // stays in ordinary image mode with `noNewPrivileges: true` and no
        // `/run/lock` or `container=oci`.
        let custom_no_docker: serde_json::Value = serde_json::from_slice(
            &workspace_oci_config_with_options(&plan, true, false, false, false).unwrap(),
        )
        .unwrap();
        assert_eq!(
            custom_no_docker["process"]["args"],
            serde_json::json!([CONTAINER_INIT_PATH, "workspace-init"])
        );
        assert!(
            !custom_no_docker["process"]["env"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("container=oci"))
        );
        assert_eq!(custom_no_docker["process"]["noNewPrivileges"], true);
        assert!(
            !custom_no_docker["mounts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|mount| mount["destination"] == "/run/lock")
        );
    }

    #[test]
    fn tmp_mount_bind_mounts_shared_guest_workspace_tmp_with_nosuid_nodev_and_exec() {
        let plan = super::super::tests::test_workspace_plan();
        for (hosted, systemd) in [(true, true), (true, false), (false, true), (false, false)] {
            let config: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_options(&plan, true, true, hosted, systemd).unwrap(),
            )
            .unwrap();
            let mounts = config["mounts"].as_array().unwrap();
            let tmp_mounts: Vec<_> = mounts
                .iter()
                .filter(|mount| mount["destination"] == "/tmp")
                .collect();
            assert_eq!(tmp_mounts.len(), 1);
            let tmp = tmp_mounts[0];
            assert_eq!(tmp["type"], "none");
            assert_eq!(tmp["source"], super::workspace_tmp::WORKSPACE_TMP_PATH);
            assert_ne!(tmp["source"], "/tmp");
            assert_eq!(
                tmp["options"],
                serde_json::json!(["rbind", "rw", "nosuid", "nodev", "noatime", "nodiratime"])
            );
        }
    }

    #[test]
    fn dev_shm_mount_uses_half_ram_without_noexec() {
        let plan = super::super::tests::test_workspace_plan();
        for (hosted, systemd) in [(true, true), (true, false), (false, true), (false, false)] {
            let config: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_options(&plan, true, true, hosted, systemd).unwrap(),
            )
            .unwrap();
            let mounts = config["mounts"].as_array().unwrap();
            let shm_mounts: Vec<_> = mounts
                .iter()
                .filter(|mount| mount["destination"] == "/dev/shm")
                .collect();
            assert_eq!(shm_mounts.len(), 1);
            let shm = shm_mounts[0];
            assert_eq!(shm["type"], "tmpfs");
            assert_eq!(shm["source"], "shm");
            let options = shm["options"].as_array().unwrap();
            assert_eq!(
                shm["options"],
                serde_json::json!(["nosuid", "nodev", "mode=1777", "size=50%"])
            );
            assert!(
                !options.contains(&serde_json::json!("noexec")),
                "/dev/shm must allow exec (hosted={hosted}, systemd={systemd})"
            );
        }
    }

    #[test]
    fn etc_hostname_mount_is_read_only_runtime_owned_bind() {
        let plan = super::super::tests::test_workspace_plan();
        for (hosted, systemd) in [(true, true), (true, false), (false, true), (false, false)] {
            let config: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_options(&plan, true, true, hosted, systemd).unwrap(),
            )
            .unwrap();
            assert_eq!(config["hostname"], CONTAINER_HOSTNAME);
            let mounts = config["mounts"].as_array().unwrap();
            let hostname_mounts: Vec<_> = mounts
                .iter()
                .filter(|mount| mount["destination"] == CONTAINER_HOSTNAME_DESTINATION)
                .collect();
            assert_eq!(hostname_mounts.len(), 1);
            let hostname_mount = hostname_mounts[0];
            assert_eq!(hostname_mount["type"], "none");
            assert_eq!(hostname_mount["source"], CONTAINER_HOSTNAME_PATH);
            assert_eq!(
                hostname_mount["options"],
                serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
            );
        }
    }

    #[test]
    fn criu_capabilities_stay_isolated_from_guest_pid1_daemon_egress_and_host_mounts() {
        let plan = super::super::tests::test_workspace_plan();
        for (hosted, systemd, may_become_root) in [
            (true, true, true),
            (true, false, true),
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (false, false, false),
        ] {
            let config: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_options(&plan, true, may_become_root, hosted, systemd)
                    .unwrap(),
            )
            .unwrap();

            // Separate PID, network (pinned workspace netns), IPC, UTS, and
            // mount namespaces prevent CAP_SYS_PTRACE / CAP_CHECKPOINT_RESTORE
            // from inspecting, signalling, or checkpointing guest PID 1,
            // guest-side codewire-daemon, or cw-egress.
            let namespaces = config["linux"]["namespaces"].as_array().unwrap();
            for ns_type in ["pid", "network", "ipc", "uts", "mount"] {
                let ns = namespaces
                    .iter()
                    .find(|entry| entry["type"] == ns_type)
                    .unwrap_or_else(|| panic!("missing {ns_type} namespace"));
                if ns_type == "network" {
                    assert_eq!(ns["path"], NETWORK_NAMESPACE_PATH);
                } else {
                    assert!(
                        ns.get("path").is_none(),
                        "{ns_type} namespace must be private, never joined to guest PID 1"
                    );
                }
            }
            assert_eq!(config["linux"]["rootfsPropagation"], "rslave");

            // Container /proc is a fresh proc mount for the container's own PID
            // namespace, and no mount exposes host /, guest /run/codewire
            // private daemon/process/egress state, or writable control paths.
            let mounts = config["mounts"].as_array().unwrap();
            let proc_mount = mounts
                .iter()
                .find(|mount| mount["destination"] == "/proc")
                .expect("container mounts its own /proc");
            assert_eq!(proc_mount["type"], "proc");
            assert_eq!(proc_mount["source"], "proc");

            for mount in mounts {
                let source = mount["source"].as_str().unwrap_or_default();
                let destination = mount["destination"].as_str().unwrap_or_default();
                assert_ne!(source, "/", "host rootfs must never be bind-mounted");
                assert!(
                    !source.starts_with("/run/codewire/processes"),
                    "daemon private process directory must never be mounted: {source}"
                );
                assert!(
                    !source.starts_with("/run/codewire/egress")
                        && !destination.starts_with("/run/codewire/egress"),
                    "cw-egress state must never be mounted into the workspace container"
                );
                if matches!(
                    destination,
                    CONTAINER_INIT_PATH
                        | CONTAINER_PLAN_PATH
                        | CONTAINER_INSTALL_STATE_PATH
                        | CONTAINER_CONTROL_DESTINATION
                        | CONTAINER_MACHINE_ID_DESTINATION
                        | CONTAINER_HOSTNAME_DESTINATION
                        | CONTAINER_HOSTS_DESTINATION
                        | CONTAINER_RESOLV_CONF_DESTINATION
                ) || (!hosted && destination == "/codewire/run")
                {
                    let options = mount["options"].as_array().unwrap();
                    assert!(
                        options.contains(&serde_json::json!("ro")),
                        "guest runtime mount {destination} must be read-only"
                    );
                    assert!(
                        options.contains(&serde_json::json!("nosuid")),
                        "guest runtime mount {destination} must be nosuid"
                    );
                    assert!(
                        options.contains(&serde_json::json!("nodev")),
                        "guest runtime mount {destination} must be nodev"
                    );
                }
                if hosted && destination == "/codewire/run" {
                    let options = mount["options"].as_array().unwrap();
                    for expected in ["nosuid", "nodev", "noexec"] {
                        assert!(
                            options.contains(&serde_json::json!(expected)),
                            "hosted /codewire/run mount must include {expected}"
                        );
                    }
                }
            }

            // Default device cgroup denies everything except standard char
            // devices and guest-local loop block devices (never host disks,
            // /dev/mem, /dev/kmem, or /dev/kvm).
            let device_rules = config["linux"]["resources"]["devices"].as_array().unwrap();
            assert_eq!(device_rules[0]["allow"], false);
            for device in config["linux"]["devices"].as_array().unwrap() {
                let path = device["path"].as_str().unwrap();
                assert!(
                    !matches!(path, "/dev/mem" | "/dev/kmem" | "/dev/kvm" | "/dev/port"),
                    "sensitive host device {path} must never be exposed"
                );
                if device["type"] == "b" {
                    assert_eq!(
                        device["major"], LOOP_DEVICE_MAJOR,
                        "only loop block devices may be exposed, found {path}"
                    );
                    assert!(
                        path.starts_with("/dev/loop"),
                        "unexpected block device path {path}"
                    );
                } else {
                    assert_eq!(device["type"], "c");
                }
            }

            // Capability bounding check: in-VM CRIU capabilities appear only
            // when root is allowed; CAP_SYS_MODULE/RAWIO/BOOT/TIME/SYSLOG/
            // PERFMON/BPF are never granted.
            let bounding = config["process"]["capabilities"]["bounding"]
                .as_array()
                .unwrap();
            let allow_root = may_become_root || systemd;
            for criu_cap in [
                "CAP_CHECKPOINT_RESTORE",
                "CAP_DAC_READ_SEARCH",
                "CAP_NET_ADMIN",
                "CAP_SYS_ADMIN",
                "CAP_SYS_PTRACE",
                "CAP_SYS_RESOURCE",
            ] {
                assert_eq!(
                    bounding.contains(&serde_json::json!(criu_cap)),
                    allow_root,
                    "{criu_cap} presence mismatch for hosted={hosted} systemd={systemd} may_become_root={may_become_root}"
                );
            }
            for always_forbidden in [
                "CAP_SYS_MODULE",
                "CAP_SYS_RAWIO",
                "CAP_SYS_BOOT",
                "CAP_SYS_TIME",
                "CAP_SYSLOG",
                "CAP_PERFMON",
                "CAP_BPF",
            ] {
                assert!(
                    !bounding.contains(&serde_json::json!(always_forbidden)),
                    "{always_forbidden} must never be in container bounding set"
                );
            }
            assert_eq!(
                config["linux"].get("seccomp").is_some(),
                hosted && !allow_root,
                "seccomp presence mismatch for hosted={hosted} systemd={systemd} may_become_root={may_become_root}"
            );
        }
    }

    #[test]
    fn workspace_oci_config_allows_fuse_and_loop_devices_within_vm_boundary() {
        let plan = super::super::tests::test_workspace_plan();
        for (hosted, systemd, may_become_root) in [
            (true, true, true),
            (true, false, true),
            (true, false, false),
            (false, true, false),
            (false, false, true),
            (false, false, false),
        ] {
            let config: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_options(&plan, true, may_become_root, hosted, systemd)
                    .unwrap(),
            )
            .unwrap();

            let devices = config["linux"]["devices"].as_array().unwrap();
            let rules = config["linux"]["resources"]["devices"].as_array().unwrap();

            // Default-deny rule must come first.
            assert_eq!(
                rules[0],
                serde_json::json!({ "allow": false, "access": "rwm" })
            );

            // Standard char devices plus /dev/fuse (c 10:229) and /dev/loop-control (c 10:237).
            for (path, major, minor, mode) in [
                ("/dev/null", 1, 3, 0o666),
                ("/dev/zero", 1, 5, 0o666),
                ("/dev/full", 1, 7, 0o666),
                ("/dev/tty", 5, 0, 0o666),
                ("/dev/random", 1, 8, 0o666),
                ("/dev/urandom", 1, 9, 0o666),
                ("/dev/fuse", 10, 229, 0o666),
                ("/dev/loop-control", 10, 237, 0o660),
            ] {
                assert!(
                    devices.contains(&serde_json::json!({
                        "path": path,
                        "type": "c",
                        "major": major,
                        "minor": minor,
                        "fileMode": mode,
                        "uid": 0,
                        "gid": 0
                    })),
                    "missing device node {path}"
                );
                assert!(
                    rules.contains(&serde_json::json!({
                        "allow": true,
                        "type": "c",
                        "major": major,
                        "minor": minor,
                        "access": "rwm"
                    })),
                    "missing cgroup allow rule for {path}"
                );
            }

            // Pre-created /dev/loop0..7 nodes and wildcard b 7:* cgroup rule.
            for minor in 0..INITIAL_LOOP_DEVICE_COUNT {
                assert!(
                    devices.contains(&serde_json::json!({
                        "path": format!("/dev/loop{minor}"),
                        "type": "b",
                        "major": LOOP_DEVICE_MAJOR,
                        "minor": minor,
                        "fileMode": 0o660,
                        "uid": 0,
                        "gid": 0
                    })),
                    "missing /dev/loop{minor} device node"
                );
            }
            assert!(
                rules.contains(&serde_json::json!({
                    "allow": true,
                    "type": "b",
                    "major": LOOP_DEVICE_MAJOR,
                    "access": "rwm"
                })),
                "missing cgroup allow rule for /dev/loop* (b 7:*)"
            );

            // Security boundaries: no wildcard major, no "all" type allow rules,
            // and no non-loop block devices or sensitive host char devices.
            for rule in &rules[1..] {
                assert_eq!(rule["allow"], true);
                assert_ne!(
                    rule["type"], "a",
                    "wildcard device type must never be allowed"
                );
                assert!(
                    rule.get("major")
                        .and_then(serde_json::Value::as_i64)
                        .is_some(),
                    "every allow rule must pin an explicit major number: {rule}"
                );
                if rule["type"] == "b" {
                    assert_eq!(
                        rule["major"], LOOP_DEVICE_MAJOR,
                        "only loop block major {LOOP_DEVICE_MAJOR} may be allowed: {rule}"
                    );
                } else {
                    assert_eq!(rule["type"], "c");
                    assert!(
                        rule.get("minor")
                            .and_then(serde_json::Value::as_i64)
                            .is_some(),
                        "char device allow rule must pin an explicit minor number: {rule}"
                    );
                }
            }
            for forbidden in [
                "/dev/mem",
                "/dev/kmem",
                "/dev/kvm",
                "/dev/port",
                "/dev/vda",
                "/dev/sda",
                "/dev/nvme0n1",
                "/dev/mapper/control",
            ] {
                assert!(
                    devices.iter().all(|device| device["path"] != forbidden),
                    "forbidden device {forbidden} must not be exposed"
                );
            }
        }
    }

    #[test]
    fn hosted_oci_config_records_dense_container_fd_map_and_local_omits_it() {
        let plan = super::super::tests::test_workspace_plan();
        let fd_map_prefix = format!("{}=", crate::guest::hosted_ingress::CONTAINER_FD_MAP_ENV);

        let local: serde_json::Value = serde_json::from_slice(
            &workspace_oci_config_with_options(&plan, true, false, false, false).unwrap(),
        )
        .unwrap();
        let local_env = local["process"]["env"].as_array().unwrap();
        assert!(
            !local_env
                .iter()
                .any(|entry| entry.as_str().unwrap_or("").starts_with(&fd_map_prefix)),
            "local VM config must not emit hosted container fd map"
        );

        let custom_oci: serde_json::Value = serde_json::from_slice(
            &workspace_oci_config_with_options(&plan, true, false, true, false).unwrap(),
        )
        .unwrap();
        let custom_env = custom_oci["process"]["env"].as_array().unwrap();
        let custom_map = custom_env
            .iter()
            .filter_map(|entry| entry.as_str())
            .find_map(|entry| entry.strip_prefix(&fd_map_prefix))
            .expect("hosted custom OCI config must include dense container fd map");
        assert!(
            !custom_map.contains("root_exec="),
            "custom OCI without root must not advertise root_exec fd: {custom_map}"
        );
        assert!(
            custom_map.starts_with("daemon=4,log=5,ssh=6"),
            "custom OCI ssh fd must be packed densely at fd 6: {custom_map}"
        );

        let standard: serde_json::Value = serde_json::from_slice(
            &workspace_oci_config_with_options(&plan, true, true, true, true).unwrap(),
        )
        .unwrap();
        let standard_env = standard["process"]["env"].as_array().unwrap();
        let standard_map = standard_env
            .iter()
            .filter_map(|entry| entry.as_str())
            .find_map(|entry| entry.strip_prefix(&fd_map_prefix))
            .expect("hosted standard config must include dense container fd map");
        assert!(
            standard_map.starts_with("daemon=4,log=5,root_exec=6,ssh=7"),
            "standard hosted config must include root_exec at fd 6 and ssh at fd 7: {standard_map}"
        );
    }

    #[test]
    fn workspace_oci_config_exposes_dev_kvm_only_when_nested_kvm_enabled() {
        let plan = super::super::tests::test_workspace_plan();
        for (hosted, systemd) in [(false, false), (true, false), (true, true)] {
            let disabled: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_all_options(
                    &plan, true, true, hosted, systemd, false, false,
                )
                .unwrap(),
            )
            .unwrap();
            let disabled_devices = disabled["linux"]["devices"].as_array().unwrap();
            let disabled_rules = disabled["linux"]["resources"]["devices"]
                .as_array()
                .unwrap();
            assert!(
                disabled_devices.iter().all(|d| d["path"] != "/dev/kvm"),
                "default OCI config must never expose /dev/kvm"
            );
            assert!(
                disabled_rules
                    .iter()
                    .all(|r| !(r["type"] == "c" && r["major"] == 10 && r["minor"] == 232)),
                "default OCI config must never allow c 10:232"
            );

            let enabled: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_all_options(
                    &plan, true, true, hosted, systemd, true, false,
                )
                .unwrap(),
            )
            .unwrap();
            let enabled_devices = enabled["linux"]["devices"].as_array().unwrap();
            let enabled_rules = enabled["linux"]["resources"]["devices"].as_array().unwrap();
            assert!(
                enabled_devices.contains(&serde_json::json!({
                    "path": "/dev/kvm",
                    "type": "c",
                    "major": KVM_DEVICE_MAJOR,
                    "minor": KVM_DEVICE_MINOR,
                    "fileMode": 0o666,
                    "uid": 0,
                    "gid": 0
                })),
                "nested_kvm=true must expose /dev/kvm (c 10:232)"
            );
            assert!(
                enabled_rules.contains(&serde_json::json!({
                    "allow": true,
                    "type": "c",
                    "major": KVM_DEVICE_MAJOR,
                    "minor": KVM_DEVICE_MINOR,
                    "access": "rwm"
                })),
                "nested_kvm=true must allow c 10:232 in cgroup device rules"
            );
        }

        // Kernel command-line parser fails closed by default and refuses confidential SEV-SNP.
        assert!(!crate::hosted_control::nested_kvm_from_command_line(
            "console=ttyS0 rdinit=/init panic=-1 psi=1 quiet"
        ));
        assert!(!crate::hosted_control::nested_kvm_from_command_line(
            "console=ttyS0 codewire.hosted_broker=1"
        ));
        assert!(!crate::hosted_control::nested_kvm_from_command_line(
            "console=ttyS0 codewire.nested_kvm=10 xcodewire.nested_kvm=1"
        ));
        assert!(crate::hosted_control::nested_kvm_from_command_line(
            "console=ttyS0 rdinit=/init panic=-1 psi=1 quiet codewire.nested_kvm=1"
        ));
        assert!(crate::hosted_control::nested_kvm_from_command_line(
            "console=ttyS0 codewire.hosted_broker=1 codewire.nested_kvm=1"
        ));
        assert!(!crate::hosted_control::nested_kvm_from_command_line(
            "console=ttyS0 codewire.hosted_broker=1 codewire.confidential=1 codewire.nested_kvm=1"
        ));
        assert!(!crate::hosted_control::nested_kvm_from_command_line(
            "console=ttyS0 codewire.confidential=1 codewire.nested_kvm=1"
        ));
    }

    #[test]
    fn non_confidential_standard_vm_enables_os_caps_while_confidential_stays_restricted() {
        let plan = super::super::tests::test_workspace_plan();
        let fd_map_prefix = format!("{}=", crate::guest::hosted_ingress::CONTAINER_FD_MAP_ENV);

        // Non-confidential standard hosted VM with allow_root=true (both
        // systemd and non-systemd image mode): enables root-exec relay,
        // delegated writable cgroup v2, safe mknod device rules, and
        // CAP_SYS_ADMIN / CAP_NET_ADMIN / CAP_MKNOD / CAP_NET_BIND_SERVICE
        // while keeping KVM/namespace/device/forbidden-cap boundaries intact.
        for systemd in [true, false] {
            let config: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_all_options(
                    &plan, true, true, true, systemd, false, false,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(config["process"]["noNewPrivileges"], false);
            assert!(config["linux"].get("seccomp").is_none());

            let expected_args = if systemd {
                serde_json::json!([CONTAINER_INIT_PATH, "workspace-init", "--systemd"])
            } else {
                serde_json::json!([CONTAINER_INIT_PATH, "workspace-init", "--cgroup2"])
            };
            assert_eq!(config["process"]["args"], expected_args);

            for set in ["bounding", "effective", "permitted"] {
                let caps = config["process"]["capabilities"][set].as_array().unwrap();
                for required in [
                    "CAP_SYS_ADMIN",
                    "CAP_NET_ADMIN",
                    "CAP_MKNOD",
                    "CAP_NET_BIND_SERVICE",
                ] {
                    assert!(
                        caps.contains(&serde_json::json!(required)),
                        "non-confidential standard VM must include {required} in {set} (systemd={systemd})"
                    );
                }
                for forbidden in [
                    "CAP_SYS_MODULE",
                    "CAP_SYS_RAWIO",
                    "CAP_SYS_BOOT",
                    "CAP_SYS_TIME",
                    "CAP_SYSLOG",
                    "CAP_PERFMON",
                    "CAP_BPF",
                ] {
                    assert!(
                        !caps.contains(&serde_json::json!(forbidden)),
                        "forbidden {forbidden} must never appear in {set}"
                    );
                }
            }

            let mounts = config["mounts"].as_array().unwrap();
            let root_exec_mount = mounts
                .iter()
                .find(|m| m["destination"] == codewire_daemon_proto::HOSTED_ROOT_EXEC_MOUNT_PATH)
                .expect("non-confidential standard VM must mount root-exec relay");
            assert_eq!(
                root_exec_mount["options"],
                serde_json::json!(["bind", "ro", "nosuid", "nodev", "noexec"])
            );

            let fd_map = config["process"]["env"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(serde_json::Value::as_str)
                .find_map(|entry| entry.strip_prefix(&fd_map_prefix))
                .expect("hosted config must include fd map");
            assert!(
                fd_map.contains("root_exec=6"),
                "non-confidential standard VM must pass root_exec token fd: {fd_map}"
            );

            // Safe mknod rules (`access: "rwm"`) exist for virtual char and loop
            // devices while default-deny stays first.
            let rules = config["linux"]["resources"]["devices"].as_array().unwrap();
            assert_eq!(
                rules[0],
                serde_json::json!({ "allow": false, "access": "rwm" })
            );
            assert!(rules.contains(&serde_json::json!({
                "allow": true, "type": "c", "major": 1, "minor": 3, "access": "rwm"
            })));
            assert!(rules.contains(&serde_json::json!({
                "allow": true, "type": "c", "major": 10, "minor": 229, "access": "rwm"
            })));

            // Network namespace remains pinned to the guest's empty-netns
            // workspace namespace (never host netns).
            let net_ns = config["linux"]["namespaces"]
                .as_array()
                .unwrap()
                .iter()
                .find(|ns| ns["type"] == "network")
                .unwrap();
            assert_eq!(net_ns["path"], NETWORK_NAMESPACE_PATH);
        }

        // Confidential SEV-SNP: strictly fail-closed — no root-exec relay mount,
        // no root_exec fd, no non-systemd delegated cgroup2 elevation.
        for systemd in [true, false] {
            let confidential_cfg: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_all_options(
                    &plan, true, true, true, systemd, false, true,
                )
                .unwrap(),
            )
            .unwrap();
            let mounts = confidential_cfg["mounts"].as_array().unwrap();
            assert!(
                mounts.iter().all(|m| {
                    m["destination"] != codewire_daemon_proto::HOSTED_ROOT_EXEC_MOUNT_PATH
                }),
                "confidential SEV-SNP must never mount root-exec relay (systemd={systemd})"
            );
            assert!(
                mounts.iter().any(|m| {
                    m["destination"]
                        == codewire_daemon_proto::CONFIDENTIAL_ATTESTATION_EVIDENCE_MOUNT_PATH
                }),
                "confidential SEV-SNP must keep attestation evidence mount"
            );
            let fd_map = confidential_cfg["process"]["env"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(serde_json::Value::as_str)
                .find_map(|entry| entry.strip_prefix(&fd_map_prefix))
                .expect("confidential hosted config must include fd map");
            assert!(
                !fd_map.contains("root_exec="),
                "confidential SEV-SNP must never advertise root_exec fd: {fd_map}"
            );
            if !systemd {
                assert_eq!(
                    confidential_cfg["process"]["args"],
                    serde_json::json!([CONTAINER_INIT_PATH, "workspace-init"])
                );
                assert_eq!(
                    confidential_cfg["process"]["capabilities"]["effective"],
                    serde_json::json!(["CAP_SETGID", "CAP_SETUID"])
                );
            }
        }
    }

    #[test]
    fn hosted_oci_config_includes_mounted_persistent_volumes_after_hosted_prepare() {
        let mut plan = super::super::tests::test_workspace_plan();
        plan.workload_args = vec![
            crate::cw_runtime_live::LIVE_RUNTIME_LAUNCHER.to_owned(),
            "__hosted-daemon".to_owned(),
        ];
        let mounted = vec![super::super::volumes::MountedVolume {
            serial: "CWVOL0".into(),
            device_path: PathBuf::from("/dev/vde"),
            source_path: "/run/codewire/volumes/CWVOL0".into(),
            mount_path: "/mnt/bench-volume".into(),
            read_only: false,
            container_mounted: false,
        }];
        let rendered = super::super::volumes::render_container_mounts(&mounted);
        for systemd in [false, true] {
            let mut config: serde_json::Value = serde_json::from_slice(
                &workspace_oci_config_with_all_options(
                    &plan, true, true, true, systemd, false, false,
                )
                .unwrap(),
            )
            .unwrap();
            config["mounts"]
                .as_array_mut()
                .unwrap()
                .extend(rendered.clone());
            let bench_mount = config["mounts"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["destination"] == "/mnt/bench-volume")
                .expect("persistent volume mount must appear in OCI config");
            assert_eq!(bench_mount["source"], "/run/codewire/volumes/CWVOL0");
            assert_eq!(
                bench_mount["options"],
                serde_json::json!(["rbind", "rw", "nosuid", "nodev", "noatime", "nodiratime"])
            );
        }

        // Regression guard: `publish_workspace_oci_config` must run after
        // `hosted.prepare` in `guest.rs` so `MOUNTED_VOLUMES` is populated
        // before `/generation/bundle/config.json` is written.
        let guest_src = include_str!("../guest.rs");
        let prepare_pos = guest_src
            .find("hosted.prepare(&plan, allow_root)?;")
            .expect("hosted.prepare call in run_init");
        let publish_pos = guest_src
            .find("publish_workspace_oci_config(&plan, allow_root, cw_runtime_catalog.is_some())?;")
            .expect("publish_workspace_oci_config call in run_init");
        assert!(
            publish_pos > prepare_pos,
            "publish_workspace_oci_config must run after hosted.prepare"
        );
    }
}
