//! Private chroot layout and device setup for the guest-local Docker daemon.

use super::*;

pub(super) const DOCKER_ROOT_PATH: &str = "/run/codewire/docker-root";

/// The image paths the private Docker root needs before any validation of
/// their metadata.
const DOCKER_TOOLING_PATHS: [&str; 2] = ["usr/local/bin/dockerd", "usr/sbin/xtables-nft-multi"];

const DOCKER_ROOT_DIRECTORIES: &[(&str, u32)] = &[
    ("usr", 0o755),
    ("etc", 0o755),
    ("etc/ssl", 0o755),
    ("var", 0o755),
    ("var/lib", 0o755),
    ("var/lib/docker", 0o700),
    ("run", 0o755),
    ("run/codewire", 0o700),
    ("run/codewire/bin", 0o700),
    ("run/codewire/docker", 0o750),
    ("run/codewire/docker-exec", 0o700),
    ("tmp", 0o1777),
    ("workspace", 0o700),
    ("home", 0o755),
    ("root", 0o700),
    ("proc", 0o555),
    ("sys", 0o555),
    ("dev", 0o755),
];

pub(super) fn docker_tooling_present(root: &Path) -> bool {
    DOCKER_TOOLING_PATHS
        .iter()
        .all(|path| fs::symlink_metadata(root.join(path)).is_ok())
}

/// A musl image, such as Alpine's Docker-in-Docker image, keeps its dynamic loader and
/// C library in a real `/lib` directory. Glibc images keep theirs beneath
/// `/usr`, which the private Docker root already shares.
fn musl_library_directory(root: &Path) -> bool {
    let loader = format!("lib/ld-musl-{}.so.1", std::env::consts::ARCH);
    fs::symlink_metadata(root.join("lib")).is_ok_and(|metadata| metadata.file_type().is_dir())
        && fs::symlink_metadata(root.join(loader))
            .is_ok_and(|metadata| metadata.file_type().is_file())
}

#[derive(Debug, PartialEq, Eq)]
struct ConfinedBindMount {
    source: String,
    target: String,
    recursive: bool,
}

fn docker_root_confined_mounts(plan: &WorkspacePlan) -> Result<Vec<ConfinedBindMount>> {
    let home = Path::new(&plan.identity.home);
    let docker_home = Path::new(DOCKER_ROOT_PATH).join(
        home.strip_prefix("/")
            .context("derive private Docker daemon home path")?,
    );
    Ok(vec![
        ConfinedBindMount {
            source: DOCKER_DATA_PATH.to_owned(),
            target: format!("{DOCKER_ROOT_PATH}{DOCKER_DATA_PATH}"),
            recursive: false,
        },
        ConfinedBindMount {
            source: DOCKER_RUNTIME_PATH.to_owned(),
            target: format!("{DOCKER_ROOT_PATH}{DOCKER_RUNTIME_PATH}"),
            recursive: false,
        },
        ConfinedBindMount {
            source: super::docker_daemon::DOCKER_EXEC_ROOT_PATH.to_owned(),
            target: format!(
                "{DOCKER_ROOT_PATH}{}",
                super::docker_daemon::DOCKER_EXEC_ROOT_PATH
            ),
            recursive: false,
        },
        ConfinedBindMount {
            source: WORKSPACE_PATH.to_owned(),
            target: format!("{DOCKER_ROOT_PATH}{WORKSPACE_PATH}"),
            recursive: true,
        },
        ConfinedBindMount {
            source: home
                .to_str()
                .context("Docker workspace home is not UTF-8")?
                .to_owned(),
            target: docker_home
                .to_str()
                .context("private Docker daemon home is not UTF-8")?
                .to_owned(),
            recursive: true,
        },
        ConfinedBindMount {
            source: super::workspace_tmp::WORKSPACE_TMP_PATH.to_owned(),
            target: format!("{DOCKER_ROOT_PATH}/tmp"),
            recursive: true,
        },
    ])
}

pub(super) fn prepare_docker_root(plan: &WorkspacePlan) -> Result<()> {
    create_dir(
        Path::new(super::docker_daemon::DOCKER_EXEC_ROOT_PATH),
        0o700,
    )?;
    create_dir(Path::new(DOCKER_ROOT_PATH), 0o700)?;
    mount_fs(
        "tmpfs",
        DOCKER_ROOT_PATH,
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "mode=0700,size=4m",
    )
    .context("mount private Docker daemon root")?;
    for &(relative, mode) in DOCKER_ROOT_DIRECTORIES {
        create_dir(&Path::new(DOCKER_ROOT_PATH).join(relative), mode)?;
    }
    let home = Path::new(&plan.identity.home);
    let docker_home = Path::new(DOCKER_ROOT_PATH).join(
        home.strip_prefix("/")
            .context("derive private Docker daemon home path")?,
    );
    fs::create_dir_all(&docker_home).context("create private Docker daemon home path")?;
    create_dir(&docker_home, 0o700)?;

    bind_mount_read_only(
        &format!("{ROOT_MERGED_PATH}/usr"),
        &format!("{DOCKER_ROOT_PATH}/usr"),
    )?;
    bind_mount_read_only(
        &format!("{ROOT_MERGED_PATH}/etc/ssl"),
        &format!("{DOCKER_ROOT_PATH}/etc/ssl"),
    )?;
    for mount in docker_root_confined_mounts(plan)? {
        bind_mount_confined(&mount.source, &mount.target, mount.recursive)?;
    }

    prepare_docker_root_links_and_tools()?;
    prepare_docker_root_virtual_filesystems()?;
    prepare_docker_devices()?;
    Ok(())
}

fn prepare_docker_root_links_and_tools() -> Result<()> {
    for (link, target) in [
        ("bin", "usr/bin"),
        ("sbin", "usr/sbin"),
        ("var/run", "/run"),
    ] {
        create_symlink(target, &format!("{DOCKER_ROOT_PATH}/{link}"))?;
    }
    let (library_directory, loader_link, loader_target) = match std::env::consts::ARCH {
        "x86_64" => (
            "x86_64-linux-gnu",
            "lib64/ld-linux-x86-64.so.2",
            "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
        ),
        "aarch64" => (
            "aarch64-linux-gnu",
            "lib/ld-linux-aarch64.so.1",
            "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
        ),
        _ => bail!("private Docker daemon architecture is unsupported"),
    };
    create_dir(&Path::new(DOCKER_ROOT_PATH).join("lib"), 0o755)?;
    create_dir(&Path::new(DOCKER_ROOT_PATH).join("lib64"), 0o755)?;
    if musl_library_directory(Path::new(ROOT_MERGED_PATH)) {
        // The image's iptables tools load musl from /lib, outside /usr.
        bind_mount_read_only(
            &format!("{ROOT_MERGED_PATH}/lib"),
            &format!("{DOCKER_ROOT_PATH}/lib"),
        )?;
    } else {
        create_symlink(
            &format!("/usr/lib/{library_directory}"),
            &format!("{DOCKER_ROOT_PATH}/lib/{library_directory}"),
        )?;
        create_symlink(loader_target, &format!("{DOCKER_ROOT_PATH}/{loader_link}"))?;
    }

    let iptables = Path::new(DOCKER_ROOT_PATH).join("usr/sbin/xtables-nft-multi");
    let metadata =
        fs::symlink_metadata(&iptables).context("inspect sealed Docker iptables tool")?;
    ensure!(
        metadata.file_type().is_file()
            && metadata.uid() == 0
            && metadata.permissions().mode() & 0o111 != 0,
        "sealed Docker iptables tool metadata is invalid"
    );
    for tool in [
        "iptables",
        "iptables-save",
        "iptables-restore",
        "ip6tables",
        "ip6tables-save",
        "ip6tables-restore",
    ] {
        create_symlink(
            "/usr/sbin/xtables-nft-multi",
            &format!("{DOCKER_ROOT_PATH}/run/codewire/bin/{tool}"),
        )?;
    }
    Ok(())
}

fn prepare_docker_root_virtual_filesystems() -> Result<()> {
    write_durable(
        &Path::new(DOCKER_ROOT_PATH).join("etc/resolv.conf"),
        format!("nameserver {NETWORK_GATEWAY_ADDRESS}\noptions timeout:2 attempts:3\n").as_bytes(),
        0o444,
    )?;
    // `/proc` is mounted later by `docker-namespace-init` inside the dedicated
    // child Docker PID namespace + private mount namespace so outer guest PIDs
    // and `/proc/1/root` never enter `DOCKER_ROOT_PATH` (`#8582`).
    mount_fs(
        "sysfs",
        &format!("{DOCKER_ROOT_PATH}/sys"),
        "sysfs",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC | libc::MS_RDONLY,
        "",
    )
    .context("mount private Docker sysfs")?;
    bind_mount_confined(
        CGROUP_ROOT_PATH,
        &format!("{DOCKER_ROOT_PATH}{CGROUP_ROOT_PATH}"),
        true,
    )?;
    Ok(())
}

fn prepare_docker_devices() -> Result<()> {
    let dev = format!("{DOCKER_ROOT_PATH}/dev");
    mount_fs(
        "tmpfs",
        &dev,
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        "mode=0755,size=16m",
    )
    .context("mount private Docker device filesystem")?;
    create_dir(&Path::new(&dev).join("pts"), 0o755)?;
    create_dir(&Path::new(&dev).join("shm"), 0o1777)?;
    mount_fs(
        "devpts",
        &format!("{dev}/pts"),
        "devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        "newinstance,ptmxmode=0666,mode=0620,gid=5",
    )
    .context("mount private Docker devpts")?;
    mount_fs(
        "tmpfs",
        &format!("{dev}/shm"),
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "mode=1777,size=64m",
    )
    .context("mount private Docker shared memory")?;
    create_symlink("pts/ptmx", &format!("{dev}/ptmx"))?;
    for device in ["null", "zero", "full", "random", "urandom", "tty"] {
        let target = Path::new(&dev).join(device);
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&target)
            .with_context(|| format!("create private Docker device target {device}"))?;
        mount_fs(
            &format!("/dev/{device}"),
            target
                .to_str()
                .context("private Docker device target is not UTF-8")?,
            "none",
            libc::MS_BIND,
            "",
        )
        .with_context(|| format!("bind private Docker device {device}"))?;
    }
    for (link, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        create_symlink(target, &format!("{dev}/{link}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn docker_tooling_requires_dockerd_and_iptables_in_the_image() {
        let root = tempfile::tempdir().unwrap();
        assert!(!docker_tooling_present(root.path()));
        fs::create_dir_all(root.path().join("usr/local/bin")).unwrap();
        fs::write(root.path().join("usr/local/bin/dockerd"), b"").unwrap();
        assert!(!docker_tooling_present(root.path()));
        fs::create_dir_all(root.path().join("usr/sbin")).unwrap();
        fs::write(root.path().join("usr/sbin/xtables-nft-multi"), b"").unwrap();
        assert!(docker_tooling_present(root.path()));
    }

    #[test]
    fn only_a_real_lib_directory_with_the_musl_loader_selects_the_musl_layout() {
        let loader = format!("ld-musl-{}.so.1", std::env::consts::ARCH);
        // Glibc (usr-merged): /lib is a symlink into /usr.
        let glibc = tempfile::tempdir().unwrap();
        fs::create_dir_all(glibc.path().join("usr/lib")).unwrap();
        std::os::unix::fs::symlink("usr/lib", glibc.path().join("lib")).unwrap();
        fs::write(glibc.path().join("usr/lib").join(&loader), b"").unwrap();
        assert!(!musl_library_directory(glibc.path()));
        // A real /lib without the musl loader.
        let other = tempfile::tempdir().unwrap();
        fs::create_dir_all(other.path().join("lib")).unwrap();
        assert!(!musl_library_directory(other.path()));
        // A symlinked loader is not admitted.
        std::os::unix::fs::symlink("/elsewhere", other.path().join("lib").join(&loader)).unwrap();
        assert!(!musl_library_directory(other.path()));
        // Alpine: the loader is a regular file in a real /lib.
        let musl = tempfile::tempdir().unwrap();
        fs::create_dir_all(musl.path().join("lib")).unwrap();
        fs::write(musl.path().join("lib").join(&loader), b"").unwrap();
        assert!(musl_library_directory(musl.path()));
    }

    #[test]
    fn docker_root_chroot_binds_shared_workspace_tmp_alongside_workspace_and_home() {
        let plan = super::super::tests::test_workspace_plan();
        assert!(DOCKER_ROOT_DIRECTORIES.contains(&("tmp", 0o1777)));
        assert!(DOCKER_ROOT_DIRECTORIES.contains(&("run/codewire/docker-exec", 0o700)));
        let mounts = docker_root_confined_mounts(&plan).unwrap();
        assert!(mounts.contains(&ConfinedBindMount {
            source: super::super::docker_daemon::DOCKER_EXEC_ROOT_PATH.to_owned(),
            target: format!(
                "{DOCKER_ROOT_PATH}{}",
                super::super::docker_daemon::DOCKER_EXEC_ROOT_PATH
            ),
            recursive: false,
        }));
        let expected_home_target = format!(
            "{DOCKER_ROOT_PATH}/{}",
            Path::new(&plan.identity.home)
                .strip_prefix("/")
                .unwrap()
                .display()
        );
        assert!(mounts.contains(&ConfinedBindMount {
            source: WORKSPACE_PATH.to_owned(),
            target: format!("{DOCKER_ROOT_PATH}{WORKSPACE_PATH}"),
            recursive: true,
        }));
        assert!(mounts.contains(&ConfinedBindMount {
            source: plan.identity.home.clone(),
            target: expected_home_target,
            recursive: true,
        }));
        assert!(mounts.contains(&ConfinedBindMount {
            source: super::workspace_tmp::WORKSPACE_TMP_PATH.to_owned(),
            target: format!("{DOCKER_ROOT_PATH}/tmp"),
            recursive: true,
        }));
    }

    #[test]
    fn docker_root_and_workspace_container_share_exact_same_tmp_source() {
        let plan = super::super::tests::test_workspace_plan();
        let docker_mounts = docker_root_confined_mounts(&plan).unwrap();
        let docker_tmp = docker_mounts
            .iter()
            .find(|mount| mount.target == format!("{DOCKER_ROOT_PATH}/tmp"))
            .expect("dockerd /tmp bind mount");
        let config: serde_json::Value =
            serde_json::from_slice(&super::oci_config::workspace_oci_config(&plan).unwrap())
                .unwrap();
        let workspace_tmp = config["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|mount| mount["destination"] == "/tmp")
            .expect("workspace /tmp mount");

        assert_eq!(workspace_tmp["source"], docker_tmp.source);
        assert_eq!(docker_tmp.source, super::workspace_tmp::WORKSPACE_TMP_PATH);
        assert_ne!(docker_tmp.source, "/tmp");
    }

    #[test]
    fn docker_cgroup_v1_hierarchy_binds_cpu_and_pids_for_guest_dockerd() {
        // `prepare_docker_root_virtual_filesystems` bind-mounts `CGROUP_ROOT_PATH`
        // (hosting the v1 `CGROUP_HIERARCHY_PATH`) into the private Docker root.
        // Guest `dockerd` runs in cgroup v1 mode and rejects `docker run --cpus`
        // with "NanoCPUs can not be set" if `cpu` is absent from that hierarchy.
        let controllers: Vec<&str> = WORKLOAD_CGROUP_V1_CONTROLLERS.split(',').collect();
        for required in ["cpu", "cpuacct", "devices", "freezer", "pids"] {
            assert!(
                controllers.contains(&required),
                "guest dockerd cgroup v1 hierarchy must bind {required}; got {controllers:?}"
            );
        }
        // Standard non-confidential VMs must simultaneously enable delegated
        // writable cgroup v2 (`memory`, `io`, `cpuset` unbound in v1) and
        // allow `/dev/fuse` (`c 10:229`) for `fuse-overlayfs` without breaking
        // guest `docker run --cpus`.
        for cgroup2_free in ["memory", "io", "cpuset"] {
            assert!(
                !controllers.contains(&cgroup2_free),
                "{cgroup2_free} must stay unbound in v1 for delegated cgroup v2"
            );
        }
        assert!(crate::guest::systemd_init::delegated_cgroup2_active(
            true, false, true, false
        ));
        let plan = crate::guest::tests::test_workspace_plan();
        let oci: serde_json::Value = serde_json::from_slice(
            &crate::guest::oci_config::workspace_oci_config_with_all_options(
                &plan, true, true, true, false, false, false,
            )
            .expect("standard hosted OCI config"),
        )
        .expect("parse OCI config");
        let devices = oci["linux"]["devices"].as_array().expect("devices array");
        assert!(
            devices
                .iter()
                .any(|d| d["path"] == "/dev/fuse" && d["major"] == 10 && d["minor"] == 229),
            "standard hosted workspace must expose /dev/fuse (c 10:229) for fuse-overlayfs"
        );
    }
}
