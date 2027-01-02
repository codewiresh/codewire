use std::path::PathBuf;

use super::*;

#[test]
fn control_messages_and_state_snapshot_json_roundtrip() {
    let snap = HolderStateSnapshot {
        version: STATE_SNAPSHOT_VERSION,
        next_vm_seq: 42,
        vms: vec![PersistedVmRecord {
            vm_id: "vm-1".to_owned(),
            holder_vm_token: "hvm-2-1-abc".to_owned(),
            role: VmRole::Workload,
            uid: Some(200_000),
            gid: Some(200_000),
            supervisor_pid: 100,
            supervisor_start_ticks: 12345,
            launcher_pid: Some(101),
            launcher_start_ticks: Some(12346),
            cgroup_path: Some(PathBuf::from("/var/lib/cw-metal-holder/cgroup/vm-1")),
            direct_udp_port: Some(61001),
            vsock_api_socket_path: Some(PathBuf::from("/tmp/vsock.sock_7785")),
            runtime_artifact_sha256: Some("a".repeat(64)),
            image_disk_build_id: Some("build-1".to_owned()),
            tearing_down: false,
        }],
        vmm_upgrades: vec![PersistedVmmUpgradeLease {
            vm_id: "vm-1".to_owned(),
            cgroup_path: Some(PathBuf::from("/var/lib/cw-metal-holder/cgroup/vm-1")),
            baseline_memory_max_bytes: Some(1024 * 1024 * 1024),
            baseline_memory_high_bytes: Some(960 * 1024 * 1024),
            remaining_ms: 15_000,
        }],
    };
    let encoded = serde_json::to_vec(&snap).expect("encode snapshot");
    let decoded: HolderStateSnapshot = serde_json::from_slice(&encoded).expect("decode snapshot");
    assert_eq!(snap, decoded);

    let msg = HolderToInit::BeginHotSwap {
        binary_sha256: "b".repeat(64),
        signature_hex: "c".repeat(128),
    };
    let encoded_msg = serde_json::to_vec(&msg).expect("encode msg");
    let decoded_msg: HolderToInit = serde_json::from_slice(&encoded_msg).expect("decode msg");
    assert_eq!(msg, decoded_msg);
}

#[cfg(target_os = "linux")]
#[test]
fn state_memfd_atomic_sealed_snapshots_and_version_validation() {
    use std::os::fd::{AsFd as _, AsRawFd as _};

    // Empty initial state memfd is sealed immutable and decodes as None.
    let empty_fd = linux::create_state_memfd().expect("create state memfd");
    assert_eq!(
        linux::validate_sealed_state_snapshot(empty_fd.as_fd()).expect("validate empty"),
        None
    );
    // Attempting to mutate or truncate an active state_fd in place must fail with EPERM.
    // SAFETY: testing that sealed memfd rejects in-place write/ftruncate.
    unsafe {
        let byte = 0x41_u8;
        assert_eq!(
            libc::write(empty_fd.as_raw_fd(), (&raw const byte).cast(), 1),
            -1
        );
        assert_eq!(libc::ftruncate(empty_fd.as_raw_fd(), 10), -1);
    }

    let big = HolderStateSnapshot {
        version: STATE_SNAPSHOT_VERSION,
        next_vm_seq: 10,
        vms: vec![
            PersistedVmRecord {
                vm_id: "vm-a".to_owned(),
                holder_vm_token: "tok-a".to_owned(),
                role: VmRole::Workload,
                uid: None,
                gid: None,
                supervisor_pid: 10,
                supervisor_start_ticks: 100,
                launcher_pid: None,
                launcher_start_ticks: None,
                cgroup_path: None,
                direct_udp_port: None,
                vsock_api_socket_path: None,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
                tearing_down: false,
            },
            PersistedVmRecord {
                vm_id: "vm-b".to_owned(),
                holder_vm_token: "tok-b".to_owned(),
                role: VmRole::Standby,
                uid: None,
                gid: None,
                supervisor_pid: 20,
                supervisor_start_ticks: 200,
                launcher_pid: None,
                launcher_start_ticks: None,
                cgroup_path: None,
                direct_udp_port: None,
                vsock_api_socket_path: None,
                runtime_artifact_sha256: None,
                image_disk_build_id: None,
                tearing_down: false,
            },
        ],
        vmm_upgrades: Vec::new(),
    };
    let big_fd =
        linux::create_sealed_state_snapshot_memfd(&big).expect("create sealed big snapshot");
    // Seek away from offset 0 to prove `read_state_snapshot` uses `pread` and
    // is immune to shared open-file-description cursor races.
    // SAFETY: `lseek` on valid owned memfd.
    assert!(unsafe { libc::lseek(big_fd.as_raw_fd(), 15, libc::SEEK_SET) } >= 0);
    assert_eq!(
        linux::validate_sealed_state_snapshot(big_fd.as_fd()).expect("read big"),
        Some(big.clone())
    );
    // In-place truncation on the sealed snapshot fd must fail with EPERM.
    // SAFETY: verifying sealed memfd cannot be truncated in place.
    assert_eq!(unsafe { libc::ftruncate(big_fd.as_raw_fd(), 0) }, -1);

    // Producing a new smaller snapshot creates a separate sealed memfd without
    // modifying `big_fd`.
    let small = HolderStateSnapshot {
        version: STATE_SNAPSHOT_VERSION,
        next_vm_seq: 11,
        vms: Vec::new(),
        vmm_upgrades: Vec::new(),
    };
    let small_fd =
        linux::create_sealed_state_snapshot_memfd(&small).expect("create sealed small snapshot");
    assert_eq!(
        linux::validate_sealed_state_snapshot(small_fd.as_fd()).expect("read small"),
        Some(small)
    );
    assert_eq!(
        linux::read_state_snapshot(big_fd.as_fd()).expect("big_fd still intact"),
        Some(big)
    );

    // Unsupported snapshot.version must fail closed on serialize AND deserialize.
    let bad_ver = HolderStateSnapshot {
        version: STATE_SNAPSHOT_VERSION + 42,
        next_vm_seq: 1,
        vms: Vec::new(),
        vmm_upgrades: Vec::new(),
    };
    assert!(linux::create_sealed_state_snapshot_memfd(&bad_ver).is_err());

    let raw_bad_fd = rustix::fs::memfd_create(
        c"bad-ver",
        rustix::fs::MemfdFlags::CLOEXEC | rustix::fs::MemfdFlags::ALLOW_SEALING,
    )
    .expect("memfd_create");
    let bad_bytes = serde_json::to_vec(&bad_ver).expect("encode bad version json");
    let mut f = std::fs::File::from(raw_bad_fd);
    std::io::Write::write_all(&mut f, &bad_bytes).expect("write bad version");
    let raw_bad_fd = std::os::fd::OwnedFd::from(f);
    assert!(
        linux::read_state_snapshot(raw_bad_fd.as_fd()).is_err(),
        "read_state_snapshot must reject unsupported snapshot.version"
    );
    assert!(
        linux::validate_sealed_state_snapshot(raw_bad_fd.as_fd()).is_err(),
        "unsealed state_fd must fail closed"
    );
}

#[test]
fn collect_preserved_holder_env_keeps_cw_metal_and_safe_vars_only() {
    let parent = vec![
        ("CW_METAL_NET_EGRESS_IFACE".to_owned(), "eth0".to_owned()),
        ("CW_METAL_CUSTOM_OPT".to_owned(), "enabled".to_owned()),
        ("RUST_LOG".to_owned(), "info".to_owned()),
        ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
        ("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned()),
        ("CW_HOLDER_INIT_PID".to_owned(), "99999".to_owned()),
        ("AWS_SECRET_ACCESS_KEY".to_owned(), "supersecret".to_owned()),
    ];
    let kept = collect_preserved_holder_env(parent);
    assert_eq!(
        kept,
        vec![
            ("CW_METAL_CUSTOM_OPT".to_owned(), "enabled".to_owned()),
            ("CW_METAL_NET_EGRESS_IFACE".to_owned(), "eth0".to_owned()),
            ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
            ("RUST_LOG".to_owned(), "info".to_owned()),
        ]
    );
}

#[cfg(target_os = "linux")]
#[test]
fn reap_or_kill_pid_never_discards_other_exited_children() {
    let mut active = std::process::Command::new("/bin/true")
        .spawn()
        .expect("spawn active");
    let active_pid = active.id();
    let candidate = std::process::Command::new("/bin/sleep")
        .arg("30")
        .spawn()
        .expect("spawn candidate");
    let candidate_pid = candidate.id();

    // Wait for `active` to become a zombie before reaping/killing `candidate`.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if matches!(
            crate::procfs::read_proc_state_and_start_ticks(active_pid),
            Ok(('Z', _))
        ) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    // Reaping/killing `candidate_pid` must NOT reap and discard `active_pid`.
    let _ = linux::reap_or_kill_pid(candidate_pid);
    // Drop `candidate` handle after kernel already reaped it so std doesn't leak.
    std::mem::forget(candidate);

    let reaped = linux::reap_all_nonblocking();
    assert!(
        reaped.iter().any(|(pid, _)| *pid == active_pid),
        "active_pid {active_pid} exit must still be observable via reap_all_nonblocking; got {reaped:?}"
    );
    // `active` was already reaped above; avoid double-wait warnings.
    let _ = active.try_wait();
}
