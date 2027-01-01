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
fn state_memfd_write_overwrite_shrink_and_read_roundtrip() {
    use std::os::fd::AsFd as _;

    let fd = linux::create_state_memfd().expect("create state memfd");
    assert_eq!(
        linux::read_state_snapshot(fd.as_fd()).expect("empty read"),
        None
    );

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
            },
        ],
    };
    linux::write_state_snapshot(fd.as_fd(), &big).expect("write big");
    assert_eq!(
        linux::read_state_snapshot(fd.as_fd()).expect("read big"),
        Some(big)
    );

    // Overwriting with a smaller snapshot must truncate trailing bytes cleanly.
    let small = HolderStateSnapshot {
        version: STATE_SNAPSHOT_VERSION,
        next_vm_seq: 11,
        vms: Vec::new(),
    };
    linux::write_state_snapshot(fd.as_fd(), &small).expect("write small");
    assert_eq!(
        linux::read_state_snapshot(fd.as_fd()).expect("read small"),
        Some(small)
    );
}
