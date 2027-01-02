use std::net::Ipv4Addr;
use std::path::PathBuf;

use codewire_metal_holder::protocol::{AdoptedVmEntry, VmRole};
use time::OffsetDateTime;

use super::{parse_uid_from_socket_path, resolve_adopted_vmm_owner_uid};
use crate::control_manifest::{CONTROL_MANIFEST_SCHEMA_VERSION, VmControlManifest};
use crate::credentials::{PersistedCredentialHashes, SaltedTokenHash};
use crate::types::{LaunchMode, VmPhase, VmResources};
use crate::uid_pool::UidSlot;

fn standby_manifest(vmm_uid: Option<u32>, socket_uid: Option<u32>) -> VmControlManifest {
    let sock_prefix = socket_uid.map(|uid| format!("/var/lib/cw-metal-holder/s/cw-{uid}/h/vms/v"));
    VmControlManifest {
        schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
        vm_id: "vm-standby-1".to_owned(),
        environment_id: "env-1".to_owned(),
        organization_id: "org-1".to_owned(),
        claim_uid: "claim-1".to_owned(),
        pod_uid: "pod-1".to_owned(),
        incarnation_uid: None,
        phase: VmPhase::Running,
        launch_mode: LaunchMode::ColdBoot,
        confidential: false,
        dedicated_cpu: false,
        nested_kvm: false,
        vmm_backend: Default::default(),
        migration_epoch: 1,
        created_at: OffsetDateTime::now_utc(),
        holder_vm_id: Some("standby-abc123".to_owned()),
        holder_vm_token: Some("hvm-tok-1".to_owned()),
        supervisor_pid: Some(100),
        supervisor_start_ticks: Some(10),
        launcher_pid: Some(101),
        launcher_start_ticks: Some(11),
        ch_pid: Some(102),
        ch_start_ticks: Some(12),
        uid_slot: 12,
        uid: 200_012,
        gid: 200_012,
        vmm_uid,
        vmm_gid: vmm_uid,
        cgroup_path: PathBuf::from("/sys/fs/cgroup/vm-standby-abc123"),
        netns_path: None,
        ch_api_socket: sock_prefix
            .as_ref()
            .map(|p| PathBuf::from(format!("{p}/api.sock"))),
        vsock_socket: sock_prefix
            .as_ref()
            .map(|p| PathBuf::from(format!("{p}/vsock/vsock.sock"))),
        disk_path: None,
        dm_thin_lv: None,
        attached_volumes: Vec::new(),
        runtime_artifact_sha256: None,
        runtime_dir_name: Some("wabc123456789".to_owned()),
        resources: VmResources {
            vcpus: 2,
            memory_mib: 1024,
            disk_gib: 32,
        },
        baseline_cpu_quota_us: 200_000,
        throttled_cpu_percent: None,
        quarantined: false,
        balloon_target_mib: 0,
        direct_udp_port: None,
        tenant_vni: 10,
        virtual_ip: Ipv4Addr::new(10, 240, 0, 12),
        credentials: PersistedCredentialHashes {
            daemon_token: SaltedTokenHash::from_plaintext("daemon-tok"),
            egress_token: SaltedTokenHash::from_plaintext("egress-tok"),
            sandbox_api_token: None,
        },
    }
}

fn standby_entry(uid: Option<u32>) -> AdoptedVmEntry {
    AdoptedVmEntry {
        vm_id: "standby-abc123".to_owned(),
        holder_vm_token: "hvm-tok-1".to_owned(),
        role: VmRole::Standby,
        supervisor_pid: 100,
        supervisor_start_ticks: 10,
        launcher_pid: Some(101),
        launcher_start_ticks: Some(11),
        ch_pid: Some(102),
        ch_start_ticks: Some(12),
        uid,
        cgroup_path: None,
        direct_udp_port: None,
        has_vsock_api_fd: false,
        has_log_fds: false,
        runtime_artifact_sha256: None,
        image_disk_build_id: None,
        tearing_down: false,
    }
}

#[test]
fn parse_uid_from_socket_path_matches_only_cw_numeric_parent_dir() {
    assert_eq!(
        parse_uid_from_socket_path(
            std::path::Path::new(
                "/var/lib/cw-metal-holder/s/cw-210025/abcd/vms/v/vsock/vsock.sock"
            ),
            200_000,
        ),
        Some(210_025)
    );
    assert_eq!(
        parse_uid_from_socket_path(
            std::path::Path::new("/var/lib/cw-metal-worker/netns/cw-vm-123/vsock.sock"),
            200_000,
        ),
        None
    );
    assert_eq!(
        parse_uid_from_socket_path(std::path::Path::new("/tmp/cw-0/vsock.sock"), 200_000),
        None
    );
}

#[test]
fn resolve_adopted_vmm_owner_uid_covers_persisted_legacy_and_fail_closed_cases() {
    let regular_slot = UidSlot {
        slot_index: 12,
        uid: 200_012,
        gid: 200_012,
    };

    // 1. Persisted vmm_uid succeeds even when an older OnDelete holder omits entry.uid.
    let m_persisted = standby_manifest(Some(210_025), Some(210_025));
    let e_old_holder = standby_entry(None);
    assert_eq!(
        resolve_adopted_vmm_owner_uid(
            &m_persisted,
            &e_old_holder,
            regular_slot,
            200_000,
            Some(210_025),
            true,
        ),
        Ok((210_025, 210_025))
    );

    // 2. Legacy pre-fix manifest (vmm_uid=None) + old holder (entry.uid=None)
    //    recovers 210025 from tamper-isolated cw-<uid> socket path and verifies SO_PEERCRED.
    let m_legacy = standby_manifest(None, Some(210_025));
    assert_eq!(
        resolve_adopted_vmm_owner_uid(
            &m_legacy,
            &e_old_holder,
            regular_slot,
            200_000,
            Some(210_025),
            true,
        ),
        Ok((210_025, 210_025))
    );

    // 3. Mismatched SO_PEERCRED fails closed (never accepts regular slot 200012 or wrong UID).
    let err = resolve_adopted_vmm_owner_uid(
        &m_persisted,
        &e_old_holder,
        regular_slot,
        200_000,
        Some(200_012),
        true,
    )
    .expect_err("SO_PEERCRED mismatch must fail closed");
    assert!(err.contains("peer UID mismatch"), "unexpected err: {err}");

    // 4. Conflicting manifest.vmm_uid vs holder entry.uid fails closed.
    let e_conflict = standby_entry(Some(210_099));
    let err = resolve_adopted_vmm_owner_uid(
        &m_persisted,
        &e_conflict,
        regular_slot,
        200_000,
        Some(210_025),
        true,
    )
    .expect_err("conflicting manifest and holder UIDs must fail closed");
    assert!(
        err.contains("manifest.vmm_uid=210025"),
        "unexpected err: {err}"
    );

    // 5. Privileged vmm_uid=0 fails closed.
    let m_root = standby_manifest(Some(0), None);
    let err =
        resolve_adopted_vmm_owner_uid(&m_root, &e_old_holder, regular_slot, 200_000, Some(0), true)
            .expect_err("privileged vmm_uid=0 must fail closed");
    assert!(err.contains("below uid_base"), "unexpected err: {err}");

    // 6. Conflicting ch_api_socket vs vsock_socket cw-<uid> paths fail closed.
    let mut m_split_socks = standby_manifest(None, Some(210_025));
    m_split_socks.vsock_socket = Some(PathBuf::from(
        "/var/lib/cw-metal-holder/s/cw-210099/h/vms/v/vsock/vsock.sock",
    ));
    let err = resolve_adopted_vmm_owner_uid(
        &m_split_socks,
        &e_old_holder,
        regular_slot,
        200_000,
        Some(210_025),
        true,
    )
    .expect_err("disagreeing ch_api_socket and vsock_socket UIDs must fail closed");
    assert!(err.contains("disagrees"), "unexpected err: {err}");

    // 7. Missing SO_PEERCRED on root enforcement fails closed.
    let err = resolve_adopted_vmm_owner_uid(
        &m_persisted,
        &e_old_holder,
        regular_slot,
        200_000,
        None,
        true,
    )
    .expect_err("missing SO_PEERCRED under root enforcement must fail closed");
    assert!(err.contains("SO_PEERCRED"), "unexpected err: {err}");

    // 8. vmm_gid disagreeing with vmm_uid fails closed.
    let mut m_bad_gid = standby_manifest(Some(210_025), Some(210_025));
    m_bad_gid.vmm_gid = Some(210_026);
    let err = resolve_adopted_vmm_owner_uid(
        &m_bad_gid,
        &e_old_holder,
        regular_slot,
        200_000,
        Some(210_025),
        true,
    )
    .expect_err("vmm_gid disagreeing with vmm_uid must fail closed");
    assert!(err.contains("vmm_gid"), "unexpected err: {err}");
}

#[test]
fn restarted_standby_workload_adopts_warm_pool_uid_and_rejects_foreign_uids() {
    let regular_slot = UidSlot {
        slot_index: 1,
        uid: 200_001,
        gid: 200_001,
    };

    // Restarted standby-claimed VM (`stop_vm -> start_vm` / `replace_vm`):
    // holder entry now runs under `VmRole::Workload` with `entry.vm_id == manifest.vm_id`
    // and `holder_vm_id == None`, while preserving its original standby UID `210_020`,
    // `cw-210020` socket paths, and `w<hex>` runtime dir.
    let mut restarted_legacy = standby_manifest(None, Some(210_020));
    restarted_legacy.vm_id = "sandbox-restarted-standby".to_owned();
    restarted_legacy.holder_vm_id = None;
    restarted_legacy.uid_slot = regular_slot.slot_index;
    restarted_legacy.uid = regular_slot.uid;
    restarted_legacy.gid = regular_slot.gid;
    restarted_legacy.runtime_dir_name = Some("w1a2b3c4d5e6".to_owned());

    let mut restarted_entry = standby_entry(Some(210_020));
    restarted_entry.vm_id = restarted_legacy.vm_id.clone();
    restarted_entry.role = VmRole::Workload;

    assert_eq!(
        resolve_adopted_vmm_owner_uid(
            &restarted_legacy,
            &restarted_entry,
            regular_slot,
            200_000,
            Some(210_020),
            true,
        ),
        Ok((210_020, 210_020)),
        "restarted standby-claimed workload with pre-vmm_uid manifest must adopt standby UID 210020"
    );

    // Even when manifest socket paths lack `cw-<uid>`, `w<hex>` standby runtime dir
    // corroborates the warm-pool UID together with holder + SO_PEERCRED.
    let mut restarted_runtime_dir_only = restarted_legacy.clone();
    restarted_runtime_dir_only.ch_api_socket =
        Some(PathBuf::from("/var/lib/cw-metal-worker/vms/s/ch.sock"));
    restarted_runtime_dir_only.vsock_socket =
        Some(PathBuf::from("/var/lib/cw-metal-worker/vms/s/vsock.sock"));
    assert_eq!(
        resolve_adopted_vmm_owner_uid(
            &restarted_runtime_dir_only,
            &restarted_entry,
            regular_slot,
            200_000,
            Some(210_020),
            true,
        ),
        Ok((210_020, 210_020)),
        "restarted standby-claimed workload with w<hex> runtime_dir_name must adopt standby UID 210020"
    );

    // Negative 1: genuine non-standby cold-boot VM (`1-deadbeef`, no `cw-210020` socket,
    // no `vmm_uid`, no `holder_vm_id`, `VmRole::Workload`) whose holder/peer UID is a
    // warm-pool UID MUST fail closed.
    let mut cold_boot_manifest = restarted_runtime_dir_only.clone();
    cold_boot_manifest.runtime_dir_name = Some("1-deadbeef".to_owned());
    let err = resolve_adopted_vmm_owner_uid(
        &cold_boot_manifest,
        &restarted_entry,
        regular_slot,
        200_000,
        Some(210_020),
        true,
    )
    .expect_err("non-standby cold-boot VM with foreign warm-pool UID must fail closed");
    assert!(
        err.contains("non-standby adopted VMM UID mismatch"),
        "unexpected err: {err}"
    );

    // Negative 2: foreign regular-pool UID (another tenant's slot `200_002` != `200_001`)
    // MUST fail closed even if sockets, holder, vmm_uid, and SO_PEERCRED all report `200_002`.
    let mut foreign_regular = standby_manifest(Some(200_002), Some(200_002));
    foreign_regular.vm_id = "sandbox-foreign-regular".to_owned();
    foreign_regular.holder_vm_id = None;
    foreign_regular.uid_slot = regular_slot.slot_index;
    foreign_regular.uid = regular_slot.uid;
    foreign_regular.gid = regular_slot.gid;
    let mut foreign_regular_entry = standby_entry(Some(200_002));
    foreign_regular_entry.vm_id = foreign_regular.vm_id.clone();
    foreign_regular_entry.role = VmRole::Workload;
    let err = resolve_adopted_vmm_owner_uid(
        &foreign_regular,
        &foreign_regular_entry,
        regular_slot,
        200_000,
        Some(200_002),
        true,
    )
    .expect_err("foreign regular-pool UID must fail closed");
    assert!(
        err.contains("outside warm-pool standby range"),
        "unexpected err: {err}"
    );

    // Negative 3: out-of-range foreign UID (`250_000`) MUST fail closed even on Standby role.
    let foreign_oor = standby_manifest(None, Some(250_000));
    let foreign_oor_entry = standby_entry(Some(250_000));
    let err = resolve_adopted_vmm_owner_uid(
        &foreign_oor,
        &foreign_oor_entry,
        regular_slot,
        200_000,
        Some(250_000),
        true,
    )
    .expect_err("out-of-range foreign UID must fail closed");
    assert!(
        err.contains("outside warm-pool standby range"),
        "unexpected err: {err}"
    );
}
