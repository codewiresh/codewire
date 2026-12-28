use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

use sha2::{Digest as _, Sha256};

use super::*;
use crate::pod_runtime::{DEFAULT_ROOT_DISK_BYTES, EgressMode, PodImageSource, VmState};
use crate::runner::{CheckpointImageDisk, RestoreBoot};
use crate::state::CHECKPOINT_VMM_FILES;

const DIGEST_A: &str = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const DIGEST_B: &str = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn sample_settings(runtime_digest: Option<&str>) -> PodSettings {
    PodSettings {
        vcpus: 2,
        memory_mib: 4096,
        state_disk_bytes: 20 * 1024 * 1024 * 1024,
        root_disk_bytes: DEFAULT_ROOT_DISK_BYTES,
        docker_disk_bytes: None,
        workspace_image: format!("registry.example/workspace@sha256:{}", "a".repeat(64)),
        image_source: PodImageSource::ImageDisk {
            image_disk_id: "1".repeat(64),
            build_id: "2".repeat(32),
        },
        platform_peers: Vec::new(),
        udp_peers: Vec::new(),
        vm_state: VmState::Existing,
        egress_mode: EgressMode::Broker,
        workspace_init: codewire_vmm_guest_probe::hosted_control::HostedWorkspaceInit::Image,
        restore_generation: Some(3),
        runtime_image_digest: runtime_digest.map(str::to_owned),
        oci_pull_only: false,
        workspace_block_device: None,
        migration_generation: None,
        migration_listen_port: codewire_daemon_proto::POD_RUNTIME_MIGRATION_PORT,
        migration_peer_cert_sha256: None,
    }
}

fn write_fake_snapshot(
    engine_root: &Path,
    settings: &PodSettings,
    restore_generation: u64,
    vmm_sha: &str,
    runtime_digest: &str,
) -> HibernateRecord {
    let checkpoints = vm_checkpoints_dir(engine_root);
    fs::create_dir_all(&checkpoints).unwrap();
    fs::set_permissions(&checkpoints, fs::Permissions::from_mode(0o700)).unwrap();
    let snap = checkpoints.join(CHECKPOINT_SNAPSHOT);
    fs::create_dir_all(&snap).unwrap();
    fs::set_permissions(&snap, fs::Permissions::from_mode(0o700)).unwrap();

    let config = b"{\"cpus\":2}";
    let state = b"{\"vcpus\":2}";
    let memory = vec![0x42_u8; 8192];
    fs::write(snap.join("config.json"), config).unwrap();
    fs::write(snap.join("state.json"), state).unwrap();
    fs::write(snap.join("memory-ranges"), &memory).unwrap();
    for name in CHECKPOINT_VMM_FILES {
        fs::set_permissions(snap.join(name), fs::Permissions::from_mode(0o400)).unwrap();
    }

    let PodImageSource::ImageDisk {
        image_disk_id,
        build_id,
    } = &settings.image_source
    else {
        unreachable!();
    };
    let restore = RestoreBoot {
        checkpoint_id: uuid::Uuid::new_v4(),
        source_environment_id: super::super::POD_VM_ID,
        config_sha256: format!("{:x}", Sha256::digest(config)),
        state_sha256: format!("{:x}", Sha256::digest(state)),
        memory_bytes: u64::try_from(memory.len()).unwrap(),
        setup_disk_bytes: None,
        vmm_sha256: vmm_sha.to_owned(),
        source_generation: restore_generation,
        skill_snapshot_sha256: None,
        environment_projection_sha256: None,
        managed_credential_clients: Default::default(),
        docker: false,
        unified_disk: false,
        cw_runtime_catalog_generation: None,
        daemon_vsock_port: 7777,
        intercept: false,
        image_disk: Some(CheckpointImageDisk {
            image_disk_id: image_disk_id.clone(),
            build_id: build_id.clone(),
        }),
        bound_secrets: Default::default(),
        state_identity: None,
        state_bytes: None,
        sealed_verified: false,
    };
    let record = hibernate::build_record(
        settings,
        image_disk_id,
        build_id,
        restore_generation,
        vmm_sha.to_owned(),
        runtime_digest.to_owned(),
        restore,
    );
    write_snapshot_record(engine_root, &record).unwrap();
    record
}

#[test]
fn admit_snapshot_restore_stages_checkpoint_and_enforces_one_shot_guard() {
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    fs::create_dir(&engine).unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    let settings = sample_settings(Some(DIGEST_A));
    let vmm_sha = "c".repeat(64);
    let written = write_fake_snapshot(&engine, &settings, 3, &vmm_sha, DIGEST_A);
    let ckpt_ino = fs::metadata(vm_checkpoints_dir(&engine)).unwrap().ino();

    let (kind, admitted) = admit_pending_restore(
        &engine,
        &settings,
        RestoreAdmission {
            image_disk_id: &"1".repeat(64),
            build_id: &"2".repeat(32),
            root_generation: "root-gen",
            expected_generation: 3,
            current_vmm_sha256: &vmm_sha,
        },
    )
    .expect("matching snapshot checkpoint must admit");
    assert_eq!(kind, RestoreKind::Snapshot);
    assert_eq!(admitted, written);
    // Moved atomically from checkpoints/snapshot -> checkpoints/in.
    assert!(vm_checkpoints_dir(&engine).join(CHECKPOINT_IN).is_dir());
    assert!(
        !vm_checkpoints_dir(&engine)
            .join(CHECKPOINT_SNAPSHOT)
            .exists()
    );
    // Generation guard consumed BEFORE VMM starts.
    assert!(
        !engine
            .join(SNAPSHOT_CHECKPOINT_DIR_NAME)
            .join("generation")
            .exists()
    );
    // checkpoints/ inode preserved for Landlock.
    assert_eq!(
        fs::metadata(vm_checkpoints_dir(&engine)).unwrap().ino(),
        ckpt_ino
    );

    // Second restore attempt on the same PVC fails closed and cleans up.
    let err = admit_pending_restore(
        &engine,
        &settings,
        RestoreAdmission {
            image_disk_id: &"1".repeat(64),
            build_id: &"2".repeat(32),
            root_generation: "root-gen",
            expected_generation: 3,
            current_vmm_sha256: &vmm_sha,
        },
    )
    .unwrap_err();
    assert_eq!(
        err,
        (RestoreKind::Snapshot, FallbackReason::GenerationConsumed)
    );
    assert!(!engine.join(SNAPSHOT_CHECKPOINT_DIR_NAME).exists());
    assert!(!vm_checkpoints_dir(&engine).join(CHECKPOINT_IN).exists());
}

#[test]
fn snapshot_restore_falls_back_cleanly_on_digest_or_shape_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    fs::create_dir(&engine).unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    let settings = sample_settings(Some(DIGEST_A));
    let vmm_sha = "c".repeat(64);
    write_fake_snapshot(&engine, &settings, 3, &vmm_sha, DIGEST_A);

    // Runtime digest mismatch triggers clean fallback and deletes artifacts.
    let newer = sample_settings(Some(DIGEST_B));
    let err = admit_pending_restore(
        &engine,
        &newer,
        RestoreAdmission {
            image_disk_id: &"1".repeat(64),
            build_id: &"2".repeat(32),
            root_generation: "root-gen",
            expected_generation: 3,
            current_vmm_sha256: &vmm_sha,
        },
    )
    .unwrap_err();
    assert_eq!(
        err,
        (
            RestoreKind::Snapshot,
            FallbackReason::RuntimeImageDigestMismatch
        )
    );
    assert!(!engine.join(SNAPSHOT_CHECKPOINT_DIR_NAME).exists());
    assert!(
        !vm_checkpoints_dir(&engine)
            .join(CHECKPOINT_SNAPSHOT)
            .exists()
    );

    // vCPU shape mismatch triggers VmConfigMismatch.
    write_fake_snapshot(&engine, &settings, 3, &vmm_sha, DIGEST_A);
    let mut bigger = sample_settings(Some(DIGEST_A));
    bigger.vcpus = 4;
    let err = admit_pending_restore(
        &engine,
        &bigger,
        RestoreAdmission {
            image_disk_id: &"1".repeat(64),
            build_id: &"2".repeat(32),
            root_generation: "root-gen",
            expected_generation: 3,
            current_vmm_sha256: &vmm_sha,
        },
    )
    .unwrap_err();
    assert_eq!(
        err,
        (RestoreKind::Snapshot, FallbackReason::VmConfigMismatch)
    );
}

#[test]
fn clear_snapshot_artifacts_preserves_checkpoints_inode_and_refuses_symlinks() {
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    fs::create_dir(&engine).unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    let settings = sample_settings(Some(DIGEST_A));
    let vmm_sha = "c".repeat(64);
    write_fake_snapshot(&engine, &settings, 3, &vmm_sha, DIGEST_A);

    let ckpt_dir = vm_checkpoints_dir(&engine);
    let ckpt_in = ckpt_dir.join(CHECKPOINT_IN);
    fs::create_dir(&ckpt_in).unwrap();
    fs::write(ckpt_in.join("keep"), b"hibernate").unwrap();
    let ckpt_ino = fs::metadata(&ckpt_dir).unwrap().ino();

    clear_snapshot_artifacts(&engine);
    assert!(!engine.join(SNAPSHOT_CHECKPOINT_DIR_NAME).exists());
    assert!(!ckpt_dir.join(CHECKPOINT_SNAPSHOT).exists());
    assert_eq!(fs::metadata(&ckpt_dir).unwrap().ino(), ckpt_ino);
    // Unrelated hibernate `checkpoints/in` stays intact during snapshot wake cleanup.
    assert!(ckpt_in.join("keep").exists());

    // A symlink at snapshot-checkpoint is never followed.
    let outside = dir.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let victim = outside.join("victim");
    fs::write(&victim, b"safe").unwrap();
    symlink(&outside, engine.join(SNAPSHOT_CHECKPOINT_DIR_NAME)).unwrap();
    clear_snapshot_artifacts(&engine);
    assert_eq!(fs::read(&victim).unwrap(), b"safe");

    // A symlinked `checkpoints` directory itself is never traversed.
    let outside_ckpts = dir.path().join("outside-ckpts");
    let outside_snap = outside_ckpts.join(CHECKPOINT_SNAPSHOT);
    fs::create_dir_all(&outside_snap).unwrap();
    let outside_victim = outside_snap.join("config.json");
    fs::write(&outside_victim, b"untouched").unwrap();
    fs::remove_dir_all(&ckpt_dir).unwrap();
    symlink(&outside_ckpts, &ckpt_dir).unwrap();
    clear_snapshot_artifacts(&engine);
    assert_eq!(fs::read(&outside_victim).unwrap(), b"untouched");
}

#[test]
fn captured_record_line_carries_host_marker_and_digests() {
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    fs::create_dir(&engine).unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    let settings = sample_settings(Some(DIGEST_A));
    let record = write_fake_snapshot(&engine, &settings, 3, &"c".repeat(64), DIGEST_A);
    let line = format_captured_line(&record, true);
    let json_str = line
        .strip_prefix(SNAPSHOT_RECORD_MARKER)
        .expect("host marker prefix");
    let parsed: serde_json::Value = serde_json::from_str(json_str).unwrap();
    assert_eq!(parsed["event"], "captured");
    assert_eq!(parsed["restore_generation"], 3);
    assert_eq!(parsed["config_sha256"], record.config_sha256);
    assert_eq!(parsed["state_sha256"], record.state_sha256);
    assert_eq!(parsed["memory_bytes"], record.memory_bytes);
    assert_eq!(parsed["verified_clean"], true);

    let unverified = format_captured_line(&record, false);
    let parsed_unverified: serde_json::Value =
        serde_json::from_str(unverified.strip_prefix(SNAPSHOT_RECORD_MARKER).unwrap()).unwrap();
    assert!(parsed_unverified.get("verified_clean").is_none());
}

#[test]
fn admit_snapshot_restore_accepts_sparse_memory_ranges_matching_logical_length() {
    use std::os::unix::fs::FileExt as _;

    const LOGICAL_BYTES: u64 = 64 * 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    fs::create_dir(&engine).unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    let settings = sample_settings(Some(DIGEST_A));
    let vmm_sha = "c".repeat(64);

    let checkpoints = vm_checkpoints_dir(&engine);
    fs::create_dir_all(&checkpoints).unwrap();
    fs::set_permissions(&checkpoints, fs::Permissions::from_mode(0o700)).unwrap();
    let snap = checkpoints.join(CHECKPOINT_SNAPSHOT);
    fs::create_dir_all(&snap).unwrap();
    fs::set_permissions(&snap, fs::Permissions::from_mode(0o700)).unwrap();

    let config = b"{\"cpus\":2,\"memory\":{\"shared\":true}}";
    let state = b"{\"vcpus\":2}";
    fs::write(snap.join("config.json"), config).unwrap();
    fs::write(snap.join("state.json"), state).unwrap();
    let mem_path = snap.join("memory-ranges");
    let mem_file = fs::File::create(&mem_path).unwrap();
    mem_file.set_len(LOGICAL_BYTES).unwrap();
    mem_file.write_all_at(&[0x5a_u8; 4096], 4096).unwrap();
    mem_file.sync_all().unwrap();
    drop(mem_file);
    for name in CHECKPOINT_VMM_FILES {
        fs::set_permissions(snap.join(name), fs::Permissions::from_mode(0o400)).unwrap();
    }

    let sparse_meta = fs::metadata(&mem_path).unwrap();
    assert_eq!(sparse_meta.len(), LOGICAL_BYTES);
    assert!(
        sparse_meta.blocks().saturating_mul(512) < LOGICAL_BYTES,
        "expected sparse allocation below logical length"
    );

    let PodImageSource::ImageDisk {
        image_disk_id,
        build_id,
    } = &settings.image_source
    else {
        unreachable!();
    };
    let restore = RestoreBoot {
        checkpoint_id: uuid::Uuid::new_v4(),
        source_environment_id: super::super::POD_VM_ID,
        config_sha256: format!("{:x}", Sha256::digest(config)),
        state_sha256: format!("{:x}", Sha256::digest(state)),
        memory_bytes: LOGICAL_BYTES,
        setup_disk_bytes: None,
        vmm_sha256: vmm_sha.clone(),
        source_generation: 3,
        skill_snapshot_sha256: None,
        environment_projection_sha256: None,
        managed_credential_clients: Default::default(),
        docker: false,
        unified_disk: false,
        cw_runtime_catalog_generation: None,
        daemon_vsock_port: 7777,
        intercept: false,
        image_disk: Some(CheckpointImageDisk {
            image_disk_id: image_disk_id.clone(),
            build_id: build_id.clone(),
        }),
        bound_secrets: Default::default(),
        state_identity: None,
        state_bytes: None,
        sealed_verified: false,
    };
    let record = hibernate::build_record(
        &settings,
        image_disk_id,
        build_id,
        3,
        vmm_sha.clone(),
        DIGEST_A.to_owned(),
        restore,
    );
    write_snapshot_record(&engine, &record).unwrap();

    let (kind, admitted) = admit_pending_restore(
        &engine,
        &settings,
        RestoreAdmission {
            image_disk_id,
            build_id,
            root_generation: "root-gen",
            expected_generation: 3,
            current_vmm_sha256: &vmm_sha,
        },
    )
    .unwrap();
    assert_eq!(kind, RestoreKind::Snapshot);
    assert_eq!(admitted.memory_bytes, LOGICAL_BYTES);
    let staged = fs::metadata(checkpoints.join(CHECKPOINT_IN).join("memory-ranges")).unwrap();
    assert_eq!(staged.len(), LOGICAL_BYTES);
    assert!(staged.blocks().saturating_mul(512) < LOGICAL_BYTES);
}

#[test]
fn verify_and_clean_for_direct_keep_strips_stale_trees_and_fails_closed() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    fs::create_dir(&engine).unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    let settings = sample_settings(Some(DIGEST_A));
    let record = write_fake_snapshot(&engine, &settings, 4, &"c".repeat(64), DIGEST_A);

    // Fails closed when state.raw is missing.
    assert_eq!(
        verify_and_clean_for_direct_keep(&engine, &record, None),
        Err("state_disk_unverified")
    );

    // Raw-block standard Pods verify the block device instead of state.raw.
    let raw_block_dev = dir.path().join("codewire-workspace.blk");
    assert_eq!(
        verify_and_clean_for_direct_keep(&engine, &record, Some(&raw_block_dev)),
        Err("state_disk_unverified")
    );
    fs::write(&raw_block_dev, b"blk").unwrap();
    verify_and_clean_for_direct_keep(&engine, &record, Some(&raw_block_dev)).unwrap();
    let symlink_dev = dir.path().join("symlink.blk");
    std::os::unix::fs::symlink(&raw_block_dev, &symlink_dev).unwrap();
    assert_eq!(
        verify_and_clean_for_direct_keep(&engine, &record, Some(&symlink_dev)),
        Err("state_disk_unverified")
    );

    // Create state.raw and stale hibernate / in / out-* trees.
    let state_disk = crate::state::state_disk_path(&engine, POD_VM_ID);
    fs::create_dir_all(state_disk.parent().unwrap()).unwrap();
    fs::write(&state_disk, b"ext4").unwrap();
    let hib_dir = engine.join(HIBERNATE_DIR_NAME);
    fs::create_dir_all(&hib_dir).unwrap();
    fs::set_permissions(&hib_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(hib_dir.join("record.json"), b"{}").unwrap();
    let ckpts = vm_checkpoints_dir(&engine);
    let ckpts_ino_before = fs::metadata(&ckpts).unwrap().ino();
    let stale_in = ckpts.join(CHECKPOINT_IN);
    fs::create_dir_all(&stale_in).unwrap();
    fs::set_permissions(&stale_in, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(stale_in.join("config.json"), b"stale").unwrap();
    fs::set_permissions(
        stale_in.join("config.json"),
        fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    let stale_out = ckpts.join(format!("{CHECKPOINT_OUT_PREFIX}{}", uuid::Uuid::new_v4()));
    let stale_out_vmm = stale_out.join("vmm");
    fs::create_dir_all(&stale_out_vmm).unwrap();
    fs::set_permissions(&stale_out, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&stale_out_vmm, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(stale_out_vmm.join("config.json"), b"{}").unwrap();
    fs::set_permissions(
        stale_out_vmm.join("config.json"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();

    // Clean pass strips stale trees and preserves checkpoints/ inode.
    verify_and_clean_for_direct_keep(&engine, &record, None).unwrap();
    assert!(!hib_dir.exists());
    assert!(!stale_in.exists());
    assert!(!stale_out.exists());
    assert_eq!(fs::metadata(&ckpts).unwrap().ino(), ckpts_ino_before);

    // Fails closed on unexpected entry in checkpoints/.
    fs::write(ckpts.join("unexpected"), b"bad").unwrap();
    assert_eq!(
        verify_and_clean_for_direct_keep(&engine, &record, None),
        Err("checkpoints_unexpected_entry")
    );
    fs::remove_file(ckpts.join("unexpected")).unwrap();

    // Fails closed on unexpected entry in snapshot-checkpoint/.
    fs::write(
        engine.join(SNAPSHOT_CHECKPOINT_DIR_NAME).join("extra"),
        b"x",
    )
    .unwrap();
    assert_eq!(
        verify_and_clean_for_direct_keep(&engine, &record, None),
        Err("dir_unexpected_entry")
    );
    fs::remove_file(engine.join(SNAPSHOT_CHECKPOINT_DIR_NAME).join("extra")).unwrap();

    // Fails closed on VMM metadata digest mismatch.
    let cfg_path = ckpts.join(CHECKPOINT_SNAPSHOT).join("config.json");
    fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&cfg_path, b"{\"tampered\":true}").unwrap();
    assert_eq!(
        verify_and_clean_for_direct_keep(&engine, &record, None),
        Err("vmm_metadata_digest_mismatch")
    );
}

#[test]
fn admit_pending_restore_with_state_bytes_returns_verified_length_and_fails_closed_on_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    fs::create_dir(&engine).unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    let settings = sample_settings(Some(DIGEST_A));
    let vmm_sha = "c".repeat(64);
    let written = write_fake_snapshot(&engine, &settings, 6, &vmm_sha, DIGEST_A);
    let expected_state_len = fs::metadata(
        vm_checkpoints_dir(&engine)
            .join(CHECKPOINT_SNAPSHOT)
            .join("state.json"),
    )
    .unwrap()
    .len();

    let (image_disk_id, build_id) = match &settings.image_source {
        PodImageSource::ImageDisk {
            image_disk_id,
            build_id,
        } => (image_disk_id.as_str(), build_id.as_str()),
        PodImageSource::OciPull => unreachable!(),
    };

    let admitted = admit_pending_restore_with_state_bytes(
        &engine,
        &settings,
        RestoreAdmission {
            image_disk_id,
            build_id,
            root_generation: "root-gen",
            expected_generation: 6,
            current_vmm_sha256: &vmm_sha,
        },
    )
    .expect("valid snapshot checkpoint must admit with verified state_bytes");
    assert_eq!(admitted.kind, RestoreKind::Snapshot);
    assert_eq!(admitted.record, written);
    assert_eq!(admitted.state_bytes, expected_state_len);

    let boot = admitted
        .record
        .to_admitted_restore_boot(admitted.state_bytes);
    assert!(boot.sealed_verified);
    assert_eq!(boot.state_bytes, Some(expected_state_len));

    // Tampered state.json fails closed even before returning state_bytes.
    let dir2 = tempfile::tempdir().unwrap();
    let engine2 = dir2.path().join("runtime");
    fs::create_dir(&engine2).unwrap();
    fs::set_permissions(&engine2, fs::Permissions::from_mode(0o700)).unwrap();
    let _written2 = write_fake_snapshot(&engine2, &settings, 7, &vmm_sha, DIGEST_A);
    let state_path = vm_checkpoints_dir(&engine2)
        .join(CHECKPOINT_SNAPSHOT)
        .join("state.json");
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&state_path, b"{\"state\":\"tampered\"}").unwrap();
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o400)).unwrap();
    let err = admit_pending_restore_with_state_bytes(
        &engine2,
        &settings,
        RestoreAdmission {
            image_disk_id,
            build_id,
            root_generation: "root-gen",
            expected_generation: 7,
            current_vmm_sha256: &vmm_sha,
        },
    );
    assert!(matches!(
        err,
        Err((RestoreKind::Snapshot, FallbackReason::DamagedMemoryFile))
    ));
}

#[test]
fn verify_and_clean_skip_vmm_rehash_enforces_mode_len_and_falls_back_without_state_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let engine = dir.path().join("runtime");
    fs::create_dir(&engine).unwrap();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o700)).unwrap();
    let state_disk = crate::state::state_disk_path(&engine, POD_VM_ID);
    fs::create_dir_all(state_disk.parent().unwrap()).unwrap();
    fs::write(&state_disk, b"state-disk").unwrap();

    let settings = sample_settings(Some(DIGEST_A));
    let vmm_sha = "c".repeat(64);
    let record = write_fake_snapshot(&engine, &settings, 8, &vmm_sha, DIGEST_A);
    let state_path = vm_checkpoints_dir(&engine)
        .join(CHECKPOINT_SNAPSHOT)
        .join("state.json");
    let expected_state_len = fs::metadata(&state_path).unwrap().len();

    // Valid sealed 0400 checkpoint with matching state_bytes admits cleanly.
    verify_and_clean_for_direct_keep_with_options(
        &engine,
        &record,
        None,
        false,
        Some(expected_state_len),
    )
    .expect("valid sealed snapshot must pass verified_state_bytes check");

    // Wrong state_bytes length fails closed.
    assert_eq!(
        verify_and_clean_for_direct_keep_with_options(
            &engine,
            &record,
            None,
            false,
            Some(expected_state_len + 1),
        ),
        Err("vmm_metadata_digest_mismatch")
    );

    // Non-0400 mode on state.json fails closed.
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(
        verify_and_clean_for_direct_keep_with_options(
            &engine,
            &record,
            None,
            false,
            Some(expected_state_len),
        ),
        Err("vmm_metadata_digest_mismatch")
    );
    fs::set_permissions(&state_path, fs::Permissions::from_mode(0o400)).unwrap();

    // Missing `verified_state_bytes` (`None`) runs full SHA-256 verification and succeeds.
    verify_and_clean_for_direct_keep_with_options(&engine, &record, None, false, None)
        .expect("None verified_state_bytes falls back to full SHA-256 verification");
}
