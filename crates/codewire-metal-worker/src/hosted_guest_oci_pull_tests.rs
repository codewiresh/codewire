use std::os::unix::fs::MetadataExt as _;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use codewire_local_vmm::pod_runtime::metal_guest::{
    GOLDEN_PULL_MANIFEST_FILE, GOLDEN_PULL_SNAPSHOT_SCHEMA_VERSION, GoldenPullVmManifest,
};
use sha2::{Digest as _, Sha256};
use tokio::process::Command;

use super::*;

fn spawn_sleep_child(secs: &str) -> tokio::process::Child {
    Command::new("sleep")
        .arg(secs)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn sleep child")
}

fn spawn_exit_child(code: &str) -> tokio::process::Child {
    Command::new("sh")
        .arg("-c")
        .arg(format!("exit {code}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn exit child")
}

fn write_staged_golden_pull_bundle(root: &Path, key: &str) -> GoldenPullVmManifest {
    fs::create_dir_all(root.join("vmm")).unwrap();
    fs::create_dir_all(root.join("disks")).unwrap();
    let config = b"{\"cpus\":{\"boot_vcpus\":4}}";
    let state = b"{\"vcpus\":4,\"paused\":true}";
    let memory = vec![0x5a_u8; 4096];
    let seed = b"zero-secret-seed-payload";
    let image = vec![0x11_u8; 8192];

    let manifest = GoldenPullVmManifest {
        schema_version: GOLDEN_PULL_SNAPSHOT_SCHEMA_VERSION,
        key: key.to_owned(),
        vcpus: 4,
        memory_mib: 2048,
        pull_vm_id: uuid::Uuid::new_v4(),
        vsock_cid: 42,
        auth_token: "ephemeral-local-vsock-key-0123456789abcdef".to_owned(),
        cw_runtime_catalog_generation: "b".repeat(64),
        config_sha256: format!("{:x}", Sha256::digest(config)),
        state_sha256: format!("{:x}", Sha256::digest(state)),
        state_bytes: u64::try_from(state.len()).unwrap(),
        memory_bytes: u64::try_from(memory.len()).unwrap(),
        seed_sha256: format!("{:x}", Sha256::digest(seed)),
        image_disk_bytes: u64::try_from(image.len()).unwrap(),
        vmm_sha256: "c".repeat(64),
    };
    fs::write(
        root.join(GOLDEN_PULL_MANIFEST_FILE),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::write(root.join("vmm/config.json"), config).unwrap();
    fs::write(root.join("vmm/state.json"), state).unwrap();
    fs::write(root.join("vmm/memory-ranges"), &memory).unwrap();
    fs::write(root.join("disks/seed.raw"), seed).unwrap();
    fs::write(root.join("disks/image.raw"), &image).unwrap();
    manifest
}

#[test]
fn warm_pull_vm_defaults_enabled_and_honors_opt_out() {
    assert!(parse_warm_pull_vm_enabled(None));
    assert!(parse_warm_pull_vm_enabled(Some("")));
    assert!(parse_warm_pull_vm_enabled(Some("1")));
    assert!(parse_warm_pull_vm_enabled(Some("true")));
    assert!(!parse_warm_pull_vm_enabled(Some("0")));
    assert!(!parse_warm_pull_vm_enabled(Some("false")));
    assert!(!parse_warm_pull_vm_enabled(Some("NO")));
    assert!(!parse_warm_pull_vm_enabled(Some("off")));
}

#[test]
fn erofs_layers_flag_defaults_enabled_and_honors_opt_out() {
    assert!(parse_erofs_layers_enabled(None));
    assert!(parse_erofs_layers_enabled(Some("1")));
    assert!(!parse_erofs_layers_enabled(Some("0")));
    assert!(!parse_erofs_layers_enabled(Some("false")));
}

#[test]
fn pull_vm_resource_and_concurrency_parsers_clamp_bounds() {
    assert_eq!(
        parse_bounded_u32(
            None,
            DEFAULT_PULL_VM_VCPUS,
            MIN_PULL_VM_VCPUS,
            MAX_PULL_VM_VCPUS
        ),
        4
    );
    assert_eq!(
        parse_bounded_u32(
            Some("1"),
            DEFAULT_PULL_VM_VCPUS,
            MIN_PULL_VM_VCPUS,
            MAX_PULL_VM_VCPUS
        ),
        2
    );
    assert_eq!(
        parse_bounded_u32(
            Some("32"),
            DEFAULT_PULL_VM_VCPUS,
            MIN_PULL_VM_VCPUS,
            MAX_PULL_VM_VCPUS
        ),
        8
    );
    assert_eq!(
        parse_bounded_u32(
            Some("512"),
            DEFAULT_PULL_VM_MEMORY_MIB,
            MIN_PULL_VM_MEMORY_MIB,
            MAX_PULL_VM_MEMORY_MIB,
        ),
        1024
    );
    assert_eq!(
        parse_bounded_u32(
            Some("16384"),
            DEFAULT_PULL_VM_MEMORY_MIB,
            MIN_PULL_VM_MEMORY_MIB,
            MAX_PULL_VM_MEMORY_MIB,
        ),
        4096
    );
    assert_eq!(parse_pull_vm_max_concurrent(None), 4);
    assert_eq!(parse_pull_vm_max_concurrent(Some("0")), 1);
    assert_eq!(parse_pull_vm_max_concurrent(Some("64")), 16);
    assert_eq!(parse_pull_vm_max_concurrent(Some("6")), 6);
}

#[test]
fn promote_staged_erofs_layers_seals_and_moves_valid_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let staged_out = dir.path().join("out");
    let staged_layers = staged_out.join("erofs-layers");
    let shared_cache = dir.path().join("erofs-layer-cache");
    fs::create_dir_all(&staged_layers).unwrap();

    let digest = "a".repeat(64);
    let blob_path = staged_layers.join(format!("{digest}.erofs"));
    fs::write(&blob_path, vec![0x42_u8; 4096]).unwrap();

    let policy = ErofsPromotionPolicy::AllowPlanned(BTreeSet::from([digest.clone()]));
    let promoted = promote_staged_erofs_layers(&staged_out, &shared_cache, None, &policy).unwrap();
    assert_eq!(promoted, 1);
    assert!(!staged_layers.exists());
    let final_blob = shared_cache.join(format!("{digest}.erofs"));
    assert!(final_blob.is_file());
    assert_eq!(
        fs::metadata(&final_blob).unwrap().permissions().mode() & 0o777,
        0o444
    );
}

#[test]
fn promote_staged_erofs_layers_rejects_untrusted_and_unplanned_guest_blobs() {
    let dir = tempfile::tempdir().unwrap();
    let shared_cache = dir.path().join("erofs-layer-cache");

    // Case 1: DenyUntrusted refuses any staged blob from an untrusted tenant
    // pull, removes the staging dir, and never touches the shared cache.
    let untrusted_out = dir.path().join("untrusted-out");
    let untrusted_layers = untrusted_out.join("erofs-layers");
    fs::create_dir_all(&untrusted_layers).unwrap();
    let forged_digest = "c".repeat(64);
    fs::write(
        untrusted_layers.join(format!("{forged_digest}.erofs")),
        vec![0x77_u8; 4096],
    )
    .unwrap();

    let err = promote_staged_erofs_layers(
        &untrusted_out,
        &shared_cache,
        None,
        &ErofsPromotionPolicy::DenyUntrusted,
    )
    .unwrap_err();
    assert!(err.to_string().contains("untrusted"));
    assert!(!untrusted_layers.exists());
    assert!(!shared_cache.join(format!("{forged_digest}.erofs")).exists());

    // Case 2: AllowPlanned rejects the entire batch if any staged blob is
    // outside the host-precomputed set, leaving zero blobs promoted.
    let mixed_out = dir.path().join("mixed-out");
    let mixed_layers = mixed_out.join("erofs-layers");
    fs::create_dir_all(&mixed_layers).unwrap();
    let planned_digest = "d".repeat(64);
    let unplanned_digest = "e".repeat(64);
    fs::write(
        mixed_layers.join(format!("{planned_digest}.erofs")),
        vec![0x11_u8; 4096],
    )
    .unwrap();
    fs::write(
        mixed_layers.join(format!("{unplanned_digest}.erofs")),
        vec![0x22_u8; 4096],
    )
    .unwrap();

    let policy = ErofsPromotionPolicy::AllowPlanned(BTreeSet::from([planned_digest.clone()]));
    let err = promote_staged_erofs_layers(&mixed_out, &shared_cache, None, &policy).unwrap_err();
    assert!(err.to_string().contains("unplanned"));
    assert!(!mixed_layers.exists());
    assert!(
        !shared_cache
            .join(format!("{planned_digest}.erofs"))
            .exists()
    );
    assert!(
        !shared_cache
            .join(format!("{unplanned_digest}.erofs"))
            .exists()
    );
}

#[test]
fn promote_staged_erofs_layers_concurrent_same_digest_promotes_once_without_corruption() {
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::Barrier;

    let dir = tempfile::tempdir().unwrap();
    let shared_cache = dir.path().join("erofs-layer-cache");
    let digest = "b".repeat(64);
    let workers = 6usize;
    let barrier = Arc::new(Barrier::new(workers));

    let mut handles = Vec::with_capacity(workers);
    for idx in 0..workers {
        let staged_out = dir.path().join(format!("out-{idx}"));
        let staged_layers = staged_out.join("erofs-layers");
        fs::create_dir_all(&staged_layers).unwrap();
        let fill = u8::try_from(idx + 1).unwrap_or(1);
        fs::write(
            staged_layers.join(format!("{digest}.erofs")),
            vec![fill; 4096],
        )
        .unwrap();

        let shared_cache = shared_cache.clone();
        let barrier = Arc::clone(&barrier);
        let policy = ErofsPromotionPolicy::AllowPlanned(BTreeSet::from([digest.clone()]));
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            promote_staged_erofs_layers(&staged_out, &shared_cache, None, &policy).unwrap()
        }));
    }

    let promoted_counts: Vec<usize> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert_eq!(
        promoted_counts.iter().sum::<usize>(),
        1,
        "exactly one concurrent pull must promote a shared digest"
    );

    let final_blob = shared_cache.join(format!("{digest}.erofs"));
    let meta = fs::metadata(&final_blob).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o444);
    assert_eq!(meta.nlink(), 1);
    let bytes = fs::read(&final_blob).unwrap();
    assert_eq!(bytes.len(), 4096);
    assert!(
        bytes.iter().all(|&b| b == bytes[0] && b >= 1),
        "promoted .erofs blob must be completely intact from one atomic winner"
    );
}

#[tokio::test]
async fn golden_pull_state_enforces_bounded_concurrency_semaphore() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = GoldenPullVmConfig {
        enabled: true,
        vcpus: 4,
        memory_mib: 2048,
        max_concurrent: 2,
    };
    let state = Arc::new(GoldenPullVmState::new(
        dir.path().join("golden-pull-vm"),
        dir.path().join("golden-pull-vm-staging"),
        cfg,
    ));
    assert_eq!(state.available_permits(), 2);

    let p1 = state.acquire_pull_permit().await.unwrap();
    let p2 = state.acquire_pull_permit().await.unwrap();
    assert_eq!(state.available_permits(), 0);

    // Third concurrent pull must wait until a permit is released.
    let acquired_third = Arc::new(AtomicBool::new(false));
    let state_clone = Arc::clone(&state);
    let flag_clone = Arc::clone(&acquired_third);
    let waiter = tokio::spawn(async move {
        let _p3 = state_clone.acquire_pull_permit().await.unwrap();
        flag_clone.store(true, Ordering::Release);
    });

    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !acquired_third.load(Ordering::Acquire),
        "third pull must block while max_concurrent=2 permits are held"
    );

    drop(p1);
    tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("releasing a permit must unblock the waiting pull")
        .unwrap();
    assert!(acquired_third.load(Ordering::Acquire));

    drop(p2);
    assert_eq!(state.available_permits(), 2);
}

#[test]
fn golden_pull_seal_rehydrate_stage_shares_memory_inode_and_fails_closed_on_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("golden-pull-vm");
    let key = "a".repeat(64);
    let stale_key = "d".repeat(64);

    // Seed a stale golden pull dir to verify install prunes older keys.
    let stale_dir = root.join(&stale_key);
    fs::create_dir_all(&stale_dir).unwrap();
    fs::write(stale_dir.join("old"), b"stale").unwrap();

    let bundle_dir = root.join(&key);
    let manifest = write_staged_golden_pull_bundle(&bundle_dir, &key);
    let handle = seal_golden_pull_bundle_for_publish(&bundle_dir, None).unwrap();
    assert_eq!(handle.manifest().key, manifest.key);
    assert_eq!(
        fs::metadata(bundle_dir.join("vmm/memory-ranges"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o444
    );

    let cfg = GoldenPullVmConfig {
        enabled: true,
        vcpus: 4,
        memory_mib: 2048,
        max_concurrent: 4,
    };
    let staging = dir.path().join("golden-pull-vm-staging");
    let state = GoldenPullVmState::new(root.clone(), staging.clone(), cfg);
    state.install_sealed(key.clone(), bundle_dir.clone(), handle);
    assert!(
        !stale_dir.exists(),
        "installing a new golden pull bundle must prune stale keys"
    );

    // Two concurrent pulls staged from the same golden bundle share the exact
    // same `memory-ranges` inode (for shared RO page cache under MAP_PRIVATE)
    // while each receives its own writable `image.raw` copy.
    let stage1 = dir.path().join("pull-1/golden-in");
    let stage2 = dir.path().join("pull-2/golden-in");
    stage_golden_pull_bundle_for_vm(&bundle_dir, &stage1, 0, 0).unwrap();
    stage_golden_pull_bundle_for_vm(&bundle_dir, &stage2, 0, 0).unwrap();

    let golden_mem_meta = fs::symlink_metadata(bundle_dir.join("vmm/memory-ranges")).unwrap();
    let s1_mem_meta = fs::symlink_metadata(stage1.join("memory-ranges")).unwrap();
    let s2_mem_meta = fs::symlink_metadata(stage2.join("memory-ranges")).unwrap();
    assert_eq!(golden_mem_meta.ino(), s1_mem_meta.ino());
    assert_eq!(golden_mem_meta.ino(), s2_mem_meta.ino());

    let s1_img_meta = fs::symlink_metadata(stage1.join("image.raw")).unwrap();
    let s2_img_meta = fs::symlink_metadata(stage2.join("image.raw")).unwrap();
    assert_ne!(s1_img_meta.ino(), s2_img_meta.ino());
    assert_eq!(s1_img_meta.permissions().mode() & 0o777, 0o600);

    // Fresh worker restart rehydrates the sealed bundle from disk without recapping.
    let restarted = GoldenPullVmState::new(root, staging, cfg);
    assert!(restarted.rehydrate_for_key(&key));
    let (verified_dir, verified_handle) = restarted
        .get_verified(&key)
        .expect("rehydrated golden pull bundle must verify in O(1)");
    assert_eq!(verified_dir, bundle_dir);
    assert_eq!(verified_handle.manifest().key, key);

    // Tampering with state.json causes get_verified to fail closed and invalidate.
    let fake_state = dir.path().join("fake-state.json");
    fs::write(
        &fake_state,
        vec![b'Z'; usize::try_from(manifest.state_bytes).unwrap()],
    )
    .unwrap();
    fs::set_permissions(&fake_state, fs::Permissions::from_mode(0o400)).unwrap();
    fs::rename(&fake_state, bundle_dir.join("vmm/state.json")).unwrap();
    assert!(
        restarted.get_verified(&key).is_none(),
        "tampered golden pull bundle must fail closed and fall back to cold pull"
    );
    assert!(!restarted.has_ready_for(&key));
}

#[tokio::test]
async fn activation_exchange_distinguishes_unhealthy_golden_pull_from_real_pull_errors() {
    // 1. Golden-forked pull exits immediately without replying -> StandbyUnhealthy (cold fallback).
    let eof_sup = spawn_exit_child("0");
    let eof_launcher = spawn_sleep_child("30");
    let mut eof_child = SupervisorChild::from_test_children(eof_sup, eof_launcher);
    let eof_reader = BufReader::new(eof_child.stdout.take().unwrap());
    let err = exchange_pull_supervisor_command(
        eof_child,
        Some(eof_reader),
        "{\"command\":\"pull_oci_image_from_golden\"}\n",
        true,
        Duration::from_secs(2),
    )
    .await
    .expect_err("EOF on golden pull fork must return StandbyUnhealthy");
    assert!(
        matches!(err, PullExchangeError::StandbyUnhealthy(_)),
        "expected StandbyUnhealthy, got {err:?}"
    );

    // 2. Same EOF on a cold pull -> Fatal (do not loop).
    let cold_sup = spawn_exit_child("1");
    let cold_launcher = spawn_sleep_child("30");
    let cold_child = SupervisorChild::from_test_children(cold_sup, cold_launcher);
    let err = exchange_pull_supervisor_command(
        cold_child,
        None,
        "{\"command\":\"pull\"}\n",
        false,
        Duration::from_secs(2),
    )
    .await
    .expect_err("EOF on cold pull must return Fatal");
    assert!(
        matches!(err, PullExchangeError::Fatal(_)),
        "expected Fatal, got {err:?}"
    );

    // 3. Healthy pull supervisor returns a JSON reply -> Ok(reply).
    let ok_sup = Command::new("sh")
        .arg("-c")
        .arg("read -r _line; printf '%s\\n' '{\"status\":\"pulled\",\"build_id\":\"b1\",\"image_reference\":\"alpine:latest\"}'")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn echo supervisor");
    let ok_launcher = spawn_sleep_child("30");
    let mut ok_child = SupervisorChild::from_test_children(ok_sup, ok_launcher);
    let ok_reader = BufReader::new(ok_child.stdout.take().unwrap());
    let reply = exchange_pull_supervisor_command(
        ok_child,
        Some(ok_reader),
        "{\"command\":\"pull_oci_image_from_golden\"}\n",
        true,
        Duration::from_secs(2),
    )
    .await
    .expect("healthy golden pull must return reply");
    assert!(reply.contains("\"pulled\""));
}

#[tokio::test]
async fn shutdown_and_drain_stops_capturer_cleans_staging_and_preserves_sealed_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("golden-pull-vm");
    let key = "e".repeat(64);
    let bundle_dir = root.join(&key);
    write_staged_golden_pull_bundle(&bundle_dir, &key);
    let handle = seal_golden_pull_bundle_for_publish(&bundle_dir, None).unwrap();

    let cfg = GoldenPullVmConfig {
        enabled: true,
        vcpus: 4,
        memory_mib: 2048,
        max_concurrent: 4,
    };
    let state = Arc::new(GoldenPullVmState::new(
        root.clone(),
        dir.path().join("golden-pull-vm-staging"),
        cfg,
    ));
    state.install_sealed(key.clone(), bundle_dir.clone(), handle);

    // Seed a leftover staging dir to verify shutdown removes it.
    fs::create_dir_all(state.staging_dir().join(".tmp-stale")).unwrap();

    let loop_state = Arc::clone(&state);
    let task = tokio::spawn(async move {
        while !loop_state.is_shutting_down() {
            loop_state.wait_for_capture_signal().await;
        }
    });
    state.set_capture_task(task);

    tokio::time::timeout(
        Duration::from_secs(5),
        state.shutdown_and_drain(Duration::from_secs(2)),
    )
    .await
    .expect("shutdown_and_drain must finish promptly without hanging");

    assert!(state.is_shutting_down());
    assert!(!state.staging_dir().exists());
    assert!(
        bundle_dir.is_dir(),
        "sealed golden pull bundle must remain on disk for post-restart rehydration"
    );
    assert!(state.get_verified(&key).is_none());
}

#[test]
fn prepare_capture_dirs_uses_sibling_traversable_staging_and_keeps_root_0700() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("golden-pull-vm");
    let staging = dir.path().join("golden-pull-vm-staging");
    let cfg = GoldenPullVmConfig {
        enabled: true,
        vcpus: 4,
        memory_mib: 2048,
        max_concurrent: 4,
    };

    let state = GoldenPullVmState::new(root.clone(), staging.clone(), cfg);
    state.prepare_capture_dirs().unwrap();

    // Staging dir must be a sibling (never nested inside 0700 root_dir), so
    // unprivileged pull supervisors (uid 230_000+) can traverse staging_dir
    // without hitting EACCES on root_dir.
    assert!(!state.staging_dir().starts_with(state.root_dir()));
    assert_eq!(
        fs::metadata(&root).unwrap().permissions().mode() & 0o777,
        0o700,
        "published golden pull root must remain strictly 0700"
    );
    assert_eq!(
        fs::metadata(&staging).unwrap().permissions().mode() & 0o777,
        0o711,
        "sibling staging root must be 0711 (traversable by unprivileged pull UIDs)"
    );

    // Nesting staging_dir under 0700 root_dir must fail closed.
    let nested = GoldenPullVmState::new(root.clone(), root.join(".staging"), cfg);
    assert!(
        nested.prepare_capture_dirs().is_err(),
        "nested staging_dir inside 0700 root_dir must be refused"
    );
}

#[test]
fn select_erofs_promotion_policy_routes_official_shared_custom_isolated_and_unplanned_denied() {
    let planned = vec!["a".repeat(64), "b".repeat(64)];
    let expected_set: BTreeSet<String> = planned.iter().cloned().collect();

    assert_eq!(
        select_erofs_promotion_policy(true, true, "ghcr.io/org/app:v1", &planned),
        ErofsPromotionPolicy::AllowPlanned(expected_set.clone())
    );
    assert_eq!(
        select_erofs_promotion_policy(true, false, "docker.io/library/python:3.12-slim", &planned),
        ErofsPromotionPolicy::AllowPlanned(expected_set.clone())
    );
    assert_eq!(
        select_erofs_promotion_policy(true, false, "ghcr.io/acme/backend:v1", &planned),
        ErofsPromotionPolicy::IsolatePerImage(expected_set.clone())
    );
    assert_eq!(
        select_erofs_promotion_policy(true, false, "docker.io/myuser/app:v1", &planned),
        ErofsPromotionPolicy::IsolatePerImage(expected_set)
    );
    assert_eq!(
        select_erofs_promotion_policy(true, false, "docker.io/library/ubuntu:24.04", &[]),
        ErofsPromotionPolicy::DenyUntrusted
    );
    assert_eq!(
        select_erofs_promotion_policy(false, true, "docker.io/library/ubuntu:24.04", &planned),
        ErofsPromotionPolicy::DenyUntrusted
    );
}

#[test]
fn isolate_per_image_reuses_shared_base_keeps_upper_private_and_verifies_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let shared_cache_dir = dir.path().join("erofs-layer-cache");
    let nvme_cache = crate::erofs_nvme_cache::NvmeErofsLayerCache::new(
        shared_cache_dir.clone(),
        16,
        1024 * 1024,
    );

    // Pre-populate shared base layer in NVMe EROFS cache.
    let base_digest = "1".repeat(64);
    let upper_digest = "2".repeat(64);
    let base_stage = dir.path().join("base.erofs");
    fs::write(&base_stage, vec![0xAA; 4096]).unwrap();
    nvme_cache
        .promote_staged_file(&base_stage, &base_digest, None, None)
        .unwrap();

    // Custom non-official image stages only its new upper layer.
    let image_dir = dir.path().join("custom-img");
    let staged_layers = image_dir.join("erofs-layers");
    fs::create_dir_all(&staged_layers).unwrap();
    fs::write(
        staged_layers.join(format!("{upper_digest}.erofs")),
        vec![0xBB; 8192],
    )
    .unwrap();

    let policy = ErofsPromotionPolicy::IsolatePerImage(BTreeSet::from([
        base_digest.clone(),
        upper_digest.clone(),
    ]));
    let promoted =
        promote_staged_erofs_layers_into_cache(&image_dir, &nvme_cache, None, &policy).unwrap();
    assert_eq!(
        promoted, 0,
        "isolated tenant upper layers must never enter shared cache"
    );
    assert!(!crate::erofs_nvme_cache::erofs_layer_path(&shared_cache_dir, &upper_digest).exists());
    assert!(
        crate::erofs_nvme_cache::erofs_sidecar_path(&staged_layers, &upper_digest).is_file(),
        "isolated upper layer must have sealed digest sidecar"
    );

    let ordered = vec![base_digest.clone(), upper_digest.clone()];
    validate_sealed_per_image_erofs_dir(&image_dir, &ordered).unwrap();

    // Admitting layers resolves base from shared NVMe cache and upper from private dir.
    let admitted = admit_image_erofs_layers(&image_dir, &nvme_cache, &ordered).unwrap();
    assert_eq!(
        admitted,
        vec![
            crate::erofs_nvme_cache::erofs_layer_path(&shared_cache_dir, &base_digest),
            crate::erofs_nvme_cache::erofs_layer_path(&staged_layers, &upper_digest),
        ]
    );

    // Corrupting the private upper layer fails closed on digest mismatch.
    fs::set_permissions(&staged_layers, fs::Permissions::from_mode(0o700)).unwrap();
    let corrupt_upper = dir.path().join("corrupt-upper.erofs");
    fs::write(&corrupt_upper, vec![0xFF; 8192]).unwrap();
    fs::set_permissions(&corrupt_upper, fs::Permissions::from_mode(0o444)).unwrap();
    fs::rename(
        &corrupt_upper,
        crate::erofs_nvme_cache::erofs_layer_path(&staged_layers, &upper_digest),
    )
    .unwrap();
    fs::set_permissions(&staged_layers, fs::Permissions::from_mode(0o500)).unwrap();

    assert!(
        admit_image_erofs_layers(&image_dir, &nvme_cache, &ordered).is_err(),
        "tampered per-image EROFS layer must fail SHA-256 verification"
    );
    // Restore permissions so tempdir cleanup succeeds as non-root.
    fs::set_permissions(&staged_layers, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn should_fallback_golden_pull_error_classifies_incomplete_and_preserves_setup_failed() {
    use codewire_local_vmm::pod_runtime::PodRuntimeError;
    use codewire_local_vmm::runner::OciPullError;
    use codewire_vmm_guest_probe::GuestBootStage;

    assert!(should_fallback_golden_pull_error(
        &PodRuntimeError::OciPull(OciPullError::Incomplete)
    ));
    assert!(should_fallback_golden_pull_error(
        &PodRuntimeError::OciPull(OciPullError::Timeout)
    ));
    assert!(should_fallback_golden_pull_error(
        &PodRuntimeError::OciPull(OciPullError::Golden("fork failed"))
    ));
    assert!(should_fallback_golden_pull_error(
        &PodRuntimeError::Setting("golden pull VM snapshot key mismatch")
    ));

    assert!(!should_fallback_golden_pull_error(
        &PodRuntimeError::OciPull(OciPullError::GuestFailed(GuestBootStage::SetupFailed))
    ));
    assert!(!should_fallback_golden_pull_error(
        &PodRuntimeError::OciPull(OciPullError::Cancelled)
    ));
}

#[test]
fn legacy_golden_pull_fallback_message_matches_early_exit_and_golden_only() {
    assert!(is_legacy_golden_pull_fallback_message(
        "the isolated OCI image pull VM failed: the OCI pull VM exited before completing image unpack"
    ));
    assert!(is_legacy_golden_pull_fallback_message(
        "golden pull VM snapshot error: config.json changed on disk"
    ));
    assert!(!is_legacy_golden_pull_fallback_message(
        "the isolated OCI image pull VM failed: the OCI pull VM failed at stage SetupFailed"
    ));
}

#[test]
fn golden_pull_fallback_reply_round_trips_distinct_from_error() {
    let fallback = crate::hosted_guest::HostedSupervisorReply::GoldenPullFallback {
        message: "the OCI pull VM exited before completing image unpack".to_owned(),
    };
    let encoded = serde_json::to_string(&fallback).unwrap();
    let decoded: crate::hosted_guest::HostedSupervisorReply =
        serde_json::from_str(&encoded).unwrap();
    assert!(matches!(
        decoded,
        crate::hosted_guest::HostedSupervisorReply::GoldenPullFallback { message }
            if message.contains("exited before completing image unpack")
    ));
}
