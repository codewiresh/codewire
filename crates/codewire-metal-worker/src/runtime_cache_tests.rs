use super::*;

#[test]
fn stages_content_addressed_bundle_and_retains_referenced_entries_during_gc() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let src_v1 = tmp.path().join("src-v1");
    let src_v2 = tmp.path().join("src-v2");
    fs::create_dir_all(&src_v1).unwrap();
    fs::create_dir_all(&src_v2).unwrap();

    let ch_v1 = src_v1.join("cloud-hypervisor");
    fs::write(&ch_v1, b"#!/bin/sh\necho ch-v1\n").unwrap();
    fs::set_permissions(&ch_v1, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(src_v1.join("vmlinux"), b"kernel-v1-bytes").unwrap();
    fs::write(src_v1.join("stage0.igvm"), b"igvm-v1-bytes").unwrap();

    let ch_v2 = src_v2.join("cloud-hypervisor");
    fs::write(&ch_v2, b"#!/bin/sh\necho ch-v2\n").unwrap();
    fs::set_permissions(&ch_v2, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(src_v2.join("vmlinux"), b"kernel-v2-bytes").unwrap();
    fs::write(src_v2.join("stage0.igvm"), b"igvm-v2-bytes").unwrap();

    let cache = RuntimeArtifactCache::new(&state_root);
    let staged_v1 = cache.stage_from_dir(&src_v1).unwrap();
    let staged_v1_again = cache.stage_from_dir(&src_v1).unwrap();
    assert_eq!(staged_v1, staged_v1_again);
    assert!(is_valid_sha256_hex(&staged_v1.sha256));
    assert_eq!(
        staged_v1.dir,
        state_root.join("runtime-cache").join(&staged_v1.sha256)
    );

    let staged_v2 = cache.stage_from_dir(&src_v2).unwrap();
    assert_ne!(staged_v1.sha256, staged_v2.sha256);

    // Verify executable vs read-only permissions on staged artifacts and 0555 dir.
    let dir_mode = fs::metadata(&staged_v1.dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o555);
    let ch_mode = fs::metadata(staged_v1.resolve(Path::new("cloud-hypervisor")).unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(ch_mode, 0o555);
    let kernel_mode = fs::metadata(staged_v1.resolve(Path::new("vmlinux")).unwrap())
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(kernel_mode, 0o444);

    // Plant a leftover partial staging dir to ensure GC cleans it up.
    let stale_staging = state_root
        .join("runtime-cache")
        .join(".staging-deadbeef-incomplete");
    fs::create_dir_all(&stale_staging).unwrap();
    fs::write(stale_staging.join("partial"), b"partial").unwrap();

    // Simulate a live VM still referencing v1 while worker upgrades to v2:
    // both v1 and v2 are retained; stale staging dir is removed.
    let mut live_refs = BTreeSet::new();
    live_refs.insert(staged_v1.sha256.clone());
    live_refs.insert(staged_v2.sha256.clone());
    let report = cache.gc_unreferenced(&live_refs).unwrap();
    assert_eq!(report.retained, 2);
    assert_eq!(report.removed, 0);
    assert_eq!(report.removed_staging, 1);
    assert!(staged_v1.dir.is_dir());
    assert!(staged_v2.dir.is_dir());
    assert!(!stale_staging.exists());

    // Once all v1 VMs exit, GC removes v1 while keeping v2 intact.
    live_refs.remove(&staged_v1.sha256);
    let report = cache.gc_unreferenced(&live_refs).unwrap();
    assert_eq!(report.retained, 1);
    assert_eq!(report.removed, 1);
    assert_eq!(report.removed_digests, vec![staged_v1.sha256.clone()]);
    assert!(!staged_v1.dir.exists());
    assert!(staged_v2.dir.is_dir());
    assert_eq!(
        fs::read(staged_v2.resolve(Path::new("vmlinux")).unwrap()).unwrap(),
        b"kernel-v2-bytes"
    );
}

#[test]
fn refuses_symlink_artifacts_hardlinks_and_traversal_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    let outside = tmp.path().join("outside-secret");
    fs::write(&outside, b"secret").unwrap();
    std::os::unix::fs::symlink(&outside, src.join("vmlinux")).unwrap();

    let cache = RuntimeArtifactCache::new(&state_root);
    let err = cache
        .stage_from_dir(&src)
        .expect_err("symlink source must be rejected");
    assert!(err.to_string().contains("symlink"), "unexpected err: {err}");

    // Hardlinked source files (`nlink != 1`) must also be rejected fail-closed.
    let src_hardlink = tmp.path().join("src-hardlink");
    fs::create_dir_all(&src_hardlink).unwrap();
    fs::hard_link(&outside, src_hardlink.join("vmlinux")).unwrap();
    let err = cache
        .stage_from_dir(&src_hardlink)
        .expect_err("hardlink source must be rejected");
    assert!(
        err.to_string().contains("hardlink") || err.to_string().contains("nlink"),
        "unexpected err: {err}"
    );

    assert!(cache.bundle_dir("../escape").is_err());
    assert!(cache.bundle_dir("not-hex").is_err());
    assert!(cache.bundle_dir(&"A".repeat(64)).is_err());
    assert!(
        cache
            .resolve_verified_artifact(&"a".repeat(64), Path::new("../escape"), false)
            .is_err()
    );
    assert!(
        cache
            .resolve_verified_artifact(&"a".repeat(64), Path::new("/etc/passwd"), false)
            .is_err()
    );
}

#[test]
fn verify_bundle_fails_closed_on_tampered_bytes_or_writable_permissions() {
    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let src = tmp.path().join("src");
    fs::create_dir_all(&src).unwrap();
    let bin = src.join("cw-metal-worker");
    fs::write(&bin, b"#!/bin/sh\necho original\n").unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

    let cache = RuntimeArtifactCache::new(&state_root);
    let staged = cache.stage_from_dir(&src).unwrap();
    assert_eq!(cache.verify_bundle(&staged.sha256).unwrap(), staged);

    // Temporarily loosen permissions and corrupt the staged binary, then reseal
    // to 0555 so the SHA-256 verification path itself rejects the tampering.
    let staged_bin = staged.resolve(Path::new("cw-metal-worker")).unwrap();
    fs::set_permissions(&staged.dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o755)).unwrap();

    // Writable permissions alone must be rejected fail-closed.
    let perm_err = cache
        .verify_bundle(&staged.sha256)
        .expect_err("writable bundle must fail verification");
    assert!(
        perm_err.to_string().contains("writable"),
        "unexpected err: {perm_err}"
    );

    // Overwrite bytes and re-seal to 0555: SHA-256 mismatch must fail closed.
    fs::write(&staged_bin, b"#!/bin/sh\necho tampered\n").unwrap();
    fs::set_permissions(&staged_bin, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(&staged.dir, fs::Permissions::from_mode(0o555)).unwrap();

    let sha_err = cache
        .verify_bundle(&staged.sha256)
        .expect_err("tampered bytes must fail SHA-256 verification");
    assert!(
        sha_err.to_string().contains("SHA-256 verification failed"),
        "unexpected err: {sha_err}"
    );

    // Re-staging the original source against the corrupted cache entry must
    // also fail closed instead of silently trusting the corrupt directory.
    let restage_err = cache
        .stage_from_dir(&src)
        .expect_err("re-staging against tampered cache dir must fail closed");
    assert!(
        restage_err
            .to_string()
            .contains("SHA-256 verification failed"),
        "unexpected err: {restage_err}"
    );
}

#[test]
fn lru_and_refcount_gc_preserves_pinned_and_recent_versions() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = RuntimeArtifactCache::new(tmp.path().join("state"));

    let mut staged = Vec::new();
    for version in 1..=4 {
        let dir = tmp.path().join(format!("v{version}"));
        fs::create_dir_all(&dir).unwrap();
        let bin = dir.join("cw-metal-worker");
        fs::write(&bin, format!("worker-v{version}")).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        staged.push(cache.stage_from_dir(&dir).unwrap());
    }

    // Pin v1 in memory (simulating an active worker/VM refcount) and touch v2
    // so LRU order among unreferenced {v2, v3, v4} puts v2 most-recent, then v4,
    // then v3 oldest.
    let pin_v1 = cache.pin(&staged[0].sha256).unwrap();
    assert_eq!(cache.refcount(&staged[0].sha256), 1);
    cache.touch(&staged[1].sha256);

    // Retain at most 1 unreferenced bundle (v2); v1 is preserved by refcount pin;
    // v3 and v4 are evicted.
    let report = cache.gc_with_lru(&BTreeSet::new(), 1).unwrap();
    assert_eq!(report.retained, 2);
    assert_eq!(report.removed, 2);
    assert!(staged[0].dir.is_dir(), "pinned v1 must remain");
    assert!(staged[1].dir.is_dir(), "MRU unreferenced v2 must remain");
    assert!(
        !staged[2].dir.exists(),
        "LRU unreferenced v3 must be evicted"
    );
    assert!(
        !staged[3].dir.exists(),
        "LRU unreferenced v4 must be evicted"
    );

    // Dropping the pin allows v1 to be evicted when max_unreferenced = 1 and v2
    // is touched more recently than v1.
    drop(pin_v1);
    assert_eq!(cache.refcount(&staged[0].sha256), 0);
    cache.touch(&staged[1].sha256);
    let report2 = cache.gc_with_lru(&BTreeSet::new(), 1).unwrap();
    assert_eq!(report2.retained, 1);
    assert_eq!(report2.removed, 1);
    assert_eq!(report2.removed_digests, vec![staged[0].sha256.clone()]);
    assert!(!staged[0].dir.exists());
    assert!(staged[1].dir.is_dir());
}

#[test]
fn stage_worker_binaries_and_runtime_root_produce_separate_content_digests() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = RuntimeArtifactCache::new(tmp.path().join("state"));

    let worker_bin = tmp.path().join("cw-metal-worker");
    let shim_bin = tmp.path().join("cw-metal-vmm-shim");
    fs::write(&worker_bin, b"#!/bin/sh\necho worker\n").unwrap();
    fs::write(&shim_bin, b"#!/bin/sh\necho shim\n").unwrap();
    fs::set_permissions(&worker_bin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&shim_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let runtime_root = tmp.path().join("opt-runtime");
    fs::create_dir_all(runtime_root.join("artifacts")).unwrap();
    let cw_bin = runtime_root.join("cw");
    fs::write(&cw_bin, b"#!/bin/sh\necho cw\n").unwrap();
    fs::set_permissions(&cw_bin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(runtime_root.join("artifacts/vmlinux"), b"vmlinux-bytes").unwrap();
    fs::write(runtime_root.join("artifacts.lock"), b"{}").unwrap();

    let staged_worker = cache
        .stage_worker_binaries(&worker_bin, Some(&shim_bin))
        .unwrap();
    let staged_runtime = cache
        .stage_runtime_root(&runtime_root, Some(&cw_bin))
        .unwrap();

    assert_ne!(staged_worker.sha256, staged_runtime.sha256);
    assert!(staged_worker.worker_binary.is_file());
    assert!(staged_worker.vmm_shim_binary.as_ref().unwrap().is_file());
    assert!(staged_runtime.cw_binary.is_file());
    assert!(staged_runtime.dir.join("artifacts/vmlinux").is_file());

    // Re-staging an already-staged runtime-cache dir is idempotent and verified.
    let restaged = cache
        .stage_runtime_root(&staged_runtime.dir, Some(&staged_runtime.cw_binary))
        .unwrap();
    assert_eq!(restaged, staged_runtime);
}

#[test]
fn startup_runtime_cache_gc_fails_closed_when_inventory_or_manifests_fail() {
    use crate::control_manifest::{
        CONTROL_MANIFEST_SCHEMA_VERSION, ControlManifestStore, VmControlManifest,
    };
    use crate::credentials::{PersistedCredentialHashes, SaltedTokenHash};
    use crate::types::{LaunchMode, VmPhase, VmResources, VmmBackend};
    use codewire_metal_holder::protocol::{AdoptInventoryResponse, AdoptedVmEntry, VmRole};
    use time::OffsetDateTime;

    let tmp = tempfile::tempdir().unwrap();
    let state_root = tmp.path().join("state");
    let bare_state_root = tmp.path().join("bare-state");

    // Stage active hosted runtime-cache state (pinned) + an unpinned adopted
    // bundle + an unreferenced old bundle.
    let make_runtime = |name: &str, tag: &str| {
        let dir = tmp.path().join(name);
        fs::create_dir_all(dir.join("artifacts")).unwrap();
        let cw = dir.join("cw");
        fs::write(&cw, format!("#!/bin/sh\necho {tag}\n")).unwrap();
        fs::set_permissions(&cw, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(dir.join("artifacts/vmlinux"), format!("kernel-{tag}")).unwrap();
        fs::write(dir.join("artifacts.lock"), "{}").unwrap();
        dir
    };
    let worker_bin = tmp.path().join("cw-metal-worker");
    fs::write(&worker_bin, b"#!/bin/sh\necho worker\n").unwrap();
    fs::set_permissions(&worker_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let active_rt = make_runtime("rt-active", "active");
    let adopted_rt = make_runtime("rt-adopted", "adopted");
    let manifest_rt = make_runtime("rt-manifest", "manifest");
    let stale_rt = make_runtime("rt-stale", "stale");

    let hosted_state = HostedRuntimeCacheState::stage(
        &state_root,
        &active_rt,
        Some(&active_rt.join("cw")),
        &worker_bin,
        None,
    )
    .unwrap();
    let adopted_bundle = hosted_state
        .cache()
        .stage_runtime_root(&adopted_rt, Some(&adopted_rt.join("cw")))
        .unwrap();
    let manifest_bundle = hosted_state
        .cache()
        .stage_runtime_root(&manifest_rt, Some(&manifest_rt.join("cw")))
        .unwrap();
    let stale_bundle = hosted_state
        .cache()
        .stage_runtime_root(&stale_rt, Some(&stale_rt.join("cw")))
        .unwrap();

    let bare_cache = RuntimeArtifactCache::new(&bare_state_root);
    let bare_adopted = bare_cache
        .stage_runtime_root(&adopted_rt, Some(&adopted_rt.join("cw")))
        .unwrap();
    let bare_stale = bare_cache
        .stage_runtime_root(&stale_rt, Some(&stale_rt.join("cw")))
        .unwrap();

    let manifests = ControlManifestStore::new(&state_root).unwrap();
    manifests
        .write_atomic(&VmControlManifest {
            schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
            vm_id: "vm-manifest-live".to_owned(),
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
            vmm_backend: VmmBackend::CloudHypervisor,
            migration_epoch: 1,
            created_at: OffsetDateTime::UNIX_EPOCH,
            holder_vm_id: None,
            holder_vm_token: Some("hvm-tok-1".to_owned()),
            supervisor_pid: Some(4242),
            supervisor_start_ticks: Some(99),
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: None,
            ch_start_ticks: None,
            uid_slot: 0,
            uid: 200_000,
            gid: 200_000,
            vmm_uid: None,
            vmm_gid: None,
            cgroup_path: state_root.join("cg/vm-manifest-live"),
            netns_path: None,
            ch_api_socket: None,
            vsock_socket: None,
            disk_path: None,
            dm_thin_lv: None,
            attached_volumes: Vec::new(),
            runtime_artifact_sha256: Some(manifest_bundle.sha256.clone()),
            runtime_dir_name: None,
            resources: VmResources {
                vcpus: 1,
                memory_mib: 1024,
                disk_gib: 16,
            },
            baseline_cpu_quota_us: 100_000,
            throttled_cpu_percent: None,
            quarantined: false,
            balloon_target_mib: 0,
            direct_udp_port: None,
            tenant_vni: 1,
            virtual_ip: std::net::Ipv4Addr::new(10, 0, 0, 2),
            credentials: PersistedCredentialHashes {
                daemon_token: SaltedTokenHash::from_plaintext("daemon-tok"),
                egress_token: SaltedTokenHash::from_plaintext("egress-tok"),
                sandbox_api_token: None,
            },
        })
        .unwrap();

    // Case 1: Transient holder AdoptInventory error -> fail-closed skip GC!
    // Neither hosted nor bare cache may evict unpinned live bundles.
    let inv_err = run_startup_runtime_cache_gc(
        Err(WorkerError::Vmm("transient holder EOF".to_owned())),
        &manifests,
        Some(&hosted_state),
        Some(&bare_cache),
        0,
    )
    .expect_err("holder AdoptInventory error must fail closed and skip GC");
    assert!(inv_err.to_string().contains("transient holder EOF"));
    assert!(
        adopted_bundle.dir.is_dir(),
        "adopted live bundle must NOT be evicted on holder inventory error"
    );
    assert!(
        stale_bundle.dir.is_dir(),
        "GC must be completely skipped on holder inventory error"
    );
    assert!(
        bare_adopted.dir.is_dir() && bare_stale.dir.is_dir(),
        "bare runtime-cache GC must be skipped on holder inventory error"
    );

    // Case 2: ControlManifestStore error (corrupt manifest file) -> fail-closed skip GC!
    let bad_state_root = tmp.path().join("bad-manifests-state");
    let bad_manifests = ControlManifestStore::new(&bad_state_root).unwrap();
    fs::write(
        bad_state_root.join("control/vms/corrupt.json"),
        b"{not valid json",
    )
    .unwrap();
    let manifest_err = run_startup_runtime_cache_gc(
        Ok(AdoptInventoryResponse { vms: Vec::new() }),
        &bad_manifests,
        Some(&hosted_state),
        Some(&bare_cache),
        0,
    )
    .expect_err("manifest digest query error must fail closed and skip GC");
    assert!(!manifest_err.to_string().is_empty());
    assert!(
        adopted_bundle.dir.is_dir() && manifest_bundle.dir.is_dir() && stale_bundle.dir.is_dir(),
        "hosted runtime-cache GC must be skipped on manifest query error"
    );
    assert!(
        bare_adopted.dir.is_dir() && bare_stale.dir.is_dir(),
        "bare runtime-cache GC must be skipped on manifest query error"
    );

    // Case 3: Both queries succeed -> live adopted + manifest bundles survive
    // while truly unreferenced stale bundle is evicted.
    let ok_inv = AdoptInventoryResponse {
        vms: vec![AdoptedVmEntry {
            vm_id: "standby-live-1".to_owned(),
            holder_vm_token: "hvm-tok-standby".to_owned(),
            role: VmRole::Standby,
            supervisor_pid: 1234,
            supervisor_start_ticks: 56,
            launcher_pid: None,
            launcher_start_ticks: None,
            ch_pid: None,
            ch_start_ticks: None,
            uid: Some(200_001),
            cgroup_path: None,
            direct_udp_port: None,
            has_vsock_api_fd: false,
            has_log_fds: false,
            runtime_artifact_sha256: Some(adopted_bundle.sha256.clone()),
            image_disk_build_id: None,
            tearing_down: false,
        }],
    };
    let report = run_startup_runtime_cache_gc(
        Ok(ok_inv),
        &manifests,
        Some(&hosted_state),
        Some(&bare_cache),
        0,
    )
    .expect("GC succeeds when both inventory and manifest queries succeed");
    assert_eq!(report.hosted.as_ref().unwrap().removed, 1);
    assert_eq!(report.bare.as_ref().unwrap().removed, 1);
    assert!(adopted_bundle.dir.is_dir());
    assert!(manifest_bundle.dir.is_dir());
    assert!(!stale_bundle.dir.exists());
    assert!(bare_adopted.dir.is_dir());
    assert!(!bare_stale.dir.exists());
}

#[test]
fn stage_runtime_root_preserves_empty_cw_runtimes_dirs_and_commits_them_to_digest() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = RuntimeArtifactCache::new(tmp.path().join("state"));

    // Source tree without empty dirs (simulating a pre-fix bundle on Dev hostPath).
    let rt_without_empty = tmp.path().join("opt-runtime-no-empty");
    fs::create_dir_all(rt_without_empty.join("artifacts")).unwrap();
    fs::create_dir_all(rt_without_empty.join("cw-runtimes/catalogs/gen1")).unwrap();
    let cw_bin = tmp.path().join("cw");
    fs::write(&cw_bin, b"#!/bin/sh\necho cw\n").unwrap();
    fs::set_permissions(&cw_bin, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(rt_without_empty.join("artifacts/vmlinux"), b"kernel").unwrap();
    fs::write(rt_without_empty.join("artifacts.lock"), b"{}").unwrap();
    fs::write(rt_without_empty.join("cw-runtime.lock.json"), b"{}").unwrap();
    fs::write(
        rt_without_empty.join("cw-runtimes/baked-catalog.json"),
        b"{}",
    )
    .unwrap();
    fs::write(
        rt_without_empty.join("cw-runtimes/catalogs/gen1/manifest.json"),
        b"{}",
    )
    .unwrap();

    // Source tree with the baked empty `cw-runtimes/{assets,staging}` dirs.
    let rt_with_empty = tmp.path().join("opt-runtime-with-empty");
    fs::create_dir_all(rt_with_empty.join("artifacts")).unwrap();
    fs::create_dir_all(rt_with_empty.join("cw-runtimes/assets")).unwrap();
    fs::create_dir_all(rt_with_empty.join("cw-runtimes/staging")).unwrap();
    fs::create_dir_all(rt_with_empty.join("cw-runtimes/catalogs/gen1")).unwrap();
    fs::write(rt_with_empty.join("artifacts/vmlinux"), b"kernel").unwrap();
    fs::write(rt_with_empty.join("artifacts.lock"), b"{}").unwrap();
    fs::write(rt_with_empty.join("cw-runtime.lock.json"), b"{}").unwrap();
    fs::write(rt_with_empty.join("cw-runtimes/baked-catalog.json"), b"{}").unwrap();
    fs::write(
        rt_with_empty.join("cw-runtimes/catalogs/gen1/manifest.json"),
        b"{}",
    )
    .unwrap();

    let staged_without = cache
        .stage_runtime_root(&rt_without_empty, Some(&cw_bin))
        .unwrap();
    let staged_with = cache
        .stage_runtime_root(&rt_with_empty, Some(&cw_bin))
        .unwrap();

    // Empty dirs must affect the bundle digest so upgraded workers never reuse
    // a pre-fix cached bundle missing `cw-runtimes/assets` and `cw-runtimes/staging`.
    assert_ne!(staged_without.sha256, staged_with.sha256);
    for empty_rel in ["cw-runtimes/assets", "cw-runtimes/staging"] {
        let p = staged_with.dir.join(empty_rel);
        assert!(p.is_dir(), "expected empty dir {} to exist", p.display());
        assert_eq!(
            fs::symlink_metadata(&p).unwrap().permissions().mode() & 0o777,
            0o555,
            "empty dir {} must be sealed 0555",
            p.display()
        );
    }
    assert_eq!(
        cache.verify_bundle(&staged_with.sha256).unwrap().dir,
        staged_with.dir
    );
    // Re-staging the already-staged bundle verifies cleanly and is idempotent.
    assert_eq!(
        cache
            .stage_runtime_root(&staged_with.dir, Some(&staged_with.cw_binary))
            .unwrap(),
        staged_with
    );

    // Tampering by removing `cw-runtimes/assets` must fail `verify_bundle` closed.
    let cw_runtimes_dir = staged_with.dir.join("cw-runtimes");
    let assets_dir = cw_runtimes_dir.join("assets");
    fs::set_permissions(&cw_runtimes_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&assets_dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::remove_dir(&assets_dir).unwrap();
    fs::set_permissions(&cw_runtimes_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let err = cache
        .verify_bundle(&staged_with.sha256)
        .expect_err("removing an empty directory must fail SHA-256 verification");
    assert!(
        err.to_string().contains("SHA-256 verification failed"),
        "unexpected error: {err}"
    );
}
