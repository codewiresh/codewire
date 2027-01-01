use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::time::{Duration, SystemTime};

use codewire_vmm_guest_probe::Sha256Value;
use codewire_vmm_guest_probe::erofs_layer::erofs_layer_cache_key;

use super::*;

fn digest_for(label: &str) -> String {
    erofs_layer_cache_key(&[Sha256Value::calculate(label.as_bytes())], false).to_string()
}

fn stage_blob(dir: &Path, name: &str, fill: u8, blocks: usize) -> PathBuf {
    let p = dir.join(name);
    fs::write(&p, vec![fill; blocks * 4096]).unwrap();
    p
}

#[test]
fn promote_admit_and_rehydrate_persists_verified_layers_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let staging = dir.path().join("staging");
    fs::create_dir_all(&staging).unwrap();

    let cache = NvmeErofsLayerCache::new(cache_dir.clone(), 8, 1024 * 1024);
    let d1 = digest_for("ubuntu-base");
    let src1 = stage_blob(&staging, "l1.erofs", 0x41, 2);

    let outcome = cache.promote_staged_file(&src1, &d1, None, None).unwrap();
    let expected_sha = match outcome {
        ErofsPromoteOutcome::Promoted { bytes, sha256 } => {
            assert_eq!(bytes, 8192);
            sha256
        }
        other => panic!("expected Promoted, got {other:?}"),
    };
    assert!(!src1.exists(), "staging link must be removed on promote");

    let blob_path = erofs_layer_path(&cache_dir, &d1);
    let sidecar_path = erofs_sidecar_path(&cache_dir, &d1);
    assert_eq!(
        fs::metadata(&blob_path).unwrap().permissions().mode() & 0o777,
        0o444
    );
    assert_eq!(
        fs::metadata(&sidecar_path).unwrap().permissions().mode() & 0o777,
        0o444
    );
    assert_eq!(fs::read_to_string(&sidecar_path).unwrap(), expected_sha);

    // Hot admission hits in O(1) and returns matching SHA-256.
    let hit = cache.admit_layer(&d1).unwrap();
    assert_eq!(hit.size_bytes, 8192);
    assert_eq!(hit.sha256, expected_sha);
    assert_eq!(cache.stats().hits, 1);

    // Seed a leftover temp file and an orphan sidecar to verify startup cleanup.
    fs::write(cache_dir.join(".tmp-sha-leftover"), b"partial").unwrap();
    let orphan_digest = digest_for("orphan-sidecar");
    fs::write(
        erofs_sidecar_path(&cache_dir, &orphan_digest),
        &expected_sha,
    )
    .unwrap();

    // Simulate worker restart with a fresh cache instance and strict sidecar mode.
    let restarted =
        NvmeErofsLayerCache::new(cache_dir.clone(), 8, 1024 * 1024).with_strict_sidecar(true);
    let rehydrated = restarted.rehydrate_from_disk(&BTreeSet::new());
    assert_eq!(rehydrated.rehydrated_entries, 1);
    assert_eq!(rehydrated.rehydrated_bytes, 8192);
    assert_eq!(rehydrated.cleaned_tmp_files, 1);
    assert_eq!(rehydrated.quarantined_corrupt, 0);
    assert!(!cache_dir.join(".tmp-sha-leftover").exists());
    assert!(!erofs_sidecar_path(&cache_dir, &orphan_digest).exists());

    let post_restart_hit = restarted.admit_layer(&d1).unwrap();
    assert_eq!(post_restart_hit.sha256, expected_sha);
    assert_eq!(
        restarted.filter_cached_layers(&[d1.clone(), orphan_digest]),
        vec![d1]
    );
}

#[test]
fn corruption_tamper_and_sidecar_mismatch_fail_closed_and_quarantine() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let staging = dir.path().join("staging");
    fs::create_dir_all(&staging).unwrap();

    let cache = NvmeErofsLayerCache::new(cache_dir.clone(), 8, 1024 * 1024);
    let d1 = digest_for("tamper-target");
    let src1 = stage_blob(&staging, "good.erofs", 0x11, 2);
    cache.promote_staged_file(&src1, &d1, None, None).unwrap();

    // Case 1: Expected SHA-256 mismatch at promotion time fails closed.
    let d_bad_exp = digest_for("bad-expected-sha");
    let src_bad = stage_blob(&staging, "bad-exp.erofs", 0x22, 1);
    let wrong_sha = "f".repeat(64);
    assert!(
        cache
            .promote_staged_file(&src_bad, &d_bad_exp, Some(&wrong_sha), None)
            .is_err()
    );
    assert!(!erofs_layer_path(&cache_dir, &d_bad_exp).exists());
    assert!(!erofs_sidecar_path(&cache_dir, &d_bad_exp).exists());

    // Case 2: Silent on-disk replacement of `.erofs` with same length (8192)
    // and mode `0444` (different inode + different content) fails closed!
    let fake_blob = staging.join("fake.erofs");
    fs::write(&fake_blob, vec![0x99_u8; 8192]).unwrap();
    fs::set_permissions(&fake_blob, fs::Permissions::from_mode(0o444)).unwrap();
    fs::rename(&fake_blob, erofs_layer_path(&cache_dir, &d1)).unwrap();

    assert!(
        cache.admit_layer(&d1).is_err(),
        "replaced .erofs blob must fail SHA-256 verification"
    );
    assert!(!erofs_layer_path(&cache_dir, &d1).exists());
    assert!(!erofs_sidecar_path(&cache_dir, &d1).exists());
    assert!(cache.stats().corrupt_rejections >= 1);

    // Case 3: Deleting sidecar after a verified blob was cached fails closed.
    let d2 = digest_for("missing-sidecar");
    let src2 = stage_blob(&staging, "good2.erofs", 0x33, 1);
    cache.promote_staged_file(&src2, &d2, None, None).unwrap();
    fs::remove_file(erofs_sidecar_path(&cache_dir, &d2)).unwrap();
    assert!(
        cache.admit_layer(&d2).is_err(),
        "vanished digest sidecar must fail closed"
    );
    assert!(!erofs_layer_path(&cache_dir, &d2).exists());

    // Case 4: Corrupt sidecar content fails closed during startup rehydration.
    let d3 = digest_for("corrupt-sidecar");
    let src3 = stage_blob(&staging, "good3.erofs", 0x44, 1);
    cache.promote_staged_file(&src3, &d3, None, None).unwrap();
    let bad_sidecar = staging.join("bad.sha256");
    fs::write(&bad_sidecar, b"not-a-valid-hex-digest").unwrap();
    fs::set_permissions(&bad_sidecar, fs::Permissions::from_mode(0o444)).unwrap();
    fs::rename(&bad_sidecar, erofs_sidecar_path(&cache_dir, &d3)).unwrap();

    let restarted = NvmeErofsLayerCache::new(cache_dir.clone(), 8, 1024 * 1024);
    let stats = restarted.rehydrate_from_disk(&BTreeSet::new());
    assert_eq!(stats.rehydrated_entries, 0);
    assert_eq!(stats.quarantined_corrupt, 1);
    assert!(!erofs_layer_path(&cache_dir, &d3).exists());
    assert!(!erofs_sidecar_path(&cache_dir, &d3).exists());

    // Case 5: Symlink and writable blobs are refused fail-closed.
    let d_sym = digest_for("symlink-attack");
    let outside = staging.join("outside.erofs");
    fs::write(&outside, vec![0x55; 4096]).unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o444)).unwrap();
    std::os::unix::fs::symlink(&outside, erofs_layer_path(&cache_dir, &d_sym)).unwrap();
    assert!(restarted.admit_layer(&d_sym).is_err());
}

#[test]
fn atomic_write_once_promotion_under_concurrency_preserves_single_winner_and_sidecar() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let cache = Arc::new(NvmeErofsLayerCache::new(cache_dir.clone(), 16, 1024 * 1024));
    let digest = digest_for("concurrent-base");
    let threads = 8usize;
    let barrier = Arc::new(Barrier::new(threads));

    let mut handles = Vec::with_capacity(threads);
    for idx in 0..threads {
        let staging = dir.path().join(format!("worker-{idx}"));
        fs::create_dir_all(&staging).unwrap();
        let fill = u8::try_from(idx + 1).unwrap_or(1);
        let src = stage_blob(&staging, "layer.erofs", fill, 2);
        let cache = Arc::clone(&cache);
        let digest = digest.clone();
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            cache
                .promote_staged_file(&src, &digest, None, None)
                .unwrap()
        }));
    }

    let mut promoted_count = 0usize;
    let mut cached_count = 0usize;
    let mut winner_shas = BTreeSet::new();
    for handle in handles {
        match handle.join().unwrap() {
            ErofsPromoteOutcome::Promoted { sha256, .. } => {
                promoted_count += 1;
                winner_shas.insert(sha256);
            }
            ErofsPromoteOutcome::AlreadyCached { sha256, .. } => {
                cached_count += 1;
                winner_shas.insert(sha256);
            }
        }
    }

    assert_eq!(
        promoted_count, 1,
        "exactly one thread must win write-once promotion"
    );
    assert_eq!(cached_count, threads - 1);
    assert_eq!(
        winner_shas.len(),
        1,
        "all threads must observe the exact same winner SHA-256"
    );

    // Verify blob and sidecar match after cold restart.
    let restarted = NvmeErofsLayerCache::new(cache_dir, 16, 1024 * 1024).with_strict_sidecar(true);
    let stats = restarted.rehydrate_from_disk(&BTreeSet::new());
    assert_eq!(stats.rehydrated_entries, 1);
    assert_eq!(stats.quarantined_corrupt, 0);
    let verified = restarted.admit_layer(&digest).unwrap();
    assert_eq!(verified.sha256, *winner_shas.iter().next().unwrap());
    assert_eq!(fs::metadata(&verified.path).unwrap().nlink(), 1);
}

#[test]
fn lru_and_pressure_eviction_respect_bounds_and_protect_referenced_and_inflight_layers() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let staging = dir.path().join("staging");
    fs::create_dir_all(&staging).unwrap();

    let cache = NvmeErofsLayerCache::new(cache_dir.clone(), 3, 24 * 1024);
    let d1 = digest_for("l1-protected");
    let d2 = digest_for("l2-oldest-evictable");
    let d3 = digest_for("l3-mid");
    let d4 = digest_for("l4-newest");

    for (idx, digest) in [&d1, &d2, &d3, &d4].iter().enumerate() {
        let src = stage_blob(
            &staging,
            &format!("b{idx}.erofs"),
            u8::try_from(idx + 1).unwrap(),
            2,
        ); // 8 KiB each
        cache.promote_staged_file(&src, digest, None, None).unwrap();
        let age = Duration::from_secs(u64::try_from((4 - idx) * 100).unwrap());
        let p = erofs_layer_path(&cache_dir, digest);
        fs::File::open(&p)
            .unwrap()
            .set_modified(SystemTime::now() - age)
            .unwrap();
    }

    // Touch d2 so d3 becomes the least-recently-used unreferenced layer.
    assert!(cache.admit_layer(&d2).is_ok());
    let protected = BTreeSet::from([d1.clone()]);

    // Entry cap = 3 & byte cap = 24 KiB -> evicts d3 (8 KiB) along with its sidecar.
    let ev = cache.evict_to_bounds(&protected);
    assert_eq!(ev.evicted_entries, 1);
    assert_eq!(ev.evicted_bytes, 8192);
    assert_eq!(ev.retained_entries, 3);
    assert_eq!(ev.retained_bytes, 24 * 1024);
    assert!(!erofs_layer_path(&cache_dir, &d3).exists());
    assert!(!erofs_sidecar_path(&cache_dir, &d3).exists());
    assert!(erofs_layer_path(&cache_dir, &d1).is_file());
    assert!(erofs_layer_path(&cache_dir, &d2).is_file());
    assert!(erofs_layer_path(&cache_dir, &d4).is_file());

    // Pressure reclaim of 12 KiB evicts d4 + d2 (16 KiB) while preserving protected d1.
    let pressure = cache.evict_bytes(&protected, 12 * 1024);
    assert_eq!(pressure.evicted_entries, 2);
    assert_eq!(pressure.evicted_bytes, 16 * 1024);
    assert_eq!(pressure.retained_entries, 1);
    assert!(erofs_layer_path(&cache_dir, &d1).is_file());
    assert!(!erofs_layer_path(&cache_dir, &d2).exists());
    assert!(!erofs_layer_path(&cache_dir, &d4).exists());
}

#[tokio::test]
async fn singleflight_deduplicates_concurrent_pulls_and_protects_inflight_from_eviction() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let staging = dir.path().join("staging");
    fs::create_dir_all(&staging).unwrap();

    let cache = Arc::new(NvmeErofsLayerCache::new(cache_dir.clone(), 1, 8192));
    let base = digest_for("sf-shared-base");
    let app_a = digest_for("sf-app-a");
    let app_b = digest_for("sf-app-b");

    let convert_counts: Arc<Mutex<HashMap<String, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    let pull_a_claimed = Arc::new(tokio::sync::Notify::new());

    let c_a = Arc::clone(&cache);
    let s_a = staging.clone();
    let counts_a = Arc::clone(&convert_counts);
    let notify_a = Arc::clone(&pull_a_claimed);
    let keys_a = vec![base.clone(), app_a.clone()];
    let task_a = tokio::spawn(async move {
        let guard = c_a
            .singleflight()
            .acquire_or_wait(&keys_a, |k| c_a.is_cached(k))
            .await;
        let claimed = guard.claimed_keys();
        notify_a.notify_one();

        // Promote `base` while still holding singleflight guard, then trigger
        // eviction with cap=1: `base` MUST stay protected while in-flight.
        let src_base = stage_blob(&s_a, "base.erofs", 0xAA, 1);
        *counts_a
            .lock()
            .unwrap()
            .entry(keys_a[0].clone())
            .or_insert(0) += 1;
        c_a.promote_staged_file(&src_base, &keys_a[0], None, None)
            .unwrap();

        let src_a = stage_blob(&s_a, "app-a.erofs", 0xA1, 1);
        *counts_a
            .lock()
            .unwrap()
            .entry(keys_a[1].clone())
            .or_insert(0) += 1;
        c_a.promote_staged_file(&src_a, &keys_a[1], None, None)
            .unwrap();

        let ev = c_a.evict_to_bounds(&BTreeSet::new());
        assert_eq!(
            ev.evicted_entries, 0,
            "in-flight singleflight layers must never be evicted mid-pull"
        );

        tokio::time::sleep(Duration::from_millis(30)).await;
        drop(guard);
        claimed
    });

    pull_a_claimed.notified().await;

    let c_b = Arc::clone(&cache);
    let s_b = staging.clone();
    let counts_b = Arc::clone(&convert_counts);
    let keys_b = vec![base.clone(), app_b.clone()];
    let task_b = tokio::spawn(async move {
        let guard = c_b
            .singleflight()
            .acquire_or_wait(&keys_b, |k| c_b.is_cached(k))
            .await;
        let claimed = guard.claimed_keys();
        for key in &claimed {
            let src = stage_blob(&s_b, &format!("b-{}.erofs", &key[..8]), 0xBB, 1);
            *counts_b.lock().unwrap().entry(key.clone()).or_insert(0) += 1;
            c_b.promote_staged_file(&src, key, None, None).unwrap();
        }
        drop(guard);
        claimed
    });

    let claimed_a = task_a.await.unwrap();
    let claimed_b = task_b.await.unwrap();
    assert_eq!(claimed_a.len(), 2);
    assert_eq!(claimed_b, vec![app_b.clone()]);
    assert_eq!(cache.singleflight().in_flight_count(), 0);

    let counts = convert_counts.lock().unwrap();
    assert_eq!(counts.get(&base).copied(), Some(1));
    assert_eq!(counts.get(&app_a).copied(), Some(1));
    assert_eq!(counts.get(&app_b).copied(), Some(1));
}

#[test]
fn atomic_write_once_rejects_aliased_source_and_never_overwrites_winner() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src.erofs");
    let alias = dir.path().join("alias.erofs");
    let dst = dir.path().join("dst.erofs");

    fs::write(&src, vec![0x10_u8; 4096]).unwrap();
    fs::set_permissions(&src, fs::Permissions::from_mode(0o444)).unwrap();
    fs::hard_link(&src, &alias).unwrap();

    // Aliased source (nlink == 2) must be rejected fail-closed.
    assert!(atomic_write_once_link_or_rename(&src, &dst).is_err());
    assert!(!dst.exists());

    // Once alias is removed (nlink == 1), first publish wins; second does not overwrite.
    fs::remove_file(&alias).unwrap();
    assert!(atomic_write_once_link_or_rename(&src, &dst).unwrap());
    assert!(!src.exists());
    let winner_ino = fs::metadata(&dst).unwrap().ino();

    let src2 = dir.path().join("src2.erofs");
    fs::write(&src2, vec![0x20_u8; 4096]).unwrap();
    fs::set_permissions(&src2, fs::Permissions::from_mode(0o444)).unwrap();
    assert!(!atomic_write_once_link_or_rename(&src2, &dst).unwrap());
    assert!(!src2.exists());
    assert_eq!(fs::metadata(&dst).unwrap().ino(), winner_ino);
    assert_eq!(fs::read(&dst).unwrap(), vec![0x10_u8; 4096]);
}

#[test]
fn rename_noreplace_fallback_is_atomic_write_once() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.erofs");
    let b = dir.path().join("b.erofs");
    let dst = dir.path().join("dst.erofs");

    fs::write(&a, vec![0xAA; 4096]).unwrap();
    fs::write(&b, vec![0xBB; 4096]).unwrap();

    rename_noreplace_platform(&a, &dst).unwrap();
    assert!(!a.exists());
    assert_eq!(fs::read(&dst).unwrap(), vec![0xAA; 4096]);

    let err = rename_noreplace_platform(&b, &dst).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(&dst).unwrap(), vec![0xAA; 4096]);
    assert!(b.exists());
}

#[tokio::test]
async fn singleflight_cancel_releases_in_flight_keys_for_eviction_and_waiters() {
    let dir = tempfile::tempdir().unwrap();
    let cache = Arc::new(NvmeErofsLayerCache::new(
        dir.path().join("erofs-layer-cache"),
        4,
        1024 * 1024,
    ));
    let key = digest_for("cancel-release");
    let ready = Arc::new(tokio::sync::Notify::new());

    let c1 = Arc::clone(&cache);
    let k1 = key.clone();
    let r1 = Arc::clone(&ready);
    let owner = tokio::spawn(async move {
        let _guard = c1
            .singleflight()
            .acquire_or_wait(&[k1], |k| c1.is_cached(k))
            .await;
        r1.notify_one();
        std::future::pending::<()>().await;
    });

    ready.notified().await;
    assert!(cache.singleflight().in_flight_keys().contains(&key));

    let done = Arc::new(AtomicUsize::new(0));
    let c2 = Arc::clone(&cache);
    let k2 = key.clone();
    let d2 = Arc::clone(&done);
    let waiter = tokio::spawn(async move {
        let guard = c2
            .singleflight()
            .acquire_or_wait(std::slice::from_ref(&k2), |k| c2.is_cached(k))
            .await;
        assert_eq!(guard.claimed_keys(), vec![k2]);
        d2.fetch_add(1, Ordering::SeqCst);
    });

    owner.abort();
    let _ = owner.await;
    tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter must resume after owner cancel")
        .unwrap();
    assert_eq!(done.load(Ordering::SeqCst), 1);
    assert!(cache.singleflight().in_flight_keys().is_empty());
}
