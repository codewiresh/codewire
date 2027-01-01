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

#[test]
fn evict_mixed_tracked_and_untracked_entries_across_48_items_never_panics() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let staging = dir.path().join("staging");
    fs::create_dir_all(&staging).unwrap();

    // 24 tracked + 24 untracked = 48 items (>= 32 so driftsort exercises deep
    // comparison paths). Invert tracked LRU seq vs disk mtime and interleave
    // untracked mtimes in the middle so any non-transitive comparator panics.
    let cache = NvmeErofsLayerCache::new(cache_dir.clone(), 12, 1024 * 1024);
    let now = SystemTime::now();

    let mut tracked_digests = Vec::new();
    for idx in 0..24usize {
        let digest = digest_for(&format!("tracked-{idx:02}"));
        let src = stage_blob(
            &staging,
            &format!("t-{idx:02}.erofs"),
            u8::try_from((idx % 250) + 1).unwrap(),
            1,
        );
        cache
            .promote_staged_file(&src, &digest, None, None)
            .unwrap();
        tracked_digests.push(digest);
    }
    // Touch tracked entries in reverse order so higher `last_used_seq` gets
    // older disk mtime, maximizing seq-vs-mtime inversion.
    for (idx, digest) in tracked_digests.iter().enumerate() {
        let _ = cache.admit_layer(digest).unwrap();
        let age = Duration::from_secs(u64::try_from(idx * 10 + 5).unwrap());
        fs::File::open(erofs_layer_path(&cache_dir, digest))
            .unwrap()
            .set_modified(now - age)
            .unwrap();
    }

    let mut untracked_digests = Vec::new();
    for idx in 0..24usize {
        let digest = digest_for(&format!("untracked-{idx:02}"));
        let bytes = vec![u8::try_from((idx % 250) + 1).unwrap(); 4096];
        let sidecar = erofs_sidecar_path(&cache_dir, &digest);
        let blob = erofs_layer_path(&cache_dir, &digest);
        fs::write(&sidecar, "0".repeat(64)).unwrap();
        fs::set_permissions(&sidecar, fs::Permissions::from_mode(0o444)).unwrap();
        fs::write(&blob, &bytes).unwrap();
        fs::set_permissions(&blob, fs::Permissions::from_mode(0o444)).unwrap();
        let age = Duration::from_secs(u64::try_from(idx * 10 + 1).unwrap());
        fs::File::open(&blob)
            .unwrap()
            .set_modified(now - age)
            .unwrap();
        untracked_digests.push(digest);
    }

    let stats = cache.evict_to_bounds(&BTreeSet::new());
    assert_eq!(stats.evicted_entries, 36);
    assert_eq!(stats.retained_entries, 12);
    // Mutex must remain unpoisoned and usable after mixed eviction.
    assert_eq!(cache.stats().retained_entries, 12);
    // All 24 untracked entries (rank 0) and the 12 oldest tracked entries must
    // have been evicted first; the 12 newest tracked entries survive.
    for digest in &untracked_digests {
        assert!(!erofs_layer_path(&cache_dir, digest).exists());
    }
    for digest in &tracked_digests[12..] {
        assert!(erofs_layer_path(&cache_dir, digest).is_file());
    }
}

#[tokio::test]
async fn concurrent_eviction_cannot_unlink_already_cached_layers_pinned_by_singleflight_or_pin_guard()
 {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let staging = dir.path().join("staging");
    fs::create_dir_all(&staging).unwrap();

    // Tight cap of 1 entry so eviction immediately tries to remove any unprotected blob.
    let cache = Arc::new(NvmeErofsLayerCache::new(cache_dir.clone(), 1, 4096));
    let base = digest_for("pinned-cached-base");
    let upper = digest_for("pinned-uncached-upper");
    let other = digest_for("eviction-pressure-other");

    let src_base = stage_blob(&staging, "base.erofs", 0x31, 1);
    cache
        .promote_staged_file(&src_base, &base, None, None)
        .unwrap();

    // `base` is ALREADY cached; acquire singleflight on `[base, upper]` so
    // `base` is a cache hit (not in `claimed_keys()`) yet MUST remain pinned!
    let sf_guard = cache
        .acquire_singleflight_bounded(&[base.clone(), upper.clone()], Duration::from_secs(2))
        .await;
    assert_eq!(sf_guard.claimed_keys(), vec![upper.clone()]);
    assert!(sf_guard.pinned_keys().contains(&base));

    let src_other = stage_blob(&staging, "other.erofs", 0x32, 1);
    cache
        .promote_staged_file(&src_other, &other, None, None)
        .unwrap();

    // Hammer concurrent eviction from multiple blocking threads while `sf_guard`
    // is alive: `base` MUST NOT be unlinked.
    let mut evict_tasks = Vec::new();
    for _ in 0..4 {
        let c = Arc::clone(&cache);
        let base_check = base.clone();
        evict_tasks.push(tokio::task::spawn_blocking(move || {
            for _ in 0..25 {
                let _ = c.evict_to_bounds(&BTreeSet::new());
                let _ = c.evict_bytes(&BTreeSet::new(), 1024 * 1024);
                assert!(
                    c.admit_layer(&base_check).is_ok(),
                    "pinned already-cached base layer must survive concurrent eviction"
                );
            }
        }));
    }
    for task in evict_tasks {
        task.await.unwrap();
    }

    // Explicit `pin_layers` guard also protects `base` after `sf_guard` drops.
    let explicit_pin = cache.pin_layers(std::slice::from_ref(&base));
    drop(sf_guard);
    let ev_while_pinned = cache.evict_bytes(&BTreeSet::new(), 1024 * 1024);
    assert_eq!(ev_while_pinned.evicted_entries, 0);
    assert!(cache.admit_layer(&base).is_ok());

    // Once the final pin drops, `base` becomes evictable cleanly.
    drop(explicit_pin);
    assert!(cache.pinned_keys().is_empty());
    let ev_after = cache.evict_bytes(&BTreeSet::new(), 4096);
    assert_eq!(ev_after.evicted_entries, 1);
    assert!(!erofs_layer_path(&cache_dir, &base).exists());
}

#[test]
fn concurrent_promote_admit_and_evict_never_observes_blob_without_sidecar_or_self_quarantines() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let cache = Arc::new(
        NvmeErofsLayerCache::new(cache_dir.clone(), 2, 16 * 1024).with_strict_sidecar(true),
    );
    let digests: Vec<String> = (0..6).map(|i| digest_for(&format!("race-{i}"))).collect();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let barrier = Arc::new(Barrier::new(5));

    // 2 promoter threads, 2 strict reader threads, 1 evictor thread.
    let mut handles = Vec::new();
    for worker in 0..2usize {
        let c = Arc::clone(&cache);
        let ds = digests.clone();
        let b = Arc::clone(&barrier);
        let st_dir = dir.path().join(format!("p-{worker}"));
        fs::create_dir_all(&st_dir).unwrap();
        handles.push(std::thread::spawn(move || {
            b.wait();
            for iter in 0..80usize {
                let d = &ds[(iter + worker) % ds.len()];
                let src = stage_blob(
                    &st_dir,
                    &format!("blob-{iter}.erofs"),
                    u8::try_from(((iter + worker) % 200) + 1).unwrap(),
                    1,
                );
                let _ = c.promote_staged_file(&src, d, None, None).unwrap();
            }
        }));
    }

    for _ in 0..2usize {
        let c = Arc::clone(&cache);
        let ds = digests.clone();
        let b = Arc::clone(&barrier);
        let s = Arc::clone(&stop);
        handles.push(std::thread::spawn(move || {
            b.wait();
            while !s.load(Ordering::Acquire) {
                for d in &ds {
                    match c.admit_layer(d) {
                        Ok(verified) => {
                            assert_eq!(verified.size_bytes, 4096);
                        }
                        Err(WorkerError::NotFound(_)) => {}
                        Err(other) => {
                            panic!(
                                "strict reader observed half-published/corrupt blob for {d}: {other}"
                            );
                        }
                    }
                }
            }
        }));
    }

    {
        let c = Arc::clone(&cache);
        let b = Arc::clone(&barrier);
        let s = Arc::clone(&stop);
        handles.push(std::thread::spawn(move || {
            b.wait();
            while !s.load(Ordering::Acquire) {
                let _ = c.evict_to_bounds(&BTreeSet::new());
            }
        }));
    }

    // Wait for promoters to finish, then signal readers/evictor to stop.
    for handle in handles.drain(..2) {
        handle.join().unwrap();
    }
    stop.store(true, Ordering::Release);
    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(
        cache.stats().corrupt_rejections,
        0,
        "concurrent promote/admit/evict must never trigger false strict_sidecar self-quarantine"
    );
    // Every surviving blob on disk must have a matching sealed sidecar.
    for d in &digests {
        let blob = erofs_layer_path(&cache_dir, d);
        if blob.exists() {
            assert!(
                erofs_sidecar_path(&cache_dir, d).is_file(),
                "surviving blob {d} missing sidecar"
            );
            cache.admit_layer(d).unwrap();
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn bounded_singleflight_wait_times_out_so_stalled_tenant_cannot_starve_sibling() {
    let dir = tempfile::tempdir().unwrap();
    let cache_dir = dir.path().join("erofs-layer-cache");
    let staging = dir.path().join("staging");
    fs::create_dir_all(&staging).unwrap();

    let cache = Arc::new(NvmeErofsLayerCache::new(cache_dir.clone(), 8, 1024 * 1024));
    let shared_base = digest_for("stalled-shared-base");
    let sibling_upper = digest_for("sibling-upper");

    // Tenant A claims `shared_base` and stalls without ever releasing.
    let guard_a = cache
        .acquire_singleflight_bounded(std::slice::from_ref(&shared_base), Duration::from_secs(5))
        .await;
    assert_eq!(guard_a.claimed_keys(), vec![shared_base.clone()]);
    assert!(!guard_a.timed_out());

    // Tenant B requests `[shared_base, sibling_upper]` with a short bounded
    // timeout; it must NOT starve forever and must still claim `sibling_upper`
    // and pin both keys without clobbering Tenant A's in-flight claim.
    let started = std::time::Instant::now();
    let guard_b = cache
        .acquire_singleflight_bounded(
            &[shared_base.clone(), sibling_upper.clone()],
            Duration::from_millis(60),
        )
        .await;
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "bounded singleflight wait must return promptly on timeout"
    );
    assert!(guard_b.timed_out());
    assert_eq!(guard_b.claimed_keys(), vec![sibling_upper.clone()]);
    assert!(guard_b.pinned_keys().contains(&shared_base));
    assert!(guard_b.pinned_keys().contains(&sibling_upper));

    // Tenant B can promote both layers safely via atomic write-once.
    let src_base = stage_blob(&staging, "b-base.erofs", 0x51, 1);
    let src_upper = stage_blob(&staging, "b-upper.erofs", 0x52, 1);
    cache
        .promote_staged_file(&src_base, &shared_base, None, None)
        .unwrap();
    cache
        .promote_staged_file(&src_upper, &sibling_upper, None, None)
        .unwrap();
    assert!(cache.admit_layer(&shared_base).is_ok());
    assert!(cache.admit_layer(&sibling_upper).is_ok());

    drop(guard_b);
    // Tenant A's in-flight claim remained intact until Tenant A drops it.
    assert!(cache.singleflight().in_flight_keys().contains(&shared_base));
    drop(guard_a);
    assert!(cache.singleflight().in_flight_keys().is_empty());
    assert!(cache.pinned_keys().is_empty());
}

#[test]
fn admit_per_image_layer_caches_verified_inode_and_fails_closed_on_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let cache = NvmeErofsLayerCache::new(dir.path().join("shared"), 8, 1024 * 1024);
    let private_dir = dir.path().join("image-a").join("erofs-layers");
    fs::create_dir_all(&private_dir).unwrap();

    let digest = digest_for("private-upper");
    let blob_path = erofs_layer_path(&private_dir, &digest);
    fs::write(&blob_path, vec![0x77_u8; 8192]).unwrap();
    let (_, expected_sha) =
        seal_per_image_erofs_layer_sidecar(&private_dir, &digest, MAX_NVME_EROFS_LAYER_BYTES, None)
            .unwrap();

    let first = cache.admit_per_image_layer(&private_dir, &digest).unwrap();
    assert_eq!(first.sha256, expected_sha);
    let second = cache.admit_per_image_layer(&private_dir, &digest).unwrap();
    assert_eq!(second.sha256, expected_sha);

    // Replacing the private blob with a different inode of identical size and
    // mode `0444` must miss the inode cache and fail closed on SHA-256 mismatch.
    let fake = dir.path().join("fake.erofs");
    fs::write(&fake, vec![0x88_u8; 8192]).unwrap();
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o444)).unwrap();
    fs::rename(&fake, &blob_path).unwrap();
    assert!(
        cache.admit_per_image_layer(&private_dir, &digest).is_err(),
        "replaced per-image .erofs blob must fail SHA-256 verification"
    );

    // Removing the required sidecar must also fail closed.
    fs::remove_file(erofs_sidecar_path(&private_dir, &digest)).unwrap();
    assert!(cache.admit_per_image_layer(&private_dir, &digest).is_err());
}
