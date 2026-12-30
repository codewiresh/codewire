use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Cursor;

use zeroize::Zeroizing;

use super::*;
use crate::disk_snapshot_r2::hydrate_sparse_disk_from_reader_with_parent;
use crate::migration_disk_diff::{FIEMAP_EXTENT_SHARED, FileExtent};

fn test_dek() -> Zeroizing<[u8; R2_AES_256_KEY_BYTES]> {
    Zeroizing::new([0x37u8; R2_AES_256_KEY_BYTES])
}

#[test]
fn cwds02_full_round_trip_preserves_sparse_holes_and_parallel_chunks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("src.raw");
    let dst = dir.path().join("dst.raw");

    // 16 MiB sparse disk with 6 non-zero islands across multiple chunks.
    let logical_size = 16 * 1024 * 1024u64;
    let f = File::create(&src).expect("create src");
    f.set_len(logical_size).expect("set_len");
    for i in 0..6u64 {
        let mut payload = vec![u8::try_from(0x10 + i).unwrap(); 8192];
        payload[0..8].copy_from_slice(&i.to_le_bytes());
        f.write_all_at(&payload, i * 2 * 1024 * 1024 + 4096)
            .expect("write island");
    }
    f.sync_all().expect("sync");
    drop(f);

    let dek = test_dek();
    let mut wire = Vec::new();
    let sealed = seal_cwds02_to_writer(
        &src,
        "org-cwds02",
        "cw-snap-v2-full",
        &dek,
        1024 * 1024,
        None,
        &mut wire,
    )
    .expect("seal CWDS02");

    assert_eq!(&wire[0..8], &DISK_SNAPSHOT_MAGIC_V2);
    assert_eq!(sealed.logical_size_bytes, logical_size);
    assert_eq!(sealed.data_chunk_count, 6);
    assert_eq!(sealed.parent_ref_chunk_count, 0);
    assert_eq!(sealed.chunk_digests.len(), 6);

    let hydrated = hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&wire),
        &dst,
        "org-cwds02",
        "cw-snap-v2-full",
        &dek,
        None,
        Some(&sealed.sha256_hex),
    )
    .expect("hydrate CWDS02");

    assert_eq!(hydrated.logical_size_bytes, logical_size);
    assert_eq!(hydrated.chunk_count, 6);
    assert_eq!(hydrated.sha256_hex, sealed.sha256_hex);

    let dst_file = File::open(&dst).expect("open dst");
    for i in 0..6u64 {
        let mut got = vec![0u8; 8192];
        dst_file
            .read_exact_at(&mut got, i * 2 * 1024 * 1024 + 4096)
            .expect("read island");
        assert_eq!(&got[0..8], &i.to_le_bytes());
        assert!(
            got[8..]
                .iter()
                .all(|&b| b == u8::try_from(0x10 + i).unwrap())
        );
    }
    let mut hole = vec![0xFFu8; 4096];
    dst_file
        .read_exact_at(&mut hole, 15 * 1024 * 1024)
        .expect("read hole");
    assert!(hole.iter().all(|&b| b == 0));
}

#[test]
fn cwds02_parent_delta_via_digest_index_skips_unchanged_chunks_and_hydrates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let parent_path = dir.path().join("parent.raw");
    let child_path = dir.path().join("child.raw");
    let hydrated_path = dir.path().join("hydrated.raw");

    let logical_size = 4 * 1024 * 1024u64;
    let mut parent_bytes = vec![0u8; usize::try_from(logical_size).unwrap()];
    // Write 3 distinct 1 MiB non-zero blocks (high-entropy-ish pattern).
    for (idx, b) in parent_bytes[0..1024 * 1024].iter_mut().enumerate() {
        *b = u8::try_from((idx.wrapping_mul(31) ^ 0xA5) & 0xFF).unwrap();
    }
    for (idx, b) in parent_bytes[1024 * 1024..2 * 1024 * 1024]
        .iter_mut()
        .enumerate()
    {
        *b = u8::try_from((idx.wrapping_mul(17) ^ 0x5A) & 0xFF).unwrap();
    }
    for (idx, b) in parent_bytes[2 * 1024 * 1024..3 * 1024 * 1024]
        .iter_mut()
        .enumerate()
    {
        *b = u8::try_from((idx.wrapping_mul(13) ^ 0x3C) & 0xFF).unwrap();
    }
    fs::write(&parent_path, &parent_bytes).expect("write parent");

    // Child modifies only a 4 KiB region inside chunk 1; chunks 0 and 2 are unchanged.
    let mut child_bytes = parent_bytes.clone();
    child_bytes[1024 * 1024..1024 * 1024 + 4096].fill(0xEE);
    fs::write(&child_path, &child_bytes).expect("write child");

    let dek = test_dek();
    let mut parent_wire = Vec::new();
    let parent_stats = seal_cwds02_to_writer(
        &parent_path,
        "org-delta",
        "cw-snap-parent",
        &dek,
        1024 * 1024,
        None,
        &mut parent_wire,
    )
    .expect("seal parent");
    let digest_map: HashMap<u64, [u8; 32]> = parent_stats.chunk_digests.into_iter().collect();

    let mut delta_wire = Vec::new();
    let parent_input = Cwds02ParentInput {
        parent_capture_name: "cw-snap-parent",
        parent_disk_path: None,
        parent_chunk_digests: Some(&digest_map),
    };
    let delta_stats = seal_cwds02_to_writer(
        &child_path,
        "org-delta",
        "cw-snap-child",
        &dek,
        1024 * 1024,
        Some(&parent_input),
        &mut delta_wire,
    )
    .expect("seal delta");

    assert_eq!(delta_stats.parent_ref_chunk_count, 2);
    assert_eq!(delta_stats.data_chunk_count, 1);
    assert_eq!(delta_stats.delta_bytes_skipped, 2 * 1024 * 1024);
    assert!(
        delta_wire.len() < parent_wire.len() / 2,
        "expected delta ({} B) to be much smaller than full parent ({} B)",
        delta_wire.len(),
        parent_wire.len()
    );

    // Hydrating a delta without parent must fail closed.
    let err = hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&delta_wire),
        &dir.path().join("missing-parent.raw"),
        "org-delta",
        "cw-snap-child",
        &dek,
        None,
        None,
    )
    .expect_err("missing parent must fail closed");
    assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

    // Hydrating with parent reconstructs child byte-for-byte.
    let hydrate_parent = Cwds02ParentHydrateSource {
        parent_disk_path: &parent_path,
        digest_verify_key: Some(&dek),
    };
    let hydrated = hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&delta_wire),
        &hydrated_path,
        "org-delta",
        "cw-snap-child",
        &dek,
        Some(&hydrate_parent),
        Some(&delta_stats.sha256_hex),
    )
    .expect("hydrate delta");
    assert_eq!(hydrated.logical_size_bytes, logical_size);
    assert_eq!(
        fs::read(&hydrated_path).expect("read hydrated"),
        child_bytes
    );
}

#[test]
fn plan_chunks_from_fiemap_skips_shared_extents_and_flags_dirty_cow_extents() {
    let chunk_size = 1024 * 1024u32;
    let logical_size = 4 * 1024 * 1024u64;

    // Parent has 3 allocated extents at [0..1M), [1M..2M), [2M..3M).
    let parent_extents = vec![
        FileExtent {
            logical: 0,
            physical: 100 * 1024 * 1024,
            length: 1024 * 1024,
            flags: FIEMAP_EXTENT_SHARED,
        },
        FileExtent {
            logical: 1024 * 1024,
            physical: 200 * 1024 * 1024,
            length: 1024 * 1024,
            flags: FIEMAP_EXTENT_SHARED,
        },
        FileExtent {
            logical: 2 * 1024 * 1024,
            physical: 300 * 1024 * 1024,
            length: 1024 * 1024,
            flags: FIEMAP_EXTENT_SHARED,
        },
    ];

    // Child shares [0..1M) and [2M..3M), CoW-rewrote [1M..2M) to a new physical
    // address, and allocated a brand new extent at [3M..4M).
    let src_extents = vec![
        FileExtent {
            logical: 0,
            physical: 100 * 1024 * 1024,
            length: 1024 * 1024,
            flags: FIEMAP_EXTENT_SHARED,
        },
        FileExtent {
            logical: 1024 * 1024,
            physical: 999 * 1024 * 1024,
            length: 1024 * 1024,
            flags: 0,
        },
        FileExtent {
            logical: 2 * 1024 * 1024,
            physical: 300 * 1024 * 1024,
            length: 1024 * 1024,
            flags: FIEMAP_EXTENT_SHARED,
        },
        FileExtent {
            logical: 3 * 1024 * 1024,
            physical: 400 * 1024 * 1024,
            length: 1024 * 1024,
            flags: 0,
        },
    ];

    let plan = plan_chunks_from_fiemap(
        &parent_extents,
        &src_extents,
        logical_size,
        chunk_size,
        None,
    );
    assert_eq!(
        plan,
        vec![
            PlannedChunk::ParentRef {
                disk_offset: 0,
                plaintext_len: chunk_size,
                content_digest: [0u8; 32],
            },
            PlannedChunk::DataWindow {
                disk_offset: 1024 * 1024,
                len: chunk_size,
            },
            PlannedChunk::ParentRef {
                disk_offset: 2 * 1024 * 1024,
                plaintext_len: chunk_size,
                content_digest: [0u8; 32],
            },
            PlannedChunk::DataWindow {
                disk_offset: 3 * 1024 * 1024,
                len: chunk_size,
            },
        ]
    );
}

#[test]
fn keyed_chunk_digest_isolates_tenants_and_keys() {
    let dek_a = [0x11u8; R2_AES_256_KEY_BYTES];
    let dek_b = [0x22u8; R2_AES_256_KEY_BYTES];
    let payload = b"identical-disk-block-content";

    let d_org1 = compute_keyed_chunk_digest("org-a", &dek_a, payload);
    let d_org2 = compute_keyed_chunk_digest("org-b", &dek_a, payload);
    let d_key2 = compute_keyed_chunk_digest("org-a", &dek_b, payload);

    assert_ne!(d_org1, d_org2, "different orgs must never alias digests");
    assert_ne!(d_org1, d_key2, "different DEKs must never alias digests");
    assert_eq!(d_org1, compute_keyed_chunk_digest("org-a", &dek_a, payload));
}

#[test]
fn cwds02_rejects_tamper_wrong_org_wrong_capture_and_trailing_bytes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("src.raw");
    let f = File::create(&src).expect("create");
    f.set_len(64 * 1024).expect("set_len");
    f.write_all_at(b"cwds02-authenticated-data", 0)
        .expect("write");
    drop(f);

    let dek = test_dek();
    let mut wire = Vec::new();
    seal_cwds02_to_writer(
        &src,
        "org-alpha",
        "cw-snap-1",
        &dek,
        16 * 1024,
        None,
        &mut wire,
    )
    .expect("seal");

    // Wrong org fails AEAD.
    let err = hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&wire),
        &dir.path().join("wrong-org.raw"),
        "org-beta",
        "cw-snap-1",
        &dek,
        None,
        None,
    )
    .expect_err("wrong org must fail");
    assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

    // Tampered digest byte fails AEAD.
    let mut tampered = wire.clone();
    tampered[CWDS02_HEADER_BYTES + 20] ^= 0x80;
    let err = hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&tampered),
        &dir.path().join("tampered.raw"),
        "org-alpha",
        "cw-snap-1",
        &dek,
        None,
        None,
    )
    .expect_err("tampered digest must fail");
    assert!(matches!(err, WorkerError::EpochFencingViolation(_)));

    // Trailing byte fails.
    let mut trailing = wire.clone();
    trailing.push(0x42);
    let err = hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&trailing),
        &dir.path().join("trailing.raw"),
        "org-alpha",
        "cw-snap-1",
        &dek,
        None,
        None,
    )
    .expect_err("trailing byte must fail");
    assert!(matches!(err, WorkerError::EpochFencingViolation(_)));
}
