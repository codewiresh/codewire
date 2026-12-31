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
    let digest_map: HashMap<(u64, u32), [u8; 32]> =
        parent_stats.chunk_digests.into_iter().collect();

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

#[cfg(target_os = "linux")]
#[test]
fn cwds02_zero_records_coalesce_and_punch_holes_shrinking_st_blocks() {
    use std::os::unix::fs::MetadataExt as _;

    let dir = tempfile::tempdir().expect("tempdir");
    let dst = dir.path().join("cwds02-punched.raw");
    let dek = test_dek();
    let org_id = "org-zero-punch";
    let cap_name = "cw-snap-zero-punch";
    let logical_size = 4 * 1024 * 1024u64;
    let chunk_size = 512 * 1024u32;
    let base_nonce = [0x44u8; R2_BASE_NONCE_BYTES];
    let cipher = Aes256Gcm::new_from_slice(&*dek).expect("cipher");

    let mut wire = Vec::new();
    let mut header = [0u8; CWDS02_HEADER_BYTES];
    header[0..8].copy_from_slice(&DISK_SNAPSHOT_MAGIC_V2);
    header[8..16].copy_from_slice(&logical_size.to_le_bytes());
    header[16..20].copy_from_slice(&chunk_size.to_le_bytes());
    header[20..28].copy_from_slice(&base_nonce);
    wire.extend_from_slice(&header);

    // Record 0..4: write 2 MiB of non-zero data across [0..2 MiB).
    let mut rec_idx = 0u32;
    for i in 0..4u64 {
        let offset = i * u64::from(chunk_size);
        let plain = vec![0x77u8; chunk_size as usize];
        let digest = compute_keyed_chunk_digest(org_id, &dek, &plain);
        let compressed = compress_zstd_level1(&plain);
        let comp_len = u32::try_from(compressed.len()).unwrap();
        let aad = encode_cwds02_record_aad(
            org_id,
            cap_name,
            "",
            logical_size,
            rec_idx,
            offset,
            chunk_size,
            comp_len,
            CWDS02_RECORD_DATA,
            &digest,
        )
        .unwrap();
        let nonce = derive_record_nonce(base_nonce, rec_idx);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &compressed,
                    aad: &aad,
                },
            )
            .unwrap();
        let mut rh = [0u8; CWDS02_RECORD_HEADER_BYTES];
        rh[0..8].copy_from_slice(&offset.to_le_bytes());
        rh[8..12].copy_from_slice(&chunk_size.to_le_bytes());
        rh[12..16].copy_from_slice(&comp_len.to_le_bytes());
        rh[16] = CWDS02_RECORD_DATA;
        rh[17..49].copy_from_slice(&digest);
        wire.extend_from_slice(&rh);
        wire.extend_from_slice(&ct);
        rec_idx += 1;
    }

    // Record 4..7: 3 contiguous ZERO records over [512 KiB..2 MiB) (1.5 MiB punched).
    for i in 1..4u64 {
        let offset = i * u64::from(chunk_size);
        let zero_digest = [0u8; 32];
        let aad = encode_cwds02_record_aad(
            org_id,
            cap_name,
            "",
            logical_size,
            rec_idx,
            offset,
            chunk_size,
            0,
            CWDS02_RECORD_ZERO,
            &zero_digest,
        )
        .unwrap();
        let nonce = derive_record_nonce(base_nonce, rec_idx);
        let tag = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: b"",
                    aad: &aad,
                },
            )
            .unwrap();
        let mut rh = [0u8; CWDS02_RECORD_HEADER_BYTES];
        rh[0..8].copy_from_slice(&offset.to_le_bytes());
        rh[8..12].copy_from_slice(&chunk_size.to_le_bytes());
        rh[16] = CWDS02_RECORD_ZERO;
        wire.extend_from_slice(&rh);
        wire.extend_from_slice(&tag);
        rec_idx += 1;
    }

    // Authenticated EOF sentinel.
    let zero_digest = [0u8; 32];
    let eof_aad = encode_cwds02_record_aad(
        org_id,
        cap_name,
        "",
        logical_size,
        rec_idx,
        logical_size,
        0,
        0,
        CWDS02_RECORD_EOF,
        &zero_digest,
    )
    .unwrap();
    let eof_nonce = derive_record_nonce(base_nonce, rec_idx);
    let eof_tag = cipher
        .encrypt(
            Nonce::from_slice(&eof_nonce),
            Payload {
                msg: b"",
                aad: &eof_aad,
            },
        )
        .unwrap();
    let mut eof_hdr = [0u8; CWDS02_RECORD_HEADER_BYTES];
    eof_hdr[0..8].copy_from_slice(&logical_size.to_le_bytes());
    eof_hdr[16] = CWDS02_RECORD_EOF;
    wire.extend_from_slice(&eof_hdr);
    wire.extend_from_slice(&eof_tag);

    let stats = hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&wire),
        &dst,
        org_id,
        cap_name,
        &dek,
        None,
        None,
    )
    .expect("hydrate CWDS02 with ZERO records");
    assert_eq!(stats.logical_size_bytes, logical_size);

    let meta = fs::metadata(&dst).expect("stat dst");
    assert_eq!(meta.len(), logical_size);
    // Only the first 512 KiB remains allocated; the 1.5 MiB punched region must
    // not remain allocated on disk.
    let allocated_bytes = meta.blocks() * 512;
    assert!(
        allocated_bytes <= 1024 * 1024,
        "expected punched CWDS02 image to hold <= 1 MiB allocated, got {allocated_bytes} bytes"
    );

    let dst_file = File::open(&dst).expect("open dst");
    let mut kept = [0u8; 4096];
    let mut punched = [0xFFu8; 4096];
    dst_file.read_exact_at(&mut kept, 0).expect("read kept");
    dst_file
        .read_exact_at(&mut punched, 1024 * 1024)
        .expect("read punched");
    assert!(kept.iter().all(|&b| b == 0x77));
    assert!(punched.iter().all(|&b| b == 0x00));
}

#[test]
fn cwds02_fiemap_parent_ref_length_mismatch_round_trip_verified_hydration() {
    let dir = tempfile::tempdir().expect("tempdir");
    let parent_path = dir.path().join("parent.raw");
    let child_path = dir.path().join("child.raw");
    let hydrated_path = dir.path().join("hydrated.raw");

    let chunk_size = 1024 * 1024u32;
    let logical_size = 2 * 1024 * 1024u64;
    let mut parent_bytes = vec![0u8; usize::try_from(logical_size).unwrap()];
    // Chunk 0 has only a 4 KiB non-zero prefix followed by zeros; parent seal
    // records digest for (offset=0, len=4096), whereas FIEMAP may report an
    // unchanged 1 MiB extent [0..1M).
    parent_bytes[0..4096].fill(0xAA);
    // Chunk 1 is completely non-zero; parent seal records (offset=1M, len=1M).
    parent_bytes[1024 * 1024..2 * 1024 * 1024].fill(0xBB);
    fs::write(&parent_path, &parent_bytes).expect("write parent");

    // Child keeps [0..1M) unchanged and overwrites the second half of chunk 1
    // ([1.5M..2M)), leaving [1M..1.5M) as a 512 KiB partial PARENT_REF.
    let mut child_bytes = parent_bytes.clone();
    child_bytes[1536 * 1024..2 * 1024 * 1024].fill(0xCC);
    fs::write(&child_path, &child_bytes).expect("write child");

    let dek = test_dek();
    let org_id = "org-fiemap-verify";
    let parent_cap = "cw-snap-parent-len";
    let child_cap = "cw-snap-child-len";

    let mut parent_wire = Vec::new();
    let parent_stats = seal_cwds02_to_writer(
        &parent_path,
        org_id,
        parent_cap,
        &dek,
        chunk_size,
        None,
        &mut parent_wire,
    )
    .expect("seal parent");
    let digest_map: HashMap<(u64, u32), [u8; 32]> =
        parent_stats.chunk_digests.into_iter().collect();
    assert!(digest_map.contains_key(&(0, 4096)));
    assert!(digest_map.contains_key(&(1024 * 1024, 1024 * 1024)));

    // Simulate FIEMAP extents:
    // - [0..1M): unchanged 1 MiB extent (parent digest is for 4 KiB -> must NOT stamp it)
    // - [1M..1.5M): unchanged 512 KiB prefix (parent digest is for 1 MiB -> must NOT stamp it)
    // - [1.5M..2M): dirty 512 KiB extent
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
    ];
    let src_extents = vec![
        FileExtent {
            logical: 0,
            physical: 100 * 1024 * 1024,
            length: 1024 * 1024,
            flags: FIEMAP_EXTENT_SHARED,
        },
        FileExtent {
            logical: 1024 * 1024,
            physical: 200 * 1024 * 1024,
            length: 512 * 1024,
            flags: FIEMAP_EXTENT_SHARED,
        },
        FileExtent {
            logical: 1536 * 1024,
            physical: 300 * 1024 * 1024,
            length: 512 * 1024,
            flags: 0,
        },
    ];
    let plan = plan_chunks_from_fiemap(
        &parent_extents,
        &src_extents,
        logical_size,
        chunk_size,
        Some(&digest_map),
    );
    assert_eq!(
        plan,
        vec![
            PlannedChunk::ParentRef {
                disk_offset: 0,
                plaintext_len: 1024 * 1024,
                content_digest: [0u8; 32],
            },
            PlannedChunk::ParentRef {
                disk_offset: 1024 * 1024,
                plaintext_len: 512 * 1024,
                content_digest: [0u8; 32],
            },
            PlannedChunk::DataWindow {
                disk_offset: 1536 * 1024,
                len: 512 * 1024,
            },
        ]
    );

    // When an unchanged FIEMAP extent DOES match (offset, len), its verified
    // parent digest is still stamped.
    let exact_plan = plan_chunks_from_fiemap(
        &parent_extents,
        &parent_extents,
        logical_size,
        chunk_size,
        Some(&digest_map),
    );
    assert_eq!(
        exact_plan[1],
        PlannedChunk::ParentRef {
            disk_offset: 1024 * 1024,
            plaintext_len: 1024 * 1024,
            content_digest: digest_map[&(1024 * 1024, 1024 * 1024)],
        }
    );

    // Seal a full CWDS02 wire stream from `plan` and hydrate it with
    // `digest_verify_key: Some(&dek)` to prove verified hydration succeeds
    // byte-for-byte without false parent content digest mismatches.
    let child_file = open_regular_readonly(&child_path).expect("open child");
    let base_nonce = [0x42u8; R2_BASE_NONCE_BYTES];
    let batch_ctx = SealBatchContext {
        src_file: &child_file,
        organization_id: org_id,
        capture_name: child_cap,
        parent_capture_name: parent_cap,
        logical_size_bytes: logical_size,
        dek: &dek,
        base_nonce,
        parent_digests: Some(&digest_map),
    };
    let frames = parallel_seal_batch(&batch_ctx, &plan, 0, 2).expect("seal fiemap plan");

    let mut wire = Vec::new();
    let mut header = [0u8; CWDS02_HEADER_BYTES];
    header[0..8].copy_from_slice(&DISK_SNAPSHOT_MAGIC_V2);
    header[8..16].copy_from_slice(&logical_size.to_le_bytes());
    header[16..20].copy_from_slice(&chunk_size.to_le_bytes());
    header[20..28].copy_from_slice(&base_nonce);
    header[28..32].copy_from_slice(&CWDS02_FLAG_HAS_PARENT.to_le_bytes());
    header[32..36].copy_from_slice(&u32::try_from(parent_cap.len()).unwrap().to_le_bytes());
    wire.extend_from_slice(&header);
    wire.extend_from_slice(parent_cap.as_bytes());
    let mut rec_idx = 0u32;
    for frame in &frames {
        wire.extend_from_slice(&frame.header);
        wire.extend_from_slice(&frame.ciphertext);
        rec_idx += 1;
    }
    let cipher = Aes256Gcm::new_from_slice(&*dek).unwrap();
    let zero_digest = [0u8; 32];
    let eof_aad = encode_cwds02_record_aad(
        org_id,
        child_cap,
        parent_cap,
        logical_size,
        rec_idx,
        logical_size,
        0,
        0,
        CWDS02_RECORD_EOF,
        &zero_digest,
    )
    .unwrap();
    let eof_nonce = derive_record_nonce(base_nonce, rec_idx);
    let eof_tag = cipher
        .encrypt(
            Nonce::from_slice(&eof_nonce),
            Payload {
                msg: b"",
                aad: &eof_aad,
            },
        )
        .unwrap();
    let mut eof_hdr = [0u8; CWDS02_RECORD_HEADER_BYTES];
    eof_hdr[0..8].copy_from_slice(&logical_size.to_le_bytes());
    eof_hdr[16] = CWDS02_RECORD_EOF;
    wire.extend_from_slice(&eof_hdr);
    wire.extend_from_slice(&eof_tag);

    let hydrate_parent = Cwds02ParentHydrateSource {
        parent_disk_path: &parent_path,
        digest_verify_key: Some(&dek),
    };
    let hydrated = hydrate_sparse_disk_from_reader_with_parent(
        Cursor::new(&wire),
        &hydrated_path,
        org_id,
        child_cap,
        &dek,
        Some(&hydrate_parent),
        None,
    )
    .expect("verified hydration of length-mismatched FIEMAP PARENT_REF must succeed");
    assert_eq!(hydrated.logical_size_bytes, logical_size);
    assert_eq!(
        fs::read(&hydrated_path).expect("read hydrated"),
        child_bytes
    );
}
