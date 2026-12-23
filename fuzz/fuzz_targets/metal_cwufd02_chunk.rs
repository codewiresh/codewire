//! Metal V2 UFFD ChunkManifest JSON, VMM region mappings, and CWUFD02 packed
//! zstd/AEAD chunk payloads come from persisted snapshot storage, peer workers,
//! or external VMM handovers. Decoders and validators never panic, enforce
//! bounded decompression caps, and round-trip valid packed chunks.
#![no_main]

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use codewire_metal_worker::uffd::{
    ChunkDescriptor, ChunkManifest, HOST_PAGE_SIZE, MIN_CHUNK_BYTES, UffdRegionMapping, sha256_hex,
    validate_uffd_regions,
};
use codewire_metal_worker::uffd_packed::{
    R2_CHUNK_MAGIC_V2, decompress_zstd_bounded, decrypt_r2_chunk_v2, encode_r2_chunk_aad_v2,
    pack_nonzero_pages, unpack_nonzero_pages,
};
use codewire_metal_worker::uffd_r2::{R2_AES_256_KEY_BYTES, R2_BASE_NONCE_BYTES};
use libfuzzer_sys::fuzz_target;

const TEST_DEK: [u8; R2_AES_256_KEY_BYTES] = [0x42; R2_AES_256_KEY_BYTES];
const TEST_BASE_NONCE: [u8; R2_BASE_NONCE_BYTES] = [0x24; R2_BASE_NONCE_BYTES];
const TEST_ORG: &str = "org-fuzz";
const TEST_SNAP: &str = "snap-fuzz-01";
const BOUNDED_CHUNK_SIZES: &[u32] = &[MIN_CHUNK_BYTES, 8 * 1024, 16 * 1024, 32 * 1024, 64 * 1024];

fuzz_target!(|input: &[u8]| {
    let Some((&mode, payload)) = input.split_first() else {
        return;
    };

    match mode % 5 {
        0 => {
            if let Ok(manifest) = serde_json::from_slice::<ChunkManifest>(payload) {
                if manifest.validate().is_ok() {
                    let total = manifest
                        .total_chunks()
                        .expect("validated manifest has total_chunks");
                    assert!(manifest.present_chunk_count() <= total as usize);
                    let _ = manifest.zero_chunk_count();
                    let _ = manifest.chunk_for_offset(0);
                    let _ = manifest.chunk_for_offset(manifest.total_memory_bytes - 1);
                    if let Some(first) = manifest.present_chunks.first() {
                        let _ = manifest.chunk_offset_and_len(first.chunk_index);
                    }
                }
            }
        }
        1 => {
            if payload.len() < 8 {
                return;
            }
            let total_memory_bytes = u64::from_le_bytes(payload[..8].try_into().unwrap());
            let mut regions = Vec::new();
            for chunk in payload[8..].chunks_exact(24).take(64) {
                regions.push(UffdRegionMapping {
                    host_addr: u64::from_le_bytes(chunk[0..8].try_into().unwrap()),
                    len: u64::from_le_bytes(chunk[8..16].try_into().unwrap()),
                    snapshot_offset: u64::from_le_bytes(chunk[16..24].try_into().unwrap()),
                });
            }
            let _ = validate_uffd_regions(&regions, total_memory_bytes);
        }
        2 => {
            if payload.len() < 6 {
                return;
            }
            let chunk_size =
                BOUNDED_CHUNK_SIZES[usize::from(payload[0]) % BOUNDED_CHUNK_SIZES.len()];
            let pages_in_chunk = (chunk_size as usize) / HOST_PAGE_SIZE;
            let expected_pages = (usize::from(payload[1]) % pages_in_chunk) + 1;
            let expected_byte_len = expected_pages * HOST_PAGE_SIZE;
            let packed_chunk_id =
                u32::from_le_bytes([payload[2], payload[3], payload[4], payload[5]]);
            let packed = &payload[6..];

            if let Ok(logical) =
                unpack_nonzero_pages(packed_chunk_id, chunk_size, expected_byte_len, packed)
            {
                assert_eq!(logical.len(), expected_byte_len);
                let (repacked, _) = pack_nonzero_pages(packed_chunk_id, chunk_size, &logical)
                    .expect("unpacked logical chunk repacks");
                let reunpacked =
                    unpack_nonzero_pages(packed_chunk_id, chunk_size, expected_byte_len, &repacked)
                        .expect("repacked chunk unpacks");
                assert_eq!(reunpacked, logical);
            }
        }
        3 => {
            let cap = 64 * 1024;
            if let Ok(out) = decompress_zstd_bounded(payload, cap) {
                assert!(out.len() <= cap, "zstd output exceeded strict cap");
            }
        }
        _ => {
            if payload.len() < 5 {
                return;
            }
            let chunk_size =
                BOUNDED_CHUNK_SIZES[usize::from(payload[0]) % BOUNDED_CHUNK_SIZES.len()];
            let chunk_index = u32::from(payload[1]);
            let declared_uncompressed =
                u32::from_le_bytes([payload[2], payload[3], payload[4], 0]) % (128 * 1024);
            let body = &payload[5..];

            let desc = ChunkDescriptor {
                chunk_index,
                byte_len: chunk_size,
                sha256_hex: sha256_hex(&vec![0u8; chunk_size as usize]),
            };

            // 1. Exercise raw header + bounds + AEAD rejection.
            let _ = decrypt_r2_chunk_v2(&TEST_DEK, TEST_ORG, TEST_SNAP, chunk_size, &desc, body);

            // 2. Wrap fuzz bytes in a valid AEAD frame so fuzzing reaches
            // post-AEAD bounded zstd decompression and packed page unpacking.
            let Ok(compressed_len) = u32::try_from(body.len()) else {
                return;
            };
            let Ok(aad) = encode_r2_chunk_aad_v2(
                TEST_ORG,
                TEST_SNAP,
                chunk_index,
                compressed_len,
                &desc.sha256_hex,
            ) else {
                return;
            };
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[..R2_BASE_NONCE_BYTES].copy_from_slice(&TEST_BASE_NONCE);
            nonce_bytes[R2_BASE_NONCE_BYTES..].copy_from_slice(&chunk_index.to_be_bytes());
            let cipher = Aes256Gcm::new_from_slice(&TEST_DEK).expect("valid test DEK");
            let Ok(ciphertext) = cipher.encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: body,
                    aad: &aad,
                },
            ) else {
                return;
            };
            let mut sealed = Vec::with_capacity(28 + ciphertext.len());
            sealed.extend_from_slice(&R2_CHUNK_MAGIC_V2);
            sealed.extend_from_slice(&TEST_BASE_NONCE);
            sealed.extend_from_slice(&chunk_index.to_be_bytes());
            sealed.extend_from_slice(&compressed_len.to_be_bytes());
            sealed.extend_from_slice(&declared_uncompressed.to_be_bytes());
            sealed.extend_from_slice(&ciphertext);
            let _ = decrypt_r2_chunk_v2(&TEST_DEK, TEST_ORG, TEST_SNAP, chunk_size, &desc, &sealed);
        }
    }
});
