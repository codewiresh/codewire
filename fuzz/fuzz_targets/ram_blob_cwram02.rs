//! Streaming encrypted RAM blob (`CWRAM01\0` / `CWRAM02\0`) headers, chunked
//! AEAD+zstd frames, and upload grant metadata come from object storage or
//! external handoff inputs. Parsing and decryption never panic, accepted
//! headers round-trip cleanly, and bounded zstd decompression caps hold.
#![no_main]

use std::io::Cursor;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use codewire_local_vmm::pod_runtime::ram_blob::{
    AES_256_KEY_BYTES, BASE_NONCE_BYTES, MIN_CHUNK_BYTES, RamBlobAadBinding, RamBlobFormatVersion,
    RamBlobHeader, RamBlobUploadGrant, decrypt_ram_stream, validate_presigned_url,
};
use libfuzzer_sys::fuzz_target;
use uuid::Uuid;

const TEST_DEK: [u8; AES_256_KEY_BYTES] = [0x5A; AES_256_KEY_BYTES];
const TEST_BASE_NONCE: [u8; BASE_NONCE_BYTES] = [0xA5; BASE_NONCE_BYTES];
const BOUNDED_CHUNK_SIZES: &[u32] = &[MIN_CHUNK_BYTES, 8 * 1024, 16 * 1024, 32 * 1024, 64 * 1024];

fn test_aad() -> RamBlobAadBinding {
    RamBlobAadBinding::new("org-fuzz", "env-fuzz", Uuid::nil(), 1).expect("valid test AAD")
}

fuzz_target!(|input: &[u8]| {
    let Some((&mode, payload)) = input.split_first() else {
        return;
    };

    match mode % 4 {
        0 => {
            let mut reader = Cursor::new(payload);
            if let Ok(header) = RamBlobHeader::read_from(&mut reader) {
                let mut encoded = Vec::new();
                header
                    .write_to(&mut encoded)
                    .expect("parsed RamBlobHeader writes");
                let mut re_reader = Cursor::new(&encoded);
                let reparsed =
                    RamBlobHeader::read_from(&mut re_reader).expect("written header parses");
                assert_eq!(reparsed, header);
            }
        }
        1 => {
            let aad = test_aad();
            let mut reader = Cursor::new(payload);
            let mut out = Vec::new();
            let _ = decrypt_ram_stream(&mut reader, &mut out, &TEST_DEK, &aad);
        }
        2 => {
            // Construct a valid-AEAD CWRAM02 stream around fuzz bytes so the
            // fuzzer penetrates past AES-GCM into V2 codec dispatch, bounded
            // zstd decompression, truncation, and trailing-byte checks.
            if payload.len() < 3 {
                return;
            }
            let chunk_size =
                BOUNDED_CHUNK_SIZES[usize::from(payload[0]) % BOUNDED_CHUNK_SIZES.len()];
            let is_final = (payload[1] & 1) != 0;
            let add_trailing = (payload[1] & 2) != 0;
            let chunk_body = &payload[2..];
            if chunk_body.len() > chunk_size as usize + 1 {
                return;
            }

            let aad = test_aad();
            let header = RamBlobHeader {
                format_version: RamBlobFormatVersion::V2,
                chunk_size,
                base_nonce: TEST_BASE_NONCE,
                wrapped_dek: "vault:v1:fuzz-wrapped-dek".to_owned(),
            };
            let mut stream = Vec::new();
            header.write_to(&mut stream).expect("write test header");

            let cipher = Aes256Gcm::new_from_slice(&TEST_DEK).expect("valid test DEK");
            let mut nonce_bytes = [0u8; 12];
            nonce_bytes[..BASE_NONCE_BYTES].copy_from_slice(&TEST_BASE_NONCE);
            let chunk_aad = aad.encode_chunk_aad_for_version(RamBlobFormatVersion::V2, 0, is_final);
            let Ok(ct) = cipher.encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: chunk_body,
                    aad: &chunk_aad,
                },
            ) else {
                return;
            };
            let Ok(ct_len) = u32::try_from(ct.len()) else {
                return;
            };
            stream.push(u8::from(is_final));
            stream.extend_from_slice(&ct_len.to_le_bytes());
            stream.extend_from_slice(&ct);
            if add_trailing {
                stream.push(0xFF);
            }

            let mut reader = Cursor::new(&stream);
            let mut out = Vec::new();
            let result = decrypt_ram_stream(&mut reader, &mut out, &TEST_DEK, &aad);
            if result.is_ok() {
                assert!(is_final, "non-final stream must fail as truncated");
                assert!(!add_trailing, "trailing bytes must fail");
                assert!(out.len() <= chunk_size as usize);
            }
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(payload) {
                let _ = RamBlobUploadGrant::from_json_str(text);
                if let Ok(url) = url::Url::parse(text) {
                    let _ = validate_presigned_url(&url);
                }
            }
        }
    }
});
