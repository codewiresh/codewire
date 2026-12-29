use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::Response;
use axum::routing::get;

use super::*;
use crate::uffd::{
    CachedChunkSource, ChunkManifest, ChunkSource, FaultResolution, InMemoryPageResolver,
    PageResolver, UffdPager,
};
use crate::uffd_packed::{R2ChunkFormat, encrypt_r2_chunk_v2};
use crate::uffd_r2::{
    HttpR2ObjectStore, InMemoryR2ObjectStore, R2AeadChunkSource, R2ObjectStore, encrypt_r2_chunk,
    generate_r2_base_nonce, generate_r2_dek, r2_chunk_object_key,
};

fn build_mixed_chunk(chunk_len: usize, populated_subframes: &[usize], sf_size: usize) -> Vec<u8> {
    let mut buf = vec![0u8; chunk_len];
    for &sf in populated_subframes {
        let base = sf * sf_size;
        if base >= chunk_len {
            continue;
        }
        let end = (base + sf_size).min(chunk_len);
        // Populate first and last 4 KiB page of the sub-frame with distinct
        // high-entropy deterministic bytes; leave middle pages zero to exercise
        // intra-subframe zero-page stripping too.
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15u64.wrapping_mul((sf as u64) + 1);
        for b in &mut buf[base..base + HOST_PAGE_SIZE] {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *b = ((state >> 33) as u8).max(1);
        }
        let last_page_start = end - HOST_PAGE_SIZE;
        for b in &mut buf[last_page_start..end] {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            *b = ((state >> 33) as u8).max(1);
        }
    }
    buf
}

#[test]
fn cwufd03_roundtrip_across_64k_128k_256k_subframes() {
    let chunk_size: u32 = 1024 * 1024; // 1 MiB
    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();

    for sf_size in [
        MIN_SUBFRAME_BYTES,
        DEFAULT_SUBFRAME_BYTES,
        MAX_SUBFRAME_BYTES,
    ] {
        let sf_usize = sf_size as usize;
        let logical = build_mixed_chunk(chunk_size as usize, &[0, 2, 3], sf_usize);
        let desc = ChunkDescriptor {
            chunk_index: 4,
            byte_len: chunk_size,
            sha256_hex: sha256_hex(&logical),
        };

        let sealed = encrypt_r2_chunk_v3_with_subframe_size(
            &dek,
            nonce,
            "org-alpha",
            "snap-v3",
            chunk_size,
            sf_size,
            &desc,
            &logical,
        )
        .expect("encrypt CWUFD03");
        assert_eq!(&sealed[..8], &R2_CHUNK_MAGIC_V3);

        // Whole-chunk decrypt must reproduce exact logical bytes.
        let decrypted =
            decrypt_r2_chunk_v3(&dek, "org-alpha", "snap-v3", chunk_size, &desc, &sealed)
                .expect("decrypt whole CWUFD03");
        assert_eq!(decrypted, logical);

        // Mini-index parsed from only the first 4 KiB prefix must yield exact
        // byte ranges for every sub-frame.
        let prefix_len = sealed.len().min(CWUFD03_INDEX_PREFIX_FETCH_BYTES as usize);
        let mini =
            decrypt_mini_index_v3(&dek, "org-alpha", "snap-v3", &desc, &sealed[..prefix_len])
                .expect("decrypt mini-index from 4 KiB prefix");
        assert_eq!(
            mini.entries.len(),
            (chunk_size / sf_size) as usize,
            "subframe count mismatch for sf_size={sf_size}"
        );

        for (idx, entry) in mini.entries.iter().enumerate() {
            let sf_idx = u16::try_from(idx).expect("u16");
            let (sf_off, sf_len) = mini.subframe_logical_range(sf_idx).expect("logical range");
            let expected_slice = &logical[sf_off..sf_off + sf_len];
            if entry.is_zero() {
                assert!(entry.http_byte_range().is_none());
                assert!(expected_slice.iter().all(|&b| b == 0));
                let sf_plain = decrypt_subframe_v3(
                    &dek,
                    "org-alpha",
                    "snap-v3",
                    chunk_size,
                    &desc,
                    &mini,
                    sf_idx,
                    &[],
                )
                .expect("decrypt zero subframe");
                assert_eq!(sf_plain, expected_slice);
            } else {
                let (start, end_incl) = entry.http_byte_range().expect("non-zero range");
                let start_u = usize::try_from(start).expect("usize");
                let end_excl = usize::try_from(end_incl).expect("usize") + 1;
                let sf_plain = decrypt_subframe_v3(
                    &dek,
                    "org-alpha",
                    "snap-v3",
                    chunk_size,
                    &desc,
                    &mini,
                    sf_idx,
                    &sealed[start_u..end_excl],
                )
                .expect("decrypt non-zero subframe");
                assert_eq!(sf_plain, expected_slice);
            }
        }
    }
}

#[test]
fn cwufd03_rejects_tampering_cross_tenant_and_subframe_swapping() {
    let chunk_size: u32 = 512 * 1024;
    let sf_size: u32 = 128 * 1024;
    let logical = build_mixed_chunk(chunk_size as usize, &[0, 2, 3], sf_size as usize);
    let desc = ChunkDescriptor {
        chunk_index: 2,
        byte_len: chunk_size,
        sha256_hex: sha256_hex(&logical),
    };
    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();

    let sealed = encrypt_r2_chunk_v3_with_subframe_size(
        &dek,
        nonce,
        "org-alpha",
        "snap-sec",
        chunk_size,
        sf_size,
        &desc,
        &logical,
    )
    .expect("encrypt CWUFD03");

    let mini = decrypt_mini_index_v3(&dek, "org-alpha", "snap-sec", &desc, &sealed)
        .expect("decrypt mini-index");

    // 1. Cross-tenant mini-index AAD substitution fails.
    assert!(matches!(
        decrypt_mini_index_v3(&dek, "org-beta", "snap-sec", &desc, &sealed),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // 2. Cross-snapshot mini-index AAD substitution fails.
    assert!(matches!(
        decrypt_mini_index_v3(&dek, "org-alpha", "snap-other", &desc, &sealed),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // 3. Tampered mini-index ciphertext bitflip fails AEAD.
    let mut bad_idx = sealed.clone();
    bad_idx[R2_CHUNK_V3_HEADER_BYTES] ^= 0x80;
    assert!(matches!(
        decrypt_mini_index_v3(&dek, "org-alpha", "snap-sec", &desc, &bad_idx),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // 4. Tampered header flags fails before decryption.
    let mut bad_flags = sealed.clone();
    bad_flags[31] = 1;
    assert!(matches!(
        decrypt_mini_index_v3(&dek, "org-alpha", "snap-sec", &desc, &bad_flags),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // 5. Sub-frame ciphertext bitflip fails AEAD.
    let (s0, e0) = mini.entries[0].http_byte_range().expect("sf0 range");
    let mut sf0_bytes = sealed[s0 as usize..=e0 as usize].to_vec();
    let last = sf0_bytes.len() - 1;
    sf0_bytes[last] ^= 0x01;
    assert!(matches!(
        decrypt_subframe_v3(
            &dek,
            "org-alpha",
            "snap-sec",
            chunk_size,
            &desc,
            &mini,
            0,
            &sf0_bytes,
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // 6. Cross-tenant sub-frame AAD substitution fails.
    let orig_sf0 = &sealed[s0 as usize..=e0 as usize];
    assert!(matches!(
        decrypt_subframe_v3(
            &dek, "org-beta", "snap-sec", chunk_size, &desc, &mini, 0, orig_sf0,
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // 7. Intra-chunk sub-frame swapping (supplying sf0 ciphertext as sf2) fails.
    assert!(matches!(
        decrypt_subframe_v3(
            &dek,
            "org-alpha",
            "snap-sec",
            chunk_size,
            &desc,
            &mini,
            2,
            orig_sf0,
        ),
        Err(WorkerError::EpochFencingViolation(_))
    ));

    // 8. Whole-chunk trailing garbage fails length verification.
    let mut trailing = sealed.clone();
    trailing.push(0xFF);
    assert!(matches!(
        decrypt_r2_chunk_v3(&dek, "org-alpha", "snap-sec", chunk_size, &desc, &trailing),
        Err(WorkerError::EpochFencingViolation(_))
    ));
}

#[tokio::test]
async fn demand_fault_uses_bounded_range_get_while_prefetch_fetches_whole_chunk() {
    let chunk_size: u32 = 16 * 1024 * 1024; // Full 16 MiB R2 object
    let sf_size = DEFAULT_SUBFRAME_BYTES as usize; // 128 KiB -> 128 sub-frames
    // Populate sub-frames 0, 17, 64, 127; leave sub-frame 5 all-zero.
    let logical = build_mixed_chunk(chunk_size as usize, &[0, 17, 64, 127], sf_size);
    let desc = ChunkDescriptor {
        chunk_index: 0,
        byte_len: chunk_size,
        sha256_hex: sha256_hex(&logical),
    };
    let manifest = ChunkManifest {
        snapshot_id: "snap-16m-v3".into(),
        organization_id: "org-alpha".into(),
        total_memory_bytes: u64::from(chunk_size),
        chunk_size_bytes: chunk_size,
        present_chunks: vec![desc.clone()],
        hot_chunks: Vec::new(),
    };
    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();
    let sealed = encrypt_r2_chunk_v3(
        &dek,
        nonce,
        "org-alpha",
        "snap-16m-v3",
        chunk_size,
        &desc,
        &logical,
    )
    .expect("encrypt 16 MiB CWUFD03");
    let full_sealed_len = sealed.len() as u64;

    let store = Arc::new(InMemoryR2ObjectStore::new());
    let key = r2_chunk_object_key("ram", "org-alpha", "snap-16m-v3", 0).expect("key");
    store.put_object(&key, sealed).await.expect("put");

    let r2_source = Arc::new(
        R2AeadChunkSource::new(
            Arc::clone(&store) as Arc<dyn R2ObjectStore>,
            manifest.clone(),
            dek,
            "ram",
        )
        .expect("R2AeadChunkSource"),
    );
    let cached = Arc::new(CachedChunkSource::new(
        Arc::clone(&r2_source) as Arc<dyn ChunkSource>,
        32 * 1024 * 1024,
    ));
    let resolver = Arc::new(InMemoryPageResolver::new(chunk_size as usize));
    let pager = UffdPager::new(
        manifest,
        cached,
        Arc::clone(&resolver) as Arc<dyn PageResolver>,
    )
    .expect("UffdPager");

    // Demand fault #1: sub-frame 64 (middle of 16 MiB chunk).
    let fault1_offset = (64 * sf_size + HOST_PAGE_SIZE) as u64;
    let res1 = pager
        .handle_demand_fault(fault1_offset)
        .await
        .expect("fault sf 64");
    assert_eq!(
        res1,
        FaultResolution::CopiedChunk {
            chunk_index: 0,
            byte_len: sf_size,
        }
    );
    assert_eq!(store.get_count(), 0, "demand fault must not do full GET");
    assert!(
        store.range_get_count() <= 2,
        "first demand fault does at most 1 prefix Range GET + 1 subframe Range GET"
    );
    assert!(
        store.range_bytes_fetched() < full_sealed_len,
        "demand fault must transfer strictly less than whole object"
    );
    assert_eq!(
        resolver.read_slice(64 * sf_size, sf_size).expect("slice"),
        logical[64 * sf_size..65 * sf_size]
    );

    // Demand fault #2: repeat hit inside already-resolved sub-frame 64 -> AlreadyResolved, 0 fetches.
    let range_gets_before_repeat = store.range_get_count();
    let res_dup = pager
        .handle_demand_fault((64 * sf_size + 2 * HOST_PAGE_SIZE) as u64)
        .await
        .expect("repeat sf 64");
    assert_eq!(res_dup, FaultResolution::AlreadyResolved { chunk_index: 0 });
    assert_eq!(store.range_get_count(), range_gets_before_repeat);

    // Demand fault #3: all-zero sub-frame 5 -> ZeroPage with 0 network Range GETs (mini-index cached).
    let res_zero = pager
        .handle_demand_fault((5 * sf_size) as u64)
        .await
        .expect("fault zero sf 5");
    assert_eq!(
        res_zero,
        FaultResolution::ZeroPage {
            chunk_index: 0,
            byte_len: sf_size,
        }
    );
    assert_eq!(store.range_get_count(), range_gets_before_repeat);

    // Demand fault #4: sub-frame 127 (last sub-frame) -> exactly 1 Range GET (mini-index cached).
    let res_last = pager
        .handle_demand_fault((127 * sf_size) as u64)
        .await
        .expect("fault sf 127");
    assert_eq!(
        res_last,
        FaultResolution::CopiedChunk {
            chunk_index: 0,
            byte_len: sf_size,
        }
    );
    assert_eq!(store.range_get_count(), range_gets_before_repeat + 1);
    assert_eq!(store.get_count(), 0);
    assert_eq!(
        resolver.read_slice(127 * sf_size, sf_size).expect("slice"),
        logical[127 * sf_size..128 * sf_size]
    );

    // Background prefetch fetches the whole 16 MiB object once and fills ONLY
    // the remaining unresolved sub-frame runs.
    let stats = pager
        .run_background_prefetch()
        .await
        .expect("background prefetch");
    assert!(stats.background_complete);
    assert_eq!(
        store.get_count(),
        1,
        "prefetch must fetch whole object once"
    );
    assert_eq!(
        resolver
            .read_slice(0, chunk_size as usize)
            .expect("full guest RAM"),
        logical
    );
}

#[tokio::test]
async fn cwufd02_and_cwufd01_backward_compatibility_on_demand_fault_and_prefetch() {
    let chunk_size: u32 = 256 * 1024;
    let chunk0 = build_mixed_chunk(chunk_size as usize, &[0, 1], 128 * 1024);
    let chunk1 = build_mixed_chunk(chunk_size as usize, &[1], 128 * 1024);
    let desc0 = ChunkDescriptor {
        chunk_index: 0,
        byte_len: chunk_size,
        sha256_hex: sha256_hex(&chunk0),
    };
    let desc1 = ChunkDescriptor {
        chunk_index: 1,
        byte_len: chunk_size,
        sha256_hex: sha256_hex(&chunk1),
    };
    let manifest = ChunkManifest {
        snapshot_id: "snap-compat".into(),
        organization_id: "org-alpha".into(),
        total_memory_bytes: u64::from(chunk_size) * 2,
        chunk_size_bytes: chunk_size,
        present_chunks: vec![desc0.clone(), desc1.clone()],
        hot_chunks: Vec::new(),
    };
    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();

    let v2_sealed = encrypt_r2_chunk_v2(
        &dek,
        nonce,
        "org-alpha",
        "snap-compat",
        chunk_size,
        &desc0,
        &chunk0,
    )
    .expect("encrypt CWUFD02");
    let v1_sealed = encrypt_r2_chunk(&dek, nonce, "org-alpha", "snap-compat", &desc1, &chunk1)
        .expect("encrypt CWUFD01");

    let store = Arc::new(InMemoryR2ObjectStore::new());
    let key0 = r2_chunk_object_key("ram", "org-alpha", "snap-compat", 0).expect("key0");
    let key1 = r2_chunk_object_key("ram", "org-alpha", "snap-compat", 1).expect("key1");
    store.put_object(&key0, v2_sealed).await.expect("put0");
    store.put_object(&key1, v1_sealed).await.expect("put1");

    let r2_source = Arc::new(
        R2AeadChunkSource::new(
            Arc::clone(&store) as Arc<dyn R2ObjectStore>,
            manifest.clone(),
            dek,
            "ram",
        )
        .expect("R2AeadChunkSource"),
    );
    let cached = Arc::new(CachedChunkSource::new(
        Arc::clone(&r2_source) as Arc<dyn ChunkSource>,
        4 * 1024 * 1024,
    ));
    let resolver = Arc::new(InMemoryPageResolver::new((chunk_size * 2) as usize));
    let pager = UffdPager::new(
        manifest,
        cached,
        Arc::clone(&resolver) as Arc<dyn PageResolver>,
    )
    .expect("UffdPager");

    // Demand fault on CWUFD02 chunk falls back cleanly to full chunk decrypt.
    let r0 = pager.handle_demand_fault(0).await.expect("fault CWUFD02");
    assert_eq!(
        r0,
        FaultResolution::CopiedChunk {
            chunk_index: 0,
            byte_len: chunk_size as usize,
        }
    );
    assert_eq!(
        resolver.read_slice(0, chunk_size as usize).expect("chunk0"),
        chunk0
    );

    // Demand fault on CWUFD01 chunk also falls back cleanly.
    let r1 = pager
        .handle_demand_fault(u64::from(chunk_size))
        .await
        .expect("fault CWUFD01");
    assert_eq!(
        r1,
        FaultResolution::CopiedChunk {
            chunk_index: 1,
            byte_len: chunk_size as usize,
        }
    );
    assert_eq!(
        resolver
            .read_slice(chunk_size as usize, chunk_size as usize)
            .expect("chunk1"),
        chunk1
    );
    assert_eq!(r2_source.subframe_range_fetches(), 0);
    assert_eq!(r2_source.decrypted_chunks(), 2);
}

#[derive(Clone, Default)]
struct MockRangeGateway {
    objects: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    range_headers: Arc<Mutex<Vec<String>>>,
    full_gets: Arc<Mutex<usize>>,
}

async fn mock_r2_get(
    State(state): State<MockRangeGateway>,
    AxumPath(key): AxumPath<String>,
    headers: HeaderMap,
) -> Response {
    let data = {
        let guard = state.objects.lock().expect("lock");
        guard.get(&key).cloned()
    };
    let Some(bytes) = data else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::empty())
            .expect("404 response");
    };

    if let Some(range_val) = headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
        state
            .range_headers
            .lock()
            .expect("lock")
            .push(range_val.to_owned());
        if let Some(spec) = range_val.strip_prefix("bytes=")
            && let Some((s, e)) = spec.split_once('-')
            && let (Ok(start), Ok(end_incl)) = (s.parse::<usize>(), e.parse::<usize>())
        {
            if start >= bytes.len() || start > end_incl {
                return Response::builder()
                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                    .body(Body::empty())
                    .expect("416 response");
            }
            let end_excl = (end_incl + 1).min(bytes.len());
            let slice = bytes[start..end_excl].to_vec();
            return Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{}/{}", end_excl - 1, bytes.len()),
                )
                .header(header::CONTENT_LENGTH, slice.len())
                .body(Body::from(slice))
                .expect("206 response");
        }
    }

    *state.full_gets.lock().expect("lock") += 1;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, bytes.len())
        .body(Body::from(bytes))
        .expect("200 response")
}

#[tokio::test]
async fn http_r2_object_store_sends_exact_range_headers_for_cwufd03_demand_faults() {
    let chunk_size: u32 = 1024 * 1024;
    let sf_size = DEFAULT_SUBFRAME_BYTES as usize; // 128 KiB -> 8 sub-frames
    let logical = build_mixed_chunk(chunk_size as usize, &[0, 3, 7], sf_size);
    let desc = ChunkDescriptor {
        chunk_index: 0,
        byte_len: chunk_size,
        sha256_hex: sha256_hex(&logical),
    };
    let manifest = ChunkManifest {
        snapshot_id: "snap-http-v3".into(),
        organization_id: "org-alpha".into(),
        total_memory_bytes: u64::from(chunk_size),
        chunk_size_bytes: chunk_size,
        present_chunks: vec![desc.clone()],
        hot_chunks: Vec::new(),
    };
    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();
    let sealed = encrypt_r2_chunk_v3(
        &dek,
        nonce,
        "org-alpha",
        "snap-http-v3",
        chunk_size,
        &desc,
        &logical,
    )
    .expect("encrypt CWUFD03");
    let mini = decrypt_mini_index_v3(&dek, "org-alpha", "snap-http-v3", &desc, &sealed)
        .expect("mini-index");
    let expected_sf7_range = mini.entries[7].http_byte_range().expect("sf7 range");

    let key = r2_chunk_object_key("ram", "org-alpha", "snap-http-v3", 0).expect("key");
    let gw = MockRangeGateway::default();
    gw.objects.lock().expect("lock").insert(key, sealed);

    let app = Router::new()
        .route("/{*key}", get(mock_r2_get))
        .with_state(gw.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let http_store = Arc::new(
        HttpR2ObjectStore::new(&format!("http://{addr}"), None, Duration::from_secs(5))
            .expect("HttpR2ObjectStore"),
    );
    let r2_source = Arc::new(
        R2AeadChunkSource::new(
            Arc::clone(&http_store) as Arc<dyn R2ObjectStore>,
            manifest.clone(),
            dek,
            "ram",
        )
        .expect("R2AeadChunkSource"),
    );
    let cached = Arc::new(CachedChunkSource::new(
        Arc::clone(&r2_source) as Arc<dyn ChunkSource>,
        4 * 1024 * 1024,
    ));
    let resolver = Arc::new(InMemoryPageResolver::new(chunk_size as usize));
    let pager = UffdPager::new(
        manifest,
        cached,
        Arc::clone(&resolver) as Arc<dyn PageResolver>,
    )
    .expect("UffdPager");

    // Demand-fault sub-frame 7 over live HTTP: must issue Range: bytes=0-4095
    // followed by exact Range: bytes=<start>-<end> for sub-frame 7.
    let res = pager
        .handle_demand_fault((7 * sf_size) as u64)
        .await
        .expect("HTTP Range demand fault sf7");
    assert_eq!(
        res,
        FaultResolution::CopiedChunk {
            chunk_index: 0,
            byte_len: sf_size,
        }
    );
    assert_eq!(
        resolver.read_slice(7 * sf_size, sf_size).expect("sf7"),
        logical[7 * sf_size..8 * sf_size]
    );
    assert_eq!(*gw.full_gets.lock().expect("lock"), 0);

    let recorded_ranges = gw.range_headers.lock().expect("lock").clone();
    assert_eq!(recorded_ranges[0], "bytes=0-4095");
    if recorded_ranges.len() > 1 {
        assert_eq!(
            recorded_ranges[1],
            format!("bytes={}-{}", expected_sf7_range.0, expected_sf7_range.1)
        );
    }

    // Background prefetch fetches the whole object via 200 OK full GET.
    pager
        .run_background_prefetch()
        .await
        .expect("HTTP prefetch");
    assert_eq!(*gw.full_gets.lock().expect("lock"), 1);
    assert_eq!(
        resolver.read_slice(0, chunk_size as usize).expect("full"),
        logical
    );

    // Ensure R2ChunkFormat::V3SubframeZstd is the default.
    assert_eq!(R2ChunkFormat::default(), R2ChunkFormat::V3SubframeZstd);

    server.abort();
}
