//! End-to-end integration tests for Milestone 3 Slice 3 (#8109):
//! - Chunked AEAD-encrypted R2 `R2AeadChunkSource` (on-demand hot faults +
//!   background prefetch + cross-tenant AAD rejection).
//! - Bounded local NVMe read-through chunk cache (`NvmeChunkCache` /
//!   `NvmeReadThroughChunkSource`: LRU eviction, atomic write-rename,
//!   per-org/snapshot key isolation, zero path traversal).
//! - Linux `userfaultfd` (`/dev/userfaultfd` or `SYS_userfaultfd`) fault-loop
//!   bridge (`UffdBridge`) with fail-closed fallback.
//! - Noisy-neighbor resource-bounds validation (cgroup v2 CPU/RAM/PIDs +
//!   Cloud Hypervisor disk IOPS/bandwidth caps) preparing for M4 audit.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use codewire_metal_worker::cgroup::{
    CgroupManager, DEFAULT_CPU_PERIOD_US, DEFAULT_VMM_PIDS_MAX, LinuxCgroupV2Manager,
    cgroup_memory_max_bytes, validate_cgroup_v2_limits,
};
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::nvme_cache::{NvmeChunkCache, NvmeReadThroughChunkSource};
use codewire_metal_worker::types::{LaunchMode, VmResources};
use codewire_metal_worker::uffd::{
    CachedChunkSource, ChunkDescriptor, ChunkManifest, ChunkSource, FaultResolution,
    InMemoryPageResolver, UffdCapability, UffdPager, probe_uffd_capability, sha256_hex,
};
use codewire_metal_worker::uffd_bridge::{UffdBridge, UffdBridgeMode, UffdFallbackPolicy};
use codewire_metal_worker::uffd_r2::{
    InMemoryR2ObjectStore, R2AeadChunkSource, encrypt_r2_chunk, generate_r2_base_nonce,
    generate_r2_dek, r2_chunk_object_key,
};
use codewire_metal_worker::uid_pool::UidSlot;
use codewire_metal_worker::vmm::{CloudHypervisorArgs, DiskIoLimits, VmmLaunchSpec};

const CHUNK_SIZE: u32 = 16 * 1024; // 16 KiB page-aligned chunks
const TOTAL_CHUNKS: u32 = 32; // 512 KiB guest RAM
const TOTAL_MEM_BYTES: u64 = (CHUNK_SIZE as u64) * (TOTAL_CHUNKS as u64);

fn build_fixture(
    org_id: &str,
    snapshot_id: &str,
    present_indices: &[u32],
) -> (ChunkManifest, HashMap<u32, Vec<u8>>) {
    let mut descriptors = Vec::with_capacity(present_indices.len());
    let mut chunks = HashMap::with_capacity(present_indices.len());
    for &idx in present_indices {
        let fill = u8::try_from((idx % 251) + 1).expect("fill byte");
        let mut payload = vec![fill; CHUNK_SIZE as usize];
        payload[0..4].copy_from_slice(&idx.to_le_bytes());
        let digest = sha256_hex(&payload);
        descriptors.push(ChunkDescriptor {
            chunk_index: idx,
            byte_len: CHUNK_SIZE,
            sha256_hex: digest,
        });
        chunks.insert(idx, payload);
    }
    let manifest = ChunkManifest {
        snapshot_id: snapshot_id.to_owned(),
        organization_id: org_id.to_owned(),
        total_memory_bytes: TOTAL_MEM_BYTES,
        chunk_size_bytes: CHUNK_SIZE,
        present_chunks: descriptors,
        hot_chunks: Vec::new(),
    };
    (manifest, chunks)
}

fn count_tmp_files(dir: &Path) -> usize {
    let mut count = 0;
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                count += count_tmp_files(&path);
            } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
                && name.contains(".tmp.")
            {
                count += 1;
            }
        }
    }
    count
}

#[tokio::test]
async fn r2_aead_on_demand_faults_nvme_read_through_and_background_prefetch() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let present = [0_u32, 3, 7, 15, 31];
    let (manifest, chunks) = build_fixture("org-alpha", "snap-r2-cold-1", &present);
    let dek = generate_r2_dek();
    let base_nonce = generate_r2_base_nonce();

    let r2_store = Arc::new(InMemoryR2ObjectStore::new());
    let uploaded = r2_store
        .upload_encrypted_snapshot("ram-chunks", &manifest, &chunks, &dek, base_nonce)
        .await
        .expect("upload encrypted chunks");
    assert_eq!(uploaded, present.len());

    let r2_source = Arc::new(
        R2AeadChunkSource::new(
            Arc::clone(&r2_store) as Arc<dyn codewire_metal_worker::uffd_r2::R2ObjectStore>,
            manifest.clone(),
            dek.clone(),
            "ram-chunks",
        )
        .expect("create R2AeadChunkSource"),
    );

    // Bounded local NVMe cache holding at most 3 chunks (48 KiB) to exercise eviction.
    let nvme_cache = Arc::new(
        NvmeChunkCache::new(tmp.path().join("nvme-cache"), u64::from(CHUNK_SIZE) * 3)
            .expect("create NVMe cache"),
    );
    let read_through = Arc::new(NvmeReadThroughChunkSource::new(
        Arc::clone(&r2_source) as Arc<dyn ChunkSource>,
        Arc::clone(&nvme_cache),
    ));

    // Zero in-memory cache so every non-resolved read goes through NVMe cache.
    let cached_source = Arc::new(CachedChunkSource::new(
        Arc::clone(&read_through) as Arc<dyn ChunkSource>,
        0,
    ));
    let resolver = Arc::new(InMemoryPageResolver::new(TOTAL_MEM_BYTES as usize));
    let pager = Arc::new(
        UffdPager::new(
            manifest.clone(),
            cached_source,
            Arc::clone(&resolver) as Arc<dyn codewire_metal_worker::uffd::PageResolver>,
        )
        .expect("create UffdPager"),
    );

    // 1. Demand-fault a sparse zero chunk (index 2): 0 R2 fetches!
    let zero_res = pager
        .handle_demand_fault(u64::from(CHUNK_SIZE) * 2 + 128)
        .await
        .expect("resolve zero chunk");
    assert_eq!(
        zero_res,
        FaultResolution::ZeroPage {
            chunk_index: 2,
            byte_len: CHUNK_SIZE as usize,
        }
    );
    assert_eq!(r2_store.get_count(), 0);

    // 2. Demand-fault a single hot present chunk (index 7): exactly 1 R2 fetch!
    let hot_res = pager
        .handle_demand_fault(u64::from(CHUNK_SIZE) * 7 + 4096)
        .await
        .expect("resolve hot chunk 7");
    assert_eq!(
        hot_res,
        FaultResolution::CopiedChunk {
            chunk_index: 7,
            byte_len: CHUNK_SIZE as usize,
        }
    );
    assert_eq!(r2_store.get_count(), 1);
    assert_eq!(r2_source.decrypted_chunks(), 1);
    nvme_cache.flush_pending_writes();
    assert_eq!(nvme_cache.stats().writes, 1);
    assert_eq!(count_tmp_files(nvme_cache.cache_root()), 0);

    let guest_chunk_7 = resolver
        .read_slice((CHUNK_SIZE as usize) * 7, CHUNK_SIZE as usize)
        .expect("read chunk 7");
    assert_eq!(guest_chunk_7, chunks[&7]);

    // 3. Second VM waking from the same snapshot hits NVMe cache for chunk 7 with 0 new R2 fetches!
    let r2_gets_before = r2_store.get_count();
    let hit_bytes = read_through
        .fetch_chunk("org-alpha", "snap-r2-cold-1", 7)
        .await
        .expect("NVMe read-through hit");
    assert_eq!(hit_bytes, chunks[&7]);
    assert_eq!(r2_store.get_count(), r2_gets_before);
    assert_eq!(nvme_cache.stats().hits, 1);

    // 4. Background prefetch streams all remaining 4 present chunks (0, 3, 15, 31).
    let stats = pager
        .run_background_prefetch()
        .await
        .expect("background prefetch");
    assert!(stats.background_complete);
    assert_eq!(stats.demand_faults, 1);
    assert_eq!(stats.zero_page_faults, 1);
    assert_eq!(stats.prefetch_chunks, 4);
    assert_eq!(r2_store.get_count(), present.len() as u64);

    // All 5 present chunks were written into a 3-chunk-capped NVMe cache -> at least 2 evictions.
    nvme_cache.flush_pending_writes();
    let nvme_stats = nvme_cache.stats();
    assert!(nvme_stats.current_bytes <= nvme_stats.max_bytes);
    assert_eq!(nvme_stats.entry_count, 3);
    assert_eq!(nvme_stats.evictions, 2);
    assert_eq!(count_tmp_files(nvme_cache.cache_root()), 0);

    // Every present chunk in guest RAM matches the original plaintext byte-for-byte.
    for &idx in &present {
        let off = (idx as usize) * (CHUNK_SIZE as usize);
        let actual = resolver
            .read_slice(off, CHUNK_SIZE as usize)
            .expect("read guest chunk");
        assert_eq!(actual, chunks[&idx]);
    }
}

#[tokio::test]
async fn cross_tenant_aad_substitution_is_rejected_even_with_shared_dek() {
    let (manifest_a, chunks_a) = build_fixture("org-alpha", "snap-shared-id", &[0]);
    let (manifest_b, _chunks_b) = build_fixture("org-beta", "snap-shared-id", &[0]);
    // Deliberately use the SAME DEK to prove AAD binding alone blocks cross-tenant substitution.
    let shared_dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();

    let r2_store = Arc::new(InMemoryR2ObjectStore::new());
    let sealed_a = encrypt_r2_chunk(
        &shared_dek,
        nonce,
        "org-alpha",
        "snap-shared-id",
        &manifest_a.present_chunks[0],
        &chunks_a[&0],
    )
    .expect("seal org-alpha chunk");

    // Adversary copies org-alpha's ciphertext into org-beta's R2 object key.
    let key_b = r2_chunk_object_key("ram-chunks", "org-beta", "snap-shared-id", 0).expect("key b");
    r2_store.overwrite_raw(&key_b, sealed_a);

    // Even if org-beta's manifest claims the exact same SHA-256 and uses the same DEK,
    // AEAD authentication MUST fail because AAD binds organization_id = "org-beta" != "org-alpha".
    let r2_source_b = Arc::new(
        R2AeadChunkSource::new(
            Arc::clone(&r2_store) as Arc<dyn codewire_metal_worker::uffd_r2::R2ObjectStore>,
            manifest_b.clone(),
            shared_dek,
            "ram-chunks",
        )
        .expect("create org-beta R2AeadChunkSource"),
    );

    let err = r2_source_b
        .fetch_chunk("org-beta", "snap-shared-id", 0)
        .await
        .expect_err("cross-tenant chunk substitution must fail AEAD");
    assert!(matches!(err, WorkerError::EpochFencingViolation(_)));
    assert_eq!(r2_source_b.aead_failures(), 1);
    assert_eq!(r2_source_b.decrypted_chunks(), 0);

    // Direct cross-tenant request against org-beta's source using org-alpha's ID also fails closed.
    let err2 = r2_source_b
        .fetch_chunk("org-alpha", "snap-shared-id", 0)
        .await
        .expect_err("cross-tenant fetch_chunk must fail");
    assert!(matches!(err2, WorkerError::EpochFencingViolation(_)));
}

#[tokio::test]
async fn uffd_bridge_fail_closed_and_fallback_and_kernel_fault_loop() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let present = [0_u32, 4, 9];
    let (manifest, chunks) = build_fixture("org-alpha", "snap-bridge-1", &present);
    let dek = generate_r2_dek();
    let nonce = generate_r2_base_nonce();

    let r2_store = Arc::new(InMemoryR2ObjectStore::new());
    r2_store
        .upload_encrypted_snapshot("ram-chunks", &manifest, &chunks, &dek, nonce)
        .await
        .expect("upload encrypted snapshot");

    let r2_source = Arc::new(
        R2AeadChunkSource::new(
            Arc::clone(&r2_store) as Arc<dyn codewire_metal_worker::uffd_r2::R2ObjectStore>,
            manifest.clone(),
            dek,
            "ram-chunks",
        )
        .expect("create R2 source"),
    );
    let nvme_cache = Arc::new(
        NvmeChunkCache::new(tmp.path().join("nvme"), 1024 * 1024).expect("create NVMe cache"),
    );
    let upstream: Arc<dyn ChunkSource> = Arc::new(NvmeReadThroughChunkSource::new(
        r2_source as Arc<dyn ChunkSource>,
        nvme_cache,
    ));

    // 1. FailClosed refuses startup when kernel UFFD is unavailable.
    let unavailable = UffdCapability {
        supported: false,
        reason: "simulated unprivileged container (EPERM)".into(),
    };
    let err = match UffdBridge::start_with_capability(
        manifest.clone(),
        Arc::clone(&upstream),
        0,
        UffdFallbackPolicy::FailClosed,
        false,
        unavailable.clone(),
    ) {
        Ok(_) => panic!("FailClosed must refuse when UFFD is unavailable"),
        Err(err) => err,
    };
    assert!(err.to_string().contains("fail-closed"));

    // 2. InMemoryFallback cleanly degrades for unprivileged test containers.
    let mut fallback_bridge = UffdBridge::start_with_capability(
        manifest.clone(),
        Arc::clone(&upstream),
        0,
        UffdFallbackPolicy::InMemoryFallback,
        false,
        unavailable,
    )
    .expect("start InMemoryFallback bridge");
    assert_eq!(fallback_bridge.mode(), UffdBridgeMode::InMemoryFallback);
    fallback_bridge
        .handle_demand_fault(u64::from(CHUNK_SIZE) * 4)
        .await
        .expect("resolve fault on fallback");
    assert_eq!(
        fallback_bridge
            .read_guest_bytes((CHUNK_SIZE as usize) * 4, CHUNK_SIZE as usize)
            .expect("read guest bytes"),
        chunks[&4]
    );
    let fb_stats = fallback_bridge
        .finish_prefetch()
        .await
        .expect("finish fallback prefetch");
    assert!(fb_stats.background_complete);
    fallback_bridge.shutdown();

    // 3. Real Linux kernel userfaultfd test when host kernel permits it.
    let cap = probe_uffd_capability();
    if cap.supported {
        let mut kernel_bridge = UffdBridge::start(
            manifest.clone(),
            Arc::clone(&upstream),
            0,
            UffdFallbackPolicy::FailClosed,
            false,
        )
        .expect("start real KernelUffd bridge");
        assert_eq!(kernel_bridge.mode(), UffdBridgeMode::KernelUffd);

        // Reading chunk 9 triggers a REAL kernel page fault resolved by the
        // UFFD fault-loop thread via UFFDIO_COPY.
        let chunk_9_bytes = kernel_bridge
            .read_guest_bytes((CHUNK_SIZE as usize) * 9, CHUNK_SIZE as usize)
            .expect("kernel UFFD demand fault read for chunk 9");
        assert_eq!(chunk_9_bytes, chunks[&9]);

        // Reading sparse chunk 1 triggers a REAL kernel page fault resolved via UFFDIO_ZEROPAGE.
        let chunk_1_bytes = kernel_bridge
            .read_guest_bytes(CHUNK_SIZE as usize, CHUNK_SIZE as usize)
            .expect("kernel UFFD zero-page fault read for chunk 1");
        assert!(chunk_1_bytes.iter().all(|&b| b == 0));

        let stats_before_bg = kernel_bridge.stats();
        assert_eq!(stats_before_bg.demand_faults, 1);
        assert_eq!(stats_before_bg.zero_page_faults, 1);

        let final_stats = kernel_bridge
            .finish_prefetch()
            .await
            .expect("kernel UFFD background prefetch");
        assert!(final_stats.background_complete);
        assert_eq!(
            kernel_bridge
                .read_guest_bytes(0, CHUNK_SIZE as usize)
                .expect("read prefetched chunk 0"),
            chunks[&0]
        );
        kernel_bridge.shutdown();
    }
}

#[test]
fn noisy_neighbor_cgroup_v2_and_ch_disk_io_bounds_are_enforced() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let resources = VmResources {
        vcpus: 4,
        memory_mib: 2048,
        disk_gib: 40,
    };

    // 1. Cgroup v2 CPU/RAM/PIDs bounds validation.
    let cg_mgr = LinuxCgroupV2Manager::new(tmp.path().join("cgroup"));
    let handle = cg_mgr
        .create("sandbox-nn-1", resources)
        .expect("create cgroup v2 slice");
    assert_eq!(handle.cpu_period_us, DEFAULT_CPU_PERIOD_US);
    assert_eq!(handle.cpu_quota_us, 4 * DEFAULT_CPU_PERIOD_US);
    assert_eq!(handle.memory_max_bytes, cgroup_memory_max_bytes(2048));
    assert_eq!(handle.pids_max, DEFAULT_VMM_PIDS_MAX);
    handle.verify_bounds(resources).expect("bounds verified");
    validate_cgroup_v2_limits(&handle.path, resources).expect("files verified");

    // Unbounded ("max") cpu.max, memory.max, or pids.max must fail closed.
    fs::write(handle.path.join("cpu.max"), "max 100000\n").expect("tamper cpu.max");
    assert!(validate_cgroup_v2_limits(&handle.path, resources).is_err());

    fs::write(handle.path.join("cpu.max"), "400000 100000\n").expect("restore cpu.max");
    fs::write(handle.path.join("memory.max"), "max\n").expect("tamper memory.max");
    assert!(validate_cgroup_v2_limits(&handle.path, resources).is_err());

    fs::write(
        handle.path.join("memory.max"),
        format!("{}\n", handle.memory_max_bytes),
    )
    .expect("restore memory.max");
    fs::write(handle.path.join("pids.max"), "max\n").expect("tamper pids.max");
    assert!(validate_cgroup_v2_limits(&handle.path, resources).is_err());

    // Invalid VmResources (0 vcpus) rejected before creating slice.
    assert!(
        cg_mgr
            .create(
                "sandbox-bad",
                VmResources {
                    vcpus: 0,
                    memory_mib: 2048,
                    disk_gib: 40,
                }
            )
            .is_err()
    );

    // 2. Cloud Hypervisor disk IOPS/bandwidth rate-limit group caps.
    let spec = VmmLaunchSpec {
        vm_id: "sandbox-nn-1".into(),
        vm_state_dir: tmp.path().join("vm-state"),
        uid_slot: UidSlot {
            slot_index: 0,
            uid: 200_000,
            gid: 200_000,
        },
        resources,
        launch_mode: LaunchMode::ColdBoot,
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        disk_path: PathBuf::from("/dev/vg0/sandbox-nn-1"),
        snapshot_dir: None,
        netns_path: None,
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    };

    let custom_limits = DiskIoLimits {
        max_bw_bytes_per_sec: 128 * 1024 * 1024,
        max_iops: 2_500,
        refill_time_ms: 1_000,
    };
    let built = CloudHypervisorArgs::build_with_io_limits(
        Path::new("/usr/bin/cloud-hypervisor"),
        &spec,
        custom_limits,
    )
    .expect("build rate-limited CH args");
    assert!(built.args.iter().any(|a| {
        a == "path=/dev/vg0/sandbox-nn-1,direct=on,sparse=on,num_queues=4,image_type=raw,rate_limit_group=disk0"
    }));
    assert!(built.args.iter().any(|a| {
        a == "id=disk0,bw_size=134217728,bw_refill_time=1000,ops_size=2500,ops_refill_time=1000"
    }));

    // Zero / unbounded IOPS or bandwidth caps must be rejected.
    assert!(
        CloudHypervisorArgs::build_with_io_limits(
            Path::new("/usr/bin/cloud-hypervisor"),
            &spec,
            DiskIoLimits {
                max_bw_bytes_per_sec: 0,
                max_iops: 2_500,
                refill_time_ms: 1_000,
            },
        )
        .is_err()
    );
    assert!(
        CloudHypervisorArgs::build_with_io_limits(
            Path::new("/usr/bin/cloud-hypervisor"),
            &spec,
            DiskIoLimits {
                max_bw_bytes_per_sec: 128 * 1024 * 1024,
                max_iops: 0,
                refill_time_ms: 1_000,
            },
        )
        .is_err()
    );

    // Stripping rate_limit_group from --disk must fail validate_guardrails().
    let mut tampered = built;
    for arg in &mut tampered.args {
        if arg.contains("rate_limit_group=disk0") {
            *arg = "path=/dev/vg0/sandbox-nn-1".into();
        }
    }
    assert!(tampered.validate_guardrails().is_err());
}

#[tokio::test]
async fn single_flight_cancelled_leader_does_not_deadlock_waiter() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use codewire_metal_worker::error::WorkerError;
    use codewire_metal_worker::uffd::CachedChunkSource;
    use tokio::sync::Notify;

    struct BlockingOnceSource {
        calls: AtomicUsize,
        first_entered: Notify,
        payload: Vec<u8>,
    }

    #[async_trait]
    impl ChunkSource for BlockingOnceSource {
        async fn fetch_chunk(
            &self,
            _organization_id: &str,
            _snapshot_id: &str,
            _chunk_index: u32,
        ) -> Result<Vec<u8>, WorkerError> {
            let n = self.calls.fetch_add(1, Ordering::AcqRel);
            if n == 0 {
                self.first_entered.notify_one();
                // Park forever; the leader task will be aborted while awaiting here.
                std::future::pending::<()>().await;
            }
            Ok(self.payload.clone())
        }
    }

    let payload = vec![0x5A; CHUNK_SIZE as usize];
    let desc = ChunkDescriptor {
        chunk_index: 0,
        byte_len: CHUNK_SIZE,
        sha256_hex: sha256_hex(&payload),
    };
    let upstream = Arc::new(BlockingOnceSource {
        calls: AtomicUsize::new(0),
        first_entered: Notify::new(),
        payload: payload.clone(),
    });
    let cache = Arc::new(CachedChunkSource::new(
        Arc::clone(&upstream) as Arc<dyn ChunkSource>,
        1024 * 1024,
    ));

    // Spawn leader (e.g., background prefetch) that blocks inside upstream fetch.
    let leader_cache = Arc::clone(&cache);
    let leader_desc = desc.clone();
    let leader = tokio::spawn(async move {
        leader_cache
            .fetch_verified("org-a", "snap-cancel", &leader_desc)
            .await
    });
    upstream.first_entered.notified().await;

    // Spawn coalesced waiter (e.g., demand fault) on the same chunk.
    let waiter_cache = Arc::clone(&cache);
    let waiter_desc = desc.clone();
    let waiter = tokio::spawn(async move {
        waiter_cache
            .fetch_verified("org-a", "snap-cancel", &waiter_desc)
            .await
    });
    // Yield briefly so the waiter registers on the inflight slot.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(cache.coalesced_waiters(), 1);

    // Abort the leader mid-flight; RAII Drop guard must release the inflight slot
    // and wake the waiter so it takes over and succeeds without deadlocking.
    leader.abort();
    let _ = leader.await;

    let result = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("waiter must not deadlock after leader cancellation")
        .expect("waiter join")
        .expect("waiter must fetch verified chunk");
    assert_eq!(result.as_slice(), payload.as_slice());
    assert_eq!(upstream.calls.load(Ordering::Acquire), 2);
}

#[tokio::test]
async fn http_r2_store_decodes_chunked_and_retries_transient_errors() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use codewire_metal_worker::error::WorkerError;
    use codewire_metal_worker::uffd_r2::{HttpR2ObjectStore, R2ObjectStore};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local r2 test listener");
    let addr = listener.local_addr().expect("local addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let mut req_buf = [0u8; 1024];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&req_buf[..n]);
            let attempt = hits_srv.fetch_add(1, Ordering::AcqRel);
            if req.contains("/missing") {
                let _ = sock
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await;
            } else if attempt == 0 {
                // Transient 503 on first attempt.
                let _ = sock
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                    .await;
            } else if attempt == 1 {
                // Truncated Content-Length body on second attempt.
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort")
                    .await;
            } else {
                // Chunked transfer-encoding with chunk extension on third attempt.
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                          5;ext=1\r\nhello\r\n\
                          6\r\n-world\r\n\
                          0\r\n\r\n",
                    )
                    .await;
            }
            let _ = sock.shutdown().await;
        }
    });

    let store = HttpR2ObjectStore::new(&format!("http://{addr}/r2"), None, Duration::from_secs(2))
        .expect("build HttpR2ObjectStore")
        .with_retry_policy(3, Duration::from_millis(10));

    let body = store
        .get_object("org/snap/chunks/00000000.cwe")
        .await
        .expect("third attempt should succeed with decoded chunked body");
    assert_eq!(body, b"hello-world");
    assert_eq!(hits.load(Ordering::Acquire), 3);

    // Permanent 404 must fail fast on a single attempt without retrying.
    let before_404 = hits.load(Ordering::Acquire);
    let err = store
        .get_object("missing")
        .await
        .expect_err("404 must fail");
    assert!(matches!(err, WorkerError::NotFound(_)));
    assert_eq!(hits.load(Ordering::Acquire), before_404 + 1);

    server.abort();
}

#[tokio::test]
async fn kernel_uffd_fatal_fault_unregisters_and_invokes_abort_callback() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use codewire_metal_worker::error::WorkerError;

    struct AlwaysFailSource;

    #[async_trait]
    impl ChunkSource for AlwaysFailSource {
        async fn fetch_chunk(
            &self,
            _organization_id: &str,
            _snapshot_id: &str,
            chunk_index: u32,
        ) -> Result<Vec<u8>, WorkerError> {
            Err(WorkerError::Uffd(format!(
                "simulated permanent R2 failure on chunk {chunk_index}"
            )))
        }
    }

    let cap = probe_uffd_capability();
    if !cap.supported {
        return;
    }

    let manifest = ChunkManifest {
        snapshot_id: "snap-fatal-fault".into(),
        organization_id: "org-fatal".into(),
        total_memory_bytes: u64::from(CHUNK_SIZE) * 2,
        chunk_size_bytes: CHUNK_SIZE,
        present_chunks: vec![ChunkDescriptor {
            chunk_index: 0,
            byte_len: CHUNK_SIZE,
            sha256_hex: sha256_hex(&vec![0x11; CHUNK_SIZE as usize]),
        }],
        hot_chunks: Vec::new(),
    };
    let aborted = Arc::new(AtomicBool::new(false));
    let aborted_cb = Arc::clone(&aborted);

    let bridge = UffdBridge::start_with_capability_and_fault_handler(
        manifest,
        Arc::new(AlwaysFailSource),
        0,
        UffdFallbackPolicy::FailClosed,
        false,
        cap,
        Some(Arc::new(move |_reason: &str| {
            aborted_cb.store(true, Ordering::Release);
        })),
    )
    .expect("start real KernelUffd bridge");

    // Triggering a page fault on chunk 0 fails upstream; the fault loop must
    // unregister the UFFD region so `read_guest_bytes` returns promptly with an
    // error instead of deadlocking forever in kernel `handle_userfault()`.
    let bridge = Arc::new(bridge);
    let reader = Arc::clone(&bridge);
    let read_res = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::task::spawn_blocking(move || reader.read_guest_bytes(0, CHUNK_SIZE as usize)),
    )
    .await
    .expect("read_guest_bytes must not deadlock when UFFD fault fails")
    .expect("spawn_blocking join");
    assert!(read_res.is_err(), "read after fatal fault must return Err");
    assert!(
        aborted.load(Ordering::Acquire),
        "fatal fault callback must fire"
    );
    assert!(bridge.fatal_error().is_some());
    assert!(bridge.pager().is_cancelled());

    if let Ok(mut owned) = Arc::try_unwrap(bridge) {
        owned.shutdown();
    }
}
