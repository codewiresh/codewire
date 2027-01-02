#![allow(clippy::unwrap_used)]
#![cfg(target_os = "linux")]

//! End-to-end PR CI contract tests for Zero-Downtime Upgrade Pillar 1 (#8109):
//! - Forward/backward-compatible `worker <-> holder` protocol negotiation and
//!   graceful degradation against legacy v1 holders and capability-subset v2
//!   holders.
//! - Content-addressed `runtime-cache/<sha256>/` atomic staging, `0555`/`0444`
//!   sealing, `HolderServer` execution from staged paths, SHA-256 tamper
//!   fail-closed checks, path/symlink/hardlink fail-closed validation, and
//!   refcount + LRU GC preserving live/pinned versions.
//! - Forward/backward-compatible `worker <-> supervisor` IPC structs
//!   (`MetalHostedGuestConfig`, `MetalHostedVmSpec`, `MetalHostedStandbySpec`,
//!   `MetalHostedConfidentialSpec`, `GoldenSnapshotManifest`, etc.) proving
//!   optional fields are omitted when default and unknown fields never cause
//!   the 6.8 s cold-boot fallback.

use std::collections::BTreeSet;
use std::fs;
use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

use codewire_metal_holder::peer_auth::PeerAuthPolicy;
use codewire_metal_holder::protocol::{
    AdoptInventoryResponse, BindVsockApiRequest, ErrorCode, HealthResponse, HolderCapability,
    HolderResponse, PROTOCOL_VERSION, ProcessSpec, SpawnVmRequest, UpdateCgroupRequest, VmRole,
};
use codewire_metal_holder::server::linux::{HolderConfig, HolderServer};
use codewire_metal_holder::wire::linux::{recv_frame_with_fds, send_frame_with_fds};
use codewire_metal_worker::control_manifest::{
    CONTROL_MANIFEST_SCHEMA_VERSION, ControlManifestStore, VmControlManifest,
};
use codewire_metal_worker::credentials::{PersistedCredentialHashes, SaltedTokenHash};
use codewire_metal_worker::holder_client::HolderBridge;
use codewire_metal_worker::runtime_cache::{HostedRuntimeCacheState, is_valid_sha256_hex};
use codewire_metal_worker::types::{LaunchMode, VmPhase, VmResources, VmmBackend};
use time::OffsetDateTime;

struct MockHolderStats {
    telemetry_calls: AtomicUsize,
    update_cgroup_calls: AtomicUsize,
    bind_vsock_calls: AtomicUsize,
    vm_status_calls: AtomicUsize,
    ping_calls: AtomicUsize,
}

impl MockHolderStats {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            telemetry_calls: AtomicUsize::new(0),
            update_cgroup_calls: AtomicUsize::new(0),
            bind_vsock_calls: AtomicUsize::new(0),
            vm_status_calls: AtomicUsize::new(0),
            ping_calls: AtomicUsize::new(0),
        })
    }
}

fn spawn_mock_holder(
    sock_path: PathBuf,
    pong_json: serde_json::Value,
    legacy_unknown_variant_errors: bool,
) -> (
    Arc<MockHolderStats>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let stats = MockHolderStats::new();
    let stop = Arc::new(AtomicBool::new(false));
    let listener = UnixListener::bind(&sock_path).expect("bind mock holder socket");
    listener.set_nonblocking(true).expect("set nonblocking");

    let stats_bg = Arc::clone(&stats);
    let stop_bg = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).expect("blocking stream");
                    let pong = pong_json.clone();
                    let s = Arc::clone(&stats_bg);
                    thread::spawn(move || {
                        while let Ok(Some((payload, _))) = recv_frame_with_fds(stream.as_fd()) {
                            let val: serde_json::Value =
                                serde_json::from_slice(&payload).expect("valid JSON request");
                            let op = val.get("op").and_then(|v| v.as_str()).unwrap_or("");
                            let reply_bytes = match op {
                                "ping" => {
                                    s.ping_calls.fetch_add(1, Ordering::Relaxed);
                                    serde_json::to_vec(&pong).unwrap()
                                }
                                "adopt_inventory" => {
                                    serde_json::to_vec(&HolderResponse::AdoptInventory(
                                        AdoptInventoryResponse { vms: Vec::new() },
                                    ))
                                    .unwrap()
                                }
                                "get_memory_telemetry" => {
                                    s.telemetry_calls.fetch_add(1, Ordering::Relaxed);
                                    unsupported_reply(op, legacy_unknown_variant_errors)
                                }
                                "update_cgroup" => {
                                    s.update_cgroup_calls.fetch_add(1, Ordering::Relaxed);
                                    unsupported_reply(op, legacy_unknown_variant_errors)
                                }
                                "bind_vsock_api" => {
                                    s.bind_vsock_calls.fetch_add(1, Ordering::Relaxed);
                                    unsupported_reply(op, legacy_unknown_variant_errors)
                                }
                                "vm_status" => {
                                    s.vm_status_calls.fetch_add(1, Ordering::Relaxed);
                                    unsupported_reply(op, legacy_unknown_variant_errors)
                                }
                                other => unsupported_reply(other, legacy_unknown_variant_errors),
                            };
                            if send_frame_with_fds(stream.as_fd(), &reply_bytes, &[]).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    (stats, stop, handle)
}

fn unsupported_reply(op: &str, legacy_unknown_variant: bool) -> Vec<u8> {
    let resp = if legacy_unknown_variant {
        HolderResponse::Error {
            code: ErrorCode::InvalidRequest,
            message: format!(
                "invalid JSON request: unknown variant `{op}`, expected one of `ping`, `spawn_vm`, `adopt_inventory`, `reattach_fds`, `signal_vm`, `teardown_vm`"
            ),
        }
    } else {
        HolderResponse::Error {
            code: ErrorCode::UnsupportedOperation,
            message: format!("unsupported holder operation {op:?}"),
        }
    };
    serde_json::to_vec(&resp).unwrap()
}

#[test]
fn worker_negotiates_with_legacy_v1_holder_and_gracefully_degrades_optional_rpcs() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("legacy-v1-holder.sock");

    // Exact wire shape of a pre-Pillar-1 v1 cw-metal-holder Pong.
    let legacy_pong = serde_json::json!({
        "op": "pong",
        "payload": {
            "protocol_version": 1,
            "holder_pid": 1,
            "uptime_secs": 420,
            "live_vms": 0,
            "ready": true
        }
    });
    let (stats, stop, handle) = spawn_mock_holder(sock.clone(), legacy_pong, true);

    let bridge = HolderBridge::connect(sock).expect("connect to legacy v1 holder");
    let neg = bridge.negotiated_protocol();
    assert_eq!(neg.protocol_version, 1);
    assert!(neg.legacy_v1_holder);
    assert!(neg.capabilities.is_empty());

    // First optional telemetry call hits the legacy v1 holder once, receives
    // the legacy unknown-variant error, disables the capability, and fails
    // closed; subsequent calls short-circuit locally without hitting the socket.
    assert!(bridge.get_memory_telemetry().is_err());
    assert_eq!(stats.telemetry_calls.load(Ordering::Relaxed), 1);
    assert!(!bridge.supports_capability(HolderCapability::MemoryTelemetry));
    assert!(bridge.holder_memory_limit_mib().is_none());
    let pressure = bridge.holder_memory_pressure();
    assert!(pressure.memory_current_mib.is_none());
    assert_eq!(stats.telemetry_calls.load(Ordering::Relaxed), 1);

    // Same deterministic degradation for BindVsockApi and UpdateCgroup.
    let bind_req = BindVsockApiRequest {
        vm_id: "vm-1".to_owned(),
        vsock_api_socket_path: dir.path().join("vsock.sock_7785"),
        uid: None,
        gid: None,
    };
    assert!(bridge.bind_vsock_api(bind_req.clone()).is_err());
    assert_eq!(stats.bind_vsock_calls.load(Ordering::Relaxed), 1);
    assert!(!bridge.supports_capability(HolderCapability::BindVsockApi));
    assert!(bridge.bind_vsock_api(bind_req).is_err());
    assert_eq!(stats.bind_vsock_calls.load(Ordering::Relaxed), 1);

    let cg_req = UpdateCgroupRequest {
        vm_id: "vm-1".to_owned(),
        cgroup_limits: None,
        cpu_quota_us: None,
        cpu_period_us: None,
        cpu_weight: Some(200),
    };
    assert!(bridge.update_cgroup(cg_req.clone()).is_err());
    assert_eq!(stats.update_cgroup_calls.load(Ordering::Relaxed), 1);
    assert!(!bridge.supports_capability(HolderCapability::UpdateCgroup));
    assert!(bridge.update_cgroup(cg_req).is_err());
    assert_eq!(stats.update_cgroup_calls.load(Ordering::Relaxed), 1);

    // Core RPCs continue operating cleanly on the exact same HolderBridge.
    assert!(bridge.ping().expect("ping legacy v1 holder").ready);
    assert!(
        bridge
            .adopt_inventory()
            .expect("adopt_inventory")
            .vms
            .is_empty()
    );

    drop(bridge);
    stop.store(true, Ordering::Release);
    handle.join().unwrap();
}

#[test]
fn worker_honors_v2_capability_subset_and_rejects_incompatible_protocol_range() {
    let dir = tempfile::tempdir().unwrap();
    let sock_subset = dir.path().join("v2-subset-holder.sock");

    let subset_pong = serde_json::to_value(HolderResponse::Pong(HealthResponse {
        protocol_version: PROTOCOL_VERSION,
        min_protocol_version: Some(1),
        max_protocol_version: Some(PROTOCOL_VERSION),
        binary_sha256: Some("c".repeat(64)),
        capabilities: BTreeSet::from([HolderCapability::VmStatus.as_str().to_owned()]),
        holder_pid: 2,
        uptime_secs: 10,
        live_vms: 0,
        ready: true,
    }))
    .unwrap();
    let (stats, stop, handle) = spawn_mock_holder(sock_subset.clone(), subset_pong, false);

    let bridge = HolderBridge::connect(sock_subset).expect("connect to v2 subset holder");
    assert_eq!(
        bridge.negotiated_protocol().protocol_version,
        PROTOCOL_VERSION
    );
    assert_eq!(
        bridge.holder_binary_sha256().as_deref(),
        Some("c".repeat(64).as_str())
    );
    assert!(bridge.supports_capability(HolderCapability::VmStatus));
    assert!(!bridge.supports_capability(HolderCapability::UpdateCgroup));
    assert!(!bridge.supports_capability(HolderCapability::BindVsockApi));
    assert!(!bridge.supports_capability(HolderCapability::MemoryTelemetry));
    assert!(!bridge.supports_capability(HolderCapability::RuntimeCacheExec));

    // Absent v2 capabilities fail fast locally with ZERO RPCs sent over the socket.
    assert!(bridge.get_memory_telemetry().is_err());
    assert!(
        bridge
            .update_cgroup(UpdateCgroupRequest {
                vm_id: "vm-1".to_owned(),
                cgroup_limits: None,
                cpu_quota_us: None,
                cpu_period_us: None,
                cpu_weight: Some(100),
            })
            .is_err()
    );
    assert!(
        bridge
            .bind_vsock_api(BindVsockApiRequest {
                vm_id: "vm-1".to_owned(),
                vsock_api_socket_path: dir.path().join("vsock.sock_7785"),
                uid: None,
                gid: None,
            })
            .is_err()
    );
    assert_eq!(stats.telemetry_calls.load(Ordering::Relaxed), 0);
    assert_eq!(stats.update_cgroup_calls.load(Ordering::Relaxed), 0);
    assert_eq!(stats.bind_vsock_calls.load(Ordering::Relaxed), 0);

    drop(bridge);
    stop.store(true, Ordering::Release);
    handle.join().unwrap();

    // Incompatible v99 holder range must fail closed on connect.
    let sock_incompat = dir.path().join("v99-holder.sock");
    let incompat_pong = serde_json::json!({
        "op": "pong",
        "payload": {
            "protocol_version": 99,
            "min_protocol_version": 99,
            "max_protocol_version": 100,
            "holder_pid": 1,
            "uptime_secs": 1,
            "live_vms": 0,
            "ready": true
        }
    });
    let (_stats2, stop2, handle2) = spawn_mock_holder(sock_incompat.clone(), incompat_pong, false);
    let err = HolderBridge::connect(sock_incompat)
        .expect_err("incompatible protocol version range must fail closed");
    assert!(
        err.to_string().contains("incompatible"),
        "unexpected err: {err}"
    );
    stop2.store(true, Ordering::Release);
    handle2.join().unwrap();
}

fn write_exec_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn sample_manifest(
    vm_id: &str,
    runtime_sha: Option<String>,
    state_root: &Path,
) -> VmControlManifest {
    VmControlManifest {
        schema_version: CONTROL_MANIFEST_SCHEMA_VERSION,
        vm_id: vm_id.to_owned(),
        environment_id: "env-1".to_owned(),
        organization_id: "org-1".to_owned(),
        claim_uid: "claim-1".to_owned(),
        pod_uid: "pod-1".to_owned(),
        incarnation_uid: None,
        phase: VmPhase::Running,
        launch_mode: LaunchMode::ColdBoot,
        confidential: false,
        nested_kvm: false,
        vmm_backend: VmmBackend::CloudHypervisor,
        migration_epoch: 1,
        created_at: OffsetDateTime::UNIX_EPOCH,
        holder_vm_id: None,
        holder_vm_token: Some("tok-1".to_owned()),
        supervisor_pid: Some(1234),
        supervisor_start_ticks: Some(5678),
        launcher_pid: None,
        launcher_start_ticks: None,
        ch_pid: None,
        ch_start_ticks: None,
        uid_slot: 0,
        uid: 200_000,
        gid: 200_000,
        vmm_uid: None,
        vmm_gid: None,
        cgroup_path: state_root.join(format!("cgroup/vm-{vm_id}")),
        netns_path: None,
        ch_api_socket: None,
        vsock_socket: None,
        disk_path: None,
        dm_thin_lv: None,
        attached_volumes: Vec::new(),
        runtime_artifact_sha256: runtime_sha,
        runtime_dir_name: None,
        resources: VmResources {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 32,
        },
        baseline_cpu_quota_us: 100_000,
        throttled_cpu_percent: None,
        quarantined: false,
        balloon_target_mib: 0,
        direct_udp_port: None,
        tenant_vni: 1,
        virtual_ip: std::net::Ipv4Addr::new(10, 0, 0, 2),
        credentials: PersistedCredentialHashes {
            daemon_token: SaltedTokenHash {
                salt_hex: "00".repeat(16),
                hash_hex: "11".repeat(32),
            },
            egress_token: SaltedTokenHash {
                salt_hex: "00".repeat(16),
                hash_hex: "22".repeat(32),
            },
            sandbox_api_token: None,
        },
    }
}

#[test]
fn runtime_cache_end_to_end_staging_holder_exec_sha256_fail_closed_and_lru_gc() {
    // Use CARGO_TARGET_TMPDIR (guaranteed executable, unlike `/tmp` when mounted `noexec`).
    let exec_tmp_root = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(exec_tmp_root).unwrap();
    let dir = tempfile::tempdir_in(exec_tmp_root).unwrap();
    let state_root = dir.path().join("state");
    fs::create_dir_all(&state_root).unwrap();

    // Prepare worker v1, worker v2 (control-plane-only upgrade), and guest
    // runtime roots r1 and r2.
    let worker_v1 = dir.path().join("cw-metal-worker-v1");
    let worker_v2 = dir.path().join("cw-metal-worker-v2");
    let shim_v1 = dir.path().join("cw-metal-vmm-shim-v1");
    write_exec_script(&worker_v1, "#!/bin/sh\nsleep 30\n");
    write_exec_script(&worker_v2, "#!/bin/sh\n# v2\nsleep 30\n");
    write_exec_script(&shim_v1, "#!/bin/sh\nsleep 30\n");

    let rt_r1 = dir.path().join("opt-runtime-r1");
    let rt_r2 = dir.path().join("opt-runtime-r2");
    let rt_r3 = dir.path().join("opt-runtime-r3");
    for (root, tag) in [(&rt_r1, "r1"), (&rt_r2, "r2"), (&rt_r3, "r3")] {
        fs::create_dir_all(root.join("artifacts")).unwrap();
        write_exec_script(&root.join("cw"), &format!("#!/bin/sh\necho cw-{tag}\n"));
        fs::write(root.join("artifacts/vmlinux"), format!("kernel-{tag}")).unwrap();
        fs::write(
            root.join("artifacts.lock"),
            format!("{{\"tag\":\"{tag}\"}}"),
        )
        .unwrap();
    }

    // Release 1 stages worker_v1 + rt_r1.
    let state_v1 = HostedRuntimeCacheState::stage(
        &state_root,
        &rt_r1,
        Some(&rt_r1.join("cw")),
        &worker_v1,
        Some(&shim_v1),
    )
    .expect("stage release 1");
    assert!(is_valid_sha256_hex(state_v1.guest_runtime_sha256()));
    assert!(is_valid_sha256_hex(state_v1.worker_binaries_sha256()));
    assert_ne!(
        state_v1.guest_runtime_sha256(),
        state_v1.worker_binaries_sha256()
    );

    // Control-plane-only Release 2 bumps worker binary ONLY: worker digest
    // changes while guest runtime digest stays identical (zero warm-pool churn).
    let state_v2 = HostedRuntimeCacheState::stage(
        &state_root,
        &rt_r1,
        Some(&rt_r1.join("cw")),
        &worker_v2,
        Some(&shim_v1),
    )
    .expect("stage release 2");
    assert_eq!(
        state_v1.guest_runtime_sha256(),
        state_v2.guest_runtime_sha256(),
        "control-plane-only worker upgrade must preserve guest runtime digest"
    );
    assert_ne!(
        state_v1.worker_binaries_sha256(),
        state_v2.worker_binaries_sha256(),
        "worker binary bump must produce distinct content-addressed directory"
    );

    // Verify 0555 directory & executable permissions and 0444 data file permissions.
    let staged_worker_bin = &state_v2.staged().worker_binaries.worker_binary;
    assert_eq!(
        fs::metadata(&state_v2.staged().worker_binaries.dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o555
    );
    assert_eq!(
        fs::metadata(staged_worker_bin)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o555
    );
    assert_eq!(
        fs::metadata(
            state_v2
                .staged()
                .guest_runtime
                .dir
                .join("artifacts/vmlinux")
        )
        .unwrap()
        .permissions()
        .mode()
            & 0o777,
        0o444
    );

    // Real HolderServer executes the content-addressed staged binary and
    // records `runtime_artifact_sha256` in AdoptInventory.
    let holder_sock = dir.path().join("holder.sock");
    // SAFETY: `geteuid` has no preconditions and cannot fail on Linux.
    let uid = unsafe { libc::geteuid() };
    let mut server = HolderServer::bind(HolderConfig {
        socket_path: holder_sock.clone(),
        cgroup_root: None,
        peer_auth: PeerAuthPolicy::for_uid(uid),
    })
    .expect("bind HolderServer");
    let shutdown = server.shutdown_handle().expect("shutdown handle");
    let server_thread = thread::spawn(move || {
        let _ = server.run();
    });
    let bridge = HolderBridge::connect(holder_sock).expect("connect HolderBridge");
    assert!(bridge.supports_capability(HolderCapability::RuntimeCacheExec));

    let spawned = bridge
        .spawn_vm(SpawnVmRequest {
            vm_id: "vm-staged-exec-1".to_owned(),
            role: VmRole::Standby,
            supervisor: ProcessSpec {
                program: staged_worker_bin.clone(),
                args: Vec::new(),
                env: Vec::new(),
                working_dir: dir.path().to_path_buf(),
                uid: None,
                gid: None,
            },
            launcher: None,
            cgroup_limits: None,
            direct_udp_port: None,
            vsock_api_socket_path: None,
            capture_stdio: false,
            pipe_stdin: false,
            launcher_fd_env_var: None,
            launcher_isolate_netns: false,
            runtime_artifact_sha256: Some(state_v2.guest_runtime_sha256().to_owned()),
            image_disk_build_id: Some("build-1".to_owned()),
        })
        .expect("holder must execute 0555 staged runtime-cache binary");
    assert_eq!(spawned.vm_id, "vm-staged-exec-1");

    let inv = bridge.adopt_inventory().expect("adopt inventory");
    assert_eq!(inv.vms.len(), 1);
    assert_eq!(
        inv.vms[0].runtime_artifact_sha256.as_deref(),
        Some(state_v2.guest_runtime_sha256())
    );
    let _ = bridge.teardown_vm("vm-staged-exec-1", Some(1_000));
    drop(bridge);
    shutdown.trigger().unwrap();
    server_thread.join().unwrap();

    // Stage two additional unreferenced guest bundles (r2, r3), persist a live
    // control manifest pointing at r2, drop v1 pin so worker_v1 becomes
    // unreferenced, and plant a stale `.staging-*` dir.
    let cache = state_v2.cache();
    let staged_r2 = cache
        .stage_runtime_root(&rt_r2, Some(&rt_r2.join("cw")))
        .unwrap();
    let staged_r3 = cache
        .stage_runtime_root(&rt_r3, Some(&rt_r3.join("cw")))
        .unwrap();
    let worker_v1_sha = state_v1.worker_binaries_sha256().to_owned();
    let worker_v1_dir = state_v1.staged().worker_binaries.dir.clone();
    drop(state_v1);

    let manifests = ControlManifestStore::new(&state_root).unwrap();
    manifests
        .write_atomic(&sample_manifest(
            "vm-live-r2",
            Some(staged_r2.sha256.clone()),
            &state_root,
        ))
        .unwrap();

    let stale_staging = cache.cache_root().join(".staging-abandoned-crash");
    fs::create_dir_all(&stale_staging).unwrap();
    fs::write(stale_staging.join("partial"), b"partial").unwrap();

    // Touch r3 so among unreferenced {worker_v1, r3}, r3 is MRU.
    // With max_unreferenced = 1:
    // - state_v2 guest + worker bundles are retained (pinned refcount == 1)
    // - r2 is retained (referenced by live VmControlManifest)
    // - r3 is retained (MRU unreferenced rollback slot)
    // - worker_v1 is evicted (oldest unreferenced)
    // - stale `.staging-*` dir is removed.
    cache.touch(&staged_r3.sha256);
    let gc = state_v2
        .gc_after_adoption(&manifests, Vec::new(), 1)
        .expect("gc_after_adoption");
    assert_eq!(gc.removed_staging, 1);
    assert_eq!(gc.removed, 1);
    assert_eq!(gc.removed_digests, vec![worker_v1_sha]);
    assert!(state_v2.staged().guest_runtime.dir.is_dir());
    assert!(state_v2.staged().worker_binaries.dir.is_dir());
    assert!(
        staged_r2.dir.is_dir(),
        "live manifest bundle must survive GC"
    );
    assert!(
        staged_r3.dir.is_dir(),
        "MRU unreferenced bundle must survive LRU GC"
    );
    assert!(
        !worker_v1_dir.exists(),
        "oldest unreferenced bundle must be evicted"
    );
    assert!(!stale_staging.exists());

    // Fail-closed SHA-256 tamper detection on r3: corrupt 1 byte and reseal 0555.
    let r3_kernel = staged_r3.dir.join("artifacts/vmlinux");
    fs::set_permissions(&staged_r3.dir, fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(
        staged_r3.dir.join("artifacts"),
        fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::set_permissions(&r3_kernel, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&r3_kernel, b"CORRUPTED-KERNEL").unwrap();
    fs::set_permissions(&r3_kernel, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(
        staged_r3.dir.join("artifacts"),
        fs::Permissions::from_mode(0o555),
    )
    .unwrap();
    fs::set_permissions(&staged_r3.dir, fs::Permissions::from_mode(0o555)).unwrap();

    let tamper_err = cache
        .verify_bundle(&staged_r3.sha256)
        .expect_err("tampered bundle must fail SHA-256 verification");
    assert!(
        tamper_err
            .to_string()
            .contains("SHA-256 verification failed"),
        "unexpected tamper error: {tamper_err}"
    );
    assert!(
        cache
            .stage_runtime_root(&rt_r3, Some(&rt_r3.join("cw")))
            .is_err(),
        "staging against a tampered cache directory must fail closed"
    );

    // Fail-closed path validation checks.
    assert!(cache.bundle_dir("../etc/passwd").is_err());
    assert!(cache.bundle_dir("short").is_err());
    assert!(
        cache
            .resolve_verified_artifact(
                state_v2.guest_runtime_sha256(),
                Path::new("../escape"),
                false
            )
            .is_err()
    );
    assert!(
        cache
            .resolve_verified_artifact(
                state_v2.guest_runtime_sha256(),
                Path::new("/etc/hosts"),
                false
            )
            .is_err()
    );
}

#[cfg(feature = "hosted-guest")]
#[test]
fn worker_supervisor_ipc_structs_forward_and_backward_compatible() {
    use std::collections::BTreeMap;
    use std::net::{Ipv4Addr, SocketAddrV4};

    use codewire_local_vmm::cloud_hypervisor::DiskRateLimiter;
    use codewire_local_vmm::pod_runtime::metal_guest::{
        GOLDEN_SNAPSHOT_SCHEMA_VERSION, GoldenSnapshotManifest, MetalCustomOciImage,
        MetalHostedConfidentialSpec, MetalHostedGuestConfig, MetalHostedStandbySpec,
        MetalHostedVmSpec, MetalOciPullSpec, MetalWarmOciPullSpec,
    };

    // 1. Default-false optional fields MUST be omitted on the wire so older
    //    supervisors deployed before this PR never hit `deny_unknown_fields`
    //    and fall back to a 6.8 s cold boot.
    let cfg = MetalHostedGuestConfig {
        runtime_root: PathBuf::from("/var/lib/cw-metal-worker/runtime-cache/aaa"),
        cw_binary: PathBuf::from("/var/lib/cw-metal-worker/runtime-cache/aaa/cw"),
        image_disk_dir: PathBuf::from("/image"),
        workspace_image: "ghcr.io/codewiresh/workspace:latest".to_owned(),
        image_disk_id: "disk-1".to_owned(),
        image_disk_build_id: "build-1".to_owned(),
        platform_peers: vec![SocketAddrV4::new(Ipv4Addr::new(10, 44, 0, 10), 8089)],
        binding_tls_roots_dir: PathBuf::from("/etc/codewire/binding-roots"),
        hosted_env: BTreeMap::new(),
        oci_mirror_addr: None,
        pre_admitted_runtime: None,
        inline_binding_pubkey: None,
        disk_rate_limiter: Some(DiskRateLimiter {
            bw_bytes_per_sec: 600 * 1024 * 1024,
            bw_one_time_burst: 600 * 1024 * 1024,
            ops_per_sec: 20_000,
            ops_one_time_burst: 20_000,
            refill_time_ms: 100,
        }),
        hotplug_volumes_dir: None,
        host_tailnet_enabled: false,
        use_wirevm: false,
    };
    let cfg_json = serde_json::to_string(&cfg).unwrap();
    assert!(!cfg_json.contains("use_wirevm"));
    assert!(!cfg_json.contains("host_tailnet_enabled"));

    // 2. Injecting future unknown optional fields into EVERY worker<->supervisor
    //    IPC struct must deserialize cleanly (forward compatibility).
    let mut cfg_val: serde_json::Value = serde_json::from_str(&cfg_json).unwrap();
    cfg_val["future_vmm_knob"] = serde_json::json!("zero_copy_v2");
    cfg_val["disk_rate_limiter"]["future_burst_mode"] = serde_json::json!(true);
    let decoded_cfg: MetalHostedGuestConfig =
        serde_json::from_value(cfg_val).expect("MetalHostedGuestConfig must accept unknown fields");
    assert_eq!(decoded_cfg.workspace_image, cfg.workspace_image);

    let vm_spec = MetalHostedVmSpec {
        engine_root: PathBuf::from("/var/lib/cw-metal-worker/r/w1"),
        vm_id: "vm-1".to_owned(),
        claim_uid: "claim-1".to_owned(),
        vcpus: 2,
        memory_mib: 2048,
        disk_gib: 32,
        daemon_token: "dtok".to_owned(),
        egress_token: "etok".to_owned(),
        custom_image: None,
        restore_generation: None,
        inline_binding: None,
        workspace_block_device: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
        pre_resized_state_disk: false,
    };
    let vm_spec_json = serde_json::to_string(&vm_spec).unwrap();
    assert!(!vm_spec_json.contains("nested_kvm"));
    assert!(!vm_spec_json.contains("pre_resized_state_disk"));
    assert!(!vm_spec_json.contains("custom_image"));
    let mut vm_spec_val: serde_json::Value = serde_json::from_str(&vm_spec_json).unwrap();
    vm_spec_val["future_activate_hint"] = serde_json::json!("inline_fast_path");
    let decoded_spec: MetalHostedVmSpec =
        serde_json::from_value(vm_spec_val).expect("MetalHostedVmSpec must accept unknown fields");
    assert_eq!(decoded_spec.vm_id, "vm-1");

    let standby = MetalHostedStandbySpec {
        engine_root: PathBuf::from("/var/lib/cw-metal-worker/r/w2"),
        vcpus: 1,
        memory_mib: 1024,
        disk_gib: 32,
        custom_image: Some(MetalCustomOciImage {
            image_ref: "docker.io/library/ubuntu:24.04".to_owned(),
            image_disk_dir: PathBuf::from("/tmp/img"),
            erofs_layer_disks: Vec::new(),
        }),
        standby_claim_uid: None,
        workspace_block_device: None,
        nested_kvm: false,
        extra_volumes: Vec::new(),
    };
    let mut standby_val = serde_json::to_value(&standby).unwrap();
    standby_val["future_standby_field"] = serde_json::json!(123);
    standby_val["custom_image"]["future_oci_meta"] = serde_json::json!("v2");
    let decoded_standby: MetalHostedStandbySpec = serde_json::from_value(standby_val)
        .expect("MetalHostedStandbySpec must accept unknown fields");
    assert_eq!(decoded_standby.vcpus, 1);

    let conf = MetalHostedConfidentialSpec {
        engine_root: PathBuf::from("/var/lib/cw-metal-worker/r/c1"),
        vm_id: "vm-conf-1".to_owned(),
        claim_uid: "claim-c1".to_owned(),
        vcpus: 2,
        memory_mib: 2048,
        disk_gib: 32,
        daemon_token: "dtok".to_owned(),
        egress_token: "etok".to_owned(),
        init_data_path: PathBuf::from("/tmp/init_data.toml"),
        host_data_hex: "0".repeat(64),
        workspace_block_device: None,
    };
    let mut conf_val = serde_json::to_value(&conf).unwrap();
    conf_val["future_sev_policy"] = serde_json::json!("strict");
    let decoded_conf: MetalHostedConfidentialSpec = serde_json::from_value(conf_val)
        .expect("MetalHostedConfidentialSpec must accept unknown fields");
    assert_eq!(decoded_conf.vm_id, "vm-conf-1");

    let oci_pull = MetalOciPullSpec {
        engine_root: PathBuf::from("/tmp/p1"),
        image_reference: "ubuntu:24.04".to_owned(),
        pod_uid: uuid::Uuid::nil(),
        egress_token: "tok".to_owned(),
        vcpus: 2,
        memory_mib: 2048,
        target_directory: PathBuf::from("/tmp/out"),
        erofs_enabled: false,
        erofs_cached_layers: Vec::new(),
        erofs_allowed_upload_keys: None,
    };
    let mut oci_val = serde_json::to_value(&oci_pull).unwrap();
    oci_val["future_pull_opt"] = serde_json::json!(true);
    let _: MetalOciPullSpec =
        serde_json::from_value(oci_val).expect("MetalOciPullSpec must accept unknown fields");

    let warm_pull = MetalWarmOciPullSpec {
        engine_root: PathBuf::from("/tmp/wp1"),
        vcpus: 2,
        memory_mib: 2048,
    };
    let mut wp_val = serde_json::to_value(&warm_pull).unwrap();
    wp_val["future_warm_pull_opt"] = serde_json::json!("ok");
    let _: MetalWarmOciPullSpec =
        serde_json::from_value(wp_val).expect("MetalWarmOciPullSpec must accept unknown fields");

    let golden = GoldenSnapshotManifest {
        schema_version: GOLDEN_SNAPSHOT_SCHEMA_VERSION,
        key: "k1".to_owned(),
        vcpus: 1,
        memory_mib: 1024,
        disk_gib: 32,
        workspace_image: "img".to_owned(),
        checkpoint_id: uuid::Uuid::nil(),
        source_environment_id: uuid::Uuid::nil(),
        source_generation: 1,
        config_sha256: "a".repeat(64),
        state_sha256: "b".repeat(64),
        memory_bytes: 1024,
        setup_disk_bytes: None,
        vmm_sha256: "c".repeat(64),
        unified_disk: true,
        cw_runtime_catalog_generation: None,
        daemon_vsock_port: 7785,
        image_disk: None,
        prebooted_claim_uid: None,
        dm_thin_backed: false,
        state_bytes: None,
    };
    let mut golden_val = serde_json::to_value(&golden).unwrap();
    golden_val["future_golden_field"] = serde_json::json!("v5");
    let _: GoldenSnapshotManifest = serde_json::from_value(golden_val)
        .expect("GoldenSnapshotManifest must accept unknown fields");
}

#[test]
fn holder_bridge_renegotiates_protocol_capabilities_and_sha256_on_reconnect() {
    use codewire_metal_holder::protocol::VmStatusResponse;

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("hotswap-reneg.sock");
    let sha_v1 = "1".repeat(64);
    let sha_v2 = "2".repeat(64);

    // Phase 1: v1 holder supports MemoryTelemetry only (NO VmStatus, NO VmEgressShaping).
    let pong_v1 = serde_json::json!({
        "op": "pong",
        "payload": {
            "protocol_version": PROTOCOL_VERSION,
            "min_protocol_version": 1,
            "max_protocol_version": PROTOCOL_VERSION,
            "binary_sha256": sha_v1,
            "capabilities": ["memory_telemetry"],
            "holder_pid": 1001,
            "uptime_secs": 10,
            "live_vms": 0,
            "ready": true
        }
    });
    let (_stats_v1, stop_v1, handle_v1) = spawn_mock_holder(sock.clone(), pong_v1, false);

    let bridge = HolderBridge::connect(sock.clone()).expect("connect to v1 holder");
    assert_eq!(
        bridge.holder_binary_sha256().as_deref(),
        Some(sha_v1.as_str())
    );
    assert!(bridge.supports_capability(HolderCapability::MemoryTelemetry));
    assert!(!bridge.supports_capability(HolderCapability::VmStatus));
    assert!(!bridge.supports_capability(HolderCapability::VmEgressShaping));

    // Tear down v1 holder and bind v2 holder on the same socket path with new
    // binary_sha256, gained VmStatus + VmEgressShaping, and dropped MemoryTelemetry.
    stop_v1.store(true, Ordering::Release);
    handle_v1.join().unwrap();
    let _ = fs::remove_file(&sock);

    let stop_v2 = Arc::new(AtomicBool::new(false));
    let v2_telemetry_calls = Arc::new(AtomicUsize::new(0));
    let v2_listener = UnixListener::bind(&sock).expect("bind v2 mock holder");
    v2_listener.set_nonblocking(true).unwrap();
    let stop_v2_bg = Arc::clone(&stop_v2);
    let v2_tel_bg = Arc::clone(&v2_telemetry_calls);
    let sha_v2_bg = sha_v2.clone();
    let handle_v2 = thread::spawn(move || {
        let pong_v2 = serde_json::json!({
            "op": "pong",
            "payload": {
                "protocol_version": PROTOCOL_VERSION,
                "min_protocol_version": 1,
                "max_protocol_version": PROTOCOL_VERSION,
                "binary_sha256": sha_v2_bg,
                "capabilities": ["vm_status", "vm_egress_shaping"],
                "holder_pid": 2002,
                "uptime_secs": 1,
                "live_vms": 0,
                "ready": true
            }
        });
        while !stop_v2_bg.load(Ordering::Acquire) {
            match v2_listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let pong = pong_v2.clone();
                    let tel = Arc::clone(&v2_tel_bg);
                    thread::spawn(move || {
                        while let Ok(Some((payload, _))) = recv_frame_with_fds(stream.as_fd()) {
                            let val: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                            let op = val.get("op").and_then(|v| v.as_str()).unwrap_or("");
                            let reply_bytes = match op {
                                "ping" => serde_json::to_vec(&pong).unwrap(),
                                "adopt_inventory" => {
                                    serde_json::to_vec(&HolderResponse::AdoptInventory(
                                        AdoptInventoryResponse { vms: Vec::new() },
                                    ))
                                    .unwrap()
                                }
                                "vm_status" => serde_json::to_vec(&HolderResponse::VmStatus(
                                    VmStatusResponse {
                                        vm_id: "vm-reneg".to_owned(),
                                        alive: true,
                                        supervisor_alive: true,
                                        launcher_alive: None,
                                        ch_pid: None,
                                        ch_start_ticks: None,
                                        uid: Some(200_000),
                                    },
                                ))
                                .unwrap(),
                                "get_memory_telemetry" => {
                                    tel.fetch_add(1, Ordering::Relaxed);
                                    unsupported_reply(op, false)
                                }
                                other => unsupported_reply(other, false),
                            };
                            if send_frame_with_fds(stream.as_fd(), &reply_bytes, &[]).is_err() {
                                break;
                            }
                        }
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    // Drop the old client connection (simulating peer disconnect across hot-swap)
    // and trigger reconnect via `get_memory_telemetry()`: reconnect MUST
    // re-negotiate, update `self.negotiated` atomically, and refuse to send
    // `get_memory_telemetry` to v2 because v2 dropped that capability.
    bridge.close();
    let err = bridge
        .get_memory_telemetry()
        .expect_err("dropped capability must fail closed after reconnect re-negotiation");
    assert!(
        err.to_string().contains("unsupported"),
        "expected unsupported error, got: {err}"
    );
    assert_eq!(
        v2_telemetry_calls.load(Ordering::Relaxed),
        0,
        "re-negotiated bridge must not send dropped capability RPC to v2"
    );
    assert_eq!(
        bridge.holder_binary_sha256().as_deref(),
        Some(sha_v2.as_str()),
        "holder_binary_sha256 must update atomically on reconnect"
    );
    assert!(!bridge.supports_capability(HolderCapability::MemoryTelemetry));
    assert!(bridge.supports_capability(HolderCapability::VmStatus));
    assert!(bridge.supports_capability(HolderCapability::VmEgressShaping));

    // Newly gained VmStatus capability works immediately after reconnect.
    let status = bridge
        .vm_status("vm-reneg")
        .expect("VmStatus must succeed after reconnect re-negotiation");
    assert!(status.alive);

    // Phase 3: Downgrade/restart to legacy v1 holder without capabilities or
    // binary_sha256 -> reconnect must update protocol_version=1 and clear sha256.
    stop_v2.store(true, Ordering::Release);
    handle_v2.join().unwrap();
    let _ = fs::remove_file(&sock);

    let legacy_pong = serde_json::json!({
        "op": "pong",
        "payload": {
            "protocol_version": 1,
            "holder_pid": 3003,
            "uptime_secs": 2,
            "live_vms": 0,
            "ready": true
        }
    });
    let (_stats_v3, stop_v3, handle_v3) = spawn_mock_holder(sock, legacy_pong, true);
    bridge.close();
    let _ = bridge
        .adopt_inventory()
        .expect("adopt_inventory triggers reconnect to legacy v1 holder");
    let neg_v3 = bridge.negotiated_protocol();
    assert_eq!(neg_v3.protocol_version, 1);
    assert!(neg_v3.legacy_v1_holder);
    assert_eq!(bridge.holder_binary_sha256(), None);
    assert!(neg_v3.capabilities.is_empty());

    stop_v3.store(true, Ordering::Release);
    handle_v3.join().unwrap();
}
