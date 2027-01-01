//! Contract and security-boundary tests for AMD SEV-SNP confidential VMs on
//! `cw-metal-worker` (#8399 Slice 1).

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use codewire_metal_worker::admission::{
    AdmissionMetrics, AdmissionResult, InMemoryAuditSink, VmAdmissionGate, VmAdmissionPolicy,
    VmAdmissionRequest,
};
use codewire_metal_worker::cgroup::{CgroupHandle, InMemoryCgroupManager};
use codewire_metal_worker::confidential::{
    CONFIDENTIAL_WORKSPACE_DISK_SERIAL, ConfidentialLaunchSpec, ConfidentialVmmSpec,
    INIT_DATA_DISK_FILENAME, INIT_DATA_DISK_HEADER_LEN, INIT_DATA_DISK_MAGIC,
    INIT_DATA_DISK_SECTOR_BYTES, INIT_DATA_DISK_SERIAL, SEV_SNP_FW_CFG_VALUE,
    SEV_SNP_PLATFORM_VALUE,
};
use codewire_metal_worker::error::WorkerError;
use codewire_metal_worker::manager::{MetalVmManager, WorkerConfig};
use codewire_metal_worker::migration::{QuiesceAndFenceRequest, TransferMigrationRequest};
use codewire_metal_worker::netns::InMemoryNetnsManager;
use codewire_metal_worker::server::{ServerState, build_router};
use codewire_metal_worker::types::{
    CreateVmRequest, LaunchMode, METAL_TUNNEL_PROTOCOL, NodeCapacity, SnapshotVmRequest, VmPhase,
    VmResources,
};
use codewire_metal_worker::uid_pool::UidSlot;
use codewire_metal_worker::vmm::{
    CloudHypervisorArgs, DiskIoLimits, InProcessVmmBackend, VmmLaunchSpec,
};
use codewire_vmm_guest_probe::hosted_control::SignedInlineBinding;
use tower::ServiceExt as _;

const TEST_INIT_DATA: &str =
    "version = \"0.1.0\"\nalgorithm = \"sha256\"\n[data]\n\"environment_id\" = \"env-conf-1\"\n";

fn test_config(root: &std::path::Path) -> WorkerConfig {
    WorkerConfig {
        node_name: "metal-snp-01".into(),
        state_root: root.join("state"),
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        snapshot_root: root.join("snapshots"),
        total_vcpus: 32,
        total_memory_mib: 65_536,
        max_vms: 64,
        uid_base: 200_000,
    }
}

fn confidential_create_req(vm_id: &str) -> CreateVmRequest {
    let conf = ConfidentialLaunchSpec::from_init_data(TEST_INIT_DATA.to_owned(), None)
        .expect("test fixture");
    CreateVmRequest {
        vm_id: vm_id.into(),
        environment_id: "env-conf-1".into(),
        organization_id: "org-conf-1".into(),
        claim_uid: "claim-conf-1".into(),
        operation_generation: 1,
        resources: VmResources {
            vcpus: 2,
            memory_mib: 2048,
            disk_gib: 20,
        },
        launch_mode: LaunchMode::ColdBoot,
        daemon_token: "cwmv2.daemon.conf.secret".into(),
        egress_token: "cwmv2.egress.conf.secret".into(),
        sandbox_api_token: None,
        image_digest: None,
        image_ref: None,
        virtual_ip: None,
        tenant_vni: None,
        migration_epoch: None,
        dedicated_cpu: false,
        inline_binding: None,
        confidential: Some(conf),
        nested_kvm: false,
        volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

fn sample_conf_vmm_spec(launch_mode: LaunchMode) -> VmmLaunchSpec {
    let conf = ConfidentialLaunchSpec::from_init_data(TEST_INIT_DATA.to_owned(), None)
        .expect("test fixture");
    VmmLaunchSpec {
        vm_id: "sandbox-conf-1".into(),
        vm_state_dir: PathBuf::from("/var/lib/cw-metal-worker/vms/sandbox-conf-1"),
        uid_slot: UidSlot {
            slot_index: 0,
            uid: 200_000,
            gid: 200_000,
        },
        resources: VmResources {
            vcpus: 2,
            memory_mib: 4096,
            disk_gib: 20,
        },
        launch_mode,
        kernel_path: PathBuf::from("/opt/codewire/vmlinux"),
        disk_path: PathBuf::from("/var/lib/cw-metal-worker/vms/sandbox-conf-1/disk.raw"),
        snapshot_dir: None,
        netns_path: Some(PathBuf::from(
            "/var/lib/cw-metal-worker/netns/cw-vm-sandbox-conf-1",
        )),
        cgroup_path: None,
        image_ref: None,
        restore_generation: None,
        inline_binding: None,
        confidential: Some(ConfidentialVmmSpec {
            igvm_path: PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm"),
            host_data_hex: conf.host_data_hex,
            init_data_disk_path: PathBuf::from(
                "/var/lib/cw-metal-worker/vms/sandbox-conf-1/init_data.raw",
            ),
        }),
        nested_kvm: false,
        extra_volumes: Vec::new(),
        vmm_backend: Default::default(),
    }
}

#[test]
fn cloud_hypervisor_sev_snp_args_enforce_mandatory_and_forbidden_flags() {
    let spec = sample_conf_vmm_spec(LaunchMode::ColdBoot);
    let built = CloudHypervisorArgs::build(PathBuf::from("/usr/bin/ch").as_path(), &spec)
        .expect("valid confidential SEV-SNP args");

    assert!(
        built
            .args
            .windows(2)
            .any(|w| w[0] == "--platform" && w[1] == SEV_SNP_PLATFORM_VALUE)
    );
    assert!(
        built
            .args
            .windows(2)
            .any(|w| w[0] == "--igvm" && w[1] == "/opt/codewire/runtime/artifacts/stage0.igvm")
    );
    assert!(
        built
            .args
            .windows(2)
            .any(|w| w[0] == "--fw-cfg-config" && w[1] == SEV_SNP_FW_CFG_VALUE)
    );
    assert!(built.args.windows(2).any(|w| w[0] == "--host-data"));
    assert!(
        built
            .args
            .windows(2)
            .any(|w| w[0] == "--cpus" && w[1] == "boot=2,max=2")
    );
    assert!(
        built
            .args
            .windows(2)
            .any(|w| w[0] == "--memory" && w[1] == "size=4096M,shared=off,mergeable=off")
    );
    assert!(
        built
            .args
            .windows(2)
            .any(|w| w[0] == "--seccomp" && w[1] == "true")
    );
    assert!(built.args.iter().any(|a| a == "--landlock"));
    assert!(!built.args.iter().any(|a| a == "--landlock-rules"));
    assert!(!built.args.iter().any(|a| a == "--restore"));
    assert!(!built.args.iter().any(|a| a == "--fs"));
    assert!(!built.args.iter().any(|a| a == "--balloon"));

    assert!(built.args.windows(2).any(|w| {
        w[0] == "--disk"
            && w[1].contains("direct=on")
            && w[1].contains(&format!("serial={CONFIDENTIAL_WORKSPACE_DISK_SERIAL}"))
            && w[1].contains("bw_size=")
    }));
    assert!(built.args.windows(2).any(|w| {
        w[0] == "--disk"
            && w[1].contains("readonly=on")
            && w[1].contains(&format!("serial={INIT_DATA_DISK_SERIAL}"))
    }));

    // Non-ColdBoot modes are unconditionally refused for SEV-SNP.
    for forbidden_mode in [
        LaunchMode::GoldenSnapshotFork {
            snapshot_id: "golden-1".into(),
        },
        LaunchMode::ReceiveMigration,
        LaunchMode::UffdLazyWake {
            snapshot_id: "golden-1".into(),
            peer_worker_url: None,
            r2_source: None,
        },
    ] {
        let bad_spec = sample_conf_vmm_spec(forbidden_mode);
        assert!(
            CloudHypervisorArgs::build(PathBuf::from("/usr/bin/ch").as_path(), &bad_spec).is_err()
        );
    }

    // Mutating built args to add forbidden flags fails validate_guardrails.
    for forbidden in ["--landlock-rules", "--restore", "--fs", "--balloon"] {
        let mut tampered = built.clone();
        tampered.args.push(forbidden.to_owned());
        assert!(tampered.validate_guardrails().is_err());
    }
}

#[tokio::test]
async fn non_sev_snp_node_advertises_false_and_rejects_confidential_create() {
    let tmp = tempfile::tempdir().expect("test fixture");
    let vmm = Arc::new(InProcessVmmBackend::new());
    let manager = MetalVmManager::new(
        test_config(tmp.path()),
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .expect("test fixture");

    assert!(!manager.capacity().sev_snp_capable);

    let err = manager
        .create_vm(confidential_create_req("sandbox-conf-deny"))
        .await
        .expect_err("non-SNP node must reject confidential create");
    assert!(matches!(
        err,
        WorkerError::AdmissionDenied {
            reason: "confidential_unsupported_on_node",
            ..
        }
    ));
}

#[tokio::test]
async fn sev_snp_node_stages_init_data_enforces_lifecycle_and_tunnel_gates() {
    let tmp = tempfile::tempdir().expect("test fixture");
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);

    let cfg = test_config(tmp.path());
    let manager = Arc::new(
        MetalVmManager::new(
            cfg.clone(),
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .expect("test fixture")
        .with_cpu_burst_max_vcpus(8)
        .with_igvm_path(PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm")),
    );

    let cap: NodeCapacity = manager.capacity();
    assert!(cap.sev_snp_capable);

    // Reject tampered host_data_hex, host OCI pull, non-ColdBoot, and inline_binding.
    let mut bad_digest = confidential_create_req("sandbox-bad-digest");
    bad_digest
        .confidential
        .as_mut()
        .expect("test fixture")
        .init_data_toml
        .push('!');
    assert!(manager.create_vm(bad_digest).await.is_err());

    let mut bad_oci = confidential_create_req("sandbox-bad-oci");
    bad_oci.image_ref = Some("ubuntu:24.04".into());
    assert!(manager.create_vm(bad_oci).await.is_err());

    let mut bad_mode = confidential_create_req("sandbox-bad-mode");
    bad_mode.launch_mode = LaunchMode::GoldenSnapshotFork {
        snapshot_id: "golden-1".into(),
    };
    assert!(manager.create_vm(bad_mode).await.is_err());

    let mut bad_inline = confidential_create_req("sandbox-bad-inline");
    bad_inline.inline_binding = Some(SignedInlineBinding {
        environment_id: "env-conf-1".into(),
        pod_uid: "claim-conf-1".into(),
        operation_generation: 1,
        daemon_credential: "secret".into(),
        projection_selection_sha256: String::new(),
        managed_credential_clients: String::new(),
        working_directory: "/workspace".into(),
        server_url: "https://example.invalid".into(),
        interception: false,
        has_defaults: false,
        defaults_environment: std::collections::BTreeMap::new(),
        git_email: None,
        git_name: None,
        migration_epoch: 1,
        binding_token_sha256: "0".repeat(64),
        issued_at_unix_secs: 0,
        expires_at_unix_secs: 60,
        signature_hex: "0".repeat(128),
    });
    assert!(manager.create_vm(bad_inline).await.is_err());

    // Valid confidential create succeeds with no CPU burst and staged 0400 CWINITD1 disk.
    let rec = manager
        .create_vm(confidential_create_req("sandbox-conf-ok"))
        .await
        .expect("create confidential VM on SNP node");
    assert!(rec.confidential);
    assert_eq!(rec.phase, VmPhase::Running);
    assert_eq!(
        rec.burst_vcpus, None,
        "SEV-SNP VMs must never receive dynamic CPU burst overcommit"
    );

    let init_data_path = tmp
        .path()
        .join("state/vms/sandbox-conf-ok")
        .join(INIT_DATA_DISK_FILENAME);
    let raw_disk = fs::read(&init_data_path).expect("staged init_data.raw");
    assert_eq!(raw_disk.len() % INIT_DATA_DISK_SECTOR_BYTES, 0);
    assert_eq!(&raw_disk[..8], &INIT_DATA_DISK_MAGIC);
    let payload_len =
        u32::from_le_bytes(raw_disk[8..12].try_into().expect("test fixture")) as usize;
    assert_eq!(
        &raw_disk[INIT_DATA_DISK_HEADER_LEN..INIT_DATA_DISK_HEADER_LEN + payload_len],
        TEST_INIT_DATA.as_bytes()
    );
    let mode = fs::metadata(&init_data_path)
        .expect("test fixture")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o400);

    // Fail-closed lifecycle gates: suspend, resume, snapshot, hibernate restore-gen, live migration.
    assert!(manager.suspend_vm("sandbox-conf-ok").await.is_err());
    assert!(manager.resume_vm("sandbox-conf-ok").await.is_err());
    assert!(
        manager
            .snapshot_vm(
                "sandbox-conf-ok",
                SnapshotVmRequest {
                    snapshot_id: "snap-conf-1".into(),
                },
            )
            .await
            .is_err()
    );
    assert!(
        manager
            .set_restore_generation("sandbox-conf-ok", Some(1))
            .is_err()
    );
    assert!(
        manager
            .transfer_migration_source(
                "sandbox-conf-ok",
                TransferMigrationRequest {
                    migration_id: "mig-1".into(),
                    expected_epoch: 1,
                    destination_url: "unix:/tmp/mig.sock".into(),
                    stream_key_hex: None,
                    disk_destination_url: None,
                },
            )
            .await
            .is_err()
    );
    assert!(
        manager
            .quiesce_and_fence_source(
                "sandbox-conf-ok",
                QuiesceAndFenceRequest {
                    migration_id: "mig-1".into(),
                    expected_epoch: 1,
                    target_node: "metal-snp-02".into(),
                },
            )
            .await
            .is_err()
    );

    // Direct host SSH vsock tunnel is refused on confidential VMs across BOTH
    // HTTP/1.1 Upgrade (/connect/ssh) and HTTP/2 multiplexed (/tunnel/ssh),
    // as well as any non-control tunnel target.
    let app = build_router(ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new("test-token".into()),
    });
    for (method, uri, with_upgrade) in [
        ("GET", "/v1/vms/sandbox-conf-ok/connect/ssh", true),
        ("GET", "/v1/vms/sandbox-conf-ok/connect/other", true),
        ("POST", "/v1/vms/sandbox-conf-ok/tunnel/ssh", false),
        ("POST", "/v1/vms/sandbox-conf-ok/tunnel/other", false),
    ] {
        let mut builder = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer test-token");
        if with_upgrade {
            builder = builder.header(header::UPGRADE, METAL_TUNNEL_PROTOCOL);
        }
        let resp = app
            .clone()
            .oneshot(builder.body(Body::empty()).expect("test fixture"))
            .await
            .expect("test fixture");
        assert_eq!(
            resp.status(),
            StatusCode::BAD_REQUEST,
            "{method} {uri} must fail closed for confidential VMs"
        );
    }

    // stop_vm -> POST /v1/vms/{vm_id}/start with fresh RVPS-authorized
    // ConfidentialLaunchSpec re-stages CWINITD1 with the new host_data_hex.
    let stopped = manager
        .stop_vm("sandbox-conf-ok")
        .await
        .expect("test fixture");
    assert_eq!(stopped.phase, VmPhase::Stopped);
    assert!(stopped.confidential);

    let fresh_toml =
        "version = \"0.1.0\"\nalgorithm = \"sha256\"\n[data]\nboot = \"restart-2\"\n".to_string();
    let fresh_spec = ConfidentialLaunchSpec::from_init_data(fresh_toml.clone(), None)
        .expect("fresh confidential spec");
    let start_req = codewire_metal_worker::types::StartVmRequest {
        confidential: Some(fresh_spec.clone()),
    };
    let start_dbg = format!("{start_req:?}");
    assert!(!start_dbg.contains("restart-2"));
    assert!(!start_dbg.contains(&fresh_spec.host_data_hex));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/vms/sandbox-conf-ok/start")
                .header(header::AUTHORIZATION, "Bearer test-token")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&start_req).expect("serialize StartVmRequest"),
                ))
                .expect("test fixture"),
        )
        .await
        .expect("test fixture");
    assert_eq!(resp.status(), StatusCode::OK);
    let restarted: codewire_metal_worker::types::VmRecord = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 64 * 1024)
            .await
            .expect("read body"),
    )
    .expect("decode VmRecord");
    assert_eq!(restarted.phase, VmPhase::Running);
    assert!(restarted.confidential);

    let restaged_bytes = std::fs::read(
        cfg.state_root
            .join("vms")
            .join("sandbox-conf-ok")
            .join(INIT_DATA_DISK_FILENAME),
    )
    .expect("read restaged init_data.raw");
    let restaged_len =
        u32::from_le_bytes(restaged_bytes[8..12].try_into().expect("u32 len")) as usize;
    assert_eq!(
        &restaged_bytes[12..12 + restaged_len],
        fresh_toml.as_bytes(),
        "POST /start with fresh ConfidentialLaunchSpec must re-stage CWINITD1"
    );

    // destroy_vm leaves zero staged init_data or confidential workspace residue on host.
    manager
        .destroy_vm("sandbox-conf-ok")
        .await
        .expect("destroy confidential VM");
    assert!(
        !cfg.state_root.join("vms").join("sandbox-conf-ok").exists(),
        "destroy_vm must remove per-VM state directory and staged init_data with zero residue"
    );
}

#[test]
fn admission_gate_audits_and_counts_confidential_denials() {
    let tmp = tempfile::tempdir().expect("test fixture");
    let cfg = test_config(tmp.path());
    let policy = VmAdmissionPolicy::from_worker_config(&cfg, false).with_sev_snp_capable(false);
    let metrics = Arc::new(AdmissionMetrics::new().expect("test fixture"));
    let sink = Arc::new(InMemoryAuditSink::default());
    let gate = VmAdmissionGate::with_sink(policy, Arc::clone(&metrics), Arc::clone(&sink) as _);

    let mut spec = sample_conf_vmm_spec(LaunchMode::ColdBoot);
    spec.vm_state_dir = cfg.state_root.join("vms").join(&spec.vm_id);
    spec.disk_path = spec.vm_state_dir.join("disk.raw");
    spec.confidential
        .as_mut()
        .expect("test fixture")
        .init_data_disk_path = spec.vm_state_dir.join(INIT_DATA_DISK_FILENAME);
    let cgroup = CgroupHandle {
        path: PathBuf::from("/sys/fs/cgroup/cw-metal-worker/sandbox-conf-1"),
        cpu_quota_us: 200_000,
        cpu_period_us: 100_000,
        memory_max_bytes: codewire_metal_worker::cgroup::cgroup_memory_max_bytes(4096),
        pids_max: 256,
    };
    let req = VmAdmissionRequest::for_launch(
        &cfg.node_name,
        "org-conf-1",
        &spec,
        &cgroup,
        DiskIoLimits::default(),
        CloudHypervisorArgs::derive_confinement_posture(
            std::path::Path::new("/usr/bin/cloud-hypervisor"),
            &spec,
            Some(DiskIoLimits::default()),
        ),
    );

    let err = gate
        .admit(&req)
        .expect_err("non-SNP policy must deny confidential launch");
    assert!(matches!(
        err,
        WorkerError::AdmissionDenied {
            reason: "confidential_unsupported_on_node",
            ..
        }
    ));
    assert_eq!(
        metrics.count(AdmissionResult::Deny, "confidential_unsupported_on_node"),
        1
    );
    assert_eq!(sink.events().len(), 1);
    assert_eq!(sink.events()[0].reason, "confidential_unsupported_on_node");
}

#[tokio::test]
async fn admission_pins_igvm_path_and_lockfile_sha256_fail_closed() {
    use sha2::{Digest as _, Sha256};

    let tmp = tempfile::tempdir().expect("test fixture");
    let artifacts = tmp.path().join("runtime/artifacts");
    fs::create_dir_all(&artifacts).expect("artifacts dir");
    let kernel_path = artifacts.join("vmlinux");
    fs::write(&kernel_path, b"fake-vmlinux").expect("write kernel");
    let pinned_igvm = artifacts.join("stage0.igvm");
    let igvm_bytes = b"trusted-stage0-igvm-image-bytes";
    fs::write(&pinned_igvm, igvm_bytes).expect("write igvm");
    let expected_sha256 = {
        let digest = Sha256::digest(igvm_bytes);
        let mut hex = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        hex
    };
    let arbitrary_file = tmp.path().join("arbitrary-host-file.bin");
    fs::write(&arbitrary_file, b"arbitrary-host-file").expect("write arbitrary file");
    let symlink_igvm = artifacts.join("stage0-link.igvm");
    std::os::unix::fs::symlink(&pinned_igvm, &symlink_igvm).expect("symlink igvm");

    let mut cfg = test_config(tmp.path());
    cfg.kernel_path = kernel_path;
    let vm_state_dir = cfg.state_root.join("vms/sandbox-conf-1");
    fs::create_dir_all(&vm_state_dir).expect("vm state dir");
    let disk_path = vm_state_dir.join("disk.raw");
    fs::write(&disk_path, b"fake-disk").expect("write disk");
    let init_data_disk_path = vm_state_dir.join(INIT_DATA_DISK_FILENAME);
    fs::write(&init_data_disk_path, b"fake-init-data").expect("write init_data");

    let cgroup = CgroupHandle {
        path: PathBuf::from("/sys/fs/cgroup/cw-metal-worker/sandbox-conf-1"),
        cpu_quota_us: 200_000,
        cpu_period_us: 100_000,
        memory_max_bytes: codewire_metal_worker::cgroup::cgroup_memory_max_bytes(4096),
        pids_max: 256,
    };

    let make_req = |igvm_path: PathBuf| {
        let mut spec = sample_conf_vmm_spec(LaunchMode::ColdBoot);
        spec.vm_state_dir = vm_state_dir.clone();
        spec.kernel_path = cfg.kernel_path.clone();
        spec.disk_path = disk_path.clone();
        let conf = spec.confidential.as_mut().expect("test fixture");
        conf.igvm_path = igvm_path;
        conf.init_data_disk_path = init_data_disk_path.clone();
        let posture = CloudHypervisorArgs::derive_confinement_posture(
            std::path::Path::new("/usr/bin/cloud-hypervisor"),
            &spec,
            Some(DiskIoLimits::default()),
        );
        VmAdmissionRequest::for_launch(
            &cfg.node_name,
            "org-conf-1",
            &spec,
            &cgroup,
            DiskIoLimits::default(),
            posture,
        )
    };

    // 1. No pinned_igvm_path configured -> fail closed.
    let unpinned_gate = VmAdmissionGate::new(
        VmAdmissionPolicy::from_worker_config(&cfg, true).with_sev_snp_capable(true),
    )
    .expect("gate");
    let err = unpinned_gate
        .admit(&make_req(pinned_igvm.clone()))
        .expect_err("unpinned node must deny confidential launch");
    assert!(matches!(
        err,
        WorkerError::AdmissionDenied {
            reason: "untrusted_igvm_path",
            ..
        }
    ));

    // 2. Arbitrary host regular file -> denied even when pinned_igvm_path is set.
    let pinned_gate = VmAdmissionGate::new(
        VmAdmissionPolicy::from_worker_config(&cfg, true)
            .with_sev_snp_capable(true)
            .with_pinned_igvm_path(pinned_igvm.clone())
            .with_pinned_igvm_sha256(expected_sha256.clone()),
    )
    .expect("gate");
    let err = pinned_gate
        .admit(&make_req(arbitrary_file.clone()))
        .expect_err("arbitrary host file must be denied");
    assert!(matches!(
        err,
        WorkerError::AdmissionDenied {
            reason: "untrusted_igvm_path",
            ..
        }
    ));

    // 3. Symlink to pinned IGVM -> denied.
    let err = pinned_gate
        .admit(&make_req(symlink_igvm))
        .expect_err("symlink igvm must be denied");
    assert!(matches!(
        err,
        WorkerError::AdmissionDenied {
            reason: "untrusted_igvm_path",
            ..
        }
    ));

    // 4. Digest mismatch -> denied.
    let wrong_digest_gate = VmAdmissionGate::new(
        VmAdmissionPolicy::from_worker_config(&cfg, true)
            .with_sev_snp_capable(true)
            .with_pinned_igvm_path(pinned_igvm.clone())
            .with_pinned_igvm_sha256("f".repeat(64)),
    )
    .expect("gate");
    let err = wrong_digest_gate
        .admit(&make_req(pinned_igvm.clone()))
        .expect_err("digest mismatch must be denied");
    assert!(matches!(
        err,
        WorkerError::AdmissionDenied {
            reason: "untrusted_igvm_path",
            ..
        }
    ));

    // 5. Exact pinned path + matching SHA-256 -> admitted.
    pinned_gate
        .admit(&make_req(pinned_igvm.clone()))
        .expect("pinned IGVM with matching digest must be admitted");

    // 6. Manager rejects RPC-supplied igvm_path override outside pinned path.
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);
    let manager = MetalVmManager::new(
        cfg,
        Arc::new(InMemoryCgroupManager::default()),
        Arc::new(InMemoryNetnsManager::default()),
        vmm,
    )
    .expect("manager")
    .with_igvm_path(pinned_igvm)
    .with_igvm_sha256(expected_sha256);

    let mut rpc_override = confidential_create_req("sandbox-conf-rpc-override");
    rpc_override
        .confidential
        .as_mut()
        .expect("test fixture")
        .igvm_path = Some(arbitrary_file.display().to_string());
    let err = manager
        .create_vm(rpc_override)
        .await
        .expect_err("RPC override of igvm_path must be denied");
    assert!(matches!(
        err,
        WorkerError::AdmissionDenied {
            reason: "untrusted_igvm_path",
            ..
        }
    ));
}

#[tokio::test]
async fn confidential_start_replace_and_desired_size_enforce_fail_closed_invariants() {
    let tmp = tempfile::tempdir().expect("test fixture");
    let vmm = Arc::new(InProcessVmmBackend::new());
    vmm.set_sev_snp_capable(true);

    let cfg = test_config(tmp.path());
    let manager = Arc::new(
        MetalVmManager::new(
            cfg,
            Arc::new(InMemoryCgroupManager::default()),
            Arc::new(InMemoryNetnsManager::default()),
            vmm,
        )
        .expect("test fixture")
        .with_cpu_burst_max_vcpus(8)
        .with_igvm_path(PathBuf::from("/opt/codewire/runtime/artifacts/stage0.igvm")),
    );

    let created = manager
        .create_vm(confidential_create_req("sandbox-conf-lifecycle"))
        .await
        .expect("create confidential VM");
    assert_eq!(created.burst_vcpus, None);

    // 1. replace_vm must fail closed for confidential SEV-SNP VMs.
    let replace_err = manager
        .replace_vm(
            "sandbox-conf-lifecycle",
            codewire_metal_worker::types::ReplaceVmRequest {
                expected_incarnation_uid: created.pod_uid().to_owned(),
                support_image: None,
            },
        )
        .await
        .expect_err("confidential replace_vm must fail closed");
    assert!(matches!(replace_err, WorkerError::InvalidRequest(_)));
    assert!(replace_err.to_string().contains("confidential SEV-SNP"));

    // 2. set_desired_size must enforce SEV-SNP memory bounds as well as disk immutability.
    let mem_err = manager
        .set_desired_size(
            "sandbox-conf-lifecycle",
            codewire_metal_worker::types::SetDesiredSizeRequest {
                vcpus: 2,
                memory_mib: 131_072,
                disk_gib: 20,
            },
        )
        .expect_err("out-of-bounds SEV-SNP memory_mib must be rejected");
    assert!(matches!(mem_err, WorkerError::InvalidRequest(_)));
    assert!(mem_err.to_string().contains("confidential SEV-SNP"));

    let disk_err = manager
        .set_desired_size(
            "sandbox-conf-lifecycle",
            codewire_metal_worker::types::SetDesiredSizeRequest {
                vcpus: 2,
                memory_mib: 4096,
                disk_gib: 40,
            },
        )
        .expect_err("disk resize on confidential VM must be rejected");
    assert!(matches!(disk_err, WorkerError::InvalidRequest(_)));

    // 3. After stop_vm, starting without a fresh ConfidentialLaunchSpec must fail closed.
    let stopped = manager
        .stop_vm("sandbox-conf-lifecycle")
        .await
        .expect("stop confidential VM");
    assert_eq!(stopped.phase, VmPhase::Stopped);

    let stale_start_err = manager
        .start_vm("sandbox-conf-lifecycle")
        .await
        .expect_err("confidential start without fresh init_data must fail closed");
    assert!(matches!(stale_start_err, WorkerError::InvalidRequest(_)));
    assert!(stale_start_err.to_string().contains("confidential SEV-SNP"));

    let app = build_router(ServerState {
        manager: Arc::clone(&manager),
        auth_token: Arc::new("test-token".into()),
    });
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/vms/sandbox-conf-lifecycle/start")
                .header(header::AUTHORIZATION, "Bearer test-token")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "POST /start with empty body must fail closed for confidential VMs"
    );

    // 4. Applying valid desired CPU/RAM on restart with fresh ConfidentialLaunchSpec
    //    must keep burst_vcpus == None (no CPU burst overcommit on measured vCPUs).
    manager
        .set_desired_size(
            "sandbox-conf-lifecycle",
            codewire_metal_worker::types::SetDesiredSizeRequest {
                vcpus: 4,
                memory_mib: 4096,
                disk_gib: 20,
            },
        )
        .expect("valid confidential desired size");

    let fresh_spec = ConfidentialLaunchSpec::from_init_data(
        "version = \"0.1.0\"\nalgorithm = \"sha256\"\n[data]\nboot = \"resized-2\"\n".to_owned(),
        None,
    )
    .expect("fresh spec");
    let restarted = manager
        .start_vm_with_confidential("sandbox-conf-lifecycle", Some(fresh_spec))
        .await
        .expect("restart confidential VM with fresh init_data");
    assert_eq!(restarted.phase, VmPhase::Running);
    assert_eq!(restarted.resources.vcpus, 4);
    assert_eq!(restarted.resources.memory_mib, 4096);
    assert_eq!(
        restarted.burst_vcpus, None,
        "resized confidential SEV-SNP VM must never receive dynamic CPU burst overcommit"
    );
}
