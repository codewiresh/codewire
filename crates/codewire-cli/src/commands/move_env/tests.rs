use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use super::transfer::{
    ImportState, ImportStatus, ImportTransport, ResumeRecord, TransferConfig, TransferProgress,
    TransferRequest, check_resumable_import, execute_import_transfer, format_bytes,
    load_resume_record, resume_record_path,
};
use super::*;
use crate::presentation::{CreateEnvironmentRequest, Environment};

#[derive(Default)]
struct MockServerState {
    create_calls: usize,
    abort_calls: usize,
    complete_calls: usize,
    received_bytes: Vec<u8>,
    import_state: Option<ImportState>,
    failure_code: Option<String>,
    archive_sha256: String,
    compressed_bytes: u64,
    fail_upload_on_call: Option<(usize, String)>,
    upload_calls: usize,
    hydrate_polls_remaining: usize,
    env_polls_remaining: usize,
}

#[derive(Clone, Default)]
struct MockImportTransport {
    state: Arc<Mutex<MockServerState>>,
}

impl MockImportTransport {
    fn new(archive_bytes: &[u8]) -> Self {
        let s = MockServerState {
            archive_sha256: format!("{:x}", Sha256::digest(archive_bytes)),
            compressed_bytes: archive_bytes.len() as u64,
            ..Default::default()
        };
        Self {
            state: Arc::new(Mutex::new(s)),
        }
    }
}

impl ImportTransport for MockImportTransport {
    fn create_environment<'a>(
        &'a self,
        _org_id: &'a str,
        request: &'a CreateEnvironmentRequest,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Environment>> + 'a>>
    {
        let state = Arc::clone(&self.state);
        let name = request.name.clone();
        Box::pin(async move {
            let mut guard = state.lock().unwrap();
            guard.create_calls += 1;
            guard.import_state = Some(ImportState::Provisioning);
            Ok(Environment {
                id: "env-import-1".to_owned(),
                name,
                state: "starting".to_owned(),
                ..Default::default()
            })
        })
    }

    fn get_environment<'a>(
        &'a self,
        _org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<Environment>> + 'a>>
    {
        let state = Arc::clone(&self.state);
        let id = environment_id.to_owned();
        Box::pin(async move {
            let mut guard = state.lock().unwrap();
            let env_state = if guard.env_polls_remaining > 0 {
                guard.env_polls_remaining -= 1;
                "starting"
            } else {
                "running"
            };
            Ok(Environment {
                id,
                name: Some("app-cloud".to_owned()),
                state: env_state.to_owned(),
                ..Default::default()
            })
        })
    }

    fn get_import_status<'a>(
        &'a self,
        _org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>
    {
        let state = Arc::clone(&self.state);
        let id = environment_id.to_owned();
        Box::pin(async move {
            let mut guard = state.lock().unwrap();
            if guard.import_state == Some(ImportState::Hydrating) {
                if guard.hydrate_polls_remaining > 0 {
                    guard.hydrate_polls_remaining -= 1;
                } else if guard.failure_code.is_some() {
                    guard.import_state = Some(ImportState::Failed);
                } else {
                    guard.import_state = Some(ImportState::Completed);
                }
            }
            Ok(ImportStatus {
                environment_id: id,
                state: guard.import_state.unwrap_or(ImportState::Unspecified),
                archive_sha256: guard.archive_sha256.clone(),
                compressed_bytes: guard.compressed_bytes,
                received_bytes: guard.received_bytes.len() as u64,
                failure_code: guard.failure_code.clone(),
            })
        })
    }

    fn upload_import_part<'a>(
        &'a self,
        _org_id: &'a str,
        environment_id: &'a str,
        offset: u64,
        part_sha256: &'a str,
        data: Vec<u8>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>
    {
        let state = Arc::clone(&self.state);
        let id = environment_id.to_owned();
        let sha = part_sha256.to_owned();
        Box::pin(async move {
            let mut guard = state.lock().unwrap();
            guard.upload_calls += 1;
            if let Some((fail_at, ref msg)) = guard.fail_upload_on_call
                && guard.upload_calls == fail_at
            {
                anyhow::bail!("{msg}");
            }
            let actual_sha = format!("{:x}", Sha256::digest(&data));
            anyhow::ensure!(actual_sha == sha, "part_sha256_mismatch");
            anyhow::ensure!(
                offset == guard.received_bytes.len() as u64,
                "import_offset_mismatch"
            );
            guard.received_bytes.extend_from_slice(&data);
            guard.import_state = Some(ImportState::Uploading);
            Ok(ImportStatus {
                environment_id: id,
                state: ImportState::Uploading,
                archive_sha256: guard.archive_sha256.clone(),
                compressed_bytes: guard.compressed_bytes,
                received_bytes: guard.received_bytes.len() as u64,
                failure_code: None,
            })
        })
    }

    fn complete_import<'a>(
        &'a self,
        _org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>
    {
        let state = Arc::clone(&self.state);
        let id = environment_id.to_owned();
        Box::pin(async move {
            let mut guard = state.lock().unwrap();
            guard.complete_calls += 1;
            anyhow::ensure!(
                guard.received_bytes.len() as u64 == guard.compressed_bytes,
                "import_incomplete"
            );
            guard.import_state = Some(ImportState::Hydrating);
            Ok(ImportStatus {
                environment_id: id,
                state: ImportState::Hydrating,
                archive_sha256: guard.archive_sha256.clone(),
                compressed_bytes: guard.compressed_bytes,
                received_bytes: guard.received_bytes.len() as u64,
                failure_code: None,
            })
        })
    }

    fn abort_import<'a>(
        &'a self,
        _org_id: &'a str,
        environment_id: &'a str,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<ImportStatus>> + 'a>>
    {
        let state = Arc::clone(&self.state);
        let id = environment_id.to_owned();
        Box::pin(async move {
            let mut guard = state.lock().unwrap();
            guard.abort_calls += 1;
            guard.import_state = Some(ImportState::Aborted);
            Ok(ImportStatus {
                environment_id: id,
                state: ImportState::Aborted,
                archive_sha256: guard.archive_sha256.clone(),
                compressed_bytes: guard.compressed_bytes,
                received_bytes: guard.received_bytes.len() as u64,
                failure_code: None,
            })
        })
    }
}

fn fast_config(chunk_bytes: usize) -> TransferConfig {
    TransferConfig {
        chunk_bytes,
        poll_interval: Duration::from_millis(1),
        ready_timeout: Duration::from_secs(5),
    }
}

#[test]
fn move_target_parses_cloud_local_and_host_targets() {
    assert_eq!(MoveTarget::parse("cloud").unwrap(), MoveTarget::Cloud);
    assert_eq!(MoveTarget::parse("CLOUD").unwrap(), MoveTarget::Cloud);
    assert_eq!(MoveTarget::parse("local").unwrap(), MoveTarget::Local);
    assert_eq!(
        MoveTarget::parse("host:dev-box").unwrap(),
        MoveTarget::Host("dev-box".to_owned())
    );
    assert!(MoveTarget::parse("host:").is_err());
    assert!(MoveTarget::parse("s3").is_err());
}

#[test]
fn o1_resolve_include_home_respects_arch_defaults_and_explicit_overrides() {
    assert!(resolve_include_home(false, false, "x86_64", "x86_64"));
    assert!(!resolve_include_home(false, false, "aarch64", "x86_64"));
    assert!(resolve_include_home(true, false, "aarch64", "x86_64"));
    assert!(!resolve_include_home(false, true, "x86_64", "x86_64"));
}

#[test]
fn clap_parses_cw_move_flags_and_preserves_cw_export() {
    let cli = crate::Cli::try_parse_from([
        "cw",
        "move",
        "app",
        "--to",
        "cloud",
        "--name",
        "app-cloud",
        "--stop",
        "--dry-run",
        "--disk",
        "40",
    ])
    .unwrap();
    let crate::Command::Move(args) = cli.command else {
        panic!("expected Command::Move");
    };
    assert_eq!(args.environment.as_deref(), Some("app"));
    assert_eq!(args.to, "cloud");
    assert_eq!(args.name.as_deref(), Some("app-cloud"));
    assert!(args.stop);
    assert!(args.dry_run);
    assert!(!args.include_ssh_keys);
    assert_eq!(args.disk_gb, Some(40));

    // --include-home and --no-include-home conflict cleanly.
    assert!(
        crate::Cli::try_parse_from([
            "cw",
            "move",
            "app",
            "--to",
            "cloud",
            "--include-home",
            "--no-include-home",
        ])
        .is_err()
    );

    // Existing `cw export` stays 100% backwards-compatible.
    let export_cli = crate::Cli::try_parse_from(["cw", "export", "app", "--stdout"]).unwrap();
    assert!(matches!(export_cli.command, crate::Command::Export(_)));
}

#[test]
fn move_plan_render_sanitizes_terminal_escapes_and_shows_o2_ssh_default() {
    let plan = MovePlan {
        source_name: "app\u{1b}[2J".to_owned(),
        destination_name: "app-cloud".to_owned(),
        source_arch: "aarch64".to_owned(),
        target_arch: "x86_64".to_owned(),
        include_home: false,
        exclude_ssh_private_keys: true,
        include_mounts: false,
        stop_source: true,
        source_running: true,
        notes: vec!["Cross-architecture move".to_owned()],
    };
    let rendered = plan.render(Style::new(false, crate::output::Charset::Ascii));
    assert!(!rendered.contains('\u{1b}'));
    assert!(rendered.contains("/workspace only"));
    assert!(rendered.contains("excluded (bind an SSH key credential"));
    assert!(rendered.contains("will be stopped cleanly before capture"));
}

#[test]
fn format_bytes_formats_units_cleanly() {
    assert_eq!(format_bytes(512), "512 B");
    assert_eq!(format_bytes(2048), "2.0 KiB");
    assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MiB");
}

#[tokio::test]
async fn execute_import_transfer_streams_chunks_completes_and_waits_ready() {
    let tmp = tempfile::tempdir().unwrap();
    let op_id = Uuid::new_v4();
    let archive_path = tmp.path().join(format!("{op_id}.tar.zst"));
    let payload: Vec<u8> = (0..10_000).map(|i| (i % 251) as u8).collect();
    std::fs::write(&archive_path, &payload).unwrap();
    let archive_sha = format!("{:x}", Sha256::digest(&payload));

    let transport = MockImportTransport::new(&payload);
    {
        let mut s = transport.state.lock().unwrap();
        s.hydrate_polls_remaining = 1;
        s.env_polls_remaining = 1;
    }
    let resume_path = resume_record_path(tmp.path(), "src-1", "org-1", "app-cloud");
    let record = ResumeRecord {
        operation_id: op_id,
        source_environment_id: "src-1".to_owned(),
        org_id: "org-1".to_owned(),
        environment_id: String::new(),
        destination_name: "app-cloud".to_owned(),
        request_id: format!("move-{}", op_id.simple()),
        archive_sha256: archive_sha,
        compressed_bytes: payload.len() as u64,
        uncompressed_bytes: 20_000,
        entry_count: 42,
        include_home: true,
        exclude_ssh_private_keys: true,
        source_arch: "x86_64".to_owned(),
    };
    let create_req = CreateEnvironmentRequest {
        name: Some("app-cloud".to_owned()),
        isolation_tier: "standard".to_owned(),
        ..Default::default()
    };

    let mut events = Vec::new();
    let ready = execute_import_transfer(
        &transport,
        TransferRequest {
            org_id: "org-1",
            archive_path: &archive_path,
            resume_path: &resume_path,
            record,
            create_request: Some(&create_req),
            initial_status: None,
            config: fast_config(3_000),
        },
        |ev| events.push(ev),
    )
    .await
    .unwrap();

    assert_eq!(ready.state, "running");
    assert_eq!(ready.id, "env-import-1");
    assert!(!resume_path.exists());

    let guard = transport.state.lock().unwrap();
    assert_eq!(guard.create_calls, 1);
    assert_eq!(guard.complete_calls, 1);
    assert_eq!(guard.abort_calls, 0);
    assert_eq!(guard.received_bytes, payload);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, TransferProgress::Hydrating))
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, TransferProgress::WaitingReady))
    );
}

#[tokio::test]
async fn interrupted_upload_resumes_at_exact_offset_without_second_create() {
    let tmp = tempfile::tempdir().unwrap();
    let op_id = Uuid::new_v4();
    let archive_path = tmp.path().join(format!("{op_id}.tar.zst"));
    let payload: Vec<u8> = (0..9_000).map(|i| ((i * 7) % 251) as u8).collect();
    std::fs::write(&archive_path, &payload).unwrap();
    let archive_sha = format!("{:x}", Sha256::digest(&payload));

    let transport = MockImportTransport::new(&payload);
    // Simulate a transient network disconnect on the 2nd chunk.
    transport.state.lock().unwrap().fail_upload_on_call =
        Some((2, "connection reset by peer".to_owned()));

    let resume_path = resume_record_path(tmp.path(), "src-1", "org-1", "app-resume");
    let record = ResumeRecord {
        operation_id: op_id,
        source_environment_id: "src-1".to_owned(),
        org_id: "org-1".to_owned(),
        environment_id: String::new(),
        destination_name: "app-resume".to_owned(),
        request_id: format!("move-{}", op_id.simple()),
        archive_sha256: archive_sha,
        compressed_bytes: payload.len() as u64,
        uncompressed_bytes: 18_000,
        entry_count: 10,
        include_home: true,
        exclude_ssh_private_keys: true,
        source_arch: "x86_64".to_owned(),
    };
    let create_req = CreateEnvironmentRequest {
        name: Some("app-resume".to_owned()),
        isolation_tier: "standard".to_owned(),
        ..Default::default()
    };

    // First attempt fails after part 1 (3,000 bytes uploaded).
    let first_err = execute_import_transfer(
        &transport,
        TransferRequest {
            org_id: "org-1",
            archive_path: &archive_path,
            resume_path: &resume_path,
            record,
            create_request: Some(&create_req),
            initial_status: None,
            config: fast_config(3_000),
        },
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(first_err.to_string().contains("connection reset"));

    // Transient failure must NOT abort and MUST keep the resume record.
    {
        let guard = transport.state.lock().unwrap();
        assert_eq!(guard.create_calls, 1);
        assert_eq!(guard.abort_calls, 0);
        assert_eq!(guard.received_bytes.len(), 3_000);
    }
    assert!(load_resume_record(&resume_path).unwrap().is_some());

    // Clear the transient fault and resume.
    transport.state.lock().unwrap().fail_upload_on_call = None;
    let resumable = check_resumable_import(
        &transport,
        tmp.path(),
        "src-1",
        "org-1",
        "app-resume",
        true,
        true,
    )
    .await
    .unwrap()
    .expect("expected resumable import");
    assert_eq!(resumable.status.received_bytes, 3_000);

    let mut resumed_events = Vec::new();
    let ready = execute_import_transfer(
        &transport,
        TransferRequest {
            org_id: "org-1",
            archive_path: &archive_path,
            resume_path: &resume_path,
            record: resumable.record,
            create_request: None,
            initial_status: Some(resumable.status),
            config: fast_config(3_000),
        },
        |ev| resumed_events.push(ev),
    )
    .await
    .unwrap();

    assert_eq!(ready.state, "running");
    assert!(resumed_events.iter().any(|e| matches!(
        e,
        TransferProgress::Resuming {
            received_bytes: 3_000,
            ..
        }
    )));
    let guard = transport.state.lock().unwrap();
    assert_eq!(guard.create_calls, 1, "must not create a second sandbox");
    assert_eq!(guard.received_bytes, payload);
    assert!(!resume_path.exists());
}

#[tokio::test]
async fn fatal_upload_error_triggers_abort_import_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let op_id = Uuid::new_v4();
    let archive_path = tmp.path().join(format!("{op_id}.tar.zst"));
    let payload = b"archive-bytes-for-fatal-test".to_vec();
    std::fs::write(&archive_path, &payload).unwrap();

    let transport = MockImportTransport::new(&payload);
    transport.state.lock().unwrap().fail_upload_on_call =
        Some((1, "part_sha256_mismatch: corrupted part".to_owned()));

    let resume_path = resume_record_path(tmp.path(), "src-1", "org-1", "app-abort");
    let record = ResumeRecord {
        operation_id: op_id,
        source_environment_id: "src-1".to_owned(),
        org_id: "org-1".to_owned(),
        environment_id: String::new(),
        destination_name: "app-abort".to_owned(),
        request_id: format!("move-{}", op_id.simple()),
        archive_sha256: format!("{:x}", Sha256::digest(&payload)),
        compressed_bytes: payload.len() as u64,
        uncompressed_bytes: 100,
        entry_count: 1,
        include_home: false,
        exclude_ssh_private_keys: true,
        source_arch: "x86_64".to_owned(),
    };
    let create_req = CreateEnvironmentRequest {
        name: Some("app-abort".to_owned()),
        isolation_tier: "standard".to_owned(),
        ..Default::default()
    };

    let err = execute_import_transfer(
        &transport,
        TransferRequest {
            org_id: "org-1",
            archive_path: &archive_path,
            resume_path: &resume_path,
            record,
            create_request: Some(&create_req),
            initial_status: None,
            config: fast_config(1024),
        },
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("part_sha256_mismatch"));
    assert_eq!(transport.state.lock().unwrap().abort_calls, 1);
    assert!(!resume_path.exists());
}

#[tokio::test]
async fn hydration_failure_surfaces_failure_code_and_cleans_resume_state() {
    let tmp = tempfile::tempdir().unwrap();
    let op_id = Uuid::new_v4();
    let archive_path = tmp.path().join(format!("{op_id}.tar.zst"));
    let payload = b"archive-bytes-for-hydration-fail".to_vec();
    std::fs::write(&archive_path, &payload).unwrap();

    let transport = MockImportTransport::new(&payload);
    transport.state.lock().unwrap().failure_code = Some("unsafe_archive_entry".to_owned());

    let resume_path = resume_record_path(tmp.path(), "src-1", "org-1", "app-fail");
    let record = ResumeRecord {
        operation_id: op_id,
        source_environment_id: "src-1".to_owned(),
        org_id: "org-1".to_owned(),
        environment_id: String::new(),
        destination_name: "app-fail".to_owned(),
        request_id: format!("move-{}", op_id.simple()),
        archive_sha256: format!("{:x}", Sha256::digest(&payload)),
        compressed_bytes: payload.len() as u64,
        uncompressed_bytes: 100,
        entry_count: 1,
        include_home: false,
        exclude_ssh_private_keys: true,
        source_arch: "x86_64".to_owned(),
    };
    let create_req = CreateEnvironmentRequest {
        name: Some("app-fail".to_owned()),
        isolation_tier: "standard".to_owned(),
        ..Default::default()
    };

    let err = execute_import_transfer(
        &transport,
        TransferRequest {
            org_id: "org-1",
            archive_path: &archive_path,
            resume_path: &resume_path,
            record,
            create_request: Some(&create_req),
            initial_status: None,
            config: fast_config(1024),
        },
        |_| {},
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("unsafe_archive_entry"));
    assert!(!resume_path.exists());
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn build_cloud_create_request_strips_local_refs_and_attaches_import_spec() {
    let mut spec = codewire_project::ProjectSpec::default();
    spec.environment
        .insert("SECRET_KEY".to_owned(), "do-not-export".to_owned());
    spec.credentials = Some(codewire_project::CredentialBinding {
        profile: "local:my-creds".to_owned(),
    });
    spec.secrets.project = "local:my-secrets".to_owned();
    let canonical = spec.canonical_json().unwrap();
    let sha = format!("{:x}", Sha256::digest(&canonical));

    let local_env = codewire_local_vmm::control::v1::Environment {
        id: Uuid::new_v4().to_string(),
        name: "app".to_owned(),
        vcpus: 2,
        memory_mib: 4096,
        disk_bytes: 20 * GIB,
        project_spec_json: canonical,
        project_spec_sha256: sha,
        ..Default::default()
    };
    let args = MoveArgs {
        environment: Some("app".to_owned()),
        in_environment: None,
        to: "cloud".to_owned(),
        name: Some("app-cloud".to_owned()),
        org: None,
        region: Some("eu".to_owned()),
        include_home: false,
        no_include_home: false,
        include_ssh_keys: false,
        include_mounts: false,
        stop: true,
        dry_run: false,
        disk_gb: Some(40),
        cpu_millicores: None,
        memory_mb: None,
        profile: None,
        secrets: Some("prod-secrets".to_owned()),
        policy: Some("locked".to_owned()),
        network: Some("mesh-1".to_owned()),
    };
    let plan = build_move_plan(&local_env, &args);
    let manifest = codewire_local_vmm::export_archive::ExportArchiveManifest {
        operation_id: Uuid::new_v4(),
        source_environment_id: Uuid::new_v4(),
        source_arch: "x86_64".to_owned(),
        include_home: true,
        archive_sha256: "a".repeat(64),
        tar_sha256: "b".repeat(64),
        compressed_bytes: 1_000_000,
        uncompressed_bytes: 4_000_000,
        entry_count: 123,
        stripped_entries: 5,
        excluded_ssh_keys: vec![".ssh/id_ed25519".to_owned()],
        sensitive_warnings: Vec::new(),
        skipped_special_entries: 0,
        created_unix_ms: 1_700_000_000_000,
    };

    let req =
        build_cloud_create_request(&local_env, &args, &plan, &manifest, "move-1234567890abcdef")
            .unwrap();
    assert_eq!(req.name.as_deref(), Some("app-cloud"));
    assert_eq!(req.isolation_tier, "standard");
    assert_eq!(req.region.as_deref(), Some("eu"));
    assert_eq!(req.network.as_deref(), Some("mesh-1"));
    assert_eq!(req.network_policy.as_deref(), Some("locked"));
    assert!(req.project_spec.environment.is_empty());
    assert!(req.project_spec.credentials.is_none());
    assert_eq!(req.project_spec.secrets.project, "prod-secrets");
    assert_eq!(req.project_spec.resources.cpu_millicores, Some(2000));
    assert_eq!(req.project_spec.resources.memory_mib, Some(4096));
    assert_eq!(req.project_spec.resources.disk_gib, Some(40));

    let import_spec = req.import_spec.expect("import_spec attached");
    assert_eq!(import_spec.archive_sha256, "a".repeat(64));
    assert_eq!(import_spec.compressed_bytes, 1_000_000);
    assert_eq!(import_spec.uncompressed_bytes, 4_000_000);
    assert_eq!(import_spec.entry_count, 123);
    assert!(import_spec.include_home);
    assert_eq!(import_spec.source_arch, "x86_64");
}
