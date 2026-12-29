use std::collections::BTreeMap;

use super::*;

#[tokio::test]
async fn restore_runs_bind_and_broker_egress_concurrently_for_two_step_handshake_and_fails_closed()
{
    // Models the live #6290 + C5 two-step handshake:
    // 1. Egress admission reports front-door hosts.
    // 2. BindWorkspace waits for front-door hosts, then records interception.
    // 3. Egress admission waits for interception, then completes self-check.
    // Any sequential ordering (egress-first or bind-first) deadlocks.
    let (front_door_tx, front_door_rx) = tokio::sync::oneshot::channel::<()>();
    let (interception_tx, interception_rx) = tokio::sync::oneshot::channel::<()>();

    let (bound, trust) = tokio::time::timeout(
        Duration::from_secs(2),
        run_bind_and_broker_egress_concurrently(
            async move {
                front_door_rx.await.unwrap();
                interception_tx.send(()).unwrap();
                "bound-ok"
            },
            async move {
                front_door_tx.send(()).unwrap();
                interception_rx.await.unwrap();
                Ok("trust-ok")
            },
        ),
    )
    .await
    .expect("concurrent bind + broker egress handshake must not deadlock")
    .unwrap();
    assert_eq!(bound, "bound-ok");
    assert_eq!(trust, "trust-ok");

    // A failed restored egress self-check fails closed without returning
    // the binding for installation, even if bind has not completed yet.
    let err =
        run_bind_and_broker_egress_concurrently(std::future::pending::<&'static str>(), async {
            Err::<&'static str, String>("egress self-check failed".to_owned())
        })
        .await
        .unwrap_err();
    assert_eq!(err, "egress self-check failed");
}

#[test]
fn restore_settings_poll_accepts_only_strictly_newer_generations_and_fails_on_malformed_json() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");

    // Absent file returns None.
    assert_eq!(read_newer_restore_settings(&path, 0).unwrap(), None);

    // Malformed JSON fails closed with Err instead of returning Ok(None).
    std::fs::write(&path, b"{not valid json").unwrap();
    let err = read_newer_restore_settings(&path, 0).unwrap_err();
    assert!(err.contains("parse restore settings"), "{err}");

    // Generation 2 is accepted when last seen is 0.
    let mut env = BTreeMap::new();
    env.insert(
        codewire_daemon_proto::WORKSPACE_POD_UID_ENV.to_owned(),
        "11111111-1111-4111-8111-111111111111".to_owned(),
    );
    let gen2 = RestoreSettingsFile {
        restore_generation: 2,
        environment: env.clone(),
    };
    std::fs::write(&path, serde_json::to_vec(&gen2).unwrap()).unwrap();
    assert_eq!(
        read_newer_restore_settings(&path, 0).unwrap(),
        Some(gen2.clone())
    );

    // Same or older generation is ignored (read-only mount semantics).
    assert_eq!(read_newer_restore_settings(&path, 2).unwrap(), None);
    assert_eq!(read_newer_restore_settings(&path, 3).unwrap(), None);

    // Strictly newer generation 3 is accepted.
    let gen3 = RestoreSettingsFile {
        restore_generation: 3,
        environment: env,
    };
    std::fs::write(&path, serde_json::to_vec(&gen3).unwrap()).unwrap();
    assert_eq!(read_newer_restore_settings(&path, 2).unwrap(), Some(gen3));
}

#[tokio::test]
async fn access_task_stop_aborts_and_errors_on_timeout() {
    let (tx, _rx) = watch::channel(false);
    let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let cancelled_on_drop = Arc::clone(&cancelled);
    struct FlagOnDrop(Arc<std::sync::atomic::AtomicBool>);
    impl Drop for FlagOnDrop {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let join = tokio::spawn(async move {
        let _guard = FlagOnDrop(cancelled_on_drop);
        std::future::pending::<()>().await;
    });
    let task = AccessTask::new(tx, join);
    let err = task
        .stop_within(Duration::from_millis(20))
        .await
        .unwrap_err();
    assert!(err.contains("timed out"), "{err}");
    // Yield once so the aborted task runs its Drop handler.
    tokio::task::yield_now().await;
    assert!(
        cancelled.load(Ordering::SeqCst),
        "stuck old hosted_access task must be aborted on timeout"
    );
}

#[test]
fn host_key_store_remove_all_rotates_same_generation_key_for_snapshot_forks() {
    let dir = tempfile::tempdir().unwrap();
    let store = HostKeyStore::new(dir.path());
    let source_key = store.for_generation(1).unwrap();
    let source_pub = codewire_workspace_access::daemon_access::public_key_line(&source_key);

    // Without clearing, generation 1 reuses the source key (same Pod restart).
    assert_eq!(
        codewire_workspace_access::daemon_access::public_key_line(
            &store.for_generation(1).unwrap()
        ),
        source_pub
    );

    // After `remove_all()`, a fork binding at generation 1 gets a distinct key.
    store.remove_all().unwrap();
    let pending = PendingHostKey::generate();
    store.adopt(1, &pending).unwrap();
    let fork_key = store.for_generation(1).unwrap();
    let fork_pub = codewire_workspace_access::daemon_access::public_key_line(&fork_key);
    assert_eq!(fork_pub, pending.public_key_line());
    assert_ne!(fork_pub, source_pub);
}

#[tokio::test]
async fn inline_restore_binding_accepts_non_intercepted_and_falls_back_on_interception_or_missing()
{
    use codewire_vmm_guest_probe::hosted_control::{SignedInlineBinding, binding_token_sha256_hex};
    use ed25519_dalek::{Signer as _, SigningKey};

    let dir = tempfile::tempdir().unwrap();
    let token_path = dir.path().join("token");
    let token_value = "cwmv2.daemon.sandbox-restore.secret";
    std::fs::write(&token_path, token_value).unwrap();

    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let pubkey_hex: String = signing_key
        .verifying_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let env_id = uuid::Uuid::new_v4();
    let pod_uid = uuid::Uuid::new_v4().to_string();
    let roots_path = dir.path().join("ca.crt");
    std::fs::write(
        &roots_path,
        "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let lookup = |name: &str| -> Option<std::ffi::OsString> {
        match name {
            codewire_daemon_proto::WORKSPACE_BINDING_URL_ENV => {
                Some("https://codewire.example".into())
            }
            codewire_daemon_proto::WORKSPACE_POD_UID_ENV => Some(pod_uid.clone().into()),
            _ => None,
        }
    };
    let config = match codewire_daemon::HostedDaemonMode::from_lookup(lookup).unwrap() {
        codewire_daemon::HostedDaemonMode::Binding(cfg) => cfg
            .with_token_path(&token_path)
            .with_tls_roots_file(&roots_path),
        _ => panic!("expected binding mode"),
    };

    // Missing inline-binding.json returns None (falls back to BindWorkspace).
    assert!(
        try_inline_restore_binding(&config, Some(&pubkey_hex))
            .await
            .is_none()
    );

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let make_signed = |interception: bool| {
        let mut binding = SignedInlineBinding {
            environment_id: env_id.to_string(),
            pod_uid: pod_uid.clone(),
            operation_generation: 1,
            daemon_credential: "cwtok.restore.sig".to_owned(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: "v1:none".to_owned(),
            working_directory: "/workspace".to_owned(),
            server_url: "https://codewire.example".to_owned(),
            interception,
            has_defaults: false,
            defaults_environment: BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex(token_value),
            issued_at_unix_secs: now - 5,
            expires_at_unix_secs: now + 60,
            signature_hex: String::new(),
        };
        let sig = signing_key.sign(&binding.canonical_signing_bytes());
        binding.signature_hex = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        binding
    };

    let inline_path = dir
        .path()
        .join(codewire_daemon_proto::INLINE_BINDING_FILE_NAME);

    // Valid non-intercepted inline binding succeeds locally without network RPC.
    std::fs::write(
        &inline_path,
        serde_json::to_vec(&make_signed(false)).unwrap(),
    )
    .unwrap();
    let bound = try_inline_restore_binding(&config, Some(&pubkey_hex))
        .await
        .expect("non-intercepted inline restore binding should succeed");
    assert_eq!(bound.binding.environment_id(), env_id);
    assert!(!bound.binding.interception());

    // Intercepted inline binding falls back to None so BindWorkspace + egress
    // CA handshake still runs synchronously.
    std::fs::write(
        &inline_path,
        serde_json::to_vec(&make_signed(true)).unwrap(),
    )
    .unwrap();
    assert!(
        try_inline_restore_binding(&config, Some(&pubkey_hex))
            .await
            .is_none(),
        "intercepted inline restore must fall back to synchronous BindWorkspace + egress handshake"
    );
}

#[test]
fn rebind_ok_retry_delay_uses_fast_initial_backoff_and_bounded_window() {
    assert_eq!(rebind_ok_retry_delay(1), Duration::from_millis(10));
    assert_eq!(rebind_ok_retry_delay(2), Duration::from_millis(25));
    assert_eq!(rebind_ok_retry_delay(3), Duration::from_millis(50));
    assert_eq!(rebind_ok_retry_delay(4), Duration::from_millis(100));
    assert_eq!(rebind_ok_retry_delay(5), Duration::from_millis(200));
    assert_eq!(rebind_ok_retry_delay(11), Duration::from_millis(200));

    let total_retry_budget: Duration = (1..REBIND_OK_ATTEMPTS).map(rebind_ok_retry_delay).sum();
    assert!(
        total_retry_budget >= Duration::from_millis(1_500),
        "total retry budget {total_retry_budget:?} must stay >= 1.5s under host load"
    );
}

#[tokio::test]
async fn inline_restore_binding_applies_workspace_defaults_and_fails_closed() {
    use codewire_vmm_guest_probe::hosted_control::{SignedInlineBinding, binding_token_sha256_hex};
    use ed25519_dalek::{Signer as _, SigningKey};

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&workspace).unwrap();

    let token_path = dir.path().join("token");
    let token_value = "cwmv2.daemon.sandbox-rebind-defaults.secret";
    std::fs::write(&token_path, token_value).unwrap();

    let roots_path = dir.path().join("ca.crt");
    std::fs::write(
        &roots_path,
        "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    let signing_key = SigningKey::from_bytes(&[11u8; 32]);
    let pubkey_hex: String = signing_key
        .verifying_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let env_id = uuid::Uuid::new_v4();
    let pod_uid = uuid::Uuid::new_v4().to_string();
    let lookup = |name: &str| -> Option<std::ffi::OsString> {
        match name {
            codewire_daemon_proto::WORKSPACE_BINDING_URL_ENV => {
                Some("https://codewire.example".into())
            }
            codewire_daemon_proto::WORKSPACE_POD_UID_ENV => Some(pod_uid.clone().into()),
            codewire_daemon::HOME_ROOT_ENV => Some(home.clone().into_os_string()),
            codewire_daemon::WORKSPACE_ROOT_ENV => Some(workspace.clone().into_os_string()),
            _ => None,
        }
    };
    let config = match codewire_daemon::HostedDaemonMode::from_lookup(lookup).unwrap() {
        codewire_daemon::HostedDaemonMode::Binding(cfg) => cfg
            .with_token_path(&token_path)
            .with_tls_roots_file(&roots_path),
        _ => panic!("expected binding mode"),
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut binding = SignedInlineBinding {
        environment_id: env_id.to_string(),
        pod_uid: pod_uid.clone(),
        operation_generation: 4,
        daemon_credential: "cwtok.restore-defaults.sig".to_owned(),
        projection_selection_sha256: String::new(),
        managed_credential_clients: "v1:none".to_owned(),
        working_directory: workspace.display().to_string(),
        server_url: "https://codewire.example".to_owned(),
        interception: false,
        has_defaults: true,
        defaults_environment: BTreeMap::from([
            ("APP_ENV".to_owned(), "metal-v2".to_owned()),
            ("HOME".to_owned(), home.display().to_string()),
            (
                "XDG_CONFIG_HOME".to_owned(),
                home.join(".config").display().to_string(),
            ),
            ("GIT_CONFIG_GLOBAL".to_owned(), String::new()),
        ]),
        git_email: Some("dev@example.invalid".to_owned()),
        git_name: Some("Synthetic Dev".to_owned()),
        migration_epoch: 1,
        binding_token_sha256: binding_token_sha256_hex(token_value),
        issued_at_unix_secs: now - 5,
        expires_at_unix_secs: now + 60,
        signature_hex: String::new(),
    };
    let sig = signing_key.sign(&binding.canonical_signing_bytes());
    binding.signature_hex = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();

    let inline_path = dir
        .path()
        .join(codewire_daemon_proto::INLINE_BINDING_FILE_NAME);
    std::fs::write(&inline_path, serde_json::to_vec(&binding).unwrap()).unwrap();

    let bound = try_inline_restore_binding(&config, Some(&pubkey_hex))
        .await
        .expect("non-intercepted inline restore with defaults must verify");
    let outcome = apply_rebound_defaults(&config, &bound)
        .await
        .expect("defaults outcome must be present when has_defaults is true");
    assert_eq!(outcome.healthy_generation(), Some(4));

    let written_env: BTreeMap<String, String> = serde_json::from_str(
        &std::fs::read_to_string(home.join(".codewire/environment.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        written_env.get("APP_ENV").map(String::as_str),
        Some("metal-v2")
    );
    let gitconfig = std::fs::read_to_string(home.join(".gitconfig")).unwrap();
    assert!(
        gitconfig.contains("email = dev@example.invalid"),
        "{gitconfig}"
    );
    assert!(gitconfig.contains("name = Synthetic Dev"), "{gitconfig}");

    // When bound.defaults is None, apply_rebound_defaults returns None so
    // orchestration never falsely skips configure_environment.
    let mut no_defaults_bound = bound;
    no_defaults_bound.defaults = None;
    assert!(
        apply_rebound_defaults(&config, &no_defaults_bound)
            .await
            .is_none()
    );
}
