//! Live local profile edit parity (#6339): reach counts (`applied`/`stopped`),
//! `NotSelected` (`no_credential_selected`) when a slot is unset on a running
//! VM, broker retention across empty profiles, and `access_profile_updated`
//! audit logging in `logs/brokers.log`.

use super::*;

type LeaseOutcome = Result<(Vec<u8>, Option<String>), crate::BrokerLeaseChannelError>;

#[derive(Clone)]
struct LiveEditBrokerSpawner {
    store: TestProtectedStore,
    launches: Arc<Mutex<Vec<LocalBrokerProcessConfig>>>,
    tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    outcomes: tokio::sync::mpsc::UnboundedSender<LeaseOutcome>,
}

impl LocalBrokerProcessSpawner for LiveEditBrokerSpawner {
    fn runner_protocol(&self) -> u32 {
        crate::broker_process::TEST_RUNNER_PROTOCOL
    }

    fn spawn(
        &self,
        config: &LocalBrokerProcessConfig,
        _: &crate::ProviderLookup,
        authority_peer: std::os::unix::net::UnixStream,
        _boot_secrets: &crate::BrokerBootSecrets,
    ) -> Result<tokio::process::Child, LocalBrokerSpawnError> {
        self.launches
            .lock()
            .map_err(|_| LocalBrokerSpawnError::Spawn)?
            .push(config.clone());
        authority_peer
            .set_nonblocking(true)
            .map_err(|_| LocalBrokerSpawnError::Spawn)?;
        let stream =
            UnixStream::from_std(authority_peer).map_err(|_| LocalBrokerSpawnError::Spawn)?;
        let store = self.store.clone();
        let environment_id = config.environment_id.clone();
        let environment_generation = config.environment_generation;
        let outcomes = self.outcomes.clone();
        let task = tokio::spawn(async move {
            let ready = codewire_daemon_proto::codewire::bridge::v1::CredentialBridgeReady {
                protocol_version: codewire_daemon_proto::CREDENTIAL_BRIDGE_PROTOCOL_VERSION,
                environment_id: environment_id.to_string(),
                environment_generation,
            };
            let Ok(mut client) = LocalCredentialBrokerLeaseClient::connect(
                stream,
                store,
                environment_id,
                environment_generation,
            )
            .await
            else {
                return;
            };
            if client.report_ready(ready, Vec::new()).await.is_err() {
                return;
            }
            let outcome = client
                .lease_operation(
                    uuid::Uuid::new_v4(),
                    CapabilitySlot::anthropic(),
                    BrokerOperationId::parse("messages").unwrap(),
                    BrokerRouteId::parse("anthropic-api").unwrap(),
                )
                .await
                .map(|lease| {
                    let placeholder = lease.placeholder().map(|value| value.as_str().to_owned());
                    let material = lease.with_material(|value| value.to_vec());
                    (material, placeholder)
                });
            let _ = outcomes.send(outcome);
            std::future::pending::<()>().await;
            drop(client);
        });
        self.tasks
            .lock()
            .map_err(|_| LocalBrokerSpawnError::Spawn)?
            .push(task);
        tokio::process::Command::new("/bin/sleep")
            .arg("60")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| LocalBrokerSpawnError::Spawn)
    }
}

/// #6339: editing a local profile reports running + stopped reach, swaps
/// credentials with the exact same slot placeholder, returns `NotSelected`
/// after `unset` (keeping the broker alive so a later `set` works), and writes
/// `access_profile_updated` to `logs/brokers.log` without any secret values.
#[tokio::test(flavor = "multi_thread")]
async fn local_profile_edit_reports_reach_returns_not_selected_on_unset_and_audits() {
    let temp = tempfile::tempdir().unwrap();
    let config = runtime_config(&temp);
    let store = TestProtectedStore::default();
    let launches = Arc::new(Mutex::new(Vec::new()));
    let tasks = Arc::new(Mutex::new(Vec::new()));
    let (outcome_tx, mut outcome_rx) = tokio::sync::mpsc::unbounded_channel();
    let spawner = Arc::new(LiveEditBrokerSpawner {
        store: store.clone(),
        launches: Arc::clone(&launches),
        tasks: Arc::clone(&tasks),
        outcomes: outcome_tx,
    });
    let (shutdown, shutdown_rx) = tokio::sync::oneshot::channel();
    let (listening_tx, listening_rx) = tokio::sync::oneshot::channel();
    let server = tokio::spawn(crate::service::serve_until_with_process_spawners(
        config.clone(),
        store,
        codewire_access::builtin_provider_catalog(),
        async move {
            let _ = shutdown_rx.await;
        },
        crate::service::AuthorityRuntimeAdapters {
            broker_spawner: Some(spawner as Arc<dyn LocalBrokerProcessSpawner>),
            listening: Some(listening_tx),
            ..Default::default()
        },
    ));
    listening_rx.await.unwrap();
    let mut owner = connect_when_ready(&config).await;
    let key_a_secret = b"sk-ant-synthetic-live-alpha-0001";
    let key_b_secret = b"sk-ant-synthetic-live-beta-0002";
    let key_a = owner
        .add_credential(
            NewCredential {
                provider: provider("anthropic"),
                authentication_kind: CredentialAuthKind::ApiKey,
                display_name: "live-a".into(),
                account_hint: None,
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(key_a_secret).unwrap(),
        )
        .await
        .unwrap();
    let key_b = owner
        .add_credential(
            NewCredential {
                provider: provider("anthropic"),
                authentication_kind: CredentialAuthKind::ApiKey,
                display_name: "live-b".into(),
                account_hint: None,
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(key_b_secret).unwrap(),
        )
        .await
        .unwrap();
    let profile = owner
        .create_profile(
            &AccessProfileName::parse("live-edit").unwrap(),
            &BTreeMap::from([(CapabilitySlot::anthropic(), key_a.metadata.id.clone())]),
        )
        .await
        .unwrap();

    // Bind two VMs: one running (broker ensured) and one stopped.
    let running_env = EnvironmentId::parse(uuid::Uuid::new_v4().to_string()).unwrap();
    let stopped_env = EnvironmentId::parse(uuid::Uuid::new_v4().to_string()).unwrap();
    let running_binding = EnvironmentAccessBinding {
        environment_id: running_env.clone(),
        profile_id: profile.profile.id.clone(),
        profile_revision: profile.profile.revision,
    };
    owner
        .create_environment_access_binding(&running_binding)
        .await
        .unwrap();
    owner
        .create_environment_access_binding(&EnvironmentAccessBinding {
            environment_id: stopped_env.clone(),
            profile_id: profile.profile.id.clone(),
            profile_revision: profile.profile.revision,
        })
        .await
        .unwrap();

    let mut control = LocalCredentialControlClient::connect(&config)
        .await
        .unwrap();
    let runtime = control
        .ensure_environment_broker(
            &running_env,
            1,
            "running-vm",
            &temp.path().join(format!("runtime/{running_env}.sock")),
            EnvironmentBrokerSelection {
                local_profile: Some(running_binding),
                boot_secrets: crate::BrokerBootSecrets::new([(
                    crate::BootSecretPurpose::FrontDoorPairing,
                    vec![0x5a; crate::BOOT_SECRET_BYTES],
                )])
                .unwrap(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(runtime.running);
    let (mat_rev1, ph_rev1) = tokio::time::timeout(Duration::from_secs(5), outcome_rx.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(mat_rev1, key_a_secret);
    assert!(ph_rev1.is_some());

    // Rev 2: live swap key A -> key B.
    let (rev2, reach2) = owner
        .update_profile_with_reach(
            &profile.profile.id,
            1,
            &BTreeMap::from([(CapabilitySlot::anthropic(), key_b.metadata.id.clone())]),
        )
        .await
        .unwrap();
    assert_eq!(rev2.profile.revision, 2);
    assert_eq!(
        reach2,
        Some(crate::LocalProfileEditReach {
            applied: 1,
            stopped: 1,
        })
    );
    let (mat_rev2, ph_rev2) = tokio::time::timeout(Duration::from_secs(5), outcome_rx.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(mat_rev2, key_b_secret);
    assert_eq!(ph_rev2, ph_rev1, "slot placeholder must stay unchanged");

    // Rev 3: live unset anthropic (last slot) -> broker stays alive and lease
    // returns `NotSelected` (`no_credential_selected`).
    let (rev3, reach3) = owner
        .update_profile_with_reach(&profile.profile.id, 2, &BTreeMap::new())
        .await
        .unwrap();
    assert_eq!(rev3.profile.revision, 3);
    assert_eq!(
        reach3,
        Some(crate::LocalProfileEditReach {
            applied: 1,
            stopped: 1,
        })
    );
    let rev3_outcome = tokio::time::timeout(Duration::from_secs(5), outcome_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        rev3_outcome,
        Err(crate::BrokerLeaseChannelError::NotSelected)
    );

    // Rev 4: re-adding key A still hot-syncs the same running VM.
    let (rev4, reach4) = owner
        .update_profile_with_reach(
            &profile.profile.id,
            3,
            &BTreeMap::from([(CapabilitySlot::anthropic(), key_a.metadata.id.clone())]),
        )
        .await
        .unwrap();
    assert_eq!(rev4.profile.revision, 4);
    assert_eq!(
        reach4,
        Some(crate::LocalProfileEditReach {
            applied: 1,
            stopped: 1,
        })
    );
    let (mat_rev4, ph_rev4) = tokio::time::timeout(Duration::from_secs(5), outcome_rx.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(mat_rev4, key_a_secret);
    assert_eq!(ph_rev4, ph_rev1);

    // Stopped VM binding advanced to revision 4.
    assert_eq!(
        owner
            .get_environment_access_binding(&stopped_env)
            .await
            .unwrap()
            .binding
            .profile_revision,
        4
    );

    // Structured audit log records every edit by profile, revision, slot
    // before/after credential IDs and reach counts — never any secret value.
    let log_path = config.root.join("logs.noindex").join("brokers.log");
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.contains(&format!(
            "event=access_profile_updated profile={} revision=2 changes=anthropic:{}..{} applied=1 stopped=1",
            profile.profile.id, key_a.metadata.id, key_b.metadata.id
        )),
        "{logged}"
    );
    assert!(
        logged.contains(&format!(
            "event=access_profile_updated profile={} revision=3 changes=anthropic:{}..none applied=1 stopped=1",
            profile.profile.id, key_b.metadata.id
        )),
        "{logged}"
    );
    assert!(
        !logged.contains("sk-ant-synthetic-live-alpha-0001"),
        "{logged}"
    );
    assert!(
        !logged.contains("sk-ant-synthetic-live-beta-0002"),
        "{logged}"
    );

    control
        .stop_environment_broker(&running_env, Some(1))
        .await
        .unwrap();
    for task in tasks.lock().unwrap().drain(..) {
        task.abort();
    }
    drop(owner);
    drop(control);
    shutdown.send(()).unwrap();
    server.await.unwrap().unwrap();
}
