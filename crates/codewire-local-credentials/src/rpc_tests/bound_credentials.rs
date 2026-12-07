//! RPC round-trip tests for local host-bound credentials and profile
//! `bound_entries` over the owner-only Unix socket (#5043).

use codewire_access::{BoundCredentialSlot, StoredBoundCredentialBinding, StoredPresentation};

use super::*;

#[test]
fn add_bound_credential_request_debug_redacts_token() {
    let canary = b"cw-synthetic-bound-secret-canary";
    let request = v1::AddBoundCredentialRequest {
        name: "vendor".into(),
        hosts: vec!["api.vendor.example.com".into()],
        presentation: "header".into(),
        headers: vec!["Authorization".into()],
        scheme: Some("Bearer".into()),
        prefix: Some("vt_".into()),
        username: None,
        env_var: Some("VENDOR_TOKEN".into()),
        token: canary.to_vec(),
        expires_at_unix: None,
    };
    let rendered = format!("{request:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(
        !rendered.contains("cw-synthetic-bound-secret-canary"),
        "Debug output leaked token bytes: {rendered}"
    );
}

#[tokio::test]
async fn rpc_add_bound_credential_and_profile_bound_entries_round_trip() {
    let temp = tempfile::tempdir().unwrap();
    let config = runtime_config(&temp);
    let store = TestProtectedStore::default();
    let (shutdown, server) = start_listening_authority(
        config.clone(),
        store,
        codewire_access::builtin_provider_catalog(),
        Default::default(),
    )
    .await;
    let mut client = connect_when_ready(&config).await;

    assert!(AuthorityFeature::BoundCredentials.served_by(client.info().protocol_version));

    let header_cred = client
        .add_bound_credential(
            NewBoundCredential {
                display_name: "vendor-api".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec!["API.Vendor.Example.COM".into()],
                    presentation: StoredPresentation::Header {
                        headers: vec!["X-Api-Key".into()],
                        scheme: None,
                    },
                    env_var: Some("VENDOR_API_KEY".into()),
                    prefix: Some("vt_".into()),
                },
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(b"synthetic-vendor-header-canary").unwrap(),
        )
        .await
        .expect("add header bound credential");
    assert_eq!(header_cred.metadata.provider.as_str(), "bound");
    assert_eq!(
        header_cred.metadata.bound_binding,
        Some(StoredBoundCredentialBinding {
            hosts: vec!["api.vendor.example.com".into()],
            presentation: StoredPresentation::Header {
                headers: vec!["X-Api-Key".into()],
                scheme: None,
            },
            env_var: Some("VENDOR_API_KEY".into()),
            prefix: Some("vt_".into()),
        })
    );

    let basic_cred = client
        .add_bound_credential(
            NewBoundCredential {
                display_name: "vendor-git".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec!["api.vendor.example.com".into()],
                    presentation: StoredPresentation::Basic {
                        username: "git-bot".into(),
                    },
                    env_var: None,
                    prefix: None,
                },
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(b"synthetic-vendor-basic-canary").unwrap(),
        )
        .await
        .expect("add basic bound credential");
    assert_eq!(
        basic_cred.metadata.bound_binding,
        Some(StoredBoundCredentialBinding {
            hosts: vec!["api.vendor.example.com".into()],
            presentation: StoredPresentation::Basic {
                username: "git-bot".into(),
            },
            env_var: None,
            prefix: None,
        })
    );

    // List and get preserve bound_binding.
    let listed = client.list_credentials().await.unwrap();
    assert_eq!(listed.len(), 2);
    let fetched = client
        .get_credential(&header_cred.metadata.id)
        .await
        .unwrap();
    assert_eq!(
        fetched.metadata.bound_binding,
        header_cred.metadata.bound_binding
    );

    // Profile create/update/list/get/revisions preserve bound_entries.
    let slot_header = BoundCredentialSlot::new(header_cred.metadata.id.clone());
    let slot_basic = BoundCredentialSlot::new(basic_cred.metadata.id.clone());
    let created = client
        .create_profile_with_bound(
            &AccessProfileName::parse("forge").unwrap(),
            &BTreeMap::new(),
            &BTreeMap::from([(slot_header.clone(), header_cred.metadata.id.clone())]),
        )
        .await
        .expect("create profile with bound entry");
    assert_eq!(created.profile.bound_entries.len(), 1);
    assert_eq!(
        created.profile.bound_entries.get(&slot_header),
        Some(&header_cred.metadata.id)
    );

    let updated = client
        .update_profile_with_bound(
            &created.profile.id,
            created.profile.revision,
            &BTreeMap::new(),
            &BTreeMap::from([
                (slot_header.clone(), header_cred.metadata.id.clone()),
                (slot_basic.clone(), basic_cred.metadata.id.clone()),
            ]),
        )
        .await
        .expect("add paired basic bound credential on same host");
    assert_eq!(updated.profile.revision, 2);
    assert_eq!(updated.profile.bound_entries.len(), 2);

    let revisions = client
        .list_profile_revisions(&created.profile.id)
        .await
        .unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0].profile.bound_entries.len(), 1);
    assert_eq!(revisions[1].profile.bound_entries.len(), 2);

    // Invalid reserved provider host fails closed via RPC with InvalidArgument.
    let rejected = client
        .add_bound_credential(
            NewBoundCredential {
                display_name: "anthropic-bad".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec!["api.anthropic.com".into()],
                    presentation: StoredPresentation::Header {
                        headers: vec!["Authorization".into()],
                        scheme: Some("Bearer".into()),
                    },
                    env_var: None,
                    prefix: None,
                },
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(b"synthetic-canary").unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(rejected.code(), Code::InvalidArgument);
    assert_eq!(
        store_refusal_reason(&rejected),
        Some(StoreRefusal::BoundHostProvider.reason())
    );

    drop(client);
    shutdown.send(()).unwrap();
    server.await.unwrap().unwrap();
}

#[derive(Clone)]
struct BoundOnlyBrokerSpawner {
    store: TestProtectedStore,
    launches: Arc<Mutex<Vec<LocalBrokerProcessConfig>>>,
    tasks: Arc<Mutex<Vec<tokio::task::JoinHandle<()>>>>,
    observed_bridge_hosts: Arc<Mutex<Vec<Vec<String>>>>,
}

impl LocalBrokerProcessSpawner for BoundOnlyBrokerSpawner {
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
        let observed = Arc::clone(&self.observed_bridge_hosts);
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
            let hosts: Vec<String> = client
                .bridge_bound_credentials()
                .into_iter()
                .flat_map(|entry| entry.hosts)
                .collect();
            observed.lock().unwrap().push(hosts);
            if client.report_ready(ready, Vec::new()).await.is_err() {
                return;
            }
            std::future::pending::<()>().await;
            drop(client);
        });
        self.tasks
            .lock()
            .map_err(|_| LocalBrokerSpawnError::Spawn)?
            .push(task);
        tokio::process::Command::new("/bin/sleep")
            .arg("60")
            .kill_on_drop(true)
            .spawn()
            .map_err(|_| LocalBrokerSpawnError::Spawn)
    }
}

#[tokio::test]
async fn rpc_evaluate_environment_bound_credentials_and_ensure_spawns_bound_only_broker() {
    let temp = tempfile::tempdir().unwrap();
    let config = runtime_config(&temp);
    let store = TestProtectedStore::default();
    let launches = Arc::new(Mutex::new(Vec::new()));
    let tasks = Arc::new(Mutex::new(Vec::new()));
    let observed_bridge_hosts = Arc::new(Mutex::new(Vec::new()));
    let spawner = Arc::new(BoundOnlyBrokerSpawner {
        store: store.clone(),
        launches: Arc::clone(&launches),
        tasks: Arc::clone(&tasks),
        observed_bridge_hosts: Arc::clone(&observed_bridge_hosts),
    });
    let (shutdown, server) = start_listening_authority(
        config.clone(),
        store,
        codewire_access::builtin_provider_catalog(),
        crate::service::AuthorityRuntimeAdapters {
            broker_spawner: Some(spawner),
            ..Default::default()
        },
    )
    .await;

    let mut client = connect_when_ready(&config).await;
    let header_cred = client
        .add_bound_credential(
            NewBoundCredential {
                display_name: "forge-header".into(),
                binding: StoredBoundCredentialBinding {
                    hosts: vec!["forge.vendor.com".into()],
                    presentation: StoredPresentation::Header {
                        headers: vec!["Authorization".into()],
                        scheme: Some("Bearer".into()),
                    },
                    env_var: Some("FORGE_TOKEN".into()),
                    prefix: Some("fj_".into()),
                },
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(b"synthetic-bound-only-canary").unwrap(),
        )
        .await
        .unwrap();
    let profile = client
        .create_profile_with_bound(
            &AccessProfileName::parse("bound-only").unwrap(),
            &BTreeMap::new(),
            &BTreeMap::from([(
                BoundCredentialSlot::new(header_cred.metadata.id.clone()),
                header_cred.metadata.id.clone(),
            )]),
        )
        .await
        .unwrap();

    let mut control = LocalCredentialControlClient::connect(&config)
        .await
        .unwrap();
    assert!(
        AuthorityFeature::BoundCredentialInterception.served_by(control.info().protocol_version)
    );
    let env_id = EnvironmentId::parse(uuid::Uuid::new_v4().to_string()).unwrap();
    let binding = client
        .create_environment_access_binding(&EnvironmentAccessBinding {
            environment_id: env_id.clone(),
            profile_id: profile.profile.id,
            profile_revision: profile.profile.revision,
        })
        .await
        .unwrap()
        .binding;

    let hosts = control
        .boot_bound_credential_hosts(&env_id, 1, &binding)
        .await
        .unwrap();
    assert_eq!(hosts, vec!["forge.vendor.com"]);

    // Even with zero built-in provider slots, ensure_environment_broker starts
    // the broker child with `serves_bound_secrets = true` so outbound HTTPS is
    // permitted for host-bound credential swaps, and the broker loads its
    // projected bound credential grants on connect.
    let runner_socket = temp.path().join(format!("{env_id}.sock"));
    let runtime = control
        .ensure_environment_broker(
            &env_id,
            1,
            "bound-vm",
            &runner_socket,
            EnvironmentBrokerSelection {
                local_profile: Some(binding.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(runtime.running);
    {
        let launched = launches.lock().unwrap();
        assert_eq!(launched.len(), 1);
        assert!(launched[0].http_providers.is_empty());
        assert!(launched[0].serves_bound_secrets);
    }
    assert_eq!(
        *observed_bridge_hosts.lock().unwrap(),
        vec![vec!["forge.vendor.com".to_owned()]]
    );

    // Revoking the bound credential still keeps its host in boot_bound_credential_hosts.
    client
        .revoke_credential(&header_cred.metadata.id)
        .await
        .unwrap();
    let post_revoke = control
        .boot_bound_credential_hosts(&env_id, 1, &binding)
        .await
        .unwrap();
    assert_eq!(post_revoke, vec!["forge.vendor.com"]);

    control
        .stop_environment_broker(&env_id, None)
        .await
        .unwrap();
    for task in std::mem::take(&mut *tasks.lock().unwrap()) {
        task.abort();
    }
    drop(control);
    drop(client);
    shutdown.send(()).unwrap();
    server.await.unwrap().unwrap();
}
