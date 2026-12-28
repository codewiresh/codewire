use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use codewire_access::{
    AccessProfileName, CapabilitySlot, CredentialAuthKind, EnvironmentAccessBinding, EnvironmentId,
};
use codewire_protected_store::ProtectedValue;
use tokio::sync::oneshot;

use super::{
    FIRST_MATERIAL, InProcessAuthority, RunnerGoneBrokerSpawner, TestProtectedStore, catalog,
    connect_when_ready, provider, runtime_config, serve_until, start_server_with_spawner,
};
use crate::transport::{AUTHORITY_PROTOCOL_VERSION, AuthorityRuntimeConfig, AuthorityRuntimeError};
use crate::{
    EnvironmentBrokerSelection, LocalBrokerProcessSpawner, LocalCredentialClient,
    LocalCredentialControlClient, NewCredential,
};

#[tokio::test(flavor = "multi_thread")]
async fn handover_with_active_broker_cleans_up_primary_and_legacy_sockets_before_lock_release() {
    let temp = tempfile::tempdir().unwrap();
    let sockets = temp.path().join("sockets");
    fs::create_dir(&sockets).unwrap();
    fs::set_permissions(&sockets, fs::Permissions::from_mode(0o700)).unwrap();
    let config = AuthorityRuntimeConfig {
        socket_dir: sockets,
        ..runtime_config(&temp)
    };
    config.prepare_root().unwrap();

    let store = TestProtectedStore::default();
    let spawner = Arc::new(RunnerGoneBrokerSpawner {
        store: store.clone(),
        child_pids: Arc::new(Mutex::new(Vec::new())),
        tasks: Arc::new(Mutex::new(Vec::new())),
    });
    let (shutdown, server) = start_server_with_spawner(
        config.clone(),
        store,
        spawner as Arc<dyn LocalBrokerProcessSpawner>,
    )
    .await;

    let mut owner = connect_when_ready(&config).await;
    let credential = owner
        .add_credential(
            NewCredential {
                provider: provider("openai"),
                authentication_kind: CredentialAuthKind::OAuth,
                display_name: "synthetic-handover-broker".into(),
                account_hint: None,
                expires_at_unix: None,
            },
            ProtectedValue::from_slice(FIRST_MATERIAL).unwrap(),
        )
        .await
        .unwrap();
    let profile = owner
        .create_profile(
            &AccessProfileName::parse("handover").unwrap(),
            &BTreeMap::from([(CapabilitySlot::codex(), credential.metadata.id)]),
        )
        .await
        .unwrap();
    let environment_id = EnvironmentId::parse(uuid::Uuid::new_v4().to_string()).unwrap();
    let binding = EnvironmentAccessBinding {
        environment_id: environment_id.clone(),
        profile_id: profile.profile.id,
        profile_revision: profile.profile.revision,
    };
    owner
        .create_environment_access_binding(&binding)
        .await
        .unwrap();
    let mut control = LocalCredentialControlClient::connect(&config)
        .await
        .unwrap();
    let runtime = control
        .ensure_environment_broker(
            &environment_id,
            1,
            "demo",
            &temp.path().join(format!("runtime/{environment_id}.sock")),
            EnvironmentBrokerSelection {
                local_profile: Some(binding),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(runtime.running);
    assert!(config.socket().exists());
    assert!(config.legacy_socket().exists());

    drop(control);
    owner.shutdown().await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while std::os::unix::net::UnixStream::connect(config.socket()).is_ok()
        || std::os::unix::net::UnixStream::connect(config.legacy_socket()).is_ok()
        || crate::authority_lock_is_held(&config.root)
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "retiring authority with active broker did not release its lock"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    server.await.unwrap().unwrap();
    drop(shutdown);

    assert!(
        !config.socket().exists(),
        "primary socket must be removed before lock release"
    );
    assert!(
        !config.legacy_socket().exists(),
        "legacy socket must be removed before lock release"
    );

    let (next_shutdown, next_shutdown_rx) = oneshot::channel::<()>();
    let mut next_server = None;
    let next_client = LocalCredentialClient::connect_or_start_with(&config, |config| {
        let config = config.clone();
        next_server = Some(tokio::spawn(async move {
            serve_until(
                config,
                TestProtectedStore::default(),
                catalog(),
                async move {
                    let _ = next_shutdown_rx.await;
                },
            )
            .await
        }));
        Ok(InProcessAuthority)
    })
    .await
    .expect("replacement authority start after broker-drain handover must succeed");

    assert_eq!(
        next_client.info().protocol_version,
        AUTHORITY_PROTOCOL_VERSION
    );
    for path in [config.socket(), config.legacy_socket()] {
        let meta = fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600);
    }

    next_client.shutdown().await.unwrap();
    next_server.unwrap().await.unwrap().unwrap();
    drop(next_shutdown);
    assert!(!config.socket().exists());
    assert!(!config.legacy_socket().exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn admission_and_connect_or_start_survive_atomic_replacement_mid_probe() {
    for check_connect_or_start in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let sockets = temp.path().join("sockets");
        fs::create_dir(&sockets).unwrap();
        fs::set_permissions(&sockets, fs::Permissions::from_mode(0o700)).unwrap();
        let config = AuthorityRuntimeConfig {
            socket_dir: sockets,
            ..runtime_config(&temp)
        };
        config.prepare_root().unwrap();

        // Open the replacement authority before binding the retiring listener
        // so SQLite initialization and fsyncs never run while the client's
        // probe timeout is ticking on the retiring socket.
        let replacement_authority = crate::LocalCredentialAuthority::open(
            &config.root,
            TestProtectedStore::default(),
            catalog(),
        )
        .unwrap();

        // Bind a retiring 0600 listener at config.socket(). As soon as the
        // client's initial probe connects to it, publish the live replacement
        // authority atomically over config.socket() and drop the retiring
        // stream so the first attempt fails with Connect while the replacement
        // endpoint is already accepting.
        let retiring_listener = tokio::net::UnixListener::bind(config.socket()).unwrap();
        fs::set_permissions(config.socket(), fs::Permissions::from_mode(0o600)).unwrap();

        let replacement_config = config.clone();
        let handoff = tokio::spawn(async move {
            let (stream, _) = retiring_listener.accept().await.unwrap();
            let (replacement_shutdown, server) =
                super::start_opened_server(replacement_config, replacement_authority).await;
            drop(stream);
            drop(retiring_listener);
            (replacement_shutdown, server)
        });

        if check_connect_or_start {
            let client = LocalCredentialClient::connect_or_start_with(
                &config,
                |_| -> Result<Child, AuthorityRuntimeError> {
                    panic!("live replacement authority must be reused without spawning")
                },
            )
            .await
            .expect("connect_or_start_with must connect to atomically published replacement");
            assert_eq!(client.info().protocol_version, AUTHORITY_PROTOCOL_VERSION);
            client.shutdown().await.unwrap();
        } else {
            let client = LocalCredentialClient::admit_existing_or_replace_with(&config, |_| {
                panic!("admit_existing_or_replace_with must not spawn")
            })
            .await
            .expect("admit_existing_or_replace_with must survive atomic replacement mid-probe")
            .expect("replacement authority must be admitted");
            assert_eq!(client.info().protocol_version, AUTHORITY_PROTOCOL_VERSION);
            client.shutdown().await.unwrap();
        }

        let (replacement_shutdown, server) = handoff.await.unwrap();
        server.await.unwrap().unwrap();
        drop(replacement_shutdown);
    }
}
