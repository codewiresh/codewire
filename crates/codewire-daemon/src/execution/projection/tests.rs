use super::*;
use crate::{CredentialBridgeConfig, DaemonAuthToken, LaunchProjectionConfig};

fn config(directory: &Path) -> Config {
    Config {
        interception: None,
        listen_addr: "unused:0".into(),
        workspace_root: "/workspace".into(),
        home_root: "/home/codewire".into(),
        mount_roots: Vec::new(),
        file_roots: Vec::new(),
        auth_token: DaemonAuthToken::new("synthetic-daemon-test-token").unwrap(),
        process_execution: ProcessExecution::Runc(Box::new(RuncExecution {
            helper_path: "/init".into(),
            process_directory: directory.into(),
            container_id: "codewire-workspace".into(),
            process_wrapper: vec!["/run/codewire-runtime/init".into(), "workspace-exec".into()],
            default_shell: "/bin/sh".into(),
            base_environment: vec![],
            uid: 1000,
            gid: 1000,
            additional_gids: vec![],
            network_namespace: "/run/codewire/netns/workspace".into(),
            workload_may_become_root: false,
            workload_root: "/generation/merged".into(),
        })),
        credential_bridge: Some(CredentialBridgeConfig {
            transport: crate::CredentialBridgeTransport::Local,
            environment_id: Uuid::new_v4(),
            environment_generation: 2,
            ingress_socket: directory.join("provider.sock"),
            ingress_uid: unsafe { libc::geteuid() },
            ingress_gid: unsafe { libc::getegid() },
        }),
        managed_credential_clients: Default::default(),
        host: None,
        launch_projection: Some(LaunchProjectionConfig {
            selection_sha256: [3; 32],
            native: None,
        }),
        session_working_dir: None,
        sandbox_server_url: None,
        cache_env: Vec::new(),
    }
}

fn prepare(config: &Config) -> io::Result<PreparedProcess> {
    let bridge = CredentialBridge::new(config.credential_bridge.clone());
    PreparedProcess::prepare_configured(
        (config, &bridge),
        &["/usr/bin/env".into()],
        "/workspace",
        &crate::env::ProcessEnvironment {
            entries: vec!["PUBLIC=value".into()],
            override_names: std::collections::BTreeSet::from(["PUBLIC".into()]),
        },
        false,
        0,
        0,
    )
}

#[tokio::test]
async fn runc_projection_has_only_metadata_in_spec_and_exact_socket_cleanup() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut prepared = prepare(&config(directory.path())).unwrap();
    let spec = prepared.pending_process_spec.as_ref().unwrap().clone();
    let socket = prepared.launch.as_ref().unwrap().path.clone();
    assert_eq!(socket, spec.with_extension("sock"));
    assert_eq!(fs::symlink_metadata(&socket).unwrap().mode() & 0o777, 0o600);
    let document: serde_json::Value = serde_json::from_slice(&fs::read(&spec).unwrap()).unwrap();
    assert_eq!(document["env"], serde_json::json!(["PUBLIC=value"]));
    assert_eq!(
        document["args"],
        serde_json::json!([
            "/run/codewire-runtime/init",
            "workspace-exec",
            "--projection-fd=3",
            "/usr/bin/env"
        ])
    );
    assert_eq!(prepared.arguments.len(), 3);
    assert!(prepared.environment.is_empty());
    assert_eq!(
        prepared.launch.as_ref().unwrap().override_names,
        std::collections::BTreeSet::from(["PUBLIC".into()]),
    );
    // After the spawn the child owns the spec: dropping the launch leaves it
    // for the helper, and only the cleanup guard removes it (#4651).
    let cleanup = prepared.spawned();
    drop(prepared);
    assert!(spec.exists());
    drop(cleanup);
    assert!(!spec.exists());
    assert!(!socket.exists());
}

#[tokio::test]
async fn accepted_rendezvous_sends_names_without_command_values_before_projection_request() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut prepared = prepare(&config(directory.path())).unwrap();
    let launch = prepared.launch.take().unwrap();
    let mut channel = tokio::net::UnixStream::connect(&launch.path).await.unwrap();
    let task = tokio::spawn(launch.deliver(std::process::id()));
    let mut context = [0; codewire_workload_secrets::launcher::LAUNCH_CONTEXT_BYTES];
    channel.read_exact(&mut context).await.unwrap();
    let mut length = [0; 4];
    channel.read_exact(&mut length).await.unwrap();
    assert_eq!(u32::from_be_bytes(length), 7);
    let mut names = [0; 7];
    channel.read_exact(&mut names).await.unwrap();
    assert_eq!(&names, b"PUBLIC\0");
    // No recipient has been sent; cancellation closes this exact launch.
    drop(channel);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
}

#[tokio::test]
async fn only_hosted_launches_wait_for_first_host_and_keep_the_original_deadline() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut configuration = config(directory.path());
    let local = prepare(&configuration).unwrap();
    assert!(!local.launch.as_ref().unwrap().wait_for_initial_host);
    drop(local);
    configuration.credential_bridge.as_mut().unwrap().transport =
        crate::CredentialBridgeTransport::Hosted;
    let mut prepared = prepare(&configuration).unwrap();
    let mut launch = prepared.launch.take().unwrap();
    assert!(launch.wait_for_initial_host);
    launch.context.deadline_unix_ms = now_unix_ms().unwrap() + 150;
    let path = launch.path.clone();
    let mut channel = tokio::net::UnixStream::connect(&path).await.unwrap();
    let mut task = tokio::spawn(launch.deliver(std::process::id()));
    let mut header = [0; codewire_workload_secrets::launcher::LAUNCH_CONTEXT_BYTES + 4 + 7];
    channel.read_exact(&mut header).await.unwrap();
    channel.write_all(&[7; 32]).await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(10), &mut task)
            .await
            .is_err()
    );
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(!path.exists());
}

#[tokio::test]
async fn rendezvous_rejects_wrong_process_before_context_or_authority_request() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut prepared = prepare(&config(directory.path())).unwrap();
    let socket = prepared.launch.as_ref().unwrap().path.clone();
    let mut channel = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let result = prepared
        .project_spawned(Some(std::process::id().checked_add(1).unwrap()))
        .await;
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    let mut byte = [0];
    assert_eq!(channel.read(&mut byte).await.unwrap(), 0);
    assert!(!socket.exists());
}

#[tokio::test]
async fn cancellation_drops_socket_and_does_not_remove_replacement_object() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut prepared = prepare(&config(directory.path())).unwrap();
    let socket = prepared.launch.as_ref().unwrap().path.clone();
    let launch = prepared.launch.take().unwrap();
    let task = tokio::spawn(launch.deliver(std::process::id()));
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert!(!socket.exists());

    let prepared = prepare(&config(directory.path())).unwrap();
    let socket = prepared.launch.as_ref().unwrap().path.clone();
    fs::remove_file(&socket).unwrap();
    fs::write(&socket, b"synthetic-unrelated-object").unwrap();
    drop(prepared);
    assert_eq!(fs::read(&socket).unwrap(), b"synthetic-unrelated-object");
}

#[tokio::test]
async fn selected_projection_never_falls_back_when_identity_or_native_helper_is_missing() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let mut configuration = config(directory.path());
    configuration.credential_bridge = None;
    assert!(prepare(&configuration).is_err());
    configuration = config(directory.path());
    configuration.process_execution = ProcessExecution::Native;
    assert!(prepare(&configuration).is_err());
    configuration = config(directory.path());
    configuration
        .launch_projection
        .as_mut()
        .unwrap()
        .selection_sha256 = [0; 32];
    assert!(prepare(&configuration).is_err());
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn a_launch_is_committed_before_its_commit_byte_so_a_later_failure_is_never_a_denial() {
    // #2769: a Resume is undone only for a launch denied before the launcher
    // was told to execute. `committed` is set first, so a commit write that
    // fails (or is cancelled) still counts as committed: unknown, never a
    // denial.
    use std::sync::atomic::{AtomicBool, Ordering};
    // The commit write fails because this end can no longer write. A dropped
    // peer would not do: a concurrent test's fork can hold its descriptor
    // until that child execs, and the write then succeeds.
    let (mut daemon, _launcher) = tokio::net::UnixStream::pair().unwrap();
    daemon.shutdown().await.unwrap();
    let committed = AtomicBool::new(false);
    assert!(commit_launch(&mut daemon, &committed).await.is_err());
    assert!(committed.load(Ordering::SeqCst));
    assert_eq!(
        crate::durable_session::launch_failure_status(committed.load(Ordering::SeqCst)),
        crate::durable_session::LAUNCH_COMMITTED_UNKNOWN
    );
    // Delivered: the launcher reads exactly the commit byte, then the end.
    let (mut daemon, mut launcher) = tokio::net::UnixStream::pair().unwrap();
    let committed = AtomicBool::new(false);
    commit_launch(&mut daemon, &committed).await.unwrap();
    assert!(committed.load(Ordering::SeqCst));
    let mut sent = Vec::new();
    launcher.read_to_end(&mut sent).await.unwrap();
    assert_eq!(sent, [LAUNCH_COMMIT]);
}

fn strict_projection_response(
    identity: &CredentialBridgeConfig,
    expected_digest: [u8; 32],
    request: codewire_daemon_proto::codewire::bridge::v1::EnvironmentProjectionRequest,
) -> codewire_daemon_proto::codewire::bridge::v1::EnvironmentProjectionResponse {
    use codewire_daemon_proto::codewire::bridge::v1 as bridge_v1;
    use codewire_workload_secrets::{EnvironmentProjection, seal_environment_projection};
    if request.selection_sha256 == expected_digest {
        let recipient: [u8; 32] = request.recipient_public_key.try_into().unwrap();
        let ctx = ProjectionContext {
            environment_id: *identity.environment_id.as_bytes(),
            operation_generation: identity.environment_generation,
            selection_sha256: expected_digest,
            deadline_unix_ms: request.deadline_unix_ms,
        };
        let projection = EnvironmentProjection::from_entries([(
            "SYNTHETIC_SECRET".into(),
            b"rotated-value".to_vec().into(),
        )])
        .unwrap();
        let sealed =
            seal_environment_projection(projection, &ctx, recipient, now_unix_ms().unwrap())
                .unwrap();
        bridge_v1::EnvironmentProjectionResponse {
            request_id: request.request_id,
            result: Some(
                bridge_v1::environment_projection_response::Result::SealedProjection(sealed),
            ),
        }
    } else {
        bridge_v1::EnvironmentProjectionResponse {
            request_id: request.request_id,
            result: Some(bridge_v1::environment_projection_response::Result::Failure(
                bridge_v1::CredentialBridgeFailureReason::Denied as i32,
            )),
        }
    }
}

/// Reproduces and proves the #6736 post-hotsync launch fix:
/// 1. When a hosted `LaunchRendezvous` was prepared with rev 1's digest and the
///    active epoch rotates to rev 2's `projection_selection_sha256` before
///    rendezvous delivery, `relay_accepted_launch` binds rev 2's digest into
///    BOTH the context sent to the launcher (HPKE AAD) and the broker request,
///    so a strict host that enforces `selection_sha256 == rev2` succeeds and
///    the launcher opens the sealed projection cleanly.
/// 2. Conversely, when the epoch omits `projection_selection_sha256` (legacy
///    daemon / stale digest) while the host enforces `rev2`, the host refuses
///    with `Denied` and the launch fails with `PermissionDenied`
///    ("environment launch denied or expired").
#[tokio::test]
async fn hosted_launch_refreshes_selection_digest_from_active_epoch_and_rejects_mismatched_digest()
{
    use codewire_credential_bridge::{EpochProjection, EpochReplacement};
    use codewire_daemon_proto::codewire::bridge::v1 as bridge_v1;
    use codewire_workload_secrets::ProjectionRecipient;
    use tokio::sync::mpsc;
    use tokio_stream::{StreamExt as _, wrappers::ReceiverStream};

    let rev1_digest = [3_u8; 32];
    let rev2_digest = [9_u8; 32];

    for (epoch_digest, expect_success) in [(Some(rev2_digest), true), (None, false)] {
        let directory = tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let mut configuration = config(directory.path());
        configuration.credential_bridge.as_mut().unwrap().transport =
            crate::CredentialBridgeTransport::Hosted;
        configuration
            .launch_projection
            .as_mut()
            .unwrap()
            .selection_sha256 = rev1_digest;

        let bridge = CredentialBridge::new(configuration.credential_bridge.clone());
        let shared = bridge.shared_bridge().unwrap();
        let identity = configuration.credential_bridge.as_ref().unwrap().clone();

        // Prepare the launch while boot/rev1 digest is still in `configuration`.
        let mut prepared = PreparedProcess::prepare_configured(
            (&configuration, &bridge),
            &["/usr/bin/env".into()],
            "/workspace",
            &crate::env::ProcessEnvironment {
                entries: vec!["PUBLIC=value".into()],
                override_names: std::collections::BTreeSet::from(["PUBLIC".into()]),
            },
            false,
            0,
            0,
        )
        .unwrap();
        let launch = prepared.launch.take().unwrap();
        assert_eq!(launch.context.selection_sha256, rev1_digest);

        // Rotate the bridge epoch AFTER `prepare_configured` froze rev1_digest.
        let (host_tx, host_rx) = mpsc::channel(4);
        let (prepared_conn, mut guest_rx) = shared.prepare_connection().unwrap();
        assert!(matches!(
            guest_rx.next().await.unwrap().unwrap().payload,
            Some(bridge_v1::credential_bridge_guest_message::Payload::Ready(
                _
            ))
        ));
        let active_conn = prepared_conn
            .activate_with_projection(
                ReceiverStream::new(host_rx),
                &[],
                EpochProjection {
                    placeholders: Default::default(),
                    managed_credential_clients: None,
                    projection_selection_sha256: epoch_digest,
                    registry_credentials: Vec::new(),
                    bound_credentials: Vec::new(),
                },
                EpochReplacement::FailPending,
            )
            .await
            .unwrap();
        let conn_task = tokio::spawn(active_conn.run_until(std::future::pending::<()>()));

        // Strict broker host: accepts ONLY rev2_digest (matching credential-service).
        let host_task = tokio::spawn(async move {
            let Some(Ok(message)) = guest_rx.next().await else {
                return;
            };
            let Some(bridge_v1::credential_bridge_guest_message::Payload::EnvironmentProjection(
                request,
            )) = message.payload
            else {
                panic!("expected EnvironmentProjection request, got {message:?}");
            };
            let response = strict_projection_response(&identity, rev2_digest, request);
            let _ = host_tx
                .send(Ok(bridge_v1::CredentialBridgeHostMessage {
                    payload: Some(
                        bridge_v1::credential_bridge_host_message::Payload::EnvironmentProjection(
                            response,
                        ),
                    ),
                }))
                .await;
            // Keep the epoch open until validation and commit complete.
            let _ = guest_rx.next().await;
            drop(host_tx);
        });

        let mut channel = tokio::net::UnixStream::connect(&launch.path).await.unwrap();
        let deliver_task = tokio::spawn(launch.deliver(std::process::id()));

        let mut context_bytes = [0; codewire_workload_secrets::launcher::LAUNCH_CONTEXT_BYTES];
        channel.read_exact(&mut context_bytes).await.unwrap();
        let sent_digest: [u8; 32] = context_bytes[32..64].try_into().unwrap();
        let sent_deadline = u64::from_be_bytes(context_bytes[64..72].try_into().unwrap());
        let mut overrides_len = [0; 4];
        channel.read_exact(&mut overrides_len).await.unwrap();
        let mut overrides = vec![0; u32::from_be_bytes(overrides_len) as usize];
        channel.read_exact(&mut overrides).await.unwrap();

        let recipient = ProjectionRecipient::new();
        channel.write_all(&recipient.public_key()).await.unwrap();

        if expect_success {
            assert_eq!(sent_digest, rev2_digest);
            let mut ct_len = [0; 4];
            channel.read_exact(&mut ct_len).await.unwrap();
            let mut ciphertext = vec![0; u32::from_be_bytes(ct_len) as usize];
            channel.read_exact(&mut ciphertext).await.unwrap();

            // Open with the exact context sent on the wire: proves HPKE AAD agrees!
            let decoded_ctx = ProjectionContext {
                environment_id: context_bytes[8..24].try_into().unwrap(),
                operation_generation: u64::from_be_bytes(context_bytes[24..32].try_into().unwrap()),
                selection_sha256: sent_digest,
                deadline_unix_ms: sent_deadline,
            };
            let opened = recipient
                .open(&ciphertext, &decoded_ctx, now_unix_ms().unwrap())
                .expect("HPKE AAD matches active epoch's rotated digest");
            assert_eq!(
                opened.entries().collect::<Vec<_>>(),
                vec![("SYNTHETIC_SECRET", "rotated-value")]
            );

            channel.write_all(&[LAUNCH_READY]).await.unwrap();
            let mut commit = [0];
            channel.read_exact(&mut commit).await.unwrap();
            assert_eq!(commit, [LAUNCH_COMMIT]);
            deliver_task.await.unwrap().unwrap();
        } else {
            assert_eq!(sent_digest, rev1_digest);
            let error = deliver_task.await.unwrap().unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }

        conn_task.abort();
        host_task.abort();
    }
}

#[test]
fn projected_launch_refuses_root_user_in_runc_and_native_modes() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).unwrap();

    // Runc mode: even when workload_may_become_root is true, projected secrets
    // must never be delivered to ExecUser::Root.
    let mut runc_cfg = config(directory.path());
    if let ProcessExecution::Runc(ref mut runc) = runc_cfg.process_execution {
        runc.workload_may_become_root = true;
    }
    let bridge = CredentialBridge::new(runc_cfg.credential_bridge.clone());
    let env = crate::env::ProcessEnvironment {
        entries: vec!["PUBLIC=value".into()],
        override_names: std::collections::BTreeSet::from(["PUBLIC".into()]),
    };
    let err = PreparedProcess::prepare_configured_for_user(
        (&runc_cfg, &bridge),
        ExecUser::Root,
        &["/usr/bin/env".into()],
        "/workspace",
        &env,
        false,
        0,
        0,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // Native mode: projected secrets must also refuse ExecUser::Root.
    let mut native_cfg = config(directory.path());
    native_cfg.process_execution = ProcessExecution::Native;
    let err = PreparedProcess::prepare_configured_for_user(
        (&native_cfg, &bridge),
        ExecUser::Root,
        &["/usr/bin/env".into()],
        "/workspace",
        &env,
        true,
        80,
        24,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}
