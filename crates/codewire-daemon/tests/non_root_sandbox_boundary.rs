// A test reports failure by panicking, so it may unwrap.
#![allow(clippy::unwrap_used)]
#![cfg(unix)]

//! Regression tests for #8585: in an `allow_root = false` `standard` VM
//! Sandbox, workload UID 1000 has no bearer token on disk at
//! `/codewire/run/daemon/credential` and cannot execute commands as root via
//! the loopback `DaemonService` listener (`127.0.0.1:17777`).

#[allow(dead_code)]
mod support;

use codewire_daemon::hosted_state::HostedStatePaths;
use codewire_daemon_proto::daemon::v1;
use tokio_stream::iter;
use tonic::Code;

use support::DaemonHarness;

#[tokio::test]
async fn non_root_vm_sandbox_refuses_unauthenticated_and_root_exec_over_loopback() {
    let run_root = tempfile::tempdir().unwrap();
    let paths = HostedStatePaths::under(run_root.path());
    paths.mark_ready().unwrap();
    paths.mark_bound().unwrap();

    // Workload UID 1000 sees no daemon bearer token on disk.
    assert!(
        !paths.credential_file.exists(),
        "standard VM daemon must not write bearer token to /codewire/run/daemon/credential"
    );
    assert!(paths.has_installed_binding());

    // Hosted loopback DaemonService with ProcessExecution::Native (no
    // root_exec_relay because allow_root = false).
    let harness = DaemonHarness::spawn_hosted_tcp().await;

    // 1. Without a bearer token, loopback ExecSession(user="root") and
    //    Shutdown are rejected with Unauthenticated.
    let mut unauth = harness.unauthenticated_client().await;
    let unauth_exec_err = unauth
        .exec_session(iter([
            v1::ExecMessage {
                payload: Some(v1::exec_message::Payload::Start(v1::ExecStartRequest {
                    command: vec!["id".into()],
                    user: "root".into(),
                    ..Default::default()
                })),
            },
            v1::ExecMessage {
                payload: Some(v1::exec_message::Payload::CloseStdin(())),
            },
        ]))
        .await
        .expect_err("unauthenticated loopback ExecSession(user=root) must fail");
    assert_eq!(unauth_exec_err.code(), Code::Unauthenticated);

    let unauth_poweroff_err = unauth
        .poweroff_guest(v1::PoweroffGuestRequest::default())
        .await
        .expect_err("unauthenticated loopback PoweroffGuest must fail");
    assert_eq!(unauth_poweroff_err.code(), Code::Unauthenticated);

    // 2. Even an authenticated caller cannot elevate to user="root" when
    //    allow_root = false (ProcessExecution::Native without root_exec_relay).
    //    Skip only if the test runner itself is UID 0.
    // SAFETY: geteuid is a pure read of the current process's effective UID.
    if unsafe { libc::geteuid() } != 0 {
        let mut auth = harness.client().await;
        let mut stream = auth
            .exec_session(iter([
                v1::ExecMessage {
                    payload: Some(v1::exec_message::Payload::Start(v1::ExecStartRequest {
                        command: vec!["id".into()],
                        user: "root".into(),
                        ..Default::default()
                    })),
                },
                v1::ExecMessage {
                    payload: Some(v1::exec_message::Payload::CloseStdin(())),
                },
            ]))
            .await
            .expect("authenticated ExecSession stream opens")
            .into_inner();

        let mut error_message = None;
        let mut exit_code = None;
        let mut stdout = Vec::new();
        while let Some(message) = stream.message().await.unwrap() {
            match message.payload {
                Some(v1::exec_message::Payload::Error(message)) => {
                    error_message = Some(message);
                }
                Some(v1::exec_message::Payload::Exit(status)) => {
                    exit_code = Some(status.code);
                }
                Some(v1::exec_message::Payload::Stdout(bytes)) => {
                    stdout.extend_from_slice(&bytes);
                }
                _ => {}
            }
        }
        assert!(
            stdout.is_empty(),
            "ExecSession(user=root) must not spawn a child when allow_root = false"
        );
        assert_eq!(exit_code, Some(1));
        let error_message = error_message.expect("ExecSession(user=root) must emit an error frame");
        assert!(
            error_message.contains("root execution is not available"),
            "unexpected root-exec refusal message: {error_message}"
        );
    }

    harness.shutdown().await;
}
