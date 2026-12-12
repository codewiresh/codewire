// A test reports failure by panicking, so it may unwrap.
#![allow(clippy::unwrap_used)]
#![cfg(unix)]

//! Session processes started by a daemon that inherited ignored `SIGHUP` or
//! `SIGTERM` (such as under `nohup` or a service manager) still receive default
//! signal dispositions so hangup and termination end them cleanly (#5640).

#[allow(dead_code)]
mod support;

use std::time::Duration;

use codewire_daemon_proto::daemon::v1;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;

use support::{DaemonHarness, HarnessClient};

/// Sets `SIGHUP` and `SIGTERM` to `SIG_IGN` for this process and restores their
/// prior dispositions on drop.
struct IgnoreSignalsGuard {
    previous_hup: libc::sighandler_t,
    previous_term: libc::sighandler_t,
}

impl IgnoreSignalsGuard {
    fn new() -> Self {
        // SAFETY: `signal` with `SIG_IGN` is valid and returns the previous
        // dispositions so `Drop` can restore them.
        let (previous_hup, previous_term) = unsafe {
            (
                libc::signal(libc::SIGHUP, libc::SIG_IGN),
                libc::signal(libc::SIGTERM, libc::SIG_IGN),
            )
        };
        Self {
            previous_hup,
            previous_term,
        }
    }
}

impl Drop for IgnoreSignalsGuard {
    fn drop(&mut self) {
        // SAFETY: restores the dispositions previously returned by `libc::signal`.
        unsafe {
            libc::signal(libc::SIGHUP, self.previous_hup);
            libc::signal(libc::SIGTERM, self.previous_term);
        }
    }
}

fn process_alive(pid: i32) -> bool {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                let state = stat.rsplit_once(") ")?.1.chars().next()?;
                Some(state != 'Z' && state != 'X')
            })
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: kill(pid, 0) checks process existence without sending a signal.
        unsafe { libc::kill(pid, 0) == 0 }
    }
}

async fn wait_until_gone(pid: i32, limit: Duration) -> bool {
    tokio::time::timeout(limit, async {
        while process_alive(pid) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

fn kill_pid(pid: i32) {
    // SAFETY: kill takes scalar arguments; a stale pid only fails with ESRCH.
    unsafe { libc::kill(pid, libc::SIGKILL) };
}

async fn run_exec_exit_code(client: &mut HarnessClient, working_dir: &str, script: &str) -> i32 {
    let (tx, rx) = mpsc::channel(4);
    tx.send(v1::ExecMessage {
        payload: Some(v1::exec_message::Payload::Start(v1::ExecStartRequest {
            command: vec!["/bin/sh".into(), "-c".into(), script.into()],
            working_dir: working_dir.into(),
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let mut response = client
        .exec_session(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    while let Some(msg) = response.message().await.unwrap() {
        if let Some(v1::exec_message::Payload::Exit(exit)) = msg.payload {
            drop(tx);
            return exit.code;
        }
    }
    panic!("exec stream ended without an exit status");
}

async fn run_pty_exit_code(client: &mut HarnessClient, working_dir: &str, script: &str) -> i32 {
    let (tx, rx) = mpsc::channel(4);
    tx.send(v1::PtyMessage {
        payload: Some(v1::pty_message::Payload::Start(v1::PtyStartRequest {
            command: vec!["/bin/sh".into(), "-c".into(), script.into()],
            working_dir: working_dir.into(),
            term: "xterm-256color".into(),
            width: 80,
            height: 24,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let mut response = client
        .pty_session(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();
    while let Some(msg) = response.message().await.unwrap() {
        if let Some(v1::pty_message::Payload::Exit(exit)) = msg.payload {
            drop(tx);
            return exit.code;
        }
    }
    panic!("pty stream ended without an exit status");
}

#[tokio::test]
async fn sessions_started_when_daemon_ignores_sighup_and_sigterm_still_handle_them() {
    let _guard = IgnoreSignalsGuard::new();
    let harness = DaemonHarness::spawn().await;
    let working_dir = harness.workspace_root().to_string_lossy().into_owned();
    let mut client = harness.client().await;

    // 1. Exec sessions reset inherited SIGHUP and SIGTERM to SIG_DFL.
    //    If either remained ignored, the inner shell would survive `kill` and
    //    return 0 instead of terminating with 128 + signo.
    let exec_hup =
        run_exec_exit_code(&mut client, &working_dir, "sh -c 'kill -HUP $$'; exit $?").await;
    assert_eq!(
        exec_hup,
        128 + libc::SIGHUP,
        "exec session inherited ignored SIGHUP"
    );
    let exec_term =
        run_exec_exit_code(&mut client, &working_dir, "sh -c 'kill -TERM $$'; exit $?").await;
    assert_eq!(
        exec_term,
        128 + libc::SIGTERM,
        "exec session inherited ignored SIGTERM"
    );

    // 2. PTY sessions reset inherited SIGHUP and SIGTERM to SIG_DFL.
    let pty_hup =
        run_pty_exit_code(&mut client, &working_dir, "sh -c 'kill -HUP $$'; exit $?").await;
    assert_eq!(
        pty_hup,
        128 + libc::SIGHUP,
        "pty session inherited ignored SIGHUP"
    );
    let pty_term =
        run_pty_exit_code(&mut client, &working_dir, "sh -c 'kill -TERM $$'; exit $?").await;
    assert_eq!(
        pty_term,
        128 + libc::SIGTERM,
        "pty session inherited ignored SIGTERM"
    );

    // 3. Disconnecting a PTY client hangs up the session leader immediately via
    //    SIGHUP while sparing a nohup-style background job that ignores SIGHUP.
    let leader_file = harness.workspace_root().join("leader.pid");
    let bg_file = harness.workspace_root().join("bg.pid");
    let (tx, rx) = mpsc::channel(4);
    tx.send(v1::PtyMessage {
        payload: Some(v1::pty_message::Payload::Start(v1::PtyStartRequest {
            command: vec![
                "/bin/sh".into(),
                "-c".into(),
                "echo $$ > leader.pid; (trap '' HUP; exec sh -c 'echo $$ > bg.pid; exec sleep 600') & wait".into(),
            ],
            working_dir: working_dir.clone(),
            term: "xterm-256color".into(),
            width: 80,
            height: 24,
            ..Default::default()
        })),
    })
    .await
    .unwrap();
    let response = client
        .pty_session(ReceiverStream::new(rx))
        .await
        .unwrap()
        .into_inner();

    let (leader_pid, bg_pid) = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let leader = std::fs::read_to_string(&leader_file)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok());
            let bg = std::fs::read_to_string(&bg_file)
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok());
            if let (Some(l), Some(b)) = (leader, bg) {
                break (l, b);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("session wrote leader and background pids");

    // Drop the client stream to trigger GroupEnd::HangUp.
    drop(tx);
    drop(response);

    let leader_exited = wait_until_gone(leader_pid, Duration::from_secs(5)).await;
    let bg_survived = process_alive(bg_pid);
    kill_pid(bg_pid);
    kill_pid(leader_pid);

    assert!(leader_exited, "PTY session leader did not exit on hangup");
    assert!(
        bg_survived,
        "nohup-style background job was killed instead of surviving hangup"
    );
    drop(client);
    harness.shutdown().await;
}
