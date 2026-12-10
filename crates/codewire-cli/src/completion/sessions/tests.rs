use std::time::{Duration, Instant};

use codewire_client::{EnvironmentSession, EnvironmentSessionState, Timestamp};

use super::*;

fn words(raw: &[&str]) -> Vec<String> {
    raw.iter().map(|w| (*w).to_owned()).collect()
}

fn saved_local() -> selection::EnvironmentSelection {
    selection::EnvironmentSelection {
        location: selection::SelectionLocation::Local,
        id: "11111111-1111-1111-1111-111111111111".to_owned(),
        name: "saved-local".to_owned(),
        organization_id: None,
        server_url: None,
    }
}

fn saved_cloud() -> selection::EnvironmentSelection {
    selection::EnvironmentSelection {
        location: selection::SelectionLocation::Cloud,
        id: "22222222-2222-2222-2222-222222222222".to_owned(),
        name: "saved-cloud".to_owned(),
        organization_id: Some("org-1".to_owned()),
        server_url: None,
    }
}

fn session(
    id: &str,
    name: &str,
    state: EnvironmentSessionState,
    command: &[&str],
    started_at_secs: i64,
) -> EnvironmentSession {
    EnvironmentSession {
        session_id: id.to_owned(),
        name: name.to_owned(),
        state: state.into(),
        command: command.iter().map(|s| (*s).to_owned()).collect(),
        started_at: Some(Timestamp {
            seconds: started_at_secs,
            nanos: 0,
            ..Default::default()
        })
        .into(),
        ..Default::default()
    }
}

#[test]
fn target_environment_prefers_in_flag_then_positional_then_saved_selection() {
    let local = saved_local();
    assert_eq!(
        resolve_target_environment(
            &words(&["logs", "--in", "cloud-app", "--session"]),
            Some(&local)
        ),
        Some(TargetEnvironment {
            name_or_id: "cloud-app".to_owned(),
            placement: TargetPlacement::Any,
        })
    );
    assert_eq!(
        resolve_target_environment(
            &words(&["--cloud", "msg", "--in=api-box", "--session"]),
            Some(&local)
        ),
        Some(TargetEnvironment {
            name_or_id: "api-box".to_owned(),
            placement: TargetPlacement::Cloud,
        })
    );
    assert_eq!(
        resolve_target_environment(&words(&["attach", "dev-vm", "--session"]), Some(&local)),
        Some(TargetEnvironment {
            name_or_id: "dev-vm".to_owned(),
            placement: TargetPlacement::Any,
        })
    );
    assert_eq!(
        resolve_target_environment(
            &words(&["steer", "--org", "acme", "app", "--session"]),
            None
        ),
        Some(TargetEnvironment {
            name_or_id: "app".to_owned(),
            placement: TargetPlacement::Any,
        })
    );
    // No ENV on line falls back to saved selection matching placement.
    assert_eq!(
        resolve_target_environment(&words(&["interrupt", "--session"]), Some(&local)),
        Some(TargetEnvironment {
            name_or_id: local.id.clone(),
            placement: TargetPlacement::Local,
        })
    );
    // Explicit `--cloud` rejects a saved local selection rather than querying the wrong placement.
    assert_eq!(
        resolve_target_environment(&words(&["--cloud", "attach", "--session"]), Some(&local)),
        None
    );
    let cloud = saved_cloud();
    assert_eq!(
        resolve_target_environment(&words(&["--cloud", "attach", "--session"]), Some(&cloud)),
        Some(TargetEnvironment {
            name_or_id: cloud.id.clone(),
            placement: TargetPlacement::Cloud,
        })
    );
    // No ENV and no saved selection offers nothing.
    assert_eq!(
        resolve_target_environment(&words(&["attach", "--session"]), None),
        None
    );
}

#[test]
fn unnamed_session_offers_short_id_and_never_leaks_command_arguments() {
    let now = 1_700_000_300_u64;
    let sessions = vec![
        session(
            "session-cff391de-5b1c-4c7e-9a40-2f6d1e0b7a11",
            "",
            EnvironmentSessionState::Running,
            &[
                "/usr/local/bin/codex",
                "--api-key",
                "sk-super-secret-token-12345",
                "secret prompt text",
            ],
            1_700_000_000,
        ),
        session(
            "session-e684ed7e-0d2a-4f51-8c3b-6a9e7d1f2c34",
            "redteam",
            EnvironmentSessionState::Interrupted,
            &["/bin/sh", "-c", "export TOKEN=hunter2; bash"],
            1_700_000_290,
        ),
        session(
            "session-deadbeef-0000-0000-0000-000000000001",
            "bad;touch pwned",
            EnvironmentSessionState::Running,
            &["bash"],
            1_700_000_290,
        ),
    ];

    let formatted = format_sessions(&sessions, now);
    assert_eq!(formatted.len(), 2, "hostile session name must be dropped");
    assert_eq!(formatted[0].value, "cff391de");
    assert_eq!(formatted[0].help, "codex · running · 5m ago");
    assert!(!formatted[0].help.contains("sk-super-secret"));
    assert!(!formatted[0].help.contains("api-key"));
    assert!(!formatted[0].help.contains("prompt"));

    assert_eq!(formatted[1].value, "redteam");
    assert_eq!(formatted[1].help, "sh · interrupted · just now");
    assert!(!formatted[1].help.contains("hunter2"));
    assert!(!formatted[1].help.contains("TOKEN"));
}

#[test]
fn colliding_unnamed_short_ids_extend_until_unique() {
    let sessions = vec![
        session(
            "session-cff391de-5b1c-4c7e-9a40-2f6d1e0b7a11",
            "",
            EnvironmentSessionState::Running,
            &["bash"],
            1_000,
        ),
        session(
            "session-cff391de-0000-4000-8000-000000000000",
            "",
            EnvironmentSessionState::Exited,
            &["zsh"],
            1_000,
        ),
    ];
    let formatted = format_sessions(&sessions, 1_010);
    assert_eq!(formatted[0].value, "cff391de-5");
    assert_eq!(formatted[1].value, "cff391de-0");
}

#[cfg(unix)]
#[test]
fn wedged_local_socket_is_bounded_at_400ms() {
    let dir = tempfile::tempdir().unwrap();
    let socket_path = dir.path().join("wedged.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
    // Accept and hold open without answering, simulating a wedged local daemon.
    let accept_thread = std::thread::spawn(move || {
        let _conn = listener.accept();
        std::thread::sleep(Duration::from_secs(2));
    });

    let started = Instant::now();
    let result: Option<Vec<String>> = cloud::run_bounded(async {
        let mut stream = tokio::net::UnixStream::connect(&socket_path).await.ok()?;
        let mut buf = [0u8; 16];
        let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await;
        Some(vec!["never".to_owned()])
    });
    let elapsed = started.elapsed();

    assert_eq!(result, None);
    assert!(
        elapsed >= Duration::from_millis(350) && elapsed < Duration::from_secs(2),
        "expected ~400ms bound, got {elapsed:?}"
    );
    drop(accept_thread);
}
