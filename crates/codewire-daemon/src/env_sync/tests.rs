use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use codewire_access::{
    BoundCredentialEnvEntry, BoundCredentialEnvVar, BoundCredentialPlaceholder,
    CredentialPlaceholder, Interception, ManagedCredentialClients, ProjectedPlaceholders,
};
use codewire_credential_bridge::{
    CredentialBridge, EpochBoundCredentialProjection, EpochProjection, EpochReplacement,
};
use tokio::sync::watch;
use tokio_stream::wrappers::ReceiverStream;

use super::*;
use crate::config::{
    Config, CredentialBridgeConfig, CredentialBridgeTransport, DAEMON_AUTH_TOKEN_ENV,
    HOME_ROOT_ENV, LaunchProjectionConfig, MANAGED_CREDENTIAL_CLIENTS_ENV,
};

fn valid_placeholder(ch: char) -> String {
    format!("cwp1_{}A", std::iter::repeat_n(ch, 42).collect::<String>())
}

fn test_hosted_config(home: PathBuf, workspace: PathBuf, env_id: uuid::Uuid) -> Config {
    let uid = rustix::process::geteuid().as_raw();
    let gid = rustix::process::getegid().as_raw();
    Config {
        listen_addr: "127.0.0.1:0".to_owned(),
        workspace_root: workspace,
        home_root: home,
        mount_roots: Vec::new(),
        file_roots: Vec::new(),
        auth_token: crate::DaemonAuthToken::new("synthetic-env-sync-token").unwrap(),
        process_execution: ProcessExecution::Native,
        credential_bridge: Some(CredentialBridgeConfig {
            transport: CredentialBridgeTransport::Hosted,
            ingress_socket: PathBuf::from("/codewire/run/credentials.sock"),
            ingress_uid: uid,
            ingress_gid: gid,
            environment_id: env_id,
            environment_generation: 1,
        }),
        managed_credential_clients: ManagedCredentialClients::default(),
        interception: Some(Interception::new(None).with_hosted_ca_installed()),
        launch_projection: Some(LaunchProjectionConfig {
            selection_sha256: [0x11; 32],
            native: None,
        }),
        host: None,
        session_working_dir: None,
        sandbox_server_url: Some("https://codewire-dev.sh".to_owned()),
        cache_env: Vec::new(),
    }
}

#[test]
fn render_and_posix_shell_source_preserve_special_values_without_expansion() {
    let temp = tempfile::tempdir().unwrap();
    let sentinel = temp.path().join("must-not-exist");
    let mut values = BTreeMap::new();
    values.insert("PLAIN".to_owned(), "cwp1_abc123".to_owned());
    values.insert("SINGLE_QUOTES".to_owned(), "a'b''c".to_owned());
    values.insert(
        "CMD_SUBST".to_owned(),
        format!("$(touch {})", sentinel.display()),
    );
    values.insert("BACKTICK".to_owned(), "`id`".to_owned());
    values.insert("DOLLAR_VAR".to_owned(), "$HOME/${USER}".to_owned());
    values.insert(
        "PUNCTUATION".to_owned(),
        "foo \"bar\" \\baz; echo pwn | cat &".to_owned(),
    );
    values.insert("MULTILINE".to_owned(), "line1\nline2".to_owned());
    values.insert("EMPTY".to_owned(), String::new());
    // Invalid names and NUL values must be skipped.
    values.insert("1BAD".to_owned(), "nope".to_owned());
    values.insert("BAD-NAME".to_owned(), "nope".to_owned());
    values.insert("BAD;INJECT".to_owned(), "nope".to_owned());
    values.insert("HAS_NUL".to_owned(), "abc\0def".to_owned());

    let mut unset_keys = BTreeSet::new();
    unset_keys.insert("REVOKED_TOKEN".to_owned());
    unset_keys.insert("PLAIN".to_owned()); // Still active, must not be unset.
    unset_keys.insert("BAD;UNSET".to_owned()); // Invalid name, must be skipped.

    let rendered = render_env_file(&values, &unset_keys);
    assert!(rendered.contains("unset REVOKED_TOKEN\n"));
    assert!(!rendered.contains("unset PLAIN\n"));
    assert!(!rendered.contains("1BAD"));
    assert!(!rendered.contains("BAD-NAME"));
    assert!(!rendered.contains("BAD;INJECT"));
    assert!(!rendered.contains("BAD;UNSET"));
    assert!(!rendered.contains("HAS_NUL"));

    let env_path = temp.path().join("env.sh");
    write_env_file_atomic(&env_path, None, &rendered).unwrap();
    assert_eq!(
        fs::metadata(&env_path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Source in real POSIX /bin/sh with REVOKED_TOKEN pre-set and verify exact values.
    let script = r#"
export REVOKED_TOKEN='old-placeholder'
. "$1"
printf 'REVOKED=%s\n' "${REVOKED_TOKEN-__UNSET__}"
printf 'PLAIN=%s\n' "$PLAIN"
printf 'SINGLE_QUOTES=%s\n' "$SINGLE_QUOTES"
printf 'CMD_SUBST=%s\n' "$CMD_SUBST"
printf 'BACKTICK=%s\n' "$BACKTICK"
printf 'DOLLAR_VAR=%s\n' "$DOLLAR_VAR"
printf 'PUNCTUATION=%s\n' "$PUNCTUATION"
printf 'MULTILINE=%s\n' "$MULTILINE"
printf 'EMPTY=%s\n' "${EMPTY-__UNSET__}"
"#;
    let output = Command::new("/bin/sh")
        .arg("-eu")
        .arg("-c")
        .arg(script)
        .arg("env-sync-test")
        .arg(&env_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "sh failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        !sentinel.exists(),
        "command substitution must never execute when sourcing env.sh"
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("REVOKED=__UNSET__\n"), "{stdout}");
    assert!(stdout.contains("PLAIN=cwp1_abc123\n"), "{stdout}");
    assert!(stdout.contains("SINGLE_QUOTES=a'b''c\n"), "{stdout}");
    assert!(
        stdout.contains(&format!("CMD_SUBST=$(touch {})\n", sentinel.display())),
        "{stdout}"
    );
    assert!(stdout.contains("BACKTICK=`id`\n"), "{stdout}");
    assert!(stdout.contains("DOLLAR_VAR=$HOME/${USER}\n"), "{stdout}");
    assert!(
        stdout.contains("PUNCTUATION=foo \"bar\" \\baz; echo pwn | cat &\n"),
        "{stdout}"
    );
    assert!(stdout.contains("MULTILINE=line1\nline2\n"), "{stdout}");
    assert!(stdout.contains("EMPTY=\n"), "{stdout}");
}

#[test]
fn atomic_write_refuses_symlinked_parent_and_replaces_symlink_file_safely() {
    let temp = tempfile::tempdir().unwrap();
    let real_dir = temp.path().join("real");
    fs::create_dir(&real_dir).unwrap();
    let link_dir = temp.path().join("link-dir");
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

    // Symlinked parent directory is refused.
    let err = write_env_file_atomic(&link_dir.join("env.sh"), None, "export A='1'\n").unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);

    // Planted symlink at env.sh is atomically replaced without modifying its target.
    let target = temp.path().join("target-untouched");
    fs::write(&target, "keep-me").unwrap();
    let env_path = real_dir.join("env.sh");
    std::os::unix::fs::symlink(&target, &env_path).unwrap();

    write_env_file_atomic(&env_path, None, "export A='1'\n").unwrap();
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep-me");
    assert!(
        fs::symlink_metadata(&env_path)
            .unwrap()
            .file_type()
            .is_file()
    );
    assert_eq!(fs::read_to_string(&env_path).unwrap(), "export A='1'\n");
    assert_eq!(
        fs::metadata(&env_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // No temporary sibling files remain.
    let entries: Vec<_> = fs::read_dir(&real_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(entries, vec![std::ffi::OsString::from("env.sh")]);
}

#[tokio::test]
async fn systemd_sync_invokes_fake_systemctl_for_set_and_unset_and_noops_when_absent() {
    let temp = tempfile::tempdir().unwrap();
    let run_dir = temp.path().join("run");
    let runtime_dir = temp.path().join("xdg-runtime");
    fs::create_dir(&run_dir).unwrap();
    fs::create_dir(&runtime_dir).unwrap();
    let env_file = run_dir.join("env.sh");
    let log_file = temp.path().join("systemctl.log");

    // Create a fake systemctl script that records every invocation and XDG_RUNTIME_DIR.
    let fake_systemctl = temp.path().join("fake-systemctl");
    fs::write(
        &fake_systemctl,
        format!(
            "#!/bin/sh\nprintf 'XDG=%s ARGS=%s\\n' \"$XDG_RUNTIME_DIR\" \"$*\" >> '{}'\n",
            log_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_systemctl, fs::Permissions::from_mode(0o755)).unwrap();

    // Without $XDG_RUNTIME_DIR/bus or systemd/private, syncer gracefully no-ops systemd
    // while still writing env.sh.
    let mut syncer = EnvSyncer::new(
        env_file.clone(),
        None,
        SystemdEnvTarget::Native {
            runtime_dir: runtime_dir.clone(),
            systemctl_bin: fake_systemctl.clone(),
        },
    );
    let mut initial = BTreeMap::new();
    initial.insert("A".to_owned(), "1".to_owned());
    initial.insert("B".to_owned(), "2".to_owned());
    assert_eq!(
        syncer.sync_env(initial.clone()).await,
        SystemdSyncOutcome::NotRunning
    );
    assert!(
        !log_file.exists(),
        "systemctl must not be spawned when bus is absent"
    );
    assert!(
        fs::read_to_string(&env_file)
            .unwrap()
            .contains("export A='1'\n")
    );

    // Now create a bus socket marker so systemd --user appears active.
    fs::write(runtime_dir.join("bus"), "").unwrap();

    // Remove B, update A, add C.
    let mut updated = BTreeMap::new();
    updated.insert("A".to_owned(), "1-new".to_owned());
    updated.insert("C".to_owned(), "3".to_owned());
    assert_eq!(syncer.sync_env(updated).await, SystemdSyncOutcome::Applied);

    let log = fs::read_to_string(&log_file).unwrap();
    let lines: Vec<&str> = log.lines().collect();
    assert_eq!(lines.len(), 2, "expected unset then set, got: {log}");
    assert!(
        lines[0].contains("--user unset-environment B"),
        "expected unset-environment B, got: {}",
        lines[0]
    );
    assert!(
        lines[0].contains(&format!("XDG={}", runtime_dir.display())),
        "expected XDG_RUNTIME_DIR, got: {}",
        lines[0]
    );
    assert!(
        lines[1].contains("--user set-environment A=1-new C=3"),
        "expected set-environment A=1-new C=3, got: {}",
        lines[1]
    );

    let env_contents = fs::read_to_string(&env_file).unwrap();
    assert!(env_contents.contains("unset B\n"), "{env_contents}");
    assert!(
        env_contents.contains("export A='1-new'\n"),
        "{env_contents}"
    );
    assert!(env_contents.contains("export C='3'\n"), "{env_contents}");

    // Missing systemctl binary is also a graceful non-fatal no-op.
    let mut missing_bin_syncer = EnvSyncer::new(
        env_file,
        None,
        SystemdEnvTarget::Native {
            runtime_dir,
            systemctl_bin: temp.path().join("does-not-exist-systemctl"),
        },
    );
    assert_eq!(
        missing_bin_syncer.sync_env(initial).await,
        SystemdSyncOutcome::NotRunning
    );
}

#[tokio::test]
async fn boot_hotsync_and_refusal_converge_env_file_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let workspace = temp.path().join("workspace");
    let run_dir = temp.path().join("run");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&run_dir).unwrap();
    let env_file = run_dir.join("env.sh");

    let env_id = uuid::Uuid::new_v4();
    let mut config = test_hosted_config(home, workspace, env_id);
    let claude_ph = CredentialPlaceholder::parse(&valid_placeholder('A')).unwrap();
    let gh_ph = CredentialPlaceholder::parse(&valid_placeholder('G')).unwrap();
    let bound_ph = BoundCredentialPlaceholder::parse(&valid_placeholder('B'), None).unwrap();
    let bound_var = BoundCredentialEnvVar::parse("MY_SERVICE_TOKEN").unwrap();

    config.managed_credential_clients =
        ManagedCredentialClients::from_profile_slots(["anthropic", "github", "ssh"]).unwrap();
    config.interception = Some(
        Interception::new(Some(claude_ph.clone()))
            .with_hosted_ca_installed()
            .with_github(
                gh_ph.clone(),
                codewire_daemon_proto::HOSTED_EGRESS_TRUST_BUNDLE_PATH,
            )
            .with_bound_credentials(
                vec![BoundCredentialEnvEntry {
                    env_var: bound_var,
                    placeholder: bound_ph.clone(),
                }],
                Vec::new(),
                codewire_daemon_proto::HOSTED_EGRESS_TRUST_BUNDLE_PATH,
            ),
    );

    let bridge = CredentialBridge::new(env_id, 1).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let supervisor = prepare_env_sync_with(
        config,
        env_file.clone(),
        None,
        SystemdEnvTarget::Disabled,
        Vec::new(),
        Some(bridge.clone()),
        None,
        shutdown_rx,
    );

    // Boot env.sh is written synchronously before the background task even starts!
    let boot_contents = fs::read_to_string(&env_file).unwrap();
    assert_eq!(
        fs::metadata(&env_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        boot_contents.contains("export ANTHROPIC_AUTH_TOKEN=")
            || boot_contents.contains("export CLAUDE_CODE_OAUTH_TOKEN="),
        "{boot_contents}"
    );
    assert!(
        boot_contents.contains(&format!("export GH_TOKEN='{}'\n", gh_ph.as_str())),
        "{boot_contents}"
    );
    assert!(
        boot_contents.contains(&format!(
            "export MY_SERVICE_TOKEN='{}'\n",
            bound_ph.as_str()
        )),
        "{boot_contents}"
    );
    assert!(
        boot_contents.contains("export CARGO_NET_GIT_FETCH_WITH_CLI='true'\n"),
        "{boot_contents}"
    );
    assert!(
        boot_contents.contains("export NODE_EXTRA_CA_CERTS='/codewire/run/egress-trust/ca.pem'\n"),
        "{boot_contents}"
    );
    assert!(
        boot_contents.contains("export SSL_CERT_DIR='/codewire/run/egress-trust/ca.d'\n"),
        "{boot_contents}"
    );
    assert!(
        boot_contents.contains(
            "export REQUESTS_CA_BUNDLE='/codewire/run/egress-trust/ca-certificates.crt'\n"
        ),
        "{boot_contents}"
    );
    assert!(
        boot_contents.contains("export CODEWIRE_SANDBOX_SERVER_URL='https://codewire-dev.sh'\n"),
        "{boot_contents}"
    );
    assert!(!boot_contents.contains(DAEMON_AUTH_TOKEN_ENV));
    assert!(!boot_contents.contains(MANAGED_CREDENTIAL_CLIENTS_ENV));
    assert!(!boot_contents.contains(HOME_ROOT_ENV));

    let task = tokio::spawn(supervisor);

    // Epoch 1: revoke GitHub and MY_SERVICE_TOKEN, add SECOND_TOKEN.
    let second_ph = BoundCredentialPlaceholder::parse(&valid_placeholder('S'), None).unwrap();
    let second_var = BoundCredentialEnvVar::parse("SECOND_TOKEN").unwrap();
    let (prep1, _out1) = bridge.prepare_connection().unwrap();
    let (_tx1, rx1) = tokio::sync::mpsc::channel(4);
    let conn1 = prep1
        .activate_with_projection(
            ReceiverStream::new(rx1),
            &[],
            EpochProjection {
                placeholders: ProjectedPlaceholders::from_entries([(
                    "anthropic",
                    claude_ph.as_str(),
                )])
                .unwrap(),
                managed_credential_clients: Some(
                    ManagedCredentialClients::from_profile_slots(["anthropic"]).unwrap(),
                ),
                projection_selection_sha256: Some([0x22; 32]),
                registry_credentials: Vec::new(),
                bound_credentials: vec![EpochBoundCredentialProjection {
                    hosts: vec!["api.example.test".to_owned()],
                    presentation: "header".to_owned(),
                    env_var: Some(second_var),
                    username: None,
                    placeholder: second_ph.clone(),
                }],
            },
            EpochReplacement::Drain,
        )
        .await
        .unwrap();
    let driver1 = tokio::spawn(conn1.run_until(std::future::pending()));

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(text) = fs::read_to_string(&env_file)
                && text.contains("export SECOND_TOKEN=")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("env.sh should update on hot-sync epoch");

    let epoch1_contents = fs::read_to_string(&env_file).unwrap();
    assert!(
        epoch1_contents.contains("unset GH_TOKEN\n"),
        "{epoch1_contents}"
    );
    assert!(
        epoch1_contents.contains("unset MY_SERVICE_TOKEN\n"),
        "{epoch1_contents}"
    );
    assert!(
        epoch1_contents.contains("unset CARGO_NET_GIT_FETCH_WITH_CLI\n"),
        "{epoch1_contents}"
    );
    assert!(
        epoch1_contents.contains(&format!("export SECOND_TOKEN='{}'\n", second_ph.as_str())),
        "{epoch1_contents}"
    );

    // Refusal: all credential placeholders are unset; egress CA trust vars remain.
    let (prep2, _out2) = bridge.prepare_connection().unwrap();
    prep2
        .refuse(codewire_access::Refusal::CredentialOwnerDisabled)
        .await;
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(text) = fs::read_to_string(&env_file)
                && text.contains("unset SECOND_TOKEN\n")
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("env.sh should unset credential vars on epoch refusal");

    let refusal_contents = fs::read_to_string(&env_file).unwrap();
    assert!(
        refusal_contents.contains("unset SECOND_TOKEN\n"),
        "{refusal_contents}"
    );
    assert!(
        refusal_contents.contains("export SSL_CERT_DIR='/codewire/run/egress-trust/ca.d'\n"),
        "{refusal_contents}"
    );
    assert!(
        refusal_contents
            .contains("export NODE_EXTRA_CA_CERTS='/codewire/run/egress-trust/ca.pem'\n"),
        "{refusal_contents}"
    );

    let _ = shutdown_tx.send(true);
    task.await.unwrap();
    driver1.abort();
}

#[test]
fn projected_sandbox_env_excludes_internal_secrets_and_preserves_user_ca_overrides() {
    let temp = tempfile::tempdir().unwrap();
    let config = test_hosted_config(
        temp.path().join("home"),
        temp.path().join("workspace"),
        uuid::Uuid::new_v4(),
    );
    let daemon_env = vec![
        (
            DAEMON_AUTH_TOKEN_ENV.to_owned(),
            "secret-daemon-token".to_owned(),
        ),
        (
            MANAGED_CREDENTIAL_CLIENTS_ENV.to_owned(),
            "v1:anthropic".to_owned(),
        ),
        (HOME_ROOT_ENV.to_owned(), "/home/codewire".to_owned()),
        ("PATH".to_owned(), "/usr/bin:/bin".to_owned()),
        ("HOME".to_owned(), "/home/codewire".to_owned()),
        ("SSL_CERT_DIR".to_owned(), "/opt/custom-certs".to_owned()),
    ];
    let projected = crate::env::projected_sandbox_env_in(&config, daemon_env).unwrap();
    assert!(!projected.contains_key(DAEMON_AUTH_TOKEN_ENV));
    assert!(!projected.contains_key(MANAGED_CREDENTIAL_CLIENTS_ENV));
    assert!(!projected.contains_key(HOME_ROOT_ENV));
    assert!(!projected.contains_key("PATH"));
    assert!(!projected.contains_key("HOME"));
    // User's own SSL_CERT_DIR is respected, not overridden.
    assert!(!projected.contains_key("SSL_CERT_DIR"));
    // Unset CA vars are still projected.
    assert_eq!(
        projected.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
        Some(codewire_daemon_proto::HOSTED_EGRESS_TRUST_CA_PATH)
    );
    assert_eq!(
        projected.get("REQUESTS_CA_BUNDLE").map(String::as_str),
        Some(codewire_daemon_proto::HOSTED_EGRESS_TRUST_BUNDLE_PATH)
    );
}

#[tokio::test]
async fn live_fork_rebind_rotates_env_file_for_zero_credential_and_credentialed_forks() {
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let workspace = temp.path().join("workspace");
    let run_dir = temp.path().join("run");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&run_dir).unwrap();
    let env_file = run_dir.join("env.sh");

    let parent_env_id = uuid::Uuid::new_v4();
    let mut config = test_hosted_config(home, workspace, parent_env_id);
    let gh_ph = CredentialPlaceholder::parse(&valid_placeholder('G')).unwrap();
    let parent_msg_ph = CredentialPlaceholder::parse(&valid_placeholder('M')).unwrap();
    config.managed_credential_clients =
        ManagedCredentialClients::from_profile_slots(["github", "messaging"]).unwrap();
    config.interception = Some(
        Interception::new(None)
            .with_hosted_ca_installed()
            .with_github(
                gh_ph.clone(),
                codewire_daemon_proto::HOSTED_EGRESS_TRUST_BUNDLE_PATH,
            )
            .with_messaging(parent_msg_ph.clone()),
    );

    let parent_bridge = CredentialBridge::new(parent_env_id, 1).unwrap();
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (rebind_tx, rebind_rx) = tokio::sync::mpsc::channel(8);
    let handle = EnvSyncHandle { tx: rebind_tx };
    let supervisor = prepare_env_sync_with(
        config,
        env_file.clone(),
        None,
        SystemdEnvTarget::Disabled,
        Vec::new(),
        Some(parent_bridge),
        Some(rebind_rx),
        shutdown_rx,
    );

    let boot_contents = fs::read_to_string(&env_file).unwrap();
    assert!(
        boot_contents.contains(&format!(
            "export CODEWIRE_MESSAGING_TOKEN='{}'\n",
            parent_msg_ph.as_str()
        )),
        "{boot_contents}"
    );
    assert!(
        boot_contents.contains(&format!("export GH_TOKEN='{}'\n", gh_ph.as_str())),
        "{boot_contents}"
    );
    assert!(
        boot_contents.contains("export GH_CONFIG_DIR="),
        "{boot_contents}"
    );
    assert!(
        boot_contents.contains("export NODE_EXTRA_CA_CERTS="),
        "{boot_contents}"
    );

    let task = tokio::spawn(supervisor);

    // 1. Live fork with no credentials: rotate_after_restore must synchronously
    // rewrite env.sh before returning, unsetting all parent credential & CA vars.
    let fork_a_id = uuid::Uuid::new_v4();
    handle
        .rotate_after_restore(
            fork_a_id,
            1,
            Some(crate::hibernate::ReboundHostedProjection {
                selection_sha256: None,
                managed_credential_clients: ManagedCredentialClients::default(),
                interception: false,
            }),
            None,
        )
        .await;

    let fork_a_contents = fs::read_to_string(&env_file).unwrap();
    assert_eq!(
        fs::metadata(&env_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        fork_a_contents.contains("unset CODEWIRE_MESSAGING_TOKEN\n"),
        "{fork_a_contents}"
    );
    assert!(
        fork_a_contents.contains("unset GH_TOKEN\n"),
        "{fork_a_contents}"
    );
    assert!(
        fork_a_contents.contains("unset GH_CONFIG_DIR\n"),
        "{fork_a_contents}"
    );
    assert!(
        fork_a_contents.contains("unset NODE_EXTRA_CA_CERTS\n"),
        "{fork_a_contents}"
    );
    assert!(
        !fork_a_contents.contains("export CODEWIRE_MESSAGING_TOKEN="),
        "{fork_a_contents}"
    );
    assert!(
        !fork_a_contents.contains("export GH_TOKEN="),
        "{fork_a_contents}"
    );
    assert!(
        fork_a_contents.contains("export CODEWIRE_SANDBOX_SERVER_URL='https://codewire-dev.sh'\n"),
        "{fork_a_contents}"
    );

    // 2. Subsequent rebind onto a credentialed fork with a fresh bridge must
    // re-subscribe and project the fork's rotated placeholder when its epoch opens.
    let fork_b_id = uuid::Uuid::new_v4();
    let fork_b_bridge = CredentialBridge::new(fork_b_id, 1).unwrap();
    handle
        .rotate_after_restore(
            fork_b_id,
            1,
            Some(crate::hibernate::ReboundHostedProjection {
                selection_sha256: Some([0x77; 32]),
                managed_credential_clients: ManagedCredentialClients::from_profile_slots([
                    "messaging",
                ])
                .unwrap(),
                interception: true,
            }),
            Some(fork_b_bridge.clone()),
        )
        .await;

    let fork_b_msg_ph = CredentialPlaceholder::parse(&valid_placeholder('N')).unwrap();
    let (prep, _out) = fork_b_bridge.prepare_connection().unwrap();
    let (_tx, rx) = tokio::sync::mpsc::channel(4);
    let conn = prep
        .activate_with_projection(
            ReceiverStream::new(rx),
            &[],
            EpochProjection {
                placeholders: ProjectedPlaceholders::from_entries([(
                    "messaging",
                    fork_b_msg_ph.as_str(),
                )])
                .unwrap(),
                managed_credential_clients: Some(
                    ManagedCredentialClients::from_profile_slots(["messaging"]).unwrap(),
                ),
                projection_selection_sha256: Some([0x77; 32]),
                registry_credentials: Vec::new(),
                bound_credentials: Vec::new(),
            },
            EpochReplacement::Drain,
        )
        .await
        .unwrap();
    let driver = tokio::spawn(conn.run_until(std::future::pending()));

    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(text) = fs::read_to_string(&env_file)
                && text.contains(&format!(
                    "export CODEWIRE_MESSAGING_TOKEN='{}'\n",
                    fork_b_msg_ph.as_str()
                ))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("env.sh should pick up epochs from the rebound bridge");

    let _ = shutdown_tx.send(true);
    task.await.unwrap();
    driver.abort();
}
