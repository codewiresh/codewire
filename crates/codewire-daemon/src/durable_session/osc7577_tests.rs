use std::path::Path;
use std::time::Duration;

use super::*;

fn test_config(root: &Path) -> Config {
    Config {
        interception: None,
        listen_addr: "unused:0".into(),
        workspace_root: root.join("workspace"),
        home_root: root.join("home"),
        mount_roots: Vec::new(),
        file_roots: Vec::new(),
        auth_token: crate::DaemonAuthToken::new("synthetic-osc7577-test").unwrap(),
        process_execution: ProcessExecution::Native,
        credential_bridge: None,
        managed_credential_clients: Default::default(),
        host: None,
        launch_projection: None,
        session_working_dir: None,
        sandbox_server_url: None,
        cache_env: Vec::new(),
    }
}

async fn wait_for_exit(engine: &SessionEngine, session_id: &str) -> v1::SessionRecord {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let record = engine.get(session_id).await.unwrap();
            if !is_live_state(record.state) {
                return record;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("session exited")
}

#[tokio::test]
async fn pty_session_injects_osc7577_token_verifies_signed_resume_and_persists_without_leaking_token()
 {
    let temp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(temp.path().join("home")).unwrap();
    std::fs::create_dir_all(temp.path().join("workspace")).unwrap();
    let config = test_config(temp.path());
    let engine = SessionEngine::new(&config, CredentialBridge::new(None));
    engine.ensure_initialized().await.unwrap();

    let workspace = temp.path().join("workspace");
    let token_file = temp.path().join("seen-token.txt");
    let release_file = temp.path().join("release.flag");
    let script = format!(
        "printf '%s' \"$OSC7577_TOKEN\" > '{}'; \
         python3 -c '
import base64, hashlib, os, sys, time
tok = os.environ[\"OSC7577_TOKEN\"]
pid = os.getpid()
now = int(time.time())
cwd = os.getcwd()
def send(key, argv):
    a = \",\".join(base64.b64encode(x.encode()).decode() for x in argv)
    c = base64.b64encode(cwd.encode()).decode()
    body = f\"pid={{pid}}:time={{now}}:argv={{a}}:cwd={{c}}\"
    mac = hashlib.sha256(f\"{{body}}:{{key}}\".encode()).hexdigest()
    sys.stdout.write(f\"\\x1b]7577;{{body}}:mac={{mac}}\\x1b\\\\\")
    sys.stdout.flush()
# Forged MAC and disallowed binary must be ignored; valid allowlisted registration must persist.
send(\"forged-token\", [\"claude\", \"--resume\", \"bad\"])
send(tok, [\"/bin/sh\", \"-c\", \"id\"])
send(tok, [\"claude\", \"--resume\", \"sess-42\"])
# Stay alive until the daemon verifies /proc/<pid>/stat and persists the spec.
deadline = time.monotonic() + 25.0
while not os.path.exists(sys.argv[1]) and time.monotonic() < deadline:
    time.sleep(0.02)
' '{}'",
        token_file.display(),
        release_file.display(),
    );
    let launched = engine
        .launch(v1::LaunchSessionRequest {
            command: vec!["/bin/sh".into(), "-c".into(), script],
            working_dir: workspace.to_string_lossy().into_owned(),
            pty: true,
            width: 80,
            height: 24,
            ..Default::default()
        })
        .await
        .expect("launch PTY session");

    let metadata_path = engine
        .inner
        .root
        .join(&launched.session_id)
        .join(METADATA_FILE);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let has_resume_spec = || {
                std::fs::read_to_string(&metadata_path)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<PersistedSession>(&raw).ok())
                    .is_some_and(|persisted| persisted.resume_spec.is_some())
            };
            if has_resume_spec() {
                return;
            }
            let record = engine.get(&launched.session_id).await.unwrap();
            if !is_live_state(record.state) {
                if has_resume_spec() {
                    return;
                }
                panic!("PTY session exited before verified resume_spec was persisted");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("verified allowlisted resume spec must persist while emitter is alive");
    std::fs::write(&release_file, b"release").expect("write release flag");

    let exited = wait_for_exit(&engine, &launched.session_id).await;
    let listed = engine.list().await.unwrap();

    let token = std::fs::read_to_string(&token_file).expect("child saw OSC7577_TOKEN");
    assert_eq!(token.len(), 64, "OSC7577_TOKEN must be 64 hex chars");

    // Token must NEVER appear in GetSession/ListSessions RPC records or persisted metadata on disk.
    assert!(!format!("{exited:?}").contains(&token));
    assert!(!format!("{listed:?}").contains(&token));
    let raw_metadata = std::fs::read_to_string(&metadata_path).expect("metadata.json exists");
    assert!(
        !raw_metadata.contains(&token),
        "OSC7577_TOKEN must never be persisted to disk"
    );

    let persisted: PersistedSession = serde_json::from_str(&raw_metadata).unwrap();
    let spec = persisted
        .resume_spec
        .expect("verified allowlisted resume spec must persist across restart");
    assert_eq!(spec.argv, vec!["claude", "--resume", "sess-42"]);
    assert_eq!(spec.cwd, workspace.to_string_lossy());
    engine.shutdown().await.unwrap();
}

#[tokio::test]
async fn osc7577_verified_resume_restores_across_daemon_restart_and_refuses_forged_or_cleared() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    let sub_dir = workspace.join("sub");
    std::fs::create_dir_all(temp.path().join("home")).unwrap();
    std::fs::create_dir_all(&sub_dir).unwrap();
    let config = test_config(temp.path());

    let engine = SessionEngine::new(&config, CredentialBridge::new(None));
    engine.ensure_initialized().await.unwrap();

    let tok1_file = temp.path().join("tok1.txt");
    let tok2_file = temp.path().join("tok2.txt");
    let tok3_file = temp.path().join("tok3.txt");
    let rel1 = temp.path().join("rel1.flag");
    let rel3 = temp.path().join("rel3.flag");

    // 1. Valid signed allowlisted registration targeting sub_dir.
    let s1_script = format!(
        "printf '%s' \"$OSC7577_TOKEN\" > '{}'; \
         python3 -c '
import base64, hashlib, os, sys, time
tok = os.environ[\"OSC7577_TOKEN\"]
pid = os.getpid()
now = int(time.time())
a = \",\".join(base64.b64encode(x.encode()).decode() for x in [\"claude\", \"--resume\", \"sess-restart\"])
c = base64.b64encode(sys.argv[1].encode()).decode()
body = f\"pid={{pid}}:time={{now}}:argv={{a}}:cwd={{c}}\"
mac = hashlib.sha256(f\"{{body}}:{{tok}}\".encode()).hexdigest()
sys.stdout.write(f\"\\x1b]7577;{{body}}:mac={{mac}}\\x1b\\\\\")
sys.stdout.flush()
deadline = time.monotonic() + 25.0
while not os.path.exists(sys.argv[2]) and time.monotonic() < deadline:
    time.sleep(0.02)
' '{}' '{}'",
        tok1_file.display(),
        sub_dir.display(),
        rel1.display(),
    );

    // 2. Forged MAC + disallowed binary + disallowed flag only.
    let s2_script = format!(
        "printf '%s' \"$OSC7577_TOKEN\" > '{}'; \
         python3 -c '
import base64, hashlib, os, sys, time
tok = os.environ[\"OSC7577_TOKEN\"]
pid = os.getpid()
now = int(time.time())
def send(key, argv):
    a = \",\".join(base64.b64encode(x.encode()).decode() for x in argv)
    c = base64.b64encode(os.getcwd().encode()).decode()
    body = f\"pid={{pid}}:time={{now}}:argv={{a}}:cwd={{c}}\"
    mac = hashlib.sha256(f\"{{body}}:{{key}}\".encode()).hexdigest()
    sys.stdout.write(f\"\\x1b]7577;{{body}}:mac={{mac}}\\x1b\\\\\")
    sys.stdout.flush()
send(\"forged\", [\"claude\", \"--resume\", \"nope\"])
send(tok, [\"/bin/sh\", \"-c\", \"id\"])
send(tok, [\"nvim\", \"-c\", \"!id\"])
time.sleep(0.3)
'",
        tok2_file.display(),
    );

    // 3. Valid registration followed by valid `clear=1` withdrawal.
    let s3_script = format!(
        "printf '%s' \"$OSC7577_TOKEN\" > '{}'; \
         python3 -c '
import base64, hashlib, os, sys, time
tok = os.environ[\"OSC7577_TOKEN\"]
pid = os.getpid()
now = int(time.time())
a = \",\".join(base64.b64encode(x.encode()).decode() for x in [\"claude\", \"--resume\", \"sess-cleared\"])
c = base64.b64encode(os.getcwd().encode()).decode()
body = f\"pid={{pid}}:time={{now}}:argv={{a}}:cwd={{c}}\"
mac = hashlib.sha256(f\"{{body}}:{{tok}}\".encode()).hexdigest()
sys.stdout.write(f\"\\x1b]7577;{{body}}:mac={{mac}}\\x1b\\\\\")
sys.stdout.flush()
deadline = time.monotonic() + 25.0
while not os.path.exists(sys.argv[1]) and time.monotonic() < deadline:
    time.sleep(0.02)
body_c = f\"pid={{pid}}:time={{int(time.time())}}:clear=1\"
mac_c = hashlib.sha256(f\"{{body_c}}:{{tok}}\".encode()).hexdigest()
sys.stdout.write(f\"\\x1b]7577;{{body_c}}:mac={{mac_c}}\\x1b\\\\\")
sys.stdout.flush()
time.sleep(0.3)
' '{}'",
        tok3_file.display(),
        rel3.display(),
    );

    let s1 = engine
        .launch(v1::LaunchSessionRequest {
            command: vec!["/bin/sh".into(), "-c".into(), s1_script],
            working_dir: workspace.to_string_lossy().into_owned(),
            pty: true,
            width: 80,
            height: 24,
            ..Default::default()
        })
        .await
        .unwrap();
    let s2 = engine
        .launch(v1::LaunchSessionRequest {
            command: vec!["/bin/sh".into(), "-c".into(), s2_script],
            working_dir: workspace.to_string_lossy().into_owned(),
            pty: true,
            width: 80,
            height: 24,
            ..Default::default()
        })
        .await
        .unwrap();
    let s3 = engine
        .launch(v1::LaunchSessionRequest {
            command: vec!["/bin/sh".into(), "-c".into(), s3_script],
            working_dir: workspace.to_string_lossy().into_owned(),
            pty: true,
            width: 80,
            height: 24,
            ..Default::default()
        })
        .await
        .unwrap();

    // Wait for s1 and s3 to persist their initial resume_spec before releasing them.
    for (sid, rel) in [(&s1.session_id, &rel1), (&s3.session_id, &rel3)] {
        let meta = engine.inner.root.join(sid).join(METADATA_FILE);
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                if std::fs::read_to_string(&meta)
                    .ok()
                    .and_then(|raw| serde_json::from_str::<PersistedSession>(&raw).ok())
                    .is_some_and(|p| p.resume_spec.is_some())
                {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("initial resume_spec persisted");
        std::fs::write(rel, b"go").unwrap();
    }

    let _ = wait_for_exit(&engine, &s1.session_id).await;
    let _ = wait_for_exit(&engine, &s2.session_id).await;
    let _ = wait_for_exit(&engine, &s3.session_id).await;

    // All three PTYs received distinct 64-hex OSC7577_TOKENs.
    let t1 = std::fs::read_to_string(&tok1_file).unwrap();
    let t2 = std::fs::read_to_string(&tok2_file).unwrap();
    let t3 = std::fs::read_to_string(&tok3_file).unwrap();
    assert_eq!(t1.len(), 64);
    assert_eq!(t2.len(), 64);
    assert_eq!(t3.len(), 64);
    assert_ne!(t1, t2);
    assert_ne!(t2, t3);
    assert_ne!(t1, t3);

    // Simulate full daemon restart / cold Stop -> Start with a brand-new SessionEngine.
    engine.shutdown().await.unwrap();
    let restarted_engine = SessionEngine::new(&config, CredentialBridge::new(None));
    restarted_engine.ensure_initialized().await.unwrap();

    // Restarting s1 applies the verified allowlisted resume command & recorded working_dir.
    let r1 = restarted_engine
        .restart(&s1.session_id)
        .await
        .expect("restart s1");
    assert_eq!(r1.command, vec!["claude", "--resume", "sess-restart"]);
    assert_eq!(r1.working_dir, sub_dir.to_string_lossy());
    assert_eq!(r1.launch_generation, 2);

    // Restarting s2 keeps its original command (forged/disallowed records were refused).
    let r2 = restarted_engine
        .restart(&s2.session_id)
        .await
        .expect("restart s2");
    assert_eq!(r2.command[0], "/bin/sh");
    assert_eq!(r2.working_dir, workspace.to_string_lossy());

    // Restarting s3 keeps its original command (clear=1 withdrew the resume spec).
    let r3 = restarted_engine
        .restart(&s3.session_id)
        .await
        .expect("restart s3");
    assert_eq!(r3.command[0], "/bin/sh");
    assert_eq!(r3.working_dir, workspace.to_string_lossy());

    restarted_engine.shutdown().await.unwrap();
}
