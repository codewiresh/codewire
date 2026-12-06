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
