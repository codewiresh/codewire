use std::fs;

use super::*;
use crate::commands::sessions::agents::{
    AgentBinding, AgentCapabilities, AgentConfig, AgentKind, DriverState, HostEnvironment, now,
};

fn test_driver_with_mode(temp: &Path, use_host: bool) -> (Driver, tokio::io::DuplexStream) {
    let env_id = uuid::Uuid::new_v4().to_string();
    let driver_id = uuid::Uuid::new_v4().to_string();
    let session_id = format!("session-{driver_id}");
    let root = temp.join(&env_id);
    let dir = root.join("agents").join(&driver_id);
    private_directory(&root).unwrap();
    private_directory(&root.join("agents")).unwrap();
    private_directory(&dir).unwrap();
    private_directory(&dir.join("messages")).unwrap();
    let work = temp.join("work");
    fs::create_dir_all(&work).unwrap();
    let environment = if use_host {
        DriverEnvironment::Host(HostEnvironment {
            id: env_id.clone(),
            name: "synthetic-host".into(),
            path: work.clone(),
            created_at: now(),
            state: "running".into(),
            network: None,
            network_access: None,
            runtime_root: Some(root),
        })
    } else {
        DriverEnvironment::Guest {
            id: env_id.clone(),
            root,
        }
    };
    let config = AgentConfig {
        version: 1,
        driver_id: driver_id.clone(),
        environment_id: env_id.clone(),
        agent: AgentKind::Pi,
        program: PathBuf::from("/usr/bin/true"),
        program_fallback: None,
        model: "claude-opus-5-5".into(),
        effort: None,
        working_dir: temp.display().to_string(),
        name: "Pi Durable".into(),
        parent: None,
        initial_message_id: None,
        created_at: now(),
    };
    let binding = AgentBinding {
        driver_id: driver_id.clone(),
        session_id,
        bound_at: now(),
    };
    let state = DriverState {
        version: 1,
        driver_id: driver_id.clone(),
        agent: AgentKind::Pi,
        phase: DriverPhase::Idle,
        native_thread_id: None,
        native_thread_established: false,
        current_turn_id: None,
        active_message_id: None,
        queued: 0,
        capabilities: AgentCapabilities {
            steer: true,
            interrupt: true,
            resume: true,
            note: "test".into(),
        },
        policy: "test".into(),
        last_error: None,
        started_at: now(),
        updated_at: now(),
    };
    write_private_json(&dir.join("config.json"), &config).unwrap();
    write_private_json(&dir.join("binding.json"), &binding).unwrap();
    write_private_json(&dir.join("state.json"), &state).unwrap();
    let driver = Driver {
        #[cfg(target_os = "linux")]
        platform: None,
        environment,
        dir,
        config,
        binding,
        state,
        started_at: now(),
        queue: VecDeque::new(),
        active: None,
        pending: HashMap::new(),
        control_pending: HashMap::new(),
        settled: std::collections::HashSet::new(),
        stopping: false,
        heartbeat: super::super::turn_heartbeat::TurnHeartbeat::default(),
        noel: super::super::noel::Recovery::default(),
        pi: PiState::default(),
        cw: None,
        takedown_marker_wait: std::time::Duration::from_millis(10),
    };
    let (_client, server) = tokio::io::duplex(4096);
    (driver, server)
}

fn test_driver(temp: &Path) -> (Driver, tokio::io::DuplexStream) {
    test_driver_with_mode(temp, false)
}

#[test]
fn copy_parent_messages_up_to_slices_chronologically_and_skips_control_records() {
    let temp = tempfile::tempdir().unwrap();
    let (driver, _) = test_driver(temp.path());
    let child_driver = uuid::Uuid::new_v4().to_string();
    let child_session = format!("session-{child_driver}");
    let stage = temp.path().join(&child_driver);
    private_directory(&stage).unwrap();
    private_directory(&stage.join("messages")).unwrap();

    let mut m1 = MessageRecord::new(
        &driver.config.driver_id,
        &driver.binding.session_id,
        MessageAction::Prompt,
        "Turn 1".into(),
    );
    m1.created_at = "2026-12-13T10:00:01.000000Z".into();
    m1.result = Some("Answer 1".into());
    m1.state = MessageState::Completed;
    write_private_json(&message_path(&driver.dir, &m1.id), &m1).unwrap();

    let mut int_rec = MessageRecord::new(
        &driver.config.driver_id,
        &driver.binding.session_id,
        MessageAction::Interrupt,
        String::new(),
    );
    int_rec.created_at = "2026-12-13T10:00:02.000000Z".into();
    int_rec.state = MessageState::Completed;
    write_private_json(&message_path(&driver.dir, &int_rec.id), &int_rec).unwrap();

    let mut m2 = MessageRecord::new(
        &driver.config.driver_id,
        &driver.binding.session_id,
        MessageAction::Message,
        "Turn 2 (after fork)".into(),
    );
    m2.created_at = "2026-12-13T10:00:03.000000Z".into();
    m2.result = Some("Answer 2".into());
    m2.state = MessageState::Completed;
    write_private_json(&message_path(&driver.dir, &m2.id), &m2).unwrap();

    copy_parent_messages_up_to(&driver.dir, &stage, &child_driver, &child_session, &m1.id).unwrap();

    let copied = ordered_message_ids(&stage).unwrap();
    assert_eq!(copied, vec![m1.id.clone()]);
    let child_m1 = load_message(&stage, &m1.id).unwrap();
    assert_eq!(child_m1.driver_id, child_driver);
    assert_eq!(child_m1.target_session_id, child_session);
    assert_eq!(child_m1.platform_launch_generation, Some(1));
    assert_eq!(child_m1.result.as_deref(), Some("Answer 1"));
}

#[tokio::test]
async fn pi_auto_dequeue_and_fork_events_update_driver_and_records() {
    let temp = tempfile::tempdir().unwrap();
    let (mut driver, _server) = test_driver_with_mode(temp.path(), true);

    // 1. Queued follow-up auto-dequeues on turn_start -> delta -> turn_end.
    let mut q1 = MessageRecord::new(
        &driver.config.driver_id,
        &driver.binding.session_id,
        MessageAction::Message,
        "Follow-up one".into(),
    );
    q1.transition(MessageState::Accepted);
    write_private_json(&message_path(&driver.dir, &q1.id), &q1).unwrap();
    driver.pi.queued.push_back(q1.id.clone());

    driver
        .handle_pi_event(json!({
            "type": "turn_start",
            "turn_id": "run-1",
            "message_id": q1.id,
        }))
        .await
        .unwrap();
    assert!(driver.pi.queued.is_empty());
    assert_eq!(
        driver.active.as_ref().map(|a| a.message_id.as_str()),
        Some(q1.id.as_str())
    );

    driver
        .handle_pi_event(json!({
            "type": "delta",
            "message_id": q1.id,
            "text": "Dequeued reply",
        }))
        .await
        .unwrap();
    driver
        .handle_pi_event(json!({
            "type": "turn_end",
            "message_id": q1.id,
            "status": "completed",
        }))
        .await
        .unwrap();
    assert!(driver.active.is_none());
    let saved_q1 = load_message(&driver.dir, &q1.id).unwrap();
    assert_eq!(saved_q1.state, MessageState::Completed);
    assert_eq!(saved_q1.result.as_deref(), Some("Dequeued reply"));

    // 2. Forked event writes private fork seed and completes the Fork record.
    let mut fork_rec = MessageRecord::new(
        &driver.config.driver_id,
        &driver.binding.session_id,
        MessageAction::Fork,
        q1.id.clone(),
    );
    fork_rec.transition(MessageState::Accepted);
    fork_rec.transition(MessageState::Running);
    write_private_json(&message_path(&driver.dir, &fork_rec.id), &fork_rec).unwrap();
    let child_id = platform_managed_fork_driver_id(&fork_rec.id).unwrap();
    driver
        .pi
        .pending_forks
        .insert(fork_rec.id.clone(), (q1.id.clone(), child_id.clone()));

    driver
        .handle_pi_event(json!({
            "type": "forked",
            "request_id": fork_rec.id,
            "entry_id": 42,
            "conversation_id": 2,
            "target_driver_id": child_id,
        }))
        .await
        .unwrap();

    let saved_fork = load_message(&driver.dir, &fork_rec.id).unwrap();
    assert_eq!(saved_fork.state, MessageState::Completed);
    assert!(saved_fork.native_acknowledged);
    assert_eq!(saved_fork.result.as_deref(), Some(child_id.as_str()));
    let seed_file = fork_seed_path(&agents_root(&driver.environment), &child_id);
    assert!(seed_file.exists());
}

#[tokio::test]
async fn pi_cancel_queued_and_continue_write_peer_commands_and_update_records() {
    let temp = tempfile::tempdir().unwrap();
    let (mut driver, _server) = test_driver_with_mode(temp.path(), true);
    let log_file = temp.path().join("peer-stdin.jsonl");
    let peer_script = temp.path().join("mock-pi.py");
    fs::write(
        &peer_script,
        format!(
            "import sys\nwith open({:?}, 'a', encoding='utf-8') as f:\n    for line in sys.stdin:\n        f.write(line)\n        f.flush()\n",
            log_file.display().to_string()
        ),
    )
    .unwrap();
    let script_arg = peer_script.to_str().unwrap().to_owned();
    let mut peer = Peer::spawn(
        Path::new("python3"),
        &["-u", &script_arg],
        temp.path().to_str().unwrap(),
        &driver,
        "mock-pi",
    )
    .unwrap();

    let mut q1 = MessageRecord::new(
        &driver.config.driver_id,
        &driver.binding.session_id,
        MessageAction::Message,
        "Queued follow-up".into(),
    );
    q1.transition(MessageState::Accepted);
    write_private_json(&message_path(&driver.dir, &q1.id), &q1).unwrap();
    driver.pi_queue_follow_up(&mut peer, &q1).await.unwrap();
    assert_eq!(driver.pi.queued, VecDeque::from([q1.id.clone()]));
    assert_eq!(driver.state.queued, 1);

    let mut cancel_rec = MessageRecord::new(
        &driver.config.driver_id,
        &driver.binding.session_id,
        MessageAction::CancelQueued,
        q1.id.clone(),
    );
    cancel_rec.transition(MessageState::Accepted);
    cancel_rec.transition(MessageState::Running);
    write_private_json(&message_path(&driver.dir, &cancel_rec.id), &cancel_rec).unwrap();
    driver
        .pi_cancel_queued(&mut peer, &cancel_rec)
        .await
        .unwrap();
    assert!(driver.pi.queued.is_empty());
    assert_eq!(driver.state.queued, 0);
    let saved_q1 = load_message(&driver.dir, &q1.id).unwrap();
    assert_eq!(saved_q1.state, MessageState::Interrupted);
    let saved_cancel = load_message(&driver.dir, &cancel_rec.id).unwrap();
    assert_eq!(saved_cancel.state, MessageState::Completed);
    assert!(saved_cancel.native_acknowledged);

    let mut cont_rec = MessageRecord::new(
        &driver.config.driver_id,
        &driver.binding.session_id,
        MessageAction::Continue,
        String::new(),
    );
    cont_rec.transition(MessageState::Accepted);
    cont_rec.transition(MessageState::Running);
    cont_rec.native_acknowledged = true;
    write_private_json(&message_path(&driver.dir, &cont_rec.id), &cont_rec).unwrap();
    driver.pi_continue(&mut peer, &cont_rec).await.unwrap();
    assert_eq!(driver.state.phase, DriverPhase::Busy);
    assert_eq!(
        driver.active.as_ref().map(|a| a.message_id.as_str()),
        Some(cont_rec.id.as_str())
    );

    driver
        .handle_pi_event(json!({
            "type": "delta",
            "message_id": cont_rec.id,
            "text": "Continued output",
        }))
        .await
        .unwrap();
    driver
        .handle_pi_event(json!({
            "type": "turn_end",
            "message_id": cont_rec.id,
            "status": "completed",
        }))
        .await
        .unwrap();
    assert!(driver.active.is_none());
    let saved_cont = load_message(&driver.dir, &cont_rec.id).unwrap();
    assert_eq!(saved_cont.state, MessageState::Completed);
    assert_eq!(saved_cont.result.as_deref(), Some("Continued output"));

    let Peer {
        mut child, stdin, ..
    } = peer;
    drop(stdin);
    let status = child.wait().await.unwrap();
    assert!(status.success(), "mock pi exited with {status}");
    let sent: Vec<Value> = fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[0]["op"], "message");
    assert_eq!(sent[0]["message_id"], q1.id);
    assert_eq!(sent[1]["op"], "cancel_queued");
    assert_eq!(sent[1]["item_id"], q1.id);
    assert_eq!(sent[2]["op"], "continue");
    assert_eq!(sent[2]["message_id"], cont_rec.id);
}

#[cfg(target_os = "linux")]
#[test]
fn hydrate_fork_messages_verifies_scope_and_completed_fork() {
    let temp = tempfile::tempdir().unwrap();
    let (driver, _) = test_driver(temp.path());
    let agents = agents_root(&driver.environment);
    let fork_req_id = uuid::Uuid::new_v4().to_string();
    let child_driver = platform_managed_fork_driver_id(&fork_req_id).unwrap();
    let child_session = format!("session-{child_driver}");
    let pod_uid = uuid::Uuid::new_v4().to_string();
    let other_pod_uid = uuid::Uuid::new_v4().to_string();

    let origin_json = |driver_id: &str, pod: &str| -> super::super::platform_control::Origin {
        serde_json::from_value(json!({
            "version": 1,
            "environment_id": driver.config.environment_id,
            "org_id": "org_synthetic",
            "pod_uid": pod,
            "binding_generation": 1,
            "projection_selection_sha256": vec![1u8; 32],
            "driver_id": driver_id,
            "agent": "pi",
            "support_image_sha256": vec![2u8; 32],
            "support_image_size": 1024,
            "provider": {
                "sha256": vec![3u8; 32],
                "size": 1024,
                "version": "1.7.0",
            },
            "parent_generation": null,
        }))
        .unwrap()
    };

    write_private_json(
        &driver.dir.join("platform-origin.json"),
        &origin_json(&driver.config.driver_id, &pod_uid),
    )
    .unwrap();

    let mut m1 = MessageRecord::new(
        &driver.config.driver_id,
        &driver.binding.session_id,
        MessageAction::Prompt,
        "Turn 1".into(),
    );
    m1.result = Some("Answer 1".into());
    m1.state = MessageState::Completed;
    write_private_json(&message_path(&driver.dir, &m1.id), &m1).unwrap();

    let mut fork_rec = MessageRecord::new(
        &driver.config.driver_id,
        &driver.binding.session_id,
        MessageAction::Fork,
        m1.id.clone(),
    );
    fork_rec.id = fork_req_id.clone();
    fork_rec.transition(MessageState::Accepted);
    fork_rec.transition(MessageState::Running);
    write_private_json(&message_path(&driver.dir, &fork_rec.id), &fork_rec).unwrap();

    write_fork_seed(
        &driver.environment,
        &driver.config.driver_id,
        &fork_req_id,
        &m1.id,
        &child_driver,
    )
    .unwrap();

    let mut child_config = driver.config.clone();
    child_config.driver_id = child_driver.clone();
    child_config.initial_message_id = None;
    let stage = temp.path().join(&child_driver);
    private_directory(&stage).unwrap();
    private_directory(&stage.join("messages")).unwrap();

    // 1. Mismatched Pod scope is refused.
    let err = hydrate_fork_messages(
        &driver.environment,
        &agents,
        &stage,
        &origin_json(&child_driver, &other_pod_uid),
        &child_config,
        &child_session,
    )
    .unwrap_err();
    assert!(err.to_string().contains("scope differs"), "{err:#}");

    // 2. Uncompleted parent Fork record is refused.
    let err = hydrate_fork_messages(
        &driver.environment,
        &agents,
        &stage,
        &origin_json(&child_driver, &pod_uid),
        &child_config,
        &child_session,
    )
    .unwrap_err();
    assert!(err.to_string().contains("completed fork"), "{err:#}");

    // 3. Matching scope + completed Fork hydrates Turn 1 and returns seed path.
    fork_rec.transition(MessageState::Completed);
    write_private_json(&message_path(&driver.dir, &fork_rec.id), &fork_rec).unwrap();
    let seed = hydrate_fork_messages(
        &driver.environment,
        &agents,
        &stage,
        &origin_json(&child_driver, &pod_uid),
        &child_config,
        &child_session,
    )
    .unwrap()
    .expect("seed path");
    assert!(seed.exists());
    assert_eq!(ordered_message_ids(&stage).unwrap(), vec![m1.id]);
}
