//! Regression tests for bounded/coalescing coordinator queues, stalled-sink
//! disconnection, concurrent client session caps, and per-session `Node`
//! update rate limiting (#8601).

use std::sync::Arc;
use std::time::Duration;

use codewire_tailnet::node::{DiscoPublic, Node, NodePublic, prefix_from_uuid};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use uuid::Uuid;

use super::*;
use crate::event_queue::{PushOutcome, RecvOutcome, coalescing_channel};
use crate::limits::CoordinatorLimits;

struct ChannelSource {
    rx: mpsc::UnboundedReceiver<SessionInput>,
}

impl SessionSource for ChannelSource {
    async fn next(&mut self) -> Option<SessionInput> {
        self.rx.recv().await
    }
}

struct BoundedSink {
    tx: mpsc::Sender<SessionOutput>,
}

impl SessionSink for BoundedSink {
    async fn send(&mut self, output: SessionOutput) -> bool {
        self.tx.send(output).await.is_ok()
    }
}

struct StaticVerifier;

impl PeerVerifier for StaticVerifier {
    fn verify<'a>(
        &'a self,
        _env_id: Uuid,
        _token: &'a str,
    ) -> crate::peer::BoxFuture<'a, Result<PeerProof, ProofError>> {
        Box::pin(async {
            Ok(PeerProof {
                generation: 1,
                expires_at: unix_now() + 600,
            })
        })
    }

    fn is_current<'a>(
        &'a self,
        _env_id: Uuid,
        generation: i64,
    ) -> crate::peer::BoxFuture<'a, Result<bool, ProofError>> {
        Box::pin(async move { Ok(generation == 1) })
    }
}

fn node_for(id: Uuid, preferred_derp: i32) -> Node {
    let mut key_raw = [0x11_u8; 32];
    key_raw[16..].copy_from_slice(id.as_bytes());
    let mut disco_raw = [0x22_u8; 32];
    disco_raw[16..].copy_from_slice(id.as_bytes());
    Node {
        id,
        as_of: time::OffsetDateTime::parse(
            "2026-06-19T12:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap(),
        key: NodePublic::from_raw(key_raw),
        disco_key: DiscoPublic::from_raw(disco_raw),
        preferred_derp,
        derp_latency: None,
        endpoints: vec![],
        addresses: vec![prefix_from_uuid(&id)],
    }
}

fn spawn_bounded(
    peers: Arc<PeerRegistry>,
    peer_id: Uuid,
    sidecar_id: Option<Uuid>,
    kind: PeerKind,
    principal: Principal,
    sink_capacity: usize,
) -> (
    mpsc::UnboundedSender<SessionInput>,
    mpsc::Receiver<SessionOutput>,
    JoinHandle<()>,
) {
    let (input_tx, input_rx) = mpsc::unbounded_channel();
    let (output_tx, output_rx) = mpsc::channel(sink_capacity);
    let proof = matches!(kind, PeerKind::Sidecar).then(|| PeerProof {
        generation: 1,
        expires_at: unix_now() + 600,
    });
    let context = SessionContext {
        peers,
        coordination: None,
        derp_map: crate::test_derp_map(),
        revocations: SessionRevocations::disabled_for_test(),
    };
    let checks = PeerChecks {
        verifier: Arc::new(StaticVerifier),
        recheck: Duration::from_secs(3600),
    };
    let task = tokio::spawn(run_peer_session(
        ChannelSource { rx: input_rx },
        BoundedSink { tx: output_tx },
        context,
        SessionPeer {
            peer_id,
            principal,
            sidecar_id,
            kind,
            transport: Transport::Connect,
            proof,
        },
        Some(checks),
        None,
        None,
    ));
    (input_tx, output_rx, task)
}

async fn next_bounded(rx: &mut mpsc::Receiver<SessionOutput>) -> SessionOutput {
    tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("bounded session output timed out")
        .expect("bounded session output closed unexpectedly")
}

#[tokio::test]
async fn stalled_sidecar_coalesces_concurrent_multi_client_flood_and_disconnects_cleanly() {
    let limits = CoordinatorLimits {
        max_clients_per_principal_per_env: 8,
        max_clients_per_env: 8,
        max_pending_events: 16,
        sink_send_timeout: Duration::from_millis(100),
        node_update_burst: 500,
        node_update_refill_interval: Duration::from_millis(1),
    };
    let peers = Arc::new(PeerRegistry::with_limits(limits));
    let sidecar_id = Uuid::new_v4();

    // Sink capacity 2 mirrors ConnectSink's bounded channel; once we read
    // DerpMap and stop draining, the sidecar stalls on outbound sends.
    let (_sidecar_tx, mut sidecar_out, sidecar_task) = spawn_bounded(
        peers.clone(),
        sidecar_id,
        None,
        PeerKind::Sidecar,
        Principal::Environment(sidecar_id),
        2,
    );
    assert!(matches!(
        next_bounded(&mut sidecar_out).await,
        SessionOutput::DerpMap(_)
    ));

    let client_count = 6_usize;
    let updates_per_client = 80_i32;
    let mut clients = Vec::with_capacity(client_count);
    for idx in 0..client_count {
        let client_id = Uuid::new_v4();
        let (tx, mut out, task) = spawn_bounded(
            peers.clone(),
            client_id,
            Some(sidecar_id),
            PeerKind::Client,
            Principal::User(format!("user-{idx}")),
            16,
        );
        assert!(matches!(
            next_bounded(&mut out).await,
            SessionOutput::DerpMap(_)
        ));
        clients.push((client_id, tx, out, task));
    }

    // Flood updates concurrently from all 6 clients while sidecar_out is stalled.
    for round in 1..=updates_per_client {
        for (client_id, tx, _, _) in &clients {
            tx.send(SessionInput::Node(node_for(*client_id, round)))
                .unwrap();
        }
        if let Some(pending) = peers.pending_event_count(sidecar_id) {
            assert!(
                pending <= client_count,
                "coalescing queue grew past distinct clients: pending={pending}, clients={client_count}"
            );
        }
    }

    // Stalled sidecar must disconnect cleanly within bounded timeout.
    tokio::time::timeout(Duration::from_secs(3), sidecar_task)
        .await
        .expect("stalled sidecar session failed to disconnect")
        .expect("stalled sidecar task panicked");
    assert_eq!(
        peers.pending_event_count(sidecar_id),
        None,
        "disconnected sidecar must be deregistered"
    );

    // Every client receives PeerRemove for the disconnected sidecar.
    for (_, tx, mut out, task) in clients {
        assert!(matches!(
            next_bounded(&mut out).await,
            SessionOutput::Peer(PeerEvent::Remove(id)) if id == sidecar_id
        ));
        drop(tx);
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("client teardown timed out")
            .expect("client task panicked");
    }
}

#[tokio::test]
async fn stalled_sidecar_disconnects_when_distinct_peer_events_overflow_bounded_queue() {
    let limits = CoordinatorLimits {
        max_clients_per_principal_per_env: 16,
        max_clients_per_env: 16,
        max_pending_events: 3,
        sink_send_timeout: Duration::from_secs(30),
        ..CoordinatorLimits::default()
    };
    let peers = Arc::new(PeerRegistry::with_limits(limits));
    let sidecar_id = Uuid::new_v4();
    let mut sidecar_reg = peers
        .register(sidecar_id, Some((1, 100)), None)
        .expect("sidecar registered");

    // 3 distinct clients fill the coalescing queue to capacity.
    for i in 0..3 {
        let client_id = Uuid::new_v4();
        let client_reg = peers
            .register(
                client_id,
                None,
                Some(ClientSlot {
                    env_id: sidecar_id,
                    principal: Principal::User(format!("user-{i}")),
                }),
            )
            .expect("client registered");
        peers.update_node(client_id, client_reg.owner, node_for(client_id, 1));
    }
    assert_eq!(peers.pending_event_count(sidecar_id), Some(3));

    // A 4th distinct client overflows the bounded queue and immediately frees
    // buffered entries rather than growing heap.
    let overflow_client = Uuid::new_v4();
    let overflow_reg = peers
        .register(
            overflow_client,
            None,
            Some(ClientSlot {
                env_id: sidecar_id,
                principal: Principal::User("user-overflow".into()),
            }),
        )
        .expect("overflow client registered");
    peers.update_node(
        overflow_client,
        overflow_reg.owner,
        node_for(overflow_client, 1),
    );
    assert_eq!(peers.pending_event_count(sidecar_id), Some(0));
    assert!(matches!(
        sidecar_reg.events.recv().await,
        RecvOutcome::Overflowed
    ));
}

#[tokio::test]
async fn client_session_caps_enforce_per_principal_and_per_env_and_release_on_close() {
    let limits = CoordinatorLimits {
        max_clients_per_principal_per_env: 2,
        max_clients_per_env: 3,
        ..CoordinatorLimits::default()
    };
    let peers = Arc::new(PeerRegistry::with_limits(limits));
    let env_a = Uuid::new_v4();
    let env_b = Uuid::new_v4();

    // user-1 opens 2 sessions on env_a (reaches per-principal cap = 2).
    let (u1_a1_tx, mut u1_a1_out, u1_a1_task) = spawn_bounded(
        peers.clone(),
        Uuid::new_v4(),
        Some(env_a),
        PeerKind::Client,
        Principal::User("user-1".into()),
        8,
    );
    let (u1_a2_tx, mut u1_a2_out, u1_a2_task) = spawn_bounded(
        peers.clone(),
        Uuid::new_v4(),
        Some(env_a),
        PeerKind::Client,
        Principal::User("user-1".into()),
        8,
    );
    assert!(matches!(
        next_bounded(&mut u1_a1_out).await,
        SessionOutput::DerpMap(_)
    ));
    assert!(matches!(
        next_bounded(&mut u1_a2_out).await,
        SessionOutput::DerpMap(_)
    ));

    // 3rd session for user-1 on env_a is rejected with SessionLimitExceeded.
    let (_u1_a3_tx, mut u1_a3_out, u1_a3_task) = spawn_bounded(
        peers.clone(),
        Uuid::new_v4(),
        Some(env_a),
        PeerKind::Client,
        Principal::User("user-1".into()),
        8,
    );
    assert!(matches!(
        next_bounded(&mut u1_a3_out).await,
        SessionOutput::SessionLimitExceeded
    ));
    tokio::time::timeout(Duration::from_secs(3), u1_a3_task)
        .await
        .expect("rejected session did not end")
        .expect("rejected session panicked");

    // user-2 opens 1 session on env_a (reaches per-env cap = 3).
    let (u2_a1_tx, mut u2_a1_out, u2_a1_task) = spawn_bounded(
        peers.clone(),
        Uuid::new_v4(),
        Some(env_a),
        PeerKind::Client,
        Principal::User("user-2".into()),
        8,
    );
    assert!(matches!(
        next_bounded(&mut u2_a1_out).await,
        SessionOutput::DerpMap(_)
    ));

    // 2nd session for user-2 on env_a is rejected by the per-environment cap.
    let (_u2_a2_tx, mut u2_a2_out, u2_a2_task) = spawn_bounded(
        peers.clone(),
        Uuid::new_v4(),
        Some(env_a),
        PeerKind::Client,
        Principal::User("user-2".into()),
        8,
    );
    assert!(matches!(
        next_bounded(&mut u2_a2_out).await,
        SessionOutput::SessionLimitExceeded
    ));
    tokio::time::timeout(Duration::from_secs(3), u2_a2_task)
        .await
        .expect("env-capped session did not end")
        .expect("env-capped session panicked");

    // user-1 can still open a session on a different environment (env_b).
    let (u1_b1_tx, mut u1_b1_out, u1_b1_task) = spawn_bounded(
        peers.clone(),
        Uuid::new_v4(),
        Some(env_b),
        PeerKind::Client,
        Principal::User("user-1".into()),
        8,
    );
    assert!(matches!(
        next_bounded(&mut u1_b1_out).await,
        SessionOutput::DerpMap(_)
    ));

    // Closing one of user-1's sessions on env_a frees its slot.
    drop(u1_a1_tx);
    tokio::time::timeout(Duration::from_secs(3), u1_a1_task)
        .await
        .expect("closed session did not end")
        .expect("closed session panicked");

    let (u1_a4_tx, mut u1_a4_out, u1_a4_task) = spawn_bounded(
        peers.clone(),
        Uuid::new_v4(),
        Some(env_a),
        PeerKind::Client,
        Principal::User("user-1".into()),
        8,
    );
    assert!(matches!(
        next_bounded(&mut u1_a4_out).await,
        SessionOutput::DerpMap(_)
    ));

    drop((u1_a2_tx, u2_a1_tx, u1_b1_tx, u1_a4_tx));
    for task in [u1_a2_task, u2_a1_task, u1_b1_task, u1_a4_task] {
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("session teardown timed out")
            .expect("session task panicked");
    }
}

#[tokio::test]
async fn inbound_node_update_rate_limit_disconnects_flooding_client() {
    let limits = CoordinatorLimits {
        node_update_burst: 3,
        node_update_refill_interval: Duration::from_secs(60),
        ..CoordinatorLimits::default()
    };
    let peers = Arc::new(PeerRegistry::with_limits(limits));
    let sidecar_id = Uuid::new_v4();
    let client_id = Uuid::new_v4();

    let (sidecar_tx, mut sidecar_out, sidecar_task) = spawn_bounded(
        peers.clone(),
        sidecar_id,
        None,
        PeerKind::Sidecar,
        Principal::Environment(sidecar_id),
        16,
    );
    let (client_tx, mut client_out, client_task) = spawn_bounded(
        peers.clone(),
        client_id,
        Some(sidecar_id),
        PeerKind::Client,
        Principal::User("flooder".into()),
        16,
    );
    assert!(matches!(
        next_bounded(&mut sidecar_out).await,
        SessionOutput::DerpMap(_)
    ));
    assert!(matches!(
        next_bounded(&mut client_out).await,
        SessionOutput::DerpMap(_)
    ));

    // First 3 updates fit within burst.
    for derp in 1..=3 {
        client_tx
            .send(SessionInput::Node(node_for(client_id, derp)))
            .unwrap();
    }
    // 4th update exceeds the burst and terminates the client with RateLimited.
    client_tx
        .send(SessionInput::Node(node_for(client_id, 4)))
        .unwrap();

    assert!(matches!(
        next_bounded(&mut client_out).await,
        SessionOutput::RateLimited
    ));
    tokio::time::timeout(Duration::from_secs(3), client_task)
        .await
        .expect("rate-limited client did not end")
        .expect("rate-limited client panicked");

    // Sidecar eventually observes PeerRemove for the disconnected client.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if matches!(
                next_bounded(&mut sidecar_out).await,
                SessionOutput::Peer(PeerEvent::Remove(id)) if id == client_id
            ) {
                break;
            }
        }
    })
    .await
    .expect("sidecar did not observe rate-limited client removal");

    drop(sidecar_tx);
    tokio::time::timeout(Duration::from_secs(3), sidecar_task)
        .await
        .expect("sidecar teardown timed out")
        .expect("sidecar task panicked");
}

#[tokio::test]
async fn remote_event_coalescing_queue_stays_bounded_under_flood() {
    let (tx, mut rx) = coalescing_channel::<RemoteEvent>(3);
    let peer_ids = [Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];

    for round in 1..=1_000 {
        for &peer_id in &peer_ids {
            let event = RemoteEvent::Client(Box::new(ClientNodeMessage {
                node: node_for(peer_id, round),
                admission: None,
            }));
            let outcome = tx.push(peer_id, event);
            if round == 1 {
                assert_eq!(outcome, PushOutcome::Enqueued);
            } else {
                assert_eq!(outcome, PushOutcome::Coalesced);
            }
        }
    }
    assert_eq!(tx.pending_len(), 3);

    // Every popped event carries the latest state (round 1000).
    for _ in 0..3 {
        match rx.recv().await {
            RecvOutcome::Item(RemoteEvent::Client(msg)) => {
                assert_eq!(msg.node.preferred_derp, 1_000);
            }
            _ => panic!("expected RemoteEvent::Client"),
        }
    }
    assert_eq!(tx.pending_len(), 0);
}
