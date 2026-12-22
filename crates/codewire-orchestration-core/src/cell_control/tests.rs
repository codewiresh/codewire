use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use codewire_tls::test_support::SyntheticPki;
use codewire_tls::{ConnectOriginTransport, PeerTlsListener, TlsPeer};
use time::OffsetDateTime;

use super::client::{CellControlClient, ConnectCellControlClient, DEFAULT_CELL_CONTROL_TIMEOUT};
use super::identity::CellIdentityAuthorizer;
use super::service::cell_control_app;
use super::store::CellControlStore;
use super::{
    CellArtifactState, CellCommandExecutor, CellConfig, CellControlError, CellDispatcher,
    CellEnvironmentExistence, CellEnvironmentState, CellId, CellRole, CheckpointMetadataReport,
    DEFAULT_PRIMARY_CELL_ID, EnvironmentExistenceRecord, EnvironmentStateOutcome,
    EnvironmentStateReport, MAX_EXISTENCE_LOOKUP_IDS, MAX_USAGE_SAMPLES, MtlsCellDispatcher,
    PRIMARY_ADVISORY_LOCK_ID, SnapshotMetadataReport, UsageLedgerSample, advisory_lock_id_for_cell,
    cell_dispatch_app,
};

const SERVER_HOST: &str = "cell-control.internal.test";
const CELL_DNS_SUFFIX: &str = "cell.codewire.internal";

#[derive(Clone, Debug)]
struct EnvRecord {
    cell_id: CellId,
    state: CellEnvironmentState,
    recoverable: bool,
    operation_generation: i64,
    error_reason: Option<String>,
    total_running_seconds: i64,
}

#[derive(Clone, Debug)]
struct ArtifactRecord {
    cell_id: CellId,
    state: CellArtifactState,
    size_bytes: Option<i64>,
    failure_code: Option<String>,
    live_checkpoint_record_json: Option<String>,
}

#[derive(Default)]
struct InMemoryState {
    environments: BTreeMap<String, EnvRecord>,
    snapshots: BTreeMap<String, ArtifactRecord>,
    checkpoints: BTreeMap<String, ArtifactRecord>,
    seen_usage_keys: BTreeSet<String>,
}

#[derive(Clone, Default)]
struct InMemoryCellControlStore {
    state: Arc<Mutex<InMemoryState>>,
}

impl InMemoryCellControlStore {
    fn insert_env(
        &self,
        id: &str,
        cell_id: &str,
        state: CellEnvironmentState,
        recoverable: bool,
        operation_generation: i64,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.environments.insert(
            id.to_owned(),
            EnvRecord {
                cell_id: CellId::parse(cell_id).expect("valid cell_id"),
                state,
                recoverable,
                operation_generation,
                error_reason: None,
                total_running_seconds: 0,
            },
        );
    }

    fn insert_snapshot(&self, id: &str, cell_id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.snapshots.insert(
            id.to_owned(),
            ArtifactRecord {
                cell_id: CellId::parse(cell_id).expect("valid cell_id"),
                state: CellArtifactState::Capturing,
                size_bytes: None,
                failure_code: None,
                live_checkpoint_record_json: None,
            },
        );
    }

    fn insert_checkpoint(&self, id: &str, cell_id: &str) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.checkpoints.insert(
            id.to_owned(),
            ArtifactRecord {
                cell_id: CellId::parse(cell_id).expect("valid cell_id"),
                state: CellArtifactState::Capturing,
                size_bytes: None,
                failure_code: None,
                live_checkpoint_record_json: None,
            },
        );
    }

    fn get_env(&self, id: &str) -> Option<EnvRecord> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.environments.get(id).cloned()
    }

    fn get_snapshot(&self, id: &str) -> Option<ArtifactRecord> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.snapshots.get(id).cloned()
    }

    fn get_checkpoint(&self, id: &str) -> Option<ArtifactRecord> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.checkpoints.get(id).cloned()
    }
}

#[async_trait]
impl CellControlStore for InMemoryCellControlStore {
    async fn report_environment_state(
        &self,
        caller_cell: &CellId,
        report: &EnvironmentStateReport,
    ) -> Result<EnvironmentStateOutcome, CellControlError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(env) = guard.environments.get_mut(&report.environment_id) else {
            return Err(CellControlError::NotFound);
        };
        if &env.cell_id != caller_cell {
            return Err(CellControlError::PermissionDenied);
        }
        if report.operation_generation < env.operation_generation {
            return Ok(EnvironmentStateOutcome {
                current_state: env.state,
                operation_generation: env.operation_generation,
                applied: false,
            });
        }
        env.state = report.state;
        env.operation_generation = report.operation_generation;
        env.recoverable = report.recoverable;
        env.error_reason.clone_from(&report.error_reason);
        Ok(EnvironmentStateOutcome {
            current_state: env.state,
            operation_generation: env.operation_generation,
            applied: true,
        })
    }

    async fn lookup_environment_existence(
        &self,
        caller_cell: &CellId,
        environment_ids: &[String],
    ) -> Result<Vec<EnvironmentExistenceRecord>, CellControlError> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut results = Vec::with_capacity(environment_ids.len());
        for env_id in environment_ids {
            match guard.environments.get(env_id) {
                Some(env) => {
                    if &env.cell_id != caller_cell {
                        return Err(CellControlError::PermissionDenied);
                    }
                    results.push(EnvironmentExistenceRecord {
                        environment_id: env_id.clone(),
                        existence: env.state.to_existence(env.recoverable),
                        state: Some(env.state),
                        operation_generation: env.operation_generation,
                    });
                }
                None => {
                    results.push(EnvironmentExistenceRecord {
                        environment_id: env_id.clone(),
                        existence: CellEnvironmentExistence::NotFound,
                        state: None,
                        operation_generation: 0,
                    });
                }
            }
        }
        Ok(results)
    }

    async fn report_snapshot_metadata(
        &self,
        caller_cell: &CellId,
        report: &SnapshotMetadataReport,
    ) -> Result<bool, CellControlError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(snap) = guard.snapshots.get_mut(&report.snapshot_id) else {
            return Err(CellControlError::NotFound);
        };
        if &snap.cell_id != caller_cell {
            return Err(CellControlError::PermissionDenied);
        }
        snap.state = report.state;
        if let Some(size) = report.size_bytes {
            snap.size_bytes = Some(size);
        }
        snap.failure_code.clone_from(&report.failure_code);
        Ok(true)
    }

    async fn report_checkpoint_metadata(
        &self,
        caller_cell: &CellId,
        report: &CheckpointMetadataReport,
    ) -> Result<bool, CellControlError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(cp) = guard.checkpoints.get_mut(&report.checkpoint_id) else {
            return Err(CellControlError::NotFound);
        };
        if &cp.cell_id != caller_cell {
            return Err(CellControlError::PermissionDenied);
        }
        cp.state = report.state;
        if let Some(size) = report.size_bytes {
            cp.size_bytes = Some(size);
        }
        cp.failure_code.clone_from(&report.failure_code);
        if report.live_checkpoint_record_json.is_some() {
            cp.live_checkpoint_record_json
                .clone_from(&report.live_checkpoint_record_json);
        }
        Ok(true)
    }

    async fn report_usage_ledger(
        &self,
        caller_cell: &CellId,
        samples: &[UsageLedgerSample],
    ) -> Result<u32, CellControlError> {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for sample in samples {
            let Some(env) = guard.environments.get(&sample.environment_id) else {
                return Err(CellControlError::NotFound);
            };
            if &env.cell_id != caller_cell {
                return Err(CellControlError::PermissionDenied);
            }
        }
        let mut accepted: u32 = 0;
        for sample in samples {
            if guard.seen_usage_keys.insert(sample.idempotency_key.clone()) {
                if let Some(env) = guard.environments.get_mut(&sample.environment_id) {
                    env.total_running_seconds += sample.running_seconds_delta;
                }
                accepted = accepted.saturating_add(1);
            }
        }
        Ok(accepted)
    }
}

async fn spawn_mtls_server(
    pki: &SyntheticPki,
    store: Arc<InMemoryCellControlStore>,
    authorizer: Arc<CellIdentityAuthorizer>,
) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let address = listener.local_addr().expect("listener local addr");
    let files = pki
        .files
        .clone()
        .with_client_roots(pki.roots.clone())
        .expect("attach client roots");
    let peer_listener = PeerTlsListener::new(listener, files).expect("create peer TLS listener");
    let app = cell_control_app(store, authorizer);
    tokio::spawn(async move {
        let _ = axum::serve(
            peer_listener,
            app.into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await;
    });
    address
}

fn build_mtls_client(
    pki: &SyntheticPki,
    server_addr: SocketAddr,
    client_cert: &std::path::Path,
    client_key: &std::path::Path,
) -> ConnectCellControlClient {
    let origin = format!("https://{SERVER_HOST}:{}", server_addr.port());
    let transport = ConnectOriginTransport::for_origin(&origin, &pki.roots)
        .expect("origin transport")
        .with_client_identity(client_cert, client_key)
        .expect("client identity")
        .dialing(IpAddr::V4(Ipv4Addr::LOCALHOST));
    ConnectCellControlClient::from_transport(&origin, transport, DEFAULT_CELL_CONTROL_TIMEOUT)
        .expect("cell control client")
}

#[test]
fn cell_id_validation_matches_database_constraint() {
    assert!(CellId::parse("eu-1").is_ok());
    assert!(CellId::parse("us-1").is_ok());
    assert!(CellId::parse("a").is_ok());
    assert!(CellId::parse(&"a".repeat(64)).is_ok());

    for invalid in ["", " ", "-us-1", "US-1", "us_1", "us.1", &"a".repeat(65)] {
        assert!(
            CellId::parse(invalid).is_err(),
            "expected '{invalid}' to be rejected"
        );
    }
}

#[test]
fn checkpoint_metadata_report_debug_redacts_live_record_json() {
    let report = CheckpointMetadataReport {
        checkpoint_id: "cp-1".to_owned(),
        state: CellArtifactState::Ready,
        size_bytes: Some(4096),
        failure_code: None,
        live_checkpoint_record_json: Some(r#"{"canary":"secret-checkpoint-payload"}"#.to_owned()),
        observed_at: OffsetDateTime::now_utc(),
    };
    let rendered = format!("{report:?}");
    assert!(rendered.contains("[REDACTED]"));
    assert!(!rendered.contains("secret-checkpoint-payload"));
}

#[tokio::test]
async fn mtls_cell_control_enforces_caller_cell_id_across_all_rpcs() {
    let pki = SyntheticPki::new(SERVER_HOST);
    let store = Arc::new(InMemoryCellControlStore::default());
    store.insert_env("env-us-1", "us-1", CellEnvironmentState::Creating, true, 1);
    store.insert_env("env-eu-1", "eu-1", CellEnvironmentState::Running, true, 1);
    store.insert_snapshot("snap-us-1", "us-1");
    store.insert_snapshot("snap-eu-1", "eu-1");
    store.insert_checkpoint("cp-us-1", "us-1");
    store.insert_checkpoint("cp-eu-1", "eu-1");

    let authorizer = Arc::new(
        CellIdentityAuthorizer::from_dns_suffix(
            [
                CellId::parse("eu-1").expect("eu-1"),
                CellId::parse("us-1").expect("us-1"),
            ],
            CELL_DNS_SUFFIX,
        )
        .expect("authorizer"),
    );
    let addr = spawn_mtls_server(&pki, store.clone(), authorizer).await;

    let (us_cert, us_key) = pki.client_identity(&format!("us-1.{CELL_DNS_SUFFIX}"));
    let us_client = build_mtls_client(&pki, addr, &us_cert, &us_key);

    // 1. ReportEnvironmentState succeeds for us-1 and updates state + generation.
    let outcome = us_client
        .report_environment_state(EnvironmentStateReport {
            environment_id: "env-us-1".to_owned(),
            operation_generation: 2,
            state: CellEnvironmentState::Running,
            error_reason: None,
            recoverable: true,
            observed_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("us-1 report_environment_state");
    assert!(outcome.applied);
    assert_eq!(outcome.current_state, CellEnvironmentState::Running);
    assert_eq!(outcome.operation_generation, 2);

    // Stale generation is fenced (applied = false, state unchanged).
    let fenced = us_client
        .report_environment_state(EnvironmentStateReport {
            environment_id: "env-us-1".to_owned(),
            operation_generation: 1,
            state: CellEnvironmentState::Stopped,
            error_reason: None,
            recoverable: true,
            observed_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("stale report fenced cleanly");
    assert!(!fenced.applied);
    assert_eq!(fenced.current_state, CellEnvironmentState::Running);
    assert_eq!(fenced.operation_generation, 2);

    // Cross-cell ReportEnvironmentState targeting eu-1 is refused PERMISSION_DENIED.
    let cross_env = us_client
        .report_environment_state(EnvironmentStateReport {
            environment_id: "env-eu-1".to_owned(),
            operation_generation: 5,
            state: CellEnvironmentState::Destroyed,
            error_reason: None,
            recoverable: false,
            observed_at: OffsetDateTime::now_utc(),
        })
        .await;
    assert!(matches!(cross_env, Err(CellControlError::PermissionDenied)));
    assert_eq!(
        store.get_env("env-eu-1").expect("eu env").state,
        CellEnvironmentState::Running
    );

    // 2. LookupEnvironmentExistence returns Active and NotFound for us-1,
    //    and refuses cross-cell eu-1 with PermissionDenied.
    let lookup = us_client
        .lookup_environment_existence(&["env-us-1".to_owned(), "env-missing".to_owned()])
        .await
        .expect("us-1 lookup");
    assert_eq!(lookup.len(), 2);
    assert_eq!(lookup[0].existence, CellEnvironmentExistence::Active);
    assert_eq!(lookup[0].state, Some(CellEnvironmentState::Running));
    assert_eq!(lookup[0].operation_generation, 2);
    assert_eq!(lookup[1].existence, CellEnvironmentExistence::NotFound);
    assert_eq!(lookup[1].state, None);

    let cross_lookup = us_client
        .lookup_environment_existence(&["env-eu-1".to_owned()])
        .await;
    assert!(matches!(
        cross_lookup,
        Err(CellControlError::PermissionDenied)
    ));

    // 3. ReportSnapshotMetadata succeeds for us-1, fails cross-cell for eu-1.
    let snap_applied = us_client
        .report_snapshot_metadata(SnapshotMetadataReport {
            snapshot_id: "snap-us-1".to_owned(),
            state: CellArtifactState::Ready,
            size_bytes: Some(1_048_576),
            failure_code: None,
            observed_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("us-1 snapshot metadata");
    assert!(snap_applied);
    let snap_row = store.get_snapshot("snap-us-1").expect("snap-us-1");
    assert_eq!(snap_row.state, CellArtifactState::Ready);
    assert_eq!(snap_row.size_bytes, Some(1_048_576));

    let cross_snap = us_client
        .report_snapshot_metadata(SnapshotMetadataReport {
            snapshot_id: "snap-eu-1".to_owned(),
            state: CellArtifactState::Ready,
            size_bytes: Some(100),
            failure_code: None,
            observed_at: OffsetDateTime::now_utc(),
        })
        .await;
    assert!(matches!(
        cross_snap,
        Err(CellControlError::PermissionDenied)
    ));

    // 4. ReportCheckpointMetadata succeeds for us-1, fails cross-cell for eu-1.
    let cp_applied = us_client
        .report_checkpoint_metadata(CheckpointMetadataReport {
            checkpoint_id: "cp-us-1".to_owned(),
            state: CellArtifactState::Ready,
            size_bytes: Some(2_097_152),
            failure_code: None,
            live_checkpoint_record_json: Some(r#"{"version":1,"vcpu":2}"#.to_owned()),
            observed_at: OffsetDateTime::now_utc(),
        })
        .await
        .expect("us-1 checkpoint metadata");
    assert!(cp_applied);
    let cp_row = store.get_checkpoint("cp-us-1").expect("cp-us-1");
    assert_eq!(cp_row.state, CellArtifactState::Ready);
    assert_eq!(
        cp_row.live_checkpoint_record_json.as_deref(),
        Some(r#"{"version":1,"vcpu":2}"#)
    );

    let cross_cp = us_client
        .report_checkpoint_metadata(CheckpointMetadataReport {
            checkpoint_id: "cp-eu-1".to_owned(),
            state: CellArtifactState::Failed,
            size_bytes: None,
            failure_code: Some("disk_full".to_owned()),
            live_checkpoint_record_json: None,
            observed_at: OffsetDateTime::now_utc(),
        })
        .await;
    assert!(matches!(cross_cp, Err(CellControlError::PermissionDenied)));

    // 5. ReportUsageLedger accepts valid samples idempotently, rejects cross-cell.
    let accepted = us_client
        .report_usage_ledger(&[UsageLedgerSample {
            environment_id: "env-us-1".to_owned(),
            running_seconds_delta: 60,
            observed_at: OffsetDateTime::now_utc(),
            idempotency_key: "us-1:env-us-1:1".to_owned(),
        }])
        .await
        .expect("us-1 usage ledger");
    assert_eq!(accepted, 1);
    assert_eq!(
        store
            .get_env("env-us-1")
            .expect("us env")
            .total_running_seconds,
        60
    );

    // Duplicate idempotency_key does not double-count.
    let dup = us_client
        .report_usage_ledger(&[UsageLedgerSample {
            environment_id: "env-us-1".to_owned(),
            running_seconds_delta: 60,
            observed_at: OffsetDateTime::now_utc(),
            idempotency_key: "us-1:env-us-1:1".to_owned(),
        }])
        .await
        .expect("duplicate usage sample");
    assert_eq!(dup, 0);
    assert_eq!(
        store
            .get_env("env-us-1")
            .expect("us env")
            .total_running_seconds,
        60
    );

    let cross_usage = us_client
        .report_usage_ledger(&[UsageLedgerSample {
            environment_id: "env-eu-1".to_owned(),
            running_seconds_delta: 60,
            observed_at: OffsetDateTime::now_utc(),
            idempotency_key: "us-1:env-eu-1:1".to_owned(),
        }])
        .await;
    assert!(matches!(
        cross_usage,
        Err(CellControlError::PermissionDenied)
    ));
}

#[tokio::test]
async fn mtls_rejects_wildcard_ambiguous_unknown_and_anonymous_clients() {
    let pki = SyntheticPki::new(SERVER_HOST);
    let store = Arc::new(InMemoryCellControlStore::default());
    store.insert_env("env-us-1", "us-1", CellEnvironmentState::Running, true, 1);

    let authorizer = Arc::new(
        CellIdentityAuthorizer::from_dns_suffix(
            [
                CellId::parse("eu-1").expect("eu-1"),
                CellId::parse("us-1").expect("us-1"),
            ],
            CELL_DNS_SUFFIX,
        )
        .expect("authorizer"),
    );
    let addr = spawn_mtls_server(&pki, store, authorizer).await;

    // Wildcard DNS SAN must be refused even when signed by the trusted CA.
    let (wild_cert, wild_key) =
        pki.client_identity_with_sans("wildcard", vec![format!("*.{CELL_DNS_SUFFIX}")]);
    let wild_client = build_mtls_client(&pki, addr, &wild_cert, &wild_key);
    assert!(matches!(
        wild_client
            .lookup_environment_existence(&["env-us-1".to_owned()])
            .await,
        Err(CellControlError::PermissionDenied)
    ));

    // Multi-SAN cert naming two cells is ambiguous and must be refused.
    let (multi_cert, multi_key) = pki.client_identity_with_sans(
        "multi-cell",
        vec![
            format!("eu-1.{CELL_DNS_SUFFIX}"),
            format!("us-1.{CELL_DNS_SUFFIX}"),
        ],
    );
    let multi_client = build_mtls_client(&pki, addr, &multi_cert, &multi_key);
    assert!(matches!(
        multi_client
            .lookup_environment_existence(&["env-us-1".to_owned()])
            .await,
        Err(CellControlError::PermissionDenied)
    ));

    // Unknown DNS SAN signed by the same CA is refused.
    let (unknown_cert, unknown_key) = pki.client_identity(&format!("ap-1.{CELL_DNS_SUFFIX}"));
    let unknown_client = build_mtls_client(&pki, addr, &unknown_cert, &unknown_key);
    assert!(matches!(
        unknown_client
            .lookup_environment_existence(&["env-us-1".to_owned()])
            .await,
        Err(CellControlError::PermissionDenied)
    ));

    // Anonymous TLS client (no client cert) fails closed as Unauthenticated.
    let origin = format!("https://{SERVER_HOST}:{}", addr.port());
    let anon_transport = ConnectOriginTransport::for_origin(&origin, &pki.roots)
        .expect("anon transport")
        .dialing(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let anon_client = ConnectCellControlClient::from_transport(
        &origin,
        anon_transport,
        DEFAULT_CELL_CONTROL_TIMEOUT,
    )
    .expect("anon client");
    assert!(matches!(
        anon_client
            .lookup_environment_existence(&["env-us-1".to_owned()])
            .await,
        Err(CellControlError::Unauthenticated)
    ));
}

#[tokio::test]
async fn validation_and_terminal_existence_verdicts_are_enforced() {
    let pki = SyntheticPki::new(SERVER_HOST);
    let store = Arc::new(InMemoryCellControlStore::default());
    store.insert_env(
        "env-destroyed",
        "us-1",
        CellEnvironmentState::Destroyed,
        false,
        3,
    );
    store.insert_env(
        "env-failed-fatal",
        "us-1",
        CellEnvironmentState::Error,
        false,
        2,
    );
    store.insert_env(
        "env-failed-recoverable",
        "us-1",
        CellEnvironmentState::Error,
        true,
        2,
    );
    store.insert_snapshot("snap-us-1", "us-1");
    store.insert_checkpoint("cp-us-1", "us-1");

    let authorizer = Arc::new(
        CellIdentityAuthorizer::from_dns_suffix(
            [CellId::parse("us-1").expect("us-1")],
            CELL_DNS_SUFFIX,
        )
        .expect("authorizer"),
    );
    let addr = spawn_mtls_server(&pki, store, authorizer).await;
    let (us_cert, us_key) = pki.client_identity(&format!("us-1.{CELL_DNS_SUFFIX}"));
    let client = build_mtls_client(&pki, addr, &us_cert, &us_key);

    // Terminal existence classification for orphan sweeper safety.
    let results = client
        .lookup_environment_existence(&[
            "env-destroyed".to_owned(),
            "env-failed-fatal".to_owned(),
            "env-failed-recoverable".to_owned(),
            "env-never-existed".to_owned(),
        ])
        .await
        .expect("lookup terminal verdicts");
    assert_eq!(
        results[0].existence,
        CellEnvironmentExistence::TerminalDestroyed
    );
    assert_eq!(
        results[1].existence,
        CellEnvironmentExistence::TerminalFailed
    );
    // Recoverable error is still Active so orphan sweeper never reaps it.
    assert_eq!(results[2].existence, CellEnvironmentExistence::Active);
    assert_eq!(results[3].existence, CellEnvironmentExistence::NotFound);

    // Batch limit enforcement (>256 IDs rejected).
    let too_many: Vec<String> = (0..=MAX_EXISTENCE_LOOKUP_IDS)
        .map(|i| format!("env-{i}"))
        .collect();
    assert!(matches!(
        client.lookup_environment_existence(&too_many).await,
        Err(CellControlError::InvalidArgument(_))
    ));

    // FAILED snapshot without failure_code is rejected.
    assert!(matches!(
        client
            .report_snapshot_metadata(SnapshotMetadataReport {
                snapshot_id: "snap-us-1".to_owned(),
                state: CellArtifactState::Failed,
                size_bytes: None,
                failure_code: None,
                observed_at: OffsetDateTime::now_utc(),
            })
            .await,
        Err(CellControlError::InvalidArgument(_))
    ));

    // Checkpoint with non-object live_checkpoint_record_json is rejected.
    assert!(matches!(
        client
            .report_checkpoint_metadata(CheckpointMetadataReport {
                checkpoint_id: "cp-us-1".to_owned(),
                state: CellArtifactState::Ready,
                size_bytes: Some(128),
                failure_code: None,
                live_checkpoint_record_json: Some("[1, 2, 3]".to_owned()),
                observed_at: OffsetDateTime::now_utc(),
            })
            .await,
        Err(CellControlError::InvalidArgument(_))
    ));

    // Usage ledger negative delta and batch limit rejected.
    assert!(matches!(
        client
            .report_usage_ledger(&[UsageLedgerSample {
                environment_id: "env-destroyed".to_owned(),
                running_seconds_delta: -5,
                observed_at: OffsetDateTime::now_utc(),
                idempotency_key: "neg-1".to_owned(),
            }])
            .await,
        Err(CellControlError::InvalidArgument(_))
    ));
    let too_many_samples: Vec<UsageLedgerSample> = (0..=MAX_USAGE_SAMPLES)
        .map(|i| UsageLedgerSample {
            environment_id: "env-destroyed".to_owned(),
            running_seconds_delta: 1,
            observed_at: OffsetDateTime::now_utc(),
            idempotency_key: format!("k-{i}"),
        })
        .collect();
    assert!(matches!(
        client.report_usage_ledger(&too_many_samples).await,
        Err(CellControlError::InvalidArgument(_))
    ));
}

#[tokio::test]
async fn unreachable_eu_server_returns_transient_error_for_fail_closed_orphan_sweeper() {
    let pki = SyntheticPki::new(SERVER_HOST);
    let (us_cert, us_key) = pki.client_identity(&format!("us-1.{CELL_DNS_SUFFIX}"));

    // Bind and immediately drop a TCP listener so the port refuses connections.
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind closed port");
    let closed_addr = closed_listener.local_addr().expect("closed local addr");
    drop(closed_listener);

    let origin = format!("https://{SERVER_HOST}:{}", closed_addr.port());
    let transport = ConnectOriginTransport::for_origin(&origin, &pki.roots)
        .expect("origin transport")
        .with_client_identity(&us_cert, &us_key)
        .expect("client identity")
        .dialing(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let client =
        ConnectCellControlClient::from_transport(&origin, transport, Duration::from_secs(2))
            .expect("client");

    let err = client
        .lookup_environment_existence(&["env-us-1".to_owned()])
        .await
        .expect_err("unreachable EU server must error, never return NotFound");
    assert!(
        err.is_transient_or_unreachable(),
        "expected transient/unreachable error for fail-closed orphan sweeper, got {err:?}"
    );
}

#[test]
fn cell_config_enforces_execution_role_invariants_and_loop_isolation() {
    use std::collections::BTreeMap;

    let map_lookup = |entries: &[(&str, &str)]| {
        let map: BTreeMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| map.get(key).cloned()
    };

    // Default primary mode: eu-1, legacy EU advisory lock, all loops allowed.
    let primary = CellConfig::from_lookup(map_lookup(&[])).expect("default primary config");
    assert_eq!(primary.role, CellRole::Primary);
    assert_eq!(primary.cell_id.as_str(), DEFAULT_PRIMARY_CELL_ID);
    assert_eq!(primary.advisory_lock_id(), PRIMARY_ADVISORY_LOCK_ID);
    let all_loops: Vec<String> = [
        "env-reconciler",
        "sandbox-liveness",
        "billing-session",
        "image-cache",
        "warm-pool",
        "credential-relay",
        "abandoned-leases",
        "audit-log",
        "automations",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    let (allowed, disabled) = primary.filter_worker_loops(&all_loops);
    assert_eq!(allowed, all_loops);
    assert!(disabled.is_empty());

    // Invalid role is rejected fail-closed.
    assert!(CellConfig::from_lookup(map_lookup(&[("CODEWIRE_CELL_ROLE", "standby")])).is_err());

    // Execution mode requires explicit CODEWIRE_CELL_ID, CELL_POOL_DATABASE_URL,
    // and EU CellControlService mTLS client config.
    assert!(CellConfig::from_lookup(map_lookup(&[("CODEWIRE_CELL_ROLE", "execution")])).is_err());
    assert!(
        CellConfig::from_lookup(map_lookup(&[
            ("CODEWIRE_CELL_ROLE", "execution"),
            ("CODEWIRE_CELL_ID", "us-1"),
        ]))
        .is_err()
    );
    assert!(
        CellConfig::from_lookup(map_lookup(&[
            ("CODEWIRE_CELL_ROLE", "execution"),
            ("CODEWIRE_CELL_ID", "us-1"),
            (
                "CELL_POOL_DATABASE_URL",
                "postgres://cell:pw@cell-pool-db.internal:5432/cell_pool"
            ),
        ]))
        .is_err()
    );

    let us_exec = CellConfig::from_lookup(map_lookup(&[
        ("CODEWIRE_CELL_ROLE", "execution"),
        ("CODEWIRE_CELL_ID", "us-1"),
        (
            "CELL_POOL_DATABASE_URL",
            "postgres://cell:pw@cell-pool-db.internal:5432/cell_pool",
        ),
        (
            "CODEWIRE_CELL_CONTROL_URL",
            "https://cell-control.internal:8091",
        ),
        ("CODEWIRE_CELL_CONTROL_CA_FILE", "/run/secrets/ca.pem"),
        ("CODEWIRE_CELL_CONTROL_CERT_FILE", "/run/secrets/tls.crt"),
        ("CODEWIRE_CELL_CONTROL_KEY_FILE", "/run/secrets/tls.key"),
    ]))
    .expect("valid execution cell config");
    assert_eq!(us_exec.role, CellRole::Execution);
    assert_eq!(us_exec.cell_id.as_str(), "us-1");
    assert_ne!(us_exec.advisory_lock_id(), PRIMARY_ADVISORY_LOCK_ID);

    let us_exec_2 = advisory_lock_id_for_cell(&CellId::parse("us-2").unwrap(), CellRole::Execution);
    assert_ne!(us_exec.advisory_lock_id(), us_exec_2);

    // Execution mode disables all global EU-only loops and keeps only cell-local loops.
    let (exec_allowed, exec_disabled) = us_exec.filter_worker_loops(&all_loops);
    assert_eq!(exec_allowed, vec!["image-cache", "warm-pool"]);
    assert_eq!(
        exec_disabled,
        vec![
            "env-reconciler",
            "sandbox-liveness",
            "billing-session",
            "credential-relay",
            "abandoned-leases",
            "audit-log",
            "automations",
        ]
    );

    // Execution mode forbids EU CellControlServer config and remote-cell dispatch map.
    assert!(
        CellConfig::from_lookup(map_lookup(&[
            ("CODEWIRE_CELL_ROLE", "execution"),
            ("CODEWIRE_CELL_ID", "us-1"),
            (
                "CELL_POOL_DATABASE_URL",
                "postgres://cell:pw@cell-pool-db.internal:5432/cell_pool",
            ),
            (
                "CODEWIRE_CELL_CONTROL_URL",
                "https://cell-control.internal:8091",
            ),
            ("CODEWIRE_CELL_CONTROL_CA_FILE", "/run/secrets/ca.pem"),
            ("CODEWIRE_CELL_CONTROL_CERT_FILE", "/run/secrets/tls.crt"),
            ("CODEWIRE_CELL_CONTROL_KEY_FILE", "/run/secrets/tls.key"),
            (
                "CODEWIRE_CELL_CONTROL_SERVER_CERT_FILE",
                "/run/secrets/srv.crt"
            ),
            (
                "CODEWIRE_CELL_CONTROL_SERVER_KEY_FILE",
                "/run/secrets/srv.key"
            ),
            (
                "CODEWIRE_CELL_CONTROL_CLIENT_CA_FILE",
                "/run/secrets/client-ca.pem"
            ),
            (
                "CODEWIRE_CELL_CONTROL_ALLOWED_CELLS",
                "us-1=us-1.cell.example.test"
            ),
        ]))
        .is_err()
    );
}

#[derive(Default)]
struct RecordingExecutor {
    commands: Mutex<Vec<(String, String)>>,
}

#[async_trait]
impl CellCommandExecutor for RecordingExecutor {
    async fn trigger_environment(
        &self,
        environment_id: &str,
        action: &str,
    ) -> Result<(), CellControlError> {
        self.commands
            .lock()
            .expect("recording executor lock")
            .push((environment_id.to_owned(), action.to_owned()));
        Ok(())
    }
}

#[tokio::test]
async fn mtls_eu_to_us_cell_dispatch_enforces_identity_and_triggers_local_executor() {
    let pki = SyntheticPki::new(SERVER_HOST);
    let executor = Arc::new(RecordingExecutor::default());
    let primary_dns = format!("eu-primary.{CELL_DNS_SUFFIX}");
    let authorizer = Arc::new(
        CellIdentityAuthorizer::from_entries(vec![(
            primary_dns.clone(),
            CellId::parse("eu-1").expect("valid primary cell id"),
        )])
        .expect("authorizer"),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback dispatch listener");
    let addr = listener.local_addr().expect("dispatch local addr");
    let files = pki
        .files
        .clone()
        .with_client_roots(pki.roots.clone())
        .expect("attach client roots");
    let peer_listener = PeerTlsListener::new(listener, files).expect("peer TLS listener");
    let app = cell_dispatch_app(
        CellId::parse("us-1").expect("valid us cell id"),
        authorizer,
        executor.clone(),
    );
    tokio::spawn(async move {
        let _ = axum::serve(
            peer_listener,
            app.into_make_service_with_connect_info::<TlsPeer>(),
        )
        .await;
    });

    let origin = format!("https://{SERVER_HOST}:{}", addr.port());
    let us_cell = CellId::parse("us-1").expect("us-1");

    // 1. Authorized EU primary client cert dispatches cleanly to US executor.
    let (eu_cert, eu_key) = pki.client_identity(&primary_dns);
    let eu_transport = ConnectOriginTransport::for_origin(&origin, &pki.roots)
        .expect("origin transport")
        .with_client_identity(&eu_cert, &eu_key)
        .expect("client identity")
        .dialing(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let dispatcher = MtlsCellDispatcher::from_single_transport(
        us_cell.clone(),
        &origin,
        eu_transport,
        Duration::from_secs(5),
    );
    dispatcher
        .dispatch_environment_command(&us_cell, "env-us-101", "create")
        .await
        .expect("authorized EU->US create dispatch");
    dispatcher
        .dispatch_environment_command(&us_cell, "env-us-101", "stop")
        .await
        .expect("authorized EU->US stop dispatch");

    let recorded = executor.commands.lock().expect("lock").clone();
    assert_eq!(
        recorded,
        vec![
            ("env-us-101".to_owned(), "create".to_owned()),
            ("env-us-101".to_owned(), "stop".to_owned()),
        ]
    );

    // 2. Unconfigured target cell fails closed with Unavailable.
    let unconfigured = CellId::parse("ap-1").expect("ap-1");
    assert!(matches!(
        dispatcher
            .dispatch_environment_command(&unconfigured, "env-ap-1", "create")
            .await,
        Err(CellControlError::Unavailable(_))
    ));

    // 3. Unauthorized client cert (wrong SAN) is rejected with PermissionDenied.
    let (rogue_cert, rogue_key) = pki.client_identity(&format!("rogue.{CELL_DNS_SUFFIX}"));
    let rogue_transport = ConnectOriginTransport::for_origin(&origin, &pki.roots)
        .expect("origin transport")
        .with_client_identity(&rogue_cert, &rogue_key)
        .expect("client identity")
        .dialing(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let rogue_dispatcher = MtlsCellDispatcher::from_single_transport(
        us_cell.clone(),
        &origin,
        rogue_transport,
        Duration::from_secs(5),
    );
    assert!(matches!(
        rogue_dispatcher
            .dispatch_environment_command(&us_cell, "env-us-101", "destroy")
            .await,
        Err(CellControlError::PermissionDenied)
    ));
    // Executor saw no rogue command.
    assert_eq!(executor.commands.lock().expect("lock").len(), 2);
}
