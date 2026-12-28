use std::collections::VecDeque;
use std::ffi::OsString;
use std::sync::{Arc, Mutex};

use super::*;
use axum::Router;
use codewire_daemon::HostedDaemonMode;
use codewire_daemon::config::{WORKSPACE_BINDING_URL_ENV, WORKSPACE_POD_UID_ENV};
use codewire_proto::codewire::internal::v1::{
    GitIdentity, IssueIdentityTokenResponse, IssueMeshEnrollmentRequest,
    IssueMeshEnrollmentResponse, RecordHostKeyResponse, RefreshAccessResponse,
    ReportMeshAttachmentRequest, ReportMeshAttachmentResponse, ReportWakeRequest,
    ReportWakeResponse, WorkspaceBindingService, WorkspaceDefaults, WorkspaceIdentityFile,
    WorkspaceIdentityFiles,
};
use codewire_tls::test_support::SyntheticPki;
use connectrpc::{RequestContext, ServiceRequest, ServiceResult};
use tempfile::TempDir;

#[cfg(target_os = "linux")]
#[path = "nothing_listens.rs"]
mod nothing_listens;

const POD: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52";
const OTHER_POD: &str = "a1560db3-8899-40c9-b521-500f223b04fb";
const ENVIRONMENT: &str = "550e8400-e29b-41d4-a716-446655440000";
const SYNTHETIC_CREDENTIAL: &str = "synthetic-workspace-daemon-credential";
const SYNTHETIC_PROJECTED_TOKEN: &str = "synthetic.projected.workspace-binding";
const SYNTHETIC_PEER_TOKEN: &str = "synthetic.peer.token";
const SYNTHETIC_DEFAULT_KEY: &str = "SYNTHETIC_DEFAULT_KEY";
const SYNTHETIC_DEFAULT_VALUE: &str = "synthetic-default-value";
const SYNTHETIC_GIT_EMAIL: &str = "synthetic-git@example.test";
const SYNTHETIC_GIT_NAME: &str = "Synthetic Git Name";
const HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const OTHER_HOST_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIB7FpOVbm/6E3nHvH0r0IGM2xQtW2X5nOkjLwFvbTgbM";

fn synthetic_access(generation: i64) -> WorkspaceAccess {
    let expires = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    WorkspaceAccess {
        peer_token: SYNTHETIC_PEER_TOKEN.into(),
        peer_token_expires_at: i64::try_from(expires).unwrap(),
        operation_generation: generation,
        coordinator_url: "https://codewire.test".into(),
        direct_udp_endpoints: vec!["203.0.113.7:41641".into()],
        peer_relay_endpoints: vec!["relay.codewire.test:41641".into()],
        ..Default::default()
    }
}

/// One scripted answer of the fake listener.
#[derive(Clone, Copy)]
enum Answer {
    Bound,
    BoundFor(&'static str),
    /// Bound, with an access grant for this generation.
    BoundWithAccess(i64),
    /// Bound, with an already-expired access grant.
    BoundWithExpiredAccess,
    /// Bound, with the saved project defaults and a Git author.
    #[cfg_attr(not(unix), allow(dead_code))]
    BoundWithDefaults,
    /// A response no daemon accepts: no environment, no credential.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Malformed,
    /// Accept the call and never answer it.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Hang,
    Error(ErrorCode),
}

/// A token and its expiry, or an error code and message.
type IdentityAnswer = Result<(&'static str, i64), (ErrorCode, &'static str)>;

#[derive(Default)]
struct Recorded {
    authorizations: Vec<String>,
    waits: Vec<u32>,
    daemon_restarted: Vec<bool>,
    versions: Vec<http::Version>,
    at: Vec<tokio::time::Instant>,
    host_key: Option<String>,
    relay_requests: Vec<(Vec<String>, u32)>,
    /// The code `IssueMeshEnrollment` answers with; `None` refuses.
    mesh_code: Option<String>,
    mesh_reports: Vec<i32>,
    wake_reports: usize,
    tailscale_reports: Vec<(u64, String, String)>,
    /// What `IssueIdentityToken` answers: a token and its expiry, or an
    /// error code and message. `None` is unavailable with no name.
    identity: Option<IdentityAnswer>,
    identity_resources: Vec<String>,
}

struct ScriptedService {
    answers: Mutex<VecDeque<Answer>>,
    /// Answered in turn once `answers` runs out; empty answers `Bound`.
    then: Vec<Answer>,
    recorded: Arc<Mutex<Recorded>>,
}

#[allow(refining_impl_trait)]
impl WorkspaceBindingService for ScriptedService {
    async fn bind_workspace(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<'_, BindWorkspaceRequest>,
    ) -> ServiceResult<BindWorkspaceResponse> {
        {
            let mut recorded = self.recorded.lock().unwrap();
            recorded.authorizations.push(
                ctx.headers()
                    .get(AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default()
                    .to_owned(),
            );
            recorded.waits.push(request.wait_seconds);
            recorded.daemon_restarted.push(request.daemon_restarted);
            recorded.at.push(tokio::time::Instant::now());
        }
        let answer = self.answers.lock().unwrap().pop_front().unwrap_or_else(|| {
            let calls = self.recorded.lock().unwrap().at.len();
            self.then
                .get(calls % self.then.len().max(1))
                .copied()
                .unwrap_or(Answer::Bound)
        });
        let (pod_uid, access) = match answer {
            Answer::Bound => (POD, None),
            Answer::BoundFor(pod) => (pod, None),
            Answer::BoundWithAccess(generation) => (POD, Some(synthetic_access(generation))),
            Answer::BoundWithExpiredAccess => (
                POD,
                Some(WorkspaceAccess {
                    peer_token_expires_at: 1,
                    ..synthetic_access(4)
                }),
            ),
            Answer::BoundWithDefaults => {
                return connectrpc::Response::ok(BindWorkspaceResponse {
                    environment_id: ENVIRONMENT.into(),
                    pod_uid: POD.into(),
                    operation_generation: 4,
                    daemon_credential: SYNTHETIC_CREDENTIAL.into(),
                    managed_credential_clients: "v1:none".into(),
                    defaults: WorkspaceDefaults {
                        environment: [(
                            SYNTHETIC_DEFAULT_KEY.into(),
                            SYNTHETIC_DEFAULT_VALUE.into(),
                        )]
                        .into_iter()
                        .collect(),
                        git: GitIdentity {
                            email: SYNTHETIC_GIT_EMAIL.into(),
                            name: SYNTHETIC_GIT_NAME.into(),
                            ..Default::default()
                        }
                        .into(),
                        ..Default::default()
                    }
                    .into(),
                    ..Default::default()
                });
            }
            Answer::Malformed => {
                return connectrpc::Response::ok(BindWorkspaceResponse {
                    environment_id: "not-an-environment".into(),
                    pod_uid: POD.into(),
                    managed_credential_clients: "v1:none".into(),
                    ..Default::default()
                });
            }
            Answer::Hang => std::future::pending().await,
            Answer::Error(code) => return Err(ConnectError::new(code, "scripted")),
        };
        connectrpc::Response::ok(BindWorkspaceResponse {
            environment_id: ENVIRONMENT.into(),
            pod_uid: pod_uid.into(),
            operation_generation: 4,
            daemon_credential: SYNTHETIC_CREDENTIAL.into(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: "v1:none".into(),
            access: access.map(::buffa::MessageField::some).unwrap_or_default(),
            working_directory: "/workspace/app".into(),
            ..Default::default()
        })
    }

    async fn refresh_access(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, RefreshAccessRequest>,
    ) -> ServiceResult<RefreshAccessResponse> {
        connectrpc::Response::ok(RefreshAccessResponse {
            access: ::buffa::MessageField::some(synthetic_access(5)),
            ..Default::default()
        })
    }

    async fn record_host_key(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, RecordHostKeyRequest>,
    ) -> ServiceResult<RecordHostKeyResponse> {
        let mut recorded = self.recorded.lock().unwrap();
        let key = request.public_key_openssh.to_string();
        match recorded.host_key.as_deref() {
            Some(existing) if existing != key => Err(ConnectError::new(
                ErrorCode::FailedPrecondition,
                "a different key is recorded",
            )),
            _ => {
                recorded.host_key = Some(key);
                connectrpc::Response::ok(RecordHostKeyResponse::default())
            }
        }
    }

    async fn allocate_peer_relay(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, AllocatePeerRelayRequest>,
    ) -> ServiceResult<AllocatePeerRelayResponse> {
        let disco_keys: Vec<String> = request
            .disco_keys
            .iter()
            .map(|key| key.to_string())
            .collect();
        self.recorded
            .lock()
            .unwrap()
            .relay_requests
            .push((disco_keys.clone(), request.relay_generation));
        connectrpc::Response::ok(AllocatePeerRelayResponse {
            relay_generation: request.relay_generation,
            server_disco_key: "discokey:00".into(),
            disco_keys,
            lamport_id: 1,
            vni: 7,
            bind_lifetime_ns: 1,
            steady_state_lifetime_ns: 2,
            addr_ports: vec!["203.0.113.9:41641".into()],
            ..Default::default()
        })
    }

    async fn issue_mesh_enrollment(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, IssueMeshEnrollmentRequest>,
    ) -> ServiceResult<IssueMeshEnrollmentResponse> {
        let Some(code) = self.recorded.lock().unwrap().mesh_code.clone() else {
            return Err(ConnectError::failed_precondition("no Mesh network"));
        };
        connectrpc::Response::ok(IssueMeshEnrollmentResponse {
            enrollment_code: code,
            expires_at: 1,
            attachment: ::buffa::MessageField::some(
                codewire_proto::codewire::internal::v1::WorkspaceMeshAttachment {
                    mesh_url: "https://mesh.codewire.test".into(),
                    org_id: "org-1".into(),
                    network_id: "work".into(),
                    node_name: "app-1".into(),
                    ..Default::default()
                },
            ),
            ..Default::default()
        })
    }

    async fn report_mesh_attachment(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, ReportMeshAttachmentRequest>,
    ) -> ServiceResult<ReportMeshAttachmentResponse> {
        self.recorded
            .lock()
            .unwrap()
            .mesh_reports
            .push(request.report.to_i32());
        connectrpc::Response::ok(ReportMeshAttachmentResponse::default())
    }

    async fn report_wake(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, ReportWakeRequest>,
    ) -> ServiceResult<ReportWakeResponse> {
        self.recorded.lock().unwrap().wake_reports += 1;
        connectrpc::Response::ok(ReportWakeResponse::default())
    }

    async fn report_tailscale_status(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::ReportTailscaleStatusRequest,
        >,
    ) -> ServiceResult<codewire_proto::codewire::internal::v1::ReportTailscaleStatusResponse> {
        self.recorded.lock().unwrap().tailscale_reports.push((
            request.generation,
            request.status.to_owned(),
            request.tailscale_ip.to_owned(),
        ));
        connectrpc::Response::ok(
            codewire_proto::codewire::internal::v1::ReportTailscaleStatusResponse::default(),
        )
    }

    async fn issue_identity_token(
        &self,
        ctx: RequestContext,
        request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::IssueIdentityTokenRequest,
        >,
    ) -> ServiceResult<IssueIdentityTokenResponse> {
        let mut recorded = self.recorded.lock().unwrap();
        recorded.authorizations.push(
            ctx.headers()
                .get(AUTHORIZATION)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned(),
        );
        recorded
            .identity_resources
            .push(request.resource.to_owned());
        match recorded.identity {
            None => Err(ConnectError::unavailable("no identity")),
            Some(Err((code, message))) => Err(ConnectError::new(code, message)),
            Some(Ok((token, expires_at))) => connectrpc::Response::ok(IssueIdentityTokenResponse {
                token: token.into(),
                expires_at,
                ..Default::default()
            }),
        }
    }

    async fn issue_sandbox_api_token(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::IssueSandboxApiTokenRequest,
        >,
    ) -> ServiceResult<codewire_proto::codewire::internal::v1::IssueSandboxApiTokenResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn deliver_mesh_reply(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::DeliverMeshReplyRequest,
        >,
    ) -> ServiceResult<codewire_proto::codewire::internal::v1::DeliverMeshReplyResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn record_confidential_attestation(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::RecordConfidentialAttestationRequest,
        >,
    ) -> ServiceResult<codewire_proto::codewire::internal::v1::RecordConfidentialAttestationResponse>
    {
        connectrpc::Response::ok(
            codewire_proto::codewire::internal::v1::RecordConfidentialAttestationResponse {
                recorded: true,
                ..Default::default()
            },
        )
    }
}

struct Fixture {
    client: BindingClient,
    config: WorkspaceBindingConfig,
    recorded: Arc<Mutex<Recorded>>,
    token: PathBuf,
    url: String,
    _pki: SyntheticPki,
    _directory: TempDir,
}

fn timing() -> BindTiming {
    BindTiming {
        wait_seconds: 20,
        deadline_margin: Duration::from_secs(10),
        initial_backoff: Duration::from_millis(80),
        max_backoff: Duration::from_millis(160),
        minimum_attempt: Duration::from_millis(30),
    }
}

async fn fixture(answers: Vec<Answer>) -> Fixture {
    fixture_with(answers, timing()).await
}

/// A fake TLS binding listener on loopback, answering `answers` and then
/// `then` in turn. It serves until the runtime ends.
async fn scripted_listener(
    answers: Vec<Answer>,
    then: Vec<Answer>,
) -> (Arc<Mutex<Recorded>>, SyntheticPki, String) {
    let recorded = Arc::new(Mutex::new(Recorded::default()));
    let service = Arc::new(ScriptedService {
        answers: Mutex::new(answers.into()),
        then,
        recorded: recorded.clone(),
    });
    let versions = recorded.clone();
    let connect = connectrpc::Router::new().add_service(service);
    let app = Router::new()
        .fallback_service(connect.into_axum_service())
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                versions.lock().unwrap().versions.push(request.version());
                next.run(request)
            },
        ));
    // The listener serves TLS only, as in production.
    let pki = SyntheticPki::new("localhost");
    let address = pki.serve(app).await;
    let url = format!("https://localhost:{}", address.port());
    (recorded, pki, url)
}

async fn fixture_with(answers: Vec<Answer>, timing: BindTiming) -> Fixture {
    let (recorded, pki, url) = scripted_listener(answers, Vec::new()).await;
    let directory = tempfile::tempdir().unwrap();
    let token = directory.path().join("token");
    std::fs::write(&token, SYNTHETIC_PROJECTED_TOKEN).unwrap();
    let values = [
        (
            WORKSPACE_BINDING_URL_ENV,
            "https://binding.test:8087".to_owned(),
        ),
        (WORKSPACE_POD_UID_ENV, POD.to_owned()),
    ];
    let HostedDaemonMode::Binding(config) = HostedDaemonMode::from_lookup(|name| {
        values
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| OsString::from(value))
    })
    .unwrap() else {
        panic!("binding mode expected");
    };
    // The synthetic listener's roots stand in for the mounted internal CA.
    let config = config
        .with_token_path(&token)
        .with_tls_roots_file(&pki.roots);
    Fixture {
        client: BindingClient::new(
            &url,
            BindingRoots::Mounted(config.tls_roots_file()),
            config.token_path(),
            timing,
        )
        .unwrap(),
        config,
        recorded,
        token,
        url,
        _pki: pki,
        _directory: directory,
    }
}

#[tokio::test]
async fn an_accepted_binding_carries_the_credential_and_requested_wait() {
    let fixture = fixture(vec![Answer::Bound]).await;
    let bound = fixture.client.attempt(&fixture.config).await.unwrap();
    assert!(bound.access.is_none());
    let binding = bound.binding;
    assert_eq!(binding.environment_id().to_string(), ENVIRONMENT);
    assert_eq!(binding.operation_generation(), 4);
    assert_eq!(
        binding.daemon_credential().expose_secret(),
        SYNTHETIC_CREDENTIAL
    );
    // Unlisted sessions start in the environment's declared directory.
    assert_eq!(
        fixture
            .config
            .clone()
            .into_config(&binding)
            .session_working_dir,
        Some(std::path::PathBuf::from("/workspace/app"))
    );
    let recorded = fixture.recorded.lock().unwrap();
    assert_eq!(recorded.waits, [20]);
    assert_eq!(
        recorded.authorizations,
        [format!("Bearer {SYNTHETIC_PROJECTED_TOKEN}")]
    );
    // The tenant-reachable listener accepts HTTP/1.1 only.
    assert_eq!(recorded.versions, [http::Version::HTTP_11]);
}

#[cfg(unix)]
#[tokio::test]
async fn the_bound_workspace_carries_its_defaults_and_prints_none_of_them() {
    let fixture = fixture(vec![Answer::BoundWithDefaults]).await;
    let bound = fixture.client.attempt(&fixture.config).await.unwrap();
    let rendered = format!("{bound:?}");
    for marker in [
        SYNTHETIC_DEFAULT_KEY,
        SYNTHETIC_DEFAULT_VALUE,
        SYNTHETIC_GIT_EMAIL,
        SYNTHETIC_GIT_NAME,
    ] {
        assert!(!rendered.contains(marker), "{marker} leaked through Debug");
    }
    let defaults = bound.defaults.expect("defaults");
    assert_eq!(
        defaults.environment[SYNTHETIC_DEFAULT_KEY],
        SYNTHETIC_DEFAULT_VALUE
    );
    let git = defaults.git.expect("a Git author");
    assert_eq!(git.email, SYNTHETIC_GIT_EMAIL);
    assert_eq!(git.name, SYNTHETIC_GIT_NAME);
}

#[cfg(unix)]
#[tokio::test]
async fn a_binding_without_defaults_leaves_them_to_setup() {
    let fixture = fixture(vec![Answer::Bound]).await;
    let bound = fixture.client.attempt(&fixture.config).await.unwrap();
    assert!(bound.defaults.is_none());
}

#[tokio::test]
async fn not_found_is_called_again_at_once_until_bound() {
    // A backoff this long makes any wrongful backoff (at least half of it,
    // with jitter) unmistakable, so a loaded machine's slower attempts can
    // never be mistaken for one.
    let timing = BindTiming {
        initial_backoff: Duration::from_secs(10),
        max_backoff: Duration::from_secs(10),
        minimum_attempt: Duration::from_millis(300),
        ..timing()
    };
    let fixture = fixture_with(
        vec![
            Answer::Error(ErrorCode::NotFound),
            Answer::Error(ErrorCode::NotFound),
            Answer::Bound,
        ],
        timing,
    )
    .await;
    let started = tokio::time::Instant::now();
    let binding = bind_until_accepted(&fixture.client, &fixture.config)
        .await
        .binding;
    assert_eq!(
        binding.daemon_credential().expose_secret(),
        SYNTHETIC_CREDENTIAL
    );
    let recorded = fixture.recorded.lock().unwrap();
    assert_eq!(recorded.at.len(), 3);
    // Paced only to the minimum attempt, never to the error backoff. Each
    // server-side stamp trails its attempt's start by a TLS handshake, so
    // attempt k arrives no earlier than k minimum attempts after the start;
    // gaps between stamps alone would carry two handshakes' jitter.
    for (attempt, at) in recorded.at.iter().enumerate() {
        let since_start = *at - started;
        let paced = timing.minimum_attempt * u32::try_from(attempt).unwrap();
        assert!(since_start >= paced, "attempt {attempt} at {since_start:?}");
    }
    for pair in recorded.at.windows(2) {
        let gap = pair[1] - pair[0];
        assert!(gap < timing.initial_backoff / 2, "{gap:?}");
    }
    assert!(started.elapsed() < timing.initial_backoff / 2);
}

#[tokio::test]
async fn other_errors_back_off_exponentially_and_never_give_up() {
    let fixture = fixture(vec![
        Answer::Error(ErrorCode::Unavailable),
        Answer::Error(ErrorCode::ResourceExhausted),
        Answer::Error(ErrorCode::PermissionDenied),
        Answer::Error(ErrorCode::Unauthenticated),
        Answer::Bound,
    ])
    .await;
    bind_until_accepted(&fixture.client, &fixture.config).await;
    let recorded = fixture.recorded.lock().unwrap();
    assert_eq!(recorded.at.len(), 5);
    let gaps: Vec<_> = recorded
        .at
        .windows(2)
        .map(|pair| pair[1] - pair[0])
        .collect();
    // Jitter keeps each pause within [backoff / 2, backoff]; the backoff
    // doubles from 80 ms to its 160 ms ceiling.
    let slack = Duration::from_millis(5);
    assert!(gaps[0] + slack >= Duration::from_millis(40), "{gaps:?}");
    for gap in &gaps[1..] {
        assert!(*gap + slack >= Duration::from_millis(80), "{gaps:?}");
    }
}

#[tokio::test]
async fn another_pods_binding_is_never_accepted() {
    let fixture = fixture(vec![Answer::BoundFor(OTHER_POD), Answer::Bound]).await;
    assert_eq!(
        fixture.client.attempt(&fixture.config).await.unwrap_err(),
        AttemptError::InvalidResponse
    );
    // The loop treats it as a failure and backs off, then accepts its own.
    let bound = bind_until_accepted(&fixture.client, &fixture.config).await;
    assert_eq!(bound.binding.environment_id().to_string(), ENVIRONMENT);
}

#[tokio::test]
async fn the_projected_token_is_reread_on_every_attempt() {
    let fixture = fixture(vec![Answer::Error(ErrorCode::NotFound), Answer::Bound]).await;
    assert_eq!(
        fixture.client.attempt(&fixture.config).await.unwrap_err(),
        AttemptError::NotFound
    );
    std::fs::write(&fixture.token, "rotated.projected.workspace-binding").unwrap();
    fixture.client.attempt(&fixture.config).await.unwrap();
    assert_eq!(
        fixture.recorded.lock().unwrap().authorizations,
        [
            format!("Bearer {SYNTHETIC_PROJECTED_TOKEN}"),
            "Bearer rotated.projected.workspace-binding".to_owned(),
        ]
    );
}

#[tokio::test]
async fn a_missing_or_malformed_token_never_reaches_the_listener() {
    let fixture = fixture(vec![]).await;
    for invalid in [
        &b""[..],
        b" token",
        b"token\n",
        b"to ken",
        "t\u{f6}ken".as_bytes(),
    ] {
        std::fs::write(&fixture.token, invalid).unwrap();
        assert_eq!(
            fixture.client.attempt(&fixture.config).await.unwrap_err(),
            AttemptError::IdentityUnavailable
        );
    }
    std::fs::write(&fixture.token, vec![b'a'; MAX_BINDING_TOKEN_BYTES + 1]).unwrap();
    assert_eq!(
        fixture.client.attempt(&fixture.config).await.unwrap_err(),
        AttemptError::IdentityUnavailable
    );
    std::fs::remove_file(&fixture.token).unwrap();
    assert_eq!(
        fixture.client.attempt(&fixture.config).await.unwrap_err(),
        AttemptError::IdentityUnavailable
    );
    assert!(fixture.recorded.lock().unwrap().at.is_empty());
}

#[test]
fn attempt_outcomes_are_value_blind_and_only_not_found_is_immediate() {
    assert_eq!(
        classify(&ConnectError::not_found("x")),
        AttemptError::NotFound
    );
    for code in [
        ErrorCode::Unauthenticated,
        ErrorCode::PermissionDenied,
        ErrorCode::ResourceExhausted,
        ErrorCode::Unavailable,
        ErrorCode::DeadlineExceeded,
        ErrorCode::Internal,
    ] {
        let error = classify(&ConnectError::new(code, "value-bearing detail"));
        assert_eq!(error, AttemptError::Rejected(code));
        assert!(!error.label().contains("detail"));
    }
    assert_eq!(BindTiming::default().wait_seconds, 20);
    assert_eq!(BindTiming::default().deadline(), Duration::from_secs(30));
    assert_eq!(
        BindTiming::default().initial_backoff,
        Duration::from_millis(150)
    );
    assert_eq!(BindTiming::default().max_backoff, Duration::from_secs(10));
}

#[test]
fn jitter_stays_within_half_to_full_backoff() {
    for _ in 0..200 {
        let pause = jittered(Duration::from_millis(500));
        assert!(pause >= Duration::from_millis(250) && pause <= Duration::from_millis(500));
    }
}

#[tokio::test]
async fn an_access_grant_is_validated_with_the_binding() {
    let fixture = fixture(vec![
        Answer::BoundWithAccess(4),
        Answer::BoundWithAccess(6),
        Answer::BoundWithExpiredAccess,
    ])
    .await;
    let bound = fixture.client.attempt(&fixture.config).await.unwrap();
    let access = bound.access.expect("access grant");
    assert_eq!(access.peer_token().expose_secret(), SYNTHETIC_PEER_TOKEN);
    assert_eq!(access.operation_generation(), 4);
    assert_eq!(access.coordinator_url(), "https://codewire.test");
    assert_eq!(access.direct_udp_endpoints(), ["203.0.113.7:41641"]);
    assert_eq!(access.peer_relay_endpoints(), ["relay.codewire.test:41641"]);
    // The grant names the environment's current generation, which may have
    // moved on after the binding's (4).
    let bound = fixture.client.attempt(&fixture.config).await.unwrap();
    assert_eq!(bound.binding.operation_generation(), 4);
    assert_eq!(bound.access.unwrap().operation_generation(), 6);
    // An invalid grant fails the whole response.
    assert_eq!(
        fixture.client.attempt(&fixture.config).await.unwrap_err(),
        AttemptError::InvalidResponse
    );
}

#[test]
fn a_grant_passes_its_identity_files_list_on_absent_empty_or_named() {
    let file = |audience: &str, file_name: &str| WorkspaceIdentityFile {
        audience: audience.into(),
        file_name: file_name.into(),
        ..Default::default()
    };
    let with_files = |files| WorkspaceAccess {
        identity_files: WorkspaceIdentityFiles {
            files,
            ..Default::default()
        }
        .into(),
        ..synthetic_access(4)
    };
    // A server that sends no list leaves the daemon's files as they are.
    let absent = validate_access(&synthetic_access(4)).unwrap();
    assert!(absent.identity_files().is_none());
    let empty = validate_access(&with_files(Vec::new())).unwrap();
    assert!(empty.identity_files().unwrap().files().is_empty());
    let named = validate_access(&with_files(vec![
        file("https://k8s.example", "k8s"),
        file("https://bao.example", "bao"),
    ]))
    .unwrap();
    let listed: Vec<_> = named
        .identity_files()
        .unwrap()
        .files()
        .iter()
        .map(|file| (file.audience().to_owned(), file.file_name()))
        .collect();
    assert_eq!(
        listed,
        [
            ("https://bao.example".to_owned(), "bao.jwt".to_owned()),
            ("https://k8s.example".to_owned(), "k8s.jwt".to_owned()),
        ]
    );
}

#[tokio::test]
async fn refresh_record_and_allocate_use_the_bound_exchange() {
    let fixture = fixture(vec![]).await;
    let access = fixture.client.refresh_access().await.unwrap();
    assert_eq!(access.operation_generation(), 5);
    // The same key is recorded again idempotently; another is refused.
    fixture.client.record_host_key(HOST_KEY).await.unwrap();
    fixture.client.record_host_key(HOST_KEY).await.unwrap();
    assert_eq!(
        fixture
            .client
            .record_host_key(OTHER_HOST_KEY)
            .await
            .unwrap_err(),
        AttemptError::Rejected(ErrorCode::FailedPrecondition)
    );
    let keys = ["discokey:aa".to_owned(), "discokey:bb".to_owned()];
    let allocation = fixture
        .client
        .allocate_peer_relay(keys.clone(), 9)
        .await
        .unwrap();
    assert_eq!(allocation.relay_generation, 9);
    assert_eq!(allocation.addr_ports, ["203.0.113.9:41641"]);
    let recorded = fixture.recorded.lock().unwrap();
    assert_eq!(recorded.relay_requests, [(keys.to_vec(), 9)]);
    // Every call carried the projected token, over HTTP/1.1.
    assert!(
        recorded
            .authorizations
            .iter()
            .all(|value| value == &format!("Bearer {SYNTHETIC_PROJECTED_TOKEN}"))
    );
    assert!(
        recorded
            .versions
            .iter()
            .all(|version| *version == http::Version::HTTP_11)
    );
}

/// The listener refuses a second concurrent call from one Pod, so the host
/// key waits behind any call in flight instead of racing it (#2238).
#[tokio::test]
async fn a_host_key_record_waits_for_the_call_in_flight() {
    let fixture = fixture(vec![]).await;
    let in_flight = fixture.client.in_flight.lock().await;
    let record = fixture.client.record_host_key(HOST_KEY);
    tokio::pin!(record);
    // Never done while the slot is held; the window bounds only how long
    // this test looks.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), &mut record)
            .await
            .is_err()
    );
    assert_eq!(fixture.recorded.lock().unwrap().host_key, None);
    drop(in_flight);
    record.await.unwrap();
    assert_eq!(
        fixture.recorded.lock().unwrap().host_key.as_deref(),
        Some(HOST_KEY)
    );
}

#[tokio::test]
async fn the_listener_must_present_a_certificate_from_the_mounted_roots() {
    let fixture = fixture(vec![]).await;
    // Roots from another authority: no call ever succeeds.
    let other = SyntheticPki::new("localhost");
    let client = BindingClient::new(
        &fixture.url,
        BindingRoots::Mounted(&other.roots),
        fixture.config.token_path(),
        timing(),
    )
    .unwrap();
    assert_eq!(
        client.attempt(&fixture.config).await.unwrap_err(),
        AttemptError::Rejected(ErrorCode::Unavailable)
    );
    assert!(fixture.recorded.lock().unwrap().at.is_empty());
    // An absent roots mount never falls back to other trust.
    let unmounted = tempfile::tempdir().unwrap();
    let client = BindingClient::new(
        &fixture.url,
        BindingRoots::Mounted(&unmounted.path().join("ca.crt")),
        fixture.config.token_path(),
        timing(),
    )
    .unwrap();
    assert!(client.attempt(&fixture.config).await.is_err());
    assert!(fixture.recorded.lock().unwrap().at.is_empty());
    // Plaintext origins and relative roots are refused outright.
    assert!(
        BindingClient::new(
            "http://localhost:8087",
            BindingRoots::Mounted(&other.roots),
            fixture.config.token_path(),
            timing()
        )
        .is_err()
    );
    assert!(
        BindingClient::new(
            &fixture.url,
            BindingRoots::Mounted(Path::new("ca.crt")),
            fixture.config.token_path(),
            timing()
        )
        .is_err()
    );
}

/// One call `client` sends that no listener answers, by its transport
/// failure's kind as the log names it.
async fn unanswered(client: &BindingClient) -> String {
    let options = client.authorized().await.unwrap();
    let error = client
        .client
        .bind_workspace_with_options(BindWorkspaceRequest::default(), options)
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unavailable);
    assert!(codewire_client::response_trace_id(error.response_headers()).is_none());
    transport_failure(&error)
}

#[tokio::test]
async fn a_call_no_listener_answers_is_logged_by_what_failed_on_the_way() {
    let fixture = fixture(vec![]).await;
    let client = |url: &str, roots: &Path| {
        BindingClient::new(
            url,
            BindingRoots::Mounted(roots),
            fixture.config.token_path(),
            timing(),
        )
        .unwrap()
    };
    // Nothing listens on the port.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    assert_eq!(
        unanswered(&client(
            &format!("https://localhost:{port}"),
            &fixture._pki.roots
        ))
        .await,
        "ConnectionRefused"
    );
    // The listener's certificate is not from the mounted roots.
    let other = SyntheticPki::new("localhost");
    assert_eq!(unanswered(&client(&fixture.url, &other.roots)).await, "tls");
    // No roots to load: the call fails before any dial.
    let unmounted = tempfile::tempdir().unwrap();
    assert_eq!(
        unanswered(&client(&fixture.url, &unmounted.path().join("ca.crt"))).await,
        "none"
    );
    assert!(fixture.recorded.lock().unwrap().at.is_empty());
}

#[test]
fn a_transport_failure_kind_carries_no_peer_or_message() {
    let error = ConnectError::unavailable("HTTPS request failed").with_source(std::io::Error::new(
        std::io::ErrorKind::HostUnreachable,
        "10.44.173.213:8087 value-bearing detail",
    ));
    assert_eq!(transport_failure(&error), "HostUnreachable");
    assert_eq!(transport_failure(&ConnectError::unavailable("x")), "none");
}

/// A confidential workspace's binding configuration (B2c): its measured
/// roots and environment, with the mounted roots path pointing elsewhere.
fn measured_config(
    fixture: &Fixture,
    roots_pem: &str,
    environment_id: &str,
    mounted_roots: &Path,
) -> codewire_daemon::WorkspaceBindingConfig {
    let values = [
        (
            WORKSPACE_BINDING_URL_ENV,
            "https://binding.test:8087".to_owned(),
        ),
        (WORKSPACE_POD_UID_ENV, POD.to_owned()),
        (
            codewire_daemon::config::WORKSPACE_MEASURED_BINDING_ROOTS_ENV,
            roots_pem.to_owned(),
        ),
        (
            codewire_daemon::config::WORKSPACE_MEASURED_ENVIRONMENT_ID_ENV,
            environment_id.to_owned(),
        ),
    ];
    let HostedDaemonMode::Binding(config) = HostedDaemonMode::from_lookup(|name| {
        values
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| OsString::from(value))
    })
    .unwrap() else {
        panic!("binding mode expected");
    };
    config
        .with_token_path(fixture.config.token_path())
        .with_tls_roots_file(mounted_roots)
}

#[tokio::test]
async fn a_measured_workspace_trusts_only_its_measured_roots_and_environment() {
    let fixture = fixture(vec![Answer::Bound, Answer::Bound]).await;
    let measured_pem = std::fs::read_to_string(fixture.config.tls_roots_file()).unwrap();
    let other = SyntheticPki::new("localhost");
    let other_pem = std::fs::read_to_string(&other.roots).unwrap();

    // The measured roots verify the listener even when the mounted path holds
    // another authority's roots: the mount is never read.
    let config = measured_config(&fixture, &measured_pem, ENVIRONMENT, &other.roots);
    let roots = BindingRoots::Measured(config.measured().unwrap().binding_roots_pem());
    let client = BindingClient::new(&fixture.url, roots, config.token_path(), timing()).unwrap();
    let bound = client.attempt(&config).await.unwrap();
    assert_eq!(bound.binding.environment_id().to_string(), ENVIRONMENT);

    // Measured roots from another authority never bind, even with the right
    // roots mounted.
    let config = measured_config(
        &fixture,
        &other_pem,
        ENVIRONMENT,
        fixture.config.tls_roots_file(),
    );
    let roots = BindingRoots::Measured(config.measured().unwrap().binding_roots_pem());
    let client = BindingClient::new(&fixture.url, roots, config.token_path(), timing()).unwrap();
    let calls = fixture.recorded.lock().unwrap().at.len();
    assert_eq!(
        client.attempt(&config).await.unwrap_err(),
        AttemptError::Rejected(ErrorCode::Unavailable)
    );
    assert_eq!(fixture.recorded.lock().unwrap().at.len(), calls);

    // A genuine listener's binding for another environment is refused.
    let config = measured_config(
        &fixture,
        &measured_pem,
        "b3a9c6f2-1d4e-4f5a-8b7c-6d5e4f3a2b1c",
        &other.roots,
    );
    let roots = BindingRoots::Measured(config.measured().unwrap().binding_roots_pem());
    let client = BindingClient::new(&fixture.url, roots, config.token_path(), timing()).unwrap();
    assert_eq!(
        client.attempt(&config).await.unwrap_err(),
        AttemptError::InvalidResponse
    );
}

#[test]
fn binding_authorization_is_sensitive() {
    let options = call_options(SYNTHETIC_PROJECTED_TOKEN).unwrap();
    assert!(!format!("{options:?}").contains(SYNTHETIC_PROJECTED_TOKEN));
}

#[tokio::test]
async fn mesh_enrollment_returns_one_code_and_its_network_and_refuses_malformed_ones() {
    use codewire_proto::codewire::internal::v1::MeshAttachmentReport;

    let fixture = fixture(Vec::new()).await;
    // An environment without a network is refused for good.
    assert_eq!(
        fixture.client.issue_mesh_enrollment().await.unwrap_err(),
        AttemptError::Rejected(ErrorCode::FailedPrecondition)
    );
    let code = format!("cw_eenr_{}", "ab".repeat(32));
    fixture.recorded.lock().unwrap().mesh_code = Some(code.clone());
    let (issued, target) = fixture.client.issue_mesh_enrollment().await.unwrap();
    assert_eq!(issued.as_str(), code);
    assert_eq!(
        (
            target.mesh_url(),
            target.org_id(),
            target.network_id(),
            target.node_name()
        ),
        ("https://mesh.codewire.test", "org-1", "work", "app-1")
    );
    for malformed in ["", "cw_eenr_short", "cw_enr_abababab"] {
        fixture.recorded.lock().unwrap().mesh_code = Some(malformed.to_owned());
        assert_eq!(
            fixture.client.issue_mesh_enrollment().await.unwrap_err(),
            AttemptError::InvalidResponse,
            "{malformed}"
        );
    }
    fixture
        .client
        .report_mesh_attachment(MeshAttachmentReport::NotAMember)
        .await
        .unwrap();
    assert_eq!(
        fixture.recorded.lock().unwrap().mesh_reports,
        [MeshAttachmentReport::NotAMember as i32]
    );
    // A suspend's wake report reaches orchestration (#5529).
    fixture.client.report_wake().await.unwrap();
    assert_eq!(fixture.recorded.lock().unwrap().wake_reports, 1);
    // A managed Tailscale status report reaches orchestration (#5741).
    fixture
        .client
        .report_tailscale_status(codewire_daemon::tailscale::TailscaleStatusUpdate {
            generation: 2,
            status: "connected",
            tailnet_name: Some("tail.example".into()),
            tailscale_ip: Some("100.64.0.12".into()),
            magic_dns: Some("sandbox.tail.example".into()),
            auth_url: None,
            transport: Some("direct".into()),
            error_code: None,
            error_message: None,
        })
        .await
        .unwrap();
    assert_eq!(
        fixture.recorded.lock().unwrap().tailscale_reports,
        vec![(2, "connected".into(), "100.64.0.12".into())]
    );
}

#[tokio::test]
async fn an_identity_token_comes_back_and_a_refusal_keeps_its_name() {
    let fixture = fixture(Vec::new()).await;
    let issue = || async {
        tokio::time::timeout(
            Duration::from_secs(10),
            fixture
                .client
                .issue_identity_token("https://k8s.walk.example"),
        )
        .await
        .unwrap()
    };
    let later = i64::try_from(
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
        + 600;
    fixture.recorded.lock().unwrap().identity = Some(Ok(("aGVhZA.Y2xhaW1z.c2ln", later)));
    let issued = issue().await.unwrap();
    assert_eq!(
        (issued.token.as_str(), issued.expires_at),
        ("aGVhZA.Y2xhaW1z.c2ln", later)
    );
    assert_eq!(
        fixture
            .recorded
            .lock()
            .unwrap()
            .authorizations
            .last()
            .map(String::as_str),
        Some(format!("Bearer {SYNTHETIC_PROJECTED_TOKEN}").as_str())
    );

    for (answer, refusal) in [
        (
            (ErrorCode::InvalidArgument, "invalid_target"),
            IdentityRefusal::InvalidTarget,
        ),
        (
            (ErrorCode::FailedPrecondition, "not_running"),
            IdentityRefusal::NotRunning,
        ),
        (
            (ErrorCode::PermissionDenied, "identity_stopped"),
            IdentityRefusal::IdentityStopped,
        ),
        (
            (ErrorCode::ResourceExhausted, "resource_exhausted"),
            IdentityRefusal::ResourceExhausted,
        ),
        (
            (ErrorCode::Unavailable, "identity_unavailable"),
            IdentityRefusal::IdentityUnavailable,
        ),
        (
            (ErrorCode::Unavailable, "key_not_yet_published"),
            IdentityRefusal::KeyNotYetPublished,
        ),
        // Authentication's own refusals name nothing of identity's.
        (
            (
                ErrorCode::PermissionDenied,
                "workspace binding is not permitted",
            ),
            IdentityRefusal::IdentityUnavailable,
        ),
        (
            (ErrorCode::Unauthenticated, "identity_stopped"),
            IdentityRefusal::IdentityUnavailable,
        ),
        (
            (
                ErrorCode::ResourceExhausted,
                "workspace binding request limit reached",
            ),
            IdentityRefusal::ResourceExhausted,
        ),
    ] {
        fixture.recorded.lock().unwrap().identity = Some(Err(answer));
        assert_eq!(issue().await.err(), Some(refusal), "{answer:?}");
    }
    for (token, expires_at) in [
        ("not a token", later),
        ("a.b", later),
        ("aGVhZA.Y2xhaW1z.c2ln", 1),
    ] {
        fixture.recorded.lock().unwrap().identity = Some(Ok((token, expires_at)));
        assert_eq!(
            issue().await.err(),
            Some(IdentityRefusal::IdentityUnavailable),
            "{token}"
        );
    }
    assert!(
        fixture
            .recorded
            .lock()
            .unwrap()
            .identity_resources
            .iter()
            .all(|resource| resource == "https://k8s.walk.example")
    );
}

/// A refusal added to orchestration later is never taken for a passing
/// outage, which would keep a token file past it; a deadline, an outage and
/// authentication still are.
#[test]
fn an_identity_refusal_this_daemon_does_not_know_is_unrecognized() {
    for (code, message, refusal) in [
        (
            ErrorCode::FailedPrecondition,
            "identity_audience_removed",
            IdentityRefusal::Unrecognized,
        ),
        (
            ErrorCode::PermissionDenied,
            "identity_paused2",
            IdentityRefusal::Unrecognized,
        ),
        (
            ErrorCode::Unavailable,
            "signer_draining",
            IdentityRefusal::Unrecognized,
        ),
        (
            ErrorCode::DeadlineExceeded,
            "deadline_exceeded",
            IdentityRefusal::IdentityUnavailable,
        ),
        (
            ErrorCode::Unauthenticated,
            "token_expired",
            IdentityRefusal::IdentityUnavailable,
        ),
        (
            ErrorCode::Unavailable,
            "connection refused",
            IdentityRefusal::IdentityUnavailable,
        ),
        (
            ErrorCode::ResourceExhausted,
            "org_limit",
            IdentityRefusal::ResourceExhausted,
        ),
        // A known name under another code is not a new refusal.
        (
            ErrorCode::InvalidArgument,
            "identity_stopped",
            IdentityRefusal::IdentityUnavailable,
        ),
        (
            ErrorCode::FailedPrecondition,
            "Not_running",
            IdentityRefusal::IdentityUnavailable,
        ),
    ] {
        assert_eq!(
            identity_refusal(&ConnectError::new(code, message)),
            refusal,
            "{code:?} {message}"
        );
    }
}

#[tokio::test]
async fn daemon_restarted_flag_follows_installed_binding_and_not_fetch_bound_access() {
    let dir = tempfile::tempdir().unwrap();
    let paths = codewire_daemon::hosted_state::HostedStatePaths::under(dir.path());
    let fixture = fixture(vec![Answer::Bound, Answer::Bound, Answer::Bound]).await;

    // 1. Fresh Pod state: no installed credential -> daemon_restarted = false.
    assert!(!paths.has_installed_binding());
    fixture
        .client
        .set_daemon_restarted(paths.has_installed_binding());
    let bound = fixture.client.attempt(&fixture.config).await.unwrap();
    paths.install_binding(&bound.binding).unwrap();
    assert!(paths.has_installed_binding());

    // 2. Restarted daemon in same Pod: credential exists -> daemon_restarted = true.
    let restarted_client = BindingClient::new(
        &fixture.url,
        BindingRoots::Mounted(fixture.config.tls_roots_file()),
        fixture.config.token_path(),
        BindTiming::default(),
    )
    .unwrap();
    restarted_client.set_daemon_restarted(paths.has_installed_binding());
    restarted_client.attempt(&fixture.config).await.unwrap();

    // 3. pod-runtime's fetch_bound_access always sends daemon_restarted = false.
    restarted_client.fetch_bound_access(POD).await.unwrap();

    let flags = fixture.recorded.lock().unwrap().daemon_restarted.clone();
    assert_eq!(flags, vec![false, true, false]);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn inline_binding_verifies_ed25519_signature_token_fencing_and_fails_closed() {
    use codewire_vmm_guest_probe::hosted_control::{SignedInlineBinding, binding_token_sha256_hex};
    use ed25519_dalek::{Signer as _, SigningKey};

    let dir = TempDir::new().unwrap();
    let token_path = dir.path().join("token");
    std::fs::write(&token_path, SYNTHETIC_PROJECTED_TOKEN).unwrap();
    let roots_path = dir.path().join("ca.crt");
    std::fs::write(
        &roots_path,
        "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
    let pubkey_hex: String = signing_key
        .verifying_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let wrong_pubkey_hex: String = SigningKey::from_bytes(&[9_u8; 32])
        .verifying_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let sign = |mut b: SignedInlineBinding| -> SignedInlineBinding {
        let sig = signing_key.sign(&b.canonical_signing_bytes());
        b.signature_hex = sig.to_bytes().iter().map(|x| format!("{x:02x}")).collect();
        b
    };

    let now = 1_700_000_030_i64;
    let base_inline = || {
        sign(SignedInlineBinding {
            environment_id: ENVIRONMENT.to_owned(),
            pod_uid: POD.to_owned(),
            operation_generation: 1,
            daemon_credential: SYNTHETIC_CREDENTIAL.to_owned(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: "v1:none".to_owned(),
            working_directory: "/workspace".to_owned(),
            server_url: "https://codewire.test".to_owned(),
            interception: false,
            has_defaults: false,
            defaults_environment: std::collections::BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex(SYNTHETIC_PROJECTED_TOKEN),
            issued_at_unix_secs: 1_700_000_000,
            expires_at_unix_secs: 1_700_000_060,
            signature_hex: String::new(),
        })
    };

    let make_config = |pod_uid: &str| {
        let lookup = |name: &str| -> Option<OsString> {
            match name {
                WORKSPACE_BINDING_URL_ENV => Some("https://binding.internal:8087".into()),
                WORKSPACE_POD_UID_ENV => Some(pod_uid.into()),
                _ => None,
            }
        };
        match HostedDaemonMode::from_lookup(lookup).unwrap() {
            HostedDaemonMode::Binding(cfg) => cfg
                .with_token_path(&token_path)
                .with_tls_roots_file(&roots_path),
            _ => panic!("expected binding mode"),
        }
    };

    let inline_path = dir
        .path()
        .join(codewire_daemon_proto::INLINE_BINDING_FILE_NAME);
    let config = make_config(POD);

    // 1. Absent inline-binding.json returns Ok(None) (normal RPC path).
    assert!(
        try_verify_inline_binding(&token_path, &config, Some(&pubkey_hex), false, now)
            .await
            .unwrap()
            .is_none()
    );

    // 2. Valid signed inline binding succeeds and matches Pod UID.
    std::fs::write(&inline_path, serde_json::to_vec(&base_inline()).unwrap()).unwrap();
    let (bound, adopted) =
        try_verify_inline_binding(&token_path, &config, Some(&pubkey_hex), false, now)
            .await
            .unwrap()
            .expect("valid inline binding");
    assert_eq!(bound.binding.environment_id().to_string(), ENVIRONMENT);
    assert_eq!(bound.binding.operation_generation(), 1);
    assert!(adopted.is_none());

    // 3. Missing or wrong pubkey fails closed.
    assert_eq!(
        try_verify_inline_binding(&token_path, &config, None, false, now)
            .await
            .unwrap_err(),
        "missing_pubkey"
    );
    assert_eq!(
        try_verify_inline_binding(&token_path, &config, Some(&wrong_pubkey_hex), false, now)
            .await
            .unwrap_err(),
        "signature_verification_failed"
    );

    // 4. Tampered credential fails signature check.
    let mut tampered = base_inline();
    tampered.daemon_credential = "tampered-credential".to_owned();
    std::fs::write(&inline_path, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert_eq!(
        try_verify_inline_binding(&token_path, &config, Some(&pubkey_hex), false, now)
            .await
            .unwrap_err(),
        "signature_verification_failed"
    );

    // 5. Expired payload fails closed.
    std::fs::write(&inline_path, serde_json::to_vec(&base_inline()).unwrap()).unwrap();
    assert_eq!(
        try_verify_inline_binding(
            &token_path,
            &config,
            Some(&pubkey_hex),
            false,
            1_700_000_061
        )
        .await
        .unwrap_err(),
        "expired_or_not_yet_valid"
    );

    // 6. Token fencing: rotating the projected token invalidates the signed binding.
    std::fs::write(&token_path, "different.projected.token").unwrap();
    assert_eq!(
        try_verify_inline_binding(&token_path, &config, Some(&pubkey_hex), false, now)
            .await
            .unwrap_err(),
        "token_digest_mismatch"
    );
    std::fs::write(&token_path, SYNTHETIC_PROJECTED_TOKEN).unwrap();

    // 7. Signed interception=true with inline defaults & git identity is
    // accepted when validly signed, and rejects tampered interception/defaults.
    let mut intercepted = base_inline();
    intercepted.interception = true;
    intercepted.has_defaults = true;
    intercepted
        .defaults_environment
        .insert("APP_MODE".to_owned(), "fast".to_owned());
    intercepted.git_email = Some("dev@codewire.test".to_owned());
    intercepted.git_name = Some("Dev User".to_owned());
    let intercepted = sign(intercepted);
    std::fs::write(&inline_path, serde_json::to_vec(&intercepted).unwrap()).unwrap();
    let (intercepted_bound, _) =
        try_verify_inline_binding(&token_path, &config, Some(&pubkey_hex), false, now)
            .await
            .unwrap()
            .expect("valid signed intercepted inline binding");
    assert!(intercepted_bound.binding.interception());
    let defaults = intercepted_bound
        .defaults
        .as_ref()
        .expect("inline defaults");
    assert_eq!(
        defaults.environment.get("APP_MODE").map(String::as_str),
        Some("fast")
    );
    let git = defaults.git.as_ref().expect("inline git identity");
    assert_eq!(git.email, "dev@codewire.test");
    assert_eq!(git.name, "Dev User");

    let mut tampered_interception = intercepted.clone();
    tampered_interception.interception = false;
    std::fs::write(
        &inline_path,
        serde_json::to_vec(&tampered_interception).unwrap(),
    )
    .unwrap();
    assert_eq!(
        try_verify_inline_binding(&token_path, &config, Some(&pubkey_hex), false, now)
            .await
            .unwrap_err(),
        "signature_verification_failed"
    );

    let mut tampered_git = intercepted;
    tampered_git.git_email = Some("attacker@evil.test".to_owned());
    std::fs::write(&inline_path, serde_json::to_vec(&tampered_git).unwrap()).unwrap();
    assert_eq!(
        try_verify_inline_binding(&token_path, &config, Some(&pubkey_hex), false, now)
            .await
            .unwrap_err(),
        "signature_verification_failed"
    );

    // 8. Pod UID mismatch is refused when adoption is off, and adopted when on.
    std::fs::write(&inline_path, serde_json::to_vec(&base_inline()).unwrap()).unwrap();
    let standby_cfg = make_config(OTHER_POD);
    assert_eq!(
        try_verify_inline_binding(&token_path, &standby_cfg, Some(&pubkey_hex), false, now)
            .await
            .unwrap_err(),
        "pod_uid_mismatch"
    );
    let (adopted_bound, adopted_uid) =
        try_verify_inline_binding(&token_path, &standby_cfg, Some(&pubkey_hex), true, now)
            .await
            .unwrap()
            .expect("preboot standby adopts signed pod_uid");
    assert_eq!(adopted_uid.as_deref(), Some(POD));
    assert_eq!(
        adopted_bound.binding.environment_id().to_string(),
        ENVIRONMENT
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn preboot_standby_defers_ssh_host_key_generation_until_tenant_tokens_arrive_and_generates_distinct_keys()
 {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use codewire_vmm_guest_probe::hosted_control::{SignedInlineBinding, binding_token_sha256_hex};
    use codewire_workspace_access::daemon_access::PendingHostKey;
    use ed25519_dalek::{Signer as _, SigningKey};

    let signing_key = SigningKey::from_bytes(&[0x5a_u8; 32]);
    let pubkey_hex: String = signing_key
        .verifying_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap();

    let sign_inline = |pod_uid: &str, token: &str| {
        let mut binding = SignedInlineBinding {
            environment_id: ENVIRONMENT.to_owned(),
            pod_uid: pod_uid.to_owned(),
            operation_generation: 1,
            daemon_credential: SYNTHETIC_CREDENTIAL.to_owned(),
            projection_selection_sha256: String::new(),
            managed_credential_clients: "v1:none".to_owned(),
            working_directory: "/workspace".to_owned(),
            server_url: "https://codewire.test".to_owned(),
            interception: false,
            has_defaults: false,
            defaults_environment: std::collections::BTreeMap::new(),
            git_email: None,
            git_name: None,
            migration_epoch: 1,
            binding_token_sha256: binding_token_sha256_hex(token),
            issued_at_unix_secs: now - 5,
            expires_at_unix_secs: now + 60,
            signature_hex: String::new(),
        };
        let sig = signing_key.sign(&binding.canonical_signing_bytes());
        binding.signature_hex = sig.to_bytes().iter().map(|x| format!("{x:02x}")).collect();
        binding
    };

    let make_standby_client = |dir: &Path| {
        let token_dir = dir.join("binding-token");
        std::fs::create_dir_all(&token_dir).unwrap();
        let token_path = token_dir.join("token");
        let roots_path = dir.join("roots.pem");
        let pki = SyntheticPki::new("localhost");
        std::fs::copy(&pki.roots, &roots_path).unwrap();
        let values = [
            (
                WORKSPACE_BINDING_URL_ENV,
                "https://binding.internal:8087".to_owned(),
            ),
            (WORKSPACE_POD_UID_ENV, OTHER_POD.to_owned()),
        ];
        let HostedDaemonMode::Binding(config) = HostedDaemonMode::from_lookup(|name| {
            values
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| OsString::from(v))
        })
        .unwrap() else {
            panic!("binding mode expected");
        };
        let config = config
            .with_token_path(&token_path)
            .with_tls_roots_file(&roots_path);
        let client = Arc::new(
            BindingClient::new(
                config.binding_url(),
                BindingRoots::Mounted(&roots_path),
                config.token_path(),
                timing(),
            )
            .unwrap(),
        );
        (token_dir, token_path, config, client)
    };

    // Phase 1 (golden snapshot capture): while zero tenant tokens exist on disk,
    // `bind_until_accepted_with_inline` must NEVER generate an SSH host key.
    let capture_dir = tempfile::tempdir().unwrap();
    let (_capture_token_dir, _capture_token_path, capture_cfg, capture_client) =
        make_standby_client(capture_dir.path());
    let capture_calls = Arc::new(AtomicUsize::new(0));
    let capture_calls_ref = Arc::clone(&capture_calls);
    let capture_client_for_cb = Arc::clone(&capture_client);
    let wait_res = tokio::time::timeout(
        Duration::from_millis(80),
        bind_until_accepted_with_inline(
            &capture_client,
            &capture_cfg,
            Some(&pubkey_hex),
            true,
            None,
            move || {
                capture_calls_ref.fetch_add(1, Ordering::SeqCst);
                let key = PendingHostKey::generate();
                capture_client_for_cb.set_bind_host_key(key.public_key_line());
                Some(key)
            },
            || {},
        ),
    )
    .await;
    assert!(
        wait_res.is_err(),
        "preboot standby must stay waiting while token file is absent"
    );
    assert_eq!(
        capture_calls.load(Ordering::SeqCst),
        0,
        "golden snapshot capture must not pre-generate an SSH host key before tenant tokens arrive"
    );
    assert!(
        capture_client.bind_host_key.lock().unwrap().is_none(),
        "BindingClient must not hold a pre-generated SSH host key before tenant tokens arrive"
    );

    // Phase 2 (two restored tenant VMs post-CRNG reseed): each tenant triggers
    // host key generation only after its tokens arrive and produces a distinct
    // Ed25519 SSH host key.
    let mut public_keys = Vec::new();
    for (idx, tenant_token) in ["tenant-a-token", "tenant-b-token"].into_iter().enumerate() {
        let dir = tempfile::tempdir().unwrap();
        let (token_dir, token_path, cfg, client) = make_standby_client(dir.path());
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = Arc::clone(&calls);

        let token_path_writer = token_path.clone();
        let inline_path_writer = token_dir.join(codewire_daemon_proto::INLINE_BINDING_FILE_NAME);
        let inline_bytes = serde_json::to_vec(&sign_inline(POD, tenant_token)).unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;
            std::fs::write(&inline_path_writer, &inline_bytes).unwrap();
            std::fs::write(&token_path_writer, tenant_token).unwrap();
        });

        let client_for_cb = Arc::clone(&client);
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            bind_until_accepted_with_inline(
                &client,
                &cfg,
                Some(&pubkey_hex),
                true,
                None,
                move || {
                    calls_ref.fetch_add(1, Ordering::SeqCst);
                    let key = PendingHostKey::generate();
                    client_for_cb.set_bind_host_key(key.public_key_line());
                    Some(key)
                },
                || {},
            ),
        )
        .await
        .expect("restored tenant should bind inline once tokens arrive");
        assert!(result.from_inline);
        assert_eq!(result.adopted_pod_uid.as_deref(), Some(POD));
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "tenant {idx} must generate SSH host key exactly once after tokens arrive"
        );
        let key = result
            .bind_host_key
            .expect("restored tenant must receive freshly generated SSH host key");
        assert_eq!(
            client.bind_host_key.lock().unwrap().as_deref(),
            Some(key.public_key_line().as_str())
        );
        public_keys.push(key.public_key_line());
    }

    assert_ne!(
        public_keys[0], public_keys[1],
        "each tenant restored from a post-systemd golden snapshot must generate a distinct SSH host key"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn bind_until_accepted_with_inline_accepts_unix_socket_push_and_returns_ack_stream() {
    use codewire_vmm_guest_probe::hosted_control::{
        InlineBindSocketPush, SignedInlineBinding, binding_token_sha256_hex,
    };
    use codewire_workspace_access::daemon_access::PendingHostKey;
    use ed25519_dalek::{Signer as _, SigningKey};
    use std::io::Write as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let signing_key = SigningKey::from_bytes(&[0x55_u8; 32]);
    let pubkey_hex: String = signing_key
        .verifying_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let tenant_token = "tenant-socket-token-1";

    let mut inline = SignedInlineBinding {
        environment_id: ENVIRONMENT.to_owned(),
        pod_uid: POD.to_owned(),
        operation_generation: 2,
        daemon_credential: SYNTHETIC_CREDENTIAL.to_owned(),
        projection_selection_sha256: String::new(),
        managed_credential_clients: "v1:none".to_owned(),
        working_directory: "/workspace".to_owned(),
        server_url: "https://codewire.test".to_owned(),
        interception: false,
        has_defaults: false,
        defaults_environment: std::collections::BTreeMap::new(),
        git_email: None,
        git_name: None,
        migration_epoch: 1,
        binding_token_sha256: binding_token_sha256_hex(tenant_token),
        issued_at_unix_secs: now - 5,
        expires_at_unix_secs: now + 120,
        signature_hex: String::new(),
    };
    let sig = signing_key.sign(&inline.canonical_signing_bytes());
    inline.signature_hex = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();

    let dir = tempfile::tempdir().unwrap();
    let token_dir = dir.path().join("tokens");
    let state_dir = dir.path().join("daemon");
    std::fs::create_dir_all(&token_dir).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    let token_path = token_dir.join("token");
    let roots_path = dir.path().join("roots.pem");
    let pki = SyntheticPki::new("localhost");
    std::fs::copy(&pki.roots, &roots_path).unwrap();
    let values = [
        (
            WORKSPACE_BINDING_URL_ENV,
            "https://binding.internal:8087".to_owned(),
        ),
        (WORKSPACE_POD_UID_ENV, OTHER_POD.to_owned()),
    ];
    let HostedDaemonMode::Binding(cfg) = HostedDaemonMode::from_lookup(|name| {
        values
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| OsString::from(v))
    })
    .unwrap() else {
        panic!("binding mode expected");
    };
    let cfg = cfg
        .with_token_path(&token_path)
        .with_tls_roots_file(&roots_path);
    let client = Arc::new(
        BindingClient::new(
            cfg.binding_url(),
            BindingRoots::Mounted(&roots_path),
            cfg.token_path(),
            timing(),
        )
        .unwrap(),
    );

    use std::os::unix::fs::PermissionsExt as _;

    // SAFETY: `geteuid()` has no preconditions and returns the current process effective UID.
    let current_uid = unsafe { libc::geteuid() };
    let inline_socket = InlineBindSocket::bind_with_expected_peer_uid(&state_dir, current_uid)
        .expect("InlineBindSocket::bind must succeed");
    let socket_path = state_dir.join(codewire_daemon_proto::INLINE_BIND_SOCKET_NAME);
    let socket_mode = std::fs::symlink_metadata(&socket_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        socket_mode, 0o600,
        "inline-bind.sock must be created with owner-only 0o600 permissions"
    );

    let pusher_socket_path = socket_path.clone();
    let push_payload = serde_json::to_vec(&InlineBindSocketPush {
        binding_token: tenant_token.to_owned(),
        inline_binding: inline,
    })
    .unwrap();
    let pusher = tokio::spawn(async move {
        let mut stream = tokio::net::UnixStream::connect(&pusher_socket_path)
            .await
            .expect("inline-bind.sock is already bound before claim");
        stream
            .write_all(&u32::try_from(push_payload.len()).unwrap().to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&push_payload).await.unwrap();
        stream.shutdown().await.unwrap();

        let mut hdr = [0_u8; 4];
        stream.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_be_bytes(hdr) as usize;
        let mut reply = vec![0_u8; len];
        stream.read_exact(&mut reply).await.unwrap();
        reply
    });

    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        bind_until_accepted_with_inline(
            &client,
            &cfg,
            Some(&pubkey_hex),
            true,
            Some(&inline_socket),
            move || {
                calls_ref.fetch_add(1, Ordering::SeqCst);
                Some(PendingHostKey::generate())
            },
            || {},
        ),
    )
    .await
    .expect("unix socket push must wake bind_until_accepted_with_inline immediately");
    drop(inline_socket);
    assert!(result.from_inline);
    assert_eq!(result.adopted_pod_uid.as_deref(), Some(POD));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(
        !socket_path.exists(),
        "listener socket must be unlinked on InlineBindSocket drop"
    );

    let mut ack_stream = result
        .ack_stream
        .expect("unix socket handover must return open ack_stream");
    let ack_bytes = b"{\"ok\":true}";
    ack_stream
        .write_all(&u32::try_from(ack_bytes.len()).unwrap().to_be_bytes())
        .unwrap();
    ack_stream.write_all(ack_bytes).unwrap();
    ack_stream.flush().unwrap();
    drop(ack_stream);

    let received = pusher.await.unwrap();
    assert_eq!(received, ack_bytes);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn inline_bind_socket_delivers_immediately_when_token_and_push_arrive_across_pause() {
    use codewire_vmm_guest_probe::hosted_control::{
        InlineBindSocketPush, SignedInlineBinding, binding_token_sha256_hex,
    };
    use codewire_workspace_access::daemon_access::PendingHostKey;
    use tokio::io::AsyncWriteExt as _;

    let signing_key = ed25519_dalek::SigningKey::from_bytes(&[0x66_u8; 32]);
    let pubkey_hex: String = signing_key
        .verifying_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let tenant_token = "tenant-paused-warm-token";
    let mut inline = SignedInlineBinding {
        environment_id: ENVIRONMENT.to_owned(),
        pod_uid: POD.to_owned(),
        operation_generation: 3,
        daemon_credential: SYNTHETIC_CREDENTIAL.to_owned(),
        projection_selection_sha256: String::new(),
        managed_credential_clients: "v1:none".to_owned(),
        working_directory: "/workspace".to_owned(),
        server_url: "https://codewire.test".to_owned(),
        interception: false,
        has_defaults: false,
        defaults_environment: std::collections::BTreeMap::new(),
        git_email: None,
        git_name: None,
        migration_epoch: 1,
        binding_token_sha256: binding_token_sha256_hex(tenant_token),
        issued_at_unix_secs: now - 5,
        expires_at_unix_secs: now + 120,
        signature_hex: String::new(),
    };
    use ed25519_dalek::Signer as _;
    let sig = signing_key.sign(&inline.canonical_signing_bytes());
    inline.signature_hex = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();

    let dir = tempfile::tempdir().unwrap();
    let token_dir = dir.path().join("tokens");
    let state_dir = dir.path().join("daemon");
    std::fs::create_dir_all(&token_dir).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    let token_path = token_dir.join("token");
    let roots_path = dir.path().join("roots.pem");
    let pki = SyntheticPki::new("localhost");
    std::fs::copy(&pki.roots, &roots_path).unwrap();
    let values = [
        (
            WORKSPACE_BINDING_URL_ENV,
            "https://binding.internal:8087".to_owned(),
        ),
        (WORKSPACE_POD_UID_ENV, OTHER_POD.to_owned()),
    ];
    let HostedDaemonMode::Binding(cfg) = HostedDaemonMode::from_lookup(|name| {
        values
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| OsString::from(v))
    })
    .unwrap() else {
        panic!("binding mode expected");
    };
    let cfg = cfg
        .with_token_path(&token_path)
        .with_tls_roots_file(&roots_path);
    let client = Arc::new(
        BindingClient::new(
            cfg.binding_url(),
            BindingRoots::Mounted(&roots_path),
            cfg.token_path(),
            timing(),
        )
        .unwrap(),
    );

    // SAFETY: `geteuid()` has no preconditions.
    let current_uid = unsafe { libc::geteuid() };
    let inline_socket = InlineBindSocket::bind_with_expected_peer_uid(&state_dir, current_uid)
        .expect("bind inline socket");

    // Simulate a paused warm standby / post-systemd golden snapshot: PID 1
    // writes `token` + `inline-binding.json` AND connects to `inline-bind.sock`
    // BEFORE `bind_until_accepted_with_inline` re-enters on resume.
    std::fs::write(&token_path, tenant_token).unwrap();
    let push_payload = serde_json::to_vec(&InlineBindSocketPush {
        binding_token: tenant_token.to_owned(),
        inline_binding: inline,
    })
    .unwrap();
    let socket_path = state_dir.join(codewire_daemon_proto::INLINE_BIND_SOCKET_NAME);
    let mut client_stream = tokio::net::UnixStream::connect(&socket_path)
        .await
        .expect("connect must queue in kernel while daemon is paused");
    client_stream
        .write_all(&u32::try_from(push_payload.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    client_stream.write_all(&push_payload).await.unwrap();
    client_stream.shutdown().await.unwrap();

    // When `bind_until_accepted_with_inline` runs on wake, `try_accept` must
    // prefer the queued socket push over the token file and return `ack_stream`.
    let result = tokio::time::timeout(
        Duration::from_secs(2),
        bind_until_accepted_with_inline(
            &client,
            &cfg,
            Some(&pubkey_hex),
            true,
            Some(&inline_socket),
            || Some(PendingHostKey::generate()),
            || {},
        ),
    )
    .await
    .expect("queued socket push must bind immediately without polling");
    assert!(result.from_inline);
    assert!(
        result.ack_stream.is_some(),
        "queued socket push must win over file polling and return ack_stream"
    );
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn inline_bind_socket_rejects_unauthorized_peer_uid_stalled_peer_and_measured_sev_snp() {
    use codewire_vmm_guest_probe::hosted_control::{
        InlineBindSocketPush, SignedInlineBinding, binding_token_sha256_hex,
    };
    use ed25519_dalek::{Signer as _, SigningKey};
    use tokio::io::AsyncWriteExt as _;

    let signing_key = SigningKey::from_bytes(&[0x77_u8; 32]);
    let pubkey_hex: String = signing_key
        .verifying_key()
        .as_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let tenant_token = "tenant-auth-test-token";
    let mut inline = SignedInlineBinding {
        environment_id: ENVIRONMENT.to_owned(),
        pod_uid: POD.to_owned(),
        operation_generation: 1,
        daemon_credential: SYNTHETIC_CREDENTIAL.to_owned(),
        projection_selection_sha256: String::new(),
        managed_credential_clients: "v1:none".to_owned(),
        working_directory: "/workspace".to_owned(),
        server_url: "https://codewire.test".to_owned(),
        interception: false,
        has_defaults: false,
        defaults_environment: std::collections::BTreeMap::new(),
        git_email: None,
        git_name: None,
        migration_epoch: 1,
        binding_token_sha256: binding_token_sha256_hex(tenant_token),
        issued_at_unix_secs: now - 5,
        expires_at_unix_secs: now + 120,
        signature_hex: String::new(),
    };
    let sig = signing_key.sign(&inline.canonical_signing_bytes());
    inline.signature_hex = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let push_payload = serde_json::to_vec(&InlineBindSocketPush {
        binding_token: tenant_token.to_owned(),
        inline_binding: inline,
    })
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let roots_path = dir.path().join("roots.pem");
    let pki = SyntheticPki::new("localhost");
    std::fs::copy(&pki.roots, &roots_path).unwrap();
    let values = [
        (
            WORKSPACE_BINDING_URL_ENV,
            "https://binding.internal:8087".to_owned(),
        ),
        (WORKSPACE_POD_UID_ENV, POD.to_owned()),
    ];
    let HostedDaemonMode::Binding(cfg) = HostedDaemonMode::from_lookup(|name| {
        values
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| OsString::from(v))
    })
    .unwrap() else {
        panic!("binding mode expected");
    };
    let cfg = cfg.with_tls_roots_file(&roots_path);

    // 1. Mismatched peer UID must fail closed with `unauthorized_peer_uid`.
    // SAFETY: `geteuid()` has no preconditions.
    let current_uid = unsafe { libc::geteuid() };
    let wrong_expected_uid = current_uid.wrapping_add(1);
    let (mut client_a, server_a) = tokio::net::UnixStream::pair().unwrap();
    client_a
        .write_all(&u32::try_from(push_payload.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    client_a.write_all(&push_payload).await.unwrap();
    client_a.shutdown().await.unwrap();
    let Err(err) = read_inline_binding_from_socket_stream(
        server_a,
        wrong_expected_uid,
        &cfg,
        Some(&pubkey_hex),
        true,
        now,
    )
    .await
    else {
        panic!("mismatched SO_PEERCRED UID must fail closed");
    };
    assert_eq!(err, "unauthorized_peer_uid");

    // 2. Stalled peer sending 0 bytes must time out cleanly rather than hang.
    let (_stalled_client, server_b) = tokio::net::UnixStream::pair().unwrap();
    let Err(err) = read_inline_binding_from_socket_stream(
        server_b,
        current_uid,
        &cfg,
        Some(&pubkey_hex),
        true,
        now,
    )
    .await
    else {
        panic!("stalled peer must time out fail-closed");
    };
    assert_eq!(err, "socket_read_timeout");

    // 3. Confidential SEV-SNP (`measured`) config must refuse inline socket push.
    let fixture = fixture(vec![]).await;
    let measured_pem = std::fs::read_to_string(fixture.config.tls_roots_file()).unwrap();
    let measured_cfg = measured_config(&fixture, &measured_pem, ENVIRONMENT, &roots_path);
    let (mut client_c, server_c) = tokio::net::UnixStream::pair().unwrap();
    client_c
        .write_all(&u32::try_from(push_payload.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    client_c.write_all(&push_payload).await.unwrap();
    client_c.shutdown().await.unwrap();
    let Err(err) = read_inline_binding_from_socket_stream(
        server_c,
        current_uid,
        &measured_cfg,
        Some(&pubkey_hex),
        true,
        now,
    )
    .await
    else {
        panic!("measured SEV-SNP daemon must refuse inline socket push");
    };
    assert_eq!(err, "confidential_forbidden");
}
