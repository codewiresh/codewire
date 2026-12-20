use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tokio::net::UnixListener;
use tokio::sync::oneshot;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response};

use super::*;
use crate::control::v1::local_supervisor_service_server::{
    LocalSupervisorService, LocalSupervisorServiceServer,
};
use crate::host::path as host_path;
use crate::supervisor_config::{NATIVE_SUPERVISOR_PROTOCOL_VERSION, NativeRuntimeConfig};

#[derive(Clone)]
enum WatchReply {
    Updates(Vec<Result<v1::Operation, Status>>),
    Failure(tonic::Code),
    /// Fails with the code only once the test releases it, so the test can
    /// change the endpoint while the client is still inside this watch.
    #[cfg(target_os = "linux")]
    FailureWhenReleased(tonic::Code, Arc<tokio::sync::Notify>),
}

#[derive(Clone)]
struct ProtocolPeer {
    info: Result<v1::SupervisorInfo, tonic::Code>,
    calls: Arc<Mutex<Vec<String>>>,
    replies: Arc<Mutex<VecDeque<WatchReply>>>,
    /// How many more `get` calls find the environment; after them `get`
    /// answers NotFound, as once a failed create's rollback has removed it.
    environment_present_gets: Arc<std::sync::atomic::AtomicUsize>,
}

impl ProtocolPeer {
    fn record(&self, call: impl Into<String>) {
        self.calls.lock().unwrap().push(call.into());
    }
}

// This is a synthetic protocol peer, not the native supervisor or a proof of
// server-side peer admission. Product owner-only listener code stays Linux-only.
#[tonic::async_trait]
impl LocalSupervisorService for ProtocolPeer {
    async fn get_supervisor_info(
        &self,
        _: Request<v1::GetSupervisorInfoRequest>,
    ) -> Result<Response<v1::SupervisorInfo>, Status> {
        self.record("info");
        self.info
            .clone()
            .map(Response::new)
            .map_err(|code| Status::new(code, "untrusted peer details"))
    }

    async fn list_environments(
        &self,
        request: Request<v1::ListEnvironmentsRequest>,
    ) -> Result<Response<v1::ListEnvironmentsResponse>, Status> {
        if request.into_inner().labels.is_empty() {
            self.record("list");
        } else {
            self.record("list:labelled");
        }
        Ok(Response::new(v1::ListEnvironmentsResponse {
            environments: vec![environment()],
        }))
    }

    async fn get_environment(
        &self,
        request: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::Environment>, Status> {
        let request = request.into_inner();
        assert_eq!(request.name, "dev");
        assert!(request.request_id.is_empty());
        assert!(request.environment_id.is_empty());
        self.record("get");
        let remaining = &self.environment_present_gets;
        if remaining
            .try_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |gets| gets.checked_sub(1),
            )
            .is_err()
        {
            return Err(Status::not_found("local environment was not found"));
        }
        Ok(Response::new(environment()))
    }

    async fn stop_environment(
        &self,
        request: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::Operation>, Status> {
        let request = request.into_inner();
        assert_eq!(request.name, "dev");
        assert!(!Uuid::parse_str(&request.request_id).unwrap().is_nil());
        assert!(request.environment_id.is_empty());
        self.record("stop");
        Ok(Response::new(operation(v1::OperationPhase::Intent)))
    }

    type WatchOperationStream =
        tokio_stream::Iter<std::vec::IntoIter<Result<v1::Operation, Status>>>;

    async fn watch_operation(
        &self,
        request: Request<v1::WatchOperationRequest>,
    ) -> Result<Response<Self::WatchOperationStream>, Status> {
        self.record(format!("watch:{}", request.into_inner().operation_id));
        let reply = self.replies.lock().unwrap().pop_front().unwrap();
        match reply {
            WatchReply::Updates(updates) => Ok(Response::new(tokio_stream::iter(updates))),
            WatchReply::Failure(code) => Err(Status::new(code, "untrusted stream details")),
            #[cfg(target_os = "linux")]
            WatchReply::FailureWhenReleased(code, release) => {
                release.notified().await;
                Err(Status::new(code, "untrusted stream details"))
            }
        }
    }

    async fn create_environment(
        &self,
        request: Request<v1::CreateEnvironmentRequest>,
    ) -> Result<Response<v1::Operation>, Status> {
        assert_eq!(request.into_inner().name, "dev");
        self.record("create");
        Ok(Response::new(operation(v1::OperationPhase::Intent)))
    }

    async fn select_environment(
        &self,
        _: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::Environment>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn retire_supervisor(
        &self,
        _: Request<v1::RetireSupervisorRequest>,
    ) -> Result<Response<v1::RetireSupervisorResponse>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn update_environment_network_policy(
        &self,
        _: Request<v1::UpdateEnvironmentNetworkPolicyRequest>,
    ) -> Result<Response<v1::Environment>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn update_environment_labels(
        &self,
        request: Request<v1::UpdateEnvironmentLabelsRequest>,
    ) -> Result<Response<v1::UpdateEnvironmentLabelsResponse>, Status> {
        self.record("update_labels");
        Ok(Response::new(v1::UpdateEnvironmentLabelsResponse {
            labels: request.into_inner().set,
        }))
    }

    async fn get_egress_refusals(
        &self,
        _: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::EgressRefusals>, Status> {
        self.record("egress_refusals");
        Err(Status::failed_precondition(
            "local environment is not running",
        ))
    }

    async fn create_network_policy(
        &self,
        _: Request<v1::CreateNetworkPolicyRequest>,
    ) -> Result<Response<v1::NetworkPolicy>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }
    async fn list_network_policies(
        &self,
        _: Request<v1::ListNetworkPoliciesRequest>,
    ) -> Result<Response<v1::ListNetworkPoliciesResponse>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }
    async fn get_network_policy(
        &self,
        _: Request<v1::GetNetworkPolicyRequest>,
    ) -> Result<Response<v1::NetworkPolicy>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }
    async fn update_network_policy(
        &self,
        _: Request<v1::UpdateNetworkPolicyRequest>,
    ) -> Result<Response<v1::NetworkPolicy>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }
    async fn delete_network_policy(
        &self,
        _: Request<v1::NetworkPolicySelector>,
    ) -> Result<Response<v1::NetworkPolicy>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }
    async fn list_orphans(
        &self,
        _: Request<v1::ListOrphansRequest>,
    ) -> Result<Response<v1::ListOrphansResponse>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }
    async fn start_environment(
        &self,
        _: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::Operation>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }
    async fn restart_environment(
        &self,
        _: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::Operation>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }
    async fn refresh_environment_skills(
        &self,
        _: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::Operation>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn resize_environment(
        &self,
        _: Request<v1::ResizeEnvironmentRequest>,
    ) -> Result<Response<v1::Operation>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn update_host_ports(
        &self,
        _: Request<v1::UpdateHostPortsRequest>,
    ) -> Result<Response<v1::Operation>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn update_environment_sources(
        &self,
        _: Request<v1::UpdateEnvironmentSourcesRequest>,
    ) -> Result<Response<v1::Operation>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn delete_environment(
        &self,
        _: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::Operation>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    /// Answers from the same queue as a watch: one update, or a failure.
    async fn get_operation(
        &self,
        request: Request<v1::GetOperationRequest>,
    ) -> Result<Response<v1::Operation>, Status> {
        self.record(format!(
            "get_operation:{}",
            request.into_inner().operation_id
        ));
        match self.replies.lock().unwrap().pop_front() {
            Some(WatchReply::Updates(mut updates)) if updates.len() == 1 => {
                updates.remove(0).map(Response::new)
            }
            Some(WatchReply::Failure(code)) => Err(Status::new(code, "synthetic operation read")),
            _ => Err(Status::unimplemented("unused synthetic method")),
        }
    }

    async fn ensure_credential_broker(
        &self,
        _: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::CredentialBrokerRuntime>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn get_daemon_access(
        &self,
        _: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::DaemonAccess>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn get_credential_bridge_access(
        &self,
        _: Request<v1::GetCredentialBridgeAccessRequest>,
    ) -> Result<Response<v1::CredentialBridgeAccess>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn get_local_https(
        &self,
        _: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::LocalHttps>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn set_local_https_port(
        &self,
        _: Request<v1::SetLocalHttpsPortRequest>,
    ) -> Result<Response<v1::LocalHttps>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn prepare_local_https_ca(
        &self,
        _: Request<v1::PrepareLocalHttpsCaRequest>,
    ) -> Result<Response<v1::LocalHttps>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    type OpenEnvironmentSshStreamStream =
        tokio_stream::Iter<std::vec::IntoIter<Result<v1::SshStreamFrame, Status>>>;

    async fn open_environment_ssh_stream(
        &self,
        _: Request<tonic::Streaming<v1::SshStreamFrame>>,
    ) -> Result<Response<Self::OpenEnvironmentSshStreamStream>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn get_managed_runtime(
        &self,
        _: Request<v1::EnvironmentSelector>,
    ) -> Result<Response<v1::ManagedRuntime>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn suspend_environment(
        &self,
        _: Request<v1::SuspendEnvironmentRequest>,
    ) -> Result<Response<v1::SuspendEnvironmentResponse>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn resume_environment(
        &self,
        _: Request<v1::ResumeEnvironmentRequest>,
    ) -> Result<Response<v1::ResumeEnvironmentResponse>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn hibernate_environment(
        &self,
        _: Request<v1::HibernateEnvironmentRequest>,
    ) -> Result<Response<v1::HibernateEnvironmentResponse>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }

    async fn update_environment_idle_policy(
        &self,
        _: Request<v1::UpdateEnvironmentIdlePolicyRequest>,
    ) -> Result<Response<v1::Environment>, Status> {
        Err(Status::unimplemented("unused synthetic method"))
    }
}

struct TestServer {
    _parent: tempfile::TempDir,
    config: NativeRuntimeConfig,
    socket: PathBuf,
    identity: host_path::SocketIdentity,
    calls: Arc<Mutex<Vec<String>>>,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    fn start(
        info: impl FnOnce(&NativeRuntimeConfig) -> Result<v1::SupervisorInfo, tonic::Code>,
        replies: Vec<WatchReply>,
    ) -> Self {
        Self::start_with_environment(info, replies, usize::MAX)
    }

    fn start_with_environment(
        info: impl FnOnce(&NativeRuntimeConfig) -> Result<v1::SupervisorInfo, tonic::Code>,
        replies: Vec<WatchReply>,
        environment_present_gets: usize,
    ) -> Self {
        Self::start_listening(info, replies, environment_present_gets, false).0
    }

    /// A server whose listener the test can close while the connections it
    /// accepted keep serving: aborting the returned accept task drops the
    /// listener, so its socket inode is free once the path is unlinked.
    #[cfg(target_os = "linux")]
    fn start_with_closable_listener(
        info: impl FnOnce(&NativeRuntimeConfig) -> Result<v1::SupervisorInfo, tonic::Code>,
        replies: Vec<WatchReply>,
    ) -> (Self, tokio::task::JoinHandle<()>) {
        let (server, accept) = Self::start_listening(info, replies, usize::MAX, true);
        (server, accept.unwrap())
    }

    fn start_listening(
        info: impl FnOnce(&NativeRuntimeConfig) -> Result<v1::SupervisorInfo, tonic::Code>,
        replies: Vec<WatchReply>,
        environment_present_gets: usize,
        closable: bool,
    ) -> (Self, Option<tokio::task::JoinHandle<()>>) {
        // Keep Unix paths short and canonical on both hosts. This creates only
        // an owned fixture; production input is never silently canonicalized.
        let parent = tempfile::Builder::new()
            .prefix("cw-sc-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(fs::canonicalize("/var/tmp").unwrap())
            .unwrap();
        let private = host_path::PrivateRoot::open(parent.path()).unwrap();
        private.create_dir(Path::new("runtime"), 0o700).unwrap();
        let config = NativeRuntimeConfig {
            root: parent.path().join("runtime"),
            artifact_root: parent.path().join("artifacts"),
            artifact_lock: parent.path().join("artifacts.lock"),
            mesh_data_dir: parent.path().join("mesh"),
            platform_config_dir: parent.path().join("platform"),
            credential_authority_root: parent.path().join("authority"),
            executable: fs::canonicalize(std::env::current_exe().unwrap()).unwrap(),
        };
        crate::socket_dir::prepare(&config.root).unwrap();
        let socket = config.supervisor_socket();
        let listener = UnixListener::bind(&socket).unwrap();
        let identity = host_path::set_socket_private(&socket).unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let peer = ProtocolPeer {
            info: info(&config),
            calls: calls.clone(),
            replies: Arc::new(Mutex::new(replies.into())),
            environment_present_gets: Arc::new(std::sync::atomic::AtomicUsize::new(
                environment_present_gets,
            )),
        };
        let (shutdown, receiver) = oneshot::channel();
        let mut accept = None;
        let task = if closable {
            let (accepted, incoming) = tokio::sync::mpsc::unbounded_channel();
            accept = Some(tokio::spawn(async move {
                loop {
                    let connection = listener.accept().await.map(|(stream, _)| stream);
                    if accepted.send(connection).is_err() {
                        break;
                    }
                }
            }));
            let incoming = futures::stream::unfold(incoming, |mut incoming| async move {
                incoming
                    .recv()
                    .await
                    .map(|connection| (connection, incoming))
            });
            tokio::spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(LocalSupervisorServiceServer::new(peer))
                    .serve_with_incoming_shutdown(incoming, async {
                        let _ = receiver.await;
                    })
                    .await
                    .unwrap();
            })
        } else {
            tokio::spawn(async move {
                tonic::transport::Server::builder()
                    .add_service(LocalSupervisorServiceServer::new(peer))
                    .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                        let _ = receiver.await;
                    })
                    .await
                    .unwrap();
            })
        };
        (
            Self {
                _parent: parent,
                config,
                socket,
                identity,
                calls,
                shutdown: Some(shutdown),
                task,
            },
            accept,
        )
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    async fn finish(mut self) {
        self.shutdown.take().unwrap().send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), &mut self.task)
            .await
            .unwrap()
            .unwrap();
        self.identity.revalidate(&self.socket).unwrap();
        assert!(
            host_path::PrivateRoot::open(&self.config.socket_dir())
                .unwrap()
                .remove_private_socket(Path::new("supervisor.sock"))
                .unwrap()
        );
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        // Abort only the task created by this fixture, including panic paths.
        self.task.abort();
    }
}

fn valid_info(config: &NativeRuntimeConfig) -> Result<v1::SupervisorInfo, tonic::Code> {
    Ok(crate::supervisor_config::supervisor_info(config))
}

async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(5), future)
        .await
        .expect("synthetic client operation exceeded its five-second deadline")
}

fn operation(phase: v1::OperationPhase) -> v1::Operation {
    v1::Operation {
        operation_id: "f30e0037-c1b1-46d0-8d8d-cd512049a002".to_owned(),
        phase: phase as i32,
        ..Default::default()
    }
}

fn environment() -> v1::Environment {
    v1::Environment {
        name: "dev".to_owned(),
        state: v1::EnvironmentState::Stopped as i32,
        ..Default::default()
    }
}

#[test]
fn operation_phases_outcomes_and_selectors_preserve_contract() {
    for phase in [
        v1::OperationPhase::Intent,
        v1::OperationPhase::EffectApplied,
    ] {
        assert!(!operation_terminal(&operation(phase)).unwrap());
        assert!(operation_outcome(operation(phase)).is_err());
    }
    for phase in [
        v1::OperationPhase::Completed,
        v1::OperationPhase::Failed,
        v1::OperationPhase::Interrupted,
    ] {
        assert!(operation_terminal(&operation(phase)).unwrap());
        assert_eq!(
            operation_outcome(operation(phase)).is_ok(),
            phase == v1::OperationPhase::Completed
        );
    }
    for phase in [0, -1, 99] {
        let mut invalid = operation(v1::OperationPhase::Intent);
        invalid.phase = phase;
        assert_eq!(
            operation_terminal(&invalid).unwrap_err().code(),
            tonic::Code::Internal
        );
    }
    let read = read_selector("dev");
    assert_eq!(read.name, "dev");
    assert!(read.request_id.is_empty() && read.environment_id.is_empty());
    let first = mutation_selector("dev");
    let second = mutation_selector("dev");
    assert_eq!(first.name, "dev");
    assert!(first.environment_id.is_empty());
    assert!(!Uuid::parse_str(&first.request_id).unwrap().is_nil());
    assert_ne!(first.request_id, second.request_id);
}

#[tokio::test]
async fn existing_endpoint_admits_compatibility_before_requests() {
    let server = TestServer::start(valid_info, vec![]);
    let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
        .await
        .unwrap();
    assert_eq!(bounded(client.list()).await.unwrap(), vec![environment()]);
    assert_eq!(server.calls(), ["info", "list"]);
    drop(client);
    server.finish().await;
}

#[tokio::test]
async fn exact_configuration_digest_is_admitted() {
    let server = TestServer::start(valid_info, vec![]);
    let mut client = bounded(NativeSupervisorClient::connect_admitted(
        &server.socket,
        Some(server.config.configuration_digest()),
    ))
    .await
    .unwrap();
    assert_eq!(bounded(client.list()).await.unwrap(), vec![environment()]);
    assert_eq!(server.calls(), ["info", "list"]);
    drop(client);
    server.finish().await;
}

#[tokio::test]
async fn compatibility_rejects_old_wrong_malformed_and_unavailable_peers() {
    for case in 0..5 {
        let server = TestServer::start(
            |config| {
                let mut info = valid_info(config).unwrap();
                match case {
                    0 => Err(tonic::Code::Unimplemented),
                    1 => {
                        info.protocol_version = NATIVE_SUPERVISOR_PROTOCOL_VERSION + 1;
                        Ok(info)
                    }
                    2 => {
                        info.configuration_sha256.pop();
                        Ok(info)
                    }
                    3 => Ok(info),
                    _ => Err(tonic::Code::PermissionDenied),
                }
            },
            vec![],
        );
        let error = match bounded(NativeSupervisorClient::connect_admitted(
            &server.socket,
            Some([0; 32]),
        ))
        .await
        {
            Ok(_) => panic!("incompatible peer admitted"),
            Err(error) => error,
        };
        match case {
            0 => assert!(matches!(
                error,
                SupervisorClientError::SupervisorProtocolUnavailable
            )),
            1 => assert!(matches!(
                error,
                SupervisorClientError::Configuration(
                    SupervisorConfigError::SupervisorProtocolMismatch { .. }
                )
            )),
            2 => assert!(matches!(
                error,
                SupervisorClientError::Configuration(SupervisorConfigError::InvalidSupervisorInfo)
            )),
            3 => assert!(matches!(
                error,
                SupervisorClientError::Configuration(
                    SupervisorConfigError::SupervisorConfigurationMismatch
                )
            )),
            _ => assert!(matches!(
                error,
                SupervisorClientError::SupervisorInfoUnavailable
            )),
        }
        assert!(!error.to_string().contains("untrusted"));
        assert_eq!(server.calls(), ["info"]);
        server.finish().await;
    }
}

#[tokio::test]
async fn mutation_waits_for_terminal_then_reads_environment() {
    let server = TestServer::start(
        valid_info,
        vec![WatchReply::Updates(vec![
            Ok(operation(v1::OperationPhase::EffectApplied)),
            Ok(operation(v1::OperationPhase::Completed)),
        ])],
    );
    let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
        .await
        .unwrap();
    assert_eq!(bounded(client.stop("dev")).await.unwrap(), environment());
    assert_eq!(
        server.calls(),
        [
            "info",
            "stop",
            "watch:f30e0037-c1b1-46d0-8d8d-cd512049a002",
            "get"
        ]
    );
    drop(client);
    server.finish().await;
}

#[tokio::test]
async fn connect_only_stream_failure_has_no_restart_authority() {
    for reply in [
        WatchReply::Updates(vec![]),
        WatchReply::Failure(tonic::Code::Unavailable),
    ] {
        let server = TestServer::start(valid_info, vec![reply]);
        let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
            .await
            .unwrap();
        let initial = operation(v1::OperationPhase::Intent);
        let error = bounded(client.follow_operation(initial.clone(), &mut |_| {}))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert!(error.message().contains(&initial.operation_id));
        assert!(!error.message().contains("untrusted"));
        assert_eq!(
            server.calls(),
            ["info", "watch:f30e0037-c1b1-46d0-8d8d-cd512049a002"]
        );
        server.identity.revalidate(&server.socket).unwrap();
        drop(client);
        server.finish().await;
    }
}

#[tokio::test]
async fn observe_sees_the_initial_and_each_non_terminal_update() {
    let mut started = operation(v1::OperationPhase::EffectApplied);
    started.stage = v1::OperationStage::StartVm as i32;
    let server = TestServer::start(
        valid_info,
        vec![WatchReply::Updates(vec![
            Ok(started.clone()),
            Ok(operation(v1::OperationPhase::Completed)),
        ])],
    );
    let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
        .await
        .unwrap();
    let initial = operation(v1::OperationPhase::Intent);
    let mut seen = Vec::new();
    let mut observe = |update: &v1::Operation| seen.push(update.clone());
    bounded(client.follow_operation(initial.clone(), &mut observe))
        .await
        .unwrap();
    assert_eq!(seen, [initial, started]);
    drop(client);
    server.finish().await;
}

#[tokio::test]
async fn a_failed_create_says_whether_its_rollback_removed_it() {
    // A removed environment's wait is long enough that only the reads decide
    // it, however slowly a loaded machine answers them (#5785).
    let until_removed = Duration::from_secs(60);
    for (present_gets, wait, expected) in [
        (
            0,
            until_removed,
            " No environment was kept; the image layers it downloaded stay cached, so a retry resumes.",
        ),
        // The rollback delete is still running when the failure arrives;
        // it removes the environment after three more reads (#3329).
        (
            3,
            until_removed,
            " No environment was kept; the image layers it downloaded stay cached, so a retry resumes.",
        ),
        (
            usize::MAX,
            Duration::from_millis(300),
            " The failed environment could not be removed; run `cw --local rm dev`.",
        ),
    ] {
        let mut failed = operation(v1::OperationPhase::Failed);
        failed.error_code = "create_registry_platform".to_owned();
        let server = TestServer::start_with_environment(
            valid_info,
            vec![WatchReply::Updates(vec![Ok(failed)])],
            present_gets,
        );
        let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
            .await
            .unwrap()
            .with_create_rollback_wait(wait);
        let error = bounded(client.create(v1::CreateEnvironmentRequest {
            name: "dev".to_owned(),
            ..Default::default()
        }))
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(
            error
                .message()
                .contains("failed: create_registry_platform (")
        );
        assert!(error.message().ends_with(expected), "{}", error.message());
        let calls = server.calls();
        assert_eq!(
            calls[..3],
            [
                "info",
                "create",
                "watch:f30e0037-c1b1-46d0-8d8d-cd512049a002",
            ]
        );
        let gets = &calls[3..];
        assert!(gets.iter().all(|call| call == "get"), "{calls:?}");
        match present_gets {
            // Removed: one read past the last that found it.
            0 | 3 => assert_eq!(gets.len(), present_gets + 1, "{calls:?}"),
            // Kept: it read until the bounded wait ended.
            _ => assert!(!gets.is_empty(), "{calls:?}"),
        }
        drop(client);
        server.finish().await;
    }
}

#[tokio::test]
async fn terminal_initial_result_does_not_open_a_watch() {
    let server = TestServer::start(valid_info, vec![]);
    let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
        .await
        .unwrap();
    let terminal = operation(v1::OperationPhase::Completed);
    assert_eq!(
        bounded(client.follow_operation(terminal.clone(), &mut |_| {}))
            .await
            .unwrap(),
        terminal
    );
    assert_eq!(server.calls(), ["info"]);
    drop(client);
    server.finish().await;
}

#[tokio::test]
async fn stream_failures_and_invalid_phases_do_not_become_success() {
    for (phase, expected_code) in [
        (
            v1::OperationPhase::Failed as i32,
            tonic::Code::FailedPrecondition,
        ),
        (
            v1::OperationPhase::Interrupted as i32,
            tonic::Code::FailedPrecondition,
        ),
        (99, tonic::Code::Internal),
    ] {
        let mut update = operation(v1::OperationPhase::Intent);
        update.phase = phase;
        update.error_code = "synthetic_failure".to_owned();
        let server = TestServer::start(valid_info, vec![WatchReply::Updates(vec![Ok(update)])]);
        let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
            .await
            .unwrap();
        let initial = operation(v1::OperationPhase::Intent);
        let error = bounded(client.follow_operation(initial.clone(), &mut |_| {}))
            .await
            .unwrap_err();
        assert_eq!(error.code(), expected_code);
        assert!(error.message().contains(&initial.operation_id));
        // The supervisor answered: the outcome is known (#4418).
        assert!(!operation_watch_lost_contact(&error));
        assert_eq!(
            server.calls(),
            ["info", "watch:f30e0037-c1b1-46d0-8d8d-cd512049a002"]
        );
        drop(client);
        server.finish().await;
    }
}

/// #4418: a watch the supervisor refuses is its answer, not lost contact;
/// a broken connection the client may not reconnect is.
#[tokio::test]
async fn only_a_watch_that_loses_the_supervisor_is_lost_contact() {
    for (code, lost) in [
        (tonic::Code::NotFound, false),
        (tonic::Code::PermissionDenied, false),
        (tonic::Code::InvalidArgument, false),
        (tonic::Code::Unavailable, true),
    ] {
        let server = TestServer::start(valid_info, vec![WatchReply::Failure(code)]);
        let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
            .await
            .unwrap();
        let initial = operation(v1::OperationPhase::Intent);
        let error = bounded(client.follow_operation(initial.clone(), &mut |_| {}))
            .await
            .unwrap_err();
        assert_eq!(error.code(), code);
        assert!(error.message().contains(&initial.operation_id));
        assert_eq!(operation_watch_lost_contact(&error), lost, "{code:?}");
        drop(client);
        server.finish().await;
    }
}

/// #5144: a lost wait names its operation, and the next supervisor's
/// journal decides what the caller hears: a finished operation's outcome
/// exactly as a delivered wait's, one still running stays unknown, and one
/// with no record is said so.
#[tokio::test]
async fn a_lost_wait_names_its_operation_and_its_journal_decides_the_outcome() {
    let initial = operation(v1::OperationPhase::Intent);
    let id = initial.operation_id.as_str();
    let server = TestServer::start(
        valid_info,
        vec![WatchReply::Failure(tonic::Code::Unavailable)],
    );
    let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
        .await
        .unwrap();
    let lost = bounded(client.follow_operation(initial.clone(), &mut |_| {}))
        .await
        .unwrap_err();
    assert!(operation_watch_lost_contact(&lost));
    assert_eq!(lost_operation_id(&lost), Some(id));
    drop(client);
    server.finish().await;

    let mut failed = operation(v1::OperationPhase::Failed);
    failed.error_code = "start_network_stack_failed".to_owned();
    let delivered = operation_outcome(failed.clone()).unwrap_err();
    let server = TestServer::start(
        valid_info,
        vec![
            WatchReply::Updates(vec![Ok(failed)]),
            WatchReply::Updates(vec![Ok(operation(v1::OperationPhase::Completed))]),
            WatchReply::Updates(vec![Ok(operation(v1::OperationPhase::EffectApplied))]),
            WatchReply::Failure(tonic::Code::NotFound),
            WatchReply::Failure(tonic::Code::Unavailable),
        ],
    );
    let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
        .await
        .unwrap();
    let Journaled::Finished(outcome) = bounded(client.journaled(id)).await.unwrap() else {
        panic!("a journaled failure is the operation's outcome");
    };
    let failure = outcome.unwrap_err();
    assert_eq!(failure.code(), delivered.code());
    assert_eq!(failure.message(), delivered.message());
    assert_eq!(
        operation_error_code(&failure),
        Some("start_network_stack_failed")
    );
    assert!(!operation_watch_lost_contact(&failure));
    let Journaled::Finished(outcome) = bounded(client.journaled(id)).await.unwrap() else {
        panic!("a journaled completion is the operation's outcome");
    };
    let completed = outcome.unwrap();
    assert_eq!(completed.operation_id, id);
    assert!(matches!(
        bounded(client.journaled(id)).await.unwrap(),
        Journaled::Running
    ));
    assert!(matches!(
        bounded(client.journaled(id)).await.unwrap(),
        Journaled::Unrecorded
    ));
    assert_eq!(
        bounded(client.journaled(id)).await.unwrap_err().code(),
        tonic::Code::Unavailable
    );
    let read = format!("get_operation:{id}");
    let read = read.as_str();
    assert_eq!(server.calls(), ["info", read, read, read, read, read]);
    drop(client);
    server.finish().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_reconnect_readmits_and_replaces_client_without_reissuing_mutation() {
    let server = TestServer::start(
        valid_info,
        vec![
            WatchReply::Updates(vec![]),
            WatchReply::Updates(vec![Ok(operation(v1::OperationPhase::Completed))]),
        ],
    );
    // This in-process protocol fixture uses the generic pinned API and opts
    // into watch reconnect. Production only enables this after fixed-role
    // configuration admission, exercised in linux::supervisor_peer tests.
    let mut client = bounded(NativeSupervisorClient::connect_admitted(
        &server.socket,
        Some(server.config.configuration_digest()),
    ))
    .await
    .unwrap();
    client.reconnect_enabled = true;
    let original_pin = client.peer_pin.clone();
    let started = tokio::time::Instant::now();
    assert_eq!(bounded(client.stop("dev")).await.unwrap(), environment());
    assert!(started.elapsed() >= Duration::from_millis(100));
    assert_eq!(
        server.calls(),
        [
            "info",
            "stop",
            "watch:f30e0037-c1b1-46d0-8d8d-cd512049a002",
            "info",
            "watch:f30e0037-c1b1-46d0-8d8d-cd512049a002",
            "get"
        ]
    );
    assert!(Arc::ptr_eq(&original_pin, &client.peer_pin));
    drop(client);
    server.finish().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn linux_watch_reconnect_is_bounded_to_three_attempts() {
    let server = TestServer::start(
        valid_info,
        vec![WatchReply::Failure(tonic::Code::Unavailable); 4],
    );
    let mut client = bounded(NativeSupervisorClient::connect_admitted(
        &server.socket,
        Some(server.config.configuration_digest()),
    ))
    .await
    .unwrap();
    client.reconnect_enabled = true;
    let started = tokio::time::Instant::now();
    let error =
        bounded(client.follow_operation(operation(v1::OperationPhase::Intent), &mut |_| {}))
            .await
            .unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unavailable);
    assert!(operation_watch_lost_contact(&error));
    assert!(started.elapsed() >= Duration::from_millis(300));
    let calls = server.calls();
    assert_eq!(
        calls.iter().filter(|call| call.as_str() == "info").count(),
        4
    );
    assert_eq!(
        calls
            .iter()
            .filter(|call| call.as_str() == "watch:f30e0037-c1b1-46d0-8d8d-cd512049a002")
            .count(),
        4
    );
    assert_eq!(calls.len(), 8);
    drop(client);
    server.finish().await;
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn watch_reconnect_refuses_replacement_and_preserves_original_operation_without_replay() {
    // The original server holds the client's first watch until the endpoint
    // is replaced, so the client's reconnect can only meet the replacement.
    // Without that order the client's reconnect raced the test's shutdown of
    // the original: under load it reached the original again (#3207).
    let release = Arc::new(tokio::sync::Notify::new());
    let (mut server, accept) = TestServer::start_with_closable_listener(
        valid_info,
        vec![WatchReply::FailureWhenReleased(
            tonic::Code::Unavailable,
            release.clone(),
        )],
    );
    let mut client = bounded(NativeSupervisorClient::connect_admitted(
        &server.socket,
        Some(server.config.configuration_digest()),
    ))
    .await
    .unwrap();
    client.reconnect_enabled = true;
    let original_calls = server.calls.clone();
    let initial = operation(v1::OperationPhase::Intent);
    let expected_id = initial.operation_id.clone();
    let follower = tokio::spawn(async move { client.follow_operation(initial, &mut |_| {}).await });
    bounded(async {
        while original_calls.lock().unwrap().len() < 2 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;

    // Stop the original listener, so its socket inode is free once the path
    // is unlinked (a filesystem such as ext4 hands that number to the next
    // socket, #3207), while the original still serves the held watch. Then
    // replace the endpoint.
    accept.abort();
    assert!(bounded(accept).await.unwrap_err().is_cancelled());
    host_path::PrivateRoot::open(&server.config.socket_dir())
        .unwrap()
        .remove_private_socket(Path::new("supervisor.sock"))
        .unwrap();
    let listener = UnixListener::bind(&server.socket).unwrap();
    let replacement_identity = host_path::set_socket_private(&server.socket).unwrap();
    let replacement_calls = Arc::new(Mutex::new(Vec::new()));
    let peer = ProtocolPeer {
        info: valid_info(&server.config),
        calls: replacement_calls.clone(),
        replies: Arc::new(Mutex::new(VecDeque::new())),
        environment_present_gets: Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX)),
    };
    let (replacement_shutdown, receiver) = oneshot::channel();
    let replacement_task = tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(LocalSupervisorServiceServer::new(peer))
            .serve_with_incoming_shutdown(UnixListenerStream::new(listener), async {
                let _ = receiver.await;
            })
            .await
            .unwrap();
    });

    release.notify_one();
    let error = bounded(follower).await.unwrap().unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unavailable);
    assert!(error.message().contains(&expected_id));
    assert!(operation_watch_lost_contact(&error));
    assert_eq!(
        *original_calls.lock().unwrap(),
        ["info", &format!("watch:{expected_id}")]
    );
    assert!(replacement_calls.lock().unwrap().is_empty());

    // The original finishes once its listener is gone and the held watch
    // has ended, so it may no longer wait for a shutdown.
    let _ = server.shutdown.take().unwrap().send(());
    bounded(&mut server.task).await.unwrap();
    server.task = replacement_task;
    server.shutdown = Some(replacement_shutdown);
    server.identity = replacement_identity;
    server.identity.revalidate(&server.socket).unwrap();
    server.finish().await;
}

#[test]
fn direct_share_change_failures_name_the_moved_source() {
    for code in ["create_direct_share_changed", "start_direct_share_changed"] {
        let hint = operation_error_hint(code);
        assert!(
            hint.contains("direct-mount source directory"),
            "{code}: {hint}"
        );
        assert!(
            hint.contains("put the original directory back"),
            "{code}: {hint}"
        );
    }
    assert_eq!(operation_error_hint("start_failed"), "");
}

/// A replayed create refused for a stored policy with a built-in's name
/// names that policy and the fix in one sentence (#3997).
#[test]
fn a_replayed_create_refused_for_a_stored_name_says_how_to_select_it() {
    for name in ["open", "web", "locked"] {
        let hint = operation_error_hint(&format!("create_stored_policy_named_{name}"));
        assert_eq!(
            hint,
            format!(
                " (a policy you stored is named {name}; select it by its id, local:id: and the id `cw --local policy ls` shows, then create again)"
            ),
        );
    }
}

/// A registry that can't be reached says why a cached image was not used:
/// a tag is always checked with its registry (#4968).
#[test]
fn an_unreachable_registry_says_a_tag_is_always_checked() {
    let hint = operation_error_hint("create_registry_transport");
    assert!(hint.contains("could not be reached"), "{hint}");
    assert!(
        hint.contains("a tag is always checked with its registry"),
        "{hint}"
    );
}

/// A platform boot refused rather than started with its real logins says
/// why in plain words and what to do next (#6280).
#[test]
fn a_refused_platform_boot_says_why_and_what_to_do() {
    for code in [
        "create_platform_placeholders_unsupported",
        "start_platform_placeholders_unsupported",
    ] {
        let hint = operation_error_hint(code);
        assert!(hint.contains("from an earlier cw"), "{code}: {hint}");
        assert!(
            hint.contains("stop your local VMs so cw replaces that service"),
            "{code}: {hint}"
        );
    }
    for code in [
        "create_platform_placeholders_unavailable",
        "start_platform_placeholders_unavailable",
    ] {
        let hint = operation_error_hint(code);
        assert!(hint.contains("wasn't started"), "{code}: {hint}");
        assert!(hint.contains("then try again"), "{code}: {hint}");
    }
}

#[test]
fn interception_refusals_explain_the_mismatch_without_retired_switch_file() {
    for code in [
        "create_intercept_unavailable",
        "start_intercept_unavailable",
        "create_restore_interception_switched_on",
        "start_restore_interception_switched_on",
        "create_restore_interception_switched_off",
        "start_restore_interception_switched_off",
    ] {
        let hint = operation_error_hint(code);
        assert!(hint.contains("agent interception"), "{code}: {hint}");
        assert!(!hint.contains("egress-intercept"), "{code}: {hint}");
    }
    assert!(
        operation_error_hint("start_restore_interception_switched_on")
            .contains("taken with agent interception off")
    );
    assert!(
        operation_error_hint("start_restore_interception_switched_off")
            .contains("taken with agent interception on")
    );
}

#[test]
fn uncleared_disk_refusals_name_the_ways_out() {
    for code in [
        "create_state_disk_not_cleared",
        "start_state_disk_not_cleared",
        "create_checkpoint_disk_uncleared",
        "start_checkpoint_disk_uncleared",
    ] {
        let hint = operation_error_hint(code);
        assert!(
            hint.contains("--start-with-uncleared-disk once"),
            "{code}: {hint}"
        );
        assert!(
            hint.contains("a platform profile refuses"),
            "{code}: {hint}"
        );
    }
    // A failed clear points to the log line that names its step.
    for code in [
        "create_state_disk_not_cleared",
        "start_state_disk_not_cleared",
    ] {
        let hint = operation_error_hint(code);
        assert!(
            hint.contains("logs.noindex/supervisor.log"),
            "{code}: {hint}"
        );
        assert!(hint.contains("recreate it"), "{code}: {hint}");
    }
    assert!(operation_error_hint("start_checkpoint_disk_uncleared").contains("cw checkpoint rm"));
}

#[test]
fn a_failed_operation_status_carries_its_error_code() {
    let mut failed = operation(v1::OperationPhase::Failed);
    failed.error_code = "start_direct_share_changed".to_owned();
    let status = operation_outcome(failed).unwrap_err();
    assert_eq!(
        operation_error_code(&status),
        Some("start_direct_share_changed")
    );
    let unknown = operation_outcome(operation(v1::OperationPhase::Interrupted)).unwrap_err();
    assert_eq!(operation_error_code(&unknown), Some("unknown"));
    assert_eq!(
        operation_error_code(&Status::unavailable("watch failed")),
        None
    );
}

/// #3271: a create failure gains the cleanup outcome without losing the
/// operation's error code, which the CLI acts on.
#[test]
fn a_create_cleanup_outcome_keeps_the_error_code() {
    let mut failed = operation(v1::OperationPhase::Failed);
    failed.error_code = UNSAFE_RUNTIME_ARTIFACT_STORE_ERROR_CODE.to_owned();
    let failure = operation_outcome(failed).unwrap_err();
    let status = with_outcome(&failure, " No environment was kept.");
    assert_eq!(
        operation_error_code(&status),
        Some(UNSAFE_RUNTIME_ARTIFACT_STORE_ERROR_CODE)
    );
    assert!(status.message().ends_with(" No environment was kept."));
    assert_eq!(status.code(), failure.code());
}

/// A supervisor this cw never uses names who holds the root and why, with a
/// recovery instead of a retry that cannot succeed (#3793).
#[test]
fn a_supervisor_for_other_configuration_or_a_deleted_cw_names_its_recovery() {
    let other = SupervisorRefusal::OtherConfiguration {
        pid: 7,
        executable: PathBuf::from("/opt/cw/cw"),
        differences: vec![crate::uds::ArgumentDifference {
            flag: "--platform-config-dir",
            supervisor: Some(PathBuf::from("/tmp/smoke/cw-config")),
            requested: PathBuf::from("/home/user/.config/cw"),
        }],
        this_cw: true,
    };
    assert_eq!(
        other.summary(),
        "they are served by a cw started with other configuration (process 7, /opt/cw/cw): --platform-config-dir is /tmp/smoke/cw-config, this cw uses /home/user/.config/cw"
    );
    // It runs this very cw, so it ends itself once idle.
    assert_eq!(
        other.recovery().unwrap(),
        "It ends by itself once it holds no environments and no cw has connected for 10 minutes. To end it now, stop its VMs with the cw and configuration that started it, then end it with `kill 7`; the next cw command starts this cw's own"
    );
    assert_eq!(
        UdsError::SupervisorPeerAdmission(other).to_string(),
        "your local VMs are served by a cw started with other configuration (process 7, /opt/cw/cw): --platform-config-dir is /tmp/smoke/cw-config, this cw uses /home/user/.config/cw. It ends by itself once it holds no environments and no cw has connected for 10 minutes. To end it now, stop its VMs with the cw and configuration that started it, then end it with `kill 7`; the next cw command starts this cw's own"
    );
    let unnamed = SupervisorRefusal::OtherConfiguration {
        pid: 7,
        executable: PathBuf::from("/opt/cw/cw"),
        differences: Vec::new(),
        this_cw: false,
    };
    assert!(
        unnamed
            .summary()
            .ends_with(": its arguments differ from this cw's")
    );
    // Another cw may predate the idle exit, so none is promised.
    assert_eq!(
        unnamed.recovery().unwrap(),
        "Stop its VMs with the cw and configuration that started it, then end it with `kill 7`; the next cw command starts this cw's own"
    );
    let deleted = SupervisorRefusal::DeletedExecutable {
        pid: 8,
        executable: PathBuf::from("/src/target/debug/cw"),
    };
    assert_eq!(
        deleted.summary(),
        "they are served by process 8, whose executable /src/target/debug/cw was deleted or replaced, so this cw cannot check it"
    );
    assert_eq!(
        deleted.recovery().unwrap(),
        "End it with `kill 8` once nothing runs in its VMs; the next cw command starts this cw's own"
    );
}

/// Every error that carries a supervisor refusal names it, however it is
/// wrapped, so a caller can show its recovery instead of a retry (#3548).
#[test]
fn a_supervisor_refusal_is_found_through_each_wrapping_error() {
    use crate::supervisor::SupervisorError;
    use crate::supervisor_upgrade::TakeoverError;
    let refusal = SupervisorRefusal::Unverified {
        pid: 7,
        executable: PathBuf::from("/src/target/debug/cw"),
    };
    let uds = || UdsError::SupervisorPeerAdmission(refusal.clone());
    let client = SupervisorClientError::Uds(uds());
    let supervisor = SupervisorError::Uds(uds());
    let takeover = TakeoverError::Supervisor(SupervisorError::Uds(uds()));
    for error in [
        &uds() as &(dyn std::error::Error + 'static),
        &client,
        &supervisor,
        &takeover,
    ] {
        assert_eq!(supervisor_refusal(error), Some(&refusal), "{error}");
    }
    assert_eq!(supervisor_refusal(&UdsError::Connect), None);
    assert_eq!(
        supervisor_refusal(&SupervisorClientError::SupervisorInfoUnavailable),
        None
    );
    // A check failure has no recovery beyond a retry; an unverified
    // supervisor names its own.
    assert_eq!(
        SupervisorRefusal::Check("role or configuration arguments do not match").recovery(),
        None
    );
    assert_eq!(
        refusal.recovery().unwrap(),
        "List its VMs with `/src/target/debug/cw --local ls` and stop any with `/src/target/debug/cw --local stop NAME`, then end it with `kill 7`; the next cw command starts this cw's own"
    );
    assert_eq!(
        uds().to_string(),
        format!(
            "your local VMs are served by a cw this one cannot verify (process 7, /src/target/debug/cw), not an installed cw version. {}",
            refusal.recovery().unwrap()
        )
    );
    assert_eq!(
        UdsError::SupervisorPeerAdmission(SupervisorRefusal::Check(
            "role or configuration arguments do not match"
        ))
        .to_string(),
        "native supervisor admission refused: role or configuration arguments do not match"
    );
}

#[tokio::test]
async fn the_refusal_log_says_a_vm_is_not_running_and_an_older_supervisor_has_none() {
    let server = TestServer::start(valid_info, vec![]);
    let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
        .await
        .unwrap();
    assert_eq!(
        bounded(client.egress_refusals("dev")).await.unwrap(),
        EgressRefusalsRead::NotRunning
    );
    assert_eq!(server.calls(), ["info", "egress_refusals"]);
    drop(client);
    server.finish().await;

    let older = TestServer::start(
        |config| {
            let mut info = valid_info(config)?;
            info.protocol_version = SupervisorFeature::EgressRefusals.since() - 1;
            Ok(info)
        },
        vec![],
    );
    let mut client = bounded(NativeSupervisorClient::connect(&older.socket))
        .await
        .unwrap();
    let refused = bounded(client.egress_refusals("dev")).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unimplemented);
    assert_eq!(
        refused.message(),
        "your local VMs run on an older cw's supervisor, which has no refusal log; `cw upgrade --vms` moves them to this cw once they are idle"
    );
    assert_eq!(older.calls(), ["info"]);
    drop(client);
    older.finish().await;
}

#[tokio::test]
async fn labels_reach_only_a_supervisor_that_keeps_them() {
    use codewire_project::labels::{LabelChange, Labels};

    let team = Labels::from([("team".to_owned(), "search".to_owned())]);
    let change = LabelChange {
        set: team.clone(),
        ..Default::default()
    };
    let server = TestServer::start(valid_info, vec![]);
    let mut client = bounded(NativeSupervisorClient::connect(&server.socket))
        .await
        .unwrap();
    assert_eq!(
        bounded(client.update_labels("dev", change.clone()))
            .await
            .unwrap(),
        team
    );
    bounded(client.list_labelled(&team)).await.unwrap();
    assert_eq!(server.calls(), ["info", "update_labels", "list:labelled"]);
    drop(client);
    server.finish().await;

    // An older supervisor would drop them, so nothing carrying labels is
    // sent: each is refused before any request.
    let older = TestServer::start(
        |config| {
            let mut info = valid_info(config)?;
            info.protocol_version = SupervisorFeature::Labels.since() - 1;
            Ok(info)
        },
        vec![],
    );
    let mut client = bounded(NativeSupervisorClient::connect(&older.socket))
        .await
        .unwrap();
    let create = v1::CreateEnvironmentRequest {
        name: "dev".to_owned(),
        labels: team.clone().into_iter().collect(),
        ..Default::default()
    };
    for refused in [
        bounded(client.update_labels("dev", change))
            .await
            .unwrap_err(),
        bounded(client.list_labelled(&team)).await.unwrap_err(),
        bounded(client.create(create)).await.unwrap_err(),
    ] {
        assert_eq!(refused.code(), tonic::Code::Unimplemented);
        assert_eq!(
            refused.message(),
            "your local VMs run on an older cw's supervisor, which has no labels; `cw upgrade --vms` moves them to this cw once they are idle"
        );
    }
    // A list that names no labels still works there.
    bounded(client.list_labelled(&Labels::new())).await.unwrap();
    assert_eq!(older.calls(), ["info", "list"]);
    drop(client);
    older.finish().await;
}
