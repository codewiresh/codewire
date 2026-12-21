//! Unit tests for host credential-bridge boot metadata, SQLite persistence, and
//! `GetCredentialBridgeAccess` (#3609, slice 3b, protocol 34).

use std::pin::Pin;
use std::time::Duration;

use codewire_access::{
    ManagedCredentialClients, PlatformBootBinding, PlatformBootRecord, PlatformBootSecret,
};
use codewire_project::{CredentialBinding, SecretBindings, StoragePlacement};
use sha2::{Digest as _, Sha256};
use tokio_stream::Stream;
use tonic::{Code, Request, Response, Status};

use super::super::create_journal::{create_operation_payload, create_request_from_operation};
use super::super::tests::{
    attach_named_test_runner_process, project_environment, test_supervisor_core,
    test_supervisor_service,
};
use super::*;
use crate::control::v1::environment_runner_service_server::{
    EnvironmentRunnerService, EnvironmentRunnerServiceServer,
};
use crate::control::v1::local_supervisor_service_server::LocalSupervisorService;
use crate::runner::BootRecords;
use crate::uds::bind_owner_only;

const BOUND: Duration = Duration::from_secs(30);
const PROFILE_ID: &str = "11111111-1111-4111-8111-111111111111";
const PROJECT_ID: &str = "22222222-2222-4222-8222-222222222222";
const ENV_SECRET_ID: &str = "33333333-3333-4333-8333-333333333333";
const SELECTION_SHA: &str = "abababababababababababababababababababababababababababababababab";

fn platform_project_spec() -> codewire_project::ProjectSpec {
    codewire_project::ProjectSpec {
        image: "registry.example/codewire/workspace:latest".to_owned(),
        credentials: Some(CredentialBinding {
            profile: format!("platform:id:{PROFILE_ID}"),
        }),
        secrets: SecretBindings {
            user: Some(StoragePlacement::Platform),
            project: format!("platform:id:{PROJECT_ID}"),
            environment: format!("platform:id:{ENV_SECRET_ID}"),
            ..Default::default()
        },
        repositories: vec![codewire_project::RepositorySpec {
            source: "https://github.com/org/private-repo.git".to_owned(),
            destination: "/workspace/private-repo".to_owned(),
            ..Default::default()
        }],
        resources: codewire_project::ResourceSpec {
            cpu_millicores: Some(2_000),
            memory_mib: Some(16 * 1024),
            disk_gib: Some(20),
        },
        ..Default::default()
    }
}

fn sample_host_boot(intercept: bool) -> v1::HostCredentialBridgeBoot {
    if !intercept {
        return v1::HostCredentialBridgeBoot {
            intercept: false,
            managed_credential_clients: ManagedCredentialClients::default().encode().to_owned(),
            projection_selection_sha256: String::new(),
            credential_placeholders: Vec::new(),
            bound_credential_hosts: Vec::new(),
            platform_bound_secrets: None,
        };
    }
    let managed = ManagedCredentialClients::from_profile_slots(["github"])
        .unwrap()
        .encode()
        .to_owned();
    let record = PlatformBootRecord {
        secrets: vec![PlatformBootSecret {
            path: "/org-secrets/0f8a4c1e3b2d4e5f8a9b1c2d3e4f5a6b".to_owned(),
            key: "SERVICE_TOKEN".to_owned(),
            binding_generation: 1,
            bound: Some(PlatformBootBinding {
                binding_id: "44444444-4444-4444-8444-444444444444".to_owned(),
                prefix: None,
                hosts: vec!["hooks.example.com".to_owned()],
            }),
        }],
        seal: "vault:v1:synthetic".to_owned(),
    };
    v1::HostCredentialBridgeBoot {
        intercept: true,
        managed_credential_clients: managed,
        projection_selection_sha256: SELECTION_SHA.to_owned(),
        credential_placeholders: vec![v1::SeedCredentialPlaceholder {
            slot: 3,
            placeholder: format!("cwp1_{}A", "D".repeat(42)),
        }],
        bound_credential_hosts: vec!["api.example.com".to_owned()],
        platform_bound_secrets: BootRecords::platform_to_proto(Some(record)),
    }
}

fn host_create_request(
    project: &codewire_project::ProjectSpec,
    boot: v1::HostCredentialBridgeBoot,
) -> v1::CreateEnvironmentRequest {
    let project_spec_json = project.canonical_json().unwrap();
    let project_spec_sha256 = format!("{:x}", Sha256::digest(&project_spec_json));
    let (source_path, implicit_path_mode) = if project.repositories.is_empty() {
        ("/workspace/empty".to_owned(), "copy".to_owned())
    } else {
        (String::new(), String::new())
    };
    v1::CreateEnvironmentRequest {
        name: "cw-host-test".to_owned(),
        source_path,
        vcpus: 2,
        memory_mib: 16 * 1024,
        disk_bytes: 20 * 1024 * 1024 * 1024,
        docker_disk_bytes: 0,
        request_id: Uuid::new_v4().to_string(),
        project_spec_json,
        project_spec_sha256,
        implicit_path_mode,
        host_credential_bridge: Some(boot),
        ..Default::default()
    }
}

#[test]
fn host_credential_bridge_admits_platform_sources_without_authority_and_persists_across_reopen() {
    let project = platform_project_spec();
    let request = host_create_request(&project, sample_host_boot(true));
    super::super::validate_create(&request).unwrap();
    assert_eq!(
        super::super::create_request_access_binding(&request, Uuid::new_v4()).unwrap(),
        None
    );

    let plan =
        WorkspacePlan::from_inputs(vec![crate::workspace_plan::WorkspaceInput::Repository {
            source: "https://github.com/org/private-repo.git".to_owned(),
            commit: "a".repeat(40),
            branch: "main".to_owned(),
            destination: "/workspace/private-repo".to_owned(),
            bundle_digest: crate::oci::Sha256Digest::parse(&format!("sha256:{}", "b".repeat(64)))
                .unwrap(),
            bundle_size: 128,
        }])
        .unwrap();
    let payload = create_operation_payload(&request, &plan).unwrap();
    let op = OperationRecord {
        operation_id: Uuid::new_v4(),
        request_id: Uuid::parse_str(&request.request_id).unwrap(),
        environment_id: Some(Uuid::new_v4()),
        kind: OperationKind::Create,
        phase: OperationPhase::Intent,
        checkpoint: 0,
        payload,
        result: None,
        error_code: None,
        created_unix_ms: 1,
        updated_unix_ms: 1,
    };
    let (decoded_req, decoded_plan) = create_request_from_operation(&op).unwrap();
    assert_eq!(decoded_req, request);
    assert_eq!(decoded_plan, plan);

    let mut env = project_environment();
    env.workspace_plan = plan;
    env.project_spec_json = Some(request.project_spec_json.clone());
    env.project_spec_sha256 = Some(request.project_spec_sha256.clone());
    // Refuses `StartEnvironment.host_credential_bridge` when the environment was
    // not created as a host credential-bridge environment.
    let mut start_payload = serde_json::json!({"name": "dev", "generation": 2});
    assert!(
        journal_start_payload(&mut start_payload, &env, Some(&sample_host_boot(false))).is_err()
    );

    env.host_credential_bridge = of_create(&request).unwrap();
    env.validate("dev").unwrap();
    assert!(!env.proto(false).requires_credential_authority);

    // Updating the boot binding on `StartEnvironment` journals and applies cleanly.
    let updated_boot = sample_host_boot(false);
    journal_start_payload(&mut start_payload, &env, Some(&updated_boot)).unwrap();
    let start_op = OperationRecord {
        payload: start_payload,
        kind: OperationKind::Start,
        ..op
    };
    let mut updated_env = env.clone();
    apply_start_payload(&mut updated_env, &start_op).unwrap();
    assert!(
        !updated_env
            .host_credential_bridge
            .as_ref()
            .unwrap()
            .intercept()
    );

    // Persists in `supervisor_metadata` across `SupervisorStore::open`, admits
    // journaled `Create`/`Start` payloads through `encode_operation_json`, and
    // sweeps clean when the environment is deleted.
    let (_parent, mut core) = test_supervisor_core(env.clone());
    let private_root = PrivateRoot::open(&core.config.root).unwrap();
    let env_id = env.id;
    let create_op = core
        .store
        .begin_operation(
            op.request_id,
            Some(env_id),
            OperationKind::Create,
            &op.payload,
        )
        .unwrap();
    assert_eq!(
        create_request_from_operation(&create_op).unwrap().0,
        request
    );
    core.store
        .advance_operation(
            create_op.operation_id,
            0,
            OperationPhase::Failed,
            None,
            Some("test_done"),
        )
        .unwrap();
    let persisted_start = core
        .store
        .begin_operation(
            Uuid::new_v4(),
            Some(env_id),
            OperationKind::Start,
            &start_op.payload,
        )
        .unwrap();
    core.store
        .advance_operation(
            persisted_start.operation_id,
            0,
            OperationPhase::Failed,
            None,
            Some("test_done"),
        )
        .unwrap();
    core.save().unwrap();

    let (_, reopened) = SupervisorStore::inspect(&private_root).unwrap();
    let restored = reopened.environments.get("dev").unwrap();
    assert_eq!(restored.host_credential_bridge, env.host_credential_bridge);
    assert!(!restored.proto(false).requires_credential_authority);

    core.state.environments.remove("dev");
    core.state.current = None;
    core.save().unwrap();

    let mut replacement = project_environment();
    replacement.id = env_id;
    replacement.host_credential_bridge = None;
    core.state
        .environments
        .insert("dev".to_owned(), replacement);
    core.state.current = Some("dev".to_owned());
    core.save().unwrap();
    let (_, after_sweep) = SupervisorStore::inspect(&private_root).unwrap();
    assert!(
        after_sweep
            .environments
            .get("dev")
            .unwrap()
            .host_credential_bridge
            .is_none()
    );
}

#[test]
fn host_credential_bridge_rejects_local_placements_reserved_keys_and_unintercepted_secrets() {
    let base_project = platform_project_spec();

    // Local credential profile is refused.
    let mut local_cred = base_project.clone();
    local_cred.credentials = Some(CredentialBinding {
        profile: format!("local:id:{PROFILE_ID}"),
    });
    let req = host_create_request(&local_cred, sample_host_boot(true));
    assert!(matches!(
        super::super::validate_create(&req),
        Err(SupervisorError::InvalidRequest)
    ));

    // Local user secrets or local project secrets are refused.
    let mut local_user_secret = base_project.clone();
    local_user_secret.secrets.user = Some(StoragePlacement::Local);
    assert!(matches!(
        super::super::validate_create(&host_create_request(
            &local_user_secret,
            sample_host_boot(true),
        )),
        Err(SupervisorError::InvalidRequest)
    ));

    let mut local_proj_secret = base_project.clone();
    local_proj_secret.secrets.project = format!("local:id:{PROJECT_ID}");
    assert!(matches!(
        super::super::validate_create(&host_create_request(
            &local_proj_secret,
            sample_host_boot(true),
        )),
        Err(SupervisorError::InvalidRequest)
    ));

    // Mixing local access-profile fields with `host_credential_bridge` is refused.
    let mut mixed = host_create_request(&base_project, sample_host_boot(true));
    mixed.access_profile_id = PROFILE_ID.to_owned();
    assert!(matches!(
        super::super::validate_create(&mixed),
        Err(SupervisorError::InvalidRequest)
    ));

    // `intercept = false` with placeholders or bound secrets is refused.
    let mut unintercepted_with_secrets = sample_host_boot(true);
    unintercepted_with_secrets.intercept = false;
    assert!(matches!(
        super::super::validate_create(&host_create_request(
            &base_project,
            unintercepted_with_secrets,
        )),
        Err(SupervisorError::InvalidRequest)
    ));

    // Reserved env key (`CODEX_HOME`) is refused.
    let mut reserved_env = base_project.clone();
    reserved_env
        .environment
        .insert("CODEX_HOME".to_owned(), "/tmp/shadow".to_owned());
    assert!(matches!(
        super::super::validate_create(&host_create_request(&reserved_env, sample_host_boot(true))),
        Err(SupervisorError::InvalidRequest)
    ));
}

#[derive(Clone)]
struct AccessTestRunner {
    environment_id: Uuid,
    generation: u64,
    hybrid_socket: String,
    front_door_socket: String,
    pairing_secret: Option<Vec<u8>>,
}

#[tonic::async_trait]
impl EnvironmentRunnerService for AccessTestRunner {
    async fn get_runner_protocol_info(
        &self,
        _request: Request<v1::GetRunnerProtocolInfoRequest>,
    ) -> Result<Response<v1::RunnerProtocolInfo>, Status> {
        Ok(Response::new(v1::RunnerProtocolInfo {
            protocol_version: crate::runner_service::NATIVE_RUNNER_PROTOCOL_VERSION,
        }))
    }

    async fn get_generation_daemon_access(
        &self,
        request: Request<v1::GetGenerationDaemonAccessRequest>,
    ) -> Result<Response<v1::DaemonAccess>, Status> {
        let req = request.into_inner();
        if req.environment_id != self.environment_id.to_string()
            || req.generation != self.generation
        {
            return Err(Status::failed_precondition("generation mismatch"));
        }
        Ok(Response::new(v1::DaemonAccess {
            hybrid_socket: self.hybrid_socket.clone(),
            guest_port: 50_051,
            generation_capability: "a".repeat(64),
            front_door_socket: self.front_door_socket.clone(),
        }))
    }

    async fn get_boot_secrets(
        &self,
        request: Request<v1::GetBootSecretsRequest>,
    ) -> Result<Response<v1::GetBootSecretsResponse>, Status> {
        let req = request.into_inner();
        if req.environment_id != self.environment_id.to_string()
            || req.generation != self.generation
        {
            return Err(Status::failed_precondition("generation mismatch"));
        }
        let Some(secret) = &self.pairing_secret else {
            return Err(Status::failed_precondition("not intercepting"));
        };
        Ok(Response::new(v1::GetBootSecretsResponse {
            secrets: vec![v1::BootSecret {
                purpose: v1::BootSecretPurpose::FrontDoorPairing as i32,
                value: secret.clone(),
            }],
            ..Default::default()
        }))
    }

    async fn adopt_runner(
        &self,
        _: Request<v1::AdoptRunnerRequest>,
    ) -> Result<Response<v1::RunnerInfo>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn get_runner_info(
        &self,
        _: Request<v1::GetRunnerInfoRequest>,
    ) -> Result<Response<v1::RunnerInfo>, Status> {
        Err(Status::unimplemented("unused"))
    }
    type WatchRunnerStream =
        Pin<Box<dyn Stream<Item = Result<v1::RunnerEvent, Status>> + Send + 'static>>;
    async fn watch_runner(
        &self,
        _: Request<v1::WatchRunnerRequest>,
    ) -> Result<Response<Self::WatchRunnerStream>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn start_vm(
        &self,
        _: Request<v1::StartVmRequest>,
    ) -> Result<Response<v1::RunnerInfo>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn stop_vm(
        &self,
        _: Request<v1::StopVmRequest>,
    ) -> Result<Response<v1::RunnerInfo>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn grow_state_disk(
        &self,
        _: Request<v1::GrowStateDiskRequest>,
    ) -> Result<Response<v1::GrowStateDiskResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn set_host_ports(
        &self,
        _: Request<v1::SetHostPortsRequest>,
    ) -> Result<Response<v1::SetHostPortsResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn replace_network_policy(
        &self,
        _: Request<v1::ReplaceNetworkPolicyRequest>,
    ) -> Result<Response<v1::ReplaceNetworkPolicyResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn replace_interception(
        &self,
        _: Request<v1::ReplaceInterceptionRequest>,
    ) -> Result<Response<v1::ReplaceInterceptionResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn prepare_retire_runner(
        &self,
        _: Request<v1::PrepareRetireRunnerRequest>,
    ) -> Result<Response<v1::PrepareRetireRunnerResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn shutdown_runner(
        &self,
        _: Request<v1::ShutdownRunnerRequest>,
    ) -> Result<Response<v1::ShutdownRunnerResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn get_daemon_access(
        &self,
        _: Request<v1::GetDaemonAccessRequest>,
    ) -> Result<Response<v1::DaemonAccess>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn checkpoint_vm(
        &self,
        _: Request<v1::CheckpointVmRequest>,
    ) -> Result<Response<v1::CheckpointVmResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn get_egress_refusals(
        &self,
        _: Request<v1::GetEgressRefusalsRequest>,
    ) -> Result<Response<v1::EgressRefusals>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn suspend_vm(
        &self,
        _: Request<v1::SuspendVmRequest>,
    ) -> Result<Response<v1::SuspendVmResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn resume_vm(
        &self,
        _: Request<v1::ResumeVmRequest>,
    ) -> Result<Response<v1::ResumeVmResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
    async fn hibernate_vm(
        &self,
        _: Request<v1::HibernateVmRequest>,
    ) -> Result<Response<v1::HibernateVmResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }
}

#[tokio::test]
async fn get_credential_bridge_access_serves_starting_and_running_without_quiet_lease_deadlock() {
    tokio::time::timeout(BOUND, async {
        let mut env = project_environment();
        env.generation = 4;
        env.state = StoredEnvironmentState::Starting;
        let env_id = env.id;
        let (_parent, mut core) = test_supervisor_core(env);
        let runner_socket = core.config.runner_socket(env_id);
        let hybrid_socket = core.config.root.join("test-hybrid.sock");
        let (_hybrid_incoming, _) = bind_owner_only(&hybrid_socket).unwrap();
        let (incoming, socket_identity) = bind_owner_only(&runner_socket).unwrap();
        let pairing = vec![0x9c; 32];
        let runner_service = AccessTestRunner {
            environment_id: env_id,
            generation: 4,
            hybrid_socket: hybrid_socket.to_str().unwrap().to_owned(),
            front_door_socket: "/tmp/runner-fd.sock".to_owned(),
            pairing_secret: Some(pairing.clone()),
        };
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(EnvironmentRunnerServiceServer::new(runner_service))
                .serve_with_incoming_shutdown(incoming, async move {
                    // Shutdown signal ends the fixture server at test cleanup.
                    let _ = stop_rx.await;
                })
                .await
                .unwrap();
        });
        attach_named_test_runner_process(&mut core, "dev", socket_identity);
        core.environment_mut("dev").unwrap().state = StoredEnvironmentState::Starting;
        core.save().unwrap();

        let service = test_supervisor_service(core);
        // Hold the environment's `quiet_lease` as `StartVm` does while early guest
        // bootstrap waits on `CredentialBridgeOpen`.
        let held_lease = service.supervisor.quiet_lease("dev").await;

        let access = service
            .get_credential_bridge_access(Request::new(v1::GetCredentialBridgeAccessRequest {
                name: "dev".to_owned(),
                environment_id: env_id.to_string(),
                expected_generation: 4,
            }))
            .await
            .unwrap()
            .into_inner();
        let daemon = access.daemon.unwrap();
        assert_eq!(daemon.generation_capability, "a".repeat(64));
        assert_eq!(daemon.front_door_socket, "/tmp/runner-fd.sock");
        let secret = access.front_door_pairing.unwrap();
        assert_eq!(
            secret.purpose,
            v1::BootSecretPurpose::FrontDoorPairing as i32
        );
        assert_eq!(secret.value, pairing);

        drop(held_lease);

        // Also succeeds in `Running` state.
        service
            .supervisor
            .core()
            .environment_mut("dev")
            .unwrap()
            .state = StoredEnvironmentState::Running;
        assert!(
            service
                .get_credential_bridge_access(Request::new(v1::GetCredentialBridgeAccessRequest {
                    name: "dev".to_owned(),
                    environment_id: env_id.to_string(),
                    expected_generation: 4,
                }))
                .await
                .is_ok()
        );

        // Fails closed on generation mismatch, environment ID mismatch, or `Stopped`.
        let wrong_gen = service
            .get_credential_bridge_access(Request::new(v1::GetCredentialBridgeAccessRequest {
                name: "dev".to_owned(),
                environment_id: env_id.to_string(),
                expected_generation: 3,
            }))
            .await
            .unwrap_err();
        assert_eq!(wrong_gen.code(), Code::FailedPrecondition);

        let wrong_id = service
            .get_credential_bridge_access(Request::new(v1::GetCredentialBridgeAccessRequest {
                name: "dev".to_owned(),
                environment_id: Uuid::new_v4().to_string(),
                expected_generation: 4,
            }))
            .await
            .unwrap_err();
        assert_eq!(wrong_id.code(), Code::FailedPrecondition);

        service
            .supervisor
            .core()
            .environment_mut("dev")
            .unwrap()
            .state = StoredEnvironmentState::Stopped;
        let stopped = service
            .get_credential_bridge_access(Request::new(v1::GetCredentialBridgeAccessRequest {
                name: "dev".to_owned(),
                environment_id: env_id.to_string(),
                expected_generation: 4,
            }))
            .await
            .unwrap_err();
        assert_eq!(stopped.code(), Code::FailedPrecondition);

        // Cleanly stop the runner process and server fixture.
        if let Some(mut child) = service.supervisor.core().children.remove(&env_id) {
            // Test child process exit status is irrelevant during teardown.
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = stop_tx.send(());
        server.await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn host_credential_bridge_stop_environment_broker_skips_local_authority() {
    let project = platform_project_spec();
    let request = host_create_request(&project, sample_host_boot(true));
    let mut env = project_environment();
    env.workspace_plan =
        WorkspacePlan::from_inputs(vec![crate::workspace_plan::WorkspaceInput::Repository {
            source: "https://github.com/org/private-repo.git".to_owned(),
            commit: "a".repeat(40),
            branch: "main".to_owned(),
            destination: "/workspace/private-repo".to_owned(),
            bundle_digest: crate::oci::Sha256Digest::parse(&format!("sha256:{}", "b".repeat(64)))
                .unwrap(),
            bundle_size: 128,
        }])
        .unwrap();
    env.project_spec_json = Some(request.project_spec_json.clone());
    env.project_spec_sha256 = Some(request.project_spec_sha256.clone());
    env.host_credential_bridge = of_create(&request).unwrap();
    let (_parent, core) = test_supervisor_core(env.clone());
    let service = test_supervisor_service(core);
    let mut running = env;
    running.generation = 1;
    running.state = StoredEnvironmentState::Running;
    service
        .supervisor
        .stop_environment_broker_if_present(&running)
        .await
        .unwrap();
}
