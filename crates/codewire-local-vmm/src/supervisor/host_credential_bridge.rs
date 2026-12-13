//! Host-placed VM credential-bridge boot bindings and owner-only generation
//! access (`GetCredentialBridgeAccess`, #3609, slice 3b, protocol 34).

use codewire_access::ManagedCredentialClients;
use codewire_local_credentials::{BootSecretPurpose, BrokerBootSecrets};

use super::boot_egress::{BootEgress, bound_secrets};
use super::*;
use crate::diagnostic_log::{self, LogField};
use crate::network_policy_store::SelectedPolicy;
use crate::runner_service::RunnerClient;
use crate::supervisor_metadata::host_credential_bridge::HostCredentialBridge;

pub(super) const PAYLOAD_KEY: &str = "host_bridge";

/// Validates `request.host_credential_bridge` when set, returning `Ok(true)` so
/// `validate_create` skips local credential-authority metadata validation.
pub(super) fn validate_create(
    request: &v1::CreateEnvironmentRequest,
    project: &codewire_project::ProjectSpec,
) -> Result<bool, SupervisorError> {
    let Some(boot) = request.host_credential_bridge.as_ref() else {
        return Ok(false);
    };
    if !request.access_profile_id.is_empty()
        || request.access_profile_revision != 0
        || !request.access_profile_reference.is_empty()
        || request.platform_source_authority.is_some()
        || !request.local_mounts.is_empty()
        || request.snapshot.is_some()
    {
        return Err(SupervisorError::InvalidRequest);
    }
    let bridge = HostCredentialBridge::from_proto(boot).map_err(SupervisorError::from)?;
    bridge
        .validate_for_project(project)
        .map_err(SupervisorError::from)?;
    Ok(true)
}

/// Validates create-time access-profile metadata, returning `Ok(None)` when
/// `request.host_credential_bridge` owns platform source admission instead of
/// local credential authority (#3609, slice 3b).
pub(super) fn access_selection(
    request: &v1::CreateEnvironmentRequest,
    project: &codewire_project::ProjectSpec,
) -> Result<Option<(AccessProfileId, u64, AccessProfileReference)>, SupervisorError> {
    if validate_create(request, project)? {
        return Ok(None);
    }
    sources::validate_source_metadata(
        project,
        &request.access_profile_id,
        request.access_profile_revision,
        &request.access_profile_reference,
        request.platform_source_authority.as_ref(),
    )
}

pub(super) fn of_create(
    request: &v1::CreateEnvironmentRequest,
) -> Result<Option<HostCredentialBridge>, SupervisorError> {
    request
        .host_credential_bridge
        .as_ref()
        .map(HostCredentialBridge::from_proto)
        .transpose()
        .map_err(SupervisorError::from)
}

pub(super) fn journal_create_payload(
    payload: &mut serde_json::Value,
    request: &v1::CreateEnvironmentRequest,
) -> Result<(), SupervisorError> {
    let Some(bridge) = of_create(request)? else {
        return Ok(());
    };
    payload
        .as_object_mut()
        .expect("create payload is an object")
        .insert(
            PAYLOAD_KEY.to_owned(),
            serde_json::to_value(bridge).map_err(|_| SupervisorError::InvalidRequest)?,
        );
    Ok(())
}

pub(super) fn from_create_payload(
    fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<v1::HostCredentialBridgeBoot>, SupervisorError> {
    let Some(value) = fields.get(PAYLOAD_KEY) else {
        return Ok(None);
    };
    let bridge: HostCredentialBridge =
        serde_json::from_value(value.clone()).map_err(|_| SupervisorError::InvalidState)?;
    bridge
        .validate()
        .map_err(|_| SupervisorError::InvalidState)?;
    Ok(Some(bridge.proto()))
}

pub(super) fn journal_start_payload(
    payload: &mut serde_json::Value,
    environment: &EnvironmentRecord,
    boot: Option<&v1::HostCredentialBridgeBoot>,
) -> Result<(), Status> {
    let Some(boot) = boot else {
        return Ok(());
    };
    if environment.host_credential_bridge.is_none() {
        return Err(Status::invalid_argument(
            "environment was not created for host credential-bridge placement",
        ));
    }
    let project_json = environment
        .project_spec_json
        .as_deref()
        .ok_or_else(|| Status::internal("local supervisor state is invalid"))?;
    let project: codewire_project::ProjectSpec = serde_json::from_slice(project_json)
        .map_err(|_| Status::internal("local supervisor state is invalid"))?;
    let bridge = HostCredentialBridge::from_proto(boot)
        .map_err(SupervisorError::from)
        .map_err(Status::from)?;
    bridge
        .validate_for_project(&project)
        .map_err(SupervisorError::from)
        .map_err(Status::from)?;
    if let Some(fields) = payload.as_object_mut() {
        fields.insert(
            PAYLOAD_KEY.to_owned(),
            serde_json::to_value(bridge)
                .map_err(|_| Status::internal("local supervisor encoding failed"))?,
        );
    }
    Ok(())
}

pub(super) fn from_start_payload(
    fields: &serde_json::Map<String, serde_json::Value>,
) -> Result<Option<HostCredentialBridge>, SupervisorError> {
    let Some(value) = fields.get(PAYLOAD_KEY) else {
        return Ok(None);
    };
    let bridge: HostCredentialBridge =
        serde_json::from_value(value.clone()).map_err(|_| SupervisorError::InvalidState)?;
    bridge
        .validate()
        .map_err(|_| SupervisorError::InvalidState)?;
    Ok(Some(bridge))
}

pub(super) fn apply_start_payload(
    environment: &mut EnvironmentRecord,
    operation: &OperationRecord,
) -> Result<(), SupervisorError> {
    let Some(fields) = operation.payload.as_object() else {
        return Err(SupervisorError::InvalidState);
    };
    let Some(bridge) = from_start_payload(fields)? else {
        return Ok(());
    };
    if environment.host_credential_bridge.is_none() {
        return Err(SupervisorError::InvalidState);
    }
    let project_json = environment
        .project_spec_json
        .as_deref()
        .ok_or(SupervisorError::InvalidState)?;
    let project: codewire_project::ProjectSpec =
        serde_json::from_slice(project_json).map_err(|_| SupervisorError::InvalidState)?;
    bridge
        .validate_for_project(&project)
        .map_err(SupervisorError::from)?;
    environment.host_credential_bridge = Some(bridge);
    Ok(())
}

pub(super) async fn boot_egress(
    supervisor: &Supervisor,
    operation_id: Uuid,
    environment_id: Uuid,
    generation: u64,
    bridge: &HostCredentialBridge,
    clients: ManagedCredentialClients,
) -> Result<BootEgress, SupervisorError> {
    let network_policy = supervisor
        .core()
        .network_policies
        .environment_policy(environment_id)
        .map_err(|error| SupervisorError::NetworkPolicyStore(error.to_string()))?
        .selected;
    let network_policy_document = match &network_policy {
        SelectedPolicy::Open => Vec::new(),
        selected => selected
            .compile()
            .canonical_json()
            .map_err(|error| SupervisorError::NetworkPolicyStore(error.to_string()))?,
    };
    let intercept = bridge.intercept();
    let interception = if intercept {
        diagnostic_log::record(
            supervisor.log.as_deref(),
            "egress_intercept",
            &[("generation", LogField::Count(generation))],
        );
        v1::Interception {
            state: v1::InterceptionState::Intercepted as i32,
            reason: v1::InterceptionReason::Unspecified as i32,
        }
    } else {
        diagnostic_log::record(
            supervisor.log.as_deref(),
            "egress_intercept",
            &[
                ("generation", LogField::Count(generation)),
                ("skipped", LogField::Name("no_credential_broker")),
            ],
        );
        v1::Interception {
            state: v1::InterceptionState::NotIntercepted as i32,
            reason: v1::InterceptionReason::NoCredentials as i32,
        }
    };
    let platform_bound_secrets = bridge.platform_bound_secrets();
    let bound_credential_hosts = bridge.bound_credential_hosts().to_vec();
    bound_secrets::admit_with_bound_credentials(
        &crate::runner::BootRecords::union_of(None, platform_bound_secrets.as_ref()),
        &bound_credential_hosts,
        &interception,
        &bound_secrets::credential_intercepts(intercept, clients),
    )
    .map_err(SupervisorError::BoundSecrets)?;
    let egress = BootEgress {
        network_policy_label: crate::runner_service::policy_label(&network_policy),
        network_policy,
        network_policy_document,
        intercept,
        interception,
        platform: None,
        bound_secrets: None,
        platform_bound_secrets,
        bound_credential_hosts,
    };
    supervisor
        .settle_state_disk_for_boot(operation_id, environment_id, &egress)
        .await?;
    Ok(egress)
}

impl SupervisorRpc {
    /// `GetCredentialBridgeAccess`: reads the live generation's daemon access
    /// and front-door pairing secret directly from the runner's startup seam
    /// without blocking on the environment's lifecycle `quiet_lease`, so both
    /// early-boot (`Starting`) and steady-state (`Running`) host relays work.
    pub(super) async fn credential_bridge_access(
        &self,
        request: v1::GetCredentialBridgeAccessRequest,
    ) -> Result<v1::CredentialBridgeAccess, Status> {
        if request.name.is_empty() || !valid_environment_name(&request.name) {
            return Err(Status::invalid_argument("invalid environment name"));
        }
        let expected_id = Uuid::parse_str(&request.environment_id)
            .ok()
            .filter(|id| !id.is_nil() && id.to_string() == request.environment_id)
            .ok_or_else(|| Status::invalid_argument("invalid environment ID"))?;
        if request.expected_generation == 0 {
            return Err(Status::invalid_argument("invalid environment generation"));
        }
        self.start_drains()?;
        let runner_socket = {
            let core = self.supervisor.core();
            let environment = core
                .state
                .environments
                .get(&request.name)
                .ok_or_else(|| Status::not_found("local environment was not found"))?;
            if environment.id != expected_id {
                return Err(Status::failed_precondition("environment identity mismatch"));
            }
            if environment.generation != request.expected_generation {
                return Err(Status::failed_precondition(
                    "environment generation mismatch",
                ));
            }
            if !matches!(
                environment.state,
                StoredEnvironmentState::Starting | StoredEnvironmentState::Running
            ) {
                return Err(Status::failed_precondition("environment is not running"));
            }
            if environment.runner.is_none() {
                return Err(Status::failed_precondition(
                    "environment runner is unavailable",
                ));
            }
            core.config.runner_socket(environment.id)
        };
        let mut runner = RunnerClient::connect(&runner_socket)
            .await
            .map_err(|_| Status::unavailable("environment runner is unavailable"))?;
        let daemon = runner
            .generation_daemon_access(expected_id, request.expected_generation)
            .await?;
        let front_door_pairing = if daemon.front_door_socket.is_empty() {
            None
        } else {
            let (secrets, _) = runner
                .boot_secrets(expected_id, request.expected_generation)
                .await?;
            let validated = BrokerBootSecrets::new(
                secrets
                    .into_iter()
                    .map(|secret| (BootSecretPurpose::FrontDoorPairing, secret.value)),
            )
            .map_err(|_| Status::failed_precondition("front-door pairing secret is invalid"))?;
            let pairing = validated
                .get(BootSecretPurpose::FrontDoorPairing)
                .ok_or_else(|| {
                    Status::failed_precondition("front-door pairing secret is missing")
                })?;
            Some(v1::BootSecret {
                purpose: v1::BootSecretPurpose::FrontDoorPairing as i32,
                value: pairing.to_vec(),
            })
        };
        Ok(v1::CredentialBridgeAccess {
            daemon: Some(daemon),
            front_door_pairing,
        })
    }
}

#[cfg(test)]
mod tests;
