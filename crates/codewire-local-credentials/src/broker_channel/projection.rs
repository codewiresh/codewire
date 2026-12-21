//! Source selection belongs to the authenticated channel creator, never to a
//! guest request. The binding is immutable for the channel's entire lifetime.

use codewire_access::{FirstBindSecret, SecretSlot};
use codewire_workload_secrets::{
    MAX_SEALED_ENVIRONMENT_PROJECTION_BYTES, MAX_WORKLOAD_SECRETS, ProjectionContext,
};

use super::*;
use crate::LocalLaunchSecretSelection;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalEnvironmentProjectionBinding {
    pub selection: LocalLaunchSecretSelection,
    pub selection_sha256: [u8; 32],
    /// What the boot recorded of its bound secrets (#4003), from its runner:
    /// `None` for a boot that recorded nothing.
    pub bound_secrets: Option<Vec<FirstBindSecret>>,
}

impl LocalEnvironmentProjectionBinding {
    pub(crate) fn validate(&self) -> Result<(), LocalCredentialError> {
        self.selection.validate()?;
        if self.selection_sha256 == [0; 32]
            || self.bound_secrets.as_ref().is_some_and(|record| {
                record.len() > MAX_WORKLOAD_SECRETS
                    || record.iter().any(|secret| {
                        SecretSlot::for_local_path(&secret.path, &secret.key).is_err()
                    })
            })
        {
            return Err(LocalCredentialError::InvalidWorkloadSecret);
        }
        Ok(())
    }

    pub(crate) fn into_proto(self) -> v1::LocalEnvironmentProjectionBinding {
        v1::LocalEnvironmentProjectionBinding {
            project_id: self.selection.project_id.map(|id| id.to_string()),
            project_environment_id: self
                .selection
                .project_environment_id
                .map(|id| id.to_string()),
            user: self.selection.user,
            overridden_keys: self.selection.overridden_keys.into_iter().collect(),
            reserved_keys: self.selection.reserved_keys.into_iter().collect(),
            selection_sha256: self.selection_sha256.to_vec(),
            bound_secrets: self.bound_secrets.map(|record| v1::BootBoundSecrets {
                secrets: record.into_iter().map(record_to_proto).collect(),
            }),
        }
    }

    pub(crate) fn from_proto(value: v1::LocalEnvironmentProjectionBinding) -> Result<Self, Status> {
        let project_id = value
            .project_id
            .map(|id| {
                Uuid::parse_str(&id)
                    .ok()
                    .filter(|parsed| !parsed.is_nil() && parsed.to_string() == id)
                    .ok_or_else(projection_denied)
            })
            .transpose()?;
        let project_environment_id = value
            .project_environment_id
            .map(|id| {
                Uuid::parse_str(&id)
                    .ok()
                    .filter(|parsed| !parsed.is_nil() && parsed.to_string() == id)
                    .ok_or_else(projection_denied)
            })
            .transpose()?;
        // Reject duplicate keys instead of silently normalizing a wire request.
        let overridden_count = value.overridden_keys.len();
        let reserved_count = value.reserved_keys.len();
        let selection = LocalLaunchSecretSelection {
            project_id,
            project_environment_id,
            user: value.user,
            overridden_keys: value.overridden_keys.into_iter().collect(),
            reserved_keys: value.reserved_keys.into_iter().collect(),
        };
        if overridden_count != selection.overridden_keys.len()
            || reserved_count != selection.reserved_keys.len()
        {
            return Err(projection_denied());
        }
        let result = Self {
            selection,
            selection_sha256: value
                .selection_sha256
                .try_into()
                .map_err(|_| projection_denied())?,
            bound_secrets: value
                .bound_secrets
                .map(|record| record.secrets.into_iter().map(record_from_proto).collect()),
        };
        result.validate().map_err(|_| projection_denied())?;
        Ok(result)
    }
}

impl<S: ProtectedStore + 'static> BrokerLeaseRpc<S> {
    pub(super) async fn project_bound_environment(
        &self,
        request: v1::BrokerEnvironmentProjectionRequest,
    ) -> Result<v1::BrokerEnvironmentProjectionResponse, Status> {
        let binding = self.projection.clone().ok_or_else(projection_denied)?;
        if !Uuid::parse_str(&request.request_id)
            .is_ok_and(|id| !id.is_nil() && id.to_string() == request.request_id)
            || request.selection_sha256 != binding.selection_sha256
        {
            return Err(projection_denied());
        }
        let recipient: [u8; 32] = request
            .recipient_public_key
            .try_into()
            .map_err(|_| projection_denied())?;
        codewire_workload_secrets::validate_projection_recipient(recipient)
            .map_err(|_| projection_denied())?;
        let environment_id =
            Uuid::parse_str(self.environment_id.as_str()).map_err(|_| projection_denied())?;
        let context = ProjectionContext {
            environment_id: *environment_id.as_bytes(),
            operation_generation: self.environment_generation,
            selection_sha256: binding.selection_sha256,
            deadline_unix_ms: request.deadline_unix_ms,
        };
        context
            .validate_at(crate::unix_millis().map_err(|_| projection_denied())?)
            .map_err(|_| projection_denied())?;
        let permit =
            projection_permit(&self.projection_operations, context.deadline_unix_ms).await?;
        let operation = self
            .refresh_lifetime
            .acquire()
            .ok_or_else(projection_denied)?;
        let authority = Arc::clone(&self.authority);
        let lifetime = Arc::clone(&self.refresh_lifetime);
        let completed_context = context.clone();
        // The blocking worker owns its lifetime guard even if the async caller
        // disappears. Channel loss revokes delivery; no late worker can release
        // ciphertext after that epoch is closed or extend the original deadline.
        let sealed_projection = tokio::task::spawn_blocking(move || {
            let _operation = operation;
            let _permit = permit;
            if lifetime.closed.load(Ordering::Acquire) {
                return Err(projection_denied());
            }
            let sealed = authority
                .seal_workload_projection(
                    &binding.selection,
                    binding.bound_secrets.as_deref(),
                    &context,
                    recipient,
                )
                .map_err(|_| projection_denied())?;
            if lifetime.closed.load(Ordering::Acquire) {
                return Err(projection_denied());
            }
            Ok(sealed)
        })
        .await
        .map_err(|_| Status::unavailable("environment projection authority is unavailable"))??;
        if self.refresh_lifetime.closed.load(Ordering::Acquire) {
            return Err(projection_denied());
        }
        completed_context
            .validate_at(crate::unix_millis().map_err(|_| projection_denied())?)
            .map_err(|_| projection_denied())?;
        Ok(v1::BrokerEnvironmentProjectionResponse { sealed_projection })
    }

    /// Return the hot-synced epoch projection digest and local profile's
    /// derived credential placeholders for `CredentialBridgeOpen` (#5798).
    pub(super) async fn broker_bridge_projection(
        &self,
    ) -> Result<v1::BrokerBridgeProjectionResponse, Status> {
        let projection_selection_sha256 = self
            .projection
            .as_ref()
            .map(|binding| binding.selection_sha256.to_vec())
            .unwrap_or_default();
        let placeholders = match self.local_profile.clone() {
            Some(selected) if self.authority.has_loaded_placeholder_key() => {
                let slots = codewire_access::PROJECTED_PLACEHOLDER_SLOTS
                    .iter()
                    .map(|slot| CapabilitySlot::parse(*slot))
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| Status::internal("invalid projected placeholder slot"))?;
                let authority = Arc::clone(&self.authority);
                let environment_id = self.environment_id.clone();
                let generation = self.environment_generation;
                let derived = tokio::task::spawn_blocking(move || {
                    authority.environment_slot_placeholders(
                        &environment_id,
                        generation,
                        &selected,
                        &slots,
                    )
                })
                .await
                .map_err(|_| Status::unavailable("credential authority is unavailable"))?
                .map_err(|error| match audit_decision_for_error(&error) {
                    BrokerLeaseAuditDecision::Unavailable => {
                        Status::unavailable("credential authority is unavailable")
                    }
                    _ => projection_denied(),
                })?;
                derived
                    .into_iter()
                    .map(|(slot, placeholder)| v1::EnvironmentCredentialPlaceholder {
                        capability_slot: slot.as_str().to_owned(),
                        placeholder: placeholder.as_str().to_owned(),
                    })
                    .collect()
            }
            _ => Vec::new(),
        };
        Ok(v1::BrokerBridgeProjectionResponse {
            projection_selection_sha256,
            placeholders,
        })
    }
}

impl<S> LocalCredentialBrokerLeaseClient<S> {
    /// Load this channel's hot-synced projection digest and derived local
    /// credential placeholders once at connect time (#5798). Tolerates
    /// `Unimplemented` from older test mocks.
    pub(super) async fn load_bridge_projection(&mut self) -> Result<(), BrokerLeaseChannelError> {
        let response = match self
            .inner
            .get_broker_bridge_projection(v1::BrokerBridgeProjectionRequest {})
            .await
        {
            Ok(response) => response.into_inner(),
            Err(status) if status.code() == tonic::Code::Unimplemented => return Ok(()),
            Err(status) => return Err(map_client_status(status)),
        };
        let selection_sha256 = if response.projection_selection_sha256.is_empty() {
            None
        } else {
            let digest: [u8; 32] = response
                .projection_selection_sha256
                .try_into()
                .map_err(|_| BrokerLeaseChannelError::InvalidResponse)?;
            if digest == [0; 32] {
                return Err(BrokerLeaseChannelError::InvalidResponse);
            }
            Some(digest)
        };
        codewire_access::ProjectedPlaceholders::from_entries(
            response
                .placeholders
                .iter()
                .map(|entry| (entry.capability_slot.as_str(), entry.placeholder.as_str())),
        )
        .map_err(|_| BrokerLeaseChannelError::InvalidResponse)?;
        let mut placeholders = Vec::with_capacity(response.placeholders.len());
        for entry in response.placeholders {
            let placeholder = codewire_access::CredentialPlaceholder::parse(&entry.placeholder)
                .map_err(|_| BrokerLeaseChannelError::InvalidResponse)?;
            placeholders.push((entry.capability_slot, placeholder));
        }
        self.bridge_projection_selection_sha256 = selection_sha256;
        self.bridge_placeholders = Arc::new(placeholders);
        Ok(())
    }

    /// This channel's 32-byte projection selection digest for
    /// `CredentialBridgeOpen.projection_selection_sha256`, or `None` when
    /// this broker serves no launch projections.
    pub fn bridge_projection_selection_sha256(&self) -> Option<[u8; 32]> {
        self.bridge_projection_selection_sha256
    }

    /// This channel's derived local credential placeholders for
    /// `CredentialBridgeOpen.placeholders` (never raw tokens).
    pub fn bridge_placeholders(
        &self,
    ) -> Vec<codewire_daemon_proto::codewire::bridge::v1::CredentialBridgePlaceholder> {
        self.bridge_placeholders
            .iter()
            .map(|(slot, placeholder)| {
                codewire_daemon_proto::codewire::bridge::v1::CredentialBridgePlaceholder {
                    capability_slot: slot.clone(),
                    placeholder: placeholder.as_str().to_owned(),
                }
            })
            .collect()
    }

    /// Request ciphertext for the sources already bound by the trusted owner.
    /// This client has no raw-value method and cannot change that selection.
    pub async fn project_environment(
        &self,
        request_id: Uuid,
        recipient_public_key: [u8; 32],
        selection_sha256: [u8; 32],
        deadline_unix_ms: u64,
    ) -> Result<Vec<u8>, BrokerLeaseChannelError> {
        if request_id.is_nil() {
            return Err(BrokerLeaseChannelError::InvalidRequest);
        }
        let context = ProjectionContext {
            environment_id: *Uuid::parse_str(self.environment_id.as_str())
                .map_err(|_| BrokerLeaseChannelError::InvalidRequest)?
                .as_bytes(),
            operation_generation: self.environment_generation,
            selection_sha256,
            deadline_unix_ms,
        };
        context
            .validate_at(crate::unix_millis().map_err(|_| BrokerLeaseChannelError::Unavailable)?)
            .map_err(|_| BrokerLeaseChannelError::InvalidRequest)?;
        let response = self
            .inner
            .clone()
            .project_environment(v1::BrokerEnvironmentProjectionRequest {
                request_id: request_id.to_string(),
                recipient_public_key: recipient_public_key.to_vec(),
                selection_sha256: selection_sha256.to_vec(),
                deadline_unix_ms,
            })
            .await
            .map_err(map_client_status)?
            .into_inner()
            .sealed_projection;
        if response.is_empty() || response.len() > MAX_SEALED_ENVIRONMENT_PROJECTION_BYTES {
            return Err(BrokerLeaseChannelError::InvalidResponse);
        }
        context
            .validate_at(crate::unix_millis().map_err(|_| BrokerLeaseChannelError::Unavailable)?)
            .map_err(|_| BrokerLeaseChannelError::InvalidResponse)?;
        Ok(response)
    }
}

/// A recorded bound secret on the wire, as `BootBoundSecret`.
pub(crate) fn record_to_proto(secret: FirstBindSecret) -> v1::BootBoundSecret {
    v1::BootBoundSecret {
        path: secret.path,
        key: secret.key,
        binding_id: secret.binding_id,
        binding_generation: secret.binding_generation,
        prefix: secret.prefix,
        hosts: secret.hosts,
    }
}

/// A recorded bound secret read back. Whether it names a set this authority
/// holds is checked where it is used.
pub(crate) fn record_from_proto(secret: v1::BootBoundSecret) -> FirstBindSecret {
    FirstBindSecret {
        path: secret.path,
        key: secret.key,
        binding_id: secret.binding_id,
        binding_generation: secret.binding_generation,
        prefix: secret.prefix,
        hosts: secret.hosts,
    }
}

fn projection_denied() -> Status {
    Status::permission_denied("environment projection was denied")
}

#[cfg(test)]
mod tests;
