//! A local VM's generic host-bound (`header` and `basic`) credentials on its
//! broker's lease channel (#5043; docs/dev/SECRETS-AND-CREDENTIALS.md,
//! "Host-bound credentials: generic bearer and basic (#5043)").
//!
//! Grants (active + lifecycle-withheld) are fetched once when the broker
//! connects; only active grants are projected to the guest daemon via
//! `CredentialBridgeOpen.bound_credentials`. Every swap calls
//! `LeaseBoundCredential` to recheck live authority, status, expiry, and host
//! binding; only the admitted `material_generation` crosses the wire and the
//! confined broker reads the real token from its OS protected store.

use std::collections::BTreeSet;
use std::sync::Arc;

use codewire_access::{
    BoundCredentialPlaceholder, CredentialId, EpochBoundCredential, Presentation, ReservedHosts,
    StoredBoundCredentialBinding,
};
use codewire_daemon_proto::codewire::bridge::v1 as bridge_v1;
use zeroize::Zeroizing;

use super::*;
use crate::bound_credential::{
    BoundCredentialLeaseAdmission, BoundCredentialLeaseRefusal, LocalEpochBoundCredentials,
    bound_binding_from_proto, bound_binding_to_proto,
};

/// What a local broker child admitted of its profile's generic host-bound
/// credentials at connect time.
#[derive(Debug)]
pub(super) enum Grants {
    Granted {
        entries: Vec<EpochBoundCredential>,
        projected: BTreeSet<CredentialId>,
    },
    /// Grants exist, and the authority could not load its placeholder key.
    KeyUnavailable,
}

impl Default for Grants {
    fn default() -> Self {
        Self::Granted {
            entries: Vec::new(),
            projected: BTreeSet::new(),
        }
    }
}

impl<S: ProtectedStore + 'static> BrokerLeaseRpc<S> {
    pub(super) async fn bound_credential_grants(
        &self,
    ) -> Result<v1::BoundCredentialGrants, Status> {
        let authority = Arc::clone(&self.authority);
        let environment = self.environment_id.clone();
        let generation = self.environment_generation;
        let local_profile = self.local_profile.clone();
        let grants = tokio::task::spawn_blocking(move || {
            authority.bound_credential_grants_for_channel(
                &environment,
                generation,
                local_profile.as_ref(),
            )
        })
        .await
        .map_err(|_| unavailable())?
        .map_err(|error| match audit_decision_for_error(&error) {
            BrokerLeaseAuditDecision::Unavailable => unavailable(),
            _ => denied(),
        })?;
        Ok(match grants {
            LocalEpochBoundCredentials::Granted { entries, projected } => {
                v1::BoundCredentialGrants {
                    grants: entries
                        .into_iter()
                        .map(|entry| {
                            let is_projected = projected.contains(&entry.credential_id);
                            let stored = StoredBoundCredentialBinding::from(&entry.binding);
                            v1::BoundCredentialGrant {
                                credential_id: entry.credential_id.to_string(),
                                binding: Some(bound_binding_to_proto(stored)),
                                placeholder: entry.placeholder.as_str().to_owned(),
                                projected: is_projected,
                            }
                        })
                        .collect(),
                    key_unavailable: false,
                }
            }
            LocalEpochBoundCredentials::KeyUnavailable => v1::BoundCredentialGrants {
                grants: Vec::new(),
                key_unavailable: true,
            },
        })
    }

    pub(super) async fn lease_bound_credential_admission(
        &self,
        request: v1::BoundCredentialLeaseRequest,
    ) -> Result<v1::BoundCredentialLeaseResponse, Status> {
        let credential_id = CredentialId::parse(request.credential_id)
            .map_err(|_| Status::invalid_argument("invalid bound credential lease request"))?;
        let host = request.host;
        if host.is_empty() {
            return Err(Status::invalid_argument(
                "invalid bound credential lease request",
            ));
        }
        let authority = Arc::clone(&self.authority);
        let environment = self.environment_id.clone();
        let local_profile = self.local_profile.clone();
        let admission = tokio::task::spawn_blocking(move || {
            authority.admit_bound_credential_lease(
                &environment,
                local_profile.as_ref(),
                &credential_id,
                &host,
            )
        })
        .await
        .map_err(|_| unavailable())?
        .map_err(|error| match audit_decision_for_error(&error) {
            BrokerLeaseAuditDecision::Unavailable => unavailable(),
            _ => denied(),
        })?;
        Ok(match admission {
            Ok(BoundCredentialLeaseAdmission {
                material_generation,
                revocation_generation,
                ..
            }) => v1::BoundCredentialLeaseResponse {
                refusal: v1::BoundCredentialLeaseRefusal::Unspecified as i32,
                material_generation,
                revocation_generation,
            },
            Err(refusal) => v1::BoundCredentialLeaseResponse {
                refusal: match refusal {
                    BoundCredentialLeaseRefusal::NotBoundToHost => {
                        v1::BoundCredentialLeaseRefusal::NotBoundToHost
                    }
                    BoundCredentialLeaseRefusal::Revoked => {
                        v1::BoundCredentialLeaseRefusal::Revoked
                    }
                    BoundCredentialLeaseRefusal::Expired => {
                        v1::BoundCredentialLeaseRefusal::Expired
                    }
                    BoundCredentialLeaseRefusal::NotSelected => {
                        v1::BoundCredentialLeaseRefusal::NotSelected
                    }
                } as i32,
                material_generation: 0,
                revocation_generation: 0,
            },
        })
    }
}

fn denied() -> Status {
    Status::permission_denied("bound credential lease was denied")
}

fn unavailable() -> Status {
    Status::unavailable("bound credential lease authority is unavailable")
}

impl<S> LocalCredentialBrokerLeaseClient<S>
where
    S: ProtectedStore + Clone + 'static,
{
    /// Ask once, as the channel connects, what generic host-bound credentials
    /// this channel's profile grants. Tolerates `Unimplemented` from an older
    /// authority that predates protocol 42.
    pub(super) async fn load_bound_credential_grants(
        &mut self,
    ) -> Result<(), BrokerLeaseChannelError> {
        let response = match self
            .inner
            .get_bound_credential_grants(v1::BoundCredentialGrantsRequest {})
            .await
        {
            Ok(response) => response.into_inner(),
            Err(status) if status.code() == tonic::Code::Unimplemented => return Ok(()),
            Err(status) => return Err(map_client_status(status)),
        };
        let grants = if response.key_unavailable {
            if !response.grants.is_empty() {
                return Err(BrokerLeaseChannelError::InvalidResponse);
            }
            Grants::KeyUnavailable
        } else {
            let reserved = ReservedHosts::default();
            let mut entries = Vec::with_capacity(response.grants.len());
            let mut projected = BTreeSet::new();
            for grant in response.grants {
                let credential_id = CredentialId::parse(grant.credential_id.clone())
                    .map_err(|_| BrokerLeaseChannelError::InvalidResponse)?;
                let stored = bound_binding_from_proto(
                    grant
                        .binding
                        .clone()
                        .ok_or(BrokerLeaseChannelError::InvalidResponse)?,
                )
                .map_err(|_| BrokerLeaseChannelError::InvalidResponse)?;
                let binding = stored
                    .parse(&reserved)
                    .map_err(|_| BrokerLeaseChannelError::InvalidResponse)?;
                let placeholder =
                    BoundCredentialPlaceholder::parse(&grant.placeholder, binding.prefix())
                        .map_err(|_| BrokerLeaseChannelError::InvalidResponse)?;
                if grant.projected {
                    projected.insert(credential_id.clone());
                }
                entries.push(EpochBoundCredential {
                    credential_id,
                    environment_id: self.environment_id.clone(),
                    binding,
                    placeholder,
                });
            }
            Grants::Granted { entries, projected }
        };
        self.bound_credentials = Arc::new(grants);
        Ok(())
    }

    /// This channel's generic host-bound credential grants (active and
    /// lifecycle-withheld), or `None` when the authority couldn't load its
    /// placeholder key.
    pub fn bound_credential_grants(&self) -> Option<&[EpochBoundCredential]> {
        match self.bound_credentials.as_ref() {
            Grants::Granted { entries, .. } => Some(entries),
            Grants::KeyUnavailable => None,
        }
    }

    /// Project only this channel's active generic host-bound credentials into
    /// `CredentialBridgeOpen` entries (canonical hosts, presentation, env var
    /// or username, prefix, and `cwp1_` placeholder — never the real token).
    pub fn bridge_bound_credentials(&self) -> Vec<bridge_v1::CredentialBridgeBoundCredential> {
        let Grants::Granted { entries, projected } = self.bound_credentials.as_ref() else {
            return Vec::new();
        };
        entries
            .iter()
            .filter(|entry| projected.contains(&entry.credential_id))
            .map(|entry| {
                let username = match entry.binding.presentation() {
                    Presentation::Basic { username } => Some(username.clone()),
                    _ => None,
                };
                bridge_v1::CredentialBridgeBoundCredential {
                    hosts: entry
                        .binding
                        .hosts()
                        .map(|host| host.as_str().to_owned())
                        .collect(),
                    presentation: entry.binding.presentation_name().to_owned(),
                    env_var: entry.binding.env_var().map(|var| var.as_str().to_owned()),
                    username,
                    prefix: entry.binding.prefix().map(|p| p.as_str().to_owned()),
                    placeholder: entry.placeholder.as_str().to_owned(),
                }
            })
            .collect()
    }

    /// Admit one swap for `credential_id` on `host`, then read the admitted
    /// `material_generation` directly from this broker's protected store.
    pub async fn lease_bound_credential_value(
        &self,
        credential_id: &CredentialId,
        host: &str,
    ) -> Result<Result<Zeroizing<Vec<u8>>, BoundCredentialLeaseRefusal>, BrokerLeaseChannelError>
    {
        let response = self
            .inner
            .clone()
            .lease_bound_credential(v1::BoundCredentialLeaseRequest {
                credential_id: credential_id.to_string(),
                host: host.to_owned(),
            })
            .await
            .map_err(map_client_status)?
            .into_inner();
        let refusal = match v1::BoundCredentialLeaseRefusal::try_from(response.refusal) {
            Ok(v1::BoundCredentialLeaseRefusal::Unspecified) => None,
            Ok(v1::BoundCredentialLeaseRefusal::NotBoundToHost) => {
                Some(BoundCredentialLeaseRefusal::NotBoundToHost)
            }
            Ok(v1::BoundCredentialLeaseRefusal::Revoked) => {
                Some(BoundCredentialLeaseRefusal::Revoked)
            }
            Ok(v1::BoundCredentialLeaseRefusal::Expired) => {
                Some(BoundCredentialLeaseRefusal::Expired)
            }
            Ok(v1::BoundCredentialLeaseRefusal::NotSelected) => {
                Some(BoundCredentialLeaseRefusal::NotSelected)
            }
            Err(_) => return Err(BrokerLeaseChannelError::InvalidResponse),
        };
        if let Some(refusal) = refusal {
            return Ok(Err(refusal));
        }
        if response.material_generation == 0 {
            return Err(BrokerLeaseChannelError::InvalidResponse);
        }
        let entry_id = protected_entry_id(credential_id, response.material_generation)
            .map_err(|_| BrokerLeaseChannelError::InvalidResponse)?;
        let operation_permit = Arc::clone(&self.protected_store_operations)
            .acquire_owned()
            .await
            .map_err(|_| BrokerLeaseChannelError::Unavailable)?;
        let store = self.protected_store.clone();
        let value = tokio::task::spawn_blocking(move || {
            let _operation_permit = operation_permit;
            store.get(&entry_id)
        })
        .await
        .map_err(|_| BrokerLeaseChannelError::Unavailable)?
        .map_err(|_| BrokerLeaseChannelError::Unavailable)?
        .ok_or(BrokerLeaseChannelError::Unavailable)?;
        Ok(Ok(Zeroizing::new(value.expose_secret().to_vec())))
    }
}

#[cfg(test)]
mod tests;
