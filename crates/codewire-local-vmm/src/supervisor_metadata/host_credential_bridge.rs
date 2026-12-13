//! Material-free host credential-bridge boot bindings (#3609, slice 3b).
//!
//! Persisted per host-placed environment in a `supervisor_metadata` row keyed
//! by `host_bridge:<environment_id>` so an older supervisor of the same SQLite
//! schema ignores unknown keys without a schema migration. Holds only
//! non-secret client-slot metadata, projection digest, front-door bound
//! hostnames, sealed platform boot record, and `cwp1_` seed placeholders; never
//! holds user OAuth tokens, provider keys, or local keyring references.

use std::collections::BTreeSet;

use codewire_access::{BoundHost, ManagedCredentialClients, PlatformBootRecord, ReservedHosts};
use codewire_project::{ProjectSpec, StoragePlacement, StorageReference};
use codewire_vmm_guest_probe::Sha256Value;
use serde::{Deserialize, Serialize};

use super::{SupervisorMetadataError, exact_reference};
use crate::control::v1;
use crate::runner::BootRecords;

pub(crate) const HOST_CREDENTIAL_BRIDGE_KEY_PREFIX: &str = "host_bridge:";
pub(crate) const MAXIMUM_HOST_CREDENTIAL_BRIDGE_BYTES: usize = 32 * 1024;
const MAXIMUM_BOUND_CREDENTIAL_HOSTS: usize = 64;
const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredSeedPlaceholder {
    pub(crate) slot: u32,
    pub(crate) placeholder: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostCredentialBridge {
    schema_version: u32,
    #[serde(rename = "managed_clients")]
    managed_credential_clients: String,
    projection_selection_sha256: String,
    intercept: bool,
    #[serde(
        rename = "seed_placeholders",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    credential_placeholders: Vec<StoredSeedPlaceholder>,
    #[serde(rename = "bound_hosts", default, skip_serializing_if = "Vec::is_empty")]
    bound_credential_hosts: Vec<String>,
    #[serde(
        rename = "platform_boot_record",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    platform_bound_secrets: Option<PlatformBootRecord>,
}

impl HostCredentialBridge {
    pub(crate) fn from_proto(
        proto: &v1::HostCredentialBridgeBoot,
    ) -> Result<Self, SupervisorMetadataError> {
        let clients = if proto.managed_credential_clients.is_empty() {
            ManagedCredentialClients::default()
        } else {
            ManagedCredentialClients::decode(&proto.managed_credential_clients)
                .map_err(|_| SupervisorMetadataError::InvalidRequest)?
        };
        let platform_bound_secrets = match proto.platform_bound_secrets.clone() {
            None => None,
            Some(record) => Some(
                BootRecords::platform_from_proto(Some(record))
                    .ok_or(SupervisorMetadataError::InvalidRequest)?,
            ),
        };
        let bridge = Self {
            schema_version: SCHEMA_VERSION,
            managed_credential_clients: clients.encode().to_owned(),
            projection_selection_sha256: proto.projection_selection_sha256.clone(),
            intercept: proto.intercept,
            credential_placeholders: proto
                .credential_placeholders
                .iter()
                .map(|entry| StoredSeedPlaceholder {
                    slot: entry.slot,
                    placeholder: entry.placeholder.clone(),
                })
                .collect(),
            bound_credential_hosts: proto.bound_credential_hosts.clone(),
            platform_bound_secrets,
        };
        bridge.validate()?;
        Ok(bridge)
    }

    pub(crate) fn proto(&self) -> v1::HostCredentialBridgeBoot {
        v1::HostCredentialBridgeBoot {
            managed_credential_clients: self.managed_credential_clients.clone(),
            projection_selection_sha256: self.projection_selection_sha256.clone(),
            intercept: self.intercept,
            credential_placeholders: self.seed_placeholders_proto(),
            bound_credential_hosts: self.bound_credential_hosts.clone(),
            platform_bound_secrets: BootRecords::platform_to_proto(
                self.platform_bound_secrets.clone(),
            ),
        }
    }

    pub(crate) fn intercept(&self) -> bool {
        self.intercept
    }

    pub(crate) fn projection_selection_sha256(&self) -> &str {
        &self.projection_selection_sha256
    }

    pub(crate) fn bound_credential_hosts(&self) -> &[String] {
        &self.bound_credential_hosts
    }

    pub(crate) fn platform_bound_secrets(&self) -> Option<PlatformBootRecord> {
        self.platform_bound_secrets.clone()
    }

    pub(crate) fn seed_placeholders_proto(&self) -> Vec<v1::SeedCredentialPlaceholder> {
        self.credential_placeholders
            .iter()
            .map(|entry| v1::SeedCredentialPlaceholder {
                slot: entry.slot,
                placeholder: entry.placeholder.clone(),
            })
            .collect()
    }

    pub(crate) fn validate(&self) -> Result<ManagedCredentialClients, SupervisorMetadataError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(SupervisorMetadataError::InvalidRequest);
        }
        let clients = ManagedCredentialClients::decode(&self.managed_credential_clients)
            .map_err(|_| SupervisorMetadataError::InvalidRequest)?;
        if clients.encode() != self.managed_credential_clients {
            return Err(SupervisorMetadataError::InvalidRequest);
        }
        if !self.projection_selection_sha256.is_empty()
            && Sha256Value::parse_hex(&self.projection_selection_sha256).is_err()
        {
            return Err(SupervisorMetadataError::InvalidRequest);
        }
        if !self.intercept
            && (!self.credential_placeholders.is_empty()
                || !self.bound_credential_hosts.is_empty()
                || self.platform_bound_secrets.is_some())
        {
            return Err(SupervisorMetadataError::InvalidRequest);
        }
        if self.bound_credential_hosts.len() > MAXIMUM_BOUND_CREDENTIAL_HOSTS {
            return Err(SupervisorMetadataError::InvalidRequest);
        }
        let reserved = ReservedHosts::default();
        let mut seen = BTreeSet::new();
        for host in &self.bound_credential_hosts {
            let parsed = BoundHost::parse(host, &reserved)
                .map_err(|_| SupervisorMetadataError::InvalidRequest)?;
            if parsed.as_str() != host || !seen.insert(host.as_str()) {
                return Err(SupervisorMetadataError::InvalidRequest);
            }
        }
        let union = BootRecords::union_of(None, self.platform_bound_secrets.as_ref());
        crate::runner::boot_interception_with_bound_credentials(
            self.intercept,
            clients,
            self.seed_placeholders_proto(),
            &union,
            &self.bound_credential_hosts,
        )
        .map_err(|_| SupervisorMetadataError::InvalidRequest)?;
        Ok(clients)
    }

    pub(crate) fn validate_for_project(
        &self,
        project: &ProjectSpec,
    ) -> Result<ManagedCredentialClients, SupervisorMetadataError> {
        let clients = self.validate()?;
        if let Some(credentials) = &project.credentials {
            let reference = StorageReference::profile(&credentials.profile)
                .map_err(|_| SupervisorMetadataError::InvalidRequest)?;
            if exact_reference(reference)? != StoragePlacement::Platform {
                return Err(SupervisorMetadataError::InvalidRequest);
            }
        }
        if project.secrets.user == Some(StoragePlacement::Local) {
            return Err(SupervisorMetadataError::InvalidRequest);
        }
        let project_placement = if project.secrets.project.is_empty() {
            None
        } else {
            let placement = exact_reference(
                StorageReference::project(&project.secrets.project)
                    .map_err(|_| SupervisorMetadataError::InvalidRequest)?,
            )?;
            if placement != StoragePlacement::Platform {
                return Err(SupervisorMetadataError::InvalidRequest);
            }
            Some(placement)
        };
        if !project.secrets.environment.is_empty() {
            let env_placement = exact_reference(
                StorageReference::project_environment(&project.secrets.environment)
                    .map_err(|_| SupervisorMetadataError::InvalidRequest)?,
            )?;
            if project_placement != Some(StoragePlacement::Platform)
                || env_placement != StoragePlacement::Platform
            {
                return Err(SupervisorMetadataError::InvalidRequest);
            }
        }
        let reserved = clients.reserved_environment_keys();
        if project.environment.keys().any(|name| {
            name == "CODEX_HOME"
                || codewire_project::RESERVED_RUNTIME_ENVIRONMENT_KEYS.contains(&name.as_str())
                || reserved.contains(name.as_str())
        }) {
            return Err(SupervisorMetadataError::InvalidRequest);
        }
        Ok(clients)
    }

    pub(crate) fn encode(&self) -> Result<String, SupervisorMetadataError> {
        self.validate()?;
        let encoded =
            serde_json::to_string(self).map_err(|_| SupervisorMetadataError::InvalidState)?;
        if encoded.len() > MAXIMUM_HOST_CREDENTIAL_BRIDGE_BYTES {
            return Err(SupervisorMetadataError::InvalidRequest);
        }
        Ok(encoded)
    }

    pub(crate) fn decode(encoded: &str) -> Result<Self, SupervisorMetadataError> {
        if encoded.is_empty() || encoded.len() > MAXIMUM_HOST_CREDENTIAL_BRIDGE_BYTES {
            return Err(SupervisorMetadataError::InvalidState);
        }
        let bridge: Self =
            serde_json::from_str(encoded).map_err(|_| SupervisorMetadataError::InvalidState)?;
        bridge
            .validate()
            .map_err(|_| SupervisorMetadataError::InvalidState)?;
        Ok(bridge)
    }
}
