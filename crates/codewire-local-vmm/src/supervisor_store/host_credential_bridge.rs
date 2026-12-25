//! `supervisor_metadata` persistence for per-environment host credential-bridge
//! boot bindings (#3609, slice 3b).

use rusqlite::{Connection, Transaction, params};
use uuid::Uuid;

use super::SupervisorStoreError;
use crate::supervisor_metadata::NESTED_KVM_KEY_PREFIX;
use crate::supervisor_metadata::direct_share::DIRECT_SHARE_DISCRIMINATORS_KEY_PREFIX;
use crate::supervisor_metadata::host_credential_bridge::{
    HOST_CREDENTIAL_BRIDGE_KEY_PREFIX, HostCredentialBridge,
};

pub(super) fn write(
    connection: &Connection,
    environment_id: Uuid,
    bridge: Option<&HostCredentialBridge>,
) -> Result<(), SupervisorStoreError> {
    let key = format!("{HOST_CREDENTIAL_BRIDGE_KEY_PREFIX}{environment_id}");
    match bridge {
        None => {
            connection.execute("DELETE FROM supervisor_metadata WHERE key = ?1", [key])?;
        }
        Some(bridge) => {
            let encoded = bridge
                .encode()
                .map_err(|_| SupervisorStoreError::InvalidState)?;
            connection.execute(
                "INSERT INTO supervisor_metadata(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, encoded],
            )?;
        }
    }
    Ok(())
}

pub(super) fn write_nested_kvm(
    connection: &Connection,
    environment_id: Uuid,
    nested_kvm: bool,
) -> Result<(), SupervisorStoreError> {
    let key = format!("{NESTED_KVM_KEY_PREFIX}{environment_id}");
    if nested_kvm {
        connection.execute(
            "INSERT INTO supervisor_metadata(key, value) VALUES (?1, '1')
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [key],
        )?;
    } else {
        connection.execute("DELETE FROM supervisor_metadata WHERE key = ?1", [key])?;
    }
    Ok(())
}

/// Sweeps per-environment `supervisor_metadata` rows (`direct_share_discriminators:*`,
/// `host_bridge:*`, and `nested_kvm:*`) whose environment is no longer in
/// `desired_environments` or an in-flight journaled `create`.
pub(super) fn sweep_removed_environment_metadata(
    transaction: &Transaction<'_>,
) -> Result<(), SupervisorStoreError> {
    for prefix in [
        DIRECT_SHARE_DISCRIMINATORS_KEY_PREFIX,
        HOST_CREDENTIAL_BRIDGE_KEY_PREFIX,
        NESTED_KVM_KEY_PREFIX,
    ] {
        let key_suffix_start = i64::try_from(prefix.len() + 1)
            .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        transaction.execute(
            "DELETE FROM supervisor_metadata
             WHERE key GLOB ?1
               AND substr(key, ?2) NOT IN (SELECT id FROM desired_environments)
               AND substr(key, ?2) NOT IN (
                 SELECT environment_id FROM operations
                 WHERE kind = 'create'
                   AND phase IN ('intent', 'effect_applied')
                   AND environment_id IS NOT NULL
               )",
            params![format!("{prefix}*"), key_suffix_start],
        )?;
    }
    Ok(())
}
