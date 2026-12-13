//! A local VM boot's record of its bound secrets (#4003;
//! docs/dev/SECRETS-AND-CREDENTIALS.md, "Hosts and the front door"): read
//! from exactly the local sources its projection selects, refused by name
//! when its hosts' union with its credentials' doesn't hold or the boot
//! can't intercept, and otherwise handed to its runner, which binds its
//! hosts and holds it for the boot's life.

use std::time::Duration;

use codewire_access::{FirstBindSecret, PlatformBootRecord};
use codewire_egress_policy::intercept::InterceptSet;
use codewire_local_credentials::AuthorityFeature;

use crate::control::v1;
use crate::runner::{BoundSecretsRefusal, bound_hosts_with_credentials};

use super::{Supervisor, SupervisorError};

/// The supervisor's bound on the authority's metadata read.
const RECORD_CALL_BOUND: Duration = Duration::from_secs(30);
/// The supervisor's bound on a platform boot's record question, past the
/// authority's own 10-second deadline for it, the seed placeholders'.
const PLATFORM_RECORD_CALL_BOUND: Duration = Duration::from_secs(15);

impl Supervisor {
    /// What the boot of `broker`'s selection records. A boot that selects no
    /// local source records an empty list; one whose authority predates the
    /// record records nothing (`None`), and that authority projects as it
    /// always has. A selection the authority can't read fails the boot.
    pub(super) async fn record_bound_secrets(
        &self,
        broker: &super::super::CredentialBrokerEnsureRequest,
    ) -> Result<Option<Vec<FirstBindSecret>>, SupervisorError> {
        let Some(projection) = &broker.projection else {
            return Ok(Some(Vec::new()));
        };
        let mut client = self.access_control_client().await?;
        if !AuthorityFeature::BootBoundSecrets.served_by(client.info().protocol_version) {
            return Ok(None);
        }
        tokio::time::timeout(
            RECORD_CALL_BOUND,
            client.record_boot_bound_secrets(projection),
        )
        .await
        .map_err(|_| SupervisorError::CredentialAuthorityUnavailable)?
        .map(Some)
        .map_err(|status| {
            if codewire_local_credentials::store_refusal_reason(&status)
                == Some(
                    codewire_local_credentials::StoreRefusal::SecretsEnvironmentMissing.reason(),
                )
            {
                SupervisorError::SecretsEnvironmentMissing
            } else {
                SupervisorError::CredentialAuthorityUnavailable
            }
        })
    }

    /// Refuse starting or restarting a local VM whose selected local project
    /// environment was deleted (#6314).
    pub(in crate::supervisor) async fn require_local_secret_project_environment(
        &self,
        environment: &super::super::EnvironmentRecord,
    ) -> Result<(), SupervisorError> {
        let Some(projection) = super::super::sources::local_launch_projection(environment)? else {
            return Ok(());
        };
        let (Some(project_id), Some(environment_id)) = (
            projection.selection.project_id,
            projection.selection.project_environment_id,
        ) else {
            return Ok(());
        };
        let mut client = self.access_control_client().await?;
        if !AuthorityFeature::SecretProjectEnvironments.served_by(client.info().protocol_version) {
            return Err(SupervisorError::CredentialAuthorityUnavailable);
        }
        let environments = tokio::time::timeout(
            RECORD_CALL_BOUND,
            client.list_secret_project_environments(project_id),
        )
        .await
        .map_err(|_| SupervisorError::CredentialAuthorityUnavailable)?
        .map_err(|status| {
            if status.code() == tonic::Code::NotFound {
                SupervisorError::SecretsEnvironmentMissing
            } else {
                SupervisorError::CredentialAuthorityUnavailable
            }
        })?;
        if environments.iter().any(|env| env.id == environment_id) {
            Ok(())
        } else {
            Err(SupervisorError::SecretsEnvironmentMissing)
        }
    }

    /// What a platform boot of `broker`'s selection records of its platform
    /// sources: the platform's sealed record, through the authority. A boot
    /// that isn't on the platform has none, and so does one whose authority
    /// or platform keeps none (older than the record, or with no seal key):
    /// its delegation then counts as recording nothing. A selection the
    /// platform can't read, or a seal key it can't reach, fails the boot.
    pub(super) async fn record_platform_bound_secrets(
        &self,
        broker: &super::super::CredentialBrokerEnsureRequest,
    ) -> Result<Option<PlatformBootRecord>, SupervisorError> {
        let Some(platform) = &broker.platform else {
            return Ok(None);
        };
        let mut client = self.access_control_client().await?;
        if !AuthorityFeature::PlatformBootBoundSecrets.served_by(client.info().protocol_version) {
            return Ok(None);
        }
        tokio::time::timeout(
            PLATFORM_RECORD_CALL_BOUND,
            client.platform_boot_bound_secrets(
                &broker.environment_id,
                broker.environment_generation,
                platform.clone(),
            ),
        )
        .await
        .map_err(|_| SupervisorError::CredentialAuthorityUnavailable)?
        .map_err(|_| SupervisorError::CredentialAuthorityUnavailable)
    }

    /// Canonical hosts of every generic host-bound credential (active or
    /// lifecycle-withheld) selected by `broker`'s local profile (#5043).
    /// Fails closed when the running authority predates bound credential
    /// interception and the selected profile contains `bound/<id>` entries.
    pub(super) async fn record_bound_credential_hosts(
        &self,
        broker: &super::super::CredentialBrokerEnsureRequest,
    ) -> Result<Vec<String>, SupervisorError> {
        let Some(local_profile) = &broker.local_profile else {
            return Ok(Vec::new());
        };
        let mut client = self.access_control_client().await?;
        let mut binding = local_profile.clone();
        if let Ok(current) = tokio::time::timeout(
            RECORD_CALL_BOUND,
            client.get_environment_access_binding(&binding.environment_id),
        )
        .await
        .map_err(|_| SupervisorError::CredentialAuthorityUnavailable)?
            && current.binding.environment_id == binding.environment_id
            && current.binding.profile_id == binding.profile_id
            && current.binding.profile_revision >= binding.profile_revision
        {
            binding = current.binding;
        }
        if AuthorityFeature::BoundCredentialInterception.served_by(client.info().protocol_version) {
            return tokio::time::timeout(
                RECORD_CALL_BOUND,
                client.boot_bound_credential_hosts(
                    &broker.environment_id,
                    broker.environment_generation,
                    &binding,
                ),
            )
            .await
            .map_err(|_| SupervisorError::CredentialAuthorityUnavailable)?
            .map_err(|_| SupervisorError::CredentialAuthorityUnavailable);
        }
        let revision = tokio::time::timeout(
            RECORD_CALL_BOUND,
            client.get_profile_revision(&binding.profile_id, binding.profile_revision),
        )
        .await
        .map_err(|_| SupervisorError::CredentialAuthorityUnavailable)?
        .map_err(|_| SupervisorError::CredentialAuthorityUnavailable)?;
        if !revision.profile.bound_entries.is_empty() {
            return Err(SupervisorError::BoundSecrets(
                BoundSecretsRefusal::BoundCredentialNotInterceptable {
                    host: "bound credentials".to_owned(),
                    reason: "the running local credential service predates host-bound credential interception",
                },
            ));
        }
        Ok(Vec::new())
    }
}

/// Refuse a platform boot that records a local source's bound secret: its
/// front door relays every request to the platform, which holds no grant
/// for it, so it would never be swapped (docs/dev/SECRETS-AND-CREDENTIALS.md,
/// "A mixed boot").
pub(super) fn admit_mixed(
    local: &[FirstBindSecret],
    platform_boot: bool,
) -> Result<(), BoundSecretsRefusal> {
    match local.first() {
        Some(first) if platform_boot => Err(BoundSecretsRefusal::LocalOnPlatform {
            key: first.key.clone(),
        }),
        _ => Ok(()),
    }
}

/// Refuse a boot whose `record` can't be served: one that doesn't
/// intercept, by the first key it would bind, or one whose hosts' union with
/// `credentials`, the names its selected credentials bind, doesn't hold.
#[cfg(test)]
pub(super) fn admit(
    record: &[FirstBindSecret],
    interception: &v1::Interception,
    credentials: &InterceptSet,
) -> Result<(), BoundSecretsRefusal> {
    admit_with_bound_credentials(record, &[], interception, credentials)
}

/// Refuse a boot whose bound secrets (`record`) or generic host-bound
/// credentials (`bound_credential_hosts`, #5043) can't be served: one that
/// doesn't intercept, or whose hosts' union with `credentials` conflicts or
/// exceeds `MAX_BOUND_HOSTS_PER_ENVIRONMENT`.
pub(in crate::supervisor) fn admit_with_bound_credentials(
    record: &[FirstBindSecret],
    bound_credential_hosts: &[String],
    interception: &v1::Interception,
    credentials: &InterceptSet,
) -> Result<(), BoundSecretsRefusal> {
    if let Some(first) = record.first()
        && interception.state != v1::InterceptionState::Intercepted as i32
    {
        return Err(BoundSecretsRefusal::NotInterceptable {
            key: first.key.clone(),
            reason: why_not(interception),
        });
    }
    if let Some(first_host) = bound_credential_hosts.first()
        && interception.state != v1::InterceptionState::Intercepted as i32
    {
        return Err(BoundSecretsRefusal::BoundCredentialNotInterceptable {
            host: first_host.clone(),
            reason: why_not(interception),
        });
    }
    if record.is_empty() && bound_credential_hosts.is_empty() {
        return Ok(());
    }
    bound_hosts_with_credentials(record, bound_credential_hosts, credentials).map(drop)
}

/// The names a boot's selected credentials bind, which its bound secrets'
/// hosts may not repeat: every host the front door routes for `clients`.
pub(in crate::supervisor) fn credential_intercepts(
    intercept: bool,
    clients: codewire_access::ManagedCredentialClients,
) -> InterceptSet {
    codewire_egress_front_door_bridge::RouteTable::for_clients(clients)
        .filter(|_| intercept)
        .and_then(|routes| routes.intercepts().ok())
        .unwrap_or_default()
}

/// Why a boot doesn't intercept, as its refusal says it.
fn why_not(interception: &v1::Interception) -> &'static str {
    use v1::InterceptionReason as Reason;
    if interception.state == v1::InterceptionState::Off as i32 {
        return "interception is switched off";
    }
    match Reason::try_from(interception.reason) {
        Ok(Reason::NoCredentials) => "it has no local credential broker",
        Ok(Reason::PlatformCredentials) => {
            "its credentials come from the platform, whose relay can't serve this front door"
        }
        Ok(Reason::CredentialServiceOutdated) => {
            "the running local credential service predates boot secrets"
        }
        _ => "it does not intercept",
    }
}

#[cfg(test)]
mod tests;
