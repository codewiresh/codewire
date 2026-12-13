//! Material-free capability-4 credential-bridge boot metadata and post-boot
//! setup coordination for host-placed environments (#3609, slice 3b).

use std::collections::BTreeSet;
use std::time::Duration;

use codewire_access::{
    EnvironmentId, ManagedCredentialClient, ManagedCredentialClients, ReservedHosts,
};
use codewire_platform_credentials::PlatformAccessProfileStore;
use codewire_proto::codewire::v1 as proto;
use sqlx::PgPool;
use tokio::time::Instant;

use super::ANSWER_SLICE;
use crate::egress::assignment::interception_bindings;
use crate::env_data::EnvironmentRow;
use crate::lifecycle::{
    BOUND_HOST_CONFLICT_ERROR_CODE, BOUND_HOST_RESERVED_ERROR_CODE, FailedCreate,
    TOO_MANY_BOUND_HOSTS_ERROR_CODE,
};
use crate::worker::activity_authority::ActivityAuthority;
use crate::workspace_binding::bound_secrets::{
    self, BoundSecretsRefusal, bound_hosts, merge_bound_credential_hosts, merge_registry_hosts,
};

pub(crate) const HOST_CREDENTIAL_BRIDGE_CAPABILITY: i32 = 4;
pub const HOST_SETUP_PHASE: &str = "host_setup";

const SETUP_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug)]
pub(super) enum BootRefusal {
    BoundSecrets { end: FailedCreate, reason: String },
    Error(String),
}

fn is_anonymous_https_repository(source: &str) -> bool {
    if source.starts_with('-') {
        return false;
    }
    let Ok(url) = url::Url::parse(source) else {
        return false;
    };
    url.scheme() == "https"
        && url.host_str().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
}

fn is_github_repository(source: &str) -> bool {
    codewire_project::github_repository_path(source).is_some()
        || url::Url::parse(source).is_ok_and(|url| {
            url.scheme() != "ssh"
                && url.host_str().is_some_and(|host| {
                    host.trim_end_matches('.')
                        .eq_ignore_ascii_case("github.com")
                })
        })
}

pub(super) fn needs_credential_bridge(
    env: &EnvironmentRow,
    clients: ManagedCredentialClients,
) -> bool {
    env.project_spec.credentials.is_some()
        || !env.project_spec.secrets.is_empty()
        || env
            .project_spec
            .repositories
            .iter()
            .any(|repo| !is_anonymous_https_repository(&repo.source))
        || (clients.contains(ManagedCredentialClient::GitHub)
            && env
                .project_spec
                .repositories
                .iter()
                .any(|repo| is_github_repository(&repo.source)))
}

pub(super) fn needs_post_boot_create_setup(
    env: &EnvironmentRow,
    has_credential_bridge: bool,
) -> bool {
    has_credential_bridge
        && (!env.project_spec.repositories.is_empty()
            || !env.project_spec.install_command.is_empty()
            || !env.project_spec.startup_script.is_empty())
}

pub(super) fn needs_post_boot_start_setup(
    env: &EnvironmentRow,
    has_credential_bridge: bool,
) -> bool {
    has_credential_bridge && !env.project_spec.startup_script.is_empty()
}

fn failed_create_for(refusal: &BoundSecretsRefusal) -> FailedCreate {
    match refusal.code() {
        BOUND_HOST_RESERVED_ERROR_CODE => FailedCreate::BoundHostReserved,
        BOUND_HOST_CONFLICT_ERROR_CODE => FailedCreate::BoundHostConflict,
        TOO_MANY_BOUND_HOSTS_ERROR_CODE => FailedCreate::TooManyBoundHosts,
        _ => FailedCreate::BoundHostConflict,
    }
}

async fn profile_bound_hosts(
    pool: &PgPool,
    environment_id: &str,
) -> anyhow::Result<(Vec<String>, Vec<String>)> {
    let Ok(env_id) = EnvironmentId::parse(environment_id) else {
        return Ok((Vec::new(), Vec::new()));
    };
    let profiles =
        PlatformAccessProfileStore::new(pool.clone(), codewire_access::builtin_provider_catalog());
    let (registries, credentials) = tokio::try_join!(
        profiles.bound_registry_bindings(&env_id),
        profiles.bound_credential_bindings(&env_id),
    )
    .map_err(|error| anyhow::anyhow!("read host profile bound hosts: {error}"))?;
    let reserved = ReservedHosts::default();
    let mut registry_hosts = BTreeSet::new();
    for (_id, stored) in registries {
        if let Ok(parsed) = stored.parse(&reserved) {
            for host in parsed.all_bound_hosts() {
                registry_hosts.insert(host.as_str().to_owned());
            }
        }
    }
    let mut cred_hosts = BTreeSet::new();
    for (_id, stored) in credentials {
        if let Ok(parsed) = stored.parse(&reserved) {
            for host in parsed.hosts() {
                cred_hosts.insert(host.as_str().to_owned());
            }
        }
    }
    Ok((
        registry_hosts.into_iter().collect(),
        cred_hosts.into_iter().collect(),
    ))
}

/// Derives `Option<proto::HostCredentialBridgeBoot>` for `HostCreate` or
/// `HostStart`. Capability < 4 hosts keep `None` for plain environments and
/// fail closed if credentials, secrets or SSH/authenticated repositories were
/// selected; capability >= 4 hosts always receive the current material-free
/// boot record so later `cw env sources` or `cw env startup-script` updates
/// apply cleanly on `Start`.
pub(super) async fn derive_boot(
    pool: &PgPool,
    env: &EnvironmentRow,
    host_name: &str,
    host_capability_version: i32,
) -> anyhow::Result<Result<Option<proto::HostCredentialBridgeBoot>, BootRefusal>> {
    let clients = match &env.managed_credential_clients {
        Ok(clients) => *clients,
        Err(error) => {
            return Ok(Err(BootRefusal::Error(format!(
                "the environment's credential selection is no longer valid: {error}"
            ))));
        }
    };
    let selection = match &env.projection_selection {
        Ok(selection) => selection,
        Err(error) => {
            return Ok(Err(BootRefusal::Error(format!(
                "the environment's secret selection is no longer valid: {error}"
            ))));
        }
    };
    let requires_bridge = needs_credential_bridge(env, clients);
    if host_capability_version < HOST_CREDENTIAL_BRIDGE_CAPABILITY {
        if requires_bridge {
            return Ok(Err(BootRefusal::Error(format!(
                "host {host_name:?} runs a `cw` too old for credentials, secrets or SSH repositories; upgrade it there"
            ))));
        }
        return Ok(Ok(None));
    }

    let projection_sha256 = selection
        .as_ref()
        .map(|sel| {
            sel.sha256().map(|bytes| {
                bytes
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            })
        })
        .transpose()
        .map_err(|error| anyhow::anyhow!("compute projection selection SHA-256: {error}"))?;
    let selected_bound_secrets =
        bound_secrets::selected(pool, &env.id, projection_sha256.as_deref())
            .await
            .map_err(|_| {
                anyhow::anyhow!("read first-bind secrets for host environment {}", env.id)
            })?;
    let (registry_hosts, bound_cred_hosts) = if env.project_spec.credentials.is_some() {
        profile_bound_hosts(pool, &env.id).await?
    } else {
        (Vec::new(), Vec::new())
    };

    let reserved = ReservedHosts::default();
    let intercepts = interception_bindings(true, clients)
        .map_err(|error| anyhow::anyhow!("derive host credential intercepts: {error}"))?;
    let mut all_bound_hosts = match bound_hosts(&selected_bound_secrets, &intercepts, &reserved) {
        Ok(hosts) => hosts,
        Err(refusal) => {
            return Ok(Err(BootRefusal::BoundSecrets {
                end: failed_create_for(&refusal),
                reason: refusal.to_string(),
            }));
        }
    };
    if let Err(refusal) = merge_registry_hosts(
        &mut all_bound_hosts,
        &registry_hosts,
        &intercepts,
        &reserved,
    ) {
        return Ok(Err(BootRefusal::BoundSecrets {
            end: failed_create_for(&refusal),
            reason: refusal.to_string(),
        }));
    }
    if let Err(refusal) = merge_bound_credential_hosts(
        &mut all_bound_hosts,
        &bound_cred_hosts,
        &intercepts,
        &reserved,
    ) {
        return Ok(Err(BootRefusal::BoundSecrets {
            end: failed_create_for(&refusal),
            reason: refusal.to_string(),
        }));
    }

    let mut extra_front_door_hosts: BTreeSet<String> = BTreeSet::new();
    extra_front_door_hosts.extend(registry_hosts);
    extra_front_door_hosts.extend(bound_cred_hosts);

    let intercept = env.project_spec.credentials.is_some()
        || !codewire_access::front_door_hosts(clients).is_empty()
        || !selected_bound_secrets.is_empty()
        || !extra_front_door_hosts.is_empty();

    let bound_secrets_proto = selected_bound_secrets
        .into_iter()
        .map(|secret| proto::HostBoundSecret {
            path: secret.path,
            key: secret.key,
            binding_id: secret.binding_id,
            binding_generation: secret.binding_generation,
            prefix: secret.prefix,
            hosts: secret.hosts,
            ..Default::default()
        })
        .collect();

    Ok(Ok(Some(proto::HostCredentialBridgeBoot {
        managed_credential_clients: clients.encode().to_owned(),
        projection_selection_sha256: projection_sha256.unwrap_or_default(),
        intercept,
        bound_credential_hosts: extra_front_door_hosts.into_iter().collect(),
        bound_secrets: bound_secrets_proto,
        ..Default::default()
    })))
}

/// Emits a `host_setup` `pending` row once per `host_operation_id`, waking the
/// replica holding the host's `AttachHost` session to run in-guest setup.
pub(super) async fn request_post_boot_setup(
    authority: &ActivityAuthority,
    operation_id: &str,
    operation_generation: i64,
    mode: &'static str,
) -> anyhow::Result<()> {
    let mut tx = authority.pool().begin().await?;
    authority
        .lock_transaction_for_states(&mut tx, &["running"])
        .await?;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM environment_logs WHERE environment_id = $1 \
         AND phase = $2 AND metadata->>'host_operation_id' = $3)",
    )
    .bind(authority.environment_id())
    .bind(HOST_SETUP_PHASE)
    .bind(operation_id)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        crate::worker::env_log::emit_environment_log_in_transaction(
            &mut tx,
            authority.environment_id(),
            HOST_SETUP_PHASE,
            "pending",
            "Setting up workspace on its host",
            Some(serde_json::json!({
                "host_operation_id": operation_id,
                "operation_generation": operation_generation,
                "mode": mode,
            })),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(())
}

pub(super) enum SetupOutcome {
    Completed,
    Failed(String),
    TimedOut,
}

pub(super) async fn latest_pending_create_operation(
    pool: &PgPool,
    environment_id: &str,
    operation_generation: i64,
) -> anyhow::Result<Option<String>> {
    sqlx::query_scalar(
        "SELECT metadata->>'host_operation_id' FROM environment_logs \
         WHERE environment_id = $1 AND phase = $2 AND status = 'pending' \
           AND metadata->>'mode' = 'create' \
           AND (metadata->>'operation_generation')::bigint = $3 \
         ORDER BY created_at DESC, id DESC LIMIT 1",
    )
    .bind(environment_id)
    .bind(HOST_SETUP_PHASE)
    .bind(operation_generation)
    .fetch_optional(pool)
    .await
    .map(|opt| opt.flatten())
    .map_err(Into::into)
}

/// Waits under `authority` for the session-affine `host_setup` runner to write
/// a terminal (`completed` or `failed`) row for `operation_id`.
pub(super) async fn wait_for_post_boot_setup(
    pool: &PgPool,
    authority: &ActivityAuthority,
    operation_id: &str,
    deadline: Instant,
) -> anyhow::Result<SetupOutcome> {
    loop {
        authority.ensure().await?;
        let terminal: Option<(String, String)> = sqlx::query_as(
            "SELECT status, message FROM environment_logs \
             WHERE environment_id = $1 AND phase = $2 \
               AND metadata->>'host_operation_id' = $3 \
               AND status IN ('completed', 'failed') \
             ORDER BY created_at DESC, id DESC LIMIT 1",
        )
        .bind(authority.environment_id())
        .bind(HOST_SETUP_PHASE)
        .bind(operation_id)
        .fetch_optional(pool)
        .await?;
        if let Some((status, message)) = terminal {
            return Ok(if status == "completed" {
                SetupOutcome::Completed
            } else {
                SetupOutcome::Failed(message)
            });
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(SetupOutcome::TimedOut);
        }
        let slice = ANSWER_SLICE.min(left);
        let slice_end = Instant::now() + slice;
        while Instant::now() < slice_end {
            let sleep_for =
                SETUP_POLL_INTERVAL.min(slice_end.saturating_duration_since(Instant::now()));
            if sleep_for.is_zero() {
                break;
            }
            tokio::time::sleep(sleep_for).await;
            let done: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM environment_logs \
                 WHERE environment_id = $1 AND phase = $2 \
                   AND metadata->>'host_operation_id' = $3 \
                   AND status IN ('completed', 'failed'))",
            )
            .bind(authority.environment_id())
            .bind(HOST_SETUP_PHASE)
            .bind(operation_id)
            .fetch_one(pool)
            .await?;
            if done {
                break;
            }
        }
    }
}
