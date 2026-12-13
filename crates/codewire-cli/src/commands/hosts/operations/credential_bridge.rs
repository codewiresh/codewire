//! Material-free capability-4 credential-bridge admission and boot conversion
//! for host-placed VM operations (#3609, slice 3b).

use codewire_access::ManagedCredentialClients;
use codewire_client::hosts::HostCredentialBridgeBoot;
use codewire_local_vmm::control::v1 as local;
use codewire_project::{ProjectSpec, StoragePlacement, StorageReference};

use super::{Failure, is_anonymous_https_repository};

pub(super) fn is_supported_host_repository(source: &str, has_credential_bridge: bool) -> bool {
    if is_anonymous_https_repository(source) {
        return true;
    }
    has_credential_bridge
        && !source.starts_with('-')
        && codewire_project::parse_repository_ssh_host(source)
            .ok()
            .flatten()
            .is_some()
}

fn require_canonical_platform_reference(
    reference: Result<StorageReference<'_>, codewire_project::ProjectError>,
) -> Result<(), Failure> {
    let reference = reference.map_err(|_| {
        Failure::new(
            "unsupported_project",
            "a host never uses this computer's local credentials or secrets",
        )
    })?;
    if reference.placement != Some(StoragePlacement::Platform)
        || !reference.selector.starts_with("id:")
        || reference.selector.len() <= 3
    {
        return Err(Failure::new(
            "unsupported_project",
            "a host accepts only canonical platform credentials and secrets",
        ));
    }
    Ok(())
}

/// Validates platform-backed credentials and secrets on a capability-4 create.
/// Local profiles and local secret scopes are always refused so a placed VM
/// never reads the host owner's local credential authority or keyring.
pub(super) fn validate_credential_bridge_sources(spec: &ProjectSpec) -> Result<(), Failure> {
    spec.validate()
        .map_err(|_| Failure::invalid("the project is not a valid project"))?;
    spec.ensure_platform_compatible().map_err(|_| {
        Failure::new(
            "unsupported_project",
            "a host never uses this computer's local credentials or secrets",
        )
    })?;
    if let Some(credentials) = &spec.credentials {
        require_canonical_platform_reference(credentials.reference())?;
    }
    if spec.secrets.user == Some(StoragePlacement::Local) {
        return Err(Failure::new(
            "unsupported_project",
            "a host never uses this computer's local credentials or secrets",
        ));
    }
    if !spec.secrets.project.is_empty() {
        require_canonical_platform_reference(spec.secrets.project_reference())?;
    }
    if !spec.secrets.environment.is_empty() {
        if spec.secrets.project.is_empty() {
            return Err(Failure::invalid(
                "the project names a secret environment without a secret project",
            ));
        }
        require_canonical_platform_reference(spec.secrets.environment_reference())?;
    }
    Ok(())
}

/// Strips boot-blocking setup fields when `has_credential_bridge` is set so
/// the local VM boots from an empty workspace to `RUNNING` without touching
/// host Git or deadlocking guest PID 1 before `CredentialBridge` is admitted;
/// orchestration then runs repository checkout, `install_command`, and
/// `startup_script` inside the running guest VM.
pub(super) fn vmm_boot_project(mut spec: ProjectSpec, has_credential_bridge: bool) -> ProjectSpec {
    if has_credential_bridge {
        spec.repositories.clear();
        spec.install_command.clear();
        spec.startup_script.clear();
    }
    spec
}

fn valid_sha256_hex(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

pub(super) fn local_credential_bridge_boot(
    boot: Option<&HostCredentialBridgeBoot>,
) -> Result<local::HostCredentialBridgeBoot, Failure> {
    let Some(boot) = boot else {
        return Ok(local::HostCredentialBridgeBoot {
            managed_credential_clients: ManagedCredentialClients::default().encode().to_owned(),
            intercept: false,
            ..Default::default()
        });
    };
    let clients = if boot.managed_credential_clients.is_empty() {
        ManagedCredentialClients::default()
    } else {
        let decoded = ManagedCredentialClients::decode(&boot.managed_credential_clients)
            .map_err(|_| Failure::invalid("the operation's credential clients are not valid"))?;
        if decoded.encode() != boot.managed_credential_clients {
            return Err(Failure::invalid(
                "the operation's credential clients are not canonical",
            ));
        }
        decoded
    };
    if !boot.projection_selection_sha256.is_empty()
        && !valid_sha256_hex(&boot.projection_selection_sha256)
    {
        return Err(Failure::invalid(
            "the operation's projection selection SHA-256 is not valid",
        ));
    }
    if !boot.intercept
        && (!boot.bound_credential_hosts.is_empty() || !boot.bound_secrets.is_empty())
    {
        return Err(Failure::invalid(
            "bound hosts require credential-bridge interception",
        ));
    }
    let platform_bound_secrets =
        (!boot.bound_secrets.is_empty()).then(|| local::PlatformBootRecord {
            secrets: boot
                .bound_secrets
                .iter()
                .map(|secret| local::PlatformBootSecret {
                    path: secret.path.clone(),
                    key: secret.key.clone(),
                    binding_generation: secret.binding_generation,
                    bound: Some(local::PlatformBootBinding {
                        binding_id: secret.binding_id.clone(),
                        prefix: secret.prefix.clone(),
                        hosts: secret.hosts.clone(),
                    }),
                })
                .collect(),
            seal: String::new(),
        });
    Ok(local::HostCredentialBridgeBoot {
        managed_credential_clients: clients.encode().to_owned(),
        projection_selection_sha256: boot.projection_selection_sha256.clone(),
        intercept: boot.intercept,
        credential_placeholders: Vec::new(),
        bound_credential_hosts: boot.bound_credential_hosts.clone(),
        platform_bound_secrets,
    })
}
