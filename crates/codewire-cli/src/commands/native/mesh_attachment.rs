//! Native local-VM Mesh attachment resolution and interactive join consent.

use super::*;

/// How a non-explicit, non-auto-connect Mesh selection may be confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MeshJoinConsent {
    AssumeYes,
    Interactive,
    NonInteractive,
}

impl MeshJoinConsent {
    pub(super) fn from_process(assume_yes: bool) -> Self {
        if assume_yes {
            Self::AssumeYes
        } else if stdin_is_interactive() {
            Self::Interactive
        } else {
            Self::NonInteractive
        }
    }
}

/// Explicit `--network`, `--network-access` / `--access`, and `--no-network`
/// flags requested for a native local VM.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct RequestedNativeMesh<'a> {
    pub(super) network: Option<&'a str>,
    pub(super) access: Option<&'a str>,
    pub(super) disable: bool,
}

/// The Mesh attachment of a new local VM. VM location and Mesh location are
/// independent: `--network cloud:NAME` joins the hosted Mesh even while a
/// local Mesh service runs, and `local:NAME` the local service. A bare name
/// and `CODEWIRE_MESH_NETWORK` resolve against the selected Mesh; with
/// neither, the saved selection applies, asking first unless it connects
/// automatically.
pub(super) fn resolve_native_mesh_attachment(
    paths: &ResolvePaths,
    env: &impl config::Env,
    name: &str,
    project: &NativeProjectPlan,
    requested_mesh: RequestedNativeMesh<'_>,
    consent: MeshJoinConsent,
) -> anyhow::Result<Option<v1::MeshAttachment>> {
    let requested = requested_mesh
        .network
        .and_then(trimmed_str)
        .map(NetworkReference::parse)
        .transpose()?;
    let requested_access = requested_mesh.access.and_then(trimmed_str);
    if requested_mesh.disable && requested.is_some() {
        anyhow::bail!("--network and --no-network cannot be used together");
    }
    if requested_mesh.disable && requested_access.is_some() {
        anyhow::bail!("--network-access and --no-network cannot be used together");
    }
    if requested_mesh.disable {
        return Ok(None);
    }

    // Credential-free records only: the selection and owner projection.
    let selection = load_network_selection(&paths.mesh_data_dir)?;
    let environment_network = env
        .var(config::CODEWIRE_MESH_NETWORK_ENV)
        .and_then(|network| trimmed_str(&network).map(str::to_owned));
    let (kind, network_id, explicit, from_selection) = match requested {
        Some(NetworkReference {
            mesh: Some(kind),
            network,
        }) => (kind, network, true, false),
        Some(NetworkReference {
            mesh: None,
            network,
        }) => (
            native_default_mesh(paths, selection.as_ref(), &network)?,
            network,
            true,
            false,
        ),
        None => match (environment_network, selection.as_ref()) {
            (Some(network), _) => (
                native_default_mesh(paths, selection.as_ref(), &network)?,
                network,
                false,
                false,
            ),
            (None, Some(selection)) => (selection.mesh, selection.network_id.clone(), false, true),
            (None, None) => {
                if requested_access.is_some() {
                    anyhow::bail!("--network-access / --access requires --network");
                }
                if let Some(legacy) = load_local_mesh_owner_context(&paths.mesh_data_dir)
                    .ok()
                    .flatten()
                    .and_then(|owner| owner.selected_network)
                {
                    eprintln!(
                        "{}",
                        mesh_commands::selection::legacy_selection_notice(&terminal_text(&legacy))
                    );
                }
                return Ok(None);
            }
        },
    };

    let auto_connect = from_selection && selection.as_ref().is_some_and(|s| s.auto_connect);
    let needs_confirmation = !explicit && !auto_connect;
    if needs_confirmation && consent == MeshJoinConsent::NonInteractive {
        if requested_access.is_some() {
            anyhow::bail!("--network-access / --access requires --network");
        }
        return Ok(None);
    }
    let owner = native_mesh_owner(paths, kind, &network_id)?;
    if from_selection
        && let Some(selection) = selection.as_ref()
        && !selection.is_for(&owner.mesh_url, &owner.organization_id)
    {
        anyhow::bail!(
            "the selected network {} is for {} in organization {}, but {} is now {} in organization {}; select it again with `cw {} network use {}`",
            selection.reference(),
            terminal_text(&selection.mesh_url),
            terminal_text(&selection.organization_id),
            kind.label(),
            terminal_text(&owner.mesh_url),
            terminal_text(&owner.organization_id),
            kind.flag(),
            terminal_text(&network_id),
        );
    }
    if needs_confirmation
        && consent == MeshJoinConsent::Interactive
        && !prompt_confirm_default_no(&format!(
            "Join {} network {}:{} at {} (organization {}) for remote access. Continue",
            kind.label(),
            kind.prefix(),
            terminal_text(&network_id),
            terminal_text(&owner.mesh_url),
            terminal_text(&owner.organization_id),
        ))?
    {
        return Ok(None);
    }

    let (auth_source, proto_auth_source) = match owner.kind {
        MeshKind::Local => (
            codewire_local_vmm::mesh_ingress::MeshEnrollmentAuthSource::StandaloneLocal,
            v1::MeshEnrollmentAuthSource::StandaloneLocal,
        ),
        MeshKind::Cloud => (
            codewire_local_vmm::mesh_ingress::MeshEnrollmentAuthSource::HostedCurrent,
            v1::MeshEnrollmentAuthSource::HostedCurrent,
        ),
    };
    let attachment = codewire_local_vmm::mesh_ingress::MeshAttachment::new_with_auth_source(
        auth_source,
        &owner.mesh_url,
        &owner.organization_id,
        &network_id,
        name,
        project.spec.application_ports.iter().map(|port| port.port),
    )
    .and_then(|att| att.with_network_access(requested_access))
    .context("validate native local Mesh attachment")?;
    Ok(Some(v1::MeshAttachment {
        mesh_url: attachment.mesh_url,
        organization_id: attachment.organization_id,
        network_id: attachment.network_id,
        node_name: attachment.node_name,
        guest_ports: attachment.guest_ports.into_iter().map(u32::from).collect(),
        auth_source: proto_auth_source as i32,
        network_access: attachment.network_access.unwrap_or_default(),
    }))
}

/// Resolves an explicit `--network` + mandatory `--access` attachment for a
/// Trusted Local Host (`cw create --local --type host --network … --access …`,
/// #7478). Never auto-joins a saved selection silently.
pub(crate) fn resolve_host_mesh_attachment(
    paths: &ResolvePaths,
    name: &str,
    requested_network: &str,
    requested_access: &str,
) -> anyhow::Result<(String, codewire_local_vmm::mesh_ingress::MeshAttachment)> {
    let reference = NetworkReference::parse(
        trimmed_str(requested_network).context("--network cannot be empty")?,
    )?;
    let access = trimmed_str(requested_access).context(
        "trusted host environments attaching to a Mesh network require an explicit --access (ports, managed, or commands)",
    )?;
    let selection = load_network_selection(&paths.mesh_data_dir)?;
    let (kind, network_id) = match reference {
        NetworkReference {
            mesh: Some(kind),
            network,
        } => (kind, network),
        NetworkReference {
            mesh: None,
            network,
        } => (
            native_default_mesh(paths, selection.as_ref(), &network)?,
            network,
        ),
    };
    let owner = native_mesh_owner(paths, kind, &network_id)?;
    let auth_source = match owner.kind {
        MeshKind::Local => {
            codewire_local_vmm::mesh_ingress::MeshEnrollmentAuthSource::StandaloneLocal
        }
        MeshKind::Cloud => {
            codewire_local_vmm::mesh_ingress::MeshEnrollmentAuthSource::HostedCurrent
        }
    };
    let attachment = codewire_local_vmm::mesh_ingress::MeshAttachment::new_with_auth_source(
        auth_source,
        &owner.mesh_url,
        &owner.organization_id,
        &network_id,
        name,
        std::iter::empty(),
    )
    .and_then(|att| att.with_network_access(Some(access)))
    .context("validate trusted host Mesh attachment")?;
    let canonical_reference = format!("{}:{}", owner.kind.prefix(), attachment.network_id);
    Ok((canonical_reference, attachment))
}
