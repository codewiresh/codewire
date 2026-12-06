//! `cw credentials add registry`: add a container registry credential
//! (Docker Hub, GitHub Container Registry, or a custom private registry).

use anyhow::Context as _;
use codewire_access::{
    BoundHost, CredentialAuthKind, Presentation, RegistryBinding, RegistryTokenEndpoint,
    ReservedHosts, StoredRegistryBinding, registry_preset,
};
use codewire_client::{self as rpc, CodewireClient};

use super::{admit_cloud_name, cloud_written, print, remember_platform};
use crate::commands::credential_input::types::RegistryAddArgs;
use crate::commands::credential_input::{CredentialExecution, prompt_credential_material};
use crate::commands::guided::{self, Choice};
use crate::commands::{CredentialAddArgs, OutputFormat, trimmed_required};

/// Validated non-secret registry fields ready to submit with a hidden password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedRegistryInput {
    pub(crate) name: String,
    pub(crate) preset: Option<String>,
    pub(crate) registry_hosts: Vec<String>,
    pub(crate) username: String,
    pub(crate) token_endpoint: Option<String>,
}

/// Prompt interactively for any registry metadata omitted on the command line.
pub(crate) fn complete_guided_registry(args: &mut CredentialAddArgs) -> anyhow::Result<()> {
    let reserved = ReservedHosts::default();
    if args.registry.preset.is_none() && args.registry.hosts.is_empty() {
        let choice = guided::choose(
            "Which container registry?",
            &[
                Choice::new("Docker Hub", "docker.io (registry-1.docker.io)"),
                Choice::new("GitHub Container Registry (GHCR)", "ghcr.io"),
                Choice::new(
                    "Custom private registry",
                    "enter a registry hostname (for example registry.example.com)",
                ),
            ],
        )?;
        match choice {
            0 => args.registry.preset = Some("docker-hub".to_owned()),
            1 => args.registry.preset = Some("ghcr".to_owned()),
            _ => {
                let host = guided::text(
                    "Registry hostname (for example registry.example.com)",
                    None,
                    |value| {
                        let trimmed = value.trim();
                        if trimmed.is_empty() {
                            return Err("Enter a registry hostname".into());
                        }
                        BoundHost::parse(trimmed, &reserved)
                            .map(|_| ())
                            .map_err(|err| err.to_string())
                    },
                )?;
                args.registry.hosts.push(host);
            }
        }
    }

    if args.registry.username.is_none() {
        let username = guided::text("Registry username", None, |value| {
            let trimmed = value.trim();
            if trimmed.is_empty() {
                Err("Enter a registry username".into())
            } else {
                Presentation::basic(Some(trimmed))
                    .map(|_| ())
                    .map_err(|err| err.to_string())
            }
        })?;
        args.registry.username = Some(username);
    }

    if args.registry.preset.is_none()
        && args.registry.token_endpoint.is_none()
        && guided::available(args.output)
    {
        let token = guided::text(
            "Token endpoint URL (optional, e.g. https://auth.example.com/token; press Enter for Basic auth only)",
            Some(""),
            |value| {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Ok(());
                }
                RegistryTokenEndpoint::parse(trimmed, &reserved)
                    .map(|_| ())
                    .map_err(|err| err.to_string())
            },
        )?;
        if !token.trim().is_empty() {
            args.registry.token_endpoint = Some(token.trim().to_owned());
        }
    }

    if args.name.is_none() {
        let suggested = suggested_registry_name(&args.registry);
        let name = guided::text(
            "Credential name (up to 256 bytes)",
            suggested.as_deref(),
            |value| {
                guided::required(value)?;
                if value.len() > 256 || value.chars().any(char::is_control) {
                    Err("A credential name is up to 256 bytes, with no control characters".into())
                } else {
                    Ok(())
                }
            },
        )?;
        args.name = Some(name);
    }
    Ok(())
}

fn suggested_registry_name(registry: &RegistryAddArgs) -> Option<String> {
    if let Some(preset) = registry.preset.as_deref() {
        let trimmed = preset.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_ascii_lowercase());
        }
    }
    registry
        .hosts
        .first()
        .map(|h| h.trim())
        .filter(|h| !h.is_empty())
        .map(ToOwned::to_owned)
}

/// Validate all non-secret registry arguments locally before prompting for the
/// password or token.
pub(crate) fn resolve_registry_input(
    args: &CredentialAddArgs,
) -> anyhow::Result<ResolvedRegistryInput> {
    anyhow::ensure!(
        args.key_file.is_none(),
        "--key-file doesn't apply to Container registry"
    );
    anyhow::ensure!(
        args.account_hint.is_none(),
        "--account-hint doesn't apply to Container registry"
    );
    anyhow::ensure!(!args.yes, "--yes doesn't apply to Container registry");
    anyhow::ensure!(
        args.output == OutputFormat::Text,
        "--output doesn't apply to Container registry"
    );

    let name = trimmed_required(
        args.name
            .as_deref()
            .context("credential name is required; pass --name NAME")?,
        "credential name",
    )?
    .to_owned();

    let username = trimmed_required(
        args.registry
            .username
            .as_deref()
            .context("registry username is required; pass --username USERNAME")?,
        "registry username",
    )?
    .to_owned();
    let reserved = ReservedHosts::default();

    let preset_raw = args
        .registry
        .preset
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let token_endpoint = args
        .registry
        .token_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    if let Some(preset_key) = preset_raw {
        anyhow::ensure!(
            args.registry.hosts.is_empty(),
            "use either --preset or --host, not both"
        );
        anyhow::ensure!(
            token_endpoint.is_none(),
            "--token-endpoint is only for a custom registry (omit --preset)"
        );
        let canonical_key = match preset_key.as_str() {
            "docker-hub" | "dockerhub" | "docker.io" => "docker-hub",
            "ghcr" | "ghcr.io" => "ghcr",
            other => other,
        };
        let preset = registry_preset(canonical_key).with_context(|| {
            format!(
                "unknown registry preset {preset_key:?}; use docker-hub or ghcr, or pass --host HOST"
            )
        })?;
        preset
            .binding(username.clone())
            .parse(&reserved)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        return Ok(ResolvedRegistryInput {
            name,
            preset: Some(preset.name.to_owned()),
            registry_hosts: Vec::new(),
            username,
            token_endpoint: None,
        });
    }

    anyhow::ensure!(
        !args.registry.hosts.is_empty(),
        "pass --preset (docker-hub or ghcr) or --host HOST"
    );
    let mut normalized_hosts = Vec::with_capacity(args.registry.hosts.len());
    for raw in &args.registry.hosts {
        let host = BoundHost::parse(raw.trim(), &reserved)
            .map_err(|err| anyhow::anyhow!("invalid registry host {raw:?}: {err}"))?;
        normalized_hosts.push(host.as_str().to_owned());
    }
    let normalized_token = match token_endpoint {
        Some(raw) => Some(
            RegistryTokenEndpoint::parse(&raw, &reserved)
                .map_err(|err| anyhow::anyhow!("invalid token endpoint {raw:?}: {err}"))?
                .as_url(),
        ),
        None => None,
    };
    let stored = StoredRegistryBinding {
        registry_hosts: normalized_hosts.clone(),
        username: username.clone(),
        token_endpoint: normalized_token.clone(),
        preset: None,
    };
    stored
        .parse(&reserved)
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    Ok(ResolvedRegistryInput {
        name,
        preset: None,
        registry_hosts: normalized_hosts,
        username,
        token_endpoint: normalized_token,
    })
}

/// Add a container registry credential in the user's Codewire account.
pub(super) async fn add_registry(
    client: &CodewireClient,
    args: &CredentialAddArgs,
    execution: &mut CredentialExecution,
) -> anyhow::Result<()> {
    let input = resolve_registry_input(args)?;
    // Admit the name before asking for the hidden password or token.
    admit_cloud_name(client, "registry", &input.name, None).await?;
    let material = prompt_credential_material("registry", CredentialAuthKind::AccessToken)?;
    RegistryBinding::validate_value(material.expose_secret())
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let added = client
        .add_registry_credential(rpc::AddRegistryCredentialRequest {
            name: input.name.clone(),
            preset: input.preset,
            registry_hosts: input.registry_hosts,
            username: input.username,
            token_endpoint: input.token_endpoint,
            password: material.expose_secret().to_vec(),
            expires_at_unix: args.expires_at,
            ..Default::default()
        })
        .await;
    let response = cloud_written(
        client,
        added,
        "registry",
        &input.name,
        None,
        "add the cloud container registry credential; inspect by name before retrying an uncertain acknowledgement",
    )
    .await?;
    print(
        &[response
            .credential
            .into_option()
            .inspect(|record| remember_platform(record, execution))
            .context("Codewire omitted the credential's details")?],
        OutputFormat::Text,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> CredentialAddArgs {
        CredentialAddArgs {
            provider: Some("registry".into()),
            name: Some("docker-work".into()),
            account_hint: None,
            expires_at: None,
            key_file: None,
            registry: RegistryAddArgs::default(),
            yes: false,
            output: OutputFormat::Text,
            guided: false,
        }
    }

    #[test]
    fn resolve_registry_input_accepts_presets_and_custom_hosts() {
        let mut docker = base_args();
        docker.registry.preset = Some("docker-hub".into());
        docker.registry.username = Some("octocat".into());
        let resolved = resolve_registry_input(&docker).unwrap();
        assert_eq!(resolved.preset.as_deref(), Some("docker-hub"));
        assert_eq!(resolved.username, "octocat");
        assert!(resolved.registry_hosts.is_empty());

        let mut ghcr = base_args();
        ghcr.registry.preset = Some("GHCR".into());
        ghcr.registry.username = Some("octocat".into());
        let resolved = resolve_registry_input(&ghcr).unwrap();
        assert_eq!(resolved.preset.as_deref(), Some("ghcr"));

        let mut custom = base_args();
        custom.registry.hosts = vec!["Registry.Example.COM".into()];
        custom.registry.username = Some("ci-bot".into());
        custom.registry.token_endpoint = Some("https://auth.example.com/token".into());
        let resolved = resolve_registry_input(&custom).unwrap();
        assert!(resolved.preset.is_none());
        assert_eq!(resolved.registry_hosts, vec!["registry.example.com"]);
        assert_eq!(
            resolved.token_endpoint.as_deref(),
            Some("https://auth.example.com/token")
        );
    }

    #[test]
    fn resolve_registry_input_rejects_conflicting_and_private_inputs() {
        let mut both = base_args();
        both.registry.preset = Some("ghcr".into());
        both.registry.hosts = vec!["registry.example.com".into()];
        both.registry.username = Some("octocat".into());
        assert!(resolve_registry_input(&both).is_err());

        let mut local = base_args();
        local.registry.hosts = vec!["127.0.0.1".into()];
        local.registry.username = Some("octocat".into());
        assert!(resolve_registry_input(&local).is_err());

        let mut missing_host = base_args();
        missing_host.registry.username = Some("octocat".into());
        assert!(resolve_registry_input(&missing_host).is_err());
    }
}
