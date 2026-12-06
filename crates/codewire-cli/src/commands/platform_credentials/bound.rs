//! `cw credentials add bound`: add a generic host-bound `header` (bearer /
//! custom header) or `basic` (HTTP Basic / Git over HTTPS) credential (#5043).

use anyhow::Context as _;
use codewire_access::{
    BoundCredentialEnvVar, BoundHost, CredentialAuthKind, PlaceholderPrefix, Presentation,
    ReservedHosts, StoredBoundCredentialBinding, StoredPresentation,
};
use codewire_client::{self as rpc, CodewireClient};

use super::{admit_cloud_name, cloud_written, print, remember_platform};
use crate::commands::credential_input::types::RegistryAddArgs;
use crate::commands::credential_input::{CredentialExecution, prompt_credential_material};
use crate::commands::guided::{self, Choice};
use crate::commands::{CredentialAddArgs, OutputFormat, trimmed_required};

/// Validated non-secret host-bound credential fields ready to submit with a
/// hidden token value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedBoundInput {
    pub(crate) name: String,
    pub(crate) hosts: Vec<String>,
    pub(crate) presentation: String,
    pub(crate) headers: Vec<String>,
    pub(crate) scheme: Option<String>,
    pub(crate) username: Option<String>,
    pub(crate) env_var: Option<String>,
    pub(crate) prefix: Option<String>,
}

/// Prompt interactively for any host-bound credential metadata omitted on the
/// command line.
pub(crate) fn complete_guided_bound(args: &mut CredentialAddArgs) -> anyhow::Result<()> {
    let reserved = ReservedHosts::default();
    if !args.registry.basic
        && args.registry.headers.is_empty()
        && args.registry.scheme.is_none()
        && args.registry.env_var.is_none()
        && args.registry.username.is_none()
    {
        let choice = guided::choose(
            "How is this token sent to the host?",
            &[
                Choice::new(
                    "HTTP header (Bearer or custom header)",
                    "projected as an environment variable, swapped in an HTTP header",
                ),
                Choice::new(
                    "HTTP Basic (Git over HTTPS)",
                    "projected as a per-host Git credential helper, swapped in Authorization: Basic",
                ),
            ],
        )?;
        args.registry.basic = choice == 1;
    }

    if args.registry.hosts.is_empty() {
        let host = guided::text(
            "Exact HTTPS hostname (for example api.vendor.example.com)",
            None,
            |value| {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Err("Enter a hostname".into());
                }
                BoundHost::parse(trimmed, &reserved)
                    .map(|_| ())
                    .map_err(|err| err.to_string())
            },
        )?;
        args.registry.hosts.push(host);
    }

    if args.registry.basic {
        if args.registry.username.is_none() {
            let username = guided::text(
                "HTTP Basic username (press Enter for x-access-token)",
                Some("x-access-token"),
                |value| {
                    let trimmed = value.trim();
                    let candidate = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed)
                    };
                    Presentation::basic(candidate)
                        .map(|_| ())
                        .map_err(|err| err.to_string())
                },
            )?;
            let trimmed = username.trim();
            if !trimmed.is_empty() {
                args.registry.username = Some(trimmed.to_owned());
            }
        }
    } else if args.registry.env_var.is_none() {
        let suggested_var = args
            .name
            .as_deref()
            .and_then(|n| BoundCredentialEnvVar::from_credential_name(n).ok())
            .map(|v| v.as_str().to_owned());
        let env_var = guided::text(
            "Environment variable name in the environment (optional, e.g. VENDOR_TOKEN)",
            suggested_var.as_deref(),
            |value| {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Ok(());
                }
                BoundCredentialEnvVar::parse(trimmed)
                    .map(|_| ())
                    .map_err(|err| err.to_string())
            },
        )?;
        if !env_var.trim().is_empty() {
            args.registry.env_var = Some(env_var.trim().to_owned());
        }
    }

    if args.name.is_none() {
        let suggested = suggested_bound_name(&args.registry);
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

fn suggested_bound_name(flags: &RegistryAddArgs) -> Option<String> {
    flags
        .hosts
        .first()
        .map(|h| h.trim())
        .filter(|h| !h.is_empty())
        .map(ToOwned::to_owned)
}

/// Validate all non-secret host-bound credential arguments locally before
/// prompting for the hidden token value.
pub(crate) fn resolve_bound_input(
    args: &CredentialAddArgs,
) -> anyhow::Result<(ResolvedBoundInput, codewire_access::BoundCredentialBinding)> {
    anyhow::ensure!(
        args.key_file.is_none(),
        "--key-file doesn't apply to Host-bound token"
    );
    anyhow::ensure!(
        args.account_hint.is_none(),
        "--account-hint doesn't apply to Host-bound token"
    );
    anyhow::ensure!(!args.yes, "--yes doesn't apply to Host-bound token");
    anyhow::ensure!(
        args.output == OutputFormat::Text,
        "--output doesn't apply to Host-bound token"
    );
    args.registry.ensure_bound_only("Host-bound token")?;

    let name = trimmed_required(
        args.name
            .as_deref()
            .context("credential name is required; pass --name NAME")?,
        "credential name",
    )?
    .to_owned();

    anyhow::ensure!(
        !args.registry.hosts.is_empty(),
        "pass at least one exact hostname with --host HOST"
    );
    let reserved = ReservedHosts::default();
    let mut normalized_hosts = Vec::with_capacity(args.registry.hosts.len());
    for raw in &args.registry.hosts {
        let host = BoundHost::parse(raw.trim(), &reserved)
            .map_err(|err| anyhow::anyhow!("invalid host {raw:?}: {err}"))?;
        normalized_hosts.push(host.as_str().to_owned());
    }

    let prefix = match args
        .registry
        .prefix
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(
            PlaceholderPrefix::parse(raw)
                .map_err(|err| anyhow::anyhow!("invalid placeholder prefix {raw:?}: {err}"))?
                .as_str()
                .to_owned(),
        ),
        None => None,
    };

    let (stored_presentation, presentation, headers, scheme, username, env_var) = if args
        .registry
        .basic
    {
        anyhow::ensure!(
            args.registry.headers.is_empty(),
            "--header doesn't apply with --basic"
        );
        anyhow::ensure!(
            args.registry.scheme.is_none(),
            "--scheme doesn't apply with --basic"
        );
        anyhow::ensure!(
            args.registry.env_var.is_none(),
            "--env-var doesn't apply with --basic (basic credentials project a per-host Git credential helper)"
        );
        let raw_user = args
            .registry
            .username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let Presentation::Basic { username } = Presentation::basic(raw_user)
            .map_err(|err| anyhow::anyhow!("invalid username: {err}"))?
        else {
            anyhow::bail!("invalid basic presentation");
        };
        (
            StoredPresentation::Basic {
                username: username.clone(),
            },
            "basic".to_owned(),
            Vec::new(),
            None,
            Some(username),
            None,
        )
    } else {
        anyhow::ensure!(
            args.registry.username.is_none(),
            "--username requires --basic"
        );
        let headers: Vec<String> = if args.registry.headers.is_empty() {
            vec!["Authorization".to_owned()]
        } else {
            args.registry
                .headers
                .iter()
                .map(|h| h.trim().to_owned())
                .filter(|h| !h.is_empty())
                .collect()
        };
        let raw_scheme = args
            .registry
            .scheme
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let stored_scheme = match raw_scheme {
            None => Some("Bearer".to_owned()),
            Some(s) if s.eq_ignore_ascii_case("none") => None,
            Some(s) => Some(s.to_owned()),
        };
        let wire_scheme = match raw_scheme {
            None => Some("Bearer".to_owned()),
            Some(s) => Some(s.to_owned()),
        };
        let env_var = match args
            .registry
            .env_var
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => Some(
                BoundCredentialEnvVar::parse(raw)
                    .map_err(|err| anyhow::anyhow!("invalid --env-var {raw:?}: {err}"))?
                    .as_str()
                    .to_owned(),
            ),
            None => None,
        };
        (
            StoredPresentation::Header {
                headers: headers.clone(),
                scheme: stored_scheme,
            },
            "header".to_owned(),
            headers,
            wire_scheme,
            None,
            env_var,
        )
    };

    let stored = StoredBoundCredentialBinding {
        hosts: normalized_hosts.clone(),
        presentation: stored_presentation,
        env_var: env_var.clone(),
        prefix: prefix.clone(),
    };
    let parsed = stored
        .parse(&reserved)
        .map_err(|err| anyhow::anyhow!("{err}"))?;

    Ok((
        ResolvedBoundInput {
            name,
            hosts: normalized_hosts,
            presentation,
            headers,
            scheme,
            username,
            env_var,
            prefix,
        },
        parsed,
    ))
}

/// Add a generic host-bound credential in the user's Codewire account.
pub(super) async fn add_bound(
    client: &CodewireClient,
    args: &CredentialAddArgs,
    execution: &mut CredentialExecution,
) -> anyhow::Result<()> {
    let (input, parsed) = resolve_bound_input(args)?;
    // Admit the name before asking for the hidden token value.
    admit_cloud_name(client, "bound", &input.name, None).await?;
    let material = prompt_credential_material("bound", CredentialAuthKind::AccessToken)?;
    parsed
        .validate_value(material.expose_secret())
        .map_err(|err| anyhow::anyhow!("{err}"))?;
    let added = client
        .add_bound_credential(rpc::AddBoundCredentialRequest {
            name: input.name.clone(),
            hosts: input.hosts,
            presentation: input.presentation,
            headers: input.headers,
            scheme: input.scheme,
            username: input.username,
            env_var: input.env_var,
            prefix: input.prefix,
            token: material.expose_secret().to_vec(),
            expires_at_unix: args.expires_at,
            ..Default::default()
        })
        .await;
    let response = cloud_written(
        client,
        added,
        "bound",
        &input.name,
        None,
        "add the cloud host-bound credential; inspect by name before retrying an uncertain acknowledgement",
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
            provider: Some("bound".into()),
            name: Some("vendor-api".into()),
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
    fn resolve_bound_input_accepts_header_defaults_custom_header_and_basic() {
        let mut bearer = base_args();
        bearer.registry.hosts = vec!["API.Vendor.Example.COM".into()];
        bearer.registry.env_var = Some("VENDOR_TOKEN".into());
        bearer.registry.prefix = Some("vt_".into());
        let (resolved, _) = resolve_bound_input(&bearer).unwrap();
        assert_eq!(resolved.hosts, vec!["api.vendor.example.com"]);
        assert_eq!(resolved.presentation, "header");
        assert_eq!(resolved.headers, vec!["Authorization"]);
        assert_eq!(resolved.scheme.as_deref(), Some("Bearer"));
        assert_eq!(resolved.env_var.as_deref(), Some("VENDOR_TOKEN"));
        assert_eq!(resolved.prefix.as_deref(), Some("vt_"));

        let mut custom = base_args();
        custom.registry.hosts = vec!["api.vendor.example.com".into()];
        custom.registry.headers = vec!["X-Api-Key".into()];
        custom.registry.scheme = Some("none".into());
        let (resolved, parsed) = resolve_bound_input(&custom).unwrap();
        assert_eq!(resolved.scheme.as_deref(), Some("none"));
        assert!(!parsed.is_basic());

        let mut basic = base_args();
        basic.registry.hosts = vec!["forge.example.com".into()];
        basic.registry.basic = true;
        basic.registry.username = Some("forge-bot".into());
        let (resolved, parsed) = resolve_bound_input(&basic).unwrap();
        assert_eq!(resolved.presentation, "basic");
        assert_eq!(resolved.username.as_deref(), Some("forge-bot"));
        assert!(parsed.is_basic());
    }

    #[test]
    fn resolve_bound_input_rejects_mismatched_and_reserved_inputs() {
        let mut reserved = base_args();
        reserved.registry.hosts = vec!["api.anthropic.com".into()];
        assert!(resolve_bound_input(&reserved).is_err());

        let mut wildcard = base_args();
        wildcard.registry.hosts = vec!["*.vendor.example.com".into()];
        assert!(resolve_bound_input(&wildcard).is_err());

        let mut basic_with_env = base_args();
        basic_with_env.registry.hosts = vec!["forge.example.com".into()];
        basic_with_env.registry.basic = true;
        basic_with_env.registry.env_var = Some("FORGE_GIT".into());
        assert!(resolve_bound_input(&basic_with_env).is_err());

        let mut header_with_user = base_args();
        header_with_user.registry.hosts = vec!["api.vendor.example.com".into()];
        header_with_user.registry.username = Some("bot".into());
        assert!(resolve_bound_input(&header_with_user).is_err());
    }
}
