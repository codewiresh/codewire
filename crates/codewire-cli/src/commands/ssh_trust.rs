//! `cw ssh known-hosts`, the managed OpenSSH block's only host-key trust
//! source (`KnownHostsCommand`).
//!
//! An environment's SSH server runs inside its sandbox and holds a host key
//! the daemon of its currently bound Pod generated; only the public key is
//! recorded with the platform. OpenSSH asks this command for the
//! key of the host it is about to trust, and this command answers with exactly
//! one known_hosts line built from the recorded key fetched through the
//! authenticated API. Every failure (an unknown host form, an unresolved
//! environment, no recorded key, an API error, a malformed key) prints nothing
//! and fails, so with `StrictHostKeyChecking yes` and no known_hosts files the
//! connection is refused rather than trusted on first use. Nothing is cached:
//! each connection reads the bound Pod's key.

use super::*;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

#[derive(Debug, Subcommand)]
pub(crate) enum SshCommand {
    #[command(
        name = "known-hosts",
        about = "Print the recorded SSH host key of a Codewire host for OpenSSH's KnownHostsCommand"
    )]
    KnownHosts(SshKnownHostsArgs),
}

#[derive(Debug, Args)]
pub(crate) struct SshKnownHostsArgs {
    /// The host OpenSSH is checking (`%H`): `cw-cloud-<environment>`,
    /// `cw-<environment>`, or either as `[<alias>]:<port>`.
    #[arg(value_name = "HOST")]
    pub(crate) host: String,
}

pub(crate) async fn handle_ssh_command(
    globals: &Globals,
    command: SshCommand,
) -> anyhow::Result<()> {
    match command {
        SshCommand::KnownHosts(args) => handle_ssh_known_hosts(globals, &args.host).await,
    }
}

async fn handle_ssh_known_hosts(globals: &Globals, host: &str) -> anyhow::Result<()> {
    let target = KnownHostsTarget::parse(host)?;
    target.alias().check_placement(globals.placement)?;
    let line = if target.is_local(globals.placement) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let environment = local_ssh_target(target.alias()).await?;
            local_known_hosts_line(
                &target,
                &super::native::native_ssh_host_key(&environment).await?,
            )?
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        anyhow::bail!(
            "local VM SSH host keys are managed inside WSL2 on Windows; use `cw --local ssh known-hosts`"
        )
    } else {
        cloud_known_hosts_line(globals, &target).await?
    };
    // The only write: nothing reaches stdout unless every check passed.
    let mut stdout = std::io::stdout().lock();
    stdout.write_all(line.as_bytes())?;
    stdout.flush()?;
    Ok(())
}

async fn cloud_known_hosts_line(
    globals: &Globals,
    target: &KnownHostsTarget,
) -> anyhow::Result<String> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    let platform = resolve_platform(globals, &paths, &env)?;
    let shared_client = codewire_client(&platform)?;
    let environment_client = EnvironmentClient::from_client(shared_client.clone());
    let orgs = OrganizationClient::from_client(&platform, shared_client)
        .list_orgs()
        .await
        .context("list organizations")?;
    let org_id = resolve_org_id(&platform, &orgs, None)?;
    known_hosts_line(&environment_client, &org_id, target).await
}

/// A host key the platform recorded for an environment's bound Pod, with the
/// generation it was recorded at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecordedHostKey {
    pub(crate) generation: u64,
    pub(crate) public_key_openssh: String,
}

/// The two platform reads `cw ssh known-hosts` needs.
pub(crate) trait EnvironmentHostKeys {
    /// The cloud environment an alias names; never a default target.
    async fn resolve_environment(
        &self,
        org_id: &str,
        alias: SshAlias<'_>,
    ) -> anyhow::Result<String>;

    /// The recorded host key of the environment's bound Pod, or `None` when
    /// none is recorded.
    async fn recorded_host_key(
        &self,
        org_id: &str,
        environment_id: &str,
    ) -> anyhow::Result<Option<RecordedHostKey>>;
}

impl EnvironmentHostKeys for EnvironmentClient {
    async fn resolve_environment(
        &self,
        org_id: &str,
        alias: SshAlias<'_>,
    ) -> anyhow::Result<String> {
        resolve_cloud_alias(self, org_id, alias).await
    }

    async fn recorded_host_key(
        &self,
        org_id: &str,
        environment_id: &str,
    ) -> anyhow::Result<Option<RecordedHostKey>> {
        self.get_environment_host_key(org_id, environment_id).await
    }
}

pub(crate) const CLOUD_ALIAS_PREFIX: &str = "cw-cloud-";
pub(crate) const HOST_ALIAS_PREFIX: &str = "cw-host-";
pub(crate) const LOCAL_ALIAS_PREFIX: &str = "cw-local-";

/// The placement an SSH host alias names (#3025, #3609). `cw-cloud-<ref>` is a
/// cloud environment, `cw-host-<host>-<ref>` an environment on an enrolled
/// host, and `cw-local-<ref>` a local VM; none ever resolves in another
/// placement. Anything else is a plain environment reference, taken as given:
/// the bare `cw-<ref>` alias is retired (owner, 2026-10-24).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AliasPlacement {
    Cloud,
    Host,
    Local,
    Plain,
}

/// An SSH host alias, or a plain environment reference, split into the
/// placement it names and the environment reference after the prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SshAlias<'a> {
    pub(crate) placement: AliasPlacement,
    pub(crate) environment_ref: &'a str,
}

impl<'a> SshAlias<'a> {
    /// `value` as `cw shell --stdio`, `cw vscode` and `cw ssh known-hosts`
    /// take it. `None` for an empty value, or a prefix with nothing after it.
    pub(crate) fn parse(value: &'a str) -> Option<Self> {
        let value = trimmed_str(value)?;
        let (placement, environment_ref) =
            if let Some(rest) = value.strip_prefix(CLOUD_ALIAS_PREFIX) {
                (AliasPlacement::Cloud, rest)
            } else if let Some(rest) = value.strip_prefix(HOST_ALIAS_PREFIX) {
                (AliasPlacement::Host, rest)
            } else if let Some(rest) = value.strip_prefix(LOCAL_ALIAS_PREFIX) {
                (AliasPlacement::Local, rest)
            } else {
                (AliasPlacement::Plain, value)
            };
        (!environment_ref.is_empty()).then_some(Self {
            placement,
            environment_ref,
        })
    }

    /// Refuses an alias that contradicts an explicit placement flag, before
    /// any lookup.
    pub(crate) fn check_placement(
        self,
        placement: Option<EnvironmentPlacement>,
    ) -> anyhow::Result<()> {
        match (self.placement, placement) {
            (AliasPlacement::Cloud, Some(EnvironmentPlacement::Local)) => anyhow::bail!(
                "`{CLOUD_ALIAS_PREFIX}{}` names a cloud environment, which --local does not reach",
                self.environment_ref
            ),
            (AliasPlacement::Host, Some(EnvironmentPlacement::Local)) => anyhow::bail!(
                "`{HOST_ALIAS_PREFIX}{}` names an environment on a host, which --local does not reach",
                self.environment_ref
            ),
            (AliasPlacement::Local, Some(EnvironmentPlacement::Platform)) => anyhow::bail!(
                "`{LOCAL_ALIAS_PREFIX}{}` names a local VM, which --cloud does not reach",
                self.environment_ref
            ),
            _ => Ok(()),
        }
    }

    /// Whether this alias, under `placement`, names a local VM: a
    /// `cw-local-` alias always, a plain reference only under `--local`.
    pub(crate) fn is_local(self, placement: Option<EnvironmentPlacement>) -> bool {
        self.placement == AliasPlacement::Local
            || (self.placement == AliasPlacement::Plain
                && placement == Some(EnvironmentPlacement::Local))
    }
}

/// The placement-qualified SSH alias for an environment on an enrolled host
/// (`cw-host-<host>-<ref>`, #3609).
pub(crate) fn host_ssh_alias(host_name: &str, environment_ref: &str) -> String {
    format!("{HOST_ALIAS_PREFIX}{host_name}-{environment_ref}")
}

/// The host-placed environment a qualified `cw-host-<host>-<ref>` names:
/// `<host>` matches the host's name or ID, and `<ref>` resolves as an
/// environment reference (exact ID, exact name, or unique ID prefix) only
/// among environments placed on that host. Never matches a cloud Sandbox.
pub(crate) fn resolve_qualified_host_ref(
    environments: &[Environment],
    host_and_env: &str,
) -> anyhow::Result<String> {
    let host_and_env = trimmed_required(host_and_env, "host environment reference")?;
    let mut exact_id_matches = Vec::new();
    let mut exact_name_matches = Vec::new();
    let mut prefix_matches = Vec::new();

    for environment in environments {
        let Some(host) = &environment.host else {
            continue;
        };
        let host_prefixes = [host.name.as_str(), host.id.as_str()];
        let mut matched_id = false;
        let mut matched_name = false;
        let mut matched_prefix = false;
        for prefix in host_prefixes {
            if prefix.is_empty() {
                continue;
            }
            let Some(rest) = host_and_env.strip_prefix(prefix) else {
                continue;
            };
            let Some(env_ref) = rest.strip_prefix('-').filter(|r| !r.is_empty()) else {
                continue;
            };
            if environment.id == env_ref {
                matched_id = true;
            }
            if environment
                .name
                .as_deref()
                .is_some_and(|name| name == env_ref)
            {
                matched_name = true;
            }
            if environment.id.starts_with(env_ref) {
                matched_prefix = true;
            }
        }
        if matched_id {
            exact_id_matches.push(environment);
        } else if matched_name {
            exact_name_matches.push(environment);
        } else if matched_prefix {
            prefix_matches.push(environment);
        }
    }

    let format_ids = |matches: &[&Environment]| {
        matches
            .iter()
            .map(|environment| environment.id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };

    match exact_id_matches.as_slice() {
        [environment] => return Ok(environment.id.clone()),
        [] => {}
        matches => anyhow::bail!(
            "multiple host environments match {host_and_env:?} (from `{HOST_ALIAS_PREFIX}{host_and_env}`), use full host ID and environment ID: {}",
            format_ids(matches)
        ),
    }

    match exact_name_matches.as_slice() {
        [environment] => return Ok(environment.id.clone()),
        [] => {}
        matches => anyhow::bail!(
            "multiple host environments match {host_and_env:?} (from `{HOST_ALIAS_PREFIX}{host_and_env}`), use ID: {}",
            format_ids(matches)
        ),
    }

    match prefix_matches.as_slice() {
        [environment] => Ok(environment.id.clone()),
        [] => anyhow::bail!(
            "no host environment matches {host_and_env:?} (from `{HOST_ALIAS_PREFIX}{host_and_env}`); `cw hosts` and `cw ls` list yours"
        ),
        matches => anyhow::bail!(
            "host environment {host_and_env:?} (from `{HOST_ALIAS_PREFIX}{host_and_env}`) matched multiple IDs, use a longer prefix or full ID: {}",
            format_ids(matches)
        ),
    }
}

/// The cloud environment a qualified `cw-cloud-<ref>` names: `<ref>` as any
/// reference resolves (ID, name, unique ID prefix).
pub(crate) fn resolve_qualified_cloud_ref(
    environments: &[Environment],
    environment_ref: &str,
) -> anyhow::Result<String> {
    find_environment_match(environments, environment_ref)?
        .map(|(id, _)| id)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "no cloud environment matches {environment_ref:?} (from `{CLOUD_ALIAS_PREFIX}{environment_ref}`); `cw --cloud ls` lists yours"
            )
        })
}

/// `cw-local-<ref>` named no local VM.
pub(crate) fn local_alias_not_found(environment_ref: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "no local VM matches {environment_ref:?} (from `{LOCAL_ALIAS_PREFIX}{environment_ref}`); `cw --local ls` lists yours"
    )
}

/// The local VM a local alias, or a reference under `--local`, names.
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) async fn local_ssh_target(
    alias: SshAlias<'_>,
) -> anyhow::Result<codewire_local_vmm::control::v1::Environment> {
    if alias.placement != AliasPlacement::Local {
        return super::native::native_ssh_target(Some(alias.environment_ref)).await;
    }
    super::native::native_environment(alias.environment_ref)
        .await?
        .ok_or_else(|| local_alias_not_found(alias.environment_ref))
}

/// The known_hosts line for a local VM's supervisor-held key, under the host
/// name OpenSSH asked about.
pub(crate) fn local_known_hosts_line(
    target: &KnownHostsTarget,
    public_key_openssh: &str,
) -> anyhow::Result<String> {
    let key = canonical_ed25519_public_key(public_key_openssh)?;
    Ok(format!("{} {key}\n", target.token))
}

/// The cloud environment `alias` names: a plain reference as any reference
/// resolves, a qualified one by [`resolve_qualified_cloud_ref`]. A local
/// alias never resolves here.
pub(crate) async fn resolve_cloud_alias(
    client: &EnvironmentClient,
    org_id: &str,
    alias: SshAlias<'_>,
) -> anyhow::Result<String> {
    match alias.placement {
        AliasPlacement::Plain => {
            resolve_environment_id(client, org_id, alias.environment_ref).await
        }
        AliasPlacement::Cloud => {
            let environments = client
                .list_environments(org_id, false)
                .await
                .context("list environments")?;
            resolve_qualified_cloud_ref(&environments, alias.environment_ref)
        }
        AliasPlacement::Host => {
            let environments = client
                .list_environments(org_id, false)
                .await
                .context("list environments")?;
            resolve_qualified_host_ref(&environments, alias.environment_ref)
        }
        AliasPlacement::Local => Err(cloud_refuses_local_alias(alias.environment_ref)),
    }
}

/// The host OpenSSH asked about, kept verbatim for the known_hosts line, and
/// the placement and environment reference it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KnownHostsTarget {
    token: String,
    placement: AliasPlacement,
    environment_ref: String,
}

impl KnownHostsTarget {
    pub(crate) fn parse(host: &str) -> anyhow::Result<Self> {
        let name = match host.strip_prefix('[') {
            Some(bracketed) => {
                let (name, port) = bracketed
                    .split_once("]:")
                    .ok_or_else(|| anyhow::anyhow!("unsupported SSH host {host:?}"))?;
                anyhow::ensure!(
                    !port.is_empty()
                        && port.bytes().all(|byte| byte.is_ascii_digit())
                        && port.parse::<u16>().is_ok_and(|port| port != 0),
                    "unsupported SSH host {host:?}"
                );
                name
            }
            None => host,
        };
        // Only the managed blocks' qualified aliases: the bare `cw-<ref>` is
        // retired (owner, 2026-10-24).
        let alias = name
            .strip_prefix("cw-")
            .filter(|rest| {
                rest.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
            })
            .and_then(|_| SshAlias::parse(name))
            .filter(|alias| alias.placement != AliasPlacement::Plain)
            .ok_or_else(|| anyhow::anyhow!("unsupported SSH host {host:?}"))?;
        Ok(Self {
            token: host.to_string(),
            placement: alias.placement,
            environment_ref: alias.environment_ref.to_string(),
        })
    }

    fn is_local(&self, placement: Option<EnvironmentPlacement>) -> bool {
        self.alias().is_local(placement)
    }

    fn alias(&self) -> SshAlias<'_> {
        SshAlias {
            placement: self.placement,
            environment_ref: &self.environment_ref,
        }
    }
}

/// One known_hosts line for `target` from the environment's recorded key.
pub(crate) async fn known_hosts_line(
    source: &impl EnvironmentHostKeys,
    org_id: &str,
    target: &KnownHostsTarget,
) -> anyhow::Result<String> {
    // A local alias never vouches for a cloud key: refused before any read.
    if target.placement == AliasPlacement::Local {
        return Err(cloud_refuses_local_alias(&target.environment_ref));
    }
    let environment_id = source.resolve_environment(org_id, target.alias()).await?;
    let key = source
        .recorded_host_key(org_id, &environment_id)
        .await?
        .ok_or_else(|| anyhow::anyhow!("environment has no recorded SSH host key"))?;
    let key = canonical_ed25519_public_key(&key.public_key_openssh)?;
    Ok(format!("{} {key}\n", target.token))
}

/// A `cw-local-` alias reached a cloud lookup, which serves no local VM.
fn cloud_refuses_local_alias(environment_ref: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "`{LOCAL_ALIAS_PREFIX}{environment_ref}` names a local VM, which the cloud does not serve"
    )
}

const ED25519_KEY_TYPE: &str = "ssh-ed25519";
const ED25519_PUBLIC_KEY_LEN: usize = 32;

/// `ssh-ed25519 <base64>` re-encoded from a validated wire blob (RFC 8709):
/// the type string and one 32-byte key, nothing more. Any comment is dropped.
pub(crate) fn canonical_ed25519_public_key(openssh: &str) -> anyhow::Result<String> {
    let mut fields = openssh.split_ascii_whitespace();
    anyhow::ensure!(
        fields.next() == Some(ED25519_KEY_TYPE),
        "recorded SSH host key is not Ed25519"
    );
    let blob = fields
        .next()
        .and_then(|encoded| BASE64.decode(encoded).ok())
        .ok_or_else(|| anyhow::anyhow!("recorded SSH host key is malformed"))?;
    let mut expected_prefix = Vec::with_capacity(4 + ED25519_KEY_TYPE.len() + 4);
    expected_prefix.extend_from_slice(&(ED25519_KEY_TYPE.len() as u32).to_be_bytes());
    expected_prefix.extend_from_slice(ED25519_KEY_TYPE.as_bytes());
    expected_prefix.extend_from_slice(&(ED25519_PUBLIC_KEY_LEN as u32).to_be_bytes());
    anyhow::ensure!(
        blob.len() == expected_prefix.len() + ED25519_PUBLIC_KEY_LEN
            && blob.starts_with(&expected_prefix),
        "recorded SSH host key is malformed"
    );
    Ok(format!("{ED25519_KEY_TYPE} {}", BASE64.encode(&blob)))
}
