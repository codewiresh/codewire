//! Ephemeral host-proxy session runner for `cw proxy`.
//!
//! Resolves `--local`, `--cloud`, and mixed selections using the exact same
//! rules as `cw create`, spawns the existing confined credential broker against
//! our in-process [`VirtualRunner`], starts an `HTTP CONNECT` frontend over
//! `codewire-egress-front-door`, projects plain + placeholder environment
//! variables and isolated agent login configs, and tears everything down
//! cleanly on exit.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::Context as _;
use base64::Engine as _;
use codewire_access::{
    AccessProfileId, CapabilitySlot, CredentialAuthKind, EnvironmentAccessBinding, EnvironmentId,
    ManagedCredentialClient, ManagedCredentialClients, front_door_hosts,
};
use codewire_client::CodewireClient;
use codewire_credential_bridge::serve_ssh_agent;
use codewire_egress_front_door::connect::{
    ConnectEvent, ConnectProxyConfig, serve_connect_listener,
};
use codewire_egress_front_door::{EnvironmentCa, FrontDoor, FrontDoorConfig};
use codewire_egress_front_door_bridge::{CredentialRouteBackend, INTERCEPT_PORT, RouteTable};
use codewire_egress_policy::intercept::{InterceptBinding, InterceptSet, InterceptSuffix};
use codewire_local_credentials::{
    AuthorityFeature, EnvironmentBrokerSelection, LocalCredentialControlClient,
    LocalEnvironmentProjectionBinding, LocalLaunchSecretSelection, PlatformCredentialBinding,
};
use codewire_project::{
    CredentialBinding, PlatformProjectionSelection, ProjectSecretSelector, ProjectSpec,
    StoragePlacement, StorageReference,
};
use codewire_workload_secrets::ProjectionContext;
use rand::RngCore as _;
use sha2::{Digest as _, Sha256};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::bootstrap::{
    CaFiles, ProxyEnvInputs, build_proxy_env, create_private_dir, prepare_antigravity_token_file,
    prepare_claude_config_dir, prepare_codex_home, write_ca_files,
};
use super::virtual_runner::VirtualRunner;
use super::{ProxyBindMode, ProxySelectionArgs};
use crate::build_record::cli_version;
use crate::commands::credential_authority::{
    authority_config, configured_authority_store, connect_configured_authority,
    connect_local_credential_authority_for_proxy,
};
use crate::commands::native::sources::{
    ResolvedSources, SourceChanges, resolve_requested_sources, select_local_default_profile,
};
use crate::commands::{
    EnvironmentPlacement, Globals, OutputFormat, local_credential_root, project_file,
    resolve_platform,
};
use crate::config::{OsEnv, ResolvePaths};
use crate::error_report::with_next_step;
use crate::output::{Capabilities, OutputMode, Status};
use crate::parse_env_overrides;

const FIRST_EPOCH_TIMEOUT: Duration = Duration::from_secs(15);
const PROJECTION_TTL_MS: u64 = 30_000;
const SESSION_GENERATION: u64 = 1;

/// Proxy and CA control variables that plain env sources (`codewire.yaml`,
/// `--env-file`, `-e/--env`) cannot overwrite.
const PROXY_RESERVED_ENV_KEYS: &[&str] = &[
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "AWS_CA_BUNDLE",
    "DENO_CERT",
    "CLAUDE_CONFIG_DIR",
    "CODEX_HOME",
    "SSH_AUTH_SOCK",
    "CODEWIRE_ANTIGRAVITY_OAUTH_TOKEN_FILE",
];

/// Metadata for a host-bound application secret shown in `--dry-run` (value-free).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct DryRunBoundSecret {
    pub(super) key: String,
    pub(super) hosts: Vec<String>,
    pub(super) source: String,
}

/// Resolved selection metadata used both for `--dry-run` and live startup.
pub(super) struct ResolvedProxySelection {
    pub(super) spec: ProjectSpec,
    pub(super) sources: ResolvedSources,
    pub(super) profile_placement: Option<StoragePlacement>,
    pub(super) project_placement: Option<StoragePlacement>,
    pub(super) spec_sha256: [u8; 32],
    pub(super) managed_clients: ManagedCredentialClients,
    pub(super) local_profile_id: Option<AccessProfileId>,
    pub(super) local_profile_revision: Option<u64>,
    pub(super) local_projection: Option<LocalEnvironmentProjectionBinding>,
    pub(super) platform_binding: Option<PlatformCredentialBinding>,
    pub(super) bound_hosts: Vec<String>,
    pub(super) bound_suffixes: Vec<String>,
    pub(super) dry_run_bound_secrets: Vec<DryRunBoundSecret>,
    pub(super) dry_run_plain_vars: BTreeMap<String, String>,
}

/// Live `cw proxy` session with running CONNECT listener, broker, and temp dir.
pub(super) struct ProxySession {
    pub(super) environment_id: EnvironmentId,
    pub(super) session_dir: PathBuf,
    pub(super) proxy_url: Option<String>,
    pub(super) ca_files: Option<CaFiles>,
    pub(super) bound_hosts: Vec<String>,
    pub(super) env: BTreeMap<String, String>,
    authority_config: codewire_local_credentials::AuthorityRuntimeConfig,
    created_local_binding: bool,
    stop: CancellationToken,
    connect_task: Option<JoinHandle<()>>,
    ssh_task: Option<JoinHandle<()>>,
    virtual_runner: Option<VirtualRunner>,
}

impl ProxySession {
    /// Tear down the broker, proxy listener, temporary local binding, and
    /// private session directory.
    pub(super) async fn shutdown(mut self) {
        self.stop.cancel();
        if let Some(handle) = self.connect_task.take() {
            handle.abort();
            let _ = handle.await;
        }
        if let Some(handle) = self.ssh_task.take() {
            handle.abort();
            let _ = handle.await;
        }
        if let Ok(mut control) = LocalCredentialControlClient::connect(&self.authority_config).await
        {
            let _ = control
                .stop_environment_broker(&self.environment_id, Some(SESSION_GENERATION))
                .await;
            if self.created_local_binding {
                let _ = control
                    .delete_environment_access_binding_if_present(&self.environment_id)
                    .await;
            }
        }
        if let Some(runner) = self.virtual_runner.take() {
            runner.shutdown().await;
        }
        let _ = std::fs::remove_dir_all(&self.session_dir);
    }
}

/// Resolve CLI flags + optional `codewire.yaml` + default profile into a
/// concrete local/cloud selection.
pub(super) async fn resolve_proxy_selection(
    globals: &Globals,
    selection: &ProxySelectionArgs,
    env_files: &[PathBuf],
    extra_env: &[String],
    subcommand_name: &str,
) -> anyhow::Result<ResolvedProxySelection> {
    let mut spec = load_cwd_project_spec()?;
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;

    let mut plain_var_sources: BTreeMap<String, String> = spec
        .environment
        .keys()
        .map(|k| (k.clone(), "codewire.yaml".to_owned()))
        .collect();

    // Apply explicit `--local`/`--cloud` placement prefix to bare selectors.
    let placement_prefix = match globals.placement {
        Some(EnvironmentPlacement::Local) => Some("local"),
        Some(EnvironmentPlacement::Platform) => Some("platform"),
        None => None,
    };

    if let Some(selector) = &selection.secrets {
        let qualified = qualify_selector(selector, placement_prefix);
        let parsed = ProjectSecretSelector::parse(&qualified)?;
        spec.secrets.project = parsed.project_reference();
        spec.secrets.environment = parsed.environment.unwrap_or_default().to_owned();
    }
    if let Some(user) = selection.user_secrets {
        spec.secrets.user = Some(match user {
            crate::commands::StoragePlacementArg::Local => StoragePlacement::Local,
            crate::commands::StoragePlacementArg::Platform => StoragePlacement::Platform,
        });
    }
    if selection.org_secrets {
        spec.secrets.organization = true;
    }
    if let Some(profile) = &selection.profile {
        let qualified = qualify_selector(profile, placement_prefix);
        StorageReference::profile(&qualified)?;
        spec.credentials = Some(CredentialBinding { profile: qualified });
    }
    if selection.no_profile {
        spec.credentials = None;
    }

    // Load repeatable `--env-file` defaults (later files win, above codewire.yaml).
    for path in env_files {
        let entries = parse_env_file(path)?;
        let label = format!("--env-file {}", path.display());
        for (k, v) in entries {
            spec.environment.insert(k.clone(), v);
            plain_var_sources.insert(k, label.clone());
        }
    }

    // Parse `-e KEY[=VALUE]` overrides via the shared parser (highest precedence,
    // validates POSIX variable names before echoing).
    for (k, v) in parse_env_overrides(extra_env, &env)? {
        spec.environment.insert(k.clone(), v);
        plain_var_sources.insert(k, "--env".to_owned());
    }

    validate_proxy_reserved_env(&spec.environment)?;
    spec.validate()?;

    let mut effective_globals = globals.clone();
    if let Some(org) = &selection.org {
        effective_globals.org = Some(org.clone());
    }

    // Fall back to default profile when no profile was named and `--no-profile`
    // wasn't passed: local default for default/--local, cloud default for --cloud.
    if matches!(globals.placement, Some(EnvironmentPlacement::Platform)) {
        select_cloud_default_profile(
            &effective_globals,
            &paths,
            &env,
            &mut spec,
            selection.no_profile,
        )
        .await?;
    } else {
        select_local_default_profile(&mut spec, selection.no_profile, OutputFormat::Json).await?;
    }

    let has_any_source = spec.credentials.is_some()
        || !spec.secrets.project.is_empty()
        || spec.secrets.user.is_some()
        || spec.secrets.organization
        || !spec.environment.is_empty();
    if !has_any_source {
        return Err(empty_selection_error(
            globals,
            selection.no_profile,
            subcommand_name,
        ));
    }

    let local_root = local_credential_root(&env)?;
    let mut local_client = if local_root
        .join(codewire_local_credentials::DATABASE_FILE)
        .exists()
        || needs_local_store(&spec)
    {
        let store = configured_authority_store(&env)?;
        let cfg = authority_config(local_root)?;
        Some(connect_configured_authority(&cfg, &store).await?)
    } else {
        None
    };

    let mut sources = resolve_requested_sources(
        &effective_globals,
        &paths,
        &env,
        local_client.as_mut(),
        &mut spec,
        SourceChanges::all(),
    )
    .await?;

    // Split local profile vs platform profile.
    let profile_placement = spec
        .credentials
        .as_ref()
        .map(|c| StorageReference::profile(&c.profile))
        .transpose()?
        .and_then(|r| r.placement);
    let project_placement = if spec.secrets.project.is_empty() {
        None
    } else {
        StorageReference::project(&spec.secrets.project)?.placement
    };

    // Populate slots and Anthropic form for local profiles (platform profiles
    // already carry them from `resolve_requested_sources`).
    if profile_placement == Some(StoragePlacement::Local)
        && let (Some(profile), Some(client)) = (sources.profile.as_mut(), local_client.as_mut())
    {
        let id = AccessProfileId::parse(&profile.id)
            .map_err(|_| anyhow::anyhow!("invalid local profile ID"))?;
        let rev = client
            .get_profile_revision(&id, profile.revision)
            .await
            .context("read local profile revision")?;
        for (slot, cred_id) in &rev.profile.entries {
            profile.profile_slots.insert(slot.as_str().to_owned());
            if slot.as_str() == "anthropic"
                && let Ok(record) = client.get_credential(cred_id).await
            {
                profile.anthropic_form = match record.metadata.authentication_kind {
                    CredentialAuthKind::ClaudeSignIn => "sign_in".to_owned(),
                    CredentialAuthKind::OAuth => "subscription_token".to_owned(),
                    _ => String::new(),
                };
            }
        }
    }

    let canonical_json =
        serde_json::to_vec(&spec).context("serialize resolved project specification")?;
    let spec_sha256: [u8; 32] = Sha256::digest(&canonical_json).into();

    let managed_clients = build_managed_clients(&sources)?;

    let (local_profile_id, local_profile_revision) =
        if profile_placement == Some(StoragePlacement::Local) {
            if let Some(profile) = &sources.profile {
                let id = AccessProfileId::parse(&profile.id)
                    .map_err(|_| anyhow::anyhow!("invalid local profile ID"))?;
                (Some(id), Some(profile.revision))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

    // Build local secret projection binding if any local secret source is selected.
    let local_project_id =
        extract_uuid_for_placement(&spec.secrets.project, StoragePlacement::Local)?;
    let local_project_env_id =
        extract_uuid_for_placement(&spec.secrets.environment, StoragePlacement::Local)?;
    let local_user = spec.secrets.user == Some(StoragePlacement::Local);
    let has_platform = sources.platform.is_some();

    let mut reserved_keys: BTreeSet<String> = if let Some(auth) = &sources.platform {
        codewire_project::platform_projection_reserved_keys(
            auth.profile_slots.iter().map(String::as_str),
        )
        .map_err(|_| anyhow::anyhow!("invalid platform profile slots"))?
    } else {
        codewire_project::RESERVED_RUNTIME_ENVIRONMENT_KEYS
            .into_iter()
            .map(str::to_owned)
            .collect()
    };
    reserved_keys.insert("CODEX_HOME".to_owned());

    let local_projection = if local_project_id.is_some()
        || local_user
        || (!has_platform && spec.credentials.is_some())
    {
        Some(LocalEnvironmentProjectionBinding {
            selection: LocalLaunchSecretSelection {
                project_id: local_project_id,
                project_environment_id: local_project_env_id,
                user: local_user,
                overridden_keys: spec.environment.keys().cloned().collect(),
                reserved_keys: reserved_keys.clone(),
            },
            selection_sha256: spec_sha256,
            bound_secrets: None,
        })
    } else {
        None
    };

    // Build platform credential binding if any cloud source is selected.
    let platform_binding = if let Some(auth) = &sources.platform {
        let platform_project_id =
            extract_uuid_for_placement(&spec.secrets.project, StoragePlacement::Platform)?
                .map(|u| u.to_string());
        let platform_project_env_id =
            extract_uuid_for_placement(&spec.secrets.environment, StoragePlacement::Platform)?
                .map(|u| u.to_string());
        let platform_profile = if profile_placement == Some(StoragePlacement::Platform) {
            sources.profile.as_ref().map(|p| (p.id.clone(), p.revision))
        } else {
            None
        };
        let config_dir = paths.platform_config_dir.clone();
        let selection = PlatformProjectionSelection {
            organization: auth.organization_id.clone(),
            creator: auth.user_id.clone(),
            project_id: platform_project_id,
            project_environment_id: platform_project_env_id,
            user_selected: spec.secrets.user == Some(StoragePlacement::Platform),
            organization_selected: spec.secrets.organization,
            profile: platform_profile,
            ordinary_keys: spec.environment.keys().cloned().collect(),
            reserved_keys,
        };
        Some(PlatformCredentialBinding {
            config_directory: config_dir,
            server_url: auth.server_url.clone(),
            selection,
            selection_sha256: spec_sha256,
            front_door: false,
            boot_record: None,
        })
    } else {
        None
    };

    // Collect static front-door hosts from provider slots plus any local/cloud
    // bound secret hosts and plain secret names so `--dry-run` shows the
    // complete two-tier preview without exposing values.
    let mut bound_hosts_set = BTreeSet::new();
    let mut bound_suffixes = Vec::new();
    let mut dry_run_bound_secrets = Vec::new();
    for entry in front_door_hosts(managed_clients) {
        if entry.suffix {
            bound_suffixes.push(entry.host.to_owned());
        } else {
            bound_hosts_set.insert(entry.host.to_owned());
        }
    }
    let project_label =
        sources
            .project_name
            .as_ref()
            .map(|name| match &sources.project_environment_name {
                Some(env_name) => format!("{name}/{env_name}"),
                None => name.clone(),
            });
    if let Some(projection) = &local_projection
        && let Ok(cfg) = authority_config(local_credential_root(&env)?)
        && let Ok(mut control) = LocalCredentialControlClient::connect(&cfg).await
        && AuthorityFeature::BootBoundSecrets.served_by(control.info().protocol_version)
        && let Ok(record) = control.record_boot_bound_secrets(projection).await
    {
        for secret in &record {
            bound_hosts_set.extend(secret.hosts.iter().cloned());
            let source = describe_secret_path(&secret.path, project_label.as_deref(), true);
            dry_run_bound_secrets.push(DryRunBoundSecret {
                key: secret.key.clone(),
                hosts: secret.hosts.clone(),
                source,
            });
        }
    }
    if let Some(platform) = &platform_binding
        && let Ok(cfg) = authority_config(local_credential_root(&env)?)
        && let Ok(mut control) = LocalCredentialControlClient::connect(&cfg).await
        && AuthorityFeature::PlatformBootBoundSecrets.served_by(control.info().protocol_version)
        && let Ok(env_id) = EnvironmentId::parse(Uuid::new_v4().to_string())
        && let Ok(Some(record)) = control
            .platform_boot_bound_secrets(&env_id, SESSION_GENERATION, platform.clone())
            .await
    {
        for secret in &record.secrets {
            let source = describe_secret_path(&secret.path, project_label.as_deref(), false);
            if let Some(bound) = &secret.bound {
                bound_hosts_set.extend(bound.hosts.iter().cloned());
                dry_run_bound_secrets.push(DryRunBoundSecret {
                    key: secret.key.clone(),
                    hosts: bound.hosts.clone(),
                    source,
                });
            } else {
                plain_var_sources
                    .entry(secret.key.clone())
                    .or_insert(source);
            }
        }
    }
    let bound_hosts: Vec<String> = bound_hosts_set.into_iter().collect();

    Ok(ResolvedProxySelection {
        spec,
        sources,
        profile_placement,
        project_placement,
        spec_sha256,
        managed_clients,
        local_profile_id,
        local_profile_revision,
        local_projection,
        platform_binding,
        bound_hosts,
        bound_suffixes,
        dry_run_bound_secrets,
        dry_run_plain_vars: plain_var_sources,
    })
}

/// Start a live `cw proxy` session for `resolved`.
pub(super) async fn start_proxy_session(
    mut resolved: ResolvedProxySelection,
    bind_mode: ProxyBindMode,
    for_container: bool,
    trace: bool,
) -> anyhow::Result<ProxySession> {
    let env_os = OsEnv;
    let local_root = local_credential_root(&env_os)?;
    let store = configured_authority_store(&env_os)?;
    let authority_cfg = authority_config(local_root)?;

    // Ensure a compatible local credential authority is running (needed for
    // both local and cloud-delegated brokers).
    let mut user_client =
        connect_local_credential_authority_for_proxy(&authority_cfg, &store).await?;
    let mut control = LocalCredentialControlClient::connect(&authority_cfg)
        .await
        .context("connect to local credential authority control channel")?;

    let session_uuid = Uuid::new_v4();
    let environment_id = EnvironmentId::parse(session_uuid.to_string())
        .map_err(|_| anyhow::anyhow!("invalid proxy session UUID"))?;

    let session_dir = create_session_dir(session_uuid)?;

    // Register a temporary local EnvironmentAccessBinding if a local profile is
    // selected, so the authority derives grants/placeholders for this session.
    let mut local_access_binding: Option<EnvironmentAccessBinding> = None;
    let mut created_local_binding = false;
    if let (Some(profile_id), Some(profile_revision)) = (
        resolved.local_profile_id.clone(),
        resolved.local_profile_revision,
    ) {
        let binding = EnvironmentAccessBinding {
            environment_id: environment_id.clone(),
            profile_id,
            profile_revision,
        };
        user_client
            .create_environment_access_binding(&binding)
            .await
            .context("bind local credential profile to proxy session")?;
        local_access_binding = Some(binding);
        created_local_binding = true;
    }

    // Record bound application secret hosts (local + platform) and generic
    // host-bound credential hosts before generating the session CA.
    let mut extra_bound_hosts: BTreeSet<String> = BTreeSet::new();

    if let Some(projection) = resolved.local_projection.as_mut()
        && AuthorityFeature::BootBoundSecrets.served_by(control.info().protocol_version)
    {
        let record = control
            .record_boot_bound_secrets(projection)
            .await
            .context("read local bound secrets for proxy session")?;
        for secret in &record {
            extra_bound_hosts.extend(secret.hosts.iter().cloned());
        }
        projection.bound_secrets = Some(record);
    }

    if let Some(platform) = resolved.platform_binding.as_mut()
        && AuthorityFeature::PlatformBootBoundSecrets.served_by(control.info().protocol_version)
        && let Some(record) = control
            .platform_boot_bound_secrets(&environment_id, SESSION_GENERATION, platform.clone())
            .await
            .context("read cloud bound secrets for proxy session")?
    {
        for secret in &record.secrets {
            if let Some(bound) = &secret.bound {
                extra_bound_hosts.extend(bound.hosts.iter().cloned());
            }
        }
        platform.boot_record = Some(record);
    }

    if let Some(binding) = &local_access_binding
        && AuthorityFeature::BoundCredentialInterception.served_by(control.info().protocol_version)
    {
        let hosts = control
            .boot_bound_credential_hosts(&environment_id, SESSION_GENERATION, binding)
            .await
            .context("read local bound credential hosts")?;
        extra_bound_hosts.extend(hosts);
    }

    // Build InterceptSet from provider hosts + bound secret/credential hosts.
    let mut all_exact_hosts: BTreeSet<String> = resolved.bound_hosts.iter().cloned().collect();
    all_exact_hosts.extend(extra_bound_hosts.iter().cloned());

    let mut intercept_bindings = Vec::new();
    for host in &all_exact_hosts {
        if let Ok(b) = InterceptBinding::new(host, INTERCEPT_PORT) {
            intercept_bindings.push(b);
        }
    }
    let mut intercept_suffixes = Vec::new();
    for suffix in &resolved.bound_suffixes {
        if let Ok(s) = InterceptSuffix::new(suffix, INTERCEPT_PORT) {
            intercept_suffixes.push(s);
        }
    }
    let intercepts = InterceptSet::with_suffixes(intercept_bindings, intercept_suffixes)
        .map_err(|e| anyhow::anyhow!("build proxy interception set: {e}"))?;
    let intercepted = !intercepts.is_empty();

    // Start in-process virtual runner + guest daemon + front-door pairing socket.
    let virtual_runner =
        VirtualRunner::start(&session_dir, session_uuid, SESSION_GENERATION, intercepted).await?;

    // Start the confined credential broker through the local authority.
    control
        .ensure_environment_broker(
            &environment_id,
            SESSION_GENERATION,
            "cw-proxy",
            &virtual_runner.runner_socket,
            EnvironmentBrokerSelection {
                local_profile: local_access_binding.clone(),
                projection: resolved.local_projection.clone(),
                platform: resolved.platform_binding.clone(),
                network_policy_allows_github: true,
                network_policy_allowed_hosts: all_exact_hosts.clone(),
                boot_secrets: virtual_runner.boot_secrets.clone(),
            },
        )
        .await
        .context("start credential broker for proxy session")?;

    // Wait for the guest bridge (and front-door bridge if intercepting) to
    // reach their first active epoch.
    let deadline = tokio::time::Instant::now() + FIRST_EPOCH_TIMEOUT;
    anyhow::ensure!(
        virtual_runner
            .guest_bridge
            .wait_for_first_epoch(deadline)
            .await,
        "credential broker did not become ready within {}s",
        FIRST_EPOCH_TIMEOUT.as_secs()
    );
    if intercepted {
        anyhow::ensure!(
            virtual_runner
                .front_door_bridge
                .wait_for_first_epoch(deadline)
                .await,
            "front-door credential session did not become ready within {}s",
            FIRST_EPOCH_TIMEOUT.as_secs()
        );
    }

    // Project application secrets (plain + bound placeholders) through the
    // authenticated guest bridge.
    let mut extra_entries: BTreeMap<String, String> = BTreeMap::new();
    if resolved.local_projection.is_some() || resolved.platform_binding.is_some() {
        let now_ms = now_unix_ms()?;
        let context = ProjectionContext {
            environment_id: *session_uuid.as_bytes(),
            operation_generation: SESSION_GENERATION,
            selection_sha256: resolved.spec_sha256,
            deadline_unix_ms: now_ms.saturating_add(PROJECTION_TTL_MS),
        };
        match virtual_runner
            .guest_bridge
            .project_environment(context)
            .await
        {
            Ok(projection) => {
                for (k, v) in projection.entries() {
                    extra_entries.insert(k.to_owned(), v.to_owned());
                }
            }
            Err(status) if status.code() == tonic::Code::NotFound => {}
            Err(status) => {
                anyhow::bail!("project secrets for proxy session: {}", status.message());
            }
        }
    }

    // Fetch provider API-key / GitHub placeholders (when intercepting).
    let mut github_placeholder: Option<String> = None;
    if intercepted {
        let slots = wanted_placeholder_slots(resolved.managed_clients, &resolved.sources);
        if !slots.is_empty() {
            let placeholders = if let Some(platform) = &resolved.platform_binding {
                control
                    .platform_environment_credential_placeholders(
                        &environment_id,
                        SESSION_GENERATION,
                        platform.clone(),
                        &slots,
                    )
                    .await
                    .context("fetch cloud credential placeholders")?
            } else if let Some(binding) = &local_access_binding {
                control
                    .environment_credential_placeholders(binding, SESSION_GENERATION, &slots)
                    .await
                    .context("fetch local credential placeholders")?
            } else {
                Vec::new()
            };
            for (slot, placeholder) in placeholders {
                match slot.as_str() {
                    "anthropic" => {
                        if resolved
                            .sources
                            .profile
                            .as_ref()
                            .is_some_and(|p| p.anthropic_form == "subscription_token")
                        {
                            extra_entries.insert(
                                "CLAUDE_CODE_OAUTH_TOKEN".to_owned(),
                                placeholder.as_str().to_owned(),
                            );
                        } else {
                            extra_entries.insert(
                                "ANTHROPIC_API_KEY".to_owned(),
                                placeholder.as_str().to_owned(),
                            );
                        }
                    }
                    "openai" => {
                        extra_entries
                            .insert("OPENAI_API_KEY".to_owned(), placeholder.as_str().to_owned());
                    }
                    "gemini" => {
                        extra_entries
                            .insert("GEMINI_API_KEY".to_owned(), placeholder.as_str().to_owned());
                    }
                    "github" => {
                        github_placeholder = Some(placeholder.as_str().to_owned());
                    }
                    _ => {}
                }
            }
        }
    }

    // Prepare isolated agent placeholder logins (Claude, Codex, Antigravity).
    let claude_config_dir = if intercepted
        && virtual_runner.guest_bridge.supports_claude_login().await
        && let Ok(opened) = virtual_runner.guest_bridge.claude_login().await
    {
        Some(prepare_claude_config_dir(&session_dir, &opened.login)?)
    } else {
        None
    };

    let codex_home = if intercepted
        && virtual_runner.guest_bridge.supports_codex_login().await
        && let Ok(opened) = virtual_runner.guest_bridge.codex_login().await
    {
        Some(prepare_codex_home(&session_dir, &opened.login)?)
    } else {
        None
    };

    let antigravity_token_file = if intercepted
        && virtual_runner
            .guest_bridge
            .supports_antigravity_login()
            .await
        && let Ok(opened) = virtual_runner.guest_bridge.antigravity_login().await
    {
        Some(prepare_antigravity_token_file(&session_dir, &opened.login)?)
    } else {
        None
    };

    // Start SSH agent relay if the profile includes SSH.
    let stop = CancellationToken::new();
    let (ssh_auth_sock, ssh_task) = if resolved
        .managed_clients
        .contains(ManagedCredentialClient::Ssh)
    {
        let sock_path = session_dir.join("ssh-agent.sock");
        let listener = tokio::net::UnixListener::bind(&sock_path)
            .with_context(|| format!("bind SSH agent relay socket {}", sock_path.display()))?;
        std::fs::set_permissions(
            &sock_path,
            std::os::unix::fs::PermissionsExt::from_mode(0o600),
        )?;
        let bridge = virtual_runner.guest_bridge.clone();
        let ssh_stop = stop.clone();
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = ssh_stop.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { continue; };
                        let b = bridge.clone();
                        let s = ssh_stop.clone();
                        tokio::spawn(async move {
                            let _ = serve_ssh_agent(&b, stream, s.cancelled()).await;
                        });
                    }
                }
            }
        });
        (Some(sock_path), Some(handle))
    } else {
        (None, None)
    };

    // Start HTTP CONNECT front door when there are bound hosts.
    let (proxy_url, ca_files, connect_task) = if intercepted {
        let names: Vec<&str> = all_exact_hosts.iter().map(String::as_str).collect();
        let suffixes: Vec<&str> = resolved.bound_suffixes.iter().map(String::as_str).collect();
        let ca = EnvironmentCa::generate_with_suffixes(names, suffixes)
            .map_err(|e| anyhow::anyhow!("generate session CA: {e}"))?;
        let ca_files = write_ca_files(&session_dir, ca.certificate_der().as_ref(), !for_container)?;

        let routes = RouteTable::for_intercepts(&intercepts).unwrap_or_else(RouteTable::unrouted);
        let backend = CredentialRouteBackend::new(routes, virtual_runner.front_door_bridge.clone());
        let door = Arc::new(FrontDoor::new(ca, backend, FrontDoorConfig::default()));

        let bind_addr = resolve_bind_addr(bind_mode);
        let listener = TcpListener::bind(bind_addr)
            .await
            .with_context(|| format!("bind proxy listener on {bind_addr}"))?;
        let local_addr = listener.local_addr()?;

        let mut nonce_bytes = [0u8; 18];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce_bytes);
        let expected_auth = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(format!("cw:{nonce}"))
        );

        let advertised_host = match bind_mode {
            ProxyBindMode::Local => "127.0.0.1".to_owned(),
            ProxyBindMode::Container => "host.docker.internal".to_owned(),
        };
        let proxy_url = format!("http://cw:{nonce}@{advertised_host}:{}", local_addr.port());

        let ca_bundle_hint = ca_files.ca_bundle_pem.display().to_string();
        let on_event = Arc::new(move |event: ConnectEvent| match event {
            ConnectEvent::Intercepted {
                host,
                requests,
                upgraded,
            } if trace => {
                eprintln!(
                    "[cw-proxy] intercepted {host} (requests={requests}, upgraded={upgraded})"
                );
            }
            ConnectEvent::Passthrough { host, port } if trace => {
                eprintln!("[cw-proxy] passthrough {host}:{port}");
            }
            ConnectEvent::TlsHandshakeFailed { host } => {
                let style = Capabilities::from_process(OutputMode::Text).stderr_style();
                let glyph = style.status(Status::Attention);
                eprintln!(
                    "{glyph} TLS rejected by client for {host} — check SSL_CERT_DIR / SSL_CERT_FILE (CA bundle: {ca_bundle_hint})"
                );
            }
            ConnectEvent::AuthRejected if trace => {
                eprintln!("[cw-proxy] rejected connection: missing or invalid Proxy-Authorization");
            }
            _ => {}
        });

        let connect_stop = stop.clone();
        let handle = tokio::spawn(async move {
            let _ = serve_connect_listener(
                listener,
                door,
                ConnectProxyConfig {
                    proxy_authorization: Some(expected_auth),
                    on_event: Some(on_event),
                    ..Default::default()
                },
                connect_stop,
            )
            .await;
        });

        (Some(proxy_url), Some(ca_files), Some(handle))
    } else {
        (None, None, None)
    };

    // Apply explicit `-e` overrides last (highest precedence, matching `cw create`).
    for (k, v) in &resolved.spec.environment {
        extra_entries.insert(k.clone(), v.clone());
    }

    let bound_hosts_vec: Vec<String> = all_exact_hosts.into_iter().collect();
    let codex_selected = codex_home.is_some()
        || resolved
            .managed_clients
            .contains(ManagedCredentialClient::Codex)
        || resolved
            .managed_clients
            .contains(ManagedCredentialClient::OpenAi);

    let env = build_proxy_env(&ProxyEnvInputs {
        proxy_url: proxy_url.as_deref(),
        ca: ca_files.as_ref(),
        ssh_auth_sock: ssh_auth_sock.as_deref(),
        github_placeholder: github_placeholder.as_deref(),
        claude_config_dir: claude_config_dir.as_deref(),
        codex_home: codex_home.as_deref(),
        antigravity_token_file: antigravity_token_file.as_deref(),
        bound_hosts: &bound_hosts_vec,
        codex_selected,
        for_container,
        extra_entries: &extra_entries,
    });

    Ok(ProxySession {
        environment_id,
        session_dir,
        proxy_url,
        ca_files,
        bound_hosts: bound_hosts_vec,
        env,
        authority_config: authority_cfg,
        created_local_binding,
        stop,
        connect_task,
        ssh_task,
        virtual_runner: Some(virtual_runner),
    })
}

fn load_cwd_project_spec() -> anyhow::Result<ProjectSpec> {
    let cwd = std::env::current_dir().context("read current directory")?;
    let candidate = cwd.join("codewire.yaml");
    if candidate.is_file() {
        let doc = project_file::read_document(&[candidate.as_path()])?;
        Ok(doc.spec)
    } else {
        Ok(ProjectSpec::default())
    }
}

fn qualify_selector(selector: &str, placement_prefix: Option<&str>) -> String {
    if selector.starts_with("local:")
        || selector.starts_with("platform:")
        || selector.starts_with("cloud:")
    {
        return selector.to_owned();
    }
    match placement_prefix {
        Some(prefix) => format!("{prefix}:{selector}"),
        None => selector.to_owned(),
    }
}

fn needs_local_store(spec: &ProjectSpec) -> bool {
    spec.secrets.user == Some(StoragePlacement::Local)
        || spec.secrets.project.starts_with("local:")
        || spec
            .credentials
            .as_ref()
            .is_some_and(|c| c.profile.starts_with("local:"))
}

fn extract_uuid_for_placement(
    reference: &str,
    expected: StoragePlacement,
) -> anyhow::Result<Option<Uuid>> {
    if reference.is_empty() {
        return Ok(None);
    }
    let parsed = StorageReference::project(reference)?;
    if parsed.placement != Some(expected) {
        return Ok(None);
    }
    let id = parsed
        .selector
        .strip_prefix("id:")
        .context("expected canonical id:<uuid> reference")?;
    Ok(Some(Uuid::parse_str(id)?))
}

fn build_managed_clients(sources: &ResolvedSources) -> anyhow::Result<ManagedCredentialClients> {
    let Some(profile) = &sources.profile else {
        return Ok(ManagedCredentialClients::default());
    };
    let mut clients = ManagedCredentialClients::from_profile_slots(
        profile.profile_slots.iter().map(String::as_str),
    )
    .map_err(|_| anyhow::anyhow!("invalid profile slots"))?;
    match profile.anthropic_form.as_str() {
        "subscription_token" => {
            clients = clients
                .with_anthropic_subscription_token()
                .map_err(|_| anyhow::anyhow!("invalid Anthropic subscription token slot"))?;
        }
        "sign_in" => {
            clients = clients
                .with_anthropic_sign_in()
                .map_err(|_| anyhow::anyhow!("invalid Anthropic sign-in slot"))?;
        }
        _ => {}
    }
    Ok(clients)
}

fn wanted_placeholder_slots(
    clients: ManagedCredentialClients,
    sources: &ResolvedSources,
) -> Vec<CapabilitySlot> {
    let mut slots = Vec::new();
    let is_claude_sign_in = sources
        .profile
        .as_ref()
        .is_some_and(|p| p.anthropic_form == "sign_in");
    if clients.contains(ManagedCredentialClient::Anthropic) && !is_claude_sign_in {
        slots.push(CapabilitySlot::anthropic());
    }
    if clients.contains(ManagedCredentialClient::OpenAi) {
        slots.push(CapabilitySlot::openai());
    }
    if clients.contains(ManagedCredentialClient::Gemini) {
        slots.push(CapabilitySlot::gemini());
    }
    if clients.contains(ManagedCredentialClient::GitHub) {
        slots.push(CapabilitySlot::github());
    }
    slots
}

fn resolve_bind_addr(mode: ProxyBindMode) -> SocketAddr {
    match mode {
        ProxyBindMode::Local => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        ProxyBindMode::Container => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    }
}

fn create_session_dir(session_uuid: Uuid) -> anyhow::Result<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let short = &session_uuid.simple().to_string()[..8];
    let dir = base.join(format!("cwp-{short}"));
    create_private_dir(&dir)?;
    Ok(dir)
}

pub(super) fn empty_selection_error(
    globals: &Globals,
    no_profile: bool,
    subcommand_name: &str,
) -> anyhow::Error {
    if no_profile {
        let next = match subcommand_name {
            "shell" => "cw proxy shell --no-profile --secrets PROJECT",
            "serve" => "cw proxy serve --no-profile --secrets PROJECT",
            _ => "cw proxy run --no-profile --secrets PROJECT -- COMMAND",
        };
        with_next_step(
            anyhow::anyhow!("nothing selected to proxy with --no-profile"),
            next,
        )
    } else {
        let next = if matches!(globals.placement, Some(EnvironmentPlacement::Platform)) {
            "cw credentials --cloud add"
        } else {
            "cw credentials add"
        };
        with_next_step(
            anyhow::anyhow!("no profile or secrets selected to proxy"),
            next,
        )
    }
}

async fn select_cloud_default_profile(
    globals: &Globals,
    paths: &ResolvePaths,
    env: &OsEnv,
    spec: &mut ProjectSpec,
    no_profile: bool,
) -> anyhow::Result<()> {
    if no_profile || spec.credentials.is_some() {
        return Ok(());
    }
    let Ok(platform) = resolve_platform(globals, paths, env) else {
        return Ok(());
    };
    let Ok(client_cfg) = platform.client_config() else {
        return Ok(());
    };
    let Ok(client_cfg) = client_cfg.with_user_agent(format!("codewire-cli/{}", cli_version()))
    else {
        return Ok(());
    };
    let Ok(tokens) = platform.token_provider() else {
        return Ok(());
    };
    let Ok(client) = CodewireClient::with_token_provider(client_cfg, tokens) else {
        return Ok(());
    };
    let Ok(profiles) = crate::commands::platform_profiles::list_profiles(&client).await else {
        return Ok(());
    };
    if let Some(default_profile) = profiles.into_iter().find(|p| p.is_default) {
        spec.credentials = Some(CredentialBinding {
            profile: format!("platform:id:{}", default_profile.id),
        });
    }
    Ok(())
}

fn validate_proxy_reserved_env(environment: &BTreeMap<String, String>) -> anyhow::Result<()> {
    for key in environment.keys() {
        if PROXY_RESERVED_ENV_KEYS.contains(&key.as_str()) {
            anyhow::bail!(
                "invalid environment: {key} is reserved for Codewire proxy runtime control"
            );
        }
    }
    Ok(())
}

/// Parse a `.env`-style file (`KEY=VALUE`, `#` comments, blank lines, optional
/// `export ` prefix, and matching single/double quotes). Never echoes values.
pub(super) fn parse_env_file(path: &Path) -> anyhow::Result<BTreeMap<String, String>> {
    let contents = std::fs::read_to_string(path)
        .with_context(|| format!("read env file `{}`", path.display()))?;
    parse_env_file_contents(&contents, &path.display().to_string())
}

pub(super) fn parse_env_file_contents(
    contents: &str,
    source_name: &str,
) -> anyhow::Result<BTreeMap<String, String>> {
    let mut entries = BTreeMap::new();
    for (index, raw_line) in contents.lines().enumerate() {
        let line_no = index + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed
            .strip_prefix("export ")
            .or_else(|| trimmed.strip_prefix("export\t"))
            .map(str::trim_start)
            .unwrap_or(trimmed);
        let Some((raw_key, raw_value)) = body.split_once('=') else {
            anyhow::bail!("invalid line {line_no} in `{source_name}`: expected KEY=VALUE");
        };
        let key = raw_key.trim();
        anyhow::ensure!(
            codewire_project::is_valid_environment_key(key),
            "invalid variable name on line {line_no} in `{source_name}`"
        );
        let value = unquote_env_value(raw_value.trim());
        entries.insert(key.to_owned(), value);
    }
    Ok(entries)
}

fn unquote_env_value(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\'')))
    {
        raw[1..raw.len() - 1].to_owned()
    } else {
        raw.to_owned()
    }
}

fn describe_secret_path(path: &str, project_label: Option<&str>, is_local: bool) -> String {
    if path.contains("/users/") || path.contains("user") {
        if is_local {
            "personal · on this computer".to_owned()
        } else {
            "personal · in your Codewire account".to_owned()
        }
    } else if path.contains("/organizations/") || path.contains("/org/") {
        "organization · in your Codewire account".to_owned()
    } else if let Some(project) = project_label {
        project.to_owned()
    } else if is_local {
        "on this computer".to_owned()
    } else {
        "in your Codewire account".to_owned()
    }
}

fn now_unix_ms() -> anyhow::Result<u64> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock before UNIX epoch")?;
    u64::try_from(dur.as_millis()).context("timestamp overflow")
}
