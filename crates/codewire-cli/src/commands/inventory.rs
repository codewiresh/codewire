//! The one environment inventory behind `cw ls`, the `cw use` picker and
//! `cw use ENV`: local VMs, cloud environments and trusted host
//! environments, each row with its location, state, allocated size,
//! credential profile reference and saved network attachment, and each
//! location's own outcome. A location that could not be listed is reported
//! as unavailable, never as empty.

use super::lifecycle_output::{credential_profile_names, credential_ref, listed_profile_name};
use super::progress::terminal_text;
use super::*;
use crate::config::selection::{EnvironmentSelection, SelectionLocation};
use crate::output::{Allocation, Capabilities, NetworkRef, OutputMode, SourceRef, Status, Style};

mod failure;

/// Where an inventory row runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Location {
    Local,
    Cloud,
    Host,
}

impl Location {
    /// The LOCATION column.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Location::Local => "local",
            Location::Cloud => "cloud",
            Location::Host => "host",
        }
    }

    /// What one row is: `local VM`, `cloud VM`, `trusted host`.
    pub(crate) fn kind(self) -> &'static str {
        match self {
            Location::Local => "local VM",
            Location::Cloud => "cloud VM",
            Location::Host => "trusted host",
        }
    }

    /// What the location lists: `local VMs`, `cloud environments`.
    pub(crate) fn listing(self) -> &'static str {
        match self {
            Location::Local => "local VMs",
            Location::Cloud => "cloud environments",
            Location::Host => "trusted host environments",
        }
    }

    /// The global flag that selects this location, as a `cw` prefix.
    pub(crate) fn command_prefix(self) -> &'static str {
        match self {
            Location::Local => "cw --local",
            Location::Cloud => "cw --cloud",
            Location::Host => "cw",
        }
    }

    fn selection(self) -> SelectionLocation {
        match self {
            Location::Local => SelectionLocation::Local,
            Location::Cloud => SelectionLocation::Cloud,
            Location::Host => SelectionLocation::Host,
        }
    }

    pub(crate) fn from_selection(location: SelectionLocation) -> Self {
        match location {
            SelectionLocation::Local => Location::Local,
            SelectionLocation::Cloud => Location::Cloud,
            SelectionLocation::Host => Location::Host,
        }
    }
}

/// The global placement as the location prefix of a suggested command.
pub(crate) fn placement_prefix(placement: Option<EnvironmentPlacement>) -> &'static str {
    match placement {
        Some(EnvironmentPlacement::Local) => "cw --local",
        Some(EnvironmentPlacement::Platform) => "cw --cloud",
        None => "cw",
    }
}

/// One environment.
#[derive(Clone, Debug)]
pub(crate) struct InventoryEntry {
    /// The `cw ls --output json` row, unchanged from earlier releases.
    pub(crate) list: UnifiedEnvironmentListEntry,
    pub(crate) location: Location,
    pub(crate) organization_id: Option<String>,
    pub(crate) allocation: Allocation,
    pub(crate) credentials: SourceRef,
    pub(crate) network: NetworkRef,
    /// Why a local VM is in `error` now, as its error code (#5359).
    pub(crate) error_code: Option<String>,
}

impl InventoryEntry {
    pub(crate) fn name(&self) -> &str {
        &self.list.name
    }

    pub(crate) fn id(&self) -> &str {
        &self.list.id
    }

    pub(crate) fn state(&self) -> &str {
        &self.list.state
    }

    /// The selection `cw use` saves for this row: its canonical identity,
    /// never its name to resolve again.
    pub(crate) fn selection(&self) -> EnvironmentSelection {
        EnvironmentSelection {
            location: self.location.selection(),
            id: self.list.id.clone(),
            name: self.list.name.clone(),
            organization_id: self.organization_id.clone(),
            server_url: None,
        }
    }
}

/// How one location's listing went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LocationStatus {
    /// Listed; it may have no environments.
    Listed,
    /// Not set up here (no local VM runtime, not logged in): no rows, and
    /// none expected.
    NotConfigured(String),
    /// Set up but could not be listed. Its rows are unknown, not absent.
    Unavailable(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocationReport {
    pub(crate) location: Location,
    pub(crate) status: LocationStatus,
}

/// The environments a placement admits, sorted by name and location, and
/// how each location in scope was listed.
#[derive(Clone, Debug, Default)]
pub(crate) struct EnvironmentInventory {
    pub(crate) entries: Vec<InventoryEntry>,
    pub(crate) locations: Vec<LocationReport>,
    /// The steps that recover a location a retry alone cannot list, shown
    /// in place of the retry (#3548).
    pub(crate) recoveries: Vec<(Location, String)>,
    /// The id of the trace each failed listing's answer named
    /// (docs/CONFIGURATION.md, "Tracing").
    pub(crate) trace_ids: Vec<(Location, String)>,
}

impl EnvironmentInventory {
    /// The locations that could not be listed, with why.
    pub(crate) fn unavailable(&self) -> Vec<(Location, &str)> {
        self.locations
            .iter()
            .filter_map(|report| match &report.status {
                LocationStatus::Unavailable(reason) => Some((report.location, reason.as_str())),
                _ => None,
            })
            .collect()
    }

    /// The locations that are not set up, with why.
    pub(crate) fn not_configured(&self) -> Vec<(Location, &str)> {
        self.locations
            .iter()
            .filter_map(|report| match &report.status {
                LocationStatus::NotConfigured(reason) => Some((report.location, reason.as_str())),
                _ => None,
            })
            .collect()
    }

    fn report(&mut self, location: Location, status: LocationStatus) {
        self.locations.push(LocationReport { location, status });
    }

    fn finish(mut self, state: Option<&str>) -> Self {
        if let Some(state) = state.and_then(trimmed_str) {
            self.entries
                .retain(|entry| entry.list.state.eq_ignore_ascii_case(state));
        }
        self.entries.sort_by(|left, right| {
            left.list
                .name
                .cmp(&right.list.name)
                .then(left.location.cmp(&right.location))
                .then(left.list.id.cmp(&right.list.id))
        });
        self
    }
}

/// What to list and how much detail to fetch.
#[derive(Clone, Debug, Default)]
pub(crate) struct InventoryOptions {
    /// `--type sandbox|host`.
    pub(crate) environment_type: Option<String>,
    /// `--state STATE`.
    pub(crate) state: Option<String>,
    /// `--all`: include destroyed cloud environments.
    pub(crate) include_destroyed: bool,
    /// Include creates the platform ended in the last day. Only `cw ls`
    /// asks: nothing may select or act on one.
    pub(crate) failed_creates: bool,
    /// Ask each running cloud environment and host for its daemon health
    /// (the `daemon_health` JSON field).
    pub(crate) daemon_health: bool,
    /// Resolve cloud credential profile IDs to names (one profile listing).
    pub(crate) credentials: bool,
    /// Include trusted host environments.
    pub(crate) hosts: bool,
    /// `--label`: only environments with every one of these labels.
    pub(crate) labels: codewire_project::labels::Labels,
    /// `--region`: only cloud environments in this execution region (#7668).
    pub(crate) region: Option<String>,
}

impl InventoryOptions {
    /// The `cw ls` filters, with every detail its JSON reports.
    pub(crate) fn listing(args: &EnvListArgs) -> Self {
        Self {
            environment_type: args.environment_type.clone(),
            state: args.state.clone(),
            include_destroyed: args.all,
            failed_creates: true,
            daemon_health: true,
            credentials: false,
            // A trusted host environment has no labels or cloud region, so a
            // filter by either never lists one.
            hosts: args.labels.is_empty() && args.region.is_none(),
            labels: args.labels.clone(),
            region: args.region.clone(),
        }
    }
}

/// Every environment the placement admits. A location that is not set up
/// is skipped without a placement; one that fails to list is reported
/// unavailable and the others are still listed. An explicit `--cloud`
/// without a cloud login is unavailable, since it was asked for.
pub(crate) async fn environment_inventory(
    globals: &Globals,
    placement: Option<EnvironmentPlacement>,
    options: &InventoryOptions,
) -> anyhow::Result<EnvironmentInventory> {
    let env = OsEnv;
    let paths = ResolvePaths::from_env(&env)?;
    // An unreadable selection only loses the marker; it never hides rows.
    let selection = config::selection::load(&paths.mesh_data_dir).ok().flatten();
    let selection = selection.as_ref();
    let mut inventory = EnvironmentInventory::default();
    let sandboxes = options.environment_type.as_deref() != Some("host");

    if placement != Some(EnvironmentPlacement::Platform)
        && options.region.is_none()
        && sandboxes
        && lists_local_vms(&env)
    {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        match local_vms(&options.labels).await {
            Ok(Some(environments)) => {
                inventory.report(Location::Local, LocationStatus::Listed);
                inventory.entries.extend(
                    environments
                        .iter()
                        .map(|environment| local_entry(environment, selection)),
                );
            }
            Ok(None) => inventory.report(
                Location::Local,
                LocationStatus::NotConfigured("the local VM runtime is not set up".to_owned()),
            ),
            Err(error) => {
                let recovery = error
                    .chain()
                    .find_map(codewire_local_vmm::supervisor_client::supervisor_refusal)
                    .and_then(|refusal| Some((refusal.summary(), refusal.recovery()?)));
                inventory.report_failure(Location::Local, recovery, &error);
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        inventory.report(
            Location::Local,
            LocationStatus::NotConfigured("local VMs are not available on this platform".into()),
        );
    }

    if placement != Some(EnvironmentPlacement::Local) && sandboxes {
        match resolve_platform(globals, &paths, &env) {
            Ok(platform) => match cloud_listing(&platform, options).await {
                Ok(listing) => {
                    inventory.report(Location::Cloud, LocationStatus::Listed);
                    inventory
                        .entries
                        .extend(listing.entries(selection, options.credentials));
                }
                // No organization yet is the account's state, not a failed
                // listing: nothing to list and nothing to retry (#4589).
                Err(error) if super::is_no_organization(&error) => inventory.report(
                    Location::Cloud,
                    LocationStatus::NotConfigured(super::NO_ORGANIZATION.to_owned()),
                ),
                Err(error) if error.downcast_ref::<SandboxLsRefusal>().is_some() => {
                    if inventory.entries.is_empty() {
                        return Err(error);
                    }
                    inventory.report_failure(
                        Location::Cloud,
                        Some((error.to_string(), SANDBOX_LS_NEXT_STEP.to_owned())),
                        &error,
                    );
                }
                Err(error) => {
                    let recovery = crate::error_report::refused_recovery(&error);
                    inventory.report_failure(Location::Cloud, recovery, &error);
                }
            },
            Err(error) => {
                let reason = cloud_not_configured(&error);
                // Signed out is an expected state even when the cloud is
                // asked for by name; any other setup error is a failure there.
                let signed_out = signed_out(&error);
                inventory.report(
                    Location::Cloud,
                    if placement == Some(EnvironmentPlacement::Platform) && !signed_out {
                        LocationStatus::Unavailable(reason)
                    } else {
                        LocationStatus::NotConfigured(reason)
                    },
                );
            }
        }
    }

    #[cfg(unix)]
    if options.hosts
        && placement != Some(EnvironmentPlacement::Platform)
        && options.environment_type.as_deref() != Some("sandbox")
    {
        match host_environments() {
            Ok(hosts) => {
                inventory.report(Location::Host, LocationStatus::Listed);
                for environment in hosts {
                    let daemon_health = if options.daemon_health {
                        host_daemon_health(&environment).await
                    } else {
                        String::new()
                    };
                    inventory
                        .entries
                        .push(host_entry(environment, daemon_health, selection));
                }
            }
            Err(error) => inventory.report(
                Location::Host,
                LocationStatus::Unavailable(format!("{error:#}")),
            ),
        }
    }
    Ok(inventory.finish(options.state.as_deref()))
}

/// A Codewire sandbox has no local VMs, so its cw never opens or starts a
/// local VM store there (docs/dev/SANDBOX-DAEMON.md, #5202).
fn lists_local_vms(env: &impl config::Env) -> bool {
    config::sandbox_server_url(env).is_none()
}

/// The local VMs with every label in `labels`, or `None` when the local VM
/// runtime was never set up.
#[cfg(any(target_os = "linux", target_os = "macos"))]
async fn local_vms(
    labels: &codewire_project::labels::Labels,
) -> anyhow::Result<Option<Vec<codewire_local_vmm::control::v1::Environment>>> {
    if !native_state_exists()? {
        return Ok(None);
    }
    native_environments_labelled(labels).await.map(Some)
}

/// Whether `error` is the signed-out state, which a read reports and exits 0.
pub(crate) fn signed_out(error: &anyhow::Error) -> bool {
    matches!(
        error.downcast_ref::<config::ConfigError>(),
        Some(
            config::ConfigError::NoPlatformServer { .. }
                | config::ConfigError::NoPlatformToken { .. }
        )
    )
}

/// Why the cloud is not set up, with its repair.
pub(crate) fn cloud_not_configured(error: &anyhow::Error) -> String {
    match error.downcast_ref::<config::ConfigError>() {
        // Inside a sandbox, `cw login` is not the plain next step (#5100).
        Some(
            sandbox @ config::ConfigError::NoPlatformToken {
                sandbox: Some(_), ..
            },
        ) => sandbox.to_string(),
        // Before `cw login` there is no server set up, after `cw logout` no
        // token: to the user both are the same state (#4589).
        Some(
            config::ConfigError::NoPlatformServer { .. }
            | config::ConfigError::NoPlatformToken { .. },
        ) => super::NOT_SIGNED_IN.to_owned(),
        _ => format!("{error:#}"),
    }
}

/// One organization's cloud environments and, when asked, the names of the
/// credential profiles they reference.
#[derive(Debug, Default)]
pub(crate) struct CloudListing {
    pub(crate) organization_id: String,
    pub(crate) environments: Vec<(Environment, String)>,
    pub(crate) profiles: BTreeMap<String, String>,
}

impl CloudListing {
    pub(crate) fn entries(
        &self,
        selection: Option<&EnvironmentSelection>,
        resolve_credentials: bool,
    ) -> Vec<InventoryEntry> {
        self.environments
            .iter()
            .map(|(environment, daemon_health)| {
                cloud_entry(
                    environment,
                    daemon_health,
                    &self.organization_id,
                    resolve_credentials.then_some(&self.profiles),
                    selection,
                )
            })
            .collect()
    }
}

const SANDBOX_LS_NEXT_STEP: &str =
    "Use `cw network nodes`, `cw msg`, `cw inbox`, `cw info`, or `cw whoami` inside a sandbox";

const SANDBOX_LS_REFUSAL: &str = "cannot list environments from inside a sandbox without a user/org token or sandbox:spawn capability; inside a sandbox, use `cw network nodes`, `cw msg`, `cw inbox`, `cw info`, or `cw whoami`";

#[derive(Debug)]
struct SandboxLsRefusal(&'static str);

impl std::fmt::Display for SandboxLsRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for SandboxLsRefusal {}

pub(crate) async fn cloud_listing(
    platform: &config::ResolvedPlatformConfig,
    options: &InventoryOptions,
) -> anyhow::Result<CloudListing> {
    let shared_client = codewire_client(platform)?;
    let organization_id = if let Some(socket) = platform.sandbox_api_socket.as_deref() {
        let self_ctx = crate::sandbox_api_client::fetch_sandbox_self_context(socket).await?;
        if !self_ctx
            .capabilities
            .iter()
            .any(|cap| cap == "sandbox:spawn")
        {
            return Err(SandboxLsRefusal(SANDBOX_LS_REFUSAL).into());
        }
        match platform
            .default_org
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(explicit) => explicit.to_owned(),
            None => self_ctx.org_id,
        }
    } else if platform.session_token.trim().starts_with("cwsb_") {
        return Err(SandboxLsRefusal(SANDBOX_LS_REFUSAL).into());
    } else {
        let orgs = OrganizationClient::from_client(platform, shared_client.clone())
            .list_orgs()
            .await
            .context("list orgs")?;
        current_org_id(platform, &orgs)?
    };
    let environment_client = EnvironmentClient::from_client(shared_client);
    let environments = environment_client
        .list_filtered(
            &organization_id,
            options.include_destroyed,
            options.failed_creates,
            &options.labels,
            options.region.as_deref(),
        )
        .await
        .context("list environments")?;
    let environments = filter_environments(
        &environments,
        options.environment_type.as_deref(),
        options.state.as_deref(),
        options.include_destroyed,
        options.failed_creates,
    );
    let environments = if options.daemon_health {
        platform_environment_daemon_health(&environment_client, &organization_id, environments)
            .await
    } else {
        environments
            .into_iter()
            .map(|environment| (environment, String::new()))
            .collect()
    };
    let wants_profiles = options.credentials
        && platform.sandbox_api_socket.is_none()
        && environments.iter().any(|(environment, _)| {
            environment
                .source_selection
                .as_ref()
                .is_some_and(|selection| selection.credentials.is_some())
        });
    let profiles = if wants_profiles {
        credential_profile_names(platform).await
    } else {
        BTreeMap::new()
    };
    Ok(CloudListing {
        organization_id,
        environments,
        profiles,
    })
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) fn local_entry(
    environment: &codewire_local_vmm::control::v1::Environment,
    selection: Option<&EnvironmentSelection>,
) -> InventoryEntry {
    use codewire_local_vmm::control::v1::EnvironmentState;
    InventoryEntry {
        list: UnifiedEnvironmentListEntry {
            environment_type: "sandbox".into(),
            name: environment.name.clone(),
            placement: "local".into(),
            selected: selection
                .is_some_and(|selected| selected.is_local_vm(&environment.id, &environment.name)),
            state: native_state_label(environment.state).to_owned(),
            restart: Default::default(),
            failed: None,
            stop_reason: None,
            suspended: environment.state == EnvironmentState::Running as i32
                && environment.suspended_at_unix_ms > 0,
            suspend_reason: (environment.state == EnvironmentState::Running as i32
                && environment.suspended_at_unix_ms > 0)
                .then(|| trimmed_str(&environment.suspend_reason).map(str::to_owned))
                .flatten(),
            hibernated: environment.state == EnvironmentState::Stopped as i32
                && environment.hibernated_at_unix_ms > 0,
            hibernate_reason: (environment.state == EnvironmentState::Stopped as i32
                && environment.hibernated_at_unix_ms > 0)
                .then(|| trimmed_str(&environment.hibernate_reason).map(str::to_owned))
                .flatten(),
            daemon_health: if environment.state == EnvironmentState::Running as i32 {
                "ready".into()
            } else {
                "unavailable".into()
            },
            id: environment.id.clone(),
            region: None,
            labels: environment.labels.clone().into_iter().collect(),
        },
        location: Location::Local,
        organization_id: None,
        allocation: Allocation::local(
            environment.vcpus,
            environment.memory_mib,
            environment.disk_bytes,
        ),
        credentials: local_vm_credentials(environment),
        network: network_ref(environment.mesh.as_ref()),
        error_code: super::native::error_view::ErrorView::of(environment)
            .current_code()
            .map(str::to_owned),
    }
}

pub(crate) fn cloud_entry(
    environment: &Environment,
    daemon_health: &str,
    organization_id: &str,
    profiles: Option<&BTreeMap<String, String>>,
    selection: Option<&EnvironmentSelection>,
) -> InventoryEntry {
    let failed = FailedCreate::of(environment);
    InventoryEntry {
        list: UnifiedEnvironmentListEntry {
            environment_type: "sandbox".into(),
            name: environment_display_name(environment).to_owned(),
            placement: "platform".into(),
            selected: selection.is_some_and(|selected| {
                selected.location == SelectionLocation::Cloud && selected.id == environment.id
            }),
            state: if failed.is_some() {
                "failed".to_owned()
            } else {
                environment.state.clone()
            },
            restart: super::environment::info::UnplannedRestart::of(environment),
            failed,
            stop_reason: environment.stop_reason.clone(),
            suspended: environment.suspended(),
            suspend_reason: None,
            hibernated: environment.hibernated(),
            hibernate_reason: environment
                .hibernated()
                .then(|| environment.hibernate_reason.clone())
                .flatten(),
            daemon_health: daemon_health.to_owned(),
            id: environment.id.clone(),
            region: environment.region.clone(),
            labels: environment.labels.clone(),
        },
        location: Location::Cloud,
        organization_id: trimmed_str(organization_id)
            .or_else(|| trimmed_str(&environment.org_id))
            .map(str::to_owned),
        allocation: Allocation::cloud(
            environment.cpu_millicores,
            environment.memory_mb,
            environment.disk_gb,
        ),
        credentials: cloud_credentials(environment, profiles),
        network: NetworkRef::cloud(
            environment.network.as_deref(),
            environment.network_state.as_deref(),
            environment.network_failure.as_deref(),
        ),
        error_code: None,
    }
}

/// A cloud environment's profile: `platform:NAME` when the listing names
/// it, its canonical `platform:id:…` reference otherwise.
fn cloud_credentials(
    environment: &Environment,
    profiles: Option<&BTreeMap<String, String>>,
) -> SourceRef {
    let stored = environment
        .source_selection
        .as_ref()
        .and_then(|selection| selection.credentials.as_ref())
        .map(|binding| binding.profile.as_str());
    let name = stored
        .zip(profiles)
        .and_then(|(stored, profiles)| listed_profile_name(profiles, stored));
    credential_ref(stored, name)
}

#[cfg(unix)]
fn host_entry(
    environment: HostEnvironment,
    daemon_health: String,
    selection: Option<&EnvironmentSelection>,
) -> InventoryEntry {
    InventoryEntry {
        list: UnifiedEnvironmentListEntry {
            environment_type: "host".into(),
            name: environment.name,
            placement: "local".into(),
            selected: selection.is_some_and(|selected| {
                selected.location == SelectionLocation::Host && selected.id == environment.id
            }),
            state: environment.state,
            restart: Default::default(),
            failed: None,
            stop_reason: None,
            suspended: false,
            suspend_reason: None,
            hibernated: false,
            hibernate_reason: None,
            daemon_health,
            id: environment.id,
            region: None,
            labels: Default::default(),
        },
        location: Location::Host,
        organization_id: None,
        allocation: Allocation::default(),
        credentials: SourceRef::None,
        network: NetworkRef::NotAttached,
        error_code: None,
    }
}

/// The environment `cw use ENV` names: an exact ID, an exact name, or a
/// unique cloud ID prefix. A name in more than one location, or in a
/// location that could not be listed, is refused with the spelling that
/// selects one, rather than guessed.
pub(crate) fn find_direct<'a>(
    inventory: &'a EnvironmentInventory,
    requested: &str,
    placement: Option<EnvironmentPlacement>,
) -> anyhow::Result<&'a InventoryEntry> {
    let requested = requested.trim();
    anyhow::ensure!(!requested.is_empty(), "name the environment: `cw use ENV`");
    if let Some(entry) = inventory
        .entries
        .iter()
        .find(|entry| entry.id() == requested)
    {
        return Ok(entry);
    }
    let named: Vec<&InventoryEntry> = inventory
        .entries
        .iter()
        .filter(|entry| entry.name() == requested)
        .collect();
    let unavailable = inventory.unavailable();
    match named.as_slice() {
        [entry] => {
            if let Some((location, reason)) = unavailable
                .iter()
                .find(|(location, _)| *location != entry.location)
            {
                anyhow::bail!(
                    "couldn't list {} ({reason}), so {requested:?} may also name one there; {}",
                    location.listing(),
                    select_one(entry, requested, false)
                );
            }
            return Ok(entry);
        }
        [] => {}
        several => {
            let mut locations: Vec<Location> = several.iter().map(|entry| entry.location).collect();
            locations.dedup();
            if locations.len() == 1 {
                let ids: Vec<&str> = several.iter().map(|entry| entry.id()).collect();
                anyhow::bail!(
                    "several {} are named {requested:?}; select one by ID: `cw use ID` ({})",
                    locations[0].listing(),
                    ids.join(", ")
                );
            }
            let hosted = locations.contains(&Location::Host);
            let choices: Vec<String> = several
                .iter()
                .map(|entry| select_one(entry, requested, hosted))
                .collect();
            anyhow::bail!(
                "there's a {} named {requested:?}; {}",
                several
                    .iter()
                    .map(|entry| entry.location.kind())
                    .collect::<Vec<_>>()
                    .join(" and a "),
                choices.join(", or ")
            );
        }
    }
    let prefixed: Vec<&InventoryEntry> = inventory
        .entries
        .iter()
        .filter(|entry| entry.location == Location::Cloud && entry.id().starts_with(requested))
        .collect();
    match prefixed.as_slice() {
        [entry] if unavailable.is_empty() => return Ok(entry),
        [] | [_] => {}
        several => {
            let ids: Vec<&str> = several.iter().map(|entry| entry.id()).collect();
            anyhow::bail!(
                "several cloud environment IDs begin with {requested:?}; use a longer prefix ({})",
                ids.join(", ")
            );
        }
    }
    let failures: Vec<String> = unavailable
        .iter()
        .map(|(location, reason)| {
            format!(
                "{} could not be listed: {}",
                location.listing(),
                format_reason_with_hint(reason)
            )
        })
        .collect();
    let searched = inventory
        .locations
        .iter()
        .any(|report| report.status == LocationStatus::Listed);
    // Nowhere could be searched: the failure is the answer.
    if !searched && !failures.is_empty() {
        anyhow::bail!(
            "couldn't search for {requested:?}: {}; the current environment is unchanged",
            failures.join("; ")
        );
    }
    let mut message = match placement {
        Some(EnvironmentPlacement::Local) => {
            format!("no local VM is named {requested:?} (`cw --local ls` lists them)")
        }
        Some(EnvironmentPlacement::Platform) => {
            format!("no cloud environment is named {requested:?} (`cw --cloud ls` lists them)")
        }
        None => format!("no environment is named {requested:?} (`cw ls` lists them)"),
    };
    for failure in failures {
        message.push_str("; ");
        message.push_str(&failure);
    }
    if placement.is_none() {
        for (location, reason) in inventory.not_configured() {
            if location == Location::Cloud {
                message.push_str(&format!(
                    "; {} were not searched: {}",
                    location.listing(),
                    format_reason_with_hint(reason)
                ));
            }
        }
    }
    anyhow::bail!(message)
}

pub(crate) fn format_reason_with_hint(reason: &str) -> String {
    match super::account_hint(reason) {
        Some(hint) => format!("{reason} ({hint})"),
        None => reason.to_owned(),
    }
}

/// The command that selects exactly this entry.
/// A trusted host shares the `--local` scope with local VMs, so a name a
/// host shares is settled by ID (`by_id`) rather than by placement.
fn select_one(entry: &InventoryEntry, requested: &str, by_id: bool) -> String {
    if by_id || entry.location == Location::Host {
        return format!(
            "`cw use {}` selects the {}",
            entry.id(),
            entry.location.kind()
        );
    }
    format!(
        "`{} use {requested}` selects the {}",
        entry.location.command_prefix(),
        entry.location.kind()
    )
}

/// The picker's rows: local VMs and cloud environments, never trusted
/// hosts.
pub(crate) fn picker_rows(
    inventory: &EnvironmentInventory,
    style: Style,
) -> (Vec<String>, Vec<usize>, Vec<crate::output::PickerRow>) {
    let header = [
        "NAME",
        "LOCATION",
        "STATE",
        "vCPU",
        "RAM",
        "DISK",
        "CREDENTIALS",
    ]
    .map(String::from)
    .to_vec();
    let dash = missing(style);
    let mut indices = Vec::new();
    let mut rows = Vec::new();
    for (index, entry) in inventory.entries.iter().enumerate() {
        let [cpu, memory, disk] = entry.allocation.cells();
        // A trusted host runs as you with your own sign-ins: no profile.
        let credentials = if entry.location == Location::Host {
            dash.to_owned()
        } else {
            entry.credentials.text()
        };
        let cells = vec![
            entry.name().to_owned(),
            entry.location.label().to_owned(),
            state_cell(&entry.list, time::OffsetDateTime::now_utc()),
            cpu.unwrap_or_else(|| dash.to_owned()),
            memory.unwrap_or_else(|| dash.to_owned()),
            disk.unwrap_or_else(|| dash.to_owned()),
            credentials.clone(),
        ];
        let search = [
            entry.name(),
            entry.location.label(),
            entry.state(),
            credentials.as_str(),
        ]
        .join(" ");
        indices.push(index);
        rows.push(crate::output::PickerRow::new(cells, search));
    }
    (header, indices, rows)
}

fn missing(style: Style) -> &'static str {
    match style.charset() {
        crate::output::Charset::Unicode => "—",
        crate::output::Charset::Ascii => "-",
    }
}

/// One `cw ls` row: the environment, where it runs, its state and its
/// sessions. The JSON keeps every field the former `cw env list` rows
/// (`type`, `name`, `placement`, `selected`, `state`, `daemon_health`, `id`)
/// and `cw list` rows (`environment_id`, `environment`, `running`,
/// `sessions`, `error`) carried, so their consumers read it unchanged.
#[derive(Clone, Debug, serde::Serialize)]
pub(crate) struct InventoryRow {
    #[serde(flatten)]
    entry: UnifiedEnvironmentListEntry,
    environment_id: String,
    environment: String,
    running: bool,
    sessions: serde_json::Value,
    session_count: Option<usize>,
    #[serde(skip)]
    blocked_session_count: usize,
    error: Option<String>,
    #[serde(skip)]
    location: Location,
    #[serde(skip)]
    network: NetworkRef,
}

/// `cw ls`: one row per environment, running or not. A running environment
/// whose sessions cannot be read keeps its row, marked unavailable.
pub(crate) async fn handle_environment_inventory(
    globals: &Globals,
    placement: Option<EnvironmentPlacement>,
    args: EnvListArgs,
) -> anyhow::Result<()> {
    if placement == Some(EnvironmentPlacement::Local) && args.region.is_some() {
        anyhow::bail!("--region applies only to cloud sandboxes, not --local");
    }
    let inventory =
        environment_inventory(globals, placement, &InventoryOptions::listing(&args)).await?;
    let mut rows = Vec::with_capacity(inventory.entries.len());
    for entry in &inventory.entries {
        // Reading a suspended sandbox's sessions would wake it.
        let running = entry.state().eq_ignore_ascii_case("running") && !entry.list.suspended;
        let target = inventory_target(&entry.list);
        let (sessions, error) = if running {
            match list_target_sessions(globals, target.clone()).await {
                Ok(sessions) => (sessions, None),
                Err(error) => (Vec::new(), Some(format!("{error:#}"))),
            }
        } else {
            (Vec::new(), None)
        };
        rows.push(InventoryRow {
            environment_id: target.target_ref,
            environment: entry.name().to_owned(),
            running,
            session_count: error.is_none().then_some(sessions.len()),
            blocked_session_count: super::sessions::program_status::count_blocked_sessions(
                &sessions, None,
            ),
            sessions: sessions_json(&sessions)?,
            // A VM in `error` says why; one whose sessions can't be read
            // says that.
            error: error.or_else(|| entry.error_code.clone()),
            entry: entry.list.clone(),
            location: entry.location,
            network: entry.network.clone(),
        });
    }
    let unavailable = inventory.unavailable();
    if args.output == OutputFormat::Json {
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return inventory_outcome(&unavailable);
    }
    // Nothing matched a labels filter everywhere it could look: an answer,
    // not a failure (#5804).
    if rows.is_empty() && unavailable.is_empty() && !args.labels.is_empty() {
        super::labels::print_no_match(&args.labels);
        return Ok(());
    }
    let caps = Capabilities::from_process(OutputMode::Text);
    super::servers::maybe_print_multi_server_inventory_banner(globals, placement, &caps);
    // An unavailable location is not an empty list: with nothing listed,
    // only the failure is reported.
    if !(rows.is_empty() && !unavailable.is_empty()) {
        print!(
            "{}",
            format_environment_inventory(
                &rows,
                placement,
                &inventory.not_configured(),
                caps.stdout_style()
            )
        );
    }
    let style = caps.stderr_style();
    // Only a running row's sessions are read; any other row's error is its own.
    for row in rows.iter().filter(|row| row.running && row.error.is_some()) {
        eprintln!(
            "{} Sessions in {} could not be read: {}",
            style.status(Status::Attention),
            terminal_text(&row.environment),
            terminal_text(row.error.as_deref().unwrap_or_default())
        );
    }
    if !unavailable.is_empty() {
        eprint!(
            "{}",
            format_unavailable(&unavailable, &inventory.recoveries, !rows.is_empty(), style)
        );
    }
    inventory_outcome(&unavailable)
}

/// `cw ls` lists environments: it fails only when a location's environments
/// could not be listed, after printing every one it could. An environment
/// whose sessions are unreadable is still listed (SESSIONS `unavailable`),
/// so it does not change the outcome; `cw ls ENV` fails for that instead.
fn inventory_outcome(unavailable: &[(Location, &str)]) -> anyhow::Result<()> {
    if unavailable.is_empty() {
        return Ok(());
    }
    let locations: Vec<&str> = unavailable
        .iter()
        .map(|(location, _)| location.listing())
        .collect();
    anyhow::bail!(
        "environment inventory is partial: {} could not be listed",
        locations.join(" and ")
    )
}

/// The session target an inventory row names: local VMs by name, host and
/// cloud environments by ID.
fn inventory_target(entry: &UnifiedEnvironmentListEntry) -> config::CurrentTargetConfig {
    let (kind, target_ref) = match (entry.environment_type.as_str(), entry.placement.as_str()) {
        ("host", _) => ("host", entry.id.clone()),
        (_, "platform") => ("env", entry.id.clone()),
        _ => ("local", entry.name.clone()),
    };
    config::CurrentTargetConfig {
        kind: kind.to_owned(),
        target_ref,
        name: entry.name.clone(),
    }
}

/// The location failures after the rows, on stderr. A location with its
/// own recovery shows those steps instead of a retry, which would fail the
/// same way.
fn format_unavailable(
    unavailable: &[(Location, &str)],
    recoveries: &[(Location, String)],
    listed: bool,
    style: Style,
) -> String {
    let mut out = String::new();
    for (location, reason) in unavailable {
        let listing = location.listing();
        let mut heading = listing.to_owned();
        heading[..1].make_ascii_uppercase();
        out.push_str(&format!(
            "{} {heading} could not be listed: {}\n",
            style.status(Status::Attention),
            terminal_text(reason)
        ));
    }
    if listed {
        out.push_str(&format!(
            "  {}\n",
            style.paint(
                crate::output::Role::Dim,
                "The results above are complete for the other locations."
            )
        ));
    }
    for (location, _) in unavailable {
        let prefix = location.command_prefix();
        if let Some((_, recovery)) = recoveries.iter().find(|(with, _)| with == location) {
            out.push_str(&format!(
                "{} {}\n",
                style.status(Status::Next),
                terminal_text(recovery)
            ));
        } else if *location != Location::Host {
            out.push_str(&format!(
                "{} Retry: {prefix} ls\n",
                style.status(Status::Next)
            ));
        }
    }
    out
}

/// The compact `cw ls` table:
///
/// ```text
///   NAME    LOCATION  STATE    SESSIONS  NETWORK
/// › app     local     running  1         cloud:work
///   review  cloud     stopped  —         —
///
///   › current environment · NETWORK is the saved attachment
///
/// → Sessions: cw ls app
/// ```
fn format_environment_inventory(
    rows: &[InventoryRow],
    placement: Option<EnvironmentPlacement>,
    not_configured: &[(Location, &str)],
    style: Style,
) -> String {
    format_environment_inventory_at(
        rows,
        placement,
        not_configured,
        style,
        time::OffsetDateTime::now_utc(),
    )
}

/// The table of `cw ls`: a header row, then one row per environment with
/// its selection marker and its state in colour.
fn inventory_table(
    rows: &[InventoryRow],
    header: &[&str],
    cells: &[Vec<String>],
    state_col: usize,
    style: Style,
) -> String {
    let dim = |text: &str| style.paint(crate::output::Role::Dim, text);
    let header_cells: Vec<String> = header.iter().map(|col| (*col).to_owned()).collect();
    let last_col = header_cells.len().saturating_sub(1);
    let widths: Vec<usize> = (0..last_col)
        .map(|column| {
            std::iter::once(&header_cells)
                .chain(cells)
                .map(|row| row[column].chars().count())
                .max()
                .unwrap_or(0)
        })
        .collect();
    let pad = |text: &str, width: usize| " ".repeat(width.saturating_sub(text.chars().count()));
    let mut out = String::new();
    // The header row is bold at a terminal (#4578); padding counts the plain
    // text, so the columns line up either way.
    let heading = |text: &str| style.paint(crate::output::Role::Strong, text);
    let mut line = |marker: String, row: &[String], state: String, is_header: bool| {
        out.push_str(&marker);
        out.push(' ');
        for (column, width) in widths.iter().enumerate() {
            let text = if is_header {
                heading(&row[column])
            } else if column == state_col {
                state.clone()
            } else {
                row[column].clone()
            };
            out.push_str(&text);
            out.push_str(&pad(&row[column], *width));
            out.push_str("  ");
        }
        out.push_str(&if is_header {
            heading(&row[last_col])
        } else {
            row[last_col].clone()
        });
        out.push('\n');
    };
    line(" ".to_owned(), &header_cells, String::new(), true);
    for (row, cells) in rows.iter().zip(cells) {
        let marker = if row.entry.selected {
            style.status(Status::Selected)
        } else {
            " ".to_owned()
        };
        let state = match row.entry.state.to_ascii_lowercase().as_str() {
            "running" => style.paint(crate::output::Role::Success, &cells[state_col]),
            "error" | "failed" | "orphaned" => {
                style.paint(crate::output::Role::Failure, &cells[state_col])
            }
            "starting" | "creating" | "stopping" => cells[state_col].clone(),
            _ => dim(&cells[state_col]),
        };
        line(marker, cells, state, false);
    }
    out
}

/// [`format_environment_inventory`] with the time a failed create's age is
/// measured from.
fn format_environment_inventory_at(
    rows: &[InventoryRow],
    placement: Option<EnvironmentPlacement>,
    not_configured: &[(Location, &str)],
    style: Style,
    now: time::OffsetDateTime,
) -> String {
    let dim = |text: &str| style.paint(crate::output::Role::Dim, text);
    let next = style.status(Status::Next);
    // Signed out, or in no organization yet: the account's state, with what
    // to run, in the words every command uses (#4589).
    let account = not_configured
        .iter()
        .find(|(location, reason)| {
            *location == Location::Cloud && super::account_next_step(reason).is_some()
        })
        .map(|(_, reason)| *reason);
    if placement == Some(EnvironmentPlacement::Platform)
        && rows.is_empty()
        && let Some(state) = account
    {
        return format!(
            "{}.\n\n{next} {}\n",
            super::sentence(state),
            super::account_next_step(state).unwrap_or_default()
        );
    }
    let mut notes = String::new();
    if placement.is_none() {
        for (location, reason) in not_configured {
            if *location == Location::Cloud {
                notes.push_str(&format!(
                    "  {}\n",
                    dim(&format!(
                        "Cloud environments are not listed: {}",
                        format_reason_with_hint(reason)
                    ))
                ));
            }
        }
    }
    if rows.is_empty() {
        let scope = match placement {
            Some(EnvironmentPlacement::Local) => "local ",
            Some(EnvironmentPlacement::Platform) => "cloud ",
            None => "",
        };
        let mut out = format!("No {scope}environments yet.\n");
        if !notes.is_empty() {
            out.push_str(&notes);
        }
        let step = match account {
            Some(state) if placement.is_none() => {
                super::account_next_step(state).unwrap_or_default()
            }
            _ => format!("{} run claude", placement_prefix(placement)),
        };
        out.push_str(&format!("\n{next} {step}\n"));
        return out;
    }
    let dash = missing(style);
    let show_region = rows.iter().any(|row| row.entry.region.is_some());
    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            let sessions = match (row.running, row.session_count) {
                (false, _) => dash.to_owned(),
                (true, Some(count)) if row.blocked_session_count > 0 => {
                    format!("{count} ({} blocked)", row.blocked_session_count)
                }
                (true, Some(count)) => count.to_string(),
                (true, None) => "unavailable".to_owned(),
            };
            let network = if row.network.is_attached() {
                row.network.text()
            } else {
                dash.to_owned()
            };
            if show_region {
                let region = row
                    .entry
                    .region
                    .as_deref()
                    .map(terminal_text)
                    .unwrap_or_else(|| dash.to_owned());
                vec![
                    terminal_text(&row.entry.name),
                    row.location.label().to_owned(),
                    region,
                    terminal_text(&state_cell(&row.entry, now)),
                    sessions,
                    network,
                ]
            } else {
                vec![
                    terminal_text(&row.entry.name),
                    row.location.label().to_owned(),
                    terminal_text(&state_cell(&row.entry, now)),
                    sessions,
                    network,
                ]
            }
        })
        .collect();
    let mut out = if show_region {
        inventory_table(
            rows,
            &["NAME", "LOCATION", "REGION", "STATE", "SESSIONS", "NETWORK"],
            &cells,
            3,
            style,
        )
    } else {
        inventory_table(
            rows,
            &["NAME", "LOCATION", "STATE", "SESSIONS", "NETWORK"],
            &cells,
            2,
            style,
        )
    };
    let mut legend = Vec::new();
    if rows.iter().any(|row| row.entry.selected) {
        legend.push(format!(
            "{} current environment",
            style.glyph(Status::Selected)
        ));
    }
    if rows.iter().any(|row| row.network.is_attached()) {
        legend.push("NETWORK is the saved attachment".to_owned());
    }
    if !legend.is_empty() {
        out.push_str(&format!("\n  {}\n", dim(&legend.join(style.separator()))));
    } else if !notes.is_empty() {
        out.push('\n');
    }
    out.push_str(&notes);
    out.push_str(&failed_create_notes(rows, style));
    out.push_str(&restart_notes(rows, style, now));
    // A failed create has no sessions to list, so it is the last choice.
    let first = rows
        .iter()
        .find(|row| row.entry.selected)
        .or_else(|| rows.iter().find(|row| row.entry.failed.is_none()))
        .unwrap_or(&rows[0]);
    let duplicated = rows
        .iter()
        .filter(|row| row.entry.name == first.entry.name)
        .count()
        > 1;
    // A shared name is named by its ID, which every location resolves.
    let target = if duplicated {
        &first.entry.id
    } else {
        &first.entry.name
    };
    // A failed create has no sessions, so a list of nothing else has no hint.
    if first.entry.failed.is_none() {
        out.push_str(&format!(
            "\n{} Sessions: cw ls {}\n",
            style.status(Status::Next),
            terminal_text(target)
        ));
    }
    out
}

/// A listing's STATE cell. A sandbox that came back after its Pod failed says so,
/// because its processes went with the old Pod (#3772), unless the server said
/// when: a note under the list says so instead (#5997). A sandbox the platform
/// stopped says why; one a person stopped needs no reason (#3384). A suspended
/// one says so, though its state stays running (#5529).
///
/// A create the platform ended says when, because a new environment may
/// already carry its name (#4482).
fn state_cell(entry: &UnifiedEnvironmentListEntry, now: time::OffsetDateTime) -> String {
    if let Some(failed) = &entry.failed {
        format!(
            "{} {}",
            display_str(&entry.state),
            super::collaboration::time_ago_at(&failed.at, now)
        )
    } else if entry.suspended {
        if entry.suspend_reason.as_deref() == Some("idle") {
            "suspended (idle)".to_owned()
        } else {
            "suspended".to_owned()
        }
    } else if entry.hibernated {
        match entry.hibernate_reason.as_deref() {
            Some("idle") => "hibernated (idle)".to_owned(),
            Some("budget") => "hibernated (budget_exceeded)".to_owned(),
            Some("maintenance") => "hibernated (maintenance)".to_owned(),
            _ => "hibernated".to_owned(),
        }
    } else if entry.restart.restarted && !entry.restart.recorded() {
        format!("{} (restarted)", display_str(&entry.state))
    } else if let Some(reason @ ("idle" | "credit" | "suspended" | "budget_exceeded")) =
        entry.stop_reason.as_deref()
    {
        format!("{} ({reason})", display_str(&entry.state))
    } else {
        display_str(&entry.state).to_owned()
    }
}

/// How much of a failed create's reason a listing prints. `cw info` has all
/// of it.
const FAILED_REASON_LISTED_CHARS: usize = 200;

/// One line under the table for each create the platform ended, saying why.
fn failed_create_notes(rows: &[InventoryRow], style: Style) -> String {
    let mut notes = String::new();
    for row in rows {
        let Some(failed) = &row.entry.failed else {
            continue;
        };
        let reason = failed.reason.lines().next().unwrap_or_default().trim();
        let reason = if reason.is_empty() {
            failed.code.as_str()
        } else {
            reason
        };
        let mut shown: String = reason.chars().take(FAILED_REASON_LISTED_CHARS).collect();
        if shown.len() < reason.len() {
            shown.push('…');
        }
        notes.push_str(&format!(
            "\n{} {} was not created: {}\n",
            style.status(Status::Attention),
            terminal_text(&row.entry.name),
            terminal_text(&shown)
        ));
    }
    if !notes.is_empty() {
        notes.push_str(&format!(
            "  {}\n",
            style.paint(
                crate::output::Role::Dim,
                "A failed create is already removed. cw ls shows it for a day; cw ls --all keeps it as destroyed."
            )
        ));
    }
    notes
}

/// One line under the table for each Sandbox that restarted on its own,
/// then the command that shows the first one (#5997).
fn restart_notes(rows: &[InventoryRow], style: Style, now: time::OffsetDateTime) -> String {
    let mut notes = String::new();
    let mut first = None;
    for row in rows {
        let Some(note) = row.entry.restart.list_note(&row.entry.name, now) else {
            continue;
        };
        notes.push_str(&format!(
            "{} {}\n",
            style.status(Status::Attention),
            terminal_text(&note)
        ));
        first.get_or_insert(row);
    }
    let Some(first) = first else {
        return notes;
    };
    // A shared name is named by its ID, which every location resolves.
    let shared = rows
        .iter()
        .filter(|row| row.entry.name == first.entry.name)
        .count()
        > 1;
    let target = if shared {
        &first.entry.id
    } else {
        &first.entry.name
    };
    format!(
        "\n{notes}{} cw info {}\n",
        style.status(Status::Next),
        terminal_text(target)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sandbox_lists_no_local_vms() {
        assert!(lists_local_vms(&config::MapEnv::new([(
            "HOME",
            "/home/codewire"
        )])));
        assert!(!lists_local_vms(&config::MapEnv::new([(
            codewire_daemon_proto::SANDBOX_SERVER_URL_ENV,
            "https://sandbox.codewire.test",
        )])));
        // Only an https origin names a sandbox's server.
        assert!(lists_local_vms(&config::MapEnv::new([(
            codewire_daemon_proto::SANDBOX_SERVER_URL_ENV,
            "http://sandbox.codewire.test",
        )])));
    }
    use crate::output::{Charset, SourcePlacement};

    const PLAIN: Style = Style::new(false, Charset::Unicode);
    const VM_ID: &str = "8f0c2b3e-4d5a-4b6c-9d7e-0f1a2b3c4d5e";
    const PROFILE_ID: &str = "d0f68b45-7c8b-43eb-9b8c-62a33b279c88";

    fn list(name: &str, placement: &str, kind: &str, state: &str) -> UnifiedEnvironmentListEntry {
        UnifiedEnvironmentListEntry {
            environment_type: kind.into(),
            name: name.into(),
            placement: placement.into(),
            selected: name == "app",
            state: state.into(),
            restart: Default::default(),
            failed: None,
            stop_reason: None,
            suspended: false,
            suspend_reason: None,
            hibernated: false,
            hibernate_reason: None,
            daemon_health: String::new(),
            id: format!(
                "{name}-{}-id",
                if kind == "host" { "host" } else { placement }
            ),
            region: None,
            labels: BTreeMap::from([("team".to_owned(), "search".to_owned())]),
        }
    }

    fn entry(name: &str, location: Location, state: &str) -> InventoryEntry {
        let (placement, kind) = match location {
            Location::Local => ("local", "sandbox"),
            Location::Cloud => ("platform", "sandbox"),
            Location::Host => ("local", "host"),
        };
        InventoryEntry {
            list: list(name, placement, kind, state),
            location,
            organization_id: (location == Location::Cloud).then(|| "org-1".to_owned()),
            allocation: Allocation::default(),
            credentials: SourceRef::None,
            network: NetworkRef::NotAttached,
            error_code: None,
        }
    }

    fn inventory(
        entries: Vec<InventoryEntry>,
        locations: &[(Location, LocationStatus)],
    ) -> EnvironmentInventory {
        EnvironmentInventory {
            entries,
            locations: locations
                .iter()
                .map(|(location, status)| LocationReport {
                    location: *location,
                    status: status.clone(),
                })
                .collect(),
            recoveries: Vec::new(),
            trace_ids: Vec::new(),
        }
        .finish(None)
    }

    fn listed() -> Vec<(Location, LocationStatus)> {
        vec![
            (Location::Local, LocationStatus::Listed),
            (Location::Cloud, LocationStatus::Listed),
            (Location::Host, LocationStatus::Listed),
        ]
    }

    fn row(entry: &InventoryEntry, count: Option<usize>, network: NetworkRef) -> InventoryRow {
        InventoryRow {
            entry: entry.list.clone(),
            environment_id: entry.name().to_owned(),
            environment: entry.name().to_owned(),
            running: entry.state() == "running",
            sessions: serde_json::Value::Array(Vec::new()),
            session_count: count,
            blocked_session_count: 0,
            error: None,
            location: entry.location,
            network,
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn vm(spec: serde_json::Value) -> codewire_local_vmm::control::v1::Environment {
        codewire_local_vmm::control::v1::Environment {
            id: VM_ID.into(),
            name: "app".into(),
            state: codewire_local_vmm::control::v1::EnvironmentState::Stopped as i32,
            vcpus: 2,
            memory_mib: 4096,
            disk_bytes: 40 << 30,
            selected: true,
            project_spec_json: serde_json::to_vec(&spec).unwrap(),
            ..Default::default()
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_local_vm_row_carries_size_profile_network_and_explicit_selection_only() {
        use codewire_local_vmm::control::v1;
        let mut environment = vm(serde_json::json!({
            "schema_version": 1,
            "working_directory": "/workspace",
            "credentials": {"profile": format!("platform:id:{PROFILE_ID}")}
        }));
        environment.access_profile = "user/work".into();
        environment.access_profile_id = PROFILE_ID.into();
        environment.access_profile_revision = 3;
        environment.mesh = Some(v1::MeshAttachment {
            network_id: "team".into(),
            auth_source: v1::MeshEnrollmentAuthSource::StandaloneLocal as i32,
            ..Default::default()
        });

        environment
            .labels
            .insert("team".to_owned(), "search".to_owned());

        // The supervisor's own `selected` flag never selects it.
        let row = local_entry(&environment, None);
        assert_eq!(
            row.list.labels,
            BTreeMap::from([("team".to_owned(), "search".to_owned())])
        );
        assert!(!row.list.selected);
        assert_eq!(row.list.state, "stopped");
        // A code left from an earlier failure is not this row's error.
        environment.error_code = "egress_broker_exit".into();
        assert_eq!(local_entry(&environment, None).error_code, None);
        let mut failed = environment.clone();
        failed.state = v1::EnvironmentState::Error as i32;
        assert_eq!(
            local_entry(&failed, None).error_code.as_deref(),
            Some("egress_broker_exit")
        );
        environment.error_code.clear();
        assert_eq!(row.list.daemon_health, "unavailable");
        assert_eq!(
            row.allocation.cells(),
            [
                Some("2".into()),
                Some("4 GiB".into()),
                Some("40 GiB".into())
            ]
        );
        // The lifecycle summary's renderer: this spec carries no digest, so
        // the VM's reported scope/name reference is shown as is.
        assert_eq!(row.credentials, local_vm_credentials(&environment));
        assert_eq!(row.credentials.text(), "user/work");
        assert_eq!(row.network.text(), "local:team");
        assert_eq!(row.selection().id, VM_ID);
        assert_eq!(row.selection().location, SelectionLocation::Local);

        let selected = local_entry(&environment, Some(&row.selection()));
        assert!(selected.list.selected);
        let recreated = EnvironmentSelection {
            id: "0b6a1d5e-0000-4000-8000-000000000000".into(),
            ..row.selection()
        };
        assert!(!local_entry(&environment, Some(&recreated)).list.selected);
        // A selection an older cw saved names the VM.
        let by_name = EnvironmentSelection {
            id: "app".into(),
            ..row.selection()
        };
        assert!(local_entry(&environment, Some(&by_name)).list.selected);

        let mut local_profile = vm(serde_json::json!({
            "schema_version": 1,
            "working_directory": "/workspace",
            "credentials": {"profile": format!("local:id:{PROFILE_ID}")}
        }));
        local_profile.access_profile = "user/personal".into();
        local_profile.access_profile_id = PROFILE_ID.into();
        local_profile.mesh = Some(v1::MeshAttachment {
            network_id: "work".into(),
            auth_source: v1::MeshEnrollmentAuthSource::HostedCurrent as i32,
            ..Default::default()
        });
        let row = local_entry(&local_profile, None);
        assert_eq!(row.network.text(), "cloud:work");

        let none = local_entry(&vm(serde_json::json!({})), None);
        assert_eq!(none.credentials, SourceRef::None);
        assert_eq!(none.network, NetworkRef::NotAttached);
    }

    #[test]
    fn a_cloud_row_names_its_profile_when_listed_and_keeps_the_reference_otherwise() {
        let mut environment = Environment {
            id: "env-review".into(),
            name: Some("review".into()),
            state: "stopped".into(),
            cpu_millicores: 4000,
            memory_mb: 8192,
            disk_gb: 80,
            source_selection: Some(crate::presentation::EnvironmentSourceSelection {
                credentials: Some(codewire_project::CredentialBinding {
                    profile: format!("platform:id:{PROFILE_ID}"),
                }),
                profile_revision: Some(2),
                ..Default::default()
            }),
            ..Environment::default()
        };
        let profiles = BTreeMap::from([(PROFILE_ID.to_owned(), "work".to_owned())]);
        let row = cloud_entry(&environment, "", "org-1", Some(&profiles), None);
        assert_eq!(row.location, Location::Cloud);
        assert_eq!(row.list.placement, "platform");
        assert!(!row.list.selected);
        assert_eq!(
            row.allocation.cells(),
            [
                Some("4".into()),
                Some("8 GiB".into()),
                Some("80 GiB".into())
            ]
        );
        assert_eq!(row.credentials.text(), "work (cloud)");
        assert_eq!(row.network, NetworkRef::NotAttached);
        assert_eq!(row.selection().organization_id.as_deref(), Some("org-1"));

        let unresolved = cloud_entry(&environment, "", "org-1", None, None);
        assert_eq!(
            unresolved.credentials.text(),
            format!("platform:id:{PROFILE_ID}")
        );
        assert!(
            cloud_entry(&environment, "", "org-1", None, Some(&row.selection()))
                .list
                .selected
        );

        environment.source_selection = None;
        environment.network = Some("team".into());
        let row = cloud_entry(&environment, "", "org-1", Some(&profiles), None);
        assert_eq!(row.credentials, SourceRef::None);
        assert_eq!(row.network.text(), "cloud:team");
        assert!(row.list.labels.is_empty());
        environment.labels = BTreeMap::from([("job".to_owned(), "nightly".to_owned())]);
        let row = cloud_entry(&environment, "", "org-1", None, None);
        assert_eq!(row.list.labels, environment.labels);
    }

    /// The cloud half against a faked platform: one organization, its
    /// environments, and a profile listing only when names are wanted.
    #[tokio::test]
    async fn the_cloud_listing_reads_one_organization_and_names_profiles_once() {
        use buffa::Message as _;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let proto = |body: Vec<u8>| {
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(body)
        };
        let organizations = codewire_client::ListOrganizationsResponse {
            organizations: vec![codewire_client::OrganizationMembership {
                organization: Some(codewire_client::Organization {
                    id: "org_test".into(),
                    name: "Test".into(),
                    slug: "test".into(),
                    ..Default::default()
                })
                .into(),
                role: codewire_client::OrgRole::Owner.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let environments = codewire_client::ListEnvironmentsResponse {
            environments: vec![
                codewire_client::Environment {
                    id: "env-review".into(),
                    org_id: "org_test".into(),
                    name: "review".into(),
                    state: codewire_client::EnvironmentState::Stopped.into(),
                    cpu_millicores: 4000,
                    memory_mb: 8192,
                    disk_gb: 80,
                    source_selection: Some(codewire_client::EnvironmentSourceSelection {
                        credentials: Some(codewire_client::ProjectCredentialBinding {
                            profile: format!("platform:id:{PROFILE_ID}"),
                            ..Default::default()
                        })
                        .into(),
                        profile_revision: Some(2),
                        ..Default::default()
                    })
                    .into(),
                    ..Default::default()
                },
                codewire_client::Environment {
                    id: "env-app".into(),
                    org_id: "org_test".into(),
                    name: "app".into(),
                    state: codewire_client::EnvironmentState::Running.into(),
                    network: "team".into(),
                    ..Default::default()
                },
                codewire_client::Environment {
                    id: "env-gone".into(),
                    org_id: "org_test".into(),
                    name: "gone".into(),
                    state: codewire_client::EnvironmentState::Destroyed.into(),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let profiles = codewire_client::ListAccessProfilesResponse {
            access_profiles: vec![codewire_client::AccessProfile {
                id: PROFILE_ID.into(),
                name: "work".into(),
                revision: 2,
                ..Default::default()
            }],
            ..Default::default()
        };
        Mock::given(method("POST"))
            .and(path("/codewire.v1.OrganizationService/ListOrganizations"))
            .respond_with(proto(organizations.encode_to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.EnvironmentService/ListEnvironments"))
            .respond_with(proto(environments.encode_to_vec()))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/codewire.v1.AccessProfileService/ListAccessProfiles"))
            .respond_with(proto(profiles.encode_to_vec()))
            .expect(1)
            .mount(&server)
            .await;
        let platform = config::ResolvedPlatformConfig::static_token(
            server.uri(),
            "synthetic-inventory-token",
            true,
            None,
        );

        let named = InventoryOptions {
            credentials: true,
            ..InventoryOptions::default()
        };
        let listing = cloud_listing(&platform, &named).await.unwrap();
        assert_eq!(listing.organization_id, "org_test");
        let selected = EnvironmentSelection {
            location: SelectionLocation::Cloud,
            id: "env-app".into(),
            name: "app".into(),
            organization_id: Some("org_test".into()),
            server_url: None,
        };
        let rows = listing.entries(Some(&selected), true);
        let summary: Vec<(&str, &str, bool, String, String)> = rows
            .iter()
            .map(|row| {
                (
                    row.name(),
                    row.state(),
                    row.list.selected,
                    row.credentials.text(),
                    row.network.text(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                (
                    "review",
                    "stopped",
                    false,
                    "work (cloud)".into(),
                    "not attached".into()
                ),
                ("app", "running", true, "none".into(), "cloud:team".into()),
            ],
            "destroyed environments are left out without --all"
        );
        assert_eq!(
            rows[0].allocation.cells(),
            [
                Some("4".into()),
                Some("8 GiB".into()),
                Some("80 GiB".into())
            ]
        );
        assert_eq!(
            rows[0].selection().organization_id.as_deref(),
            Some("org_test")
        );

        // `cw ls` does not show profiles, so it does not list them.
        let listed = cloud_listing(&platform, &InventoryOptions::default())
            .await
            .unwrap();
        assert_eq!(
            listed.entries(None, false)[0].credentials.text(),
            format!("platform:id:{PROFILE_ID}")
        );

        // An unreachable platform is an error, which the inventory reports
        // as an unavailable location rather than an empty one.
        let closed = config::ResolvedPlatformConfig::static_token(
            "http://127.0.0.1:9",
            "synthetic-inventory-token",
            true,
            None,
        );
        assert!(cloud_listing(&closed, &named).await.is_err());
    }

    #[test]
    fn direct_selection_matches_id_then_name_then_cloud_id_prefix() {
        let inventory = inventory(
            vec![
                entry("app", Location::Local, "running"),
                entry("review", Location::Cloud, "stopped"),
            ],
            &listed(),
        );
        assert_eq!(
            find_direct(&inventory, "review-platform-id", None)
                .unwrap()
                .name(),
            "review"
        );
        assert_eq!(
            find_direct(&inventory, " app ", None).unwrap().location,
            Location::Local
        );
        assert_eq!(
            find_direct(&inventory, "review-plat", None).unwrap().name(),
            "review"
        );
        // A local VM is never matched by an ID prefix.
        assert!(find_direct(&inventory, "app-loc", None).is_err());
        assert_eq!(
            find_direct(&inventory, "missing", None)
                .unwrap_err()
                .to_string(),
            "no environment is named \"missing\" (`cw ls` lists them)"
        );
        assert_eq!(
            find_direct(&inventory, "missing", Some(EnvironmentPlacement::Local))
                .unwrap_err()
                .to_string(),
            "no local VM is named \"missing\" (`cw --local ls` lists them)"
        );
    }

    #[test]
    fn a_name_in_two_locations_needs_a_placement() {
        let both = inventory(
            vec![
                entry("app", Location::Local, "running"),
                entry("app", Location::Cloud, "stopped"),
            ],
            &listed(),
        );
        assert_eq!(
            find_direct(&both, "app", None).unwrap_err().to_string(),
            "there's a local VM and a cloud VM named \"app\"; `cw --local use app` selects the local VM, or `cw --cloud use app` selects the cloud VM"
        );
        let clouds = inventory(
            vec![
                entry("app", Location::Cloud, "running"),
                InventoryEntry {
                    list: UnifiedEnvironmentListEntry {
                        id: "second-id".into(),
                        ..entry("app", Location::Cloud, "stopped").list
                    },
                    ..entry("app", Location::Cloud, "stopped")
                },
            ],
            &listed(),
        );
        assert_eq!(
            find_direct(&clouds, "app", None).unwrap_err().to_string(),
            "several cloud environments are named \"app\"; select one by ID: `cw use ID` (app-platform-id, second-id)"
        );
        let host = inventory(
            vec![
                entry("box", Location::Local, "running"),
                entry("box", Location::Host, "running"),
            ],
            &listed(),
        );
        for placement in [None, Some(EnvironmentPlacement::Local)] {
            assert_eq!(
                find_direct(&host, "box", placement)
                    .unwrap_err()
                    .to_string(),
                "there's a local VM and a trusted host named \"box\"; `cw use box-local-id` selects the local VM, or `cw use box-host-id` selects the trusted host"
            );
        }
    }

    #[test]
    fn an_unlisted_location_never_makes_a_name_unambiguous() {
        let partial = inventory(
            vec![entry("app", Location::Local, "running")],
            &[
                (Location::Local, LocationStatus::Listed),
                (
                    Location::Cloud,
                    LocationStatus::Unavailable("connection refused".into()),
                ),
            ],
        );
        assert_eq!(
            find_direct(&partial, "app", None).unwrap_err().to_string(),
            "couldn't list cloud environments (connection refused), so \"app\" may also name one there; `cw --local use app` selects the local VM"
        );
        assert!(
            find_direct(&partial, "gone", None)
                .unwrap_err()
                .to_string()
                .ends_with("; cloud environments could not be listed: connection refused")
        );
        // With nothing listed, the listing failure is the whole answer.
        let nothing = inventory(
            Vec::new(),
            &[(
                Location::Cloud,
                LocationStatus::Unavailable(super::super::NOT_SIGNED_IN.into()),
            )],
        );
        assert_eq!(
            find_direct(&nothing, "app", Some(EnvironmentPlacement::Platform))
                .unwrap_err()
                .to_string(),
            "couldn't search for \"app\": cloud environments could not be listed: not signed in (`cw login`); the current environment is unchanged"
        );
        // Not signed in: there is nothing there to collide with.
        let local_only = inventory(
            vec![entry("app", Location::Local, "running")],
            &[
                (Location::Local, LocationStatus::Listed),
                (
                    Location::Cloud,
                    LocationStatus::NotConfigured(super::super::NOT_SIGNED_IN.into()),
                ),
            ],
        );
        assert_eq!(find_direct(&local_only, "app", None).unwrap().name(), "app");
        assert_eq!(
            find_direct(&local_only, "gone", None)
                .unwrap_err()
                .to_string(),
            "no environment is named \"gone\" (`cw ls` lists them); cloud environments were not searched: not signed in (`cw login`)"
        );
    }

    #[test]
    fn picker_rows_show_size_and_profile_and_hosts_without_a_profile() {
        let mut app = entry("app", Location::Local, "running");
        app.allocation = Allocation::local(2, 4096, 40 << 30);
        app.credentials = SourceRef::Named {
            placement: SourcePlacement::Platform,
            name: "work".into(),
        };
        let mut review = entry("app", Location::Cloud, "stopped");
        review.allocation = Allocation::cloud(4000, 8192, 80);
        let inventory = inventory(
            vec![entry("box", Location::Host, "running"), review, app],
            &listed(),
        );
        let (header, indices, rows) = picker_rows(&inventory, PLAIN);
        assert_eq!(
            header.join(" "),
            "NAME LOCATION STATE vCPU RAM DISK CREDENTIALS"
        );
        assert_eq!(indices.len(), 3);
        assert_eq!(inventory.entries[indices[0]].location, Location::Local);
        let picker = crate::output::Picker::new("Choose an environment", header, rows);
        let host = &picker.render(PLAIN, 100, 10)[6];
        assert!(
            host.contains("box") && host.contains("host") && !host.contains("none"),
            "{host}"
        );
        assert_eq!(
            picker.render(PLAIN, 100, 10)[3..6],
            [
                "  NAME  LOCATION  STATE    vCPU  RAM    DISK    CREDENTIALS",
                "› app   local     running  2     4 GiB  40 GiB  work (cloud)",
                "  app   cloud     stopped  4     8 GiB  80 GiB  none",
            ]
        );
    }

    #[test]
    fn a_restarted_sandbox_says_so_in_the_state_cell_and_json() {
        let mut restarted = list("app", "platform", "sandbox", "running");
        assert_eq!(
            state_cell(&restarted, time::OffsetDateTime::now_utc()),
            "running"
        );
        let quiet = serde_json::to_value(&restarted).unwrap();
        assert!(quiet.get("restarted").is_none(), "{quiet}");

        restarted.restart.restarted = true;
        assert_eq!(
            state_cell(&restarted, time::OffsetDateTime::now_utc()),
            "running (restarted)"
        );
        let json = serde_json::to_value(&restarted).unwrap();
        // Scripts reading the state still see the state.
        assert_eq!(json["state"], "running");
        assert_eq!(json["restarted"], true);
    }

    /// A suspended sandbox reads `suspended` in `cw ls`, and its JSON keeps
    /// the `running` state beside `suspended` (#5529).
    #[test]
    fn a_suspended_sandbox_says_so_in_the_state_cell_and_json() {
        let mut environment = Environment {
            id: "env-app".into(),
            name: Some("app".into()),
            state: "running".into(),
            ..Environment::default()
        };
        let awake = cloud_entry(&environment, "", "org-1", None, None);
        assert_eq!(
            state_cell(&awake.list, time::OffsetDateTime::now_utc()),
            "running"
        );
        let json = serde_json::to_value(&awake.list).unwrap();
        assert!(json.get("suspended").is_none(), "{json}");

        environment.suspended_at = Some("2026-11-25T10:00:00Z".into());
        let suspended = cloud_entry(&environment, "", "org-1", None, None);
        assert_eq!(
            state_cell(&suspended.list, time::OffsetDateTime::now_utc()),
            "suspended"
        );
        let json = serde_json::to_value(&suspended.list).unwrap();
        assert_eq!(json["state"], "running");
        assert_eq!(json["suspended"], true);

        // A mark left on a sandbox that moved to error isn't a suspend.
        environment.state = "error".into();
        let failed = cloud_entry(&environment, "", "org-1", None, None);
        assert_eq!(
            state_cell(&failed.list, time::OffsetDateTime::now_utc()),
            "error"
        );
        let json = serde_json::to_value(&failed.list).unwrap();
        assert!(json.get("suspended").is_none(), "{json}");
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_suspended_local_vm_says_so_in_the_state_cell_and_json() {
        let mut environment = codewire_local_vmm::control::v1::Environment {
            id: "11111111-1111-4111-8111-111111111111".into(),
            name: "nap".into(),
            state: codewire_local_vmm::control::v1::EnvironmentState::Running as i32,
            ..Default::default()
        };
        let awake = local_entry(&environment, None);
        assert_eq!(
            state_cell(&awake.list, time::OffsetDateTime::now_utc()),
            "running"
        );
        assert!(!awake.list.suspended);

        environment.suspended_at_unix_ms = 1_764_300_000_000;
        environment.suspend_reason = "user".into();
        let suspended = local_entry(&environment, None);
        assert_eq!(
            state_cell(&suspended.list, time::OffsetDateTime::now_utc()),
            "suspended"
        );
        assert!(suspended.list.suspended);
        let json = serde_json::to_value(&suspended.list).unwrap();
        assert_eq!(json["state"], "running");
        assert_eq!(json["suspended"], true);
    }

    /// A hibernated sandbox reads `hibernated` or `hibernated (idle)` in
    /// `cw ls`, while its JSON keeps `state: "stopped"` beside `hibernated: true` (#6647).
    #[test]
    fn a_hibernated_sandbox_says_so_in_the_state_cell_and_json() {
        let mut environment = Environment {
            id: "env-hib".into(),
            name: Some("hib".into()),
            state: "stopped".into(),
            ..Environment::default()
        };
        let plain_stopped = cloud_entry(&environment, "", "org-1", None, None);
        assert_eq!(
            state_cell(&plain_stopped.list, time::OffsetDateTime::now_utc()),
            "stopped"
        );
        let json = serde_json::to_value(&plain_stopped.list).unwrap();
        assert!(json.get("hibernated").is_none(), "{json}");

        environment.hibernated_at = Some("2026-11-27T12:00:00Z".into());
        environment.hibernate_reason = Some("user".into());
        let manual = cloud_entry(&environment, "", "org-1", None, None);
        assert_eq!(
            state_cell(&manual.list, time::OffsetDateTime::now_utc()),
            "hibernated"
        );
        let json = serde_json::to_value(&manual.list).unwrap();
        assert_eq!(json["state"], "stopped");
        assert_eq!(json["hibernated"], true);
        assert_eq!(json["hibernate_reason"], "user");

        environment.hibernate_reason = Some("idle".into());
        let idle = cloud_entry(&environment, "", "org-1", None, None);
        assert_eq!(
            state_cell(&idle.list, time::OffsetDateTime::now_utc()),
            "hibernated (idle)"
        );

        // A mark left on a non-stopped sandbox is not hibernated.
        environment.state = "running".into();
        let running = cloud_entry(&environment, "", "org-1", None, None);
        assert_eq!(
            state_cell(&running.list, time::OffsetDateTime::now_utc()),
            "running"
        );
        let json = serde_json::to_value(&running.list).unwrap();
        assert!(json.get("hibernated").is_none(), "{json}");
    }

    #[test]
    fn signed_out_or_with_no_organization_ls_names_the_state_and_its_next_step() {
        // #4589: an expected state, one line and one next step, with no
        // Retry and nothing repeated.
        let cloud = |state: &'static str| vec![(Location::Cloud, state)];
        assert_eq!(
            format_environment_inventory(
                &[],
                Some(EnvironmentPlacement::Platform),
                &cloud(super::super::NOT_SIGNED_IN),
                PLAIN
            ),
            "Not signed in.\n\n→ cw login\n"
        );
        assert_eq!(
            format_environment_inventory(
                &[],
                Some(EnvironmentPlacement::Platform),
                &cloud(super::super::NO_ORGANIZATION),
                PLAIN
            ),
            "You're not in an organization yet.\n\n→ cw org create NAME, or `cw org invitations` to accept an invitation\n"
        );
        assert_eq!(
            format_environment_inventory(&[], None, &cloud(super::super::NO_ORGANIZATION), PLAIN),
            "No environments yet.\n  Cloud environments are not listed: you're not in an organization yet \
             (`cw org create NAME` or `cw org invitations`)\n\n→ cw org create NAME, or `cw org \
             invitations` to accept an invitation\n"
        );
        assert_eq!(
            format_environment_inventory(&[], None, &cloud(super::super::NOT_SIGNED_IN), PLAIN),
            "No environments yet.\n  Cloud environments are not listed: not signed in (`cw login`)\n\n→ cw login\n"
        );
        // Not an error: the outcome only fails for a location that could
        // not be listed.
        assert!(inventory_outcome(&[]).is_ok());
    }

    #[test]
    fn a_platform_stop_says_why_in_the_state_cell_and_json() {
        let mut stopped = list("app", "platform", "sandbox", "stopped");
        stopped.stop_reason = Some("user".into());
        assert_eq!(
            state_cell(&stopped, time::OffsetDateTime::now_utc()),
            "stopped"
        );
        for reason in ["idle", "credit", "suspended"] {
            stopped.stop_reason = Some(reason.into());
            assert_eq!(
                state_cell(&stopped, time::OffsetDateTime::now_utc()),
                format!("stopped ({reason})")
            );
            let json = serde_json::to_value(&stopped).unwrap();
            // Scripts reading the state still see the state.
            assert_eq!(json["state"], "stopped");
            assert_eq!(json["stop_reason"], reason);
        }
        stopped.stop_reason = None;
        let quiet = serde_json::to_value(&stopped).unwrap();
        assert!(quiet.get("stop_reason").is_none(), "{quiet}");
    }

    #[test]
    fn ls_surfaces_blocked_session_count_when_nonzero() {
        let app = entry("app", Location::Local, "running");
        let mut r = row(&app, Some(2), NetworkRef::NotAttached);
        r.blocked_session_count = 1;
        let rendered = format_environment_inventory(&[r], None, &[], PLAIN);
        assert!(rendered.contains("2 (1 blocked)"), "{rendered}");
    }

    #[test]
    fn ls_shows_location_state_sessions_and_network_with_the_current_marker() {
        let app = entry("app", Location::Local, "running");
        let review = entry("review", Location::Cloud, "stopped");
        let team = entry("team", Location::Host, "running");
        let rows = [
            row(
                &app,
                Some(1),
                NetworkRef::Attached {
                    mesh: crate::output::MeshPlacement::Cloud,
                    network: "work".into(),
                },
            ),
            row(&review, None, NetworkRef::NotAttached),
            row(&team, None, NetworkRef::NotAttached),
        ];
        assert_eq!(
            format_environment_inventory(&rows, None, &[], PLAIN),
            concat!(
                "  NAME    LOCATION  STATE    SESSIONS     NETWORK\n",
                "› app     local     running  1            cloud:work\n",
                "  review  cloud     stopped  —            —\n",
                "  team    host      running  unavailable  —\n",
                "\n",
                "  › current environment · NETWORK is the saved attachment\n",
                "\n",
                "→ Sessions: cw ls app\n",
            )
        );
        let ascii =
            format_environment_inventory(&rows, None, &[], Style::new(false, Charset::Ascii));
        assert!(ascii.is_ascii(), "{ascii}");
        assert!(ascii.contains("\n> app "));
        let colored =
            format_environment_inventory(&rows, None, &[], Style::new(true, Charset::Unicode));
        assert!(colored.contains("\x1b[36m›\x1b[0m app     local     \x1b[32mrunning\x1b[0m  1"));
        // The header is bold at a terminal, padded as without colour (#4578).
        assert!(
            colored.starts_with(
                "  \x1b[1mNAME\x1b[0m    \x1b[1mLOCATION\x1b[0m  \x1b[1mSTATE\x1b[0m    \x1b[1mSESSIONS\x1b[0m     \x1b[1mNETWORK\x1b[0m\n"
            ),
            "{colored:?}"
        );
    }

    /// A create the platform ended is listed as failed with its age and its
    /// reason, apart from a live environment of the same name (#4482).
    #[test]
    fn ls_marks_a_failed_create_with_its_age_and_says_why() {
        let now = crate::time_util::parse_rfc3339_utc("2026-11-13T14:29:05Z").unwrap();
        let live = entry("web", Location::Cloud, "running");
        let mut failed = entry("web", Location::Cloud, "failed");
        failed.list.id = "failed-id".into();
        failed.list.failed = Some(FailedCreate {
            code: "container_start_failed".into(),
            reason: "The sandbox could not start: container workspace could not start: ErrImagePull\nmore".into(),
            at: "2026-11-13T14:17:05Z".into(),
        });
        let rows = [
            row(&failed, None, NetworkRef::NotAttached),
            row(&live, Some(0), NetworkRef::NotAttached),
        ];
        assert_eq!(
            format_environment_inventory_at(&rows, None, &[], PLAIN, now),
            concat!(
                "  NAME  LOCATION  STATE           SESSIONS  NETWORK\n",
                "  web   cloud     failed 12m ago  —         —\n",
                "  web   cloud     running         0         —\n",
                "\n",
                "! web was not created: The sandbox could not start: container workspace could not start: ErrImagePull\n",
                "  A failed create is already removed. cw ls shows it for a day; cw ls --all keeps it as destroyed.\n",
                "\n",
                "→ Sessions: cw ls web-platform-id\n",
            )
        );
        let json = serde_json::to_value(&rows[0]).unwrap();
        assert_eq!(json["state"], "failed");
        assert_eq!(json["failed"]["code"], "container_start_failed");
        assert_eq!(json["failed"]["at"], "2026-11-13T14:17:05Z");
        assert!(
            serde_json::to_value(&rows[1])
                .unwrap()
                .get("failed")
                .is_none()
        );

        // A long reason is cut in the listing; `cw info` prints all of it.
        failed.list.failed.as_mut().unwrap().reason = "x".repeat(FAILED_REASON_LISTED_CHARS + 1);
        let long = format_environment_inventory_at(
            &[row(&failed, None, NetworkRef::NotAttached)],
            None,
            &[],
            PLAIN,
            now,
        );
        assert!(long.contains(&format!("{}…\n", "x".repeat(FAILED_REASON_LISTED_CHARS))));
        // A failed create has no sessions: a list of nothing else offers none.
        assert!(!long.contains("Sessions:"), "{long}");
    }

    /// A Sandbox that restarted on its own stays `running`, with a note under
    /// the list saying when and why and the command that says more (#5997).
    #[test]
    fn ls_notes_a_restart_nobody_asked_for_under_the_list() {
        let now = crate::time_util::parse_rfc3339_utc("2026-11-22T14:00:00Z").unwrap();
        let restarted = |name: &str, at: &str, cause: &str| {
            let mut sandbox = entry(name, Location::Cloud, "running");
            sandbox.list.restart = super::super::environment::info::UnplannedRestart {
                restarted: true,
                restarted_at: Some(at.into()),
                restart_cause: Some(cause.into()),
            };
            sandbox
        };
        let app = restarted("app", "2026-11-22T12:00:00Z", "runtime_replaced");
        assert_eq!(state_cell(&app.list, now), "running");
        let rows = [row(&app, Some(0), NetworkRef::NotAttached)];
        assert_eq!(
            format_environment_inventory_at(&rows, None, &[], PLAIN, now),
            concat!(
                "  NAME  LOCATION  STATE    SESSIONS  NETWORK\n",
                "› app   cloud     running  0         —\n",
                "\n",
                "  › current environment\n",
                "\n",
                "! app restarted on its own 2 h ago: its runtime was replaced. Programs that were running stopped.\n",
                "→ cw info app\n",
                "\n",
                "→ Sessions: cw ls app\n",
            )
        );
        let json = serde_json::to_value(&rows[0]).unwrap();
        assert_eq!(json["state"], "running");
        assert_eq!(json["restarted"], true);
        assert_eq!(json["restarted_at"], "2026-11-22T12:00:00Z");
        assert_eq!(json["restart_cause"], "runtime_replaced");

        // Several: one note each, and the hint names the first. A cause this
        // `cw` does not know is left out, and `node_lost` states plainly that
        // the workspace disk was lost (#6106).
        let rows = [
            row(
                &restarted("api", "2026-11-22T13:55:00Z", "pod_failed"),
                Some(0),
                NetworkRef::NotAttached,
            ),
            row(
                &restarted("lost", "2026-11-19T14:00:00Z", "node_lost"),
                Some(0),
                NetworkRef::NotAttached,
            ),
            row(
                &restarted("web", "2026-11-19T14:00:00Z", "something_new"),
                Some(0),
                NetworkRef::NotAttached,
            ),
        ];
        let text = format_environment_inventory_at(&rows, None, &[], PLAIN, now);
        assert!(
            text.contains(concat!(
                "\n! api restarted on its own 5 min ago: it stopped unexpectedly. Programs that were running stopped.\n",
                "! lost restarted on its own 3 d ago: the machine it ran on stopped responding, so it moved to another. Its workspace disk and running programs were lost.\n",
                "! web restarted on its own 3 d ago. Programs that were running stopped.\n",
                "→ cw info api\n",
            )),
            "{text}"
        );
        assert_eq!(text.matches("cw info").count(), 1, "{text}");

        // Every known cause has its own `cw ls` note text, and release,
        // platform, connection, and daemon causes never blame credentials or
        // settings (#6105).
        for (cause, phrase, loss) in [
            (
                "pod_failed",
                "it stopped unexpectedly",
                "Programs that were running stopped.",
            ),
            (
                "runtime_replaced",
                "its runtime was replaced",
                "Programs that were running stopped.",
            ),
            (
                "node_lost",
                "the machine it ran on stopped responding, so it moved to another",
                "Its workspace disk and running programs were lost.",
            ),
            (
                "configuration_changed",
                "its credentials or settings changed",
                "Programs that were running stopped.",
            ),
            (
                "platform_release",
                "a platform release updated its runtime",
                "Programs that were running stopped.",
            ),
            (
                "platform_restart",
                "the platform restarted it",
                "Programs that were running stopped.",
            ),
            (
                "connection_changed",
                "a connection changed",
                "Programs that were running stopped.",
            ),
            (
                "daemon_restarted",
                "the environment daemon restarted",
                "Programs that were running stopped.",
            ),
        ] {
            let entry = restarted("app", "2026-11-22T13:55:00Z", cause);
            let single = [row(&entry, Some(0), NetworkRef::NotAttached)];
            let rendered = format_environment_inventory_at(&single, None, &[], PLAIN, now);
            assert!(
                rendered.contains(&format!(
                    "! app restarted on its own 5 min ago: {phrase}. {loss}\n"
                )),
                "{cause}: {rendered}"
            );
            if cause != "configuration_changed" {
                assert!(
                    !rendered.contains("credentials or settings"),
                    "{cause} must not blame credentials or settings: {rendered}"
                );
            }
        }

        // Piped text carries no escapes; at a terminal `!` is the attention status.
        let colored = format_environment_inventory_at(
            &rows,
            None,
            &[],
            Style::new(true, Charset::Unicode),
            now,
        );
        assert!(
            colored.contains(&format!(
                "{} api restarted on its own",
                Style::new(true, Charset::Unicode).status(Status::Attention)
            )),
            "{colored:?}"
        );
        assert!(!text.contains('\x1b'));
    }

    #[test]
    fn ls_empty_and_unconfigured_states_are_explicit() {
        assert_eq!(
            format_environment_inventory(&[], None, &[], PLAIN),
            "No environments yet.\n\n→ cw run claude\n"
        );
        assert_eq!(
            format_environment_inventory(&[], Some(EnvironmentPlacement::Local), &[], PLAIN),
            "No local environments yet.\n\n→ cw --local run claude\n"
        );
        assert_eq!(
            format_environment_inventory(
                &[],
                None,
                &[(Location::Cloud, super::super::NOT_SIGNED_IN)],
                PLAIN
            ),
            "No environments yet.\n  Cloud environments are not listed: not signed in (`cw login`)\n\n→ cw login\n"
        );
        let review = entry("review", Location::Cloud, "stopped");
        let mut duplicate = entry("review", Location::Local, "stopped");
        duplicate.list.selected = false;
        let text = format_environment_inventory(
            &[
                row(&duplicate, None, NetworkRef::NotAttached),
                row(&review, None, NetworkRef::NotAttached),
            ],
            None,
            &[],
            PLAIN,
        );
        assert!(
            !text.contains("NETWORK is the saved attachment"),
            "no row shows a network, so the NETWORK footnote should be omitted:\n{text}"
        );
        assert!(
            text.ends_with("→ Sessions: cw ls review-local-id\n"),
            "{text}"
        );
        // When a row is neither selected nor attached to a network, a signed-out
        // cloud note still appears cleanly separated from the table.
        let signed_out_with_local = format_environment_inventory(
            &[row(&duplicate, None, NetworkRef::NotAttached)],
            None,
            &[(Location::Cloud, super::super::NOT_SIGNED_IN)],
            PLAIN,
        );
        assert_eq!(
            signed_out_with_local,
            concat!(
                "  NAME    LOCATION  STATE    SESSIONS  NETWORK\n",
                "  review  local     stopped  —         —\n",
                "\n",
                "  Cloud environments are not listed: not signed in (`cw login`)\n",
                "\n",
                "→ Sessions: cw ls review\n",
            )
        );
    }

    #[test]
    fn ls_keeps_its_json_fields_and_fails_only_for_an_unlisted_location() {
        let app = entry("app", Location::Local, "running");
        let json = serde_json::to_value(row(&app, Some(2), NetworkRef::NotAttached)).unwrap();
        let mut fields: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        let mut expected = [
            "type",
            "name",
            "placement",
            "selected",
            "state",
            "daemon_health",
            "id",
            "environment_id",
            "environment",
            "running",
            "sessions",
            "session_count",
            "error",
            "labels",
        ];
        expected.sort_unstable();
        assert_eq!(fields, expected);
        assert_eq!(json["labels"], serde_json::json!({"team": "search"}));
        inventory_outcome(&[]).unwrap();
        assert_eq!(
            inventory_outcome(&[(Location::Cloud, "unavailable")])
                .unwrap_err()
                .to_string(),
            "environment inventory is partial: cloud environments could not be listed"
        );
        assert_eq!(
            inventory_outcome(&[(Location::Local, "supervisor"), (Location::Cloud, "server")])
                .unwrap_err()
                .to_string(),
            "environment inventory is partial: local VMs and cloud environments could not be listed"
        );
        assert_eq!(
            format_unavailable(&[(Location::Cloud, "connection closed")], &[], true, PLAIN),
            "! Cloud environments could not be listed: connection closed\n  The results above are complete for the other locations.\n→ Retry: cw --cloud ls\n"
        );
        // A supervisor this cw cannot verify refuses every retry the same
        // way: its recovery replaces the retry (#3548).
        assert_eq!(
            format_unavailable(
                &[
                    (
                        Location::Local,
                        "they are served by a cw this one cannot verify"
                    ),
                    (Location::Cloud, "connection closed")
                ],
                &[(Location::Local, "End it with `kill 7`".to_owned())],
                false,
                PLAIN
            ),
            "! Local VMs could not be listed: they are served by a cw this one cannot verify\n! Cloud environments could not be listed: connection closed\n→ End it with `kill 7`\n→ Retry: cw --cloud ls\n"
        );
        assert_eq!(inventory_target(&app.list).target_ref, "app");
        assert_eq!(
            inventory_target(&entry("r", Location::Cloud, "running").list).kind,
            "env"
        );
        assert_eq!(
            inventory_target(&entry("h", Location::Host, "running").list).kind,
            "host"
        );
    }

    #[test]
    fn the_state_filter_and_order_are_stable() {
        let inventory = EnvironmentInventory {
            entries: vec![
                entry("b", Location::Cloud, "running"),
                entry("a", Location::Cloud, "stopped"),
                entry("b", Location::Local, "Running"),
            ],
            locations: Vec::new(),
            recoveries: Vec::new(),
            trace_ids: Vec::new(),
        }
        .finish(Some("running"));
        let order: Vec<(&str, Location)> = inventory
            .entries
            .iter()
            .map(|entry| (entry.name(), entry.location))
            .collect();
        assert_eq!(order, [("b", Location::Local), ("b", Location::Cloud)]);
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn a_hibernated_local_vm_says_so_in_the_state_cell_and_json() {
        use codewire_local_vmm::control::v1::{Environment as LocalEnv, EnvironmentState};
        let env = LocalEnv {
            id: "11111111-1111-4111-8111-111111111111".into(),
            name: "nap".into(),
            state: EnvironmentState::Stopped as i32,
            hibernated_at_unix_ms: 1_764_300_000_000,
            hibernate_reason: "idle".into(),
            ..Default::default()
        };
        let entry = local_entry(&env, None);
        assert!(entry.list.hibernated);
        assert_eq!(entry.list.hibernate_reason.as_deref(), Some("idle"));
        assert_eq!(
            state_cell(&entry.list, time::OffsetDateTime::now_utc()),
            "hibernated (idle)"
        );
        let json = serde_json::to_value(&entry.list).unwrap();
        assert_eq!(json["state"], "stopped");
        assert_eq!(json["hibernated"], true);
        assert_eq!(json["hibernate_reason"], "idle");
    }

    #[test]
    fn inventory_table_shows_region_column_when_cloud_rows_carry_region() {
        let mut us_entry = entry("us-app", Location::Cloud, "running");
        us_entry.list.region = Some("us".to_owned());
        let us_row = row(&us_entry, Some(1), NetworkRef::NotAttached);
        let local_entry = entry("local-app", Location::Local, "running");
        let local_row = row(&local_entry, Some(0), NetworkRef::NotAttached);
        let rendered = format_environment_inventory(&[us_row, local_row], None, &[], PLAIN);
        assert!(
            rendered.contains("NAME")
                && rendered.contains("LOCATION")
                && rendered.contains("REGION")
                && rendered.contains("STATE"),
            "expected REGION column in header:\n{rendered}"
        );
        assert!(
            rendered.contains("us-app") && rendered.contains("  us  "),
            "expected us region cell:\n{rendered}"
        );
    }

    #[test]
    fn inventory_options_listing_wires_region_and_skips_hosts() {
        let args = EnvListArgs {
            environment_type: None,
            state: None,
            labels: Default::default(),
            region: Some("us".to_owned()),
            all: false,
            output: OutputFormat::Text,
        };
        let options = InventoryOptions::listing(&args);
        assert_eq!(options.region.as_deref(), Some("us"));
        assert!(!options.hosts);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cloud_listing_over_sandbox_socket_uses_self_org_id_without_list_organizations() {
        use axum::Router;
        use axum::routing::get;
        use codewire_proto::codewire::v1 as proto;
        use connectrpc::{RequestContext, handler_fn};
        use tokio::net::UnixListener;

        use crate::sandbox_api_client::SandboxSelfContext;

        let org_id = "org-spawn-list-1".to_owned();
        let child_id = "33333333-3333-4333-8333-333333333333".to_owned();
        let org_for_self = org_id.clone();
        let org_for_list = org_id.clone();
        let child_for_list = child_id.clone();

        let connect_router = connectrpc::Router::new().route(
            "codewire.v1.EnvironmentService",
            "ListEnvironments",
            handler_fn(
                move |_ctx: RequestContext, req: proto::ListEnvironmentsRequest| {
                    let org = org_for_list.clone();
                    let child = child_for_list.clone();
                    async move {
                        assert_eq!(req.org_id, org);
                        connectrpc::Response::ok(proto::ListEnvironmentsResponse {
                            environments: vec![proto::Environment {
                                id: child,
                                org_id: org,
                                r#type: "sandbox".into(),
                                name: "spawned-child".into(),
                                state: proto::EnvironmentState::Running.into(),
                                isolation_tier: proto::IsolationTier::Standard.into(),
                                ..Default::default()
                            }],
                            ..Default::default()
                        })
                    }
                },
            ),
        );
        // Intentionally do NOT mount ListOrganizations: any call to it returns 404.
        let connect_service = connectrpc::ConnectRpcService::new(connect_router);
        let app = Router::new()
            .route(
                codewire_daemon_proto::SANDBOX_API_SELF_PATH,
                get(move || {
                    let org = org_for_self.clone();
                    async move {
                        axum::Json(SandboxSelfContext {
                            environment_id: "11111111-1111-4111-8111-111111111111".into(),
                            environment_name: Some("parent-sandbox".into()),
                            org_id: org,
                            server_url: "https://codewire.sh".into(),
                            capabilities: vec!["self-read".into(), "sandbox:spawn".into()],
                        })
                    }
                }),
            )
            .route_service(
                "/codewire.v1.EnvironmentService/ListEnvironments",
                connect_service,
            );

        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("cw-api.sock");
        let listener = UnixListener::bind(&sock).expect("bind sock");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        let platform = config::ResolvedPlatformConfig::static_token(
            "http://localhost",
            String::new(),
            false,
            None,
        )
        .with_sandbox_api_socket(Some(sock));
        let args = EnvListArgs {
            environment_type: None,
            state: None,
            labels: Default::default(),
            region: None,
            all: false,
            output: OutputFormat::Text,
        };
        let listing = cloud_listing(&platform, &InventoryOptions::listing(&args))
            .await
            .expect(
                "cloud_listing over sandbox socket should resolve org from /_codewire/sandbox/self",
            );
        assert_eq!(listing.organization_id, org_id);
        assert_eq!(listing.environments.len(), 1);
        assert_eq!(listing.environments[0].0.id, child_id);
        assert_eq!(
            listing.environments[0].0.name.as_deref(),
            Some("spawned-child")
        );

        server.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cloud_listing_over_sandbox_socket_without_spawn_refuses_cleanly() {
        use axum::Router;
        use axum::routing::get;
        use tokio::net::UnixListener;

        use crate::sandbox_api_client::SandboxSelfContext;

        // Intentionally do NOT mount ListOrganizations or ListEnvironments.
        let app = Router::new().route(
            codewire_daemon_proto::SANDBOX_API_SELF_PATH,
            get(|| async {
                axum::Json(SandboxSelfContext {
                    environment_id: "11111111-1111-4111-8111-111111111111".into(),
                    environment_name: Some("mesh-agent".into()),
                    org_id: "org-mesh-1".into(),
                    server_url: "https://codewire.sh".into(),
                    capabilities: vec!["self-read".into(), "mesh-message".into()],
                })
            }),
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("cw-api.sock");
        let listener = UnixListener::bind(&sock).expect("bind sock");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        let platform = config::ResolvedPlatformConfig::static_token(
            "http://localhost",
            String::new(),
            false,
            None,
        )
        .with_sandbox_api_socket(Some(sock));
        let args = EnvListArgs {
            environment_type: None,
            state: None,
            labels: Default::default(),
            region: None,
            all: false,
            output: OutputFormat::Text,
        };
        let err = cloud_listing(&platform, &InventoryOptions::listing(&args))
            .await
            .expect_err("sandbox without sandbox:spawn should refuse cw ls cleanly");
        let rendered = crate::error_report::render(
            &err,
            crate::output::Style::new(false, crate::output::Charset::Unicode),
        );
        assert!(
            !rendered.contains("404") && !rendered.contains("List orgs"),
            "unexpected raw 404/list-orgs error: {rendered}"
        );
        for expected in ["cw network nodes", "cw msg", "cw inbox"] {
            assert!(
                rendered.contains(expected),
                "expected `{expected}` hint in refusal: {rendered}"
            );
        }

        server.abort();
    }

    #[tokio::test]
    async fn cloud_listing_with_cwsb_token_refuses_cleanly_without_list_orgs() {
        let platform = config::ResolvedPlatformConfig::static_token(
            "http://127.0.0.1:1",
            "cwsb_test_token_payload.sig".to_owned(),
            false,
            None,
        );
        let args = EnvListArgs {
            environment_type: None,
            state: None,
            labels: Default::default(),
            region: None,
            all: false,
            output: OutputFormat::Text,
        };
        let err = cloud_listing(&platform, &InventoryOptions::listing(&args))
            .await
            .expect_err("cwsb_ token should refuse cw ls before contacting ListOrganizations");
        let rendered = crate::error_report::render(
            &err,
            crate::output::Style::new(false, crate::output::Charset::Unicode),
        );
        assert!(
            !rendered.contains("404") && !rendered.contains("List orgs"),
            "unexpected raw 404/list-orgs error: {rendered}"
        );
        for expected in ["cw network nodes", "cw msg", "cw inbox"] {
            assert!(
                rendered.contains(expected),
                "expected `{expected}` hint in refusal: {rendered}"
            );
        }
    }

    #[test]
    fn env_info_text_displays_region_when_present() {
        let env = Environment {
            id: "env-us-1".to_owned(),
            name: Some("us-box".to_owned()),
            environment_type: "sandbox".to_owned(),
            state: "running".to_owned(),
            region: Some("us".to_owned()),
            ..Default::default()
        };
        let text = super::environment::info::format_env_info_text(&env);
        assert!(
            text.contains("Region:        us\n"),
            "expected Region line in cw info:\n{text}"
        );
    }
}
