//! `POST /organizations/{org_id}/environments` (#38 slice 3) — port of
//! `createEnvironment` in environment_routes.go plus the preset /
//! insert helpers from environment_db.go.
//!
//! Environment intent has one authority: [`codewire_project::ProjectSpec`].
//! Presets and saved repository configuration may fill omitted canonical
//! fields, but no parallel setup representation is accepted or persisted.

use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::StatusCode;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::{
    OrganizationMutationLeaseHandle, OrganizationRuntimeMutationError,
    run_deferred_organization_runtime_mutation_with_lease,
};
use codewire_server_core::{AppError, AppResult};
use sqlx::{PgPool, Row};

use super::ApiState;
use super::environments::{
    ENV_SELECT_COLS, ENV_SELECT_JOINS, Environment, OrgQuota, coded, format_time, scan_environment,
    shutdown_deadline_string,
};
use crate::confidential_storage::require_confidential_access;
use crate::egress::confidential_hold;
use crate::repository_mount::validate_repository_mounts;
use crate::runtime::Isolation;
use crate::worker::create::SandboxWorkerCfg;

pub(crate) mod admission_cache;
pub(crate) mod environment_name;
pub mod mesh_admission;
mod metal_v2;
mod rate_limits;
pub(crate) mod timing;
pub(crate) mod wirevm;
#[cfg(test)]
use rate_limits::load_create_org_admission_context;
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use rate_limits::{take_create_limits, take_start_limit};

pub(crate) fn invalidate_preset_cache(preset_id: &str) {
    if let Some(cache) = admission_cache::global_preset_l1_cache() {
        cache.invalidate_preset(preset_id);
    }
}

/// Confidential volumes keep their own, smaller limit: the guest-encrypted
/// raw-block profile is sized at create and never expands. A confidential
/// create that names no disk gets exactly this.
const CONFIDENTIAL_PERSISTENT_VOLUME_MAX_GIB: u64 =
    codewire_project::compute_defaults::CONFIDENTIAL_MAX_DISK_GIB;

/// The largest workspace disk a hosted create or resize accepts. The canonical
/// project format admits more, so a local VM or a saved document is not limited
/// by it; only a hosted environment is.
pub(crate) const HOSTED_DISK_MAX_GIB: u64 = codewire_project::compute_defaults::HOSTED_MAX_DISK_GIB;

/// The refusal of a hosted disk over [`HOSTED_DISK_MAX_GIB`], shared by
/// create and resize so both name the same code and limit.
pub(crate) fn hosted_disk_limit_exceeded(field: &str, disk_gib: u64) -> AppError {
    super::environments::coded_owned(
        StatusCode::BAD_REQUEST,
        "disk_limit_exceeded",
        format!(
            "{field} is {disk_gib} GiB; a hosted workspace disk is at most {HOSTED_DISK_MAX_GIB} GiB"
        ),
    )
}

// ── Shared body types (environment_types.go) ────────────────────────────

/// Raw import specification carried on `CreateEnvironmentRequest` before
/// effective disk size and isolation tier validation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CreateImportSpec {
    pub archive_sha256: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub entry_count: u32,
    pub include_home: bool,
    pub source_arch: String,
}

/// Placement envelope plus the sole canonical workspace configuration.
#[derive(Debug, Clone, Default)]
pub struct CreateEnvironmentBody {
    pub preset_id: Option<String>,
    pub name: Option<String>,
    pub ttl_seconds: Option<i32>,
    /// Its own idle stop in seconds, 0 for off; `None` takes the default
    /// (#3384). Never part of `project_spec`.
    pub idle_stop_seconds: Option<i32>,
    /// Its own idle suspend in seconds, 0 for off; `None` takes its
    /// snapshot's, else off (#5529). Refused off `standard`.
    pub idle_suspend_seconds: Option<i32>,
    /// Its own idle hibernate in seconds, 0 for off; `None` takes its
    /// snapshot's, else off (#6647). Refused off `standard`, or when
    /// `<= idle_suspend_seconds`.
    pub idle_hibernate_seconds: Option<i32>,
    pub isolation_tier: String,
    /// Per-VM Reserved (1:1) CPU reservation opt-in (#7982).
    pub dedicated_cpu: bool,
    /// Per-sandbox hosted Metal V2 nested KVM opt-in (#9010).
    pub nested_kvm: bool,
    /// Optional per-sandbox cumulative spend ceiling in nano-USD (#9014).
    pub max_cost_nano_usd: Option<i64>,
    /// Action taken when cumulative spend reaches `max_cost_nano_usd`:
    /// `"stop"` (default) or `"hibernate"` (#9014).
    pub budget_action: Option<String>,
    pub project_spec: codewire_project::ProjectSpec,
    pub expected_profile_revision: Option<u64>,
    pub confirm_personal_credentials: bool,
    pub confirm_personal_secrets: bool,
    /// The credential that gave those confirmations, from the request's
    /// authentication, never its body.
    pub confirmed_with: codewire_platform_credentials::ConfirmedWith,
    pub omit_application_previews: bool,
    /// The hosted Mesh network to join, by name, in the environment's
    /// organization. The creating user is recorded as the one who attached
    /// it; Mesh admits the node only while they are a member of the network.
    pub network: Option<String>,
    /// Optional per-environment Mesh peer-access cap (`ports`, `managed`,
    /// `commands`). Only valid when `network` is set; cannot widen above the
    /// network's policy.
    pub network_access: Option<String>,
    /// The single caller credential from the incoming request, used only to
    /// verify `network` membership against Mesh before writing anything.
    pub mesh_credential: Option<mesh_admission::PresentedMeshCredential>,
    /// The hosted disk snapshot to start from. The caller must have created it
    /// in this organization; the workspace disk is restored from it.
    pub source_snapshot_id: Option<String>,
    /// The enrolled host to run on, by name or ID; absent runs on the
    /// deployment's own runtime (#3609).
    pub placement_host: Option<String>,
    /// Optional execution region (`eu`, `us`, ...) (#7668). Mutually exclusive
    /// with `placement_host`.
    pub region: Option<String>,
    /// The client's ID for this create; a retry with it returns the first
    /// create's environment (#3609, design §6).
    pub request_id: Option<String>,
    /// The network policy to select (#4000); none is `open`, the default.
    pub network_policy: Option<String>,
    /// Managed Tailscale / Headscale attachment (#5741).
    pub tailscale: Option<super::tailscale_connections::CreateEnvironmentTailscaleInput>,
    /// Its labels. A create from a snapshot takes only these.
    pub labels: super::environment_labels::Labels,
    /// Sandbox visibility (`private` or `organization`).
    pub visibility: super::environments::EnvironmentVisibility,
    /// XFCE desktop wallpaper mode (`anime` or `black`).
    pub desktop_wallpaper: super::environments::EnvironmentDesktopWallpaper,
    /// Optional opt-in build cache scope (`user`, `shared`, or `shared/<slug>`).
    /// `None` preserves default isolated `sandbox/<id>` write scope (#8387).
    pub cache_scope: Option<String>,
    /// Phase 2 opt-in `sandbox:spawn` ancestry and bounds (#7192).
    pub spawn: super::spawn::SpawnConfig,
    pub inline_created_audit: Option<inline_warm::PendingCreatedAudit>,
    /// Internal-only: when true, inline direct warm create targets a
    /// `preload: "browser"` warm pool (`BrowserSessionService` only, #7566).
    pub prewarm_browser: bool,
    /// Optional opt-in runtime profile override (only `metal-v2` is accepted,
    /// org-gated and fail-closed when `MetalDriver` is unconfigured, #8109).
    pub runtime_profile: Option<String>,
    /// Optional local-to-cloud VM archive import specification
    /// (`docs/journeys/local-vm-export.md`).
    pub import_spec: Option<CreateImportSpec>,
    /// Optional persistent volumes to attach as extra `virtio-blk` ext4 mounts
    /// (Metal V2 standard isolation only).
    pub volumes: Vec<super::volumes::EnvironmentVolumeMountInput>,
}

/// Mirrors `api.Preset` (the slice the create flow consumes).
#[derive(Debug, Clone, Default)]
pub struct Preset {
    pub id: String,
    pub name: String,
    pub org_id: Option<String>,
    pub official: bool,
    pub default_ttl_seconds: Option<i32>,
    pub project_spec: codewire_project::ProjectSpec,
    /// `(image_ref, sandbox_template_name)` loaded with the preset row.
    pub sandbox_template_config: Option<(String, String)>,
}

#[derive(sqlx::FromRow)]
struct PresetRow {
    id: String,
    name: String,
    org_id: Option<String>,
    official: bool,
    default_ttl_seconds: Option<i32>,
    project_spec: serde_json::Value,
    template_image_ref: Option<String>,
    template_base: Option<String>,
}

impl PresetRow {
    fn into_preset(self) -> anyhow::Result<Preset> {
        if !preset_scope_is_well_formed(self.org_id.as_deref(), self.official) {
            anyhow::bail!("preset scope is invalid");
        }
        let project_spec: codewire_project::ProjectSpec = serde_json::from_value(self.project_spec)
            .map_err(|error| anyhow::anyhow!("decode preset project_spec: {error}"))?;
        project_spec
            .validate()
            .map_err(|error| anyhow::anyhow!("invalid preset project_spec: {error}"))?;
        Ok(Preset {
            id: self.id,
            name: self.name,
            org_id: self.org_id,
            official: self.official,
            default_ttl_seconds: self.default_ttl_seconds,
            project_spec,
            sandbox_template_config: self.template_image_ref.zip(self.template_base),
        })
    }
}

pub(crate) fn preset_scope_is_well_formed(org_id: Option<&str>, official: bool) -> bool {
    official == org_id.is_none()
}

pub(crate) fn preset_is_visible_to_org(
    preset_org_id: Option<&str>,
    official: bool,
    requested_org_id: &str,
) -> bool {
    preset_scope_is_well_formed(preset_org_id, official)
        && (preset_org_id == Some(requested_org_id) || official)
}

fn secret_source_selection(project: bool, organization: bool, user: bool) -> AppResult<()> {
    let field = if project {
        Some("secrets.project")
    } else if organization {
        Some("secrets.organization")
    } else if user {
        Some("secrets.user")
    } else {
        None
    };
    let Some(field) = field else {
        return Ok(());
    };
    Err(super::environments::coded_owned(
        StatusCode::BAD_REQUEST,
        "secret_delivery_pending",
        format!(
            "application-secret source {field} is not yet available for platform environment delivery"
        ),
    ))
}

/// Stored defaults cannot select application-secret authority. Explicit create
/// requests are resolved and admitted transactionally after the environment row
/// is inserted.
pub(crate) fn ensure_no_secret_delivery(spec: &codewire_project::ProjectSpec) -> AppResult<()> {
    secret_source_selection(
        !spec.secrets.project.is_empty() || !spec.secrets.environment.is_empty(),
        spec.secrets.organization,
        spec.secrets.user.is_some(),
    )
}

fn ensure_no_preset_secret_delivery(preset: &Preset) -> AppResult<()> {
    ensure_no_secret_delivery(&preset.project_spec)
}

/// Validate the one canonical request representation.
pub(crate) fn apply_project_spec_defaults(body: &mut CreateEnvironmentBody) -> AppResult<()> {
    if body.omit_application_previews && !body.project_spec.application_ports.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "conflicting_preview_selection",
            "omit_application_previews requires an empty application_ports list",
        ));
    }
    body.project_spec
        .ensure_platform_compatible()
        .map_err(invalid_project_spec)?;
    if body
        .expected_profile_revision
        .is_some_and(|revision| revision == 0 || revision > i64::MAX as u64)
        || (body.project_spec.credentials.is_none() && body.expected_profile_revision.is_some())
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_profile_revision",
            "profile revision requires a selected credential profile and a positive revision",
        ));
    }
    if body
        .preset_id
        .as_deref()
        .is_some_and(|preset_id| preset_id.trim().is_empty())
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_preset_selection",
            "preset_id must be non-empty when provided",
        ));
    }
    if body.preset_id.is_some() && !body.project_spec.preset.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_preset_selection",
            "preset_id and project_spec.preset are mutually exclusive",
        ));
    }
    Ok(())
}

/// Fill omitted canonical fields without creating a second representation.
/// The first argument is the explicit request and therefore wins.
pub(crate) fn merge_project_spec_defaults(
    explicit: &mut codewire_project::ProjectSpec,
    defaults: &codewire_project::ProjectSpec,
) -> AppResult<()> {
    explicit.validate().map_err(invalid_project_spec)?;
    defaults.validate().map_err(invalid_project_spec)?;
    let explicit_repositories_were_empty = explicit.repositories.is_empty();
    if explicit.preset.is_empty() {
        explicit.preset = defaults.preset.clone();
    }
    if explicit.image.is_empty() {
        explicit.image = defaults.image.clone();
    }
    if explicit_repositories_were_empty {
        explicit.repositories = defaults.repositories.clone();
        explicit.working_directory = defaults.working_directory.clone();
    }
    if explicit.install_command.is_empty() {
        explicit.install_command = defaults.install_command.clone();
    }
    if explicit.startup_script.is_empty() {
        explicit.startup_script = defaults.startup_script.clone();
    }
    if explicit.environment.is_empty() {
        explicit.environment = defaults.environment.clone();
    }
    if explicit.skills.is_empty() {
        explicit.skills = defaults.skills.clone();
    }
    if explicit.application_ports.is_empty() {
        explicit.application_ports = defaults.application_ports.clone();
    }
    if explicit.resources.cpu_millicores.is_none() {
        explicit.resources.cpu_millicores = defaults.resources.cpu_millicores;
    }
    if explicit.resources.memory_mib.is_none() {
        explicit.resources.memory_mib = defaults.resources.memory_mib;
    }
    if explicit.resources.disk_gib.is_none() {
        explicit.resources.disk_gib = defaults.resources.disk_gib;
    }
    if explicit.cache_scope.is_none() {
        explicit.cache_scope = defaults.cache_scope.clone();
    }
    if explicit.vmm.is_none() {
        explicit.vmm = defaults.vmm.clone();
    }
    // Secret sources and provider capability are authority, not convenience
    // defaults. Detection, repository configuration, and presets may fill
    // workload configuration, but only the explicit environment request may
    // select stored-secret sources or a credential profile. Omission therefore
    // remains no secret selection and no provider capability.
    explicit.validate().map_err(invalid_project_spec)
}

pub(crate) fn merge_environment_defaults(
    body: &mut CreateEnvironmentBody,
    defaults: &codewire_project::ProjectSpec,
) -> AppResult<()> {
    if body.omit_application_previews {
        // Suppress only preview defaults. Other workload defaults and explicit
        // provider/application-secret selection rules remain unchanged.
        let mut defaults = defaults.clone();
        defaults.application_ports.clear();
        merge_project_spec_defaults(&mut body.project_spec, &defaults)
    } else {
        merge_project_spec_defaults(&mut body.project_spec, defaults)
    }
}

pub(crate) fn ensure_current_platform_runtime_support(
    body: &CreateEnvironmentBody,
) -> AppResult<()> {
    let spec = &body.project_spec;
    if !spec.image.is_empty() {
        codewire_project::validate_oci_image_ref(&spec.image).map_err(|error| {
            super::environments::coded_owned(
                StatusCode::BAD_REQUEST,
                "invalid_project_spec",
                error.to_string(),
            )
        })?;
    }
    super::ports::validate_application_previews(spec)?;
    for repository in &spec.repositories {
        if codewire_project::parse_repository_ssh_host(&repository.source)
            .map_err(invalid_project_spec)?
            .is_some()
            && spec.credentials.is_none()
        {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "repository_credentials_required",
                "SSH repository checkout requires an explicitly selected credential profile containing an SSH identity",
            ));
        }
    }
    let pending = if spec
        .repositories
        .iter()
        .any(|repository| !repository.revision.is_empty())
    {
        Some("repositories.revision")
    } else if spec
        .skills
        .iter()
        .any(|skill| skill.source != codewire_project::SkillSource::Repository)
    {
        Some("skills")
    } else {
        let destinations = codewire_project::validate_repository_destinations(
            spec.repositories
                .iter()
                .map(|repository| (repository.source.as_str(), repository.destination.as_str())),
        )
        .map_err(invalid_project_spec)?;
        if !spec.skills.is_empty() {
            codewire_orchestration_worker::worker::setup::skills::plan_hosted_repository_skills(
                &spec.skills,
                &destinations,
                &spec.working_directory,
            )
            .map_err(|error| {
                super::environments::coded_owned(
                    StatusCode::BAD_REQUEST,
                    "invalid_project_spec",
                    error.to_string(),
                )
            })?;
        }
        let current_working_directory = match destinations.as_slice() {
            [destination] => destination.as_str(),
            _ => "/workspace",
        };
        (spec.working_directory != current_working_directory).then_some("working_directory")
    };
    if let Some(field) = pending {
        return Err(super::environments::coded_owned(
            StatusCode::BAD_REQUEST,
            "project_feature_pending",
            format!(
                "project field {field} is represented but is not executable by the current platform workspace runtime"
            ),
        ));
    }
    Ok(())
}

fn invalid_project_spec(error: codewire_project::ProjectError) -> AppError {
    super::environments::coded_owned(
        StatusCode::BAD_REQUEST,
        "invalid_project_spec",
        error.to_string(),
    )
}

pub(crate) fn repository_analysis_pending() -> AppError {
    coded(
        StatusCode::BAD_REQUEST,
        "project_feature_pending",
        "automatic repository analysis is not available yet; pass --preset SLUG or --image IMAGE with the repository",
    )
}

fn validate_environment_repository_mounts(
    repositories: &[codewire_project::RepositorySpec],
) -> AppResult<()> {
    validate_repository_mounts(
        repositories
            .iter()
            .map(|repo| (repo.source.as_str(), repo.destination.as_str())),
    )
    .map(|_| ())
    .map_err(|error| {
        super::environments::coded_owned(
            StatusCode::BAD_REQUEST,
            "invalid_repo_mount_path",
            error.to_string(),
        )
    })
}

/// A repository at /workspace itself needs a workspace that starts empty
/// (#4027): a standard-tier `standard` or `commodity` workspace, whose
/// `/workspace` is its disk's empty `workspace/` folder (#4026, #5602).
/// Anywhere else /workspace holds the home's files, and the setup worker never
/// cleans it; a confidential workspace gets the layout with #4093.
fn validate_workspace_root_repository(
    repositories: &[codewire_project::RepositorySpec],
    isolation_tier: &str,
    runtime_profile: &str,
) -> AppResult<()> {
    let at_root = repositories
        .iter()
        .any(|repository| repository.destination == codewire_project::WORKSPACE_ROOT);
    let empty_workspace = isolation_tier == "standard"
        && matches!(
            runtime_profile.trim(),
            crate::sandbox::template::RUNTIME_PROFILE_STANDARD
                | crate::sandbox::template::RUNTIME_PROFILE_COMMODITY
        );
    if !at_root || empty_workspace {
        return Ok(());
    }
    Err(coded(
        StatusCode::BAD_REQUEST,
        "workspace_root_repository_unavailable",
        "a repository at /workspace needs an empty workspace, which this environment does not have; choose a destination below /workspace",
    ))
}

fn validate_environment_resources(
    cpu_millicores: Option<u32>,
    memory_mib: Option<u64>,
    disk_gib: Option<u64>,
    ttl_seconds: Option<i32>,
) -> AppResult<()> {
    if cpu_millicores == Some(0) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_resources",
            "project_spec.resources.cpu_millicores must be greater than zero",
        ));
    }
    if memory_mib == Some(0) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_resources",
            "project_spec.resources.memory_mib must be greater than zero",
        ));
    }
    if disk_gib == Some(0) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_resources",
            "project_spec.resources.disk_gib must be greater than zero",
        ));
    }
    if let Some(disk_gib) = disk_gib.filter(|disk_gib| *disk_gib > HOSTED_DISK_MAX_GIB) {
        return Err(hosted_disk_limit_exceeded(
            "project_spec.resources.disk_gib",
            disk_gib,
        ));
    }
    if ttl_seconds.is_some_and(|value| value <= 0) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_resources",
            "ttl_seconds must be greater than zero",
        ));
    }
    Ok(())
}

fn validate_confidential_storage_size(isolation_tier: &str, disk_gib: u64) -> AppResult<()> {
    if isolation_tier == "confidential" && disk_gib > CONFIDENTIAL_PERSISTENT_VOLUME_MAX_GIB {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            codewire_server_core::connect_error::RefusalReason::ConfidentialDiskLimitExceeded
                .as_coded_str(),
            "confidential persistent volumes currently support at most 50 GiB",
        ));
    }
    Ok(())
}

/// The isolation tier a create names, standard when it names none. A tier
/// held while hosted egress is on is refused here, before anything is
/// recorded ([`confidential_hold`]).
fn validate_dedicated_cpu(
    dedicated_cpu: bool,
    has_placement_host: bool,
    isolation_tier: &str,
    reserved_cpu_plan_allowed: bool,
) -> AppResult<()> {
    if !dedicated_cpu {
        return Ok(());
    }
    if has_placement_host {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_dedicated_cpu",
            "reserved CPU is only supported on hosted cloud VMs, not enrolled hosts",
        ));
    }
    if isolation_tier != "standard" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_dedicated_cpu",
            "reserved CPU is only configurable with standard isolation",
        ));
    }
    if !reserved_cpu_plan_allowed {
        return Err(coded(
            StatusCode::PRECONDITION_FAILED,
            codewire_server_core::connect_error::RefusalReason::ReservedCpuPlanRequired
                .as_coded_str(),
            "Reserved CPU requires a Pro, Max, or Ultra plan",
        ));
    }
    Ok(())
}

/// Authoritative per-sandbox hosted nested KVM gate (#9010).
///
/// Checked before billing so unapproved organizations fail closed with
/// `nested_kvm_access_required` and an actionable hint pointing to the
/// Dashboard and CLI request flow.
fn validate_nested_kvm(
    nested_kvm: bool,
    has_placement_host: bool,
    isolation_tier: &str,
    org_active: bool,
    org_nested_kvm_enabled: bool,
) -> AppResult<()> {
    if !nested_kvm {
        return Ok(());
    }
    if has_placement_host {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_nested_kvm",
            "nested KVM is only supported on hosted cloud VMs, not enrolled hosts",
        ));
    }
    if isolation_tier != "standard" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_nested_kvm",
            "nested KVM is only supported with standard isolation",
        ));
    }
    if !(org_active && org_nested_kvm_enabled) {
        return Err(coded(
            StatusCode::PRECONDITION_FAILED,
            codewire_server_core::connect_error::RefusalReason::NestedKvmAccessRequired
                .as_coded_str(),
            "Nested KVM access is not enabled for this organization",
        ));
    }
    Ok(())
}

fn create_isolation_tier(
    body: &CreateEnvironmentBody,
    sandbox_cfg: &SandboxWorkerCfg,
) -> AppResult<&'static str> {
    match body.isolation_tier.trim() {
        "" | "standard" => Ok("standard"),
        "confidential" => {
            confidential_hold::check(sandbox_cfg, Isolation::Confidential)?;
            Ok("confidential")
        }
        "gvisor" => Ok("gvisor"),
        _ => Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_isolation_tier",
            "isolation_tier must be standard, gvisor, or confidential",
        )),
    }
}

/// Authoritative product gate for gVisor environment creation (#6935).
///
/// Checked only on create so opting an organization back out preserves existing
/// `gvisor` environments. Requires hosted egress and the organization's
/// `gvisor_environments_enabled` flag, refusing with `failed_precondition`
/// (`412 Precondition Failed`) when either is off.
#[cfg(test)]
pub(crate) async fn require_gvisor_access<'e>(
    executor: impl sqlx::PgExecutor<'e>,
    sandbox_cfg: &SandboxWorkerCfg,
    user: &AuthUser,
    org_id: &str,
    isolation_tier: &str,
) -> AppResult<()> {
    if isolation_tier != "gvisor" {
        return Ok(());
    }
    if sandbox_cfg.hosted_egress.create().is_none() {
        return Err(coded(
            StatusCode::PRECONDITION_FAILED,
            codewire_server_core::connect_error::RefusalReason::GvisorRequiresHostedEgress
                .as_coded_str(),
            "gvisor environments require hosted egress on this deployment",
        ));
    }
    let enabled: Option<bool> = if user.permits_organization(org_id) {
        sqlx::query_scalar(
            r#"SELECT o.gvisor_environments_enabled
                 FROM organizations o
                INNER JOIN org_members m ON m.org_id = o.id AND m.user_id = $2
                WHERE o.id = $1 AND o.deletion_state = 'active'"#,
        )
        .bind(org_id)
        .bind(&user.user_id)
        .fetch_optional(executor)
        .await?
    } else {
        None
    };
    match enabled {
        Some(true) => Ok(()),
        _ => Err(coded(
            StatusCode::PRECONDITION_FAILED,
            codewire_server_core::connect_error::RefusalReason::GvisorNotEnabled.as_coded_str(),
            "gvisor environments are not enabled for this organization",
        )),
    }
}

/// What a create records, written once with the environment (#5602).
pub(super) struct RecordedRuntime {
    /// A systemd workspace (docs/dev/SYSTEMD-WORKSPACE.md).
    pub(super) systemd_workspace: bool,
    /// The profile its create chose under the deployment's default profile
    /// ([`crate::sandbox::standard_move::create_profile`]).
    pub(super) profile: String,
    /// Workspace PVC layout recorded on `environments.storage_layout` (#8023).
    pub(super) storage_layout: crate::sandbox::template::StandardStorageLayout,
}

/// Resolve the normalized image a create stores: on a hosted, standard-tier
/// create whose deployment default profile is `standard` over a systemd disk,
/// the canonical default workspace image — as well as a retired legacy
/// `workspace-systemd` reference that no configured disk still serves —
/// resolves to that disk's workspace image (`docs/dev/SYSTEMD-WORKSPACE.md`,
/// "On the `standard` profile").
///
/// For snapshot forks (`source_snapshot_systemd = Some(is_systemd)`), a fork
/// of a plain workspace (`Some(false)`) never rewrites to a systemd image,
/// whereas a fork of a systemd workspace (`Some(true)`) resolves the canonical
/// workspace alias (and any retired legacy `workspace-systemd` image) to the
/// deployment's active `standard` workspace disk image (#7133).
pub(crate) fn resolve_create_workspace_image(
    image_ref: &str,
    cfg: &SandboxWorkerCfg,
    isolation_tier: &str,
    placed_on_host: bool,
    source_snapshot_systemd: Option<bool>,
) -> String {
    let trimmed = image_ref.trim();
    // A snapshot create carrying a pinned historical workspace digest must keep
    // that digest instead of being rewritten to the newest workspace release,
    // which would change root_generation and hide the snapshot's rootfs upperdir (#9028).
    if source_snapshot_systemd.is_some()
        && let Some((named, digest)) = trimmed.split_once('@')
        && digest != codewire_workspace_image::DIGEST
        && codewire_workspace_image::PREVIOUS_DIGESTS.contains(&digest)
        && (named == crate::sandbox::runtime_images::configured().workspace_repository()
            || named == codewire_workspace_image::PUBLIC_REPOSITORY)
    {
        return trimmed.to_owned();
    }
    let normalized = normalize_image_ref(trimmed);
    let legacy_systemd_upgrade = crate::sandbox::runtime_images::configured()
        .is_legacy_systemd_workspace_image(&normalized)
        && !cfg
            .standard_runtime
            .as_ref()
            .is_some_and(|runtime| runtime.boots_from_disk(&normalized));
    if isolation_tier == "standard"
        && !placed_on_host
        && source_snapshot_systemd != Some(false)
        && (crate::sandbox::is_canonical_workspace_runtime_image(&normalized)
            || legacy_systemd_upgrade)
    {
        let wanted = crate::sandbox::standard_move::wanted_profile(cfg);
        return crate::sandbox::template::default_workspace_image(
            wanted,
            cfg.standard_runtime.as_ref(),
            &normalized,
        )
        .to_owned();
    }
    normalized
}

/// The profile the create records, under the deployment's default profile,
/// and whether it makes a systemd workspace on it, admitted
/// ([`crate::sandbox::systemd_workspace::admit_create`]).
async fn admit_runtime_create(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    body: &mut CreateEnvironmentBody,
    isolation_tier: &str,
    prefetched_snapshot_profile: Option<Option<String>>,
) -> AppResult<RecordedRuntime> {
    let source_snapshot_runtime_profile = match prefetched_snapshot_profile {
        Some(profile) => profile,
        None => match body.source_snapshot_id.as_deref() {
            Some(snapshot_id) => {
                source_snapshot_runtime_profile(&state.pool, org_id, snapshot_id).await?
            }
            None => None,
        },
    };
    if metal_v2::resolve_metal_v2_selection(&metal_v2::MetalV2Selection {
        runtime: state.runtime.as_deref(),
        org_id,
        isolation_tier,
        placed_on_host: body.placement_host.is_some(),
        has_source_snapshot: body.source_snapshot_id.is_some(),
        source_snapshot_runtime_profile: source_snapshot_runtime_profile.as_deref(),
        requested_runtime_profile: body.runtime_profile.as_deref(),
    })? {
        return Ok(RecordedRuntime {
            systemd_workspace: false,
            profile: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
            storage_layout: crate::sandbox::template::StandardStorageLayout::Filesystem,
        });
    }
    if !body.project_spec.image.is_empty() {
        let source_snapshot_systemd = match body.source_snapshot_id.as_deref() {
            Some(snapshot_id) => {
                Some(source_snapshot_is_systemd(&state.pool, org_id, snapshot_id).await?)
            }
            None => None,
        };
        body.project_spec.image = resolve_create_workspace_image(
            &body.project_spec.image,
            &state.sandbox_cfg,
            isolation_tier,
            body.placement_host.is_some(),
            source_snapshot_systemd,
        );
    }
    let image = &body.project_spec.image;
    let profile =
        crate::sandbox::standard_move::create_profile(&state.sandbox_cfg, isolation_tier, image);
    let create = crate::sandbox::systemd_workspace::CreateKind {
        image,
        isolation_tier,
        runtime_profile: profile,
        source_snapshot_id: body.source_snapshot_id.as_deref(),
        placed_on_host: body.placement_host.is_some(),
    };
    let systemd =
        crate::sandbox::systemd_workspace::admit_create(&state.pool, user, org_id, create);
    let uses_oci_pull = state
        .sandbox_cfg
        .standard_runtime
        .as_ref()
        .is_some_and(|sr| sr.uses_oci_pull(image));
    let storage_layout = if profile == crate::sandbox::template::RUNTIME_PROFILE_STANDARD
        && body.placement_host.is_none()
    {
        if let Some(snapshot_id) = body.source_snapshot_id.as_deref() {
            source_snapshot_storage_layout(&state.pool, org_id, snapshot_id).await?
        } else if !uses_oci_pull {
            state.sandbox_cfg.standard_storage_layout
        } else {
            crate::sandbox::template::StandardStorageLayout::Filesystem
        }
    } else {
        crate::sandbox::template::StandardStorageLayout::Filesystem
    };
    Ok(RecordedRuntime {
        systemd_workspace: systemd.await?.is_some(),
        profile: profile.to_owned(),
        storage_layout,
    })
}

/// Mirrors `generateShortID` (2 random bytes, hex).
pub(crate) fn generate_short_id() -> String {
    let b = uuid::Uuid::new_v4().into_bytes();
    format!("{:02x}{:02x}", b[0], b[1])
}

// ── Preset helpers (environment_db.go) ──────────────────────────────────

pub(crate) use crate::worker::create::{normalize_image_ref, sanitize_image_name};

async fn get_preset(pool: &PgPool, preset_id: &str) -> anyhow::Result<Preset> {
    if let Some(cached) =
        admission_cache::global_preset_l1_cache().and_then(|cache| cache.get_by_id(preset_id))
    {
        return Ok(cached);
    }
    let row = sqlx::query_as::<_, PresetRow>(
        r#"SELECT et.id, et.name, et.org_id, et.official,
                  et.default_ttl_seconds, et.project_spec,
                  stc.image_ref AS template_image_ref,
                  stc.sandbox_template_name AS template_base
           FROM environment_presets et
           LEFT JOIN sandbox_template_config stc ON stc.preset_id = et.id
           WHERE et.id = $1 AND et.auto_image_ref IS NULL"#,
    )
    .bind(preset_id)
    .fetch_one(pool)
    .await?;
    let preset = row.into_preset()?;
    if let Some(cache) = admission_cache::global_preset_l1_cache() {
        cache.insert_by_id(preset.clone());
    }
    Ok(preset)
}

/// Mirrors `getPresetBySlug` (org presets first, then official), excluding
/// historical auto-saved rows.
async fn get_preset_by_slug(pool: &PgPool, org_id: &str, slug: &str) -> anyhow::Result<Preset> {
    if let Some(cached) =
        admission_cache::global_preset_l1_cache().and_then(|cache| cache.get_by_slug(org_id, slug))
    {
        return Ok(cached);
    }
    let row = sqlx::query_as::<_, PresetRow>(
        r#"SELECT et.id, et.name, et.org_id, et.official,
                  et.default_ttl_seconds, et.project_spec,
                  stc.image_ref AS template_image_ref,
                  stc.sandbox_template_name AS template_base
           FROM environment_presets et
           LEFT JOIN sandbox_template_config stc ON stc.preset_id = et.id
           WHERE et.slug = $1
             AND et.auto_image_ref IS NULL
             AND (et.org_id = $2 OR (et.official = true AND et.org_id IS NULL))
           ORDER BY CASE WHEN et.org_id = $2 THEN 0 ELSE 1 END
           LIMIT 1"#,
    )
    .bind(slug)
    .bind(org_id)
    .fetch_one(pool)
    .await?;
    let preset = row.into_preset()?;
    if let Some(cache) = admission_cache::global_preset_l1_cache() {
        cache.insert_by_slug(org_id, slug, preset.clone());
    }
    Ok(preset)
}

/// Resolve one saved canonical repository configuration. Invalid stored intent
/// fails closed rather than silently falling back to repository analysis.
async fn resolve_from_repo_config(
    pool: &PgPool,
    org_id: &str,
    repo_url: &str,
) -> AppResult<Option<(Option<Preset>, codewire_project::ProjectSpec)>> {
    let row: Option<(serde_json::Value,)> =
        sqlx::query_as("SELECT project_spec FROM repo_configs WHERE org_id = $1 AND repo_url = $2")
            .bind(org_id)
            .bind(repo_url)
            .fetch_optional(pool)
            .await?;
    let Some((project_spec,)) = row else {
        return Ok(None);
    };
    let project_spec: codewire_project::ProjectSpec = serde_json::from_value(project_spec)
        .map_err(|error| {
            tracing::error!(%error, "decode repository project_spec");
            coded(
                StatusCode::INTERNAL_SERVER_ERROR,
                "invalid_repo_config",
                "saved repository configuration is invalid",
            )
        })?;
    project_spec.validate().map_err(|error| {
        tracing::error!(%error, "validate repository project_spec");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "invalid_repo_config",
            "saved repository configuration is invalid",
        )
    })?;
    ensure_no_secret_delivery(&project_spec)?;
    let preset = match (!project_spec.preset.is_empty()).then_some(project_spec.preset.as_str()) {
        Some(preset_slug) => Some(
            get_preset_by_slug(pool, org_id, preset_slug)
                .await
                .map_err(|error| {
                    tracing::error!(%error, "load repository preset");
                    coded(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "invalid_repo_config",
                        "saved repository preset is invalid",
                    )
                })?,
        ),
        None => None,
    };
    Ok(Some((preset, project_spec)))
}

// ── Insert (environment_db.go::insertEnvironment) ───────────────────────

struct InsertEnvironmentParams<'a> {
    credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    org_id: &'a str,
    user: &'a AuthUser,
    preset_id: Option<&'a str>,
    /// Preset display name loaded alongside `preset_id` (always `auto_image_ref
    /// IS NULL`), allowing plain inserts to avoid an 11-table `LEFT JOIN`.
    preset_name: Option<&'a str>,
    env_type: &'a str,
    name: Option<String>,
    cpu_millicores: i32,
    memory_mb: i32,
    disk_gb: i32,
    isolation_tier: &'a str,
    ttl_seconds: Option<i32>,
    body: &'a CreateEnvironmentBody,
    /// The environment's kind and the profile its create chose, recorded
    /// once here; every later Pod renders from them (#5602).
    runtime: RecordedRuntime,
    /// The organization's limits, read before the transaction; usage is
    /// counted inside it.
    quota: OrgQuota,
    standard_runtime: Option<&'a crate::sandbox::template::StandardRuntime>,
    region: &'a str,
    cell_id: &'a str,
    import_spec: Option<&'a super::environment_import::ValidatedImportSpec>,
}

impl InsertEnvironmentParams<'_> {
    fn backend(&self) -> crate::runtime::RuntimeBackend {
        if self.body.placement_host.is_some() {
            crate::runtime::RuntimeBackend::Host
        } else {
            crate::runtime::RuntimeBackend::Kubernetes
        }
    }
}

/// The environment an earlier create with `request_id` made in `org_id`.
/// Another member's create with the same ID is refused, not returned.
pub(crate) async fn created_by_request(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    request_id: &str,
) -> AppResult<Option<Environment>> {
    created_by_request_for_caller(pool, user, org_id, request_id, None).await
}

/// Checks whether an existing `request_id` environment row is owned by the
/// caller (and, when invoked by a `SandboxPrincipal`, is a direct child of
/// that sandbox rather than a sibling, parent, or self).
pub(crate) fn check_created_by_request_owner(
    existing_created_by: &str,
    existing_parent_environment_id: Option<&str>,
    caller_user_id: &str,
    required_parent_environment_id: Option<&str>,
) -> AppResult<()> {
    if existing_created_by != caller_user_id {
        return Err(request_id_in_use());
    }
    if let Some(required_parent) = required_parent_environment_id
        && existing_parent_environment_id != Some(required_parent)
    {
        return Err(codewire_server_core::connect::sandbox_permission_denied(
            "a sandbox token can only act on its own descendants",
        ));
    }
    Ok(())
}

/// Variant of [`created_by_request`] that enforces strict sandbox-parent
/// ownership when `required_parent_environment_id` is `Some` so a sandbox
/// caller cannot deduplicate onto a non-descendant environment's `request_id`.
async fn created_by_request_for_caller(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    request_id: &str,
    required_parent_environment_id: Option<&str>,
) -> AppResult<Option<Environment>> {
    #[derive(sqlx::FromRow)]
    struct ExistingRequestRow {
        id: String,
        created_by: String,
        parent_environment_id: Option<String>,
    }
    let existing: Option<ExistingRequestRow> = sqlx::query_as(
        "SELECT id, created_by, parent_environment_id \
           FROM environments \
          WHERE org_id = $1 AND create_request_id = $2",
    )
    .bind(org_id)
    .bind(request_id)
    .fetch_optional(pool)
    .await?;
    let Some(existing) = existing else {
        return Ok(None);
    };
    check_created_by_request_owner(
        &existing.created_by,
        existing.parent_environment_id.as_deref(),
        &user.user_id,
        required_parent_environment_id,
    )?;
    load_api_environment(pool, &existing.id).await
}

fn request_id_in_use() -> AppError {
    coded(
        StatusCode::CONFLICT,
        "request_id_in_use",
        "another create used this request_id; a retry of your own create returns its environment",
    )
}

/// The host a create names, admitted for it. It runs under the create's
/// organization row lock, so creates on one host are counted one after the
/// other.
async fn placed_host(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    p: &InsertEnvironmentParams<'_>,
    source_snapshot: bool,
) -> AppResult<Option<String>> {
    let Some(host) = p.body.placement_host.as_deref() else {
        return Ok(None);
    };
    let request = super::host_placement::HostRequest {
        isolation_tier: p.isolation_tier,
        image: &p.body.project_spec.image,
        repositories: &p.body.project_spec.repositories,
        secrets: !p.body.project_spec.secrets.is_empty(),
        credentials: p.body.project_spec.credentials.is_some(),
        network: p.body.network.is_some(),
        network_policy: p.body.network_policy.is_some(),
        source_snapshot,
        cpu_millicores: p.cpu_millicores,
        memory_mib: p.memory_mb,
        disk_gib: p.disk_gb,
    };
    super::host_placement::resolve_host(transaction, p.org_id, p.user, host, &request)
        .await
        .map(Some)
}

/// Why the insert failed. A concurrent retry of this create may have won
/// it; the next retry returns its environment.
pub(crate) fn insert_refused(error: sqlx::Error) -> AppError {
    match &error {
        sqlx::Error::Database(database)
            if database.constraint() == Some("environments_org_create_request_id_key") =>
        {
            request_id_in_use()
        }
        _ => AppError::from(error),
    }
}

/// Outcome of `create_environment_with_withheld_core`, carrying the created
/// environment and any withheld credentials evaluated during profile admission.
pub(crate) struct CreateEnvironmentOutcome {
    pub(crate) environment: Environment,
    pub(crate) withheld_credentials: Vec<super::environment_sources::WithheldCredentialEntry>,
    pub(crate) withheld_credentials_checked: bool,
    pub(crate) operation_id: Option<String>,
    pub(crate) inline_exec_target: Option<Box<super::proxy::SandboxTarget>>,
    /// True when `request_id` matched an existing environment rather than
    /// inserting a brand-new row in this call.
    pub(crate) deduplicated: bool,
    /// Structured millisecond breakdown of this create call.
    pub(crate) timings: timing::CreatePhaseTimings,
}

enum InsertEnvironmentAttempt {
    Inserted {
        environment: Box<Environment>,
        prefetch: Option<Box<inline_warm::InlineWarmPrefetch>>,
        withheld_credentials: Vec<super::environment_sources::WithheldCredentialEntry>,
    },
    RetryWithExclusiveOrgLock,
}

#[cfg(test)]
async fn insert_environment(
    pool: &PgPool,
    p: InsertEnvironmentParams<'_>,
) -> AppResult<Environment> {
    Ok(
        insert_environment_with_inline_row(pool, p, None, None, None)
            .await?
            .0,
    )
}

#[tracing::instrument(level = "debug", skip_all)]
async fn insert_environment_with_inline_row(
    pool: &PgPool,
    p: InsertEnvironmentParams<'_>,
    direct_warm: Option<&inline_warm::DirectWarmInsertPlan<'_>>,
    metal_v2: Option<&inline_warm::MetalV2InsertPlan>,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
) -> AppResult<(
    Environment,
    Option<Box<inline_warm::InlineWarmPrefetch>>,
    Vec<super::environment_sources::WithheldCredentialEntry>,
)> {
    let backend = p.backend();
    let project_spec = serde_json::to_value(&p.body.project_spec).map_err(|error| {
        tracing::error!(%error, "serialize environment project spec");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to serialize environment project specification",
        )
    })?;

    // Use sharded DB-enforced per-org quota buckets (`OrgLockMode::ShardedBucket`,
    // `organizations FOR SHARE` + `pg_advisory_xact_lock_shared`) for finite-quota
    // creates without host placement when `floor(cap / 8)` can admit this create;
    // small finite caps go straight to `OrgLockMode::Update` without a doomed
    // sharded attempt and rollback.
    let initial_lock_mode = crate::quota::select_initial_org_lock_mode(
        p.quota,
        p.body.placement_host.is_some(),
        p.env_type,
        backend,
        p.cpu_millicores,
        p.memory_mb,
    );

    let volume_refs: Vec<&str> = p
        .body
        .volumes
        .iter()
        .map(|mount| mount.volume_id.as_str())
        .collect();
    let volume_settle_deadline = if volume_refs.is_empty() {
        None
    } else {
        let deadline = tokio::time::Instant::now() + super::volumes::VOLUME_DETACH_SETTLE_TIMEOUT;
        super::volumes::wait_for_volumes_detach_settle(
            pool,
            p.org_id,
            &volume_refs,
            super::volumes::VOLUME_DETACH_SETTLE_TIMEOUT,
        )
        .await?;
        Some(deadline)
    };

    let (environment, prefetch, withheld_credentials) = loop {
        let attempt = match Box::pin(insert_environment_attempt(
            pool,
            &p,
            &project_spec,
            p.quota,
            initial_lock_mode,
            direct_warm,
            metal_v2,
            org_mutation_lease,
        ))
        .await
        {
            Ok(InsertEnvironmentAttempt::Inserted {
                environment,
                prefetch,
                withheld_credentials,
            }) => Ok((*environment, prefetch, withheld_credentials)),
            Ok(InsertEnvironmentAttempt::RetryWithExclusiveOrgLock) => {
                // `insert_environment_attempt` resolves effective limits from
                // the freshly locked `org_state` inside the `Update` TX, so no
                // extra pre-TX `admission_quota` round-trip is needed.
                match Box::pin(insert_environment_attempt(
                    pool,
                    &p,
                    &project_spec,
                    p.quota,
                    crate::quota::OrgLockMode::Update,
                    direct_warm,
                    metal_v2,
                    org_mutation_lease,
                ))
                .await
                {
                    Ok(InsertEnvironmentAttempt::Inserted {
                        environment,
                        prefetch,
                        withheld_credentials,
                    }) => Ok((*environment, prefetch, withheld_credentials)),
                    Ok(InsertEnvironmentAttempt::RetryWithExclusiveOrgLock) => {
                        unreachable!("OrgLockMode::Update never requests a lock upgrade retry")
                    }
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };
        match attempt {
            Ok(inserted) => break inserted,
            Err(err)
                if super::volumes::is_volume_detaching_error(&err)
                    && let Some(deadline) = volume_settle_deadline =>
            {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    return Err(err);
                }
                super::volumes::wait_for_volumes_detach_settle(
                    pool,
                    p.org_id,
                    &volume_refs,
                    remaining,
                )
                .await?;
            }
            Err(err) => return Err(err),
        }
    };
    if let Some(snapshot_id) = p.body.source_snapshot_id.as_deref() {
        touch_source_snapshot_last_used(pool, p.org_id, snapshot_id).await;
    }
    Ok((environment, prefetch, withheld_credentials))
}

#[allow(clippy::too_many_arguments)]
async fn insert_environment_attempt(
    pool: &PgPool,
    p: &InsertEnvironmentParams<'_>,
    project_spec: &serde_json::Value,
    quota: OrgQuota,
    lock_mode: crate::quota::OrgLockMode,
    direct_warm: Option<&inline_warm::DirectWarmInsertPlan<'_>>,
    metal_v2: Option<&inline_warm::MetalV2InsertPlan>,
    org_mutation_lease: Option<&OrganizationMutationLeaseHandle>,
) -> AppResult<InsertEnvironmentAttempt> {
    let backend = p.backend();
    let preset_id = p.preset_id.filter(|id| !id.is_empty());
    let source_snapshot_id = p.body.source_snapshot_id.as_deref();
    let lease_id = org_mutation_lease.map(OrganizationMutationLeaseHandle::lease_id);
    let lease_deadline = org_mutation_lease
        .map(OrganizationMutationLeaseHandle::deadline_seconds)
        .unwrap_or(60);
    let lease_incarnation =
        org_mutation_lease.and_then(OrganizationMutationLeaseHandle::owner_incarnation);
    let plain_create = source_snapshot_id.is_none()
        && p.body.project_spec.secrets.project.is_empty()
        && p.body.project_spec.credentials.is_none()
        && p.body.network.is_none()
        && p.body.network_policy.is_none()
        && p.body.tailscale.is_none();
    let explicit_name = p.name.as_deref().filter(|name| !name.is_empty());
    let candidate_name = explicit_name
        .map(str::to_owned)
        .unwrap_or_else(|| format!("env-{}", generate_short_id()));
    // Pre-generate the environment ID once so sharded-bucket quota admission
    // locks the exact deterministic bucket row (`codewire_org_quota_bucket(id)`)
    // that the `AFTER INSERT` trigger on `environments` will increment.
    let pregenerated_env_id = uuid::Uuid::new_v4().to_string();

    let profiles = codewire_platform_credentials::PlatformAccessProfileStore::new(
        pool.clone(),
        codewire_access::builtin_provider_catalog(),
    );
    let mut transaction = profiles
        .begin_transaction()
        .await
        .map_err(crate::access_profiles::profile_error)?;
    let (org_state, candidate_name_locked, prefetched_sharded_bucket) =
        super::environment_sources::lock_create_owners_combined_in(
            &mut transaction,
            p.user,
            p.org_id,
            lock_mode,
            true,
            Some(candidate_name.as_str()),
            (lock_mode == crate::quota::OrgLockMode::ShardedBucket)
                .then_some(pregenerated_env_id.as_str()),
        )
        .await?;
    // If an admin/billing update tightened rate_card, plan, or quotas after
    // `admission_quota` ran, roll back the FOR SHARE transaction cleanly and
    // retry with the per-organization quota admission advisory lock.
    if lock_mode == crate::quota::OrgLockMode::Share
        && org_state.requires_exclusive_org_lock(p.env_type, backend)
    {
        transaction.rollback().await?;
        return Ok(InsertEnvironmentAttempt::RetryWithExclusiveOrgLock);
    }
    if lock_mode == crate::quota::OrgLockMode::ShardedBucket {
        match crate::quota::check_sharded_quota_with_prefetched_bucket_in(
            &mut transaction,
            p.org_id,
            &pregenerated_env_id,
            &org_state,
            crate::quota::QuotaRequest {
                credit_enforcement: p.credit_enforcement,
                quota,
                env_type: p.env_type,
                backend,
                cpu_millicores: p.cpu_millicores,
                memory_mb: p.memory_mb,
                disk_gb: p.disk_gb,
                user_id: Some(&p.user.user_id),
            },
            prefetched_sharded_bucket,
        )
        .await?
        {
            crate::quota::ShardedQuotaAdmission::Admitted => {}
            crate::quota::ShardedQuotaAdmission::FallbackToExclusive => {
                transaction.rollback().await?;
                return Ok(InsertEnvironmentAttempt::RetryWithExclusiveOrgLock);
            }
        }
    } else {
        reserve_capacity_with_org_state(
            &mut transaction,
            p.org_id,
            Some(&org_state),
            CapacityRequest {
                credit_enforcement: p.credit_enforcement,
                quota: org_state.resolve_effective_quota(),
                env_type: p.env_type,
                backend,
                cpu_millicores: p.cpu_millicores,
                memory_mb: p.memory_mb,
                disk_gb: p.disk_gb,
                user_id: Some(&p.user.user_id),
            },
        )
        .await?;
    }
    if let Some(root_id) = p.body.spawn.root_environment_id.as_deref() {
        super::spawn::enforce_root_child_cap_in(
            &mut transaction,
            root_id,
            p.body.spawn.spawn_max_children,
        )
        .await?;
    }
    let host_id = placed_host(&mut transaction, p, source_snapshot_id.is_some()).await?;
    let (snapshot, env_region, env_cell_id) = match source_snapshot_id {
        Some(snapshot_id) => {
            let admitted = admit_source_snapshot(
                &mut transaction,
                p.org_id,
                &p.user.user_id,
                snapshot_id,
                p.disk_gb,
                p.standard_runtime,
                p.body.region.as_deref(),
            )
            .await?;
            (admitted.timeouts, admitted.region, admitted.cell_id)
        }
        None => (
            SnapshotTimeouts::default(),
            p.region.to_owned(),
            p.cell_id.to_owned(),
        ),
    };
    let (idle_stop_seconds, idle_suspend_seconds, idle_hibernate_seconds) =
        timeouts::resolve(p.body, snapshot, &p.runtime.profile, p.isolation_tier)?;
    let (mut environment, prefetch, withheld_credentials) = if plain_create {
        super::environment_sources::admit_plain_create_sources_before_insert_in(
            &mut transaction,
            p.user,
            p.org_id,
            p.body,
            true,
        )
        .await?;
        let combined_result = if candidate_name_locked
            && host_id.is_none()
            && (preset_id.is_none() || p.preset_name.is_some())
        {
            if let Some(plan) = direct_warm {
                let inline_row = inline_warm::build_plain_inline_row_for_insert(
                    &pregenerated_env_id,
                    p.org_id,
                    &p.user.user_id,
                    preset_id,
                    p.env_type,
                    p.cpu_millicores,
                    p.memory_mb,
                    p.disk_gb,
                    p.isolation_tier,
                    p.body.dedicated_cpu,
                    p.body.nested_kvm,
                    p.ttl_seconds,
                    &org_state,
                    &p.runtime,
                    &p.body.project_spec,
                );
                if let Some(prelease) =
                    inline_warm::prepare_prelease_plan_for_insert(inline_row, Some(plan))
                {
                    match fast_insert::try_combined_plain_direct_warm_insert(
                        &mut transaction,
                        p,
                        project_spec,
                        preset_id,
                        candidate_name.clone(),
                        idle_stop_seconds,
                        idle_suspend_seconds,
                        idle_hibernate_seconds,
                        plan,
                        prelease,
                        org_mutation_lease,
                    )
                    .await?
                    {
                        fast_insert::CombinedPlainDirectInsert::Inserted {
                            environment,
                            prefetch,
                        } => Some((*environment, prefetch)),
                        fast_insert::CombinedPlainDirectInsert::NameTaken => {
                            if let Some(requested) = explicit_name {
                                return Err(environment_name::name_taken(requested));
                            }
                            None
                        }
                    }
                } else {
                    None
                }
            } else if metal_v2.is_some() {
                if let Some(inline_row) = inline_warm::build_plain_inline_row_for_insert(
                    &pregenerated_env_id,
                    p.org_id,
                    &p.user.user_id,
                    preset_id,
                    p.env_type,
                    p.cpu_millicores,
                    p.memory_mb,
                    p.disk_gb,
                    p.isolation_tier,
                    p.body.dedicated_cpu,
                    p.body.nested_kvm,
                    p.ttl_seconds,
                    &org_state,
                    &p.runtime,
                    &p.body.project_spec,
                ) {
                    match fast_insert::try_combined_plain_metal_v2_insert(
                        &mut transaction,
                        p,
                        project_spec,
                        preset_id,
                        &pregenerated_env_id,
                        candidate_name.clone(),
                        true,
                        idle_stop_seconds,
                        idle_suspend_seconds,
                        idle_hibernate_seconds,
                        inline_row,
                        org_mutation_lease,
                    )
                    .await?
                    {
                        fast_insert::CombinedPlainDirectInsert::Inserted {
                            environment,
                            prefetch,
                        } => Some((*environment, prefetch)),
                        fast_insert::CombinedPlainDirectInsert::NameTaken => {
                            if let Some(requested) = explicit_name {
                                return Err(environment_name::name_taken(requested));
                            }
                            None
                        }
                    }
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some((environment, prefetch)) = combined_result {
            (environment, prefetch, Vec::new())
        } else {
            let name = if candidate_name_locked {
                if !environment_name::in_use_in(&mut transaction, p.org_id, &candidate_name).await?
                {
                    candidate_name
                } else if let Some(requested) = explicit_name {
                    return Err(environment_name::name_taken(requested));
                } else {
                    environment_name::admitted_name(&mut transaction, p.org_id, None).await?
                }
            } else {
                environment_name::admitted_name(&mut transaction, p.org_id, p.name.as_deref())
                    .await?
            };
            let explicit_metal_result = if metal_v2.is_some()
                && host_id.is_none()
                && (preset_id.is_none() || p.preset_name.is_some())
            {
                if let Some(inline_row) = inline_warm::build_plain_inline_row_for_insert(
                    &pregenerated_env_id,
                    p.org_id,
                    &p.user.user_id,
                    preset_id,
                    p.env_type,
                    p.cpu_millicores,
                    p.memory_mb,
                    p.disk_gb,
                    p.isolation_tier,
                    p.body.dedicated_cpu,
                    p.body.nested_kvm,
                    p.ttl_seconds,
                    &org_state,
                    &p.runtime,
                    &p.body.project_spec,
                ) {
                    match fast_insert::try_combined_plain_metal_v2_insert(
                        &mut transaction,
                        p,
                        project_spec,
                        preset_id,
                        &pregenerated_env_id,
                        name.clone(),
                        false,
                        idle_stop_seconds,
                        idle_suspend_seconds,
                        idle_hibernate_seconds,
                        inline_row,
                        org_mutation_lease,
                    )
                    .await?
                    {
                        fast_insert::CombinedPlainDirectInsert::Inserted {
                            environment,
                            prefetch,
                        } => Some((*environment, prefetch)),
                        fast_insert::CombinedPlainDirectInsert::NameTaken => None,
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some((environment, prefetch)) = explicit_metal_result {
                (environment, prefetch, Vec::new())
            } else {
                let mut environment = if host_id.is_none()
                    && (preset_id.is_none() || p.preset_name.is_some())
                {
                    // A brand-new plain K8s environment has zero child rows in any of
                    // the 11 joined tables (`hosts`, `sandbox_environment_backend`,
                    // `platform_environment_access_bindings`, mesh, network policy,
                    // egress enforcement, or tailscale). Returning only the DB-default
                    // columns from `env_ins` avoids an 11-table LEFT JOIN on every
                    // insert while preserving exact field parity (#7140).
                    const PLAIN_INSERT_SQL: &str = r#"WITH env_ins AS (
                       INSERT INTO environments
                           (org_id, created_by, preset_id, type, name,
                            cpu_millicores, memory_mb, disk_gb, isolation_tier, ttl_seconds,
                            shutdown_at, project_spec, source_snapshot_id,
                            runtime_backend, host_id, create_request_id, idle_stop_seconds,
                            systemd_workspace, runtime_profile, idle_suspend_seconds, idle_hibernate_seconds,
                            labels, visibility,
                            parent_environment_id, root_environment_id,
                            spawn_depth, spawn_max_depth, spawn_max_children,
                            region, cell_id, dedicated_cpu, nested_kvm, storage_layout, id, desktop_wallpaper, cache_scope, max_cost_nano_usd, budget_action)
                        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                            CASE WHEN $11::int IS NOT NULL THEN NOW() + make_interval(secs => $11::int) END,
                            $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23,
                            $24, $25, $26, $27, $28, $32, $33, $34, $39, $35, $36, $37, $38, $40, $41)
                        RETURNING id, state, desired_state, recoverable, state_changed_at,
                                  retry_count, environment_operation_generation, shutdown_at,
                                  total_running_seconds, created_at, protected
                   ),
                   access_ins AS (
                       INSERT INTO environment_access (environment_id, user_id, permission, granted_by)
                       SELECT id, $2, 'owner', $2 FROM env_ins
                   ),
                   lease_ins AS (
                       INSERT INTO organization_mutation_leases
                           (id, organization_id, mutation_class, deadline_at, environment_id, owner_incarnation)
                       SELECT $29, $1, 'environment_runtime_dispatch',
                              NOW() + ($30 * INTERVAL '1 second'), env_ins.id, $31
                         FROM env_ins
                        WHERE $29::text IS NOT NULL
                   )
                   SELECT id, state, desired_state, recoverable, state_changed_at,
                          retry_count, environment_operation_generation, shutdown_at,
                          total_running_seconds, created_at, protected
                     FROM env_ins"#;
                    let row = sqlx::query(PLAIN_INSERT_SQL)
                        .bind(p.org_id)
                        .bind(&p.user.user_id)
                        .bind(preset_id)
                        .bind(p.env_type)
                        .bind(&name)
                        .bind(p.cpu_millicores)
                        .bind(p.memory_mb)
                        .bind(p.disk_gb)
                        .bind(p.isolation_tier)
                        .bind(p.ttl_seconds)
                        .bind(p.ttl_seconds)
                        .bind(project_spec)
                        .bind(source_snapshot_id)
                        .bind(backend.as_str())
                        .bind(host_id.as_deref())
                        .bind(p.body.request_id.as_deref())
                        .bind(idle_stop_seconds)
                        .bind(p.runtime.systemd_workspace)
                        .bind(&p.runtime.profile)
                        .bind(idle_suspend_seconds)
                        .bind(idle_hibernate_seconds)
                        .bind(sqlx::types::Json(&p.body.labels))
                        .bind(p.body.visibility.as_str())
                        .bind(p.body.spawn.parent_environment_id.as_deref())
                        .bind(p.body.spawn.root_environment_id.as_deref())
                        .bind(p.body.spawn.spawn_depth)
                        .bind(p.body.spawn.spawn_max_depth)
                        .bind(p.body.spawn.spawn_max_children)
                        .bind(lease_id)
                        .bind(lease_deadline)
                        .bind(lease_incarnation)
                        .bind(&env_region)
                        .bind(&env_cell_id)
                        .bind(p.body.dedicated_cpu)
                        .bind(p.runtime.storage_layout.as_str())
                        .bind(&pregenerated_env_id)
                        .bind(p.body.desktop_wallpaper.as_str())
                        .bind(p.body.cache_scope.as_deref())
                        .bind(p.body.nested_kvm)
                        .bind(p.body.max_cost_nano_usd)
                        .bind(p.body.budget_action.as_deref().unwrap_or("stop"))
                        .fetch_one(&mut *transaction)
                        .await
                        .map_err(insert_refused)?;
                    build_plain_inserted_environment(
                        &row,
                        p,
                        preset_id,
                        name,
                        idle_stop_seconds,
                        idle_suspend_seconds,
                        idle_hibernate_seconds,
                        p.body.dedicated_cpu || p.isolation_tier == "confidential",
                    )?
                } else {
                    let sql = format!(
                        r#"WITH env_ins AS (
                           INSERT INTO environments
                               (org_id, created_by, preset_id, type, name,
                                cpu_millicores, memory_mb, disk_gb, isolation_tier, ttl_seconds,
                                shutdown_at, project_spec, source_snapshot_id,
                                runtime_backend, host_id, create_request_id, idle_stop_seconds,
                                systemd_workspace, runtime_profile, idle_suspend_seconds, idle_hibernate_seconds,
                                labels, visibility,
                                parent_environment_id, root_environment_id,
                                spawn_depth, spawn_max_depth, spawn_max_children,
                                region, cell_id, dedicated_cpu, nested_kvm, storage_layout, id, desktop_wallpaper, cache_scope, max_cost_nano_usd, budget_action)
                            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                                CASE WHEN $11::int IS NOT NULL THEN NOW() + make_interval(secs => $11::int) END,
                                $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23,
                                $24, $25, $26, $27, $28, $32, $33, $34, $39, $35, $36, $37, $38, $40, $41)
                            RETURNING *
                       ),
                       access_ins AS (
                           INSERT INTO environment_access (environment_id, user_id, permission, granted_by)
                           SELECT id, $2, 'owner', $2 FROM env_ins
                       ),
                       lease_ins AS (
                           INSERT INTO organization_mutation_leases
                               (id, organization_id, mutation_class, deadline_at, environment_id, owner_incarnation)
                           SELECT $29, $1, 'environment_runtime_dispatch',
                                  NOW() + ($30 * INTERVAL '1 second'), env_ins.id, $31
                             FROM env_ins
                            WHERE $29::text IS NOT NULL
                       )
                       SELECT {ENV_SELECT_COLS} FROM env_ins e {ENV_SELECT_JOINS}"#
                    );
                    let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                        .bind(p.org_id)
                        .bind(&p.user.user_id)
                        .bind(preset_id)
                        .bind(p.env_type)
                        .bind(&name)
                        .bind(p.cpu_millicores)
                        .bind(p.memory_mb)
                        .bind(p.disk_gb)
                        .bind(p.isolation_tier)
                        .bind(p.ttl_seconds)
                        .bind(p.ttl_seconds)
                        .bind(project_spec)
                        .bind(source_snapshot_id)
                        .bind(backend.as_str())
                        .bind(host_id.as_deref())
                        .bind(p.body.request_id.as_deref())
                        .bind(idle_stop_seconds)
                        .bind(p.runtime.systemd_workspace)
                        .bind(&p.runtime.profile)
                        .bind(idle_suspend_seconds)
                        .bind(idle_hibernate_seconds)
                        .bind(sqlx::types::Json(&p.body.labels))
                        .bind(p.body.visibility.as_str())
                        .bind(p.body.spawn.parent_environment_id.as_deref())
                        .bind(p.body.spawn.root_environment_id.as_deref())
                        .bind(p.body.spawn.spawn_depth)
                        .bind(p.body.spawn.spawn_max_depth)
                        .bind(p.body.spawn.spawn_max_children)
                        .bind(lease_id)
                        .bind(lease_deadline)
                        .bind(lease_incarnation)
                        .bind(&env_region)
                        .bind(&env_cell_id)
                        .bind(p.body.dedicated_cpu)
                        .bind(p.runtime.storage_layout.as_str())
                        .bind(&pregenerated_env_id)
                        .bind(p.body.desktop_wallpaper.as_str())
                        .bind(p.body.cache_scope.as_deref())
                        .bind(p.body.nested_kvm)
                        .bind(p.body.max_cost_nano_usd)
                        .bind(p.body.budget_action.as_deref().unwrap_or("stop"))
                        .fetch_one(&mut *transaction)
                        .await
                        .map_err(insert_refused)?;
                    scan_environment(&row)?
                };
                let prefetch = if host_id.is_none() {
                    let inline_row = inline_warm::build_plain_inline_row(
                        &environment,
                        &org_state,
                        &p.runtime,
                        &p.body.project_spec,
                    );
                    inline_warm::try_prelease_in_insert_tx(
                        &mut transaction,
                        &mut environment,
                        inline_row,
                        direct_warm,
                    )
                    .await?
                } else {
                    None
                };
                (environment, prefetch, Vec::new())
            }
        }
    } else {
        let mut admitted = p.body.clone();
        let prepared_sources = super::environment_sources::prepare_create_sources_before_insert_in(
            &mut transaction,
            &profiles,
            p.user,
            p.org_id,
            &pregenerated_env_id,
            &mut admitted,
            true,
        )
        .await?;
        let admitted_project_spec =
            serde_json::to_value(&admitted.project_spec).map_err(|error| {
                tracing::error!(%error, "serialize admitted environment project spec");
                coded(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal_error",
                    "failed to serialize environment project specification",
                )
            })?;
        let can_skip_select_join = source_snapshot_id.is_none()
            && p.body.network.is_none()
            && p.body.network_access.is_none()
            && p.body.network_policy.is_none()
            && p.body.tailscale.is_none()
            && host_id.is_none()
            && (preset_id.is_none() || p.preset_name.is_some());
        if let Some(metal_plan) = metal_v2
            && can_skip_select_join
            && admitted.project_spec.secrets.is_empty()
            && admitted.project_spec.credentials.is_some()
        {
            let mut prepared_sources = prepared_sources;
            let inline_row = prepared_sources.profile_projection.take().and_then(|proj| {
                inline_warm::build_credentialed_inline_row_for_insert(
                    &pregenerated_env_id,
                    p.org_id,
                    &p.user.user_id,
                    preset_id,
                    p.env_type,
                    p.cpu_millicores,
                    p.memory_mb,
                    p.disk_gb,
                    p.isolation_tier,
                    p.body.dedicated_cpu,
                    p.body.nested_kvm,
                    p.ttl_seconds,
                    &org_state,
                    &p.runtime,
                    &admitted.project_spec,
                    proj,
                )
            });
            if candidate_name_locked {
                let saved_sources = super::environment_sources::PreparedCreateSources {
                    selection: prepared_sources.selection.clone(),
                    profile_binding: prepared_sources.profile_binding.clone(),
                    profile_projection: None,
                    withheld_credentials: prepared_sources.withheld_credentials.clone(),
                };
                match fast_insert::try_combined_credentialed_metal_v2_insert(
                    &mut transaction,
                    p,
                    &admitted_project_spec,
                    preset_id,
                    &pregenerated_env_id,
                    candidate_name.clone(),
                    true,
                    idle_stop_seconds,
                    idle_suspend_seconds,
                    idle_hibernate_seconds,
                    prepared_sources,
                    inline_row.clone(),
                    metal_plan,
                    org_mutation_lease,
                )
                .await?
                {
                    fast_insert::CombinedCredentialedMetalInsert::Inserted {
                        environment,
                        prefetch,
                        withheld_credentials,
                    } => (*environment, prefetch, withheld_credentials),
                    fast_insert::CombinedCredentialedMetalInsert::NameTaken => {
                        if let Some(requested) = explicit_name {
                            return Err(environment_name::name_taken(requested));
                        }
                        let name = environment_name::admitted_name(
                            &mut transaction,
                            p.org_id,
                            p.name.as_deref(),
                        )
                        .await?;
                        match fast_insert::try_combined_credentialed_metal_v2_insert(
                            &mut transaction,
                            p,
                            &admitted_project_spec,
                            preset_id,
                            &pregenerated_env_id,
                            name,
                            false,
                            idle_stop_seconds,
                            idle_suspend_seconds,
                            idle_hibernate_seconds,
                            saved_sources,
                            inline_row,
                            metal_plan,
                            org_mutation_lease,
                        )
                        .await?
                        {
                            fast_insert::CombinedCredentialedMetalInsert::Inserted {
                                environment,
                                prefetch,
                                withheld_credentials,
                            } => (*environment, prefetch, withheld_credentials),
                            fast_insert::CombinedCredentialedMetalInsert::NameTaken => {
                                unreachable!("check_name_free=false never returns NameTaken")
                            }
                        }
                    }
                }
            } else {
                let name =
                    environment_name::admitted_name(&mut transaction, p.org_id, p.name.as_deref())
                        .await?;
                match fast_insert::try_combined_credentialed_metal_v2_insert(
                    &mut transaction,
                    p,
                    &admitted_project_spec,
                    preset_id,
                    &pregenerated_env_id,
                    name,
                    false,
                    idle_stop_seconds,
                    idle_suspend_seconds,
                    idle_hibernate_seconds,
                    prepared_sources,
                    inline_row,
                    metal_plan,
                    org_mutation_lease,
                )
                .await?
                {
                    fast_insert::CombinedCredentialedMetalInsert::Inserted {
                        environment,
                        prefetch,
                        withheld_credentials,
                    } => (*environment, prefetch, withheld_credentials),
                    fast_insert::CombinedCredentialedMetalInsert::NameTaken => {
                        unreachable!("check_name_free=false never returns NameTaken")
                    }
                }
            }
        } else {
            let name = if candidate_name_locked {
                if !environment_name::in_use_in(&mut transaction, p.org_id, &candidate_name).await?
                {
                    candidate_name
                } else if let Some(requested) = explicit_name {
                    return Err(environment_name::name_taken(requested));
                } else {
                    environment_name::admitted_name(&mut transaction, p.org_id, None).await?
                }
            } else {
                environment_name::admitted_name(&mut transaction, p.org_id, p.name.as_deref())
                    .await?
            };
            let profile_binding = prepared_sources.profile_binding.as_ref();
            const NON_PLAIN_INSERT_SQL: &str = r#"WITH env_ins AS (
                INSERT INTO environments
                    (org_id, created_by, preset_id, type, name,
                     cpu_millicores, memory_mb, disk_gb, isolation_tier, ttl_seconds,
                     shutdown_at, project_spec, source_snapshot_id,
                     runtime_backend, host_id, create_request_id, idle_stop_seconds,
                     systemd_workspace, runtime_profile, idle_suspend_seconds, idle_hibernate_seconds,
                     labels, visibility,
                     parent_environment_id, root_environment_id,
                     spawn_depth, spawn_max_depth, spawn_max_children,
                     region, cell_id, dedicated_cpu, nested_kvm, storage_layout, id, desktop_wallpaper, cache_scope, max_cost_nano_usd, budget_action)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
                     CASE WHEN $11::int IS NOT NULL THEN NOW() + make_interval(secs => $11::int) END,
                     $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23,
                     $24, $25, $26, $27, $28, $32, $33, $34, $43, $35, $36, $37, $38, $44, $45)
                 RETURNING id, state, desired_state, recoverable, state_changed_at,
                           retry_count, environment_operation_generation, shutdown_at,
                           total_running_seconds, created_at, protected
             ),
             access_ins AS (
                 INSERT INTO environment_access (environment_id, user_id, permission, granted_by)
                 SELECT id, $2, 'owner', $2 FROM env_ins
             ),
             lease_ins AS (
                 INSERT INTO organization_mutation_leases
                     (id, organization_id, mutation_class, deadline_at, environment_id, owner_incarnation)
                 SELECT $29, $1, 'environment_runtime_dispatch',
                        NOW() + ($30 * INTERVAL '1 second'), env_ins.id, $31
                   FROM env_ins
                  WHERE $29::text IS NOT NULL
             ),
             binding_ins AS (
                 INSERT INTO platform_environment_access_bindings
                     (environment_id, profile_id, profile_revision,
                      personal_owner_confirmed_by, personal_owner_confirmed_by_user_token)
                 SELECT env_ins.id, $39, $40, $41, $42
                   FROM env_ins
                  WHERE $39::text IS NOT NULL
             )
             SELECT id, state, desired_state, recoverable, state_changed_at,
                    retry_count, environment_operation_generation, shutdown_at,
                    total_running_seconds, created_at, protected
               FROM env_ins"#;
            let row = sqlx::query(NON_PLAIN_INSERT_SQL)
                .bind(p.org_id)
                .bind(&p.user.user_id)
                .bind(preset_id)
                .bind(p.env_type)
                .bind(&name)
                .bind(p.cpu_millicores)
                .bind(p.memory_mb)
                .bind(p.disk_gb)
                .bind(p.isolation_tier)
                .bind(p.ttl_seconds)
                .bind(p.ttl_seconds)
                .bind(&admitted_project_spec)
                .bind(source_snapshot_id)
                .bind(backend.as_str())
                .bind(host_id.as_deref())
                .bind(p.body.request_id.as_deref())
                .bind(idle_stop_seconds)
                .bind(p.runtime.systemd_workspace)
                .bind(&p.runtime.profile)
                .bind(idle_suspend_seconds)
                .bind(idle_hibernate_seconds)
                .bind(sqlx::types::Json(&p.body.labels))
                .bind(p.body.visibility.as_str())
                .bind(p.body.spawn.parent_environment_id.as_deref())
                .bind(p.body.spawn.root_environment_id.as_deref())
                .bind(p.body.spawn.spawn_depth)
                .bind(p.body.spawn.spawn_max_depth)
                .bind(p.body.spawn.spawn_max_children)
                .bind(lease_id)
                .bind(lease_deadline)
                .bind(lease_incarnation)
                .bind(&env_region)
                .bind(&env_cell_id)
                .bind(p.body.dedicated_cpu)
                .bind(p.runtime.storage_layout.as_str())
                .bind(&pregenerated_env_id)
                .bind(p.body.desktop_wallpaper.as_str())
                .bind(p.body.cache_scope.as_deref())
                .bind(profile_binding.map(|b| b.profile_id.as_str()))
                .bind(profile_binding.map(|b| b.profile_revision))
                .bind(profile_binding.and_then(|b| b.confirmed_by.as_deref()))
                .bind(profile_binding.and_then(|b| b.confirmed_by_user_token.as_deref()))
                .bind(p.body.nested_kvm)
                .bind(p.body.max_cost_nano_usd)
                .bind(p.body.budget_action.as_deref().unwrap_or("stop"))
                .fetch_one(&mut *transaction)
                .await
                .map_err(insert_refused)?;
            let environment = if can_skip_select_join {
                build_plain_inserted_environment_with_selection(
                    &row,
                    p,
                    preset_id,
                    name,
                    idle_stop_seconds,
                    idle_suspend_seconds,
                    idle_hibernate_seconds,
                    p.body.dedicated_cpu || p.isolation_tier == "confidential",
                    Some(prepared_sources.selection),
                )?
            } else {
                let environment_id: String = row.try_get("id")?;
                if let Some(snapshot_id) = source_snapshot_id {
                    let fork = (p.org_id, snapshot_id, environment_id.as_str());
                    super::identity::groups::inherit_on_fork(&mut transaction, pool, p.user, fork)
                        .await?;
                }
                if let Some(network_id) = p.body.network.as_deref() {
                    // The node takes the environment's name, generated or chosen.
                    if !crate::environment_mesh::valid_node_name(&name) {
                        return Err(invalid_node_name());
                    }
                    if let Some(requested_access) = p.body.network_access.as_deref() {
                        let requested_rank = crate::api::mesh_peer::access_rank(requested_access);
                        if requested_rank == 0 {
                            return Err(AppError::BadRequest(
                                "network_access must be ports, managed, or commands".into(),
                            ));
                        }
                        let network_policy: Option<String> = sqlx::query_scalar(
                            "SELECT peer_access FROM mesh_network_policies \
                         WHERE org_id = $1 AND network_id = $2",
                        )
                        .bind(p.org_id)
                        .bind(network_id)
                        .fetch_optional(&mut *transaction)
                        .await?;
                        let effective_network_policy =
                            network_policy.as_deref().unwrap_or("managed");
                        if requested_rank
                            > crate::api::mesh_peer::access_rank(effective_network_policy)
                        {
                            return Err(AppError::BadRequest(format!(
                            "network_access '{requested_access}' cannot widen above network '{network_id}' policy '{effective_network_policy}'"
                        ).into()));
                        }
                    }
                    crate::environment_mesh::insert_attachment_with_access(
                        &mut transaction,
                        &environment_id,
                        &crate::environment_mesh::Attachment {
                            org_id: p.org_id.to_owned(),
                            network_id: network_id.to_owned(),
                            node_name: name.clone(),
                        },
                        &p.user.user_id,
                        p.body.network_access.as_deref(),
                    )
                    .await?;
                } else if p.body.network_access.is_some() {
                    return Err(AppError::BadRequest(
                        "network_access requires network to be set".into(),
                    ));
                }
                if let Some(reference) = p.body.network_policy.as_deref() {
                    super::network_policies::select_in(
                        &mut transaction,
                        p.org_id,
                        &environment_id,
                        reference,
                    )
                    .await?;
                }
                if let Some(tailscale) = p.body.tailscale.as_ref() {
                    super::tailscale_connections::attach_on_create(
                        &mut transaction,
                        p.org_id,
                        &environment_id,
                        tailscale,
                    )
                    .await?;
                }
                let sql = format!(
                    "SELECT {ENV_SELECT_COLS} FROM environments e {ENV_SELECT_JOINS} WHERE e.id=$1"
                );
                let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                    .bind(&environment_id)
                    .fetch_one(&mut *transaction)
                    .await?;
                scan_environment(&row)?
            };
            (environment, None, prepared_sources.withheld_credentials)
        }
    };
    if let Some(spec) = p.import_spec {
        super::environment_import::insert_import_in(
            &mut transaction,
            p.org_id,
            &p.user.user_id,
            &environment.id,
            spec,
        )
        .await?;
    }
    if !p.body.volumes.is_empty() {
        let attached_volumes = super::volumes::attach_volumes_in_tx(
            &mut transaction,
            p.org_id,
            &environment.id,
            &environment.region,
            p.isolation_tier,
            &p.runtime.profile,
            &p.body.volumes,
        )
        .await?;
        environment.volumes = attached_volumes;
    }
    if let Some(lease) = org_mutation_lease {
        lease.mark_admitted();
    }
    transaction.commit().await?;
    inline_warm::record_insert_commit_side_effects(direct_warm, prefetch.as_deref());
    Ok(InsertEnvironmentAttempt::Inserted {
        environment: Box::new(environment),
        prefetch,
        withheld_credentials,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_plain_inserted_environment(
    row: &sqlx::postgres::PgRow,
    p: &InsertEnvironmentParams<'_>,
    preset_id: Option<&str>,
    name: String,
    idle_stop_seconds: i32,
    idle_suspend_seconds: i32,
    idle_hibernate_seconds: i32,
    dedicated_cpu: bool,
) -> Result<Environment, sqlx::Error> {
    let source_selection =
        super::environment_sources::selection_from_spec(&p.body.project_spec, None).ok();
    build_plain_inserted_environment_with_selection(
        row,
        p,
        preset_id,
        name,
        idle_stop_seconds,
        idle_suspend_seconds,
        idle_hibernate_seconds,
        dedicated_cpu,
        source_selection,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_plain_inserted_environment_with_selection(
    row: &sqlx::postgres::PgRow,
    p: &InsertEnvironmentParams<'_>,
    preset_id: Option<&str>,
    name: String,
    idle_stop_seconds: i32,
    idle_suspend_seconds: i32,
    idle_hibernate_seconds: i32,
    dedicated_cpu: bool,
    source_selection: Option<super::environment_sources::EnvironmentSourceSelection>,
) -> Result<Environment, sqlx::Error> {
    let operation_generation = u64::try_from(
        row.try_get::<i64, _>("environment_operation_generation")?,
    )
    .map_err(|_| {
        sqlx::Error::Decode(
            std::io::Error::other("invalid stored environment source metadata").into(),
        )
    })?;
    let state: String = row.try_get("state")?;
    let (wait_stage, wait_reason) =
        crate::api::environments::derive_wait_stage(&state, None, None, None, None);
    Ok(Environment {
        id: row.try_get("id")?,
        org_id: p.org_id.to_owned(),
        created_by: p.user.user_id.clone(),
        visibility: p.body.visibility,
        preset_id: preset_id.map(str::to_owned),
        env_type: p.env_type.to_owned(),
        name: Some(name),
        state,
        desired_state: row.try_get("desired_state")?,
        wait_stage,
        wait_reason,
        error_reason: None,
        error_code: None,
        stop_reason: None,
        idle_stop_seconds,
        idle_stop_at: None,
        idle_suspend_seconds,
        suspended_at: None,
        idle_hibernate_seconds,
        hibernated_at: None,
        hibernate_reason: None,
        hibernate_fallback_reason: None,
        restarted_at: None,
        restart_cause: None,
        host: None,
        recoverable: row.try_get("recoverable")?,
        state_changed_at: format_time(row.try_get("state_changed_at")?),
        retry_count: row.try_get("retry_count")?,
        setup_phase: 0,
        setup_complete: false,
        operation_generation,
        source_selection,
        setup_error: None,
        ttl_seconds: p.ttl_seconds,
        shutdown_at: shutdown_deadline_string(row.try_get("shutdown_at")?),
        cpu_millicores: p.cpu_millicores,
        memory_mb: p.memory_mb,
        disk_gb: p.disk_gb,
        isolation_tier: p.isolation_tier.to_owned(),
        dedicated_cpu,
        nested_kvm: p.body.nested_kvm,
        max_cost_nano_usd: p.body.max_cost_nano_usd,
        budget_action: p
            .body
            .max_cost_nano_usd
            .map(|_| p.body.budget_action.as_deref().unwrap_or("stop").to_owned()),
        cumulative_cost_nano_usd: 0,
        budget_exceeded_at: None,
        desktop_wallpaper: p.body.desktop_wallpaper,
        cache_scope: p.body.cache_scope.clone(),
        vmm: p.body.project_spec.vmm.clone(),
        volumes: Vec::new(),
        total_running_seconds: row.try_get("total_running_seconds")?,
        created_at: format_time(row.try_get("created_at")?),
        started_at: None,
        stopped_at: None,
        destroyed_at: None,
        protected: row.try_get("protected")?,
        deletion_requested_at: None,
        deletion_grace_until: None,
        preset_name: preset_id.and(p.preset_name).map(str::to_owned),
        network: None,
        network_state: None,
        network_failure: None,
        network_access: p.body.network_access.clone(),
        ports: Vec::new(),
        network_policy: Some(super::network_policies::EnvironmentPolicyView::unselected()),
        tailscale: None,
        labels: p.body.labels.clone(),
        parent_environment_id: p.body.spawn.parent_environment_id.clone(),
        root_environment_id: p.body.spawn.root_environment_id.clone(),
        spawn_depth: p.body.spawn.spawn_depth,
        spawn_max_depth: p.body.spawn.spawn_max_depth,
        spawn_max_children: p.body.spawn.spawn_max_children,
        region: p.region.to_owned(),
        cell_id: p.cell_id.to_owned(),
    })
}

pub(crate) async fn load_api_environment(
    pool: &PgPool,
    environment_id: &str,
) -> AppResult<Option<Environment>> {
    let sql =
        format!("SELECT {ENV_SELECT_COLS} FROM environments e {ENV_SELECT_JOINS} WHERE e.id=$1");
    let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(environment_id)
        .fetch_optional(pool)
        .await?;
    Ok(row.as_ref().map(scan_environment).transpose()?)
}

/// A network on create must be a hosted Mesh network name, and this platform
/// must hand its daemons a hosted Mesh. A chosen environment name must also
/// be usable as the node's name. Checked before anything is written.
pub(crate) fn validate_network_request(
    network: Option<&str>,
    name: Option<&str>,
    sandbox_cfg: &crate::worker::create::SandboxWorkerCfg,
) -> AppResult<()> {
    let Some(network) = network else {
        return Ok(());
    };
    if !crate::environment_mesh::valid_network_id(network) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_network",
            "network must be a Mesh network name: 1 to 128 letters, digits, '-' or '_'",
        ));
    }
    if sandbox_cfg.mesh_public_url.is_empty() {
        return Err(coded(
            StatusCode::PRECONDITION_FAILED,
            "mesh_unavailable",
            "this platform offers no hosted Mesh network to environments",
        ));
    }
    if name.is_some_and(|name| !name.is_empty() && !crate::environment_mesh::valid_node_name(name))
    {
        return Err(invalid_node_name());
    }
    Ok(())
}

pub(crate) fn invalid_node_name() -> AppError {
    coded(
        StatusCode::BAD_REQUEST,
        "invalid_node_name",
        "an environment that joins a Mesh network needs a name of 1 to 63 letters, digits, '.', '_' or '-', starting with a letter or digit",
    )
}

/// What one create asks of its organization's capacity.
pub(crate) struct CapacityRequest<'a> {
    pub(crate) credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
    pub(crate) quota: OrgQuota,
    pub(crate) env_type: &'a str,
    pub(crate) backend: crate::runtime::RuntimeBackend,
    pub(crate) cpu_millicores: i32,
    pub(crate) memory_mb: i32,
    pub(crate) disk_gb: i32,
    pub(crate) user_id: Option<&'a str>,
}

/// Reserves a create's capacity: the organization's environment quota, for
/// every tier alike (#3381; a confidential environment needs only the
/// organization's opt-in, which the caller checked). The caller holds the
/// organization row lock (`lock_source_owners_in`), and the new environment row
/// is inserted in the same transaction, so concurrent creates in one
/// organization are counted one after another (#3256). A successful check is a
/// reservation; a refused check, or any later failure before commit, rolls back
/// and leaves no environment behind.
pub(crate) async fn reserve_capacity_with_org_state(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: &str,
    org_state: Option<&crate::quota::OrgQuotaState>,
    request: CapacityRequest<'_>,
) -> AppResult<()> {
    crate::quota::check_quota_with_org_state_in(
        transaction,
        org_id,
        org_state,
        super::environments::QuotaRequest {
            credit_enforcement: request.credit_enforcement,
            quota: request.quota,
            env_type: request.env_type,
            backend: request.backend,
            cpu_millicores: request.cpu_millicores,
            memory_mb: request.memory_mb,
            disk_gb: request.disk_gb,
            user_id: request.user_id,
        },
    )
    .await
}

#[cfg(test)]
async fn reserve_capacity(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    org_id: &str,
    request: CapacityRequest<'_>,
) -> AppResult<()> {
    super::environments::check_quota_in(
        transaction,
        org_id,
        super::environments::QuotaRequest {
            credit_enforcement: request.credit_enforcement,
            quota: request.quota,
            env_type: request.env_type,
            backend: request.backend,
            cpu_millicores: request.cpu_millicores,
            memory_mb: request.memory_mb,
            disk_gb: request.disk_gb,
            user_id: request.user_id,
        },
    )
    .await
}

const DEFAULT_CPU_MILLICORES: u32 =
    codewire_project::compute_defaults::CLOUD_DEFAULT_CPU_MILLICORES;

/// The disk a create gets when nothing names one: the hosted default, or for a
/// confidential create its own limit, so the default never exceeds what a
/// confidential volume supports.
fn default_disk_gib(isolation_tier: &str) -> u64 {
    codewire_project::compute_defaults::cloud_default_disk_gib(isolation_tier)
}

/// The memory a create gets when nothing names any.
fn default_memory_mib(isolation_tier: &str) -> u64 {
    codewire_project::compute_defaults::cloud_default_memory_mib(isolation_tier)
}

pub(crate) fn apply_environment_resource_defaults(
    spec: &mut codewire_project::ProjectSpec,
    isolation_tier: &str,
) {
    spec.resources
        .cpu_millicores
        .get_or_insert(DEFAULT_CPU_MILLICORES);
    spec.resources
        .memory_mib
        .get_or_insert(default_memory_mib(isolation_tier));
    spec.resources
        .disk_gib
        .get_or_insert(default_disk_gib(isolation_tier));
}

fn resource_i32(value: u64, field: &'static str) -> AppResult<i32> {
    i32::try_from(value).map_err(|_| {
        super::environments::coded_owned(
            StatusCode::BAD_REQUEST,
            "invalid_resources",
            format!("project_spec.resources.{field} exceeds the platform limit"),
        )
    })
}

fn validate_preset_scope(preset: &Preset, org_id: &str) -> AppResult<()> {
    if preset_is_visible_to_org(preset.org_id.as_deref(), preset.official, org_id) {
        Ok(())
    } else {
        Err(coded(
            StatusCode::BAD_REQUEST,
            "preset_not_found",
            "preset does not belong to this organization",
        ))
    }
}

async fn resolve_project_preset(
    pool: &PgPool,
    org_id: &str,
    spec: &codewire_project::ProjectSpec,
) -> AppResult<Option<Preset>> {
    if !spec.preset.is_empty() {
        // `image` may explicitly override a resolved preset's image, but it
        // must never turn a missing preset into a different image-only path.
        return get_preset_by_slug(pool, org_id, &spec.preset)
            .await
            .map(Some)
            .map_err(|_| {
                super::environments::coded_owned(
                    StatusCode::BAD_REQUEST,
                    "preset_not_found",
                    format!("preset not found: {}", spec.preset),
                )
            });
    }
    if spec.image.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "missing_input",
            "project_spec must select a preset, image, or repository",
        ));
    }
    Ok(None)
}

/// A create that names a network policy needs the deployment's platform
/// network policies on; one that names none never consults the switch (#4000).
fn require_network_policies(
    flags: super::network_policies::NetworkPolicyFlags,
    body: &CreateEnvironmentBody,
) -> AppResult<()> {
    match body.network_policy {
        Some(_) => flags.require(),
        None => Ok(()),
    }
}

/// The create API's span: the environment id is recorded once the row exists.
#[tracing::instrument(
    level = "debug",
    name = "create_environment",
    skip_all,
    fields(
        environment_id = tracing::field::Empty,
        source_snapshot_id = input.source_snapshot_id.as_deref(),
    )
)]
pub(crate) async fn create_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    input: CreateEnvironmentBody,
) -> AppResult<Environment> {
    Ok(Box::pin(create_environment_with_withheld_core(
        state, user, org_id, input,
    ))
    .await?
    .environment)
}

#[tracing::instrument(
    level = "info",
    name = "create_environment",
    skip(state, user, input),
    fields(
        org_id = %org_id,
        user_id = %user.user_id,
        environment_id = tracing::field::Empty,
    )
)]
pub(crate) async fn create_environment_with_withheld_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    input: CreateEnvironmentBody,
) -> AppResult<CreateEnvironmentOutcome> {
    let total_started = std::time::Instant::now();
    let mut timings = timing::CreatePhaseTimings::default();
    let pool = &state.pool;
    let mut body = input;

    let admission_started = std::time::Instant::now();
    let prefetched = Box::pin(timing::prefetch_create_inputs(pool, user, org_id, &body)).await?;
    let org_admission = prefetched.org_admission;
    let prefetched_preset = prefetched.preset;
    // A retry finds the first create's environment before anything else,
    // so it spends no rate limit and repeats no check.
    if let Some(environment) = prefetched.existing_request {
        timings.admission_ms = timing::elapsed_ms(admission_started);
        timings.total_ms = timing::elapsed_ms(total_started);
        timings.inline_outcome = "deduplicated";
        return Ok(CreateEnvironmentOutcome {
            environment,
            withheld_credentials: Vec::new(),
            withheld_credentials_checked: false,
            operation_id: None,
            inline_exec_target: None,
            deduplicated: true,
            timings,
        });
    }
    if body.placement_host.as_deref().is_some_and(str::is_empty) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_placement",
            "placement.host must name a host",
        ));
    }
    require_network_policies(state.network_policy_flags, &body)?;
    validate_network_request(
        body.network.as_deref(),
        body.name.as_deref(),
        &state.sandbox_cfg,
    )?;
    Box::pin(mesh_admission::admit_mesh_network(
        state.mesh_network_admission.as_ref(),
        org_id,
        body.network.as_deref(),
        body.mesh_credential.take(),
    ))
    .await?;
    let isolation_tier = create_isolation_tier(&body, &state.sandbox_cfg)?;
    require_confidential_access(
        pool,
        state.confidential_storage_flags,
        user,
        org_id,
        isolation_tier,
    )
    .await?;
    if isolation_tier == "gvisor" {
        if state.sandbox_cfg.hosted_egress.create().is_none() {
            return Err(coded(
                StatusCode::PRECONDITION_FAILED,
                codewire_server_core::connect_error::RefusalReason::GvisorRequiresHostedEgress
                    .as_coded_str(),
                "gvisor environments require hosted egress on this deployment",
            ));
        }
        if !(org_admission.org_active && org_admission.gvisor_environments_enabled) {
            return Err(coded(
                StatusCode::PRECONDITION_FAILED,
                codewire_server_core::connect_error::RefusalReason::GvisorNotEnabled.as_coded_str(),
                "gvisor environments are not enabled for this organization",
            ));
        }
    }
    validate_dedicated_cpu(
        body.dedicated_cpu,
        body.placement_host.is_some(),
        isolation_tier,
        org_admission.dedicated_cpu_allowed,
    )?;
    validate_nested_kvm(
        body.nested_kvm,
        body.placement_host.is_some(),
        isolation_tier,
        org_admission.org_active,
        org_admission.nested_kvm_enabled,
    )?;
    if body.project_spec.vmm.is_some() {
        Box::pin(wirevm::admit_wirevm_for_org(
            pool,
            org_id,
            body.project_spec.vmm.as_deref(),
            isolation_tier,
        ))
        .await?;
    }
    if let Some(ref scope) = body.cache_scope {
        codewire_project::validate_opt_in_cache_scope(scope).map_err(|error| {
            super::environments::coded_owned(
                StatusCode::BAD_REQUEST,
                "invalid_cache_scope",
                error.to_string(),
            )
        })?;
    }
    apply_project_spec_defaults(&mut body)?;
    let had_image = !body.project_spec.image.is_empty();
    let mut prefetched_snapshot_profile: Option<Option<String>> = None;
    let mut runtime = if had_image {
        Box::pin(admit_runtime_create(
            state,
            user,
            org_id,
            &mut body,
            isolation_tier,
            None,
        ))
        .await?
    } else {
        let snap_profile = match body.source_snapshot_id.as_deref() {
            Some(snapshot_id) => {
                source_snapshot_runtime_profile(&state.pool, org_id, snapshot_id).await?
            }
            None => None,
        };
        let profile = if metal_v2::resolve_metal_v2_selection(&metal_v2::MetalV2Selection {
            runtime: state.runtime.as_deref(),
            org_id,
            isolation_tier,
            placed_on_host: body.placement_host.is_some(),
            has_source_snapshot: body.source_snapshot_id.is_some(),
            source_snapshot_runtime_profile: snap_profile.as_deref(),
            requested_runtime_profile: body.runtime_profile.as_deref(),
        })? {
            crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        } else {
            crate::sandbox::standard_move::create_profile(&state.sandbox_cfg, isolation_tier, "")
        };
        prefetched_snapshot_profile = Some(snap_profile);
        let storage_layout = if profile == crate::sandbox::template::RUNTIME_PROFILE_STANDARD
            && body.source_snapshot_id.is_none()
            && body.placement_host.is_none()
        {
            state.sandbox_cfg.standard_storage_layout
        } else {
            crate::sandbox::template::StandardStorageLayout::Filesystem
        };
        RecordedRuntime {
            systemd_workspace: false,
            profile: profile.to_owned(),
            storage_layout,
        }
    };
    timings.admission_ms = timing::elapsed_ms(admission_started);

    let rate_limit_started = std::time::Instant::now();
    rate_limits::take_create_limits_with_defaults(
        pool,
        &user.user_id,
        org_id,
        org_admission.rate_limits,
    )
    .await?;
    timings.rate_limit_ms = timing::elapsed_ms(rate_limit_started);

    ensure_current_platform_runtime_support(&body)?;
    super::volumes::validate_create_environment_volumes(
        &body.volumes,
        isolation_tier,
        &runtime.profile,
    )?;
    validate_environment_repository_mounts(&body.project_spec.repositories)?;
    validate_workspace_root_repository(
        &body.project_spec.repositories,
        isolation_tier,
        &state.sandbox_cfg.runtime_profile,
    )?;
    // Reject explicit bad values before preset lookup or auto-creation can
    // write preset state. The effective values are checked again after
    // preset resolution so invalid stored defaults cannot reach quota or the
    // environment insert.
    validate_environment_resources(
        body.project_spec.resources.cpu_millicores,
        body.project_spec.resources.memory_mib,
        body.project_spec.resources.disk_gib,
        body.ttl_seconds,
    )?;
    // When the request names no image yet, check timeout ranges and cross-field
    // ordering here, and defer the `standard`-profile gate until
    // `resolve_create_defaults` populates the default workspace image and
    // recomputes `runtime.profile` (#6647).
    if had_image {
        timeouts::validate(&body, &runtime.profile, isolation_tier)?;
    } else {
        timeouts::validate_bounds(&body)?;
    }

    if !org_admission.org_active {
        return Err(AppError::Conflict(
            "organization deletion is in progress".into(),
        ));
    }

    let dispatch_ambiguous = AtomicBool::new(false);
    // The admitted operation outlives a dropped request, so it owns its inputs.
    let owned_state = state.clone();
    let owned_user = user.clone();
    let owned_org_id = org_id.to_owned();
    Box::pin(run_deferred_organization_runtime_mutation_with_lease(
        pool,
        move |org_mutation_lease| {
            Box::pin(async move {
                let (state, user, org_id) = (&owned_state, &owned_user, owned_org_id.as_str());
                let pool = &state.pool;
                let result: AppResult<CreateEnvironmentOutcome> = async {
                    let defaults_started = std::time::Instant::now();
                    let preset = resolve_create_defaults(
                        pool,
                        user,
                        org_id,
                        &mut body,
                        isolation_tier,
                        state.sandbox_cfg.standard_runtime.as_ref(),
                        prefetched_preset,
                    )
                    .await?;
                    if !had_image {
                        if !body.project_spec.image.is_empty() || body.source_snapshot_id.is_some()
                        {
                            runtime = admit_runtime_create(
                                state,
                                user,
                                org_id,
                                &mut body,
                                isolation_tier,
                                prefetched_snapshot_profile.take(),
                            )
                            .await?;
                        }
                        timeouts::validate(&body, &runtime.profile, isolation_tier)?;
                    }
                    body.project_spec.validate().map_err(invalid_project_spec)?;
                    if body.project_spec.vmm.is_some() {
                        Box::pin(wirevm::admit_wirevm_for_org(
                            pool,
                            org_id,
                            body.project_spec.vmm.as_deref(),
                            isolation_tier,
                        ))
                        .await?;
                    }
                    if body.cache_scope.is_none() {
                        body.cache_scope = body.project_spec.cache_scope.clone();
                    }
                    if let Some(ref scope) = body.cache_scope {
                        codewire_project::validate_opt_in_cache_scope(scope).map_err(|error| {
                            super::environments::coded_owned(
                                StatusCode::BAD_REQUEST,
                                "invalid_cache_scope",
                                error.to_string(),
                            )
                        })?;
                    }
                    ensure_current_platform_runtime_support(&body)?;
                    super::volumes::validate_create_environment_volumes(
                        &body.volumes,
                        isolation_tier,
                        &runtime.profile,
                    )?;
                    validate_environment_repository_mounts(&body.project_spec.repositories)?;
                    validate_workspace_root_repository(
                        &body.project_spec.repositories,
                        isolation_tier,
                        &state.sandbox_cfg.runtime_profile,
                    )?;

                    let cpu = body.project_spec.resources.cpu_millicores.unwrap();
                    let memory_mib = body.project_spec.resources.memory_mib.unwrap();
                    let disk_gib = body.project_spec.resources.disk_gib.unwrap();
                    let ttl = match body.ttl_seconds {
                        Some(t) => Some(t),
                        None => preset
                            .as_ref()
                            .and_then(|preset| preset.default_ttl_seconds),
                    };

                    validate_environment_resources(
                        Some(cpu),
                        Some(memory_mib),
                        Some(disk_gib),
                        ttl,
                    )?;
                    validate_confidential_storage_size(isolation_tier, disk_gib)?;
                    validate_source_snapshot_request(
                        &body,
                        isolation_tier,
                        &state.sandbox_cfg.volume_snapshot_class,
                    )?;
                    let validated_import_spec = if let Some(raw_import) = body.import_spec.as_ref()
                    {
                        if body.placement_host.is_some() {
                            return Err(coded(
                                StatusCode::BAD_REQUEST,
                                "import_unsupported_placement",
                                "importing a local VM archive into a placed host is not supported",
                            ));
                        }
                        Some(super::environment_import::validate_import_spec(
                            &raw_import.archive_sha256,
                            raw_import.compressed_bytes,
                            raw_import.uncompressed_bytes,
                            raw_import.entry_count,
                            raw_import.include_home,
                            &raw_import.source_arch,
                            disk_gib,
                            isolation_tier,
                            body.source_snapshot_id.is_some(),
                        )?)
                    } else {
                        None
                    };
                    let resolved_region = state.regions.resolve_placement(
                        body.region.as_deref(),
                        body.placement_host.as_deref(),
                    )?;
                    let cpu = resource_i32(u64::from(cpu), "cpu_millicores")?;
                    let memory_mib = resource_i32(memory_mib, "memory_mib")?;
                    let disk_gib = resource_i32(disk_gib, "disk_gib")?;
                    let quota = crate::quota::admission_quota_from_row(
                        pool,
                        org_id,
                        Some(org_admission.quota_row),
                    )
                    .await?;
                    let preset_template_config = preset
                        .as_ref()
                        .and_then(|p| p.sandbox_template_config.clone());
                    let is_local_cell = resolved_region.cell_id == state.local_cell_id.as_str();
                    let inline_runtime_profile = if is_local_cell
                        && validated_import_spec.is_none()
                        && (body.source_snapshot_id.is_none()
                            || runtime.profile
                                == crate::sandbox::template::RUNTIME_PROFILE_METAL_V2)
                    {
                        runtime.profile.clone()
                    } else {
                        String::new()
                    };
                    let direct_warm = if is_local_cell
                        && validated_import_spec.is_none()
                        && runtime.profile != crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
                    {
                        inline_warm::prepare_direct_warm_insert(
                            state,
                            &body,
                            preset_template_config.as_ref(),
                        )
                        .await
                    } else {
                        None
                    };
                    let metal_v2 = if is_local_cell && validated_import_spec.is_none() {
                        inline_warm::prepare_metal_v2_insert(
                            state,
                            org_id,
                            &body,
                            isolation_tier,
                            &runtime.profile,
                        )
                    } else {
                        None
                    };

                    timings.defaults_ms = timing::elapsed_ms(defaults_started);
                    let insert_started = std::time::Instant::now();
                    let (env, prefetch, withheld_credentials) = insert_environment_with_inline_row(
                        pool,
                        InsertEnvironmentParams {
                            credit_enforcement: state.credit_enforcement,
                            org_id,
                            user,
                            preset_id: preset.as_ref().map(|preset| preset.id.as_str()),
                            preset_name: preset.as_ref().map(|preset| preset.name.as_str()),
                            env_type: "sandbox",
                            name: body.name.clone(),
                            cpu_millicores: cpu,
                            memory_mb: memory_mib,
                            disk_gb: disk_gib,
                            isolation_tier,
                            ttl_seconds: ttl,
                            body: &body,
                            runtime,
                            quota,
                            standard_runtime: state.sandbox_cfg.standard_runtime.as_ref(),
                            region: &resolved_region.id,
                            cell_id: &resolved_region.cell_id,
                            import_spec: validated_import_spec.as_ref(),
                        },
                        direct_warm.as_ref(),
                        metal_v2.as_ref(),
                        Some(org_mutation_lease.as_ref()),
                    )
                    .await?;
                    timings.insert_tx_ms = timing::elapsed_ms(insert_started);
                    tracing::Span::current().record("environment_id", env.id.as_str());

                    let mut inline_needs_setup = false;
                    let mut inline_outcome_label = "not_candidate";
                    if is_local_cell {
                        let is_snapshot_restore = body.source_snapshot_id.is_some();
                        let prefetch = if is_snapshot_restore {
                            Some(Box::new(
                                inline_warm::InlineWarmPrefetch::MetalSnapshotRestore {
                                    preset_template_config,
                                },
                            ))
                        } else {
                            inline_warm::InlineWarmPrefetch::with_preset_template_config(
                                prefetch,
                                preset_template_config,
                            )
                        };
                        let pending_audit = if is_snapshot_restore {
                            None
                        } else {
                            body.inline_created_audit.take()
                        };
                        let hints = inline_warm::InlineCreateHints {
                            has_volumes: !body.volumes.is_empty(),
                            pre_inline_control_plane_ms: timings.pre_inline_control_plane_ms(),
                        };
                        let inline = inline_warm::try_inline_warm_create(
                            state,
                            &env,
                            &inline_runtime_profile,
                            hints,
                            prefetch,
                            Some(org_mutation_lease.as_ref()),
                            pending_audit,
                        )
                        .await;
                        match inline {
                            inline_warm::InlineWarmOutcome::Completed {
                                environment: updated,
                                exec_target,
                                timing: inline_timing,
                            } => {
                                if let Some(inline_timing) = inline_timing {
                                    timings.apply_inline_timing(inline_timing);
                                }
                                timings.inline_outcome = "completed";
                                timings.total_ms = timing::elapsed_ms(total_started);
                                return Ok(CreateEnvironmentOutcome {
                                    environment: updated.map(|updated| *updated).unwrap_or(env),
                                    withheld_credentials,
                                    withheld_credentials_checked: true,
                                    operation_id: None,
                                    inline_exec_target: exec_target,
                                    deduplicated: false,
                                    timings,
                                });
                            }
                            inline_warm::InlineWarmOutcome::NeedsSetup {
                                timing: inline_timing,
                            } => {
                                if let Some(inline_timing) = inline_timing {
                                    timings.apply_inline_timing(inline_timing);
                                }
                                inline_needs_setup = true;
                                inline_outcome_label = "needs_setup";
                            }
                            inline_warm::InlineWarmOutcome::NotCandidate => {
                                inline_outcome_label = "not_candidate";
                            }
                            inline_warm::InlineWarmOutcome::FallbackToTemporal => {
                                inline_outcome_label = "fallback";
                            }
                        }
                    }
                    let dispatch_started = std::time::Instant::now();
                    let operation_id = timing::dispatch_create_lifecycle(
                        state,
                        &env,
                        is_local_cell,
                        inline_needs_setup,
                        &dispatch_ambiguous,
                    )
                    .await?;
                    timings.post_create_db_ms = timings
                        .post_create_db_ms
                        .saturating_add(timing::elapsed_ms(dispatch_started));
                    timings.inline_outcome = inline_outcome_label;
                    timings.total_ms = timing::elapsed_ms(total_started);

                    Ok(CreateEnvironmentOutcome {
                        environment: env,
                        withheld_credentials,
                        withheld_credentials_checked: true,
                        operation_id,
                        inline_exec_target: None,
                        deduplicated: false,
                        timings,
                    })
                }
                .await;
                match result {
                    Ok(environment) => Ok(environment),
                    Err(error) if dispatch_ambiguous.load(Ordering::Acquire) => {
                        Err(OrganizationRuntimeMutationError::ambiguous(error))
                    }
                    Err(error) => Err(error.into()),
                }
            })
        },
    ))
    .await
}

/// Select the native `orchestration_jobs` kind to enqueue for a local-cell
/// environment create when inline creation did not complete setup.
///
/// When inline create already booted the VM/Pod and committed
/// `creating -> running` (`inline_needs_setup == true`), enqueue
/// `JobKind::RetrySetup` directly so durable `environment.setup` runs instead
/// of a cold-boot job whose `Execute` precheck only boots `pending`/`creating`
/// rows.
fn select_local_create_job_kind(
    is_local_cell: bool,
    inline_needs_setup: bool,
    isolation_tier: &str,
    temporal_disabled: bool,
    cold_oci_pull_enabled: bool,
    sev_snp_boot_enabled: bool,
) -> Option<crate::worker::jobs::JobKind> {
    if !is_local_cell {
        return None;
    }
    let boot_jobs_enabled = if isolation_tier == "confidential" {
        sev_snp_boot_enabled
    } else {
        cold_oci_pull_enabled
    };
    if inline_needs_setup && (temporal_disabled || boot_jobs_enabled) {
        return Some(crate::worker::jobs::JobKind::RetrySetup);
    }
    if isolation_tier == "confidential" && sev_snp_boot_enabled {
        Some(crate::worker::jobs::JobKind::SevSnpBoot)
    } else if isolation_tier != "confidential" && cold_oci_pull_enabled {
        Some(crate::worker::jobs::JobKind::ColdOciPull)
    } else {
        None
    }
}

mod create_defaults;
mod fast_insert;
pub(crate) mod inline_warm;
pub(crate) mod source_snapshot;
pub(crate) mod timeouts;

use create_defaults::resolve_create_defaults;
pub(crate) use source_snapshot::{
    SnapshotTimeouts, admit_source_snapshot, touch_source_snapshot_last_used,
};
use source_snapshot::{
    apply_source_snapshot_live_shape, fit_disk_to_source_snapshot, is_unpinned_workspace_alias,
    source_snapshot_image, source_snapshot_is_systemd, source_snapshot_runtime_profile,
    source_snapshot_storage_layout, validate_source_snapshot_request,
};

#[cfg(test)]
mod identity_database_tests;
#[cfg(test)]
mod limit_database_tests;
#[cfg(test)]
mod snapshot_disk_database_tests;
#[cfg(test)]
mod tests {
    use super::inline_warm::finish_inline_create_and_load_api_environment;
    use super::*;
    use crate::api::environments::admission_quota;
    use crate::api::environments::get_org_quota;

    #[test]
    fn select_local_create_job_kind_routes_inline_needs_setup_to_retry_setup() {
        use crate::worker::jobs::JobKind;

        // Metal V2 / inline create returning NeedsSetup with CODEWIRE_TEMPORAL_DISABLED=1
        // must enqueue RetrySetup so environment.setup runs immediately.
        assert_eq!(
            select_local_create_job_kind(true, true, "standard", true, true, true),
            Some(JobKind::RetrySetup)
        );
        assert_eq!(
            select_local_create_job_kind(true, true, "confidential", true, true, true),
            Some(JobKind::RetrySetup)
        );
        // Even with Temporal enabled, when the native boot job flag is active,
        // inline NeedsSetup routes directly to RetrySetup.
        assert_eq!(
            select_local_create_job_kind(true, true, "standard", false, true, false),
            Some(JobKind::RetrySetup)
        );
        // When Temporal is enabled and native boot job flags are off, fall back
        // to Temporal ("create") as before.
        assert_eq!(
            select_local_create_job_kind(true, true, "standard", false, false, false),
            None
        );
        // Non-inline creates keep routing to ColdOciPull / SevSnpBoot.
        assert_eq!(
            select_local_create_job_kind(true, false, "standard", true, true, true),
            Some(JobKind::ColdOciPull)
        );
        assert_eq!(
            select_local_create_job_kind(true, false, "confidential", true, true, true),
            Some(JobKind::SevSnpBoot)
        );
        // Remote-cell creates never enqueue a local job.
        assert_eq!(
            select_local_create_job_kind(false, true, "standard", true, true, true),
            None
        );
    }

    /// #4027, #6817: a repository at /workspace only where /workspace starts empty.
    #[test]
    fn a_repository_at_the_workspace_root_needs_a_standard_or_commodity_workspace() {
        let repository = |destination: &str| codewire_project::RepositorySpec {
            source: "https://example.test/org/app.git".into(),
            destination: destination.into(),
            ..Default::default()
        };
        let code = |repositories: &[codewire_project::RepositorySpec], tier, profile| {
            match validate_workspace_root_repository(repositories, tier, profile) {
                Ok(()) => "ok",
                Err(AppError::Coded { code, .. }) => code,
                Err(_) => "other",
            }
        };
        let root = [repository("/workspace"), repository("/workspace/lib")];
        let below = [repository("/workspace/app")];
        assert_eq!(code(&root, "standard", "standard"), "ok");
        assert_eq!(code(&root, "standard", "commodity"), "ok");
        for (tier, profile) in [
            ("standard", "runc"),
            ("confidential", "standard"),
            ("confidential", "commodity"),
        ] {
            assert_eq!(
                code(&root, tier, profile),
                "workspace_root_repository_unavailable",
                "{tier} {profile}"
            );
            assert_eq!(code(&below, tier, profile), "ok");
        }
        assert_eq!(code(&[], "standard", "runc"), "ok");
    }

    /// #4000: with hosted egress on, a confidential create is refused at its
    /// tier, before anything is recorded, so a fork from a snapshot is
    /// refused there too, before the snapshot's own checks. With it off a
    /// confidential create goes on, and a confidential fork is refused by its
    /// own rule as before.
    #[test]
    fn with_hosted_egress_on_a_confidential_create_or_fork_is_refused_at_its_tier() {
        let outcome = |isolation_tier: &str, snapshot: Option<&str>, hosted_egress: bool| {
            let body = CreateEnvironmentBody {
                isolation_tier: isolation_tier.into(),
                source_snapshot_id: snapshot.map(Into::into),
                ..Default::default()
            };
            let cfg = confidential_hold::test_cfg(hosted_egress);
            match create_isolation_tier(&body, &cfg).and_then(|tier| {
                validate_source_snapshot_request(&body, tier, "linstor-local").map(|()| tier)
            }) {
                Ok(tier) => tier,
                Err(AppError::Coded { code, .. }) => code,
                Err(_) => "other",
            }
        };
        let held = confidential_hold::CODE;
        assert_eq!(outcome("confidential", None, true), held);
        assert_eq!(outcome("confidential", Some("s"), true), held);
        assert_eq!(outcome("confidential", None, false), "confidential");
        assert_eq!(
            outcome("confidential", Some("s"), false),
            "snapshot_source_confidential"
        );
        for hosted_egress in [true, false] {
            assert_eq!(outcome("", None, hosted_egress), "standard");
            assert_eq!(outcome("standard", Some("s"), hosted_egress), "standard");
        }
    }

    #[test]
    fn a_create_from_a_snapshot_refuses_what_it_cannot_be() {
        let code =
            |body: &CreateEnvironmentBody, tier, class| match validate_source_snapshot_request(
                body, tier, class,
            ) {
                Ok(()) => "ok",
                Err(AppError::Coded { code, .. }) => code,
                Err(_) => "other",
            };
        let plain = CreateEnvironmentBody::default();
        assert_eq!(code(&plain, "confidential", ""), "ok", "no snapshot named");
        let from = CreateEnvironmentBody {
            source_snapshot_id: Some("s".into()),
            ..Default::default()
        };
        assert_eq!(code(&from, "standard", "linstor-local"), "ok");
        assert_eq!(code(&from, "standard", ""), "snapshots_unavailable");
        assert_eq!(
            code(&from, "confidential", "linstor-local"),
            "snapshot_source_confidential"
        );
        let blank = CreateEnvironmentBody {
            source_snapshot_id: Some(" ".into()),
            ..Default::default()
        };
        assert_eq!(
            code(&blank, "standard", "linstor-local"),
            "invalid_source_snapshot"
        );
        let mut with_repository = from.clone();
        with_repository
            .project_spec
            .repositories
            .push(Default::default());
        assert_eq!(
            code(&with_repository, "standard", "linstor-local"),
            "snapshot_source_repository"
        );
    }
    use codewire_server_core::AppError;
    use codewire_server_core::credit_enforcement::CreditEnforcement;
    use sqlx::postgres::PgPoolOptions;

    fn image_project_spec(
        image: &str,
        cpu_millicores: Option<u32>,
        memory_mib: Option<u64>,
        disk_gib: Option<u64>,
    ) -> codewire_project::ProjectSpec {
        codewire_project::ProjectSpec {
            image: image.to_owned(),
            resources: codewire_project::ResourceSpec {
                cpu_millicores,
                memory_mib,
                disk_gib,
            },
            ..Default::default()
        }
    }

    #[test]
    fn repository_mounts_are_safe_and_distinct() {
        let repository = |source: &str, destination: &str| codewire_project::RepositorySpec {
            source: source.into(),
            destination: destination.into(),
            ..Default::default()
        };
        // A repository may sit inside another (#4024).
        validate_environment_repository_mounts(&[
            repository("https://github.com/x/y", "/workspace/app"),
            repository("https://github.com/x/z", "/workspace/app/docs"),
        ])
        .unwrap();
        let invalid = [
            vec![repository(
                "https://github.com/x/y",
                "/workspace/../outside",
            )],
            vec![
                repository("https://github.com/x/y", "/workspace/app"),
                repository("https://github.com/x/z", "/workspace/app"),
            ],
        ];
        for repos in invalid {
            let error = validate_environment_repository_mounts(&repos).unwrap_err();
            assert!(matches!(
                error,
                AppError::Coded {
                    code: "invalid_repo_mount_path",
                    ..
                }
            ));
        }
    }

    #[test]
    fn canonical_defaults_fill_only_omitted_project_fields() {
        let mut explicit = codewire_project::parse_project_yaml(
            r#"
repositories:
  - source: https://example.test/org/explicit.git
    destination: /workspace/explicit
working_directory: /workspace/explicit
install_command: caller-install
environment: {CALLER: set}
cpu: "1"
"#,
        )
        .unwrap()
        .spec;
        let defaults = codewire_project::parse_project_yaml(
            r#"
image: ghcr.io/example/workspace:1
repositories:
  - source: https://example.test/org/default.git
    destination: /workspace/default
working_directory: /workspace/default
install_command: default-install
startup_script: cargo test
environment: {DEFAULT_ONLY: ignored}
skills: [{source: repository, path: .agents/skills/rust}]
ports: [{port: 8080, label: api, access: private}]
cpu: "4"
memory: "16Gi"
disk: "40Gi"
credentials: {profile: user/work}
"#,
        )
        .unwrap()
        .spec;

        merge_project_spec_defaults(&mut explicit, &defaults).unwrap();

        assert_eq!(explicit.image, "ghcr.io/example/workspace:1");
        assert_eq!(
            explicit.repositories[0].source,
            "https://example.test/org/explicit.git"
        );
        assert_eq!(explicit.working_directory, "/workspace/explicit");
        assert_eq!(explicit.install_command, "caller-install");
        assert_eq!(explicit.startup_script, "cargo test");
        assert_eq!(explicit.environment.len(), 1);
        assert_eq!(explicit.environment["CALLER"], "set");
        assert_eq!(explicit.application_ports[0].port, 8080);
        assert_eq!(explicit.resources.cpu_millicores, Some(1_000));
        assert_eq!(explicit.resources.memory_mib, Some(16 * 1_024));
        assert_eq!(explicit.resources.disk_gib, Some(40));
        assert!(explicit.credentials.is_none());
        explicit.validate().unwrap();
    }

    #[test]
    fn stored_defaults_cannot_grant_provider_access() {
        let access_default = codewire_project::parse_project_yaml(
            "image: ghcr.io/example/workspace:1\ncredentials: {profile: user/work}\n",
        )
        .unwrap()
        .spec;

        for source in ["saved repository configuration", "preset"] {
            let mut merged = codewire_project::ProjectSpec::default();
            merge_project_spec_defaults(&mut merged, &access_default).unwrap();
            assert!(
                merged.credentials.is_none(),
                "{source} granted provider access"
            );
        }

        let explicit_access =
            codewire_project::parse_project_yaml("credentials: {profile: organization/approved}\n")
                .unwrap()
                .spec;
        let mut requested = explicit_access.clone();
        merge_project_spec_defaults(&mut requested, &codewire_project::ProjectSpec::default())
            .unwrap();
        assert_eq!(requested.credentials, explicit_access.credentials);
    }

    #[test]
    fn defaults_cannot_select_stored_secret_sources() {
        let secret_defaults = codewire_project::parse_project_yaml(
            "secrets: {user: platform, organization: true, project: development}\n",
        )
        .unwrap()
        .spec;

        for source in ["saved repository configuration", "preset"] {
            let mut merged = codewire_project::ProjectSpec::default();
            merge_project_spec_defaults(&mut merged, &secret_defaults).unwrap();
            assert_eq!(
                merged.secrets,
                codewire_project::SecretBindings::default(),
                "{source} selected stored-secret sources"
            );
        }

        let explicit_secrets =
            codewire_project::parse_project_yaml("secrets: {user: platform, project: explicit}\n")
                .unwrap()
                .spec;
        let mut requested = explicit_secrets.clone();
        merge_project_spec_defaults(&mut requested, &codewire_project::ProjectSpec::default())
            .unwrap();
        assert_eq!(requested.secrets, explicit_secrets.secrets);
    }

    fn assert_secret_delivery_pending(error: AppError, forbidden_value: Option<&str>) {
        match error {
            AppError::Coded {
                status,
                code: "secret_delivery_pending",
                detail,
            } => {
                assert_eq!(status, StatusCode::BAD_REQUEST);
                if let Some(value) = forbidden_value {
                    assert!(!detail.contains(value));
                }
            }
            other => panic!("unexpected error: {other}"),
        }
    }

    #[test]
    fn explicit_canonical_secret_sources_pass_initial_validation() {
        for yaml in [
            "secrets: {project: platform:development}\n",
            "secrets: {organization: true}\n",
            "secrets: {user: platform}\n",
        ] {
            let mut body = CreateEnvironmentBody {
                project_spec: codewire_project::parse_project_yaml(yaml).unwrap().spec,
                ..Default::default()
            };
            apply_project_spec_defaults(&mut body).unwrap();
        }

        ensure_no_secret_delivery(
            &codewire_project::parse_project_yaml("secrets: {organization: false}\n")
                .unwrap()
                .spec,
        )
        .unwrap();
    }

    #[test]
    fn preset_secret_sources_fail_closed_without_disclosing_bindings() {
        ensure_no_preset_secret_delivery(&Preset::default()).unwrap();
        let preset = Preset {
            project_spec: codewire_project::parse_project_yaml(
                "secrets: {project: preset-project-secret-value}\n",
            )
            .unwrap()
            .spec,
            ..Default::default()
        };
        assert_secret_delivery_pending(
            ensure_no_preset_secret_delivery(&preset).unwrap_err(),
            Some("preset-project-secret-value"),
        );
    }

    #[test]
    fn automatic_repository_analysis_is_value_blind_and_has_no_fetch_implementation() {
        let canary = "https://synthetic-user:synthetic-secret@arbitrary.example.test/org/repo";
        let error = repository_analysis_pending();
        let AppError::Coded {
            status,
            code,
            detail,
        } = error
        else {
            panic!("repository analysis did not return a typed error");
        };
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, "project_feature_pending");
        assert!(!detail.contains(canary));

        for source in [include_str!("create.rs"), include_str!("prepare.rs")] {
            for forbidden in [
                concat!("fetch_repo_", "context"),
                concat!("call_claude_", "detect"),
                concat!("parse_repo_", "url"),
            ] {
                assert!(
                    !source.contains(forbidden),
                    "server-side repository network implementation remains: {forbidden}"
                );
            }
        }
    }

    #[test]
    fn represented_unsupported_project_features_fail_closed() {
        for yaml in [
            "repositories: [{source: https://example.test/app.git, revision: deadbeef}]\n",
            "skills: [{source: user, name: personal}]\n",
            "repositories: [{source: https://example.test/app.git}]\nworking_directory: /workspace/app/subdir\n",
        ] {
            let spec = codewire_project::parse_project_yaml(yaml).unwrap().spec;
            let error = ensure_current_platform_runtime_support(&CreateEnvironmentBody {
                project_spec: spec,
                ..Default::default()
            })
            .unwrap_err();
            assert!(
                matches!(
                    error,
                    AppError::Coded {
                        code: "project_feature_pending",
                        ..
                    }
                ),
                "unexpected result for {yaml:?}: {error}"
            );
        }
        // Repository skills with a declared repository are admitted in hosted Sandboxes.
        let repo_skills = codewire_project::parse_project_yaml(
            "repositories: [{source: https://example.test/app.git}]\nskills: [{source: repository, path: .agents/skills/rust, agents: [codex]}]\n",
        )
        .unwrap()
        .spec;
        ensure_current_platform_runtime_support(&CreateEnvironmentBody {
            project_spec: repo_skills,
            ..Default::default()
        })
        .unwrap();
        // Repository skills without any declared repository are refused as invalid.
        let orphan_skills = codewire_project::parse_project_yaml(
            "skills: [{source: repository, path: .agents/skills/rust}]\n",
        )
        .unwrap()
        .spec;
        assert!(matches!(
            ensure_current_platform_runtime_support(&CreateEnvironmentBody {
                project_spec: orphan_skills,
                ..Default::default()
            }),
            Err(AppError::Coded {
                code: "invalid_project_spec",
                ..
            })
        ));
        let credentials =
            codewire_project::parse_project_yaml("credentials: {profile: platform:user/work}\n")
                .unwrap()
                .spec;
        ensure_current_platform_runtime_support(&CreateEnvironmentBody {
            project_spec: credentials,
            ..Default::default()
        })
        .unwrap();
    }

    fn ssh_project(source: &str) -> codewire_project::ProjectSpec {
        let host = codewire_project::parse_repository_ssh_host(source)
            .unwrap()
            .unwrap();
        codewire_project::ProjectSpec {
            repositories: vec![codewire_project::RepositorySpec {
                source: source.into(),
                destination: "/workspace/app".into(),
                known_hosts: vec![format!(
                    "{} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAx",
                    host.known_hosts_name()
                )],
                ..Default::default()
            }],
            working_directory: "/workspace/app".into(),
            ..Default::default()
        }
    }

    #[test]
    fn ssh_checkout_requires_an_explicit_profile_without_echoing_repository_data() {
        for source in [
            "git@example.test:private-canary/app.git",
            "ssh://git@example.test:2222/private-canary/app.git",
        ] {
            let mut body = CreateEnvironmentBody {
                project_spec: ssh_project(source),
                ..Default::default()
            };
            apply_project_spec_defaults(&mut body).unwrap();
            let AppError::Coded {
                status,
                code,
                detail,
            } = ensure_current_platform_runtime_support(&body).unwrap_err()
            else {
                panic!("SSH without a profile was not rejected with a typed error");
            };
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(code, "repository_credentials_required");
            assert!(detail.contains("SSH identity"));
            assert!(!detail.contains("private-canary"));
            assert!(!detail.contains(source));
            body.project_spec.credentials = Some(codewire_project::CredentialBinding {
                profile: "platform:user/work".into(),
            });
            // Profile ownership/revision and the actual SSH slot remain the
            // existing source-admission and worker checks, not this presence check.
            ensure_current_platform_runtime_support(&body).unwrap();
        }
        let body = CreateEnvironmentBody {
            project_spec: codewire_project::parse_project_yaml(
                "repositories: [{source: https://example.test/org/app.git}]\n",
            )
            .unwrap()
            .spec,
            ..Default::default()
        };
        ensure_current_platform_runtime_support(&body).unwrap();
    }

    #[test]
    fn inherited_ssh_repositories_cannot_inherit_profile_authority() {
        let mut defaults = ssh_project("git@example.test:org/app.git");
        defaults.credentials = Some(codewire_project::CredentialBinding {
            profile: "platform:user/default-must-not-grant".into(),
        });
        let mut body = CreateEnvironmentBody::default();
        merge_environment_defaults(&mut body, &defaults).unwrap();
        assert!(body.project_spec.credentials.is_none());
        assert!(matches!(
            ensure_current_platform_runtime_support(&body),
            Err(AppError::Coded {
                code: "repository_credentials_required",
                ..
            })
        ));
        body.project_spec.application_ports =
            codewire_project::parse_project_yaml("ports: [{port: 2222, label: ssh}]\n")
                .unwrap()
                .spec
                .application_ports;
        let error = ensure_current_platform_runtime_support(&body).unwrap_err();
        assert!(
            !matches!(
                error,
                AppError::Coded {
                    code: "repository_credentials_required",
                    ..
                }
            ),
            "preview validation must retain priority over SSH profile presence"
        );
    }

    #[test]
    fn explicit_no_previews_suppresses_only_inherited_preview_defaults() {
        let defaults = codewire_project::parse_project_yaml(
            "image: example.test/workspace\nports: [{port: 3000, label: web}]\n",
        )
        .unwrap()
        .spec;
        let mut legacy = CreateEnvironmentBody::default();
        merge_environment_defaults(&mut legacy, &defaults).unwrap();
        assert_eq!(legacy.project_spec.application_ports.len(), 1);

        let mut explicit = CreateEnvironmentBody {
            omit_application_previews: true,
            ..Default::default()
        };
        apply_project_spec_defaults(&mut explicit).unwrap();
        // Both repository and preset default stages use this helper.
        for _ in 0..2 {
            merge_environment_defaults(&mut explicit, &defaults).unwrap();
            assert!(explicit.project_spec.application_ports.is_empty());
            assert_eq!(explicit.project_spec.image, "example.test/workspace");
        }
        ensure_current_platform_runtime_support(&explicit).unwrap();
        explicit.project_spec.application_ports = defaults.application_ports;
        assert!(matches!(
            apply_project_spec_defaults(&mut explicit),
            Err(AppError::Coded {
                code: "conflicting_preview_selection",
                ..
            })
        ));
    }

    #[test]
    fn inherited_preview_defaults_are_checked_before_platform_setup() {
        for yaml in [
            "ports: [{port: 3000, label: web}, {port: 3001, label: web}]\n",
            "ports: [{port: 2222, label: ssh}]\n",
            "ports: [{port: 3000, label: web, access: private}]\n",
            "ports: [{port: 3000}]\n",
        ] {
            let defaults = codewire_project::parse_project_yaml(yaml).unwrap().spec;
            // These are valid generic project/local-VM specifications. The
            // platform must reject unsupported previews after preset merging,
            // rather than silently dropping them during environment setup.
            let mut caller = codewire_project::ProjectSpec::default();
            merge_project_spec_defaults(&mut caller, &defaults).unwrap();
            assert!(
                ensure_current_platform_runtime_support(&CreateEnvironmentBody {
                    project_spec: caller,
                    ..Default::default()
                })
                .is_err(),
                "inherited preview was admitted: {yaml:?}"
            );
        }

        let defaults = codewire_project::parse_project_yaml("ports: [{port: 3000, label: 9web}]\n")
            .unwrap()
            .spec;
        let mut caller = codewire_project::ProjectSpec::default();
        merge_project_spec_defaults(&mut caller, &defaults).unwrap();
        ensure_current_platform_runtime_support(&CreateEnvironmentBody {
            project_spec: caller,
            ..Default::default()
        })
        .unwrap();
    }

    #[test]
    fn isolation_tier_is_an_explicit_product_choice() {
        let body = CreateEnvironmentBody {
            isolation_tier: "confidential".into(),
            ..Default::default()
        };
        assert_eq!(body.isolation_tier, "confidential");
    }

    #[test]
    fn confidential_persistent_volume_size_is_bounded_by_the_runtime_contract() {
        validate_confidential_storage_size("standard", 51).unwrap();
        validate_confidential_storage_size("confidential", 50).unwrap();
        let error = validate_confidential_storage_size("confidential", 51).unwrap_err();
        assert!(matches!(
            error,
            AppError::Coded {
                code: "confidential_disk_limit_exceeded",
                ..
            }
        ));
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_quota_applies_to_confidential_admission_without_a_plan_row() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user_id = format!("user_confidential_{suffix}");
        let org_id = format!("org_confidential_{suffix}");
        let preset_id = format!("preset_confidential_{suffix}");
        let environment_id = format!("env_confidential_{suffix}");

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user_id)
            .bind(format!("{user_id}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        // No plan and no catalog row (#3381): one sandbox at a time from the
        // organization's own quota.
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)",
        )
        .bind(&org_id)
        .bind(format!("Confidential {suffix}"))
        .bind(format!("confidential-{suffix}"))
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO environment_quotas (org_id, max_concurrent_environments, \
             max_concurrent_sandbox, max_cpu_millicores, max_memory_mb) VALUES ($1, -1, 1, -1, -1)",
        )
        .bind(&org_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"INSERT INTO environment_presets (id, org_id, name, build_status, project_spec)
               VALUES ($1, $2, 'Confidential test', 'ready',
                       '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)"#,
        )
        .bind(&preset_id)
        .bind(&org_id)
        .execute(&pool)
        .await
        .unwrap();
        let request = |quota| CapacityRequest {
            credit_enforcement: Default::default(),
            quota,
            env_type: "sandbox",
            backend: crate::runtime::RuntimeBackend::Kubernetes,
            cpu_millicores: 0,
            memory_mb: 0,
            disk_gb: 0,
            user_id: None,
        };
        let quota = get_org_quota(&pool, &org_id).await.unwrap();
        assert_eq!(quota.max_concurrent_sandbox, 1);

        let mut transaction = pool.begin().await.unwrap();
        reserve_capacity(&mut transaction, &org_id, request(quota))
            .await
            .unwrap();
        sqlx::query(
            r#"INSERT INTO environments
                 (id, org_id, created_by, type, preset_id, state, desired_state,
                  isolation_tier, project_spec)
               VALUES ($1, $2, $3, 'sandbox', $4, 'pending', 'started',
                       'confidential',
                       '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)"#,
        )
        .bind(&environment_id)
        .bind(&org_id)
        .bind(&user_id)
        .bind(&preset_id)
        .execute(&mut *transaction)
        .await
        .unwrap();
        transaction.commit().await.unwrap();

        let refused = |error: AppError| {
            assert!(
                matches!(
                    error,
                    AppError::Coded {
                        code: "quota_exceeded",
                        ..
                    }
                ),
                "{error:?}"
            );
        };
        let mut transaction = pool.begin().await.unwrap();
        refused(
            reserve_capacity(&mut transaction, &org_id, request(quota))
                .await
                .expect_err("the second active environment must be refused"),
        );
        transaction.rollback().await.unwrap();

        sqlx::query(
            "UPDATE environments SET state = 'stopped', desired_state = 'stopped' WHERE id = $1",
        )
        .bind(&environment_id)
        .execute(&pool)
        .await
        .unwrap();
        let mut transaction = pool.begin().await.unwrap();
        reserve_capacity(&mut transaction, &org_id, request(quota))
            .await
            .expect("a fully stopped environment releases its place");
        transaction.rollback().await.unwrap();

        crate::lifecycle::Service::for_pool(pool.clone())
            .admit_start(
                &environment_id,
                &org_id,
                "confidential",
                crate::lifecycle::StartQuota {
                    credit_enforcement: Default::default(),
                    quota,
                    env_type: "sandbox",
                    cpu_millicores: 0,
                    memory_mb: 0,
                },
            )
            .await
            .expect("a stopped confidential environment starts within the quota");
        let mut transaction = pool.begin().await.unwrap();
        refused(
            reserve_capacity(&mut transaction, &org_id, request(quota))
                .await
                .expect_err("a stopped environment with start intent holds its place"),
        );
        transaction.rollback().await.unwrap();

        sqlx::query(
            "UPDATE environments SET state = 'error', desired_state = 'stopped' WHERE id = $1",
        )
        .bind(&environment_id)
        .execute(&pool)
        .await
        .unwrap();
        crate::lifecycle::Service::for_pool(pool.clone())
            .retry_confidential_start(
                &environment_id,
                &org_id,
                crate::lifecycle::StartQuota {
                    credit_enforcement: CreditEnforcement::Off,
                    quota: crate::quota::OrgQuota {
                        max_concurrent_environments: 100,
                        max_concurrent_sandbox: 100,
                        max_cpu_millicores: 64_000,
                        max_memory_mb: 131_072,
                    },
                    env_type: "sandbox",
                    cpu_millicores: 2000,
                    memory_mb: 4096,
                },
            )
            .await
            .expect("an errored confidential environment retries");
        let retried: (String, String) =
            sqlx::query_as("SELECT state, desired_state FROM environments WHERE id = $1")
                .bind(&environment_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(retried, ("pending".to_owned(), "started".to_owned()));

        // On the Unlimited card the organization's own quota no longer applies.
        sqlx::query("UPDATE organizations SET rate_card = 'unlimited' WHERE id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        let unlimited = get_org_quota(&pool, &org_id).await.unwrap();
        assert_eq!(unlimited.max_concurrent_sandbox, -1);
        assert_eq!(unlimited.max_cpu_millicores, -1);
        let mut transaction = pool.begin().await.unwrap();
        reserve_capacity(&mut transaction, &org_id, request(unlimited))
            .await
            .expect("Unlimited has no quota");
        transaction.rollback().await.unwrap();

        sqlx::query("DELETE FROM environments WHERE id = $1")
            .bind(&environment_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_presets WHERE id = $1")
            .bind(&preset_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_quotas WHERE org_id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&user_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_image_only_create_never_auto_saves_preset_and_inserts_null_preset_id() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user_id = format!("user_no_auto_preset_{suffix}");
        let org_id = format!("org_no_auto_preset_{suffix}");
        let image = format!("ghcr.io/example/manual-{suffix}:1");

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user_id)
            .bind(format!("{user_id}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)",
        )
        .bind(&org_id)
        .bind(format!("No auto preset {suffix}"))
        .bind(format!("no-auto-preset-{suffix}"))
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO environment_quotas (org_id) VALUES ($1)")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')",
        )
        .bind(format!("member_no_auto_preset_{suffix}"))
        .bind(&org_id)
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();

        let user = AuthUser {
            user_id: user_id.clone(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let mut body = CreateEnvironmentBody {
            name: Some(format!("manual-{suffix}")),
            isolation_tier: "standard".into(),
            project_spec: image_project_spec(&image, Some(1_000), Some(2_048), Some(20)),
            ..Default::default()
        };

        let resolved =
            resolve_create_defaults(&pool, &user, &org_id, &mut body, "standard", None, None)
                .await
                .unwrap();
        assert!(resolved.is_none());

        let quota = get_org_quota(&pool, &org_id).await.unwrap();
        let created = insert_environment(
            &pool,
            InsertEnvironmentParams {
                credit_enforcement: Default::default(),
                org_id: &org_id,
                user: &user,
                preset_id: None,
                preset_name: None,
                env_type: "sandbox",
                name: body.name.clone(),
                cpu_millicores: 1_000,
                memory_mb: 2_048,
                disk_gb: 20,
                isolation_tier: "standard",
                ttl_seconds: None,
                body: &body,
                runtime: RecordedRuntime {
                    systemd_workspace: false,
                    profile: "commodity".into(),
                    storage_layout: Default::default(),
                },
                quota,
                standard_runtime: None,
                region: crate::api::regions::DEFAULT_REGION,
                cell_id: crate::api::regions::DEFAULT_CELL_ID,
                import_spec: None,
            },
        )
        .await
        .unwrap();

        let preset_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM environment_presets WHERE org_id = $1")
                .bind(&org_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let template_count: i64 = sqlx::query_scalar(
            r#"SELECT COUNT(*)
               FROM sandbox_template_config stc
               JOIN environment_presets ep ON ep.id = stc.preset_id
               WHERE ep.org_id = $1"#,
        )
        .bind(&org_id)
        .fetch_one(&pool)
        .await
        .unwrap();
        let stored_preset_id: Option<String> =
            sqlx::query_scalar("SELECT preset_id FROM environments WHERE id = $1")
                .bind(&created.id)
                .fetch_one(&pool)
                .await
                .unwrap();
        let worker_row = crate::worker::env_data::load_environment(&pool, &created.id)
            .await
            .unwrap();
        let (worker_image, worker_base) =
            crate::worker::create::load_environment_template_config(&pool, &worker_row)
                .await
                .unwrap();

        sqlx::query("DELETE FROM environments WHERE id = $1")
            .bind(&created.id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_quotas WHERE org_id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM org_members WHERE org_id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&user_id)
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(preset_count, 0);
        assert_eq!(template_count, 0);
        assert_eq!(stored_preset_id, None);
        assert_eq!(created.preset_id, None);
        assert_eq!(created.preset_name, None);
        assert_eq!(worker_image, image);
        assert_eq!(worker_base, sanitize_image_name(&image));
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_historical_auto_preset_sandbox_stays_usable_while_hidden_from_create_and_read() {
        let database_url =
            std::env::var("TEST_DATABASE_URL").expect("ignored DB test requires TEST_DATABASE_URL");
        let pool = PgPoolOptions::new()
            .max_connections(2)
            .connect(&database_url)
            .await
            .unwrap();
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let user_id = format!("user_hist_auto_{suffix}");
        let org_id = format!("org_hist_auto_{suffix}");
        let auto_preset_id = format!("preset_hist_auto_{suffix}");
        let env_id = format!("env_hist_auto_{suffix}");
        let image = format!("ghcr.io/example/historical-{suffix}:1");
        let template_name = sanitize_image_name(&image);

        sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
            .bind(&user_id)
            .bind(format!("{user_id}@example.test"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)",
        )
        .bind(&org_id)
        .bind(format!("Historical auto preset {suffix}"))
        .bind(format!("hist-auto-{suffix}"))
        .bind(&user_id)
        .execute(&pool)
        .await
        .unwrap();
        let spec_json = serde_json::to_value(image_project_spec(&image, None, None, None)).unwrap();
        sqlx::query(
            r#"INSERT INTO environment_presets
                  (id, org_id, name, slug, project_spec, auto_image_ref)
               VALUES ($1, $2, $3, NULL, $4, $5)"#,
        )
        .bind(&auto_preset_id)
        .bind(&org_id)
        .bind(&template_name)
        .bind(&spec_json)
        .bind(&image)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"INSERT INTO sandbox_template_config (preset_id, image_ref, sandbox_template_name)
               VALUES ($1, $2, $3)"#,
        )
        .bind(&auto_preset_id)
        .bind(&image)
        .bind(&template_name)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            r#"INSERT INTO environments
                  (id, org_id, created_by, preset_id, type, name, state, desired_state, project_spec)
               VALUES ($1, $2, $3, $4, 'sandbox', $5, 'stopped', 'stopped', $6)"#,
        )
        .bind(&env_id)
        .bind(&org_id)
        .bind(&user_id)
        .bind(&auto_preset_id)
        .bind(format!("hist-{suffix}"))
        .bind(&spec_json)
        .execute(&pool)
        .await
        .unwrap();

        let worker_row = crate::worker::env_data::load_environment(&pool, &env_id)
            .await
            .unwrap();
        let (worker_image, worker_base) =
            crate::worker::create::load_environment_template_config(&pool, &worker_row)
                .await
                .unwrap();
        let api_env = load_api_environment(&pool, &env_id)
            .await
            .unwrap()
            .expect("existing sandbox should still load cleanly");

        let user = AuthUser {
            user_id: user_id.clone(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let mut create_with_auto_id = CreateEnvironmentBody {
            preset_id: Some(auto_preset_id.clone()),
            isolation_tier: "standard".into(),
            project_spec: codewire_project::ProjectSpec::default(),
            ..Default::default()
        };
        let select_err = resolve_create_defaults(
            &pool,
            &user,
            &org_id,
            &mut create_with_auto_id,
            "standard",
            None,
            None,
        )
        .await
        .expect_err("historical auto-saved presets must not be selectable for new creates");

        sqlx::query("DELETE FROM environments WHERE id = $1")
            .bind(&env_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_presets WHERE id = $1")
            .bind(&auto_preset_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&user_id)
            .execute(&pool)
            .await
            .unwrap();

        assert_eq!(
            worker_row.preset_id.as_deref(),
            Some(auto_preset_id.as_str())
        );
        assert_eq!(worker_image, image);
        assert_eq!(worker_base, template_name);
        assert_eq!(api_env.preset_id, None);
        assert_eq!(api_env.preset_name, None);
        assert!(matches!(
            select_err,
            AppError::Coded {
                status: StatusCode::BAD_REQUEST,
                code: "preset_not_found",
                ..
            }
        ));
    }

    #[test]
    fn image_name_sanitization_is_stable_and_bounded() {
        assert_eq!(sanitize_image_name("python:3.12"), "python-3-12");
        assert_eq!(
            sanitize_image_name("ghcr.io/foo/bar:latest"),
            "foo-bar-latest"
        );
        assert_eq!(sanitize_image_name("Node:20-ALPINE"), "node-20-alpine");
        // Registry prefix only stripped when it has a dot.
        assert_eq!(sanitize_image_name("library/ubuntu"), "library-ubuntu");
        let long = sanitize_image_name(&format!("ghcr.io/{}:v1", "a".repeat(80)));
        assert_eq!(long.len(), 50);
    }

    #[test]
    fn canonical_and_explicit_image_references_are_stable() {
        assert_eq!(
            normalize_image_ref(crate::sandbox::canonical_workspace_runtime_image()),
            crate::sandbox::canonical_workspace_runtime_image()
        );
        assert_eq!(normalize_image_ref("python:3.12"), "python:3.12");
        // The public mirror of the same digest, earlier published digests that
        // older clients and stored presets still send, and the short workspace
        // names all resolve to the configured repository's reference.
        use codewire_workspace_image as pin;
        let previous: Vec<String> = pin::PREVIOUS_DIGESTS
            .iter()
            .map(|digest| format!("{}@{digest}", pin::PUBLIC_REPOSITORY))
            .collect();
        for legacy in [
            crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE,
            "ghcr.io/codewiresh/workspace",
            "registry.example.invalid/codewire/workspace",
            " workspace ",
        ]
        .into_iter()
        .chain(previous.iter().map(String::as_str))
        {
            assert_eq!(
                normalize_image_ref(legacy),
                crate::sandbox::canonical_workspace_runtime_image()
            );
        }
        assert!(
            crate::sandbox::canonical_workspace_runtime_image()
                .starts_with("registry.example.invalid/codewire/workspace@sha256:")
        );
        assert!(crate::sandbox::is_canonical_workspace_runtime_image(
            crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE
        ));
        assert!(!crate::sandbox::is_canonical_workspace_runtime_image(
            "ghcr.io/codewiresh/workspace@sha256:2058b7f1fd76f6f77b1dba596a9b54c698c049380e5ace6a0493f10a9d41e1b4"
        ));
    }

    #[test]
    fn standard_systemd_disk_becomes_the_default_workspace_image_for_standard_creates() {
        use crate::sandbox::runtime_images::RuntimeImages;
        use crate::sandbox::template::{
            RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_STANDARD, StandardRuntime,
        };

        const SYSTEMD_REPO: &str = "registry.example.invalid/codewire/workspace-systemd";
        const SYSTEMD_IMAGE: &str = "registry.example.invalid/codewire/workspace-systemd@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let images = RuntimeImages::example()
            .with_systemd_workspace_repository(SYSTEMD_REPO)
            .unwrap();
        let systemd_rt = StandardRuntime::parse(
            "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            &format!(
                "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
                 3333333333333333333333333333333333333333333333333333333333333333 \
                 44444444444444444444444444444444 \
                 {SYSTEMD_IMAGE}"
            ),
        )
        .unwrap()
        .map(|rt| rt.with_systemd_repository(&images));
        let standard_cfg = SandboxWorkerCfg {
            runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
            standard_runtime: systemd_rt.clone(),
            ..SandboxWorkerCfg::default()
        };
        let canonical = crate::sandbox::canonical_workspace_runtime_image();

        // Default / canonical workspace creates and forks of systemd snapshots
        // resolve to the systemd disk image (#7133).
        for input in [
            "workspace",
            crate::sandbox::PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE,
            canonical,
        ] {
            assert_eq!(
                resolve_create_workspace_image(input, &standard_cfg, "standard", false, None),
                SYSTEMD_IMAGE
            );
            assert_eq!(
                resolve_create_workspace_image(input, &standard_cfg, "standard", false, Some(true)),
                SYSTEMD_IMAGE
            );
        }
        // Custom images, confidential, host placement, and plain-snapshot forks never rewrite.
        assert_eq!(
            resolve_create_workspace_image("python:3.12", &standard_cfg, "standard", false, None),
            "python:3.12"
        );
        assert_eq!(
            resolve_create_workspace_image(
                "python:3.12",
                &standard_cfg,
                "standard",
                false,
                Some(true),
            ),
            "python:3.12"
        );
        assert_eq!(
            resolve_create_workspace_image(canonical, &standard_cfg, "confidential", false, None),
            canonical
        );
        assert_eq!(
            resolve_create_workspace_image(
                canonical,
                &standard_cfg,
                "confidential",
                false,
                Some(true),
            ),
            canonical
        );
        assert_eq!(
            resolve_create_workspace_image(canonical, &standard_cfg, "standard", true, None),
            canonical
        );
        assert_eq!(
            resolve_create_workspace_image(canonical, &standard_cfg, "standard", true, Some(true)),
            canonical
        );
        assert_eq!(
            resolve_create_workspace_image(
                canonical,
                &standard_cfg,
                "standard",
                false,
                Some(false)
            ),
            canonical
        );
        // Snapshot creates carrying a pinned historical workspace digest keep
        // that digest instead of upgrading to the newest release (#9028).
        let previous_digest = codewire_workspace_image::PREVIOUS_DIGESTS[0];
        let previous_public = format!(
            "{}@{previous_digest}",
            codewire_workspace_image::PUBLIC_REPOSITORY
        );
        assert_eq!(
            resolve_create_workspace_image(
                &previous_public,
                &standard_cfg,
                "standard",
                false,
                Some(true),
            ),
            previous_public
        );
        assert_eq!(
            resolve_create_workspace_image(
                &previous_public,
                &standard_cfg,
                "standard",
                false,
                Some(false),
            ),
            previous_public
        );
        // Non-snapshot creates still upgrade historical canonical digests.
        assert_eq!(
            resolve_create_workspace_image(
                &previous_public,
                &standard_cfg,
                "standard",
                false,
                None
            ),
            SYSTEMD_IMAGE
        );
        assert!(is_unpinned_workspace_alias(""));
        assert!(is_unpinned_workspace_alias("workspace"));
        assert!(is_unpinned_workspace_alias("ghcr.io/codewiresh/workspace"));
        assert!(!is_unpinned_workspace_alias(&previous_public));
        assert!(!is_unpinned_workspace_alias("python:3.12"));
        // On a `commodity` deployment, canonical creates keep the canonical image (no per-org move).
        let commodity_cfg = SandboxWorkerCfg {
            runtime_profile: RUNTIME_PROFILE_COMMODITY.into(),
            standard_runtime: systemd_rt,
            ..SandboxWorkerCfg::default()
        };
        assert_eq!(
            resolve_create_workspace_image(canonical, &commodity_cfg, "standard", false, None),
            canonical
        );
        assert_eq!(
            resolve_create_workspace_image(
                canonical,
                &commodity_cfg,
                "standard",
                false,
                Some(true),
            ),
            canonical
        );
        // A systemd snapshot fork with the canonical workspace alias resolves to the
        // pinned systemd disk image and passes deployment_refusal (#7133).
        let resolved_fork_image = resolve_create_workspace_image(
            "workspace",
            &standard_cfg,
            "standard",
            false,
            Some(true),
        );
        assert_eq!(
            crate::sandbox::systemd_workspace::deployment_refusal(
                &images,
                &resolved_fork_image,
                "standard",
                RUNTIME_PROFILE_STANDARD,
            ),
            None
        );
        // A plain snapshot fork keeps canonical `workspace`; on `commodity`
        // that is still refused as `systemd_workspace_not_offered`, while on
        // `standard` the unified `workspace` image is admitted.
        let unresolved_plain_image = resolve_create_workspace_image(
            "workspace",
            &standard_cfg,
            "standard",
            false,
            Some(false),
        );
        assert_eq!(unresolved_plain_image, canonical);
        assert_eq!(
            crate::sandbox::systemd_workspace::deployment_refusal(
                &images,
                &unresolved_plain_image,
                "standard",
                RUNTIME_PROFILE_COMMODITY,
            )
            .map(|refusal| refusal.code),
            Some("systemd_workspace_not_offered")
        );
        assert_eq!(
            crate::sandbox::systemd_workspace::deployment_refusal(
                &images,
                &unresolved_plain_image,
                "standard",
                RUNTIME_PROFILE_STANDARD,
            ),
            None
        );

        // Once the `standard` disk moves onto the unified `workspace` image,
        // canonical creates, systemd snapshot forks, and retired
        // `workspace-systemd` references all resolve to the unified disk image
        // without needing the legacy env var, while `commodity` keeps the
        // legacy image unchanged.
        let unified_disk_image = format!(
            "registry.example.invalid/codewire/workspace@sha256:{}",
            "9".repeat(64)
        );
        let unified_rt = StandardRuntime::parse(
            "registry.example.invalid/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            &format!(
                "registry.example.invalid/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222 \
                 3333333333333333333333333333333333333333333333333333333333333333 \
                 44444444444444444444444444444444 \
                 {unified_disk_image}"
            ),
        )
        .unwrap()
        .map(|rt| rt.with_systemd_repository(&RuntimeImages::example()));
        let unified_standard_cfg = SandboxWorkerCfg {
            runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
            standard_runtime: unified_rt.clone(),
            ..SandboxWorkerCfg::default()
        };
        for (input, fork) in [
            ("workspace", None),
            ("workspace", Some(true)),
            (SYSTEMD_IMAGE, None),
            (SYSTEMD_IMAGE, Some(true)),
        ] {
            let resolved = resolve_create_workspace_image(
                input,
                &unified_standard_cfg,
                "standard",
                false,
                fork,
            );
            assert_eq!(resolved, unified_disk_image, "{input} {fork:?}");
            assert_eq!(
                crate::sandbox::systemd_workspace::deployment_refusal(
                    &RuntimeImages::example(),
                    &resolved,
                    "standard",
                    RUNTIME_PROFILE_STANDARD,
                ),
                None
            );
        }
        let unified_commodity_cfg = SandboxWorkerCfg {
            runtime_profile: RUNTIME_PROFILE_COMMODITY.into(),
            standard_runtime: unified_rt,
            ..SandboxWorkerCfg::default()
        };
        assert_eq!(
            resolve_create_workspace_image(
                SYSTEMD_IMAGE,
                &unified_commodity_cfg,
                "standard",
                false,
                None
            ),
            SYSTEMD_IMAGE
        );
    }

    #[test]
    fn canonical_project_spec_serialization_contains_bindings_but_no_resolved_values() {
        let project_spec = codewire_project::parse_project_yaml(
            r#"
repositories:
  - source: https://example.test/org/app.git
    revision: deadbeef
credentials: {profile: user/work}
"#,
        )
        .unwrap()
        .spec;
        let value = serde_json::to_value(project_spec).unwrap();

        assert_eq!(value["schema_version"], 1);
        assert_eq!(value["credentials"]["profile"], "user/work");
        let encoded = value.to_string();
        for forbidden in ["host_path", "token", "secret_value", "backend_socket"] {
            assert!(!encoded.contains(forbidden), "unexpected {forbidden}");
        }
    }

    #[test]
    fn a_network_on_create_needs_a_mesh_name_hosted_mesh_and_a_node_name() {
        let code = |result: AppResult<()>| match result {
            Err(AppError::Coded { code, .. }) => code,
            other => panic!("unexpected {other:?}"),
        };
        let hosted = crate::worker::create::SandboxWorkerCfg {
            mesh_public_url: "https://mesh.example.test".into(),
            ..Default::default()
        };
        let none = crate::worker::create::SandboxWorkerCfg::default();

        // No network: nothing to check, whatever the name or platform.
        assert!(validate_network_request(None, Some("not a node"), &none).is_ok());
        assert!(validate_network_request(Some("work"), None, &hosted).is_ok());
        assert!(validate_network_request(Some("work"), Some("app-1"), &hosted).is_ok());
        assert!(validate_network_request(Some("work"), Some(""), &hosted).is_ok());
        for network in ["", "a b", "cloud:work", "local:work"] {
            assert_eq!(
                code(validate_network_request(Some(network), None, &hosted)),
                "invalid_network",
                "{network}"
            );
        }
        assert_eq!(
            code(validate_network_request(Some("work"), None, &none)),
            "mesh_unavailable"
        );
        assert_eq!(
            code(validate_network_request(
                Some("work"),
                Some("my app"),
                &hosted
            )),
            "invalid_node_name"
        );
    }

    #[test]
    fn create_environment_rejects_noncanonical_typed_project_spec() {
        let mut body = CreateEnvironmentBody::default();
        body.project_spec.schema_version = 0;
        let error = apply_project_spec_defaults(&mut body).unwrap_err();
        assert!(matches!(
            error,
            AppError::Coded {
                code: "invalid_project_spec",
                ..
            }
        ));
    }

    #[test]
    fn create_environment_requires_one_unambiguous_preset_selector() {
        for mut body in [
            CreateEnvironmentBody {
                preset_id: Some(String::new()),
                ..Default::default()
            },
            CreateEnvironmentBody {
                preset_id: Some("preset_exact".to_owned()),
                project_spec: codewire_project::parse_project_yaml("preset: rust\n")
                    .unwrap()
                    .spec,
                ..Default::default()
            },
        ] {
            let error = apply_project_spec_defaults(&mut body).unwrap_err();
            assert!(matches!(
                error,
                AppError::Coded {
                    code: "invalid_preset_selection",
                    ..
                }
            ));
        }
    }

    #[test]
    fn preset_scope_rejects_malformed_or_cross_organization_rows() {
        assert!(preset_is_visible_to_org(Some("org-a"), false, "org-a"));
        assert!(preset_is_visible_to_org(None, true, "org-a"));
        assert!(!preset_is_visible_to_org(Some("org-b"), false, "org-a"));
        assert!(!preset_is_visible_to_org(Some("org-a"), true, "org-a"));
        assert!(!preset_is_visible_to_org(None, false, "org-a"));
    }

    #[test]
    fn a_preset_with_an_image_override_remains_one_canonical_selection() {
        let mut body = CreateEnvironmentBody {
            project_spec: codewire_project::parse_project_yaml(
                "preset: rust\nimage: ghcr.io/example/rust@sha256:abc\n",
            )
            .unwrap()
            .spec,
            ..Default::default()
        };

        apply_project_spec_defaults(&mut body).unwrap();
        assert_eq!(body.project_spec.preset, "rust");
        assert_eq!(body.project_spec.image, "ghcr.io/example/rust@sha256:abc");
    }

    #[test]
    fn environment_resource_validation_rejects_each_non_positive_effective_value() {
        let cases = [
            (
                (Some(0), Some(4096), Some(10), Some(3600)),
                "project_spec.resources.cpu_millicores must be greater than zero",
            ),
            (
                (Some(2000), Some(0), Some(10), Some(3600)),
                "project_spec.resources.memory_mib must be greater than zero",
            ),
            (
                (Some(2000), Some(4096), Some(0), Some(3600)),
                "project_spec.resources.disk_gib must be greater than zero",
            ),
            (
                (Some(2000), Some(4096), Some(10), Some(-1)),
                "ttl_seconds must be greater than zero",
            ),
        ];

        for ((cpu, memory, disk, ttl), expected_detail) in cases {
            let Err(AppError::Coded {
                status,
                code,
                detail,
            }) = validate_environment_resources(cpu, memory, disk, ttl)
            else {
                panic!("expected a coded resource validation error");
            };
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(code, "invalid_resources");
            assert_eq!(detail, expected_detail);
        }
    }

    #[test]
    fn environment_resource_validation_accepts_positive_values_and_absent_ttl() {
        validate_environment_resources(Some(1), Some(1), Some(1), Some(1)).unwrap();
        validate_environment_resources(Some(2000), Some(4096), Some(10), None).unwrap();
    }

    #[test]
    fn hosted_disk_is_at_most_200_gib() {
        validate_environment_resources(Some(2000), Some(8192), Some(200), None).unwrap();
        let Err(AppError::Coded {
            status,
            code,
            detail,
        }) = validate_environment_resources(Some(2000), Some(8192), Some(201), None)
        else {
            panic!("a 201 GiB disk must be refused");
        };
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(code, "disk_limit_exceeded");
        assert_eq!(
            detail,
            "project_spec.resources.disk_gib is 201 GiB; a hosted workspace disk is at most 200 GiB"
        );
    }

    #[test]
    fn a_create_without_a_disk_gets_120_gib_and_a_confidential_one_its_own_limit() {
        let mut nothing = codewire_project::ProjectSpec::default();
        apply_environment_resource_defaults(&mut nothing, "standard");
        assert_eq!(
            nothing.resources,
            codewire_project::ResourceSpec {
                cpu_millicores: Some(2_000),
                memory_mib: Some(8_192),
                disk_gib: Some(120),
            }
        );

        let mut compute_only = image_project_spec("workspace", Some(4_000), Some(16_384), None);
        apply_environment_resource_defaults(&mut compute_only, "standard");
        assert_eq!(compute_only.resources.disk_gib, Some(120));

        let mut explicit = image_project_spec("workspace", None, None, Some(160));
        apply_environment_resource_defaults(&mut explicit, "standard");
        assert_eq!(explicit.resources.disk_gib, Some(160));

        // A confidential volume supports at most 50 GiB, so its default is 50
        // and never trips the limit the caller did not ask for.
        let mut confidential = codewire_project::ProjectSpec::default();
        apply_environment_resource_defaults(&mut confidential, "confidential");
        assert_eq!(confidential.resources.disk_gib, Some(50));
        validate_confidential_storage_size("confidential", 50).unwrap();
        // Its images unpack into guest RAM, so it defaults to 16 GiB, and a
        // caller's own memory is kept.
        assert_eq!(confidential.resources.memory_mib, Some(16_384));
        let mut confidential_memory = image_project_spec("workspace", None, Some(32_768), None);
        apply_environment_resource_defaults(&mut confidential_memory, "confidential");
        assert_eq!(confidential_memory.resources.memory_mib, Some(32_768));
        let mut confidential_explicit = image_project_spec("workspace", None, None, Some(80));
        apply_environment_resource_defaults(&mut confidential_explicit, "confidential");
        assert_eq!(confidential_explicit.resources.disk_gib, Some(80));
        assert!(matches!(
            validate_confidential_storage_size("confidential", 80),
            Err(AppError::Coded {
                code: "confidential_disk_limit_exceeded",
                ..
            })
        ));
    }

    #[test]
    fn short_id_is_4_hex_chars() {
        let id = generate_short_id();
        assert_eq!(id.len(), 4);
        assert!(id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// One synthetic organization whose explicit quota allows `limit`
    /// concurrent environments, for the capacity database tests.
    struct QuotaFixture {
        credit_enforcement: codewire_server_core::credit_enforcement::CreditEnforcement,
        pool: sqlx::PgPool,
        user: AuthUser,
        org_id: String,
        preset_id: String,
    }

    impl QuotaFixture {
        async fn new(max_connections: u32, limit: i32) -> Self {
            let database_url = std::env::var("TEST_DATABASE_URL")
                .expect("ignored DB test requires TEST_DATABASE_URL");
            let pool = PgPoolOptions::new()
                .max_connections(max_connections)
                .connect(&database_url)
                .await
                .unwrap();
            let suffix = uuid::Uuid::new_v4().simple().to_string();
            let user_id = format!("user_quota_{suffix}");
            let org_id = format!("org_quota_{suffix}");
            let preset_id = format!("preset_quota_{suffix}");
            sqlx::query("INSERT INTO users (id, email) VALUES ($1, $2)")
                .bind(&user_id)
                .bind(format!("{user_id}@example.test"))
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query(
                "INSERT INTO organizations (id, name, slug, created_by) VALUES ($1, $2, $3, $4)",
            )
            .bind(&org_id)
            .bind(format!("Quota {suffix}"))
            .bind(format!("quota-{suffix}"))
            .bind(&user_id)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query("INSERT INTO org_members (id, org_id, user_id) VALUES ($1, $2, $3)")
                .bind(format!("member_quota_{suffix}"))
                .bind(&org_id)
                .bind(&user_id)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query(
                r#"INSERT INTO environment_quotas
                     (org_id, max_concurrent_environments, max_concurrent_sandbox,
                      max_cpu_millicores, max_memory_mb)
                   VALUES ($1, $2, $2, -1, -1)"#,
            )
            .bind(&org_id)
            .bind(limit)
            .execute(&pool)
            .await
            .unwrap();
            sqlx::query(
                r#"INSERT INTO environment_presets (id, org_id, name, build_status, project_spec)
                   VALUES ($1, $2, 'Quota test', 'ready',
                           '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)"#,
            )
            .bind(&preset_id)
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
            Self {
                pool,
                user: AuthUser {
                    user_id,
                    org_id: None,
                    is_admin: false,
                    via_api_key: false,
                },
                org_id,
                preset_id,
                credit_enforcement: Default::default(),
            }
        }

        async fn create(&self, body: &CreateEnvironmentBody) -> AppResult<Environment> {
            let quota = get_org_quota(&self.pool, &self.org_id).await.unwrap();
            insert_environment(
                &self.pool,
                InsertEnvironmentParams {
                    credit_enforcement: self.credit_enforcement,
                    org_id: &self.org_id,
                    user: &self.user,
                    preset_id: Some(&self.preset_id),
                    preset_name: None,
                    env_type: "sandbox",
                    name: body.name.clone(),
                    cpu_millicores: 1_000,
                    memory_mb: 1_024,
                    disk_gb: 10,
                    isolation_tier: "standard",
                    ttl_seconds: None,
                    body,
                    runtime: RecordedRuntime {
                        systemd_workspace: false,
                        profile: "commodity".into(),
                        storage_layout: Default::default(),
                    },
                    quota,
                    standard_runtime: None,
                    region: crate::api::regions::DEFAULT_REGION,
                    cell_id: crate::api::regions::DEFAULT_CELL_ID,
                    import_spec: None,
                },
            )
            .await
        }

        async fn environment_count(&self) -> i64 {
            sqlx::query_scalar("SELECT COUNT(*) FROM environments WHERE org_id = $1")
                .bind(&self.org_id)
                .fetch_one(&self.pool)
                .await
                .unwrap()
        }

        async fn cleanup(self) {
            for (sql, id) in [
                ("DELETE FROM environments WHERE org_id = $1", &self.org_id),
                (
                    "DELETE FROM environment_presets WHERE id = $1",
                    &self.preset_id,
                ),
                (
                    "DELETE FROM environment_quotas WHERE org_id = $1",
                    &self.org_id,
                ),
                ("DELETE FROM org_members WHERE org_id = $1", &self.org_id),
                ("DELETE FROM organizations WHERE id = $1", &self.org_id),
                ("DELETE FROM users WHERE id = $1", &self.user.user_id),
            ] {
                sqlx::query(sql).bind(id).execute(&self.pool).await.unwrap();
            }
        }
    }

    async fn grant_credit(pool: &sqlx::PgPool, org_id: &str, key: &str, amount_nano_eur: i64) {
        sqlx::query(
            "INSERT INTO billing_credit_ledger \
             (organization_id, entry_kind, amount_nano_eur, idempotency_key, actor_user_id, reason) \
             VALUES ($1, 'adjustment', $2, $3, 'test', 'test credit')",
        )
        .bind(org_id)
        .bind(amount_nano_eur)
        .bind(key)
        .execute(pool)
        .await
        .unwrap();
    }

    fn is_credit_exhausted(error: &AppError) -> bool {
        matches!(
            error,
            AppError::Coded {
                status: StatusCode::PAYMENT_REQUIRED,
                code: "credit_exhausted",
                ..
            }
        )
    }

    #[test]
    fn only_a_create_that_names_a_policy_needs_the_switch() {
        use crate::api::network_policies::NetworkPolicyFlags;
        let named = CreateEnvironmentBody {
            network_policy: Some("web".into()),
            ..Default::default()
        };
        let off = NetworkPolicyFlags::default();
        assert!(matches!(
            require_network_policies(off, &named),
            Err(AppError::Coded {
                code: "NETWORK_POLICIES_DISABLED",
                ..
            })
        ));
        assert!(require_network_policies(off, &CreateEnvironmentBody::default()).is_ok());
        assert!(
            require_network_policies(
                NetworkPolicyFlags {
                    enabled: true,
                    ..NetworkPolicyFlags::default()
                },
                &named
            )
            .is_ok()
        );
    }

    /// #4000: a create records the network policy it names in its own
    /// transaction. Naming none is `open` by default; naming one that does not
    /// resolve leaves no environment behind.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_a_create_records_its_network_policy_or_creates_nothing() {
        let fixture = QuotaFixture::new(2, 6).await;
        let unselected = fixture
            .create(&CreateEnvironmentBody::default())
            .await
            .unwrap();
        let reference = |environment: &Environment| {
            environment
                .network_policy
                .as_ref()
                .map(|policy| policy.reference.clone())
        };
        assert_eq!(reference(&unselected).as_deref(), Some(""));
        let locked = fixture
            .create(&CreateEnvironmentBody {
                network_policy: Some("locked".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(reference(&locked).as_deref(), Some("locked"));
        let error = fixture
            .create(&CreateEnvironmentBody {
                network_policy: Some("missing".into()),
                ..Default::default()
            })
            .await
            .expect_err("an unknown policy is refused");
        assert!(
            matches!(
                error,
                AppError::Coded {
                    code: "network_policy_not_found",
                    ..
                }
            ),
            "{error:?}"
        );
        assert_eq!(fixture.environment_count().await, 2);
        fixture.cleanup().await;
    }

    /// A create stores the labels its request names, and one that names none
    /// has the empty set (#5804).
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_a_create_stores_its_labels() {
        let fixture = QuotaFixture::new(2, 6).await;
        let labels: super::super::environment_labels::Labels = [("team", "search"), ("job", "")]
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value.to_owned()))
            .collect();
        let labelled = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            fixture.create(&CreateEnvironmentBody {
                labels: labels.clone(),
                ..Default::default()
            }),
        )
        .await
        .expect("the create finishes")
        .unwrap();
        assert_eq!(labelled.labels, labels);
        let plain = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            fixture.create(&CreateEnvironmentBody::default()),
        )
        .await
        .expect("the create finishes")
        .unwrap();
        assert!(plain.labels.is_empty(), "{:?}", plain.labels);
        let stored: Vec<serde_json::Value> = sqlx::query_scalar(
            "SELECT labels FROM environments WHERE org_id = $1 ORDER BY labels = '{}'::jsonb",
        )
        .bind(&fixture.org_id)
        .fetch_all(&fixture.pool)
        .await
        .unwrap();
        assert_eq!(
            stored,
            [
                serde_json::json!({"team": "search", "job": ""}),
                serde_json::json!({})
            ]
        );
        fixture.cleanup().await;
    }

    /// #3381: with no credit left and enforcement on, a Regular or Discounted
    /// organization's creates and starts are refused and leave nothing
    /// behind; Unlimited is never refused, and new credit admits again. With
    /// enforcement off, nothing is refused for credit.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_quota_zero_credit_refuses_creates_and_starts_except_on_unlimited() {
        let mut fixture = QuotaFixture::new(2, 6).await;
        fixture
            .create(&CreateEnvironmentBody::default())
            .await
            .expect("with enforcement off, no credit refuses nothing");
        // Activate a PAYG plan so plan gating passes and zero-credit enforcement is exercised (#7762).
        sqlx::query(
            "UPDATE organizations SET billing_plan = 'payg', billing_status = 'active' WHERE id = $1",
        )
        .bind(&fixture.org_id)
        .execute(&fixture.pool)
        .await
        .unwrap();
        fixture.credit_enforcement = CreditEnforcement::On;
        let error = fixture
            .create(&CreateEnvironmentBody::default())
            .await
            .expect_err("a create at zero credit is refused");
        assert!(is_credit_exhausted(&error), "{error:?}");
        assert_eq!(fixture.environment_count().await, 1);

        let environment_id = format!("{}_stopped", fixture.org_id);
        sqlx::query(
            r#"INSERT INTO environments
                 (id, org_id, created_by, type, preset_id, state, desired_state,
                  cpu_millicores, memory_mb, isolation_tier, project_spec)
               VALUES ($1, $2, $3, 'sandbox', $4, 'stopped', 'stopped', 1000, 1024,
                       'standard',
                       '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)"#,
        )
        .bind(&environment_id)
        .bind(&fixture.org_id)
        .bind(&fixture.user.user_id)
        .bind(&fixture.preset_id)
        .execute(&fixture.pool)
        .await
        .unwrap();
        let start = || async {
            crate::lifecycle::Service::for_pool(fixture.pool.clone())
                .admit_start(
                    &environment_id,
                    &fixture.org_id,
                    "standard",
                    crate::lifecycle::StartQuota {
                        credit_enforcement: CreditEnforcement::On,
                        quota: get_org_quota(&fixture.pool, &fixture.org_id).await.unwrap(),
                        env_type: "sandbox",
                        cpu_millicores: 1_000,
                        memory_mb: 1_024,
                    },
                )
                .await
        };
        // Usage that outran the credit refuses too.
        sqlx::query(
            "INSERT INTO billing_credit_ledger \
             (organization_id, entry_kind, amount_nano_eur, idempotency_key, rate_card, \
              usage_started_at, usage_ended_at) \
             VALUES ($1, 'usage', -1, 'usage-overrun', 'regular', now() - interval '1 minute', now())",
        )
        .bind(&fixture.org_id)
        .execute(&fixture.pool)
        .await
        .unwrap();
        let error = start()
            .await
            .expect_err("a start below zero credit is refused");
        let error = error
            .downcast::<AppError>()
            .expect("the refusal is an AppError");
        assert!(is_credit_exhausted(&error), "{error:?}");
        let desired: String =
            sqlx::query_scalar("SELECT desired_state FROM environments WHERE id = $1")
                .bind(&environment_id)
                .fetch_one(&fixture.pool)
                .await
                .unwrap();
        assert_eq!(desired, "stopped");

        // A regular org with a per-org usage discount draws credit too.
        sqlx::query(
            "UPDATE organizations SET rate_card = 'regular', usage_discount_bps = 3000 WHERE id = $1",
        )
        .bind(&fixture.org_id)
        .execute(&fixture.pool)
        .await
        .unwrap();
        let error = fixture
            .create(&CreateEnvironmentBody::default())
            .await
            .expect_err("Regular with usage discount at zero credit is refused");
        assert!(is_credit_exhausted(&error), "{error:?}");

        // Unlimited is never refused for credit.
        sqlx::query("UPDATE organizations SET rate_card = 'unlimited' WHERE id = $1")
            .bind(&fixture.org_id)
            .execute(&fixture.pool)
            .await
            .unwrap();
        fixture
            .create(&CreateEnvironmentBody::default())
            .await
            .expect("Unlimited creates without credit");

        // Back on Regular, new credit admits the start.
        sqlx::query("UPDATE organizations SET rate_card = 'regular' WHERE id = $1")
            .bind(&fixture.org_id)
            .execute(&fixture.pool)
            .await
            .unwrap();
        grant_credit(&fixture.pool, &fixture.org_id, "top-up", 20_000_000_000).await;
        start().await.expect("credit admits the start again");

        // A balance that cannot be read refuses, retryably.
        let quota = get_org_quota(&fixture.pool, &fixture.org_id).await.unwrap();
        let mut transaction = fixture.pool.begin().await.unwrap();
        sqlx::query(
            "CREATE TEMPORARY TABLE billing_credit_balances (organization_id text) ON COMMIT DROP",
        )
        .execute(&mut *transaction)
        .await
        .unwrap();
        let error = reserve_capacity(
            &mut transaction,
            &fixture.org_id,
            CapacityRequest {
                credit_enforcement: CreditEnforcement::On,
                quota,
                env_type: "sandbox",
                backend: crate::runtime::RuntimeBackend::Kubernetes,
                cpu_millicores: 1_000,
                memory_mb: 1_024,
                disk_gb: 10,
                user_id: None,
            },
        )
        .await
        .expect_err("an unreadable balance must refuse the create");
        transaction.rollback().await.unwrap();
        assert!(
            matches!(
                error,
                AppError::Coded {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    code: "credit_unavailable",
                    ..
                }
            ),
            "{error:?}"
        );
        fixture.cleanup().await;
    }

    fn is_quota_exceeded(error: &AppError) -> bool {
        matches!(
            error,
            AppError::Coded {
                code: "quota_exceeded",
                ..
            }
        )
    }

    /// #3256: parallel creates at the quota boundary. The organization has
    /// one free slot of three; ten creates race for it and exactly one wins.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_quota_parallel_creates_at_the_limit_admit_exactly_the_free_slots() {
        const RACERS: usize = 10;
        let fixture = QuotaFixture::new(RACERS as u32 + 2, 3).await;
        let body = CreateEnvironmentBody::default();
        for _ in 0..2 {
            fixture
                .create(&body)
                .await
                .expect("a create below the limit is admitted");
        }

        let start = std::sync::Arc::new(tokio::sync::Barrier::new(RACERS));
        let fixture = std::sync::Arc::new(fixture);
        let mut racers = tokio::task::JoinSet::new();
        for _ in 0..RACERS {
            let (fixture, start) = (fixture.clone(), start.clone());
            racers.spawn(async move {
                let body = CreateEnvironmentBody::default();
                start.wait().await;
                fixture.create(&body).await.map(|_| ())
            });
        }
        let (mut admitted, mut refused) = (0, 0);
        while let Some(outcome) = racers.join_next().await {
            match outcome.unwrap() {
                Ok(()) => admitted += 1,
                Err(error) if is_quota_exceeded(&error) => refused += 1,
                Err(error) => panic!("unexpected create error: {error:?}"),
            }
        }
        assert_eq!((admitted, refused), (1, RACERS - 1));
        assert_eq!(fixture.environment_count().await, 3);

        let fixture = std::sync::Arc::into_inner(fixture).unwrap();
        fixture.cleanup().await;
    }

    /// A create that fails after its reservation (here, an invalid Mesh node
    /// name, checked after the row is inserted) rolls back and frees the slot.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_quota_failed_create_releases_its_reservation() {
        let fixture = QuotaFixture::new(2, 1).await;
        let failing = CreateEnvironmentBody {
            name: Some("not a node name".into()),
            network: Some("quota-net".into()),
            ..Default::default()
        };
        let error = fixture
            .create(&failing)
            .await
            .expect_err("an invalid node name fails the create after its reservation");
        assert!(matches!(
            error,
            AppError::Coded {
                code: "invalid_node_name",
                ..
            }
        ));
        assert_eq!(fixture.environment_count().await, 0);
        fixture
            .create(&CreateEnvironmentBody::default())
            .await
            .expect("the failed create left its slot free");
        let error = fixture
            .create(&CreateEnvironmentBody::default())
            .await
            .expect_err("the quota is now full");
        assert!(is_quota_exceeded(&error));
        assert_eq!(fixture.environment_count().await, 1);
        fixture.cleanup().await;
    }

    fn named(name: &str) -> CreateEnvironmentBody {
        CreateEnvironmentBody {
            name: Some(name.into()),
            ..Default::default()
        }
    }

    fn is_name_taken(error: &AppError, name: &str) -> bool {
        matches!(
            error,
            AppError::Coded {
                status: StatusCode::CONFLICT,
                code: "environment_name_taken",
                detail,
            } if *detail == format!(
                "cloud environment \"{name}\" already exists (remove it with `cw --cloud rm {name}` or choose another --name)"
            )
        )
    }

    /// #4717 R1: a live environment's name is refused, in the local VM's
    /// sentence; a removed one's is free again, and another organization's
    /// names are its own.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_a_create_refuses_a_live_environments_name_in_its_organization() {
        let fixture = QuotaFixture::new(2, 6).await;
        let first = fixture.create(&named("app")).await.unwrap();
        let error = fixture
            .create(&named("app"))
            .await
            .expect_err("a second live environment named app is refused");
        assert!(is_name_taken(&error, "app"), "{error:?}");
        assert_eq!(fixture.environment_count().await, 1);

        let other = QuotaFixture::new(2, 6).await;
        other
            .create(&named("app"))
            .await
            .expect("another organization may use the name");

        for state in ["destroying", "destroyed"] {
            sqlx::query("UPDATE environments SET state = $2 WHERE id = $1")
                .bind(&first.id)
                .bind(state)
                .execute(&fixture.pool)
                .await
                .unwrap();
            let again = fixture
                .create(&named("app"))
                .await
                .unwrap_or_else(|error| panic!("a {state} environment's name is free: {error:?}"));
            sqlx::query("DELETE FROM environments WHERE id = $1")
                .bind(&again.id)
                .execute(&fixture.pool)
                .await
                .unwrap();
        }
        other.cleanup().await;
        fixture.cleanup().await;
    }

    /// #4717 R1: creates of one name race under the organization lock and
    /// exactly one wins.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_parallel_creates_of_one_name_admit_exactly_one() {
        const RACERS: usize = 10;
        let fixture = std::sync::Arc::new(QuotaFixture::new(RACERS as u32 + 2, 20).await);
        let start = std::sync::Arc::new(tokio::sync::Barrier::new(RACERS));
        let mut racers = tokio::task::JoinSet::new();
        for _ in 0..RACERS {
            let (fixture, start) = (fixture.clone(), start.clone());
            racers.spawn(async move {
                start.wait().await;
                fixture.create(&named("race")).await.map(|_| ())
            });
        }
        let (mut admitted, mut refused) = (0, 0);
        while let Some(outcome) = racers.join_next().await {
            match outcome.unwrap() {
                Ok(()) => admitted += 1,
                Err(error) if is_name_taken(&error, "race") => refused += 1,
                Err(error) => panic!("unexpected create error: {error:?}"),
            }
        }
        assert_eq!((admitted, refused), (1, RACERS - 1));
        assert_eq!(fixture.environment_count().await, 1);
        std::sync::Arc::into_inner(fixture).unwrap().cleanup().await;
    }

    /// #7140 / #7387: under PostgreSQL READ COMMITTED (e.g. `OrgLockMode::Share`),
    /// a second transaction blocked on `pg_advisory_xact_lock` inside
    /// `admitted_name` must capture a fresh MVCC snapshot *after* acquiring the
    /// advisory lock so it observes the first transaction's committed insert and
    /// fails closed with `409 environment_name_taken`.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_admitted_name_waiter_sees_committed_insert_under_read_committed() {
        let fixture = QuotaFixture::new(4, 20).await;
        let name = "mvcc-race-name";

        let mut tx1 = fixture.pool.begin().await.unwrap();
        let admitted = environment_name::admitted_name(&mut tx1, &fixture.org_id, Some(name))
            .await
            .unwrap();
        assert_eq!(admitted, name);

        // Start a concurrent transaction that blocks inside `admitted_name`
        // BEFORE `tx1` inserts or commits the row.
        let pool2 = fixture.pool.clone();
        let org_id2 = fixture.org_id.clone();
        let waiter = tokio::spawn(async move {
            let mut tx2 = pool2.begin().await.unwrap();
            let result = environment_name::admitted_name(&mut tx2, &org_id2, Some(name)).await;
            let _ = tx2.rollback().await;
            result
        });

        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            !waiter.is_finished(),
            "second transaction must block on the name advisory lock while tx1 holds it"
        );

        let env_id = format!("{}_mvcc_winner", fixture.org_id);
        sqlx::query(
            r#"INSERT INTO environments
                 (id, org_id, created_by, type, preset_id, name, state, desired_state,
                  cpu_millicores, memory_mb, isolation_tier, project_spec)
               VALUES ($1, $2, $3, 'sandbox', $4, $5, 'pending', 'started', 1000, 1024,
                       'standard',
                       '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)"#,
        )
        .bind(&env_id)
        .bind(&fixture.org_id)
        .bind(&fixture.user.user_id)
        .bind(&fixture.preset_id)
        .bind(name)
        .execute(&mut *tx1)
        .await
        .unwrap();
        tx1.commit().await.unwrap();

        let err = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("waiter must resume once tx1 commits")
            .unwrap()
            .expect_err("waiter must observe tx1's committed row and return 409");
        assert!(is_name_taken(&err, name), "{err:?}");

        fixture.cleanup().await;
    }

    /// #3256: the start path counts and records the start intent under the
    /// same organization lock. One slot is free and two stopped environments
    /// start at once: exactly one is admitted.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_quota_parallel_starts_at_the_limit_admit_exactly_the_free_slot() {
        let fixture = QuotaFixture::new(4, 1).await;
        let mut stopped = Vec::new();
        for index in 0..2 {
            let environment_id = format!("{}_stopped_{index}", fixture.org_id);
            sqlx::query(
                r#"INSERT INTO environments
                     (id, org_id, created_by, type, preset_id, state, desired_state,
                      cpu_millicores, memory_mb, isolation_tier, project_spec)
                   VALUES ($1, $2, $3, 'sandbox', $4, 'stopped', 'stopped', 1000, 1024,
                           'standard',
                           '{"schema_version":1,"working_directory":"/workspace"}'::jsonb)"#,
            )
            .bind(&environment_id)
            .bind(&fixture.org_id)
            .bind(&fixture.user.user_id)
            .bind(&fixture.preset_id)
            .execute(&fixture.pool)
            .await
            .unwrap();
            stopped.push(environment_id);
        }
        let quota = get_org_quota(&fixture.pool, &fixture.org_id).await.unwrap();
        let start = |environment_id: &str| {
            let (pool, org_id, environment_id) = (
                fixture.pool.clone(),
                fixture.org_id.clone(),
                environment_id.to_owned(),
            );
            async move {
                crate::lifecycle::Service::for_pool(pool)
                    .admit_start(
                        &environment_id,
                        &org_id,
                        "standard",
                        crate::lifecycle::StartQuota {
                            credit_enforcement: Default::default(),
                            quota,
                            env_type: "sandbox",
                            cpu_millicores: 1_000,
                            memory_mb: 1_024,
                        },
                    )
                    .await
            }
        };
        let (first, second) = tokio::join!(start(&stopped[0]), start(&stopped[1]));
        let mut refused = 0;
        for outcome in [first, second] {
            if let Err(error) = outcome {
                let error = error
                    .downcast::<AppError>()
                    .expect("a refused start carries its AppError");
                assert!(is_quota_exceeded(&error), "unexpected refusal: {error:?}");
                refused += 1;
            }
        }
        assert_eq!(refused, 1);
        let starting: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM environments WHERE org_id = $1 AND desired_state = 'started'",
        )
        .bind(&fixture.org_id)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        assert_eq!(starting, 1);
        sqlx::query("DELETE FROM environment_lifecycle_journal WHERE environment_id = ANY($1)")
            .bind(&stopped)
            .execute(&fixture.pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM environment_logs WHERE environment_id = ANY($1)")
            .bind(&stopped)
            .execute(&fixture.pool)
            .await
            .unwrap();
        fixture.cleanup().await;
    }

    /// When the organization's limits cannot be read, admission refuses with
    /// the retryable quota_unavailable instead of falling back to looser
    /// limits (#3256): its card or own quota, and the defaults it falls back
    /// to.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_quota_refuses_when_limits_cannot_be_read() {
        // One connection, so a temporary table shadows the real one for every
        // query the pool runs.
        let fixture = QuotaFixture::new(1, 5).await;
        let refused = |result: Result<OrgQuota, AppError>| {
            assert!(
                matches!(
                    result,
                    Err(AppError::Coded {
                        status: StatusCode::SERVICE_UNAVAILABLE,
                        code: "quota_unavailable",
                        ..
                    })
                ),
                "{result:?}"
            );
        };
        admission_quota(&fixture.pool, &fixture.org_id)
            .await
            .expect("readable limits admit");
        sqlx::query("CREATE TEMPORARY TABLE environment_quotas (org_id text)")
            .execute(&fixture.pool)
            .await
            .unwrap();
        refused(admission_quota(&fixture.pool, &fixture.org_id).await);
        sqlx::query("DROP TABLE pg_temp.environment_quotas")
            .execute(&fixture.pool)
            .await
            .unwrap();
        // Without its own quota the organization falls back to the defaults,
        // and an unreadable default refuses too.
        sqlx::query("DELETE FROM environment_quotas WHERE org_id = $1")
            .bind(&fixture.org_id)
            .execute(&fixture.pool)
            .await
            .unwrap();
        sqlx::query("CREATE TEMPORARY TABLE environment_quota_defaults (singleton boolean)")
            .execute(&fixture.pool)
            .await
            .unwrap();
        refused(admission_quota(&fixture.pool, &fixture.org_id).await);
        sqlx::query("DROP TABLE pg_temp.environment_quota_defaults")
            .execute(&fixture.pool)
            .await
            .unwrap();
        admission_quota(&fixture.pool, &fixture.org_id)
            .await
            .expect("the defaults admit again once readable");
        fixture.cleanup().await;
    }

    /// When the organization's usage cannot be counted, the reservation
    /// refuses with a retryable error instead of admitting the create.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_quota_refuses_when_usage_cannot_be_counted() {
        let fixture = QuotaFixture::new(2, 5).await;
        let quota = get_org_quota(&fixture.pool, &fixture.org_id).await.unwrap();
        let mut transaction = fixture.pool.begin().await.unwrap();
        // A temporary table shadows `environments` for this transaction only,
        // so the usage count fails while the organization lock succeeds.
        sqlx::query("CREATE TEMPORARY TABLE environments (org_id text) ON COMMIT DROP")
            .execute(&mut *transaction)
            .await
            .unwrap();
        let error = reserve_capacity(
            &mut transaction,
            &fixture.org_id,
            CapacityRequest {
                credit_enforcement: Default::default(),
                quota,
                env_type: "sandbox",
                backend: crate::runtime::RuntimeBackend::Kubernetes,
                cpu_millicores: 1_000,
                memory_mb: 1_024,
                disk_gb: 10,
                user_id: None,
            },
        )
        .await
        .expect_err("an unreadable usage count must refuse the create");
        transaction.rollback().await.unwrap();
        assert!(matches!(
            error,
            AppError::Coded {
                status: StatusCode::SERVICE_UNAVAILABLE,
                code: "quota_unavailable",
                ..
            }
        ));
        assert_eq!(fixture.environment_count().await, 0);
        fixture.cleanup().await;
    }

    /// #7140: an unlimited/unbounded organization's creates take `organizations
    /// FOR SHARE` instead of `FOR UPDATE`, so concurrent same-org creates make
    /// progress even while another transaction holds `organizations FOR SHARE`,
    /// while still blocking behind `organizations FOR UPDATE` (org deletion).
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_unbounded_org_creates_do_not_serialize_on_organizations_for_update() {
        const RACERS: usize = 10;
        let fixture = std::sync::Arc::new(QuotaFixture::new(RACERS as u32 + 4, 3).await);
        sqlx::query("UPDATE organizations SET rate_card = 'unlimited' WHERE id = $1")
            .bind(&fixture.org_id)
            .execute(&fixture.pool)
            .await
            .unwrap();

        // Hold an external `organizations FOR SHARE` lock for the entire burst.
        // If `insert_environment` took `FOR UPDATE`, every create would block
        // until timeout.
        let mut share_tx = fixture.pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM organizations WHERE id = $1 FOR SHARE")
            .bind(&fixture.org_id)
            .fetch_one(&mut *share_tx)
            .await
            .unwrap();

        let start = std::sync::Arc::new(tokio::sync::Barrier::new(RACERS));
        let mut racers = tokio::task::JoinSet::new();
        for _ in 0..RACERS {
            let (fixture, start) = (fixture.clone(), start.clone());
            racers.spawn(async move {
                start.wait().await;
                fixture.create(&CreateEnvironmentBody::default()).await
            });
        }
        let mut names = std::collections::BTreeSet::new();
        let mut ids = Vec::with_capacity(RACERS);
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while let Some(outcome) = racers.join_next().await {
                let env = outcome
                    .unwrap()
                    .expect("unbounded create must not block on FOR SHARE");
                let name = env
                    .name
                    .clone()
                    .expect("unbounded create must assign a generated name");
                assert!(
                    names.insert(name.clone()),
                    "duplicate generated name {name}"
                );
                ids.push(env.id);
            }
        })
        .await
        .expect("concurrent unbounded creates must complete without waiting on FOR SHARE");
        share_tx.rollback().await.unwrap();

        let owner_grants: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM environment_access \
             WHERE environment_id = ANY($1) AND user_id = $2 AND permission = 'owner'",
        )
        .bind(&ids)
        .bind(&fixture.user.user_id)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        assert_eq!(owner_grants, RACERS as i64);

        // Now hold `organizations FOR UPDATE` (simulating organization deletion)
        // and confirm `FOR SHARE` creates still strictly block behind it and
        // fail closed once `deletion_state` leaves `'active'`.
        let mut delete_tx = fixture.pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM organizations WHERE id = $1 FOR UPDATE")
            .bind(&fixture.org_id)
            .fetch_one(&mut *delete_tx)
            .await
            .unwrap();
        let blocked_fixture = fixture.clone();
        let blocked = tokio::spawn(async move {
            blocked_fixture
                .create(&CreateEnvironmentBody::default())
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        assert!(
            !blocked.is_finished(),
            "FOR SHARE create must wait behind organizations FOR UPDATE"
        );
        sqlx::query(
            "UPDATE organizations \
                SET deletion_state = 'deleting', \
                    deletion_generation = 1, \
                    deletion_operation_id = 'op-7140-test', \
                    deletion_workflow_id = 'wf-7140-test', \
                    deletion_requested_by = $2, \
                    deletion_requested_at = NOW(), \
                    deletion_phase = 'fencing' \
              WHERE id = $1",
        )
        .bind(&fixture.org_id)
        .bind(&fixture.user.user_id)
        .execute(&mut *delete_tx)
        .await
        .unwrap();
        delete_tx.commit().await.unwrap();

        let err = tokio::time::timeout(std::time::Duration::from_secs(5), blocked)
            .await
            .expect("blocked create resumes after delete_tx commits")
            .unwrap()
            .expect_err("deleting organization must refuse create");
        assert!(matches!(err, AppError::NotFound(_)), "{err:?}");

        sqlx::query(
            "UPDATE organizations \
                SET deletion_state = 'active', \
                    deletion_operation_id = NULL, \
                    deletion_workflow_id = NULL, \
                    deletion_requested_by = NULL, \
                    deletion_requested_at = NULL, \
                    deletion_phase = NULL, \
                    deletion_failure_code = NULL \
              WHERE id = $1",
        )
        .bind(&fixture.org_id)
        .execute(&fixture.pool)
        .await
        .unwrap();
        std::sync::Arc::into_inner(fixture).unwrap().cleanup().await;
    }

    /// #7140: concurrent creates requesting the same explicit name in an
    /// unlimited org (which uses `organizations FOR SHARE`) still admit
    /// exactly one via the per-`(org_id, name)` advisory lock.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_unbounded_org_parallel_creates_of_one_name_admit_exactly_one() {
        const RACERS: usize = 10;
        let fixture = std::sync::Arc::new(QuotaFixture::new(RACERS as u32 + 2, 20).await);
        sqlx::query("UPDATE organizations SET rate_card = 'unlimited' WHERE id = $1")
            .bind(&fixture.org_id)
            .execute(&fixture.pool)
            .await
            .unwrap();

        let start = std::sync::Arc::new(tokio::sync::Barrier::new(RACERS));
        let mut racers = tokio::task::JoinSet::new();
        for _ in 0..RACERS {
            let (fixture, start) = (fixture.clone(), start.clone());
            racers.spawn(async move {
                start.wait().await;
                fixture.create(&named("shared-race")).await.map(|_| ())
            });
        }
        let (mut admitted, mut refused) = (0, 0);
        while let Some(outcome) = racers.join_next().await {
            match outcome.unwrap() {
                Ok(()) => admitted += 1,
                Err(error) if is_name_taken(&error, "shared-race") => refused += 1,
                Err(error) => panic!("unexpected create error: {error:?}"),
            }
        }
        assert_eq!((admitted, refused), (1, RACERS - 1));
        assert_eq!(fixture.environment_count().await, 1);
        std::sync::Arc::into_inner(fixture).unwrap().cleanup().await;
    }

    /// #7140: if `admission_quota` observed unbounded limits before a
    /// concurrent rate-card/quota tightening, `insert_environment` detects the
    /// finite limit under `FOR SHARE`, rolls back cleanly without deadlocking,
    /// and enforces the limit under `FOR UPDATE` with zero over-quota.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_stale_unbounded_quota_retries_under_exclusive_lock_without_over_quota() {
        const RACERS: usize = 10;
        let fixture = std::sync::Arc::new(QuotaFixture::new(RACERS as u32 + 2, 3).await);
        for _ in 0..2 {
            fixture
                .create(&CreateEnvironmentBody::default())
                .await
                .expect("seed active environments below limit");
        }

        let start = std::sync::Arc::new(tokio::sync::Barrier::new(RACERS));
        let mut racers = tokio::task::JoinSet::new();
        for _ in 0..RACERS {
            let (fixture, start) = (fixture.clone(), start.clone());
            racers.spawn(async move {
                let body = CreateEnvironmentBody::default();
                start.wait().await;
                insert_environment(
                    &fixture.pool,
                    InsertEnvironmentParams {
                        credit_enforcement: fixture.credit_enforcement,
                        org_id: &fixture.org_id,
                        user: &fixture.user,
                        preset_id: Some(&fixture.preset_id),
                        preset_name: None,
                        env_type: "sandbox",
                        name: None,
                        cpu_millicores: 1_000,
                        memory_mb: 1_024,
                        disk_gb: 10,
                        isolation_tier: "standard",
                        ttl_seconds: None,
                        body: &body,
                        runtime: RecordedRuntime {
                            systemd_workspace: false,
                            profile: "commodity".into(),
                            storage_layout: Default::default(),
                        },
                        quota: crate::quota::NO_QUOTA,
                        standard_runtime: None,
                        region: crate::api::regions::DEFAULT_REGION,
                        cell_id: crate::api::regions::DEFAULT_CELL_ID,
                        import_spec: None,
                    },
                )
                .await
                .map(|_| ())
            });
        }
        let (mut admitted, mut refused) = (0, 0);
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while let Some(outcome) = racers.join_next().await {
                match outcome.unwrap() {
                    Ok(()) => admitted += 1,
                    Err(error) if is_quota_exceeded(&error) => refused += 1,
                    Err(error) => panic!("unexpected create error: {error:?}"),
                }
            }
        })
        .await
        .expect("stale NO_QUOTA retry must not deadlock");
        assert_eq!((admitted, refused), (1, RACERS - 1));
        assert_eq!(fixture.environment_count().await, 3);
        std::sync::Arc::into_inner(fixture).unwrap().cleanup().await;
    }

    /// #7140: post-`setup_complete` inline settlement atomically renames the
    /// active inline generation claim to `inline-create-done:*` and returns
    /// the updated API row in one round trip.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_finish_inline_create_and_load_api_environment_marks_claim_done_and_loads_row() {
        let fixture = QuotaFixture::new(2, 5).await;
        let created = fixture
            .create(&CreateEnvironmentBody::default())
            .await
            .unwrap();
        let active_run =
            crate::worker::activity_authority::inline_create_active_run_id(&created.id);
        let authority =
            crate::worker::activity_authority::ActivityAuthority::claim_inline_creating(
                &fixture.pool,
                &created.id,
                &active_run,
                1,
                "dev-sandboxes",
            )
            .await
            .unwrap();
        sqlx::query("UPDATE environments SET state = 'running' WHERE id = $1")
            .bind(&created.id)
            .execute(&fixture.pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE sandbox_environment_backend \
             SET setup_phase = 2, setup_complete = true WHERE environment_id = $1",
        )
        .bind(&created.id)
        .execute(&fixture.pool)
        .await
        .unwrap();

        let reloaded = finish_inline_create_and_load_api_environment(&fixture.pool, &authority)
            .await
            .unwrap()
            .expect("environment row must be returned");
        assert_eq!(reloaded.id, created.id);
        assert_eq!(reloaded.state, "running");
        assert!(reloaded.setup_complete);
        assert_eq!(reloaded.operation_generation, 1);

        let claim_run: String = sqlx::query_scalar(
            "SELECT workflow_run_id FROM environment_operation_generation_claims \
             WHERE environment_id = $1 AND generation = 1",
        )
        .bind(&created.id)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        assert_eq!(claim_run, format!("inline-create-done:{}", created.id));

        for sql in [
            "DELETE FROM environment_lifecycle_journal WHERE environment_id = $1",
            "DELETE FROM environment_logs WHERE environment_id = $1",
            "DELETE FROM environment_operation_generation_claims WHERE environment_id = $1",
            "DELETE FROM sandbox_environment_backend WHERE environment_id = $1",
        ] {
            sqlx::query(sql)
                .bind(&created.id)
                .execute(&fixture.pool)
                .await
                .unwrap();
        }
        fixture.cleanup().await;
    }

    /// #8613: plain `metal-v2` `insert_environment_with_inline_row` folds
    /// `environments` (`creating`/gen 1), `environment_operation_generation_claims`,
    /// `sandbox_environment_backend (namespace = 'metal-v2')`, initial logs, and
    /// lifecycle journal into a single Postgres transaction so `try_inline_metal_create_inner`
    /// skips `ActivityAuthority::claim_inline_creating`.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_plain_metal_v2_fast_insert_folds_claim_and_backend_in_single_tx() {
        let fixture = QuotaFixture::new(4, 10).await;
        let body = CreateEnvironmentBody {
            project_spec: codewire_project::ProjectSpec {
                image: "ghcr.io/example/workspace:v1".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let quota = admission_quota(&fixture.pool, &fixture.org_id)
            .await
            .unwrap();
        let plan = inline_warm::MetalV2InsertPlan {
            has_front_doors: false,
        };
        let (env, prefetch, _withheld) = insert_environment_with_inline_row(
            &fixture.pool,
            InsertEnvironmentParams {
                credit_enforcement: CreditEnforcement::Off,
                org_id: &fixture.org_id,
                user: &fixture.user,
                preset_id: None,
                preset_name: None,
                env_type: "sandbox",
                name: None,
                cpu_millicores: 1000,
                memory_mb: 1024,
                disk_gb: 20,
                isolation_tier: "standard",
                ttl_seconds: Some(1800),
                body: &body,
                runtime: RecordedRuntime {
                    systemd_workspace: false,
                    profile: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
                    storage_layout: Default::default(),
                },
                quota,
                standard_runtime: None,
                region: crate::api::regions::DEFAULT_REGION,
                cell_id: crate::api::regions::DEFAULT_CELL_ID,
                import_spec: None,
            },
            None,
            Some(&plan),
            None,
        )
        .await
        .unwrap();

        assert_eq!(env.state, "creating");
        assert_eq!(env.operation_generation, 1);
        let (preclaimed_row, preclaimed_run_id) = match prefetch.map(|b| *b) {
            Some(inline_warm::InlineWarmPrefetch::PreClaimedMetal { row, run_id, .. }) => {
                (*row, run_id)
            }
            other => panic!(
                "expected PreClaimedMetal prefetch, got {:?}",
                other.is_some()
            ),
        };
        assert_eq!(preclaimed_row.state, "creating");
        assert_eq!(preclaimed_row.operation_generation, 1);

        let claim_run: String = sqlx::query_scalar(
            "SELECT workflow_run_id FROM environment_operation_generation_claims \
              WHERE environment_id = $1 AND generation = 1",
        )
        .bind(&env.id)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        assert_eq!(claim_run, preclaimed_run_id);

        let backend_ns: String = sqlx::query_scalar(
            "SELECT namespace FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(&env.id)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        assert_eq!(
            backend_ns,
            crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        );

        let log_count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM environment_logs WHERE environment_id = $1")
                .bind(&env.id)
                .fetch_one(&fixture.pool)
                .await
                .unwrap();
        assert_eq!(log_count, 3);

        fixture.cleanup().await;
    }

    /// #8613: explicit-named plain `metal-v2` create (`--no-profile --name ...`)
    /// also folds `creating`/gen 1, claim, backend, logs, and journal into 1 TX.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_plain_metal_v2_explicit_name_fast_insert_folds_claim_and_backend_in_single_tx() {
        let fixture = QuotaFixture::new(4, 10).await;
        let explicit_name = format!("metal-explicit-{}", generate_short_id());
        let body = CreateEnvironmentBody {
            name: Some(explicit_name.clone()),
            project_spec: codewire_project::ProjectSpec {
                image: "ghcr.io/example/workspace:v1".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let quota = admission_quota(&fixture.pool, &fixture.org_id)
            .await
            .unwrap();
        let plan = inline_warm::MetalV2InsertPlan {
            has_front_doors: false,
        };
        let (env, prefetch, _withheld) = insert_environment_with_inline_row(
            &fixture.pool,
            InsertEnvironmentParams {
                credit_enforcement: CreditEnforcement::Off,
                org_id: &fixture.org_id,
                user: &fixture.user,
                preset_id: None,
                preset_name: None,
                env_type: "sandbox",
                name: Some(explicit_name.clone()),
                cpu_millicores: 1000,
                memory_mb: 1024,
                disk_gb: 20,
                isolation_tier: "standard",
                ttl_seconds: Some(1800),
                body: &body,
                runtime: RecordedRuntime {
                    systemd_workspace: false,
                    profile: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
                    storage_layout: Default::default(),
                },
                quota,
                standard_runtime: None,
                region: crate::api::regions::DEFAULT_REGION,
                cell_id: crate::api::regions::DEFAULT_CELL_ID,
                import_spec: None,
            },
            None,
            Some(&plan),
            None,
        )
        .await
        .unwrap();

        assert_eq!(env.name.as_deref(), Some(explicit_name.as_str()));
        assert_eq!(env.state, "creating");
        assert_eq!(env.operation_generation, 1);
        match prefetch.map(|b| *b) {
            Some(inline_warm::InlineWarmPrefetch::PreClaimedMetal {
                row,
                precommitted_binding,
                ..
            }) => {
                assert_eq!(row.state, "creating");
                assert_eq!(row.operation_generation, 1);
                assert!(precommitted_binding.is_none());
            }
            other => panic!(
                "expected PreClaimedMetal prefetch for explicit-name metal-v2, got {:?}",
                other.is_some()
            ),
        }

        fixture.cleanup().await;
    }

    /// #8613: credentialed (`--profile`) `metal-v2` create folds `environments`
    /// (`creating`/gen 1), `platform_environment_access_bindings`, generation-1
    /// claim, `sandbox_environment_backend`, and pre-committed
    /// `sandbox_workspace_bindings` + `sandbox_egress_enforcement` into a single
    /// Postgres transaction.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_credentialed_metal_v2_fast_insert_folds_claim_backend_and_binding_in_single_tx() {
        let fixture = QuotaFixture::new(4, 10).await;
        let profile_id = uuid::Uuid::new_v4().to_string();
        let mut seed_tx = fixture.pool.begin().await.unwrap();
        sqlx::query("SET CONSTRAINTS ALL DEFERRED")
            .execute(&mut *seed_tx)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO platform_access_profiles \
                (id, user_id, name, current_revision) \
             VALUES ($1, $2, 'metal-fast-profile', 1)",
        )
        .bind(&profile_id)
        .bind(&fixture.user.user_id)
        .execute(&mut *seed_tx)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO platform_access_profile_revisions (profile_id, revision) \
             VALUES ($1, 1)",
        )
        .bind(&profile_id)
        .execute(&mut *seed_tx)
        .await
        .unwrap();
        seed_tx.commit().await.unwrap();

        let body = CreateEnvironmentBody {
            confirm_personal_credentials: true,
            confirmed_with: codewire_platform_credentials::ConfirmedWith::SignIn,
            project_spec: codewire_project::ProjectSpec {
                image: "ghcr.io/example/workspace:v1".into(),
                credentials: Some(codewire_project::CredentialBinding {
                    profile: format!("platform:id:{profile_id}"),
                }),
                ..Default::default()
            },
            ..Default::default()
        };
        let quota = admission_quota(&fixture.pool, &fixture.org_id)
            .await
            .unwrap();
        let plan = inline_warm::MetalV2InsertPlan {
            has_front_doors: true,
        };
        let (env, prefetch, _withheld) = insert_environment_with_inline_row(
            &fixture.pool,
            InsertEnvironmentParams {
                credit_enforcement: CreditEnforcement::Off,
                org_id: &fixture.org_id,
                user: &fixture.user,
                preset_id: None,
                preset_name: None,
                env_type: "sandbox",
                name: None,
                cpu_millicores: 1000,
                memory_mb: 1024,
                disk_gb: 20,
                isolation_tier: "standard",
                ttl_seconds: Some(1800),
                body: &body,
                runtime: RecordedRuntime {
                    systemd_workspace: false,
                    profile: crate::sandbox::template::RUNTIME_PROFILE_METAL_V2.to_owned(),
                    storage_layout: Default::default(),
                },
                quota,
                standard_runtime: None,
                region: crate::api::regions::DEFAULT_REGION,
                cell_id: crate::api::regions::DEFAULT_CELL_ID,
                import_spec: None,
            },
            None,
            Some(&plan),
            None,
        )
        .await
        .unwrap();

        assert_eq!(env.state, "creating");
        assert_eq!(env.operation_generation, 1);
        let (preclaimed_row, preclaimed_run_id, precommitted) = match prefetch.map(|b| *b) {
            Some(inline_warm::InlineWarmPrefetch::PreClaimedMetal {
                row,
                run_id,
                precommitted_binding: Some(precommitted),
                ..
            }) => (*row, run_id, precommitted),
            other => panic!(
                "expected PreClaimedMetal with precommitted_binding, got {:?}",
                other.is_some()
            ),
        };
        assert_eq!(preclaimed_row.state, "creating");
        assert_eq!(preclaimed_row.operation_generation, 1);
        assert!(precommitted.wants_interception);
        assert_eq!(precommitted.vm_id, crate::sandbox::claim_name(&env.id));

        let claim_run: String = sqlx::query_scalar(
            "SELECT workflow_run_id FROM environment_operation_generation_claims \
              WHERE environment_id = $1 AND generation = 1",
        )
        .bind(&env.id)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        assert_eq!(claim_run, preclaimed_run_id);

        let (backend_ns, backend_pod_uid, backend_claim_uid): (
            String,
            Option<String>,
            Option<String>,
        ) = sqlx::query_as(
            "SELECT namespace, pod_uid, sandbox_claim_uid \
               FROM sandbox_environment_backend WHERE environment_id = $1",
        )
        .bind(&env.id)
        .fetch_one(&fixture.pool)
        .await
        .unwrap();
        assert_eq!(
            backend_ns,
            crate::sandbox::template::RUNTIME_PROFILE_METAL_V2
        );
        assert_eq!(
            backend_pod_uid.as_deref(),
            Some(precommitted.claim_uid.as_str())
        );
        assert_eq!(
            backend_claim_uid.as_deref(),
            Some(precommitted.claim_uid.as_str())
        );

        let (binding_env, binding_interception, binding_released): (String, bool, bool) =
            sqlx::query_as(
                "SELECT environment_id, interception, released_at IS NOT NULL \
                   FROM sandbox_workspace_bindings WHERE pod_uid = $1",
            )
            .bind(&precommitted.claim_uid)
            .fetch_one(&fixture.pool)
            .await
            .unwrap();
        assert_eq!(binding_env, env.id);
        assert!(binding_interception);
        assert!(!binding_released);

        let mut cleanup_tx = fixture.pool.begin().await.unwrap();
        sqlx::query("SET CONSTRAINTS ALL DEFERRED")
            .execute(&mut *cleanup_tx)
            .await
            .unwrap();
        sqlx::query("DELETE FROM platform_environment_access_bindings WHERE environment_id = $1")
            .bind(&env.id)
            .execute(&mut *cleanup_tx)
            .await
            .unwrap();
        sqlx::query("DELETE FROM platform_access_profile_revisions WHERE profile_id = $1")
            .bind(&profile_id)
            .execute(&mut *cleanup_tx)
            .await
            .unwrap();
        sqlx::query("DELETE FROM platform_access_profiles WHERE id = $1")
            .bind(&profile_id)
            .execute(&mut *cleanup_tx)
            .await
            .unwrap();
        cleanup_tx.commit().await.unwrap();

        fixture.cleanup().await;
    }

    /// #7140: plain `insert_environment_with_inline_row` produces a generation-1
    /// `EnvironmentRow` field-for-field equal to `load_environment_for_candidate_generation`,
    /// avoiding a redundant post-insert DB re-read on the inline-warm fast path.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_plain_insert_inline_row_equals_candidate_generation_db_load() {
        let fixture = QuotaFixture::new(2, 5).await;
        sqlx::query(
            "UPDATE organizations SET dedicated_cpu = true, systemd_environments_enabled = true \
              WHERE id = $1",
        )
        .bind(&fixture.org_id)
        .execute(&fixture.pool)
        .await
        .unwrap();

        let body = CreateEnvironmentBody {
            project_spec: codewire_project::ProjectSpec {
                image: "ghcr.io/example/workspace:v1".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let quota = admission_quota(&fixture.pool, &fixture.org_id)
            .await
            .unwrap();
        let (env, prefetch, _withheld) = insert_environment_with_inline_row(
            &fixture.pool,
            InsertEnvironmentParams {
                credit_enforcement: CreditEnforcement::Off,
                org_id: &fixture.org_id,
                user: &fixture.user,
                preset_id: None,
                preset_name: None,
                env_type: "sandbox",
                name: None,
                cpu_millicores: 1000,
                memory_mb: 1024,
                disk_gb: 20,
                isolation_tier: "standard",
                ttl_seconds: Some(1800),
                body: &body,
                runtime: RecordedRuntime {
                    systemd_workspace: false,
                    profile: "standard".to_owned(),
                    storage_layout: Default::default(),
                },
                quota,
                standard_runtime: None,
                region: crate::api::regions::DEFAULT_REGION,
                cell_id: crate::api::regions::DEFAULT_CELL_ID,
                import_spec: None,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let in_memory = match prefetch.map(|b| *b) {
            Some(inline_warm::InlineWarmPrefetch::Standard { row: Some(row), .. }) => *row,
            _ => panic!("plain create must build inline EnvironmentRow"),
        };
        let from_db = crate::worker::env_data::load_environment_for_candidate_generation(
            &fixture.pool,
            &env.id,
            1,
        )
        .await
        .unwrap();
        assert_eq!(in_memory, from_db);
        // Legacy organizations.dedicated_cpu = true must not force a standard
        // request (dedicated_cpu = false) into Reserved CPU (#8420).
        assert!(!env.dedicated_cpu);
        assert!(!in_memory.dedicated_cpu);
        assert!(!from_db.dedicated_cpu);
        // Zero-join plain INSERT must return the exact same API Environment as
        // the full 11-table LEFT JOIN `load_api_environment`.
        let loaded_api = load_api_environment(&fixture.pool, &env.id)
            .await
            .unwrap()
            .expect("inserted environment must exist");
        assert!(!loaded_api.dedicated_cpu);
        assert_eq!(
            serde_json::to_value(&env).unwrap(),
            serde_json::to_value(&loaded_api).unwrap()
        );
        assert_eq!(env.network_policy, loaded_api.network_policy);
        assert_eq!(env.tailscale, loaded_api.tailscale);
        assert_eq!(env.labels, loaded_api.labels);

        // Requesting dedicated_cpu = true in the same org creates a Reserved VM
        // consistently across the inserted response, inline row, worker
        // projection, and API read.
        let reserved_body = CreateEnvironmentBody {
            dedicated_cpu: true,
            ..body
        };
        let reserved_quota = admission_quota(&fixture.pool, &fixture.org_id)
            .await
            .unwrap();
        let (reserved_env, reserved_prefetch, _withheld) = insert_environment_with_inline_row(
            &fixture.pool,
            InsertEnvironmentParams {
                credit_enforcement: CreditEnforcement::Off,
                org_id: &fixture.org_id,
                user: &fixture.user,
                preset_id: None,
                preset_name: None,
                env_type: "sandbox",
                name: None,
                cpu_millicores: 1000,
                memory_mb: 1024,
                disk_gb: 20,
                isolation_tier: "standard",
                ttl_seconds: Some(1800),
                body: &reserved_body,
                runtime: RecordedRuntime {
                    systemd_workspace: false,
                    profile: "standard".to_owned(),
                    storage_layout: Default::default(),
                },
                quota: reserved_quota,
                standard_runtime: None,
                region: crate::api::regions::DEFAULT_REGION,
                cell_id: crate::api::regions::DEFAULT_CELL_ID,
                import_spec: None,
            },
            None,
            None,
            None,
        )
        .await
        .unwrap();
        let reserved_in_memory = match reserved_prefetch.map(|b| *b) {
            Some(inline_warm::InlineWarmPrefetch::Standard { row: Some(row), .. }) => *row,
            _ => panic!("plain create must build inline EnvironmentRow"),
        };
        let reserved_from_db = crate::worker::env_data::load_environment_for_candidate_generation(
            &fixture.pool,
            &reserved_env.id,
            1,
        )
        .await
        .unwrap();
        assert_eq!(reserved_in_memory, reserved_from_db);
        assert!(reserved_env.dedicated_cpu);
        assert!(reserved_in_memory.dedicated_cpu);
        assert!(reserved_from_db.dedicated_cpu);
        let reserved_loaded_api = load_api_environment(&fixture.pool, &reserved_env.id)
            .await
            .unwrap()
            .expect("inserted reserved environment must exist");
        assert!(reserved_loaded_api.dedicated_cpu);

        // Collapsed pre-insert org admission query matches member check,
        // rate-limit tier classification, and quota resolution.
        let admission =
            load_create_org_admission_context(&fixture.pool, &fixture.user, &fixture.org_id)
                .await
                .unwrap();
        let resolved_quota = crate::quota::admission_quota_from_row(
            &fixture.pool,
            &fixture.org_id,
            Some(admission.quota_row),
        )
        .await
        .unwrap();
        let expected_quota = admission_quota(&fixture.pool, &fixture.org_id)
            .await
            .unwrap();
        assert_eq!(
            resolved_quota.max_concurrent_environments,
            expected_quota.max_concurrent_environments
        );
        assert_eq!(
            resolved_quota.max_concurrent_sandbox,
            expected_quota.max_concurrent_sandbox
        );
        assert_eq!(
            resolved_quota.max_cpu_millicores,
            expected_quota.max_cpu_millicores
        );
        assert_eq!(resolved_quota.max_memory_mb, expected_quota.max_memory_mb);

        fixture.cleanup().await;
    }

    /// #7140: finite-quota creates serialize via `pg_advisory_xact_lock` while
    /// keeping `organizations FOR SHARE`, so they never place
    /// `LockTupleExclusive` on `organizations` and never stall behind or block
    /// concurrent `FOR SHARE` / `FOR KEY SHARE` transactions.
    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn db_finite_quota_org_creates_do_not_block_on_organizations_for_share() {
        let fixture = QuotaFixture::new(6, 3).await;
        let mut share_tx = fixture.pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM organizations WHERE id = $1 FOR SHARE")
            .bind(&fixture.org_id)
            .fetch_one(&mut *share_tx)
            .await
            .unwrap();

        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            fixture.create(&CreateEnvironmentBody::default()),
        )
        .await
        .expect("finite-quota create must not block on organizations FOR SHARE")
        .expect("finite-quota create succeeds under quota");

        share_tx.rollback().await.unwrap();
        assert_eq!(fixture.environment_count().await, 1);
        fixture.cleanup().await;
    }

    #[test]
    fn nested_kvm_gate_refuses_unapproved_orgs_hosts_and_non_standard_tiers() {
        assert!(validate_nested_kvm(false, false, "standard", false, false).is_ok());
        assert!(validate_nested_kvm(false, true, "confidential", false, false).is_ok());
        assert!(validate_nested_kvm(true, false, "standard", true, true).is_ok());

        // Host placement and non-standard tiers are refused even if org is approved.
        assert!(validate_nested_kvm(true, true, "standard", true, true).is_err());
        assert!(validate_nested_kvm(true, false, "confidential", true, true).is_err());
        assert!(validate_nested_kvm(true, false, "gvisor", true, true).is_err());

        // Unapproved or inactive org fails closed with nested_kvm_access_required + hint.
        let err = validate_nested_kvm(true, false, "standard", true, false)
            .expect_err("unapproved org must be refused nested_kvm");
        match err {
            AppError::Coded { status, code, .. } => {
                assert_eq!(status, StatusCode::PRECONDITION_FAILED);
                assert_eq!(code, "nested_kvm_access_required");
                let hint = codewire_server_core::error::hint_for_code(code)
                    .expect("actionable hint required");
                assert!(hint.contains("cw org request-access nested-kvm"));
            }
            other => panic!("expected AppError::Coded, got {other:?}"),
        }
    }

    #[test]
    fn dedicated_cpu_refused_outside_standard_cloud_vms_and_paid_plans() {
        assert!(validate_dedicated_cpu(false, false, "standard", false).is_ok());
        assert!(validate_dedicated_cpu(false, false, "gvisor", false).is_ok());
        assert!(validate_dedicated_cpu(false, false, "confidential", false).is_ok());
        assert!(validate_dedicated_cpu(false, true, "standard", false).is_ok());
        assert!(validate_dedicated_cpu(true, false, "standard", true).is_ok());
        assert!(validate_dedicated_cpu(true, true, "standard", true).is_err());
        assert!(validate_dedicated_cpu(true, false, "gvisor", true).is_err());
        assert!(validate_dedicated_cpu(true, false, "confidential", true).is_err());

        let err = validate_dedicated_cpu(true, false, "standard", false)
            .expect_err("PAYG and non-paid plans must be refused dedicated_cpu");
        match err {
            AppError::Coded {
                status,
                code,
                detail,
            } => {
                assert_eq!(status, StatusCode::PRECONDITION_FAILED);
                assert_eq!(
                    code,
                    codewire_server_core::connect_error::RefusalReason::ReservedCpuPlanRequired
                        .as_coded_str()
                );
                assert!(detail.contains("Pro, Max, or Ultra"));
            }
            other => panic!("expected Coded error, got {other:?}"),
        }
    }

    #[test]
    fn dedicated_cpu_plan_eligibility_gates_payg_and_allows_paid_or_unlimited() {
        use rate_limits::{DedicatedCpuPlanFacts, dedicated_cpu_allowed_for_plan};

        let base = DedicatedCpuPlanFacts {
            sub_plan: None,
            sub_status: None,
            billing_plan: "none",
            billing_status: "none",
            billing_exempt: false,
            rate_card: "standard",
        };

        assert!(!dedicated_cpu_allowed_for_plan(base));
        assert!(!dedicated_cpu_allowed_for_plan(DedicatedCpuPlanFacts {
            sub_plan: Some("payg"),
            sub_status: Some("active"),
            ..base
        }));
        assert!(!dedicated_cpu_allowed_for_plan(DedicatedCpuPlanFacts {
            billing_plan: "payg",
            billing_status: "active",
            ..base
        }));
        assert!(!dedicated_cpu_allowed_for_plan(DedicatedCpuPlanFacts {
            sub_plan: Some("pro"),
            sub_status: Some("canceled"),
            ..base
        }));
        assert!(!dedicated_cpu_allowed_for_plan(DedicatedCpuPlanFacts {
            sub_plan: Some("payg"),
            sub_status: Some("active"),
            billing_plan: "pro",
            billing_status: "active",
            ..base
        }));

        for plan in ["pro", "max", "ultra"] {
            for status in ["active", "trialing", "past_due"] {
                assert!(
                    dedicated_cpu_allowed_for_plan(DedicatedCpuPlanFacts {
                        sub_plan: Some(plan),
                        sub_status: Some(status),
                        ..base
                    }),
                    "{plan}/{status} subscription must allow dedicated_cpu"
                );
                assert!(
                    dedicated_cpu_allowed_for_plan(DedicatedCpuPlanFacts {
                        billing_plan: plan,
                        billing_status: status,
                        ..base
                    }),
                    "{plan}/{status} billing_plan must allow dedicated_cpu"
                );
            }
        }

        assert!(dedicated_cpu_allowed_for_plan(DedicatedCpuPlanFacts {
            rate_card: "unlimited",
            ..base
        }));
        assert!(dedicated_cpu_allowed_for_plan(DedicatedCpuPlanFacts {
            billing_exempt: true,
            ..base
        }));
    }
}
