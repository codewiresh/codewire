//! Direct ephemeral live fork of a hosted `standard` Sandbox (#6819,
//! `docs/journeys/snapshots-and-forks.md` `fork-cloud-live`).
//!
//! Creates a new running `standard` Sandbox cloned directly from a running or
//! suspended intercepted `standard` Sandbox (live VM memory + processes + disk)
//! via an ephemeral `environment_fork_captures` capture (`cw-fork-<id>`) that
//! never appears in `hosted_snapshots` and is deleted immediately once the
//! forked Sandbox starts.

use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::StatusCode;
use codewire_project::{PROJECT_SCHEMA_VERSION, ProjectSpec, ResourceSpec, WORKSPACE_ROOT};
use codewire_server_core::AppResult;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::credit_enforcement::CreditEnforcement;
use codewire_server_core::org_deletion::{
    OrganizationRuntimeMutationError, run_environment_runtime_mutation,
};
use sqlx::{FromRow, PgPool, Row};

use super::ApiState;
use super::create::{
    CapacityRequest, CreateEnvironmentBody, created_by_request, environment_name,
    generate_short_id, insert_refused, invalid_node_name, reserve_capacity_with_org_state,
    source_snapshot::SnapshotTimeouts, take_create_limits, timeouts, validate_network_request,
};
use super::environments::{
    ENV_SELECT_COLS, ENV_SELECT_JOINS, Environment, EnvironmentVisibility, admission_quota, coded,
    coded_owned, fetch_env_summary, require_environment_access, require_org_member,
    scan_environment,
};
use super::snapshots::{MAX_CAPTURING_PER_ORG, count_org_capturing_in};
use crate::runtime::RuntimeBackend;
use crate::sandbox::template::{RUNTIME_PROFILE_METAL_V2, RUNTIME_PROFILE_STANDARD};

/// Parsed wire input for `EnvironmentService.ForkEnvironment`.
#[derive(Debug, Clone, Default)]
pub struct ForkEnvironmentBody {
    pub source_environment_id: String,
    pub name: Option<String>,
    pub ttl_seconds: Option<i32>,
    pub project_spec: Option<ProjectSpec>,
    pub expected_profile_revision: Option<u64>,
    pub confirm_personal_credentials: bool,
    pub confirm_personal_secrets: bool,
    pub confirmed_with: codewire_platform_credentials::ConfirmedWith,
    pub omit_application_previews: bool,
    pub network: Option<String>,
    pub mesh_credential: Option<super::create::mesh_admission::PresentedMeshCredential>,
    pub network_policy: Option<String>,
    pub request_id: Option<String>,
    pub idle_stop_seconds: Option<i32>,
    pub idle_suspend_seconds: Option<i32>,
    pub idle_hibernate_seconds: Option<i32>,
    pub labels: super::environment_labels::Labels,
    pub visibility: EnvironmentVisibility,
    pub region: Option<String>,
}

/// Result of admitting and dispatching a direct ephemeral live fork.
pub struct ForkEnvironmentOutcome {
    pub environment: Environment,
    /// Source Sandbox name (or ID fallback) for `ACTION_CREATED` audit,
    /// `None` when replaying an idempotent `request_id`.
    pub source_name: Option<String>,
    pub operation_id: Option<String>,
}

#[derive(Debug, FromRow)]
struct ForkSourceRow {
    id: String,
    name: String,
    created_by: Option<String>,
    state: String,
    deletion_requested: bool,
    isolation_tier: String,
    dedicated_cpu: bool,
    runtime_profile: String,
    storage_layout: String,
    cpu_millicores: i32,
    memory_mb: i32,
    disk_gb: i32,
    systemd_workspace: bool,
    idle_stop_seconds: i32,
    idle_suspend_seconds: i32,
    idle_hibernate_seconds: i32,
    image: String,
    working_directory: String,
    region: String,
    cell_id: String,
}

/// Validates that optional `project_spec` overrides on `ForkEnvironmentRequest`
/// touch ONLY `secrets`, `credentials`, and `application_ports` (never image,
/// repositories, resources, or setup commands, which must match the captured VM).
pub(crate) fn validate_fork_project_spec(
    spec: Option<&ProjectSpec>,
    omit_application_previews: bool,
) -> AppResult<()> {
    let Some(spec) = spec else {
        return Ok(());
    };
    if !spec.preset.trim().is_empty()
        || !spec.image.trim().is_empty()
        || !spec.repositories.is_empty()
        || !spec.install_command.trim().is_empty()
        || !spec.startup_script.trim().is_empty()
        || !spec.environment.is_empty()
        || !spec.skills.is_empty()
        || !spec.resources.is_empty()
        || spec.network.is_some()
        || (!spec.working_directory.trim().is_empty()
            && spec.working_directory.trim() != WORKSPACE_ROOT)
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_fork_override",
            "fork project_spec may only set secrets, credentials, or application_ports",
        ));
    }
    if omit_application_previews && !spec.application_ports.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_project_spec",
            "omit_application_previews requires application_ports to be empty",
        ));
    }
    Ok(())
}

fn default_fork_name(source_name: &str) -> String {
    let suffix = format!("-fork-{}", generate_short_id());
    let max_prefix = 63_usize.saturating_sub(suffix.len());
    let prefix: String = source_name
        .trim()
        .chars()
        .take(max_prefix)
        .collect::<String>()
        .trim_end_matches(['-', '_', '.'])
        .to_owned();
    if prefix.is_empty() {
        format!("fork-{}", generate_short_id())
    } else {
        format!("{prefix}{suffix}")
    }
}

fn build_target_project_spec(
    source: &ForkSourceRow,
    overrides: Option<&ProjectSpec>,
    omit_application_previews: bool,
) -> AppResult<ProjectSpec> {
    let image = if source.image.trim().is_empty() {
        crate::sandbox::canonical_workspace_runtime_image().to_owned()
    } else {
        source.image.trim().to_owned()
    };
    let working_directory = if source.working_directory.trim().is_empty() {
        WORKSPACE_ROOT.to_owned()
    } else {
        source.working_directory.trim().to_owned()
    };
    // Security invariant (#6819): NEVER silently inherit `secrets` or
    // `credentials` from the source Sandbox; take ONLY explicit caller overrides.
    let (secrets, credentials, application_ports) = match overrides {
        Some(spec) => (
            spec.secrets.clone(),
            spec.credentials.clone(),
            if omit_application_previews {
                Vec::new()
            } else {
                spec.application_ports.clone()
            },
        ),
        None => (Default::default(), None, Vec::new()),
    };
    let target_spec = ProjectSpec {
        schema_version: PROJECT_SCHEMA_VERSION,
        preset: String::new(),
        image,
        repositories: Vec::new(),
        working_directory,
        install_command: String::new(),
        startup_script: String::new(),
        environment: Default::default(),
        skills: Vec::new(),
        application_ports,
        resources: ResourceSpec {
            cpu_millicores: u32::try_from(source.cpu_millicores).ok(),
            memory_mib: u64::try_from(source.memory_mb).ok(),
            disk_gib: u64::try_from(source.disk_gb).ok(),
        },
        secrets,
        credentials,
        network: None,
        cache_scope: None,
        vmm: overrides.and_then(|spec| spec.vmm.clone()),
    };
    target_spec.validate().map_err(|error| {
        coded_owned(
            StatusCode::BAD_REQUEST,
            "invalid_project_spec",
            error.to_string(),
        )
    })?;
    Ok(target_spec)
}

async fn load_and_check_fork_source_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
    org_id: &str,
    source_environment_id: &str,
) -> AppResult<ForkSourceRow> {
    let source: ForkSourceRow = sqlx::query_as(
        "SELECT e.id,
                e.name,
                e.created_by,
                e.state,
                e.deletion_requested_at IS NOT NULL AS deletion_requested,
                e.isolation_tier,
                e.dedicated_cpu,
                e.runtime_profile,
                e.storage_layout,
                e.cpu_millicores,
                e.memory_mb,
                e.disk_gb,
                e.systemd_workspace,
                e.idle_stop_seconds,
                e.idle_suspend_seconds,
                e.idle_hibernate_seconds,
                e.region,
                e.cell_id,
                COALESCE(
                    NULLIF(btrim(stc.image_ref), ''),
                    NULLIF(btrim(e.project_spec->>'image'), ''),
                    NULLIF(btrim(p.project_spec->>'image'), ''),
                    ''
                ) AS image,
                COALESCE(NULLIF(btrim(e.project_spec->>'working_directory'), ''), '/workspace')
                    AS working_directory
           FROM environments e
           LEFT JOIN sandbox_template_config stc ON stc.preset_id = e.preset_id
           LEFT JOIN environment_presets p ON p.id = e.preset_id
          WHERE e.id = $1 AND e.org_id = $2
          FOR SHARE OF e",
    )
    .bind(source_environment_id)
    .bind(org_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(|| {
        coded(
            StatusCode::NOT_FOUND,
            "environment_not_found",
            "source environment not found",
        )
    })?;

    if source.created_by.as_deref() != Some(user_id) {
        return Err(coded(
            StatusCode::FORBIDDEN,
            "access_denied",
            "only the environment's creator can fork it",
        ));
    }
    if source.deletion_requested {
        return Err(coded(
            StatusCode::CONFLICT,
            "invalid_state",
            "source environment is being deleted",
        ));
    }
    if source.isolation_tier == "confidential" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "forks_unavailable",
            "confidential environments do not support live forks",
        ));
    }
    if !matches!(
        source.runtime_profile.as_str(),
        RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2
    ) {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "forks_unavailable",
            "only standard and metal-v2 environments support live forks",
        ));
    }
    if source.state != "running" {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_state",
            "environment must be running to fork it; use a snapshot for a stopped environment",
        ));
    }
    if !crate::worker::snapshots::source_live_capture_eligible(&mut **tx, source_environment_id)
        .await?
    {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "forks_unavailable",
            "this sandbox cannot capture a live VM fork",
        ));
    }
    let restoring: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM environment_restore_operations
              WHERE environment_id = $1
                AND state IN ('pending', 'stopping', 'staging', 'restoring')
         )",
    )
    .bind(source_environment_id)
    .fetch_one(&mut **tx)
    .await?;
    if restoring {
        return Err(coded(
            StatusCode::CONFLICT,
            "restore_in_progress",
            "a checkpoint restore is already in progress for this environment",
        ));
    }
    let capturing = count_org_capturing_in(tx, org_id).await?;
    if capturing >= MAX_CAPTURING_PER_ORG {
        return Err(coded(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_captures",
            "this organization has too many captures in progress; try again shortly",
        ));
    }
    Ok(source)
}

struct ForkTargetInsert<'a> {
    org_id: &'a str,
    user: &'a AuthUser,
    source: &'a ForkSourceRow,
    input: &'a ForkEnvironmentBody,
    name: &'a str,
    idle_stop_seconds: i32,
    idle_suspend_seconds: i32,
    idle_hibernate_seconds: i32,
    project_spec_json: &'a serde_json::Value,
    admitted_body: CreateEnvironmentBody,
}

async fn insert_fork_target_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    profiles: &codewire_platform_credentials::PlatformAccessProfileStore,
    p: ForkTargetInsert<'_>,
) -> AppResult<(Environment, String)> {
    let row = sqlx::query(
        r#"INSERT INTO environments
               (org_id, created_by, preset_id, type, name,
                cpu_millicores, memory_mb, disk_gb, isolation_tier, ttl_seconds,
                shutdown_at, project_spec, source_snapshot_id,
                runtime_backend, host_id, create_request_id, idle_stop_seconds,
                systemd_workspace, runtime_profile, storage_layout, idle_suspend_seconds, idle_hibernate_seconds,
                labels, visibility, region, cell_id, dedicated_cpu)
            VALUES ($1, $2, NULL, 'sandbox', $3, $4, $5, $6, 'standard', $7,
                CASE WHEN $8::int IS NOT NULL THEN NOW() + make_interval(secs => $8::int) END,
                $9, NULL, 'kubernetes', NULL, $10, $11, $12, $13, $14, $15, $16, $17, $18,
                $19, $20, $21)
            RETURNING id"#,
    )
    .bind(p.org_id)
    .bind(&p.user.user_id)
    .bind(p.name)
    .bind(p.source.cpu_millicores)
    .bind(p.source.memory_mb)
    .bind(p.source.disk_gb)
    .bind(p.input.ttl_seconds)
    .bind(p.input.ttl_seconds)
    .bind(p.project_spec_json)
    .bind(p.input.request_id.as_deref())
    .bind(p.idle_stop_seconds)
    .bind(p.source.systemd_workspace)
    .bind(&p.source.runtime_profile)
    .bind(&p.source.storage_layout)
    .bind(p.idle_suspend_seconds)
    .bind(p.idle_hibernate_seconds)
    .bind(sqlx::types::Json(&p.input.labels))
    .bind(p.input.visibility.as_str())
    .bind(&p.source.region)
    .bind(&p.source.cell_id)
    .bind(p.source.dedicated_cpu)
    .fetch_one(&mut **tx)
    .await
    .map_err(insert_refused)?;
    let target_env_id: String = row.try_get("id")?;

    // `admit_create_sources_for_new_environment_in` writes the creator's owner
    // `environment_access` row alongside any explicitly selected secrets/profiles.
    let mut admitted = p.admitted_body;
    super::environment_sources::admit_create_sources_for_new_environment_in(
        tx,
        profiles,
        p.user,
        p.org_id,
        &target_env_id,
        &mut admitted,
    )
    .await?;

    if let Some(network_id) = p.input.network.as_deref() {
        if !crate::environment_mesh::valid_node_name(p.name) {
            return Err(invalid_node_name());
        }
        crate::environment_mesh::insert_attachment(
            tx,
            &target_env_id,
            &crate::environment_mesh::Attachment {
                org_id: p.org_id.to_owned(),
                network_id: network_id.to_owned(),
                node_name: p.name.to_owned(),
            },
            &p.user.user_id,
        )
        .await?;
    }
    if let Some(reference) = p.input.network_policy.as_deref() {
        super::network_policies::select_in(tx, p.org_id, &target_env_id, reference).await?;
    }

    let fork_capture_id: String = sqlx::query_scalar(
        "INSERT INTO environment_fork_captures
            (org_id, source_environment_id, target_environment_id, created_by, state, region, cell_id)
         VALUES ($1, $2, $3, $4, 'capturing', $5, $6)
         RETURNING id",
    )
    .bind(p.org_id)
    .bind(&p.source.id)
    .bind(&target_env_id)
    .bind(&p.user.user_id)
    .bind(&p.source.region)
    .bind(&p.source.cell_id)
    .fetch_one(&mut **tx)
    .await?;

    let env_sql =
        format!("SELECT {ENV_SELECT_COLS} FROM environments e {ENV_SELECT_JOINS} WHERE e.id = $1");
    let env_row = sqlx::query(sqlx::AssertSqlSafe(env_sql.as_str()))
        .bind(&target_env_id)
        .fetch_one(&mut **tx)
        .await?;
    Ok((scan_environment(&env_row)?, fork_capture_id))
}

/// Admits a direct ephemeral live fork in one atomic transaction: locks the
/// org capture slot, quota state, and source Sandbox, inserts the target
/// `environments` row (inheriting exact compute/disk/image shape with zero
/// inherited secrets or credentials), admits any explicitly supplied
/// secrets/credentials/network/policy, and inserts the `'capturing'`
/// `environment_fork_captures` row (#6819).
pub(crate) async fn admit_fork_environment(
    pool: &PgPool,
    credit_enforcement: CreditEnforcement,
    user: &AuthUser,
    org_id: &str,
    input: &ForkEnvironmentBody,
) -> AppResult<(Environment, String, String)> {
    let quota = admission_quota(pool, org_id).await?;
    let profiles = codewire_platform_credentials::PlatformAccessProfileStore::new(
        pool.clone(),
        codewire_access::builtin_provider_catalog(),
    );
    let mut tx = profiles
        .begin_transaction()
        .await
        .map_err(crate::access_profiles::profile_error)?;

    // Share the organization advisory lock with snapshots and checkpoints so
    // all three respect one combined org capture concurrency budget (4).
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('hosted_snapshots:' || $1, 0))")
        .bind(org_id)
        .execute(&mut *tx)
        .await?;

    let org_state = super::environment_sources::lock_create_owners_and_quota_state_in(
        &mut tx,
        user,
        org_id,
        crate::quota::OrgLockMode::Update,
    )
    .await?;

    let source =
        load_and_check_fork_source_in(&mut tx, &user.user_id, org_id, &input.source_environment_id)
            .await?;
    super::regions::enforce_same_region(input.region.as_deref(), &source.region, "environment")?;

    let target_spec = build_target_project_spec(
        &source,
        input.project_spec.as_ref(),
        input.omit_application_previews,
    )?;
    if target_spec.vmm.is_some() {
        Box::pin(super::create::wirevm::admit_wirevm_for_org(
            &mut *tx,
            org_id,
            target_spec.vmm.as_deref(),
            &source.isolation_tier,
        ))
        .await?;
    }

    reserve_capacity_with_org_state(
        &mut tx,
        org_id,
        Some(&org_state),
        CapacityRequest {
            credit_enforcement,
            quota,
            env_type: "sandbox",
            backend: RuntimeBackend::Kubernetes,
            cpu_millicores: source.cpu_millicores,
            memory_mb: source.memory_mb,
            disk_gb: source.disk_gb,
            user_id: Some(&user.user_id),
        },
    )
    .await?;
    let synthetic_create_body = CreateEnvironmentBody {
        preset_id: None,
        name: input.name.clone(),
        ttl_seconds: input.ttl_seconds,
        idle_stop_seconds: input.idle_stop_seconds,
        idle_suspend_seconds: input.idle_suspend_seconds,
        idle_hibernate_seconds: input.idle_hibernate_seconds,
        isolation_tier: String::new(),
        dedicated_cpu: source.dedicated_cpu,
        nested_kvm: false,
        max_cost_nano_usd: None,
        budget_action: None,
        project_spec: target_spec.clone(),
        expected_profile_revision: input.expected_profile_revision,
        confirm_personal_credentials: input.confirm_personal_credentials,
        confirm_personal_secrets: input.confirm_personal_secrets,
        confirmed_with: input.confirmed_with,
        omit_application_previews: input.omit_application_previews,
        network: input.network.clone(),
        network_access: None,
        mesh_credential: None,
        source_snapshot_id: None,
        placement_host: None,
        region: Some(source.region.clone()),
        request_id: input.request_id.clone(),
        network_policy: input.network_policy.clone(),
        tailscale: None,
        spawn: Default::default(),
        labels: input.labels.clone(),
        visibility: input.visibility,
        desktop_wallpaper: Default::default(),
        cache_scope: None,
        inline_created_audit: None,
        prewarm_browser: false,
        runtime_profile: None,
        import_spec: None,
        volumes: Vec::new(),
    };
    timeouts::validate(
        &synthetic_create_body,
        &source.runtime_profile,
        &source.isolation_tier,
    )?;
    let (idle_stop_seconds, idle_suspend_seconds, idle_hibernate_seconds) = timeouts::resolve(
        &synthetic_create_body,
        SnapshotTimeouts {
            idle_stop_seconds: Some(source.idle_stop_seconds),
            idle_suspend_seconds: Some(source.idle_suspend_seconds),
            idle_hibernate_seconds: Some(source.idle_hibernate_seconds),
        },
        &source.runtime_profile,
        &source.isolation_tier,
    )?;

    let requested_name = input
        .name
        .as_deref()
        .filter(|name| !name.trim().is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| default_fork_name(&source.name));
    let name = environment_name::admitted_name(&mut tx, org_id, Some(&requested_name)).await?;

    let project_spec_json = serde_json::to_value(&target_spec).map_err(|error| {
        tracing::error!(%error, "serialize fork target project spec");
        coded(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "failed to serialize environment project specification",
        )
    })?;

    let (environment, fork_capture_id) = insert_fork_target_in(
        &mut tx,
        &profiles,
        ForkTargetInsert {
            org_id,
            user,
            source: &source,
            input,
            name: &name,
            idle_stop_seconds,
            idle_suspend_seconds,
            idle_hibernate_seconds,
            project_spec_json: &project_spec_json,
            admitted_body: synthetic_create_body,
        },
    )
    .await?;

    tx.commit().await?;
    Ok((environment, fork_capture_id, source.name))
}

pub(crate) fn check_fork_runtime_configured(
    volume_snapshot_class: &str,
    runtime_profile: &str,
    runtime: Option<&dyn crate::runtime::RuntimeDriver>,
    org_id: &str,
) -> AppResult<()> {
    if runtime_profile == RUNTIME_PROFILE_METAL_V2 {
        let Some(runtime) = runtime.filter(|r| r.has_metal_driver()) else {
            return Err(coded(
                StatusCode::PRECONDITION_FAILED,
                "metal_v2_not_configured",
                "metal-v2 runtime is not configured on this deployment",
            ));
        };
        if !runtime.metal_v2_allowed_for_org(org_id) {
            return Err(coded(
                StatusCode::PRECONDITION_FAILED,
                "metal_v2_not_enabled",
                "metal-v2 runtime is not enabled for this organization",
            ));
        }
        return Ok(());
    }
    if volume_snapshot_class.is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "forks_unavailable",
            "this deployment does not offer hosted live forks",
        ));
    }
    Ok(())
}

#[tracing::instrument(
    level = "debug",
    name = "fork_environment",
    skip_all,
    fields(
        source_environment_id = %input.source_environment_id,
        target_environment_id = tracing::field::Empty,
        fork_capture_id = tracing::field::Empty,
    )
)]
pub async fn fork_environment_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    input: ForkEnvironmentBody,
) -> AppResult<ForkEnvironmentOutcome> {
    require_org_member(&state.pool, user, org_id).await?;
    if let Some(request_id) = input.request_id.as_deref() {
        if !super::host_placement::valid_request_id(request_id) {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "invalid_request_id",
                "request_id must be 16 to 64 letters, digits, '-' or '_'",
            ));
        }
        if let Some(environment) = created_by_request(&state.pool, user, org_id, request_id).await?
        {
            return Ok(ForkEnvironmentOutcome {
                environment,
                source_name: None,
                operation_id: None,
            });
        }
    }
    if input.source_environment_id.trim().is_empty() {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "invalid_source_environment",
            "source_environment_id is required",
        ));
    }
    if input.network_policy.is_some() {
        state.network_policy_flags.require()?;
    }
    validate_network_request(
        input.network.as_deref(),
        input.name.as_deref(),
        &state.sandbox_cfg,
    )?;
    Box::pin(super::create::mesh_admission::admit_mesh_network(
        state.mesh_network_admission.as_ref(),
        org_id,
        input.network.as_deref(),
        input.mesh_credential.clone(),
    ))
    .await?;
    super::environment_labels::validate_labels(&input.labels)
        .map_err(super::environment_labels::label_refusal)?;
    validate_fork_project_spec(input.project_spec.as_ref(), input.omit_application_previews)?;

    require_environment_access(
        &state.pool,
        user,
        &input.source_environment_id,
        org_id,
        "owner",
        "only the environment's creator can fork it",
    )
    .await?;
    let source_env = fetch_env_summary(&state.pool, org_id, &input.source_environment_id).await?;
    check_fork_runtime_configured(
        &state.sandbox_cfg.volume_snapshot_class,
        &source_env.runtime_profile,
        state.runtime.as_deref(),
        org_id,
    )?;
    take_create_limits(&state.pool, &user.user_id, org_id).await?;

    let dispatch_ambiguous = AtomicBool::new(false);
    let owned_state = state.clone();
    let owned_user = user.clone();
    let owned_org_id = org_id.to_owned();
    let owned_source_id = input.source_environment_id.clone();
    let owned_runtime_profile = source_env.runtime_profile.clone();
    let owned_isolation_tier = source_env.isolation_tier.clone();
    run_environment_runtime_mutation(&state.pool, org_id, &owned_source_id, async move {
        let result: AppResult<ForkEnvironmentOutcome> = async {
            let (environment, fork_capture_id, source_name) = admit_fork_environment(
                &owned_state.pool,
                owned_state.credit_enforcement,
                &owned_user,
                &owned_org_id,
                &input,
            )
            .await?;
            tracing::Span::current()
                .record("target_environment_id", environment.id.as_str())
                .record("fork_capture_id", fork_capture_id.as_str());
            // D3A inline-first same-node live fork on metal-v2; fall back to
            // Temporal on timeout, saturation, cross-cell, or transient error.
            if environment.cell_id == owned_state.local_cell_id.as_str()
                && let Some(wctx) = owned_state.inline_worker.as_deref()
            {
                match Box::pin(crate::worker::metal_inline_ops::fork_local_metal_core(
                    wctx,
                    &owned_org_id,
                    &owned_runtime_profile,
                    &owned_isolation_tier,
                    &fork_capture_id,
                    &environment.id,
                    crate::worker::metal_inline_ops::INLINE_FORK_TIMEOUT,
                ))
                .await
                {
                    crate::worker::metal_inline_ops::InlineForkOutcome::Completed => {
                        let environment =
                            super::create::load_api_environment(&owned_state.pool, &environment.id)
                                .await
                                .ok()
                                .flatten()
                                .unwrap_or(environment);
                        return Ok(ForkEnvironmentOutcome {
                            environment,
                            source_name: Some(source_name),
                            operation_id: None,
                        });
                    }
                    crate::worker::metal_inline_ops::InlineForkOutcome::TriggerTargetCreate => {
                        let op_id =
                            match super::environments::trigger_environment_for_cell_returning_id(
                                &owned_state,
                                &environment.id,
                                &environment.cell_id,
                                "create",
                            )
                            .await
                            {
                                Ok(op_id) => op_id,
                                Err(_) => {
                                    dispatch_ambiguous.store(true, Ordering::Release);
                                    return Err(coded(
                                        StatusCode::INTERNAL_SERVER_ERROR,
                                        "internal_error",
                                        "failed to start the forked environment",
                                    ));
                                }
                            };
                        return Ok(ForkEnvironmentOutcome {
                            environment,
                            source_name: Some(source_name),
                            operation_id: op_id,
                        });
                    }
                    crate::worker::metal_inline_ops::InlineForkOutcome::FallbackToTemporal => {}
                }
            }
            let job_req = crate::worker::jobs::EnqueueJobRequest::new(
                crate::worker::jobs::JobKind::ForkCapture,
                &fork_capture_id,
            )
            .with_environment_id(&environment.id);
            let op_id = match crate::worker::jobs::store::enqueue_job_returning_id(
                &owned_state.pool,
                &job_req,
            )
            .await
            {
                Ok(op_id) => op_id,
                Err(err) => {
                    tracing::error!(
                        fork_capture_id = %fork_capture_id,
                        error = %err,
                        "failed to enqueue orchestration_jobs fork_capture"
                    );
                    dispatch_ambiguous.store(true, Ordering::Release);
                    return Err(coded(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "internal_error",
                        "failed to start the live fork",
                    ));
                }
            };
            Ok(ForkEnvironmentOutcome {
                environment,
                source_name: Some(source_name),
                operation_id: Some(op_id),
            })
        }
        .await;
        match result {
            Ok(outcome) => Ok(outcome),
            Err(error) if dispatch_ambiguous.load(Ordering::Acquire) => {
                Err(OrganizationRuntimeMutationError::ambiguous(error))
            }
            Err(error) => Err(error.into()),
        }
    })
    .await
}

#[cfg(test)]
mod tests;
