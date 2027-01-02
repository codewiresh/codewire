//! A create's preset, and the defaults it fills into the request.

use super::*;

/// The create's selected preset (if any), with the saved repository
/// configuration's, the preset's and the platform's defaults filled into what
/// `body` leaves out. Direct image creates never auto-save a preset (#6815).
/// Only a disk the request itself names is held to; any other grows to fit
/// its source snapshot (#6276), so the request's disk is read before any
/// default fills it.
pub(super) async fn resolve_create_defaults(
    pool: &PgPool,
    user: &AuthUser,
    org_id: &str,
    body: &mut CreateEnvironmentBody,
    isolation_tier: &str,
    standard_runtime: Option<&crate::sandbox::template::StandardRuntime>,
    prefetched_preset: Option<Preset>,
) -> AppResult<Option<Preset>> {
    let disk_named = body.project_spec.resources.disk_gib.is_some();
    let preset: Option<Preset> = if body.preset_id.as_deref().is_some_and(|s| !s.is_empty()) {
        let preset_id = body.preset_id.clone().unwrap();
        let preset = match prefetched_preset.filter(|p| p.id == preset_id) {
            Some(preset) => preset,
            None => get_preset(pool, &preset_id).await.map_err(|_| {
                coded(
                    StatusCode::BAD_REQUEST,
                    "preset_not_found",
                    "preset not found",
                )
            })?,
        };
        validate_preset_scope(&preset, org_id)?;
        Some(preset)
    } else if body.project_spec.preset.is_empty()
        && let Some(snapshot_id) = body.source_snapshot_id.as_deref()
        && is_unpinned_workspace_alias(&body.project_spec.image)
    {
        let Some(image) = source_snapshot_image(pool, org_id, &user.user_id, snapshot_id).await?
        else {
            return Err(coded(
                StatusCode::BAD_REQUEST,
                "missing_input",
                "project_spec must select a preset, image, or repository",
            ));
        };
        body.project_spec.image = image;
        None
    } else if !body.project_spec.preset.is_empty() || !body.project_spec.image.is_empty() {
        if !body.project_spec.preset.is_empty()
            && let Some(preset) = prefetched_preset
        {
            validate_preset_scope(&preset, org_id)?;
            Some(preset)
        } else {
            resolve_project_preset(pool, org_id, &body.project_spec).await?
        }
    } else if body.placement_host.is_some() && !body.project_spec.repositories.is_empty() {
        // An enrolled host always runs its own local VM runtime image, so a
        // `--repo` create on a host needs neither a preset nor an explicit
        // `--image` and never falls into hosted repository analysis (#3609).
        body.project_spec.image = crate::sandbox::canonical_workspace_runtime_image().to_owned();
        None
    } else if let Some(repository_source) = body
        .project_spec
        .repositories
        .first()
        .map(|repository| repository.source.clone())
    {
        match resolve_from_repo_config(pool, org_id, &repository_source).await? {
            Some((saved_preset, saved_spec)) => {
                tracing::info!(
                    repo_url = repository_source,
                    "smart create: using saved repo config"
                );
                merge_environment_defaults(body, &saved_spec)?;
                match saved_preset {
                    Some(preset) => {
                        validate_preset_scope(&preset, org_id)?;
                        Some(preset)
                    }
                    None if body.project_spec.image.is_empty()
                        && body.project_spec.preset.is_empty() =>
                    {
                        return Err(repository_analysis_pending());
                    }
                    None => {
                        ensure_current_platform_runtime_support(body)?;
                        resolve_project_preset(pool, org_id, &body.project_spec).await?
                    }
                }
            }
            None => return Err(repository_analysis_pending()),
        }
    } else {
        return Err(coded(
            StatusCode::BAD_REQUEST,
            "missing_input",
            "project_spec must select a preset, image, or repository",
        ));
    };

    if let Some(preset) = preset.as_ref() {
        ensure_no_preset_secret_delivery(preset)?;
        if body.spawn.parent_environment_id.is_some()
            && !preset.project_spec.repositories.is_empty()
        {
            return Err(codewire_server_core::connect::sandbox_permission_denied(
                "a sandbox cannot use a preset that attaches repositories when spawning a descendant",
            ));
        }
        merge_environment_defaults(body, &preset.project_spec)?;
        if body.spawn.parent_environment_id.is_some() {
            super::super::spawn::validate_sandbox_spawn_non_escalation(body)?;
        }
    }
    apply_source_snapshot_live_shape(pool, org_id, &user.user_id, body).await?;
    apply_environment_resource_defaults(&mut body.project_spec, isolation_tier);
    if !disk_named {
        fit_disk_to_source_snapshot(pool, org_id, &user.user_id, body, standard_runtime).await?;
    }
    Ok(preset)
}
