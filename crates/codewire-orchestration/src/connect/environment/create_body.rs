//! A create request's body, read from its wire form.

use super::*;

pub(super) fn create_body(
    request: proto::CreateEnvironmentRequest,
) -> AppResult<CreateEnvironmentBody> {
    let mut project_spec = request
        .project_spec
        .into_option()
        .ok_or_else(|| {
            crate::api::environments::coded(
                axum::http::StatusCode::BAD_REQUEST,
                "project_spec_required",
                "project_spec is required",
            )
        })
        .and_then(|value| {
            codewire_project_proto::from_proto(value).map_err(|error| {
                crate::api::environments::coded_owned(
                    axum::http::StatusCode::BAD_REQUEST,
                    "invalid_project_spec",
                    error.to_string(),
                )
            })
        })?;
    // Refused here, before the create reads or writes anything.
    let labels = request.labels.into_iter().collect();
    crate::api::environment_labels::validate_labels(&labels)
        .map_err(crate::api::environment_labels::label_refusal)?;
    let tailscale = request
        .tailscale
        .as_option()
        .map(super::super::tailscale_connections::parse_create_selection)
        .transpose()?
        .flatten();
    let (placement_host, region) =
        resolve_wire_placement(request.placement.as_option(), request.region.as_deref())?;
    let cache_scope = request
        .cache_scope
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if let Some(ref scope) = cache_scope {
        codewire_project::validate_opt_in_cache_scope(scope).map_err(|error| {
            crate::api::environments::coded_owned(
                axum::http::StatusCode::BAD_REQUEST,
                "invalid_cache_scope",
                error.to_string(),
            )
        })?;
    }
    if let Some(vmm) = request
        .vmm
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_ascii_lowercase)
    {
        codewire_project::validate_vmm_backend(&vmm).map_err(|error| {
            crate::api::environments::coded_owned(
                axum::http::StatusCode::BAD_REQUEST,
                "invalid_vmm",
                error.to_string(),
            )
        })?;
        project_spec.vmm = Some(vmm);
    }
    let isolation_tier = match request.isolation_tier.as_known() {
        Some(proto::IsolationTier::Unspecified) | Some(proto::IsolationTier::Standard) => {
            String::new()
        }
        Some(proto::IsolationTier::Confidential) => "confidential".to_string(),
        Some(proto::IsolationTier::Gvisor) => "gvisor".to_string(),
        None => format!("unknown-enum-value-{}", request.isolation_tier.to_i32()),
    };
    if project_spec.vmm.as_deref() == Some("wirevm") && isolation_tier == "confidential" {
        return Err(crate::api::environments::coded(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_vmm",
            "wirevm backend is not supported with confidential isolation",
        ));
    }
    Ok(CreateEnvironmentBody {
        preset_id: request.preset_id,
        name: request.name,
        ttl_seconds: request.ttl_seconds,
        idle_stop_seconds: request.idle_stop_seconds,
        idle_suspend_seconds: request.idle_suspend_seconds,
        idle_hibernate_seconds: request.idle_hibernate_seconds,
        isolation_tier,
        dedicated_cpu: request.dedicated_cpu,
        nested_kvm: request.nested_kvm,
        max_cost_nano_usd: request.max_cost_nano_usd,
        budget_action: request
            .budget_action
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_ascii_lowercase),
        project_spec,
        expected_profile_revision: request.expected_profile_revision,
        confirm_personal_credentials: request.confirm_personal_credentials,
        confirm_personal_secrets: request.confirm_personal_secrets,
        // The handler sets it from the request's authentication.
        confirmed_with: Default::default(),
        omit_application_previews: request.omit_application_previews,
        network: (!request.network.is_empty()).then_some(request.network),
        network_access: api_mesh_network_access_opt(request.network_access)?,
        // The handler sets it from the request's authentication headers.
        mesh_credential: None,
        source_snapshot_id: (!request.source_snapshot_id.is_empty())
            .then_some(request.source_snapshot_id),
        placement_host,
        region,
        request_id: (!request.request_id.is_empty()).then_some(request.request_id),
        network_policy: (!request.network_policy.is_empty()).then_some(request.network_policy),
        tailscale,
        labels,
        visibility: crate::api::environments::EnvironmentVisibility::from_create_proto(
            request.visibility,
        )?,
        desktop_wallpaper:
            crate::api::environments::EnvironmentDesktopWallpaper::from_create_proto(
                request.desktop_wallpaper,
            )?,
        cache_scope,
        spawn: crate::api::spawn::resolve_human_spawn_config(
            request.allow_spawn,
            request.spawn_max_depth,
            request.spawn_max_children,
        )?,
        inline_created_audit: None,
        prewarm_browser: false,
        runtime_profile: None,
        import_spec: request.import_spec.into_option().map(|spec| {
            crate::api::create::CreateImportSpec {
                archive_sha256: spec.archive_sha256,
                compressed_bytes: spec.compressed_bytes,
                uncompressed_bytes: spec.uncompressed_bytes,
                entry_count: spec.entry_count,
                include_home: spec.include_home,
                source_arch: spec.source_arch,
            }
        }),
        volumes: request
            .volumes
            .into_iter()
            .map(|mount| crate::api::volumes::EnvironmentVolumeMountInput {
                volume_id: mount.volume_id,
                mount_path: mount.mount_path,
                read_only: mount.read_only,
            })
            .collect(),
    })
}

fn resolve_wire_placement(
    placement: Option<&proto::EnvironmentPlacement>,
    top_level_region: Option<&str>,
) -> AppResult<(Option<String>, Option<String>)> {
    let top_region = top_level_region
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let Some(placement) = placement else {
        return Ok((None, top_region));
    };
    let host = placement.host.trim();
    let placement_region = placement.region.trim();
    if !host.is_empty() && (!placement_region.is_empty() || top_region.is_some()) {
        return Err(crate::api::environments::coded(
            axum::http::StatusCode::BAD_REQUEST,
            "invalid_placement",
            "cannot specify both region and host placement",
        ));
    }
    if !placement_region.is_empty() {
        if let Some(ref top) = top_region
            && top != placement_region
        {
            return Err(crate::api::environments::coded(
                axum::http::StatusCode::BAD_REQUEST,
                "invalid_placement",
                "conflicting region values in request and placement",
            ));
        }
        return Ok((None, Some(placement_region.to_owned())));
    }
    if !host.is_empty() {
        return Ok((Some(placement.host.clone()), None));
    }
    if top_region.is_some() {
        return Ok((None, top_region));
    }
    // Preserve existing behavior: an explicit empty `placement` message is
    // refused by the create handler, not silently treated as no placement.
    Ok((Some(String::new()), None))
}
