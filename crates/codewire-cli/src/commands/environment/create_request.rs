//! A cloud create's request, from the flags and the selected codewire.yaml.

use super::*;

const NANO_USD_PER_USD: i64 = 1_000_000_000;

/// Parses a positive USD spend ceiling (for example `2.50`, `$0.50`, or `10`)
/// into exact nano-USD without floating-point rounding drift.
pub(crate) fn parse_max_cost_usd(raw: &str) -> anyhow::Result<i64> {
    let trimmed = raw.trim().strip_prefix('$').unwrap_or(raw.trim()).trim();
    if trimmed.is_empty() {
        anyhow::bail!("spend ceiling must not be empty");
    }
    if trimmed.starts_with('-') {
        anyhow::bail!("spend ceiling must be positive");
    }
    let (whole_str, frac_str) = match trimmed.split_once('.') {
        Some((w, f)) => {
            if f.contains('.') {
                anyhow::bail!("invalid USD amount '{raw}'");
            }
            (w, f)
        }
        None => (trimmed, ""),
    };
    if (whole_str.is_empty() && frac_str.is_empty())
        || !whole_str.bytes().all(|b| b.is_ascii_digit())
        || !frac_str.bytes().all(|b| b.is_ascii_digit())
    {
        anyhow::bail!("invalid USD amount '{raw}' (expected a positive number such as 2.50)");
    }
    if frac_str.len() > 9 {
        anyhow::bail!("too many decimal places in '{raw}' (at most 9)");
    }
    let whole: i64 = if whole_str.is_empty() {
        0
    } else {
        whole_str
            .parse::<i64>()
            .map_err(|_| anyhow::anyhow!("USD amount '{raw}' is out of range"))?
    };
    let frac: i64 = if frac_str.is_empty() {
        0
    } else {
        let mut padded = String::with_capacity(9);
        padded.push_str(frac_str);
        while padded.len() < 9 {
            padded.push('0');
        }
        padded
            .parse::<i64>()
            .map_err(|_| anyhow::anyhow!("USD amount '{raw}' is out of range"))?
    };
    let total = whole
        .checked_mul(NANO_USD_PER_USD)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(|| anyhow::anyhow!("USD amount '{raw}' is out of range"))?;
    if total <= 0 {
        anyhow::bail!("spend ceiling must be greater than 0");
    }
    Ok(total)
}

/// Formats nano-USD as a concise USD string (at least two decimal places,
/// preserving finer sub-cent precision when present).
pub(crate) fn format_nano_usd(nano_usd: i64) -> String {
    let negative = nano_usd < 0;
    let abs = nano_usd.unsigned_abs();
    let whole = abs / 1_000_000_000;
    let frac = abs % 1_000_000_000;
    let frac_str = format!("{frac:09}");
    let trimmed = frac_str.trim_end_matches('0');
    let decimals = if trimmed.len() <= 2 {
        &frac_str[..2]
    } else {
        trimmed
    };
    if negative {
        format!("-${whole}.{decimals}")
    } else {
        format!("${whole}.{decimals}")
    }
}

/// The request from the flags and the files `--file` names, if any. Nothing
/// is searched for: `cw init` and direct request construction use this; a
/// create selects its file first ([`project_file::select_from`]).
pub(crate) fn env_create_request_from_args(
    args: &EnvCreateArgs,
) -> anyhow::Result<CreateEnvironmentRequest> {
    let source = if args.file.is_empty() {
        project_file::ConfigSource::Flags
    } else {
        project_file::ConfigSource::Files(args.file.clone())
    };
    env_create_request_from_source(args, &source).map(|(request, _)| request)
}

/// The request from the selected file and the flags, which win over it, and
/// where its configuration came from. `cw use` never selects a source.
pub(crate) fn env_create_request_from_source(
    args: &EnvCreateArgs,
    source: &project_file::ConfigSource,
) -> anyhow::Result<(CreateEnvironmentRequest, project_file::Provenance)> {
    let ttl_seconds = args
        .ttl
        .as_deref()
        .and_then(trimmed_str)
        .map(parse_go_duration_seconds)
        .transpose()
        .context("invalid --ttl duration")?;
    let preset_id = trimmed_optional(args.preset_id.clone());
    let mut provenance = project_file::Provenance::new(source.clone());
    let (
        mut project_spec,
        file_idle_stop,
        file_idle_suspend,
        file_idle_hibernate,
        file_reserved_cpu,
        file_tailscale,
    ) = match source.path() {
        Some(_) => {
            let document = sources::load_platform_document(&source.paths())?;
            provenance.unused_fields = document.unused_fields;
            (
                document.spec,
                document.idle_stop_seconds,
                document.idle_suspend_seconds,
                document.idle_hibernate_seconds,
                document.reserved_cpu,
                document.tailscale,
            )
        }
        None => (
            codewire_project::ProjectSpec::default(),
            None,
            None,
            None,
            None,
            None,
        ),
    };
    provenance.file_chose_sources =
        crate::commands::lifecycle_output::source_preview::file_chose_sources(&project_spec, args);
    let idle_stop_seconds = match args.idle_stop.as_deref() {
        Some(value) => {
            Some(codewire_project::parse_idle_stop(value).context("invalid --idle-stop")?)
        }
        None => file_idle_stop,
    };
    let idle_suspend_seconds = match args.idle_suspend.as_deref() {
        Some(value) => {
            Some(codewire_project::parse_idle_suspend(value).context("invalid --idle-suspend")?)
        }
        None => file_idle_suspend,
    };
    let idle_hibernate_seconds = match args.idle_hibernate.as_deref() {
        Some(value) => Some(
            codewire_project::parse_idle_hibernate(value).context("invalid --idle-hibernate")?,
        ),
        None => file_idle_hibernate,
    };
    codewire_project::validate_idle_hibernate_after_suspend(
        idle_suspend_seconds.unwrap_or(0),
        idle_hibernate_seconds.unwrap_or(0),
    )?;
    let max_cost_nano_usd = args
        .max_cost
        .as_deref()
        .map(parse_max_cost_usd)
        .transpose()
        .context("invalid --max-cost")?;
    let budget_action = args
        .on_budget
        .as_deref()
        .and_then(trimmed_str)
        .map(str::to_ascii_lowercase);
    if budget_action.is_some() && max_cost_nano_usd.is_none() {
        anyhow::bail!("--on-budget requires --max-cost");
    }
    let tailscale = resolve_create_tailscale(args, file_tailscale)?;
    if let Some(preset) = &args.preset_slug {
        project_spec.preset = preset.trim().to_owned();
    } else if preset_id.is_some() {
        project_spec.preset.clear();
    }
    if let Some(image) = args.image.as_deref().and_then(trimmed_str) {
        project_spec.image = if image.contains('/') {
            image.to_owned()
        } else {
            expand_image_ref(image)
        };
    }
    // Without a file, `cw init --branch` detects its repository after
    // constructing this draft, so a missing repository is not refused here.
    provenance.repositories_from_flags = project_file::apply_repository_flags(
        &mut project_spec,
        &args.repo_urls,
        &args.repo_flags,
        args.branch.as_deref().and_then(trimmed_str),
        source.path().is_some(),
    )?;
    if let Some(install) = &args.install {
        project_spec.install_command = install.trim().to_owned();
    }
    if let Some(startup) = &args.startup {
        project_spec.startup_script = startup.trim().to_owned();
    }
    project_spec
        .environment
        .extend(parse_env_settings(&args.env, "cw create")?);
    if args.cpu.is_some() {
        project_spec.resources.cpu_millicores =
            positive_i32(args.cpu.as_deref().map(parse_resize_cpu).transpose()?)
                .map(|value| value as u32);
    }
    if args.memory.is_some() {
        project_spec.resources.memory_mib =
            positive_i32(parse_create_memory(args.memory.as_deref())?).map(|value| value as u64);
    }
    if args.disk.is_some() {
        project_spec.resources.disk_gib =
            positive_i32(parse_create_disk(args.disk.as_deref())?).map(|value| value as u64);
    }
    if let Some(selector) = &args.secrets {
        let parsed = codewire_project::ProjectSecretSelector::parse(selector)?;
        project_spec.secrets.project = parsed.project_reference();
        project_spec.secrets.environment = parsed.environment.unwrap_or_default().to_owned();
    }
    if let Some(user) = args.user_secrets {
        project_spec.secrets.user = Some(sources::cloud_user_secrets(user)?);
    }
    if args.org_secrets {
        project_spec.secrets.organization = true;
    }
    if let Some(profile) = &args.profile {
        codewire_project::StorageReference::profile(profile)?;
        project_spec.credentials = Some(codewire_project::CredentialBinding {
            profile: profile.clone(),
        });
    }
    if args.no_profile {
        project_spec.credentials = None;
    }
    let cache_scope = trimmed_optional(args.cache_scope.clone());
    if let Some(ref scope) = cache_scope {
        codewire_project::validate_opt_in_cache_scope(scope).context("invalid --cache-scope")?;
    }
    let vmm = trimmed_optional(args.vmm.clone()).map(|v| v.to_ascii_lowercase());
    if let Some(ref backend) = vmm {
        codewire_project::validate_vmm_backend(backend).context("invalid --vmm")?;
        project_spec.vmm = Some(backend.clone());
    }
    project_spec.validate()?;
    Ok((
        CreateEnvironmentRequest {
            preset_id,
            name: trimmed_optional(args.name.clone()),
            ttl_seconds,
            idle_stop_seconds,
            idle_suspend_seconds,
            idle_hibernate_seconds,
            isolation_tier: args.isolation.clone().unwrap_or_default(),
            dedicated_cpu: args.reserved_cpu || file_reserved_cpu.unwrap_or(false),
            nested_kvm: args.nested_kvm,
            max_cost_nano_usd,
            budget_action,
            cache_scope,
            vmm,
            region: trimmed_optional(args.region.clone()),
            network_access: args.network_access.map(|a| a.as_str().to_owned()),
            allow_spawn: args.allow_spawn,
            spawn_max_depth: args.spawn_max_depth,
            spawn_max_children: args.spawn_max_children,
            tailscale,
            project_spec,
            labels: crate::commands::labels::labels_from_args(&args.labels)?,
            ..Default::default()
        },
        provenance,
    ))
}

fn resolve_create_tailscale(
    args: &EnvCreateArgs,
    from_file: Option<codewire_project::TailscaleConfig>,
) -> anyhow::Result<Option<crate::presentation::CreateEnvironmentTailscale>> {
    if args.no_tailscale {
        return Ok(None);
    }
    if let Some(connection) = args.tailscale.as_deref() {
        let normalized = codewire_project::normalize_tailscale_connection_ref(connection)
            .context("invalid --tailscale")?;
        return Ok(Some(
            crate::presentation::CreateEnvironmentTailscale::Connection {
                connection_id: normalized,
            },
        ));
    }
    if args.tailscale_interactive {
        let control_url = args
            .tailscale_control_url
            .as_deref()
            .and_then(trimmed_str)
            .map(codewire_project::normalize_tailscale_control_url)
            .transpose()
            .context("invalid --tailscale-control-url")?;
        return Ok(Some(
            crate::presentation::CreateEnvironmentTailscale::Interactive {
                control_url,
                accept_routes: args.tailscale_accept_routes,
            },
        ));
    }
    Ok(from_file.map(|config| match config {
        codewire_project::TailscaleConfig::Connection { connection } => {
            crate::presentation::CreateEnvironmentTailscale::Connection {
                connection_id: connection,
            }
        }
        codewire_project::TailscaleConfig::Interactive {
            control_url,
            accept_routes,
        } => crate::presentation::CreateEnvironmentTailscale::Interactive {
            control_url,
            accept_routes,
        },
    }))
}

pub(crate) fn parse_create_memory(value: Option<&str>) -> anyhow::Result<Option<i32>> {
    value
        .map(|value| match value.parse::<i32>() {
            Ok(value) => Ok(value),
            Err(_) => parse_resize_memory(value)
                .context("memory must be an integer MiB value or use MB/GB units"),
        })
        .transpose()
}

fn parse_create_disk(value: Option<&str>) -> anyhow::Result<Option<i32>> {
    value
        .map(|value| match value.parse::<i32>() {
            Ok(value) => Ok(value),
            Err(_) => parse_resize_disk(value)
                .context("disk must be an integer GiB value or use GB units"),
        })
        .transpose()
}

/// The cloud create request and its provenance. With no image or preset
/// named, a file or a create without repositories gets the default workspace
/// image. Only a flags-only create with repositories leaves the image to the
/// defaults Codewire Cloud saved for its first repository, so those defaults
/// never fill settings a selected file left out.
pub(crate) fn prepare_platform_env_create(
    args: &EnvCreateArgs,
    source: &project_file::ConfigSource,
) -> anyhow::Result<(CreateEnvironmentRequest, project_file::Provenance)> {
    let (mut request, mut provenance) = env_create_request_from_source(args, source)?;
    request.project_spec.ensure_platform_compatible()?;
    if let project_file::ConfigSource::Discovered(found) = source
        && !args.no_local_file
    {
        provenance.skipped_local_file = project_file::local_file_beside(found)?;
    }
    if request.preset_id.is_none()
        && request.project_spec.preset.is_empty()
        && request.project_spec.image.is_empty()
        && args.snapshot.is_none()
    {
        match request.project_spec.repositories.first() {
            Some(repository) if source.path().is_none() => {
                provenance.repository_defaults = Some(repository.source.clone());
            }
            _ => {
                request.project_spec.image = CANONICAL_WORKSPACE_IMAGE.to_string();
                provenance.default_image = true;
            }
        }
    }
    Ok((request, provenance))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::presentation::CreateEnvironmentTailscale;

    fn parse_create_args(argv: &[&str]) -> EnvCreateArgs {
        let (_, _, command) = crate::commands::env_operation(Cli::try_parse_from(argv).unwrap());
        let EnvCommand::Create(args) = command else {
            panic!("expected create command");
        };
        *args
    }

    #[test]
    fn snapshot_create_without_image_leaves_image_empty_for_server_resolution() {
        let args = parse_create_args(&["cw", "--cloud", "create", "--snapshot", "snap-1"]);
        let (request, provenance) =
            prepare_platform_env_create(&args, &project_file::ConfigSource::Flags).unwrap();
        assert_eq!(request.project_spec.image, "");
        assert!(!provenance.default_image);

        let args_with_image = parse_create_args(&[
            "cw",
            "--cloud",
            "create",
            "--snapshot",
            "snap-1",
            "--image",
            codewire_workspace_image::PUBLIC_IMAGE,
        ]);
        let (request_with_image, _) =
            prepare_platform_env_create(&args_with_image, &project_file::ConfigSource::Flags)
                .unwrap();
        assert_eq!(
            request_with_image.project_spec.image,
            codewire_workspace_image::PUBLIC_IMAGE
        );
    }

    #[test]
    fn create_request_reads_tailscale_from_file_and_lets_flags_override() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("codewire.yaml");
        std::fs::write(
            &file,
            "version: 1\nimage: workspace\ntailscale:\n  connection: headscale-prod\n",
        )
        .unwrap();
        let file_arg = file.to_string_lossy().into_owned();

        let from_file = env_create_request_from_args(&parse_create_args(&[
            "cw", "create", "--file", &file_arg,
        ]))
        .expect("from file");
        assert_eq!(
            from_file.tailscale,
            Some(CreateEnvironmentTailscale::Connection {
                connection_id: "headscale-prod".into(),
            })
        );

        let cleared = env_create_request_from_args(&parse_create_args(&[
            "cw",
            "create",
            "--file",
            &file_arg,
            "--no-tailscale",
        ]))
        .expect("--no-tailscale");
        assert_eq!(cleared.tailscale, None);

        let override_conn = env_create_request_from_args(&parse_create_args(&[
            "cw",
            "create",
            "--file",
            &file_arg,
            "--tailscale",
            "other-tailnet",
        ]))
        .expect("--tailscale override");
        assert_eq!(
            override_conn.tailscale,
            Some(CreateEnvironmentTailscale::Connection {
                connection_id: "other-tailnet".into(),
            })
        );

        let override_interactive = env_create_request_from_args(&parse_create_args(&[
            "cw",
            "create",
            "--file",
            &file_arg,
            "--tailscale-interactive",
            "--tailscale-control-url",
            "https://hs.example.com/",
            "--tailscale-accept-routes",
        ]))
        .expect("--tailscale-interactive override");
        assert_eq!(
            override_interactive.tailscale,
            Some(CreateEnvironmentTailscale::Interactive {
                control_url: Some("https://hs.example.com".into()),
                accept_routes: true,
            })
        );
    }

    #[test]
    fn create_request_rejects_invalid_tailscale_control_url() {
        let err = env_create_request_from_args(&parse_create_args(&[
            "cw",
            "create",
            "--tailscale-interactive",
            "--tailscale-control-url",
            "http://hs.example.com",
        ]))
        .unwrap_err();
        assert!(format!("{err:#}").contains("https://"));
    }
}
