//! Runtime image and template-base resolution for a Sandbox environment.
//!
//! Sandboxes created from a deliberate preset (or a historical auto-saved
//! preset row) resolve their `(image_ref, template_base)` from
//! `sandbox_template_config` by `preset_id`. Sandboxes created directly with
//! an image without selecting a preset have `preset_id = NULL` and derive the
//! same normalized `(image_ref, template_base)` directly from
//! `env.project_spec.image` (#6815).

use sqlx::PgPool;

use crate::sandbox::template::{RUNTIME_PROFILE_STANDARD, StandardRuntime};
use crate::worker::env_data::EnvironmentRow;

/// Mirrors `normalizeImageRef`. The short workspace names, the public
/// mirror's and the configured workspace repository, and every canonical
/// digest at either, resolve to the configured workspace image.
pub fn normalize_image_ref(image_ref: &str) -> String {
    let image_ref = image_ref.trim();
    if matches!(
        image_ref,
        "workspace" | "codewiresh/workspace" | "ghcr.io/codewiresh/workspace"
    ) || image_ref == crate::sandbox::runtime_images::configured().workspace_repository()
        || crate::sandbox::is_canonical_workspace_runtime_image(image_ref)
    {
        crate::sandbox::canonical_workspace_runtime_image().to_string()
    } else {
        image_ref.to_string()
    }
}

/// Mirrors `sanitizeImageName` ("python:3.12" → "python-3-12").
pub fn sanitize_image_name(image_ref: &str) -> String {
    let mut name = image_ref;
    if let Some(i) = name.find('/')
        && name[..i].contains('.')
    {
        name = &name[i + 1..];
    }
    let lowered = name.to_lowercase();
    // Go: regexp [^a-z0-9]+ → "-", then trim dashes, cap at 50.
    let mut out = String::with_capacity(lowered.len());
    let mut last_dash = false;
    for c in lowered.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
            last_dash = false;
        } else if !last_dash {
            out.push('-');
            last_dash = true;
        }
    }
    let mut out = out.trim_matches('-').to_string();
    if out.len() > 50 {
        out.truncate(50);
    }
    out
}

/// Mirrors `loadSandboxTemplateConfig`.
pub(crate) async fn load_sandbox_template_config(
    pool: &PgPool,
    preset_id: &str,
) -> anyhow::Result<(String, String)> {
    let row: (String, String) = sqlx::query_as(
        "SELECT image_ref, sandbox_template_name FROM sandbox_template_config WHERE preset_id = $1",
    )
    .bind(preset_id)
    .fetch_one(pool)
    .await
    .map_err(|e| anyhow::anyhow!("load sandbox_template_config for {preset_id}: {e}"))?;
    Ok(row)
}

/// Derive `(image_ref, template_base)` from an environment's canonical
/// `project_spec.image` when no preset row is attached.
pub fn image_template_config(image: &str) -> Option<(String, String)> {
    image_template_config_for_runtime(image, None)
}

/// Derive `(image_ref, template_base)` from an environment's canonical
/// `project_spec.image`, preserving the configured `standard` disk's digest
/// when `standard_runtime` serves a published dm-verity disk matching `image`
/// by manifest digest (`StandardRuntime::disk_for`).
///
/// Without this, bumping `codewire_workspace_image::DIGEST` moves the active
/// disk's `workspace_image` into `PREVIOUS_DIGESTS`, causing
/// [`normalize_image_ref`] to rewrite it to the newer digest before a matching
/// disk is pinned in deployment config — breaking warm-pool matching and cold
/// `standard` boots.
pub fn image_template_config_for_runtime(
    image: &str,
    standard_runtime: Option<&StandardRuntime>,
) -> Option<(String, String)> {
    let trimmed = image.trim();
    if trimmed.is_empty() {
        return None;
    }
    let image_ref =
        if let Some(disk) = standard_runtime.and_then(|runtime| runtime.disk_for(trimmed)) {
            disk.workspace_image().to_owned()
        } else {
            normalize_image_ref(trimmed)
        };
    if image_ref.is_empty() {
        return None;
    }
    let template_base = sanitize_image_name(&image_ref);
    Some((image_ref, template_base))
}

/// Resolve `(image_ref, template_base)` for a Sandbox environment without
/// `standard` disk preservation.
pub async fn load_environment_template_config(
    pool: &PgPool,
    env: &EnvironmentRow,
) -> anyhow::Result<(String, String)> {
    load_environment_template_config_for_runtime(pool, None, env).await
}

/// Resolve `(image_ref, template_base)` in memory without querying Postgres
/// when the environment does not reference a preset row, or when the caller
/// already loaded the preset's `sandbox_template_config` row.
pub fn resolve_environment_template_config_in_memory(
    standard_runtime: Option<&StandardRuntime>,
    env: &EnvironmentRow,
    preset_template_config: Option<&(String, String)>,
) -> Option<(String, String)> {
    if env.preset_id.as_deref().is_some_and(|id| !id.is_empty()) {
        return preset_template_config.cloned();
    }
    let profile = env.runtime_profile.trim();
    let active_standard = (env.isolation_tier == "standard"
        && (profile.is_empty() || profile == RUNTIME_PROFILE_STANDARD))
        .then_some(standard_runtime)
        .flatten();
    image_template_config_for_runtime(&env.project_spec.image, active_standard)
}

/// Resolve `(image_ref, template_base)` for a Sandbox environment, preserving
/// a configured `standard` disk's workspace digest for `standard`-profile
/// environments even after `codewire_workspace_image::DIGEST` advances ahead
/// of the deployment's pinned `workspace_disks`.
pub async fn load_environment_template_config_for_runtime(
    pool: &PgPool,
    standard_runtime: Option<&StandardRuntime>,
    env: &EnvironmentRow,
) -> anyhow::Result<(String, String)> {
    if let Some(preset_id) = env.preset_id.as_deref().filter(|id| !id.is_empty()) {
        return load_sandbox_template_config(pool, preset_id).await;
    }
    resolve_environment_template_config_in_memory(standard_runtime, env, None).ok_or_else(|| {
        anyhow::anyhow!(
            "environment {} has neither preset_id nor project_spec.image",
            env.id
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::runtime_config::WorkspaceDiskConfig;

    #[test]
    fn image_template_config_derives_normalized_image_and_sanitized_base() {
        let (image_ref, template_base) =
            image_template_config("ghcr.io/example/custom-image:v1.2").expect("template config");
        assert_eq!(image_ref, "ghcr.io/example/custom-image:v1.2");
        assert_eq!(template_base, "example-custom-image-v1-2");
    }

    #[test]
    fn image_template_config_normalizes_short_workspace_name() {
        let (image_ref, template_base) = image_template_config("workspace").expect("workspace");
        assert_eq!(
            image_ref,
            crate::sandbox::canonical_workspace_runtime_image()
        );
        assert!(!template_base.is_empty());
    }

    #[test]
    fn image_template_config_returns_none_for_blank_image() {
        assert_eq!(image_template_config(""), None);
        assert_eq!(image_template_config("   "), None);
    }

    #[test]
    fn image_template_config_for_runtime_preserves_previous_canonical_digest_backed_by_standard_disk()
     {
        let prev_digest = codewire_workspace_image::PREVIOUS_DIGESTS
            .first()
            .expect("previous workspace digest");
        let configured_repo = crate::sandbox::runtime_images::configured().workspace_repository();
        let disk_workspace = format!("{configured_repo}@{prev_digest}");
        let public_prev = format!("ghcr.io/codewiresh/workspace@{prev_digest}");
        let runtime = StandardRuntime::from_config(
            "registry.example.test/codewire/pod-runtime@sha256:1111111111111111111111111111111111111111111111111111111111111111",
            &[WorkspaceDiskConfig {
                workspace_image: disk_workspace.clone(),
                disk_image: "registry.example.test/codewire/workspace-disk@sha256:2222222222222222222222222222222222222222222222222222222222222222".into(),
                verity_root_hash: "a".repeat(64),
                verity_salt: "b".repeat(32),
    dm_verity_root_hash: None,
    dm_verity_data_blocks: None,
}],
        )
        .expect("standard runtime");

        // Without standard_runtime, a previous canonical digest normalizes up
        // to the latest pin.rs digest.
        let (normalized, _) =
            image_template_config_for_runtime(&disk_workspace, None).expect("normalized");
        assert_eq!(
            normalized,
            crate::sandbox::canonical_workspace_runtime_image()
        );

        // With standard_runtime serving a disk for prev_digest, both the
        // deployment repository ref and the public GHCR ref resolve to the
        // configured disk's workspace_image instead of rewriting past it.
        let (preserved, _) =
            image_template_config_for_runtime(&disk_workspace, Some(&runtime)).expect("preserved");
        assert_eq!(preserved, disk_workspace);

        let (from_public, _) = image_template_config_for_runtime(&public_prev, Some(&runtime))
            .expect("preserved from public ref");
        assert_eq!(from_public, disk_workspace);
    }

    #[test]
    fn resolve_environment_template_config_in_memory_reuses_preset_or_direct_image() {
        let mut env = EnvironmentRow {
            id: "env-1".into(),
            org_id: "org-1".into(),
            preset_id: Some("preset-1".into()),
            env_type: "sandbox".into(),
            state: "pending".into(),
            desired_state: "started".into(),
            external_cleanup_completed_at: None,
            cpu_millicores: 1000,
            memory_mb: 1024,
            disk_gb: 20,
            source_snapshot_id: None,
            isolation_tier: "standard".into(),
            dedicated_cpu: false,
            systemd_workspace: false,
            runtime_profile: RUNTIME_PROFILE_STANDARD.into(),
            storage_layout: Default::default(),
            systemd_environments_enabled: false,
            nested_kvm_enabled: false,
            never_ran: true,
            ttl_seconds: None,
            project_spec: codewire_project::ProjectSpec {
                image: "ghcr.io/example/custom:v1".into(),
                ..Default::default()
            },
            operation_generation: 1,
            projection_selection: Ok(None),
            managed_credential_clients: Ok(codewire_access::ManagedCredentialClients::default()),
        };

        // Preset row with prefetched sandbox_template_config resolves in memory without DB.
        let prefetched = (
            "registry.example.test/preset-image:v2".to_owned(),
            "preset-image-v2".to_owned(),
        );
        assert_eq!(
            resolve_environment_template_config_in_memory(None, &env, Some(&prefetched)),
            Some(prefetched.clone())
        );

        // Preset row without prefetched template config returns None to trigger DB fallback.
        assert_eq!(
            resolve_environment_template_config_in_memory(None, &env, None),
            None
        );

        // Direct image create (preset_id = None) derives directly from project_spec.image.
        env.preset_id = None;
        assert_eq!(
            resolve_environment_template_config_in_memory(None, &env, Some(&prefetched)),
            Some((
                "ghcr.io/example/custom:v1".to_owned(),
                "example-custom-v1".to_owned(),
            ))
        );
    }
}
