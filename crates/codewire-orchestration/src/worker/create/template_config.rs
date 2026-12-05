//! Runtime image and template-base resolution for a Sandbox environment.
//!
//! Sandboxes created from a deliberate preset (or a historical auto-saved
//! preset row) resolve their `(image_ref, template_base)` from
//! `sandbox_template_config` by `preset_id`. Sandboxes created directly with
//! an image without selecting a preset have `preset_id = NULL` and derive the
//! same normalized `(image_ref, template_base)` directly from
//! `env.project_spec.image` (#6815).

use sqlx::PgPool;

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
pub(crate) fn image_template_config(image: &str) -> Option<(String, String)> {
    let image_ref = normalize_image_ref(image);
    if image_ref.is_empty() {
        return None;
    }
    let template_base = sanitize_image_name(&image_ref);
    Some((image_ref, template_base))
}

/// Resolve `(image_ref, template_base)` for a Sandbox environment.
pub(crate) async fn load_environment_template_config(
    pool: &PgPool,
    env: &EnvironmentRow,
) -> anyhow::Result<(String, String)> {
    if let Some(preset_id) = env.preset_id.as_deref().filter(|id| !id.is_empty()) {
        return load_sandbox_template_config(pool, preset_id).await;
    }
    image_template_config(&env.project_spec.image).ok_or_else(|| {
        anyhow::anyhow!(
            "environment {} has neither preset_id nor project_spec.image",
            env.id
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
