//! Confidential AMD SEV-SNP rendering, Trustee B2c authorization checks, and
//! `ConfidentialLaunchSpec` construction for [`super::MetalDriver`] (#8399).
//!
//! Uses the exact same `confidential_init_data` single source of truth as
//! `KubernetesDriver` so Trustee KBS / RVPS `HOST_DATA` preauthorization,
//! `dm-verity` root hashes, and measured binding roots match byte-for-byte.

use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_worker::confidential::ConfidentialLaunchSpec;
use sha2::{Digest as _, Sha256};

use super::config::MetalDriverConfig;
use crate::runtime::{Isolation, RenderingIntent};
use crate::sandbox::template::{TemplateOpts, confidential_init_data};

/// Placeholder StorageClass used only when adapting [`KubernetesRenderConfig`]
/// for node-local Metal V2 raw encrypted workspace disks (which do not claim
/// a Kubernetes PVC).
const METAL_V2_LOCAL_BLOCK_STORAGE_CLASS: &str = "metal-v2-local-block";

/// Per-request HTTP timeout for confidential `POST /v1/vms` cold boots so
/// in-guest Trustee KBS attestation and initial LUKS2 + dm-integrity + ext4
/// formatting over larger workspace disks (e.g. 20 GiB+) do not trip the
/// default 30s control-plane request timeout.
pub(super) const CONFIDENTIAL_CREATE_HTTP_TIMEOUT: Duration = Duration::from_secs(300);

/// Returns the HTTP timeout for `POST /v1/vms` given the driver's default
/// `request_timeout` and whether the request is a confidential SEV-SNP launch.
pub(super) fn create_vm_http_timeout(default_timeout: Duration, is_confidential: bool) -> Duration {
    if is_confidential {
        default_timeout.max(CONFIDENTIAL_CREATE_HTTP_TIMEOUT)
    } else {
        default_timeout
    }
}

/// Resolves the `disk_gib` sent in `CreateVmRequest.resources`.
///
/// Confidential storage manifests pin exact `deviceSizeBytes = disk_gib * 1 GiB`
/// in Trustee KBS and guest-probe verifies exact block device size, so
/// confidential creates must preserve the requested positive `disk_gib` without
/// clamping up to the 10 GiB non-confidential floor.
pub(super) fn resolve_metal_create_disk_gib(
    requested_disk_gib: i64,
    is_confidential: bool,
) -> anyhow::Result<u32> {
    if is_confidential {
        let disk_gib = u32::try_from(requested_disk_gib).map_err(|_| {
            anyhow!("confidential metal-v2 disk_gib {requested_disk_gib} must be in 1..=u32::MAX")
        })?;
        anyhow::ensure!(
            disk_gib > 0,
            "confidential metal-v2 disk_gib must be positive"
        );
        Ok(disk_gib)
    } else {
        Ok(u32::try_from(requested_disk_gib.max(10)).unwrap_or(10))
    }
}

/// Whether `intent` is a measured confidential runtime (confidential isolation
/// with persistent encrypted workspace storage).
pub(super) fn is_measured_confidential(intent: &RenderingIntent) -> bool {
    intent.isolation == Isolation::Confidential && intent.shape.disk_gib > 0
}

/// Render [`TemplateOpts`] for a confidential `metal-v2` intent using the
/// deployment's shared confidential rendering configuration.
pub(super) fn render_confidential_opts(
    config: &MetalDriverConfig,
    intent: &RenderingIntent,
) -> anyhow::Result<TemplateOpts> {
    anyhow::ensure!(
        intent.isolation == Isolation::Confidential,
        "render_confidential_opts called for non-confidential isolation"
    );
    let mut render_cfg = config.confidential_render.clone().ok_or_else(|| {
        anyhow!("confidential isolation on metal-v2 requires confidential rendering configuration")
    })?;
    if render_cfg
        .confidential_workspace_storage_class
        .trim()
        .is_empty()
    {
        render_cfg.confidential_workspace_storage_class =
            METAL_V2_LOCAL_BLOCK_STORAGE_CLASS.to_owned();
    }
    render_cfg.environment(intent)
}

/// Validate that a confidential `metal-v2` intent can be rendered before any
/// Trustee authorization or VM create happens.
pub(super) fn check_confidential_rendering(
    config: &MetalDriverConfig,
    intent: &RenderingIntent,
) -> anyhow::Result<()> {
    let opts = render_confidential_opts(config, intent)?;
    if intent.shape.disk_gib <= 0 {
        bail!("confidential isolation on metal-v2 requires persistent encrypted workspace storage");
    }
    let vcpus = u32::try_from((intent.shape.cpu_millicores.max(1_000) + 999) / 1_000).unwrap_or(1);
    let memory_mib = u32::try_from(intent.shape.memory_mib.max(256)).unwrap_or(256);
    let disk_gib = u32::try_from(intent.shape.disk_gib).unwrap_or(0);
    codewire_metal_worker::confidential::validate_sev_snp_resources(
        codewire_metal_worker::types::VmResources {
            vcpus,
            memory_mib,
            disk_gib,
        },
    )
    .map_err(anyhow::Error::msg)?;
    if !intent
        .identity
        .confidential_storage_manifest_uri
        .trim()
        .is_empty()
    {
        let _ = confidential_init_data(&opts)?;
    }
    Ok(())
}

/// Render the exact unmodified `init_data.toml` bytes whose SHA-256 Trustee
/// RVPS preauthorizes and AMD SEV-SNP binds into `HOST_DATA`.
pub(super) fn render_measured_init_data(
    config: &MetalDriverConfig,
    intent: &RenderingIntent,
) -> anyhow::Result<Option<String>> {
    if !is_measured_confidential(intent) {
        return Ok(None);
    }
    let opts = render_confidential_opts(config, intent)?;
    confidential_init_data(&opts).map(Some)
}

/// Enforce the B2c authorization guard and build a validated
/// [`ConfidentialLaunchSpec`] ready for `CreateVmRequest.confidential`.
///
/// Refuses:
/// - any non-measured intent carrying an `authorized` digest;
/// - any measured confidential intent missing an `authorized` digest;
/// - any measured confidential intent whose rendered `init_data.toml` hashes
///   differently from `authorized`.
pub(super) fn build_authorized_launch_spec(
    config: &MetalDriverConfig,
    intent: &RenderingIntent,
    authorized: Option<&[u8; 32]>,
) -> anyhow::Result<Option<ConfidentialLaunchSpec>> {
    match (is_measured_confidential(intent), authorized) {
        (false, None) => Ok(None),
        (false, Some(_)) => {
            bail!("only a measured confidential runtime has authorized init data")
        }
        (true, None) => {
            bail!("a measured confidential runtime needs its authorized init data")
        }
        (true, Some(expected)) => {
            let init_data_toml = render_measured_init_data(config, intent)?
                .ok_or_else(|| anyhow!("measured confidential intent produced no init_data"))?;
            let actual = Sha256::digest(init_data_toml.as_bytes());
            anyhow::ensure!(
                actual.as_slice() == expected.as_slice(),
                "the measured runtime differs from the init data confidential storage authorized"
            );
            let spec = ConfidentialLaunchSpec::from_init_data(
                init_data_toml,
                config.default_igvm_path.clone(),
            )
            .map_err(anyhow::Error::msg)
            .context("build ConfidentialLaunchSpec from measured init_data")?;
            Ok(Some(spec))
        }
    }
}
