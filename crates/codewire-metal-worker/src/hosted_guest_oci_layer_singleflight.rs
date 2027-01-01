//! Per-layer-digest singleflight deduplication and bounded `scheduler_hints`
//! assembly for Metal V2 custom OCI pulls (`For #8109`, `For #9049`).
//!
//! Security boundary:
//! - The bare-metal host NEVER fetches or parses untrusted OCI tar/gzip/zstd
//!   layer archives or mounts untrusted host dirs.
//! - Optional layer-key pre-resolution talks exclusively to the local
//!   allowlisted Zot mirror (`SocketAddrV4`), reading only bounded JSON
//!   manifests/config metadata (`<= 256 KiB`) to compute content-addressed
//!   EROFS layer group keys before spawning a Phase-1 KVM pull VM.

use std::collections::HashSet;
use std::net::SocketAddrV4;
#[cfg(test)]
use std::path::Path;
use std::time::Duration;

use codewire_local_vmm::oci::RegistryReference;
use codewire_vmm_guest_probe::Sha256Value;
use codewire_vmm_guest_probe::erofs_layer::{
    MAX_EROFS_LAYER_DISKS, erofs_layer_cache_key, is_valid_layer_digest, plan_erofs_layer_groups,
};
use reqwest::header::ACCEPT;
use serde::Deserialize;

#[cfg(test)]
pub(crate) use crate::erofs_nvme_cache::ErofsLayerSingleflight;
use crate::hosted_guest_oci_preseed::{MIRRORED_PUBLIC_REGISTRIES, ZOT_MANIFEST_ACCEPT};

/// Hard cap on `cached_oci_images` advertised per worker in `scheduler_hints()`
/// so `/v1/capacity` payloads stay bounded while covering the full capacity of
/// `warm_pool` + `golden_snapshots` (up to 64) + `oci_image_cache` (up to 128).
pub(crate) const MAX_SCHEDULER_HINT_CACHED_OCI_IMAGES: usize = 256;

const ZOT_METADATA_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_ZOT_METADATA_BYTES: usize = 256 * 1024;

/// Assemble a bounded, deduplicated, deterministically sorted list of cached
/// OCI image references for `scheduler_hints()`, prioritizing:
/// 1. Active warm-pool standbys and dynamic OCI warm targets
/// 2. Ready golden snapshots (MRU first)
/// 3. Ready sealed `oci_image_cache` entries (MRU first)
pub(crate) fn collect_bounded_cached_oci_images(
    warm_pool_images: impl IntoIterator<Item = String>,
    golden_images: impl IntoIterator<Item = String>,
    oci_cache_images: impl IntoIterator<Item = String>,
    max_entries: usize,
) -> Vec<String> {
    if max_entries == 0 {
        return Vec::new();
    }
    let mut seen = HashSet::with_capacity(max_entries.min(64));
    let mut out = Vec::with_capacity(max_entries.min(64));

    let sources = warm_pool_images
        .into_iter()
        .chain(golden_images)
        .chain(oci_cache_images);
    for raw in sources {
        if out.len() >= max_entries {
            break;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if seen.insert(trimmed.to_owned()) {
            out.push(trimmed.to_owned());
        }
    }
    out.sort();
    out
}

/// Result of resolving an OCI image's EROFS layer plan from the local Zot mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ZotErofsLayerPlan {
    /// Host resolved both the platform manifest and its config `rootfs.diff_ids`,
    /// yielding exact `erofs_layer_cache_key` digests matching Phase-1 conversion.
    ExactDiffIdKeys(Vec<String>),
    /// Config blob was unavailable; only compressed layer digests are known
    /// (usable for singleflight coordination, never as EROFS upload allowlist).
    CompressedLayerFallback(Vec<String>),
    /// Image is not on a mirrored public registry or Zot metadata was unavailable.
    Unavailable,
}

/// Returns `true` strictly for official Docker Hub library images
/// (`docker.io/library/<single-name>`) whose layers are safe to promote into
/// the cross-tenant shared local NVMe EROFS cache once host-verified via Zot.
pub(crate) fn is_official_zot_library_image(normalized_ref: &str) -> bool {
    let Ok(parsed) = RegistryReference::parse_normalized(normalized_ref) else {
        return false;
    };
    parsed.registry() == "docker.io"
        && parsed
            .repository()
            .strip_prefix("library/")
            .is_some_and(|name| !name.is_empty() && !name.contains('/'))
}

/// Return `true` when `key` is already admitted as a sealed read-only `.erofs`
/// layer blob in `erofs_cache_dir`.
#[cfg(test)]
pub(crate) fn is_erofs_layer_cached(erofs_cache_dir: &Path, key: &str) -> bool {
    if !is_valid_layer_digest(key) {
        return false;
    }
    let path = erofs_cache_dir.join(format!("{key}.erofs"));
    codewire_local_vmm::erofs_cache::admit_erofs_layer_file(&path).is_ok()
}

#[derive(Debug, Deserialize)]
struct OciManifestOrIndex {
    #[serde(default)]
    manifests: Option<Vec<OciIndexEntry>>,
    #[serde(default)]
    config: Option<OciDescriptor>,
    #[serde(default)]
    layers: Option<Vec<OciDescriptor>>,
}

#[derive(Debug, Deserialize)]
struct OciIndexEntry {
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
}

#[derive(Debug, Deserialize)]
struct OciPlatform {
    #[serde(default)]
    os: String,
    #[serde(default)]
    architecture: String,
}

#[derive(Debug, Deserialize)]
struct OciDescriptor {
    digest: String,
}

#[derive(Debug, Deserialize)]
struct OciImageConfig {
    #[serde(default)]
    rootfs: Option<OciRootfs>,
}

#[derive(Debug, Deserialize)]
struct OciRootfs {
    #[serde(default)]
    diff_ids: Vec<String>,
}

fn current_oci_arch() -> &'static str {
    match std::env::consts::ARCH {
        "aarch64" => "arm64",
        _ => "amd64",
    }
}

fn parse_sha256_value(raw: &str) -> Option<Sha256Value> {
    Sha256Value::parse_digest(raw.trim()).ok()
}

async fn fetch_bounded_zot_json(
    client: &reqwest::Client,
    url: &str,
    accept: Option<&str>,
) -> Option<Vec<u8>> {
    let mut req = client.get(url).timeout(ZOT_METADATA_TIMEOUT);
    if let Some(header) = accept {
        req = req.header(ACCEPT, header);
    }
    let mut resp = req.send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    if let Some(len) = resp.content_length()
        && len > u64::try_from(MAX_ZOT_METADATA_BYTES).unwrap_or(u64::MAX)
    {
        return None;
    }
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        if buf.len().saturating_add(chunk.len()) > MAX_ZOT_METADATA_BYTES {
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
}

/// Best-effort pre-resolution of content-addressed EROFS layer group keys for
/// a mirrored public OCI image via the local allowlisted Zot mirror.
///
/// Distinguishes exact config `rootfs.diff_ids`-derived EROFS group keys from
/// compressed-layer fallbacks so EROFS allowlist enforcement only activates
/// when the host computed exact EROFS keys.
pub(crate) async fn resolve_zot_erofs_layer_plan(
    client: &reqwest::Client,
    mirror_addr: SocketAddrV4,
    normalized_ref: &str,
) -> ZotErofsLayerPlan {
    let Ok(parsed) = RegistryReference::parse_normalized(normalized_ref) else {
        return ZotErofsLayerPlan::Unavailable;
    };
    if !MIRRORED_PUBLIC_REGISTRIES.contains(&parsed.registry()) {
        return ZotErofsLayerPlan::Unavailable;
    }
    let base = format!(
        "http://{mirror_addr}/v2/{}/{}",
        parsed.registry(),
        parsed.repository()
    );
    let manifest_url = format!("{base}/manifests/{}", parsed.manifest_reference());
    let Some(first_bytes) =
        fetch_bounded_zot_json(client, &manifest_url, Some(ZOT_MANIFEST_ACCEPT)).await
    else {
        return ZotErofsLayerPlan::Unavailable;
    };
    let Ok(first) = serde_json::from_slice::<OciManifestOrIndex>(&first_bytes) else {
        return ZotErofsLayerPlan::Unavailable;
    };

    let manifest = if let Some(entries) = first.manifests {
        let target_arch = current_oci_arch();
        let Some(chosen) = entries.into_iter().find(|entry| {
            entry.platform.as_ref().is_some_and(|p| {
                p.os.eq_ignore_ascii_case("linux")
                    && p.architecture.eq_ignore_ascii_case(target_arch)
            })
        }) else {
            return ZotErofsLayerPlan::Unavailable;
        };
        if parse_sha256_value(&chosen.digest).is_none() {
            return ZotErofsLayerPlan::Unavailable;
        }
        let child_url = format!("{base}/manifests/{}", chosen.digest);
        let Some(child_bytes) =
            fetch_bounded_zot_json(client, &child_url, Some(ZOT_MANIFEST_ACCEPT)).await
        else {
            return ZotErofsLayerPlan::Unavailable;
        };
        match serde_json::from_slice::<OciManifestOrIndex>(&child_bytes) {
            Ok(parsed_child) => parsed_child,
            Err(_) => return ZotErofsLayerPlan::Unavailable,
        }
    } else {
        first
    };

    // Preferred path: compute exact EROFS group cache keys from config `rootfs.diff_ids`.
    if let Some(config) = &manifest.config
        && parse_sha256_value(&config.digest).is_some()
    {
        let blob_url = format!("{base}/blobs/{}", config.digest);
        if let Some(cfg_bytes) = fetch_bounded_zot_json(client, &blob_url, None).await
            && let Ok(cfg) = serde_json::from_slice::<OciImageConfig>(&cfg_bytes)
            && let Some(rootfs) = cfg.rootfs
            && !rootfs.diff_ids.is_empty()
        {
            let diff_shas: Option<Vec<Sha256Value>> = rootfs
                .diff_ids
                .iter()
                .map(|raw| parse_sha256_value(raw))
                .collect();
            if let Some(diff_shas) = diff_shas {
                let groups = plan_erofs_layer_groups(diff_shas.len(), MAX_EROFS_LAYER_DISKS);
                if !groups.is_empty() {
                    let keys = groups
                        .into_iter()
                        .enumerate()
                        .map(|(group_idx, range)| {
                            erofs_layer_cache_key(&diff_shas[range], group_idx > 0).to_string()
                        })
                        .collect();
                    return ZotErofsLayerPlan::ExactDiffIdKeys(keys);
                }
            }
        }
    }

    // Fallback: coordinate singleflight on compressed layer digests if config is unavailable.
    let compressed: Vec<String> = manifest
        .layers
        .unwrap_or_default()
        .into_iter()
        .filter_map(|layer| {
            layer
                .digest
                .strip_prefix("sha256:")
                .filter(|hex| is_valid_layer_digest(hex))
                .map(str::to_owned)
        })
        .collect();
    if compressed.is_empty() {
        ZotErofsLayerPlan::Unavailable
    } else {
        ZotErofsLayerPlan::CompressedLayerFallback(compressed)
    }
}

/// Best-effort pre-resolution returning any resolved keys (exact or compressed).
#[cfg(test)]
pub(crate) async fn resolve_zot_erofs_layer_keys(
    client: &reqwest::Client,
    mirror_addr: SocketAddrV4,
    normalized_ref: &str,
) -> Vec<String> {
    match resolve_zot_erofs_layer_plan(client, mirror_addr, normalized_ref).await {
        ZotErofsLayerPlan::ExactDiffIdKeys(keys)
        | ZotErofsLayerPlan::CompressedLayerFallback(keys) => keys,
        ZotErofsLayerPlan::Unavailable => Vec::new(),
    }
}

#[cfg(test)]
#[path = "hosted_guest_oci_layer_singleflight_tests.rs"]
mod tests;
