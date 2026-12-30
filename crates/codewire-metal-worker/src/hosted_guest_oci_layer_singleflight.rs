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

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::SocketAddrV4;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use codewire_local_vmm::oci::RegistryReference;
use codewire_vmm_guest_probe::Sha256Value;
use codewire_vmm_guest_probe::erofs_layer::{
    MAX_EROFS_LAYER_DISKS, erofs_layer_cache_key, is_valid_layer_digest, plan_erofs_layer_groups,
};
use reqwest::header::ACCEPT;
use serde::Deserialize;
use tokio::sync::watch;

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

/// Per-layer-digest singleflight coordinator across concurrent OCI pulls.
///
/// Guarantees:
/// - Deadlock-free across arbitrary overlapping layer sets (waiters never hold
///   claims while awaiting in-flight digests).
/// - Zero lost wakeups (`tokio::sync::watch` completion channels).
/// - Cancel-safe via RAII [`LayerSingleflightGuard`] drop release.
#[derive(Clone, Default)]
pub(crate) struct ErofsLayerSingleflight {
    in_flight: Arc<Mutex<HashMap<String, Arc<watch::Sender<bool>>>>>,
}

/// RAII guard releasing claimed layer digests on completion, error, or cancel.
pub(crate) struct LayerSingleflightGuard {
    in_flight: Arc<Mutex<HashMap<String, Arc<watch::Sender<bool>>>>>,
    claimed: Vec<(String, Arc<watch::Sender<bool>>)>,
}

impl LayerSingleflightGuard {
    /// Digests actively claimed by this pull (empty if all layers were already
    /// cached or no digests were pre-resolved).
    #[cfg(test)]
    pub(crate) fn claimed_keys(&self) -> Vec<String> {
        self.claimed.iter().map(|(k, _)| k.clone()).collect()
    }
}

impl Drop for LayerSingleflightGuard {
    fn drop(&mut self) {
        if self.claimed.is_empty() {
            return;
        }
        let mut guard = self
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for (key, tx) in self.claimed.drain(..) {
            if let Some(current) = guard.get(&key)
                && Arc::ptr_eq(current, &tx)
            {
                guard.remove(&key);
            }
            // Waiters may already have been cancelled/dropped; ignore send errors.
            let _ = tx.send(true);
        }
    }
}

impl ErofsLayerSingleflight {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Wait for any in-flight layers in `layer_keys` to finish, then claim all
    /// remaining uncached layers atomically.
    ///
    /// `is_cached` is re-evaluated after each wait cycle so once a sibling pull
    /// promotes a shared base layer to disk, this caller skips claiming it and
    /// immediately sees it in the shared `.erofs` cache.
    pub(crate) async fn acquire_or_wait<F>(
        &self,
        layer_keys: &[String],
        mut is_cached: F,
    ) -> LayerSingleflightGuard
    where
        F: FnMut(&str) -> bool,
    {
        let canonical: Vec<String> = layer_keys
            .iter()
            .map(|k| k.trim().to_owned())
            .filter(|k| !k.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if canonical.is_empty() {
            return LayerSingleflightGuard {
                in_flight: Arc::clone(&self.in_flight),
                claimed: Vec::new(),
            };
        }

        loop {
            let uncached: Vec<String> = canonical
                .iter()
                .filter(|k| !is_cached(k))
                .cloned()
                .collect();
            if uncached.is_empty() {
                return LayerSingleflightGuard {
                    in_flight: Arc::clone(&self.in_flight),
                    claimed: Vec::new(),
                };
            }

            let waiters: Vec<watch::Receiver<bool>> = {
                let mut guard = self
                    .in_flight
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let busy: Vec<watch::Receiver<bool>> = uncached
                    .iter()
                    .filter_map(|k| guard.get(k).map(|tx| tx.subscribe()))
                    .collect();
                if busy.is_empty() {
                    let mut claimed = Vec::with_capacity(uncached.len());
                    for key in uncached {
                        let (tx, _rx) = watch::channel(false);
                        let tx = Arc::new(tx);
                        guard.insert(key.clone(), Arc::clone(&tx));
                        claimed.push((key, tx));
                    }
                    return LayerSingleflightGuard {
                        in_flight: Arc::clone(&self.in_flight),
                        claimed,
                    };
                }
                busy
            };

            futures::future::join_all(waiters.into_iter().map(|mut rx| async move {
                // `Err(RecvError)` means the owner dropped its guard, which also
                // signals completion/release for the next retry iteration.
                let _ = rx.wait_for(|done| *done).await;
            }))
            .await;
        }
    }

    #[cfg(test)]
    pub(crate) fn in_flight_count(&self) -> usize {
        self.in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// Return `true` when `key` is already admitted as a sealed read-only `.erofs`
/// layer blob in `erofs_cache_dir`.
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
/// Returns `Vec::new()` (fail-open) for unmirrored registries, network errors,
/// oversized responses, or malformed metadata so pulls never block on Zot.
pub(crate) async fn resolve_zot_erofs_layer_keys(
    client: &reqwest::Client,
    mirror_addr: SocketAddrV4,
    normalized_ref: &str,
) -> Vec<String> {
    let Ok(parsed) = RegistryReference::parse_normalized(normalized_ref) else {
        return Vec::new();
    };
    if !MIRRORED_PUBLIC_REGISTRIES.contains(&parsed.registry()) {
        return Vec::new();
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
        return Vec::new();
    };
    let Ok(first) = serde_json::from_slice::<OciManifestOrIndex>(&first_bytes) else {
        return Vec::new();
    };

    let manifest = if let Some(entries) = first.manifests {
        let target_arch = current_oci_arch();
        let Some(chosen) = entries.into_iter().find(|entry| {
            entry.platform.as_ref().is_some_and(|p| {
                p.os.eq_ignore_ascii_case("linux")
                    && p.architecture.eq_ignore_ascii_case(target_arch)
            })
        }) else {
            return Vec::new();
        };
        if parse_sha256_value(&chosen.digest).is_none() {
            return Vec::new();
        }
        let child_url = format!("{base}/manifests/{}", chosen.digest);
        let Some(child_bytes) =
            fetch_bounded_zot_json(client, &child_url, Some(ZOT_MANIFEST_ACCEPT)).await
        else {
            return Vec::new();
        };
        match serde_json::from_slice::<OciManifestOrIndex>(&child_bytes) {
            Ok(parsed_child) => parsed_child,
            Err(_) => return Vec::new(),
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
                    return groups
                        .into_iter()
                        .enumerate()
                        .map(|(group_idx, range)| {
                            erofs_layer_cache_key(&diff_shas[range], group_idx > 0).to_string()
                        })
                        .collect();
                }
            }
        }
    }

    // Fallback: coordinate singleflight on compressed layer digests if config is unavailable.
    manifest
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
        .collect()
}

#[cfg(test)]
#[path = "hosted_guest_oci_layer_singleflight_tests.rs"]
mod tests;
