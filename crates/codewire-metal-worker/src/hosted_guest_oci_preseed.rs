//! Async node-boot pre-seeding of top base OCI images via disposable Phase 1
//! KVM VMs + periodic tag->digest refresh against the internal Zot mirror
//! (Wave 1B #8109).
//!
//! Security invariant: the bare-metal host NEVER fetches or parses untrusted
//! OCI tar/gzip/zstd layers or mounts untrusted host dirs. Periodic refresh
//! sends only an HTTP `HEAD` manifest request to the internal allowlisted Zot
//! mirror and reads strictly the `Docker-Content-Digest` header string
//! (`sha256:<64-lowercase-hex>`). All image pulls and unpacks run exclusively
//! inside disposable Phase 1 KVM VMs.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::SocketAddrV4;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use codewire_local_vmm::oci::RegistryReference;
use reqwest::header::ACCEPT;
use uuid::Uuid;

use crate::error::WorkerError;
use crate::hosted_guest::{WarmPoolShape, WarmPoolTarget};

/// Top 5 base images pre-seeded asynchronously on `cw-metal-worker` boot
/// unless overridden or disabled via [`CW_METAL_OCI_PRESEED_IMAGES_ENV`].
pub const DEFAULT_OCI_PRESEED_IMAGES: [&str; 5] = [
    "ubuntu:24.04",
    "alpine",
    "debian",
    "python:3.12-slim",
    "node:22-slim",
];

/// Base images that automatically enqueue a post-boot golden snapshot (0 idle
/// RAM) and register a warm-pool standby target (when admission guardrails
/// allow) once pre-seeded on node boot.
pub const DEFAULT_OCI_PRESEED_GOLDEN_IMAGES: [&str; 1] = ["ubuntu:24.04"];

/// Default shapes considered for automatic golden snapshot + warm-pool target
/// registration on pre-seeded OCI images when
/// [`CW_METAL_OCI_PRESEED_GOLDEN_SHAPES_ENV`] is unset. Ordered with the
/// standard 2 vCPU / 8192 MiB sandbox shape first so constrained LRU/memory
/// budgets always prioritize the default shape. When a warm pool is configured,
/// this list is intersected with the node's configured warm-pool shapes
/// (falling back to the first warm-pool shape if none intersect).
pub const DEFAULT_OCI_PRESEED_GOLDEN_SHAPES: [WarmPoolShape; 2] = [
    WarmPoolShape {
        vcpus: 2,
        memory_mib: 8192,
        disk_gib: 120,
    },
    WarmPoolShape {
        vcpus: 1,
        memory_mib: 1024,
        disk_gib: 120,
    },
];

/// Comma-separated OCI image references to pre-seed asynchronously on node
/// boot. Defaults to [`DEFAULT_OCI_PRESEED_IMAGES`]; set to `none`, `off`,
/// `0`, or `false` to disable.
pub const CW_METAL_OCI_PRESEED_IMAGES_ENV: &str = "CW_METAL_OCI_PRESEED_IMAGES";

/// Comma-separated OCI image references (or `all` / `none`) that automatically
/// enqueue a golden snapshot and register a warm-pool target after pre-seeding.
/// Defaults to [`DEFAULT_OCI_PRESEED_GOLDEN_IMAGES`].
pub const CW_METAL_OCI_PRESEED_GOLDEN_IMAGES_ENV: &str = "CW_METAL_OCI_PRESEED_GOLDEN_IMAGES";

/// Optional comma-separated `vcpus:memory_mib:disk_gib` shapes for automatic
/// pre-seed golden snapshot capture and warm-pool target registration.
pub const CW_METAL_OCI_PRESEED_GOLDEN_SHAPES_ENV: &str = "CW_METAL_OCI_PRESEED_GOLDEN_SHAPES";

/// When set to `true`/`1`/`on`/`both`, pre-seed golden snapshot capture (and
/// admission-gated warm target registration) also warms the disjoint
/// `nested_kvm = true` key alongside `nested_kvm = false`. Defaults to `false`
/// so nodes without nested-KVM orgs waste zero RAM on nested-KVM standbys.
pub const CW_METAL_OCI_PRESEED_GOLDEN_NESTED_KVM_ENV: &str =
    "CW_METAL_OCI_PRESEED_GOLDEN_NESTED_KVM";

/// Periodic tag->digest refresh interval in seconds against the Zot mirror
/// (default `1800` = 30 min; `0`/`off`/`false`/`none` disables periodic
/// refresh; otherwise clamped `60..=86400`).
pub const CW_METAL_OCI_PRESEED_REFRESH_SECS_ENV: &str = "CW_METAL_OCI_PRESEED_REFRESH_SECS";
pub const DEFAULT_OCI_PRESEED_REFRESH_SECS: u64 = 1_800;
const MIN_OCI_PRESEED_REFRESH_SECS: u64 = 60;
const MAX_OCI_PRESEED_REFRESH_SECS: u64 = 86_400;

/// Maximum number of concurrent Phase-1 OCI pre-seed pulls run in parallel
/// during `run_oci_preseed_pass` (default `3`, clamped `1..=8`).
pub const CW_METAL_OCI_PRESEED_CONCURRENCY_ENV: &str = "CW_METAL_OCI_PRESEED_CONCURRENCY";
pub const DEFAULT_OCI_PRESEED_CONCURRENCY: usize = 3;
pub const MAX_OCI_PRESEED_CONCURRENCY: usize = 8;

/// Optional explicit egress token override for node-boot Phase 1 pre-seeding.
pub const CW_METAL_OCI_PRESEED_EGRESS_TOKEN_ENV: &str = "CW_METAL_OCI_PRESEED_EGRESS_TOKEN";
/// Projected egress token file path for node-boot Phase 1 pre-seeding
/// (defaults to `/var/run/secrets/codewire/egress/token`).
pub const CW_METAL_OCI_PRESEED_EGRESS_TOKEN_PATH_ENV: &str =
    "CW_METAL_OCI_PRESEED_EGRESS_TOKEN_PATH";
/// Pod UID associated with the node-boot pre-seed egress token (falls back to
/// `CODEWIRE_POD_UID` / `POD_UID`).
pub const CW_METAL_OCI_PRESEED_POD_UID_ENV: &str = "CW_METAL_OCI_PRESEED_POD_UID";

const DEFAULT_EGRESS_TOKEN_PATH: &str = "/var/run/secrets/codewire/egress/token";
const MAX_EGRESS_TOKEN_BYTES: u64 = 16 * 1024;
const ZOT_HEAD_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const ZOT_MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";
pub(crate) const MIRRORED_PUBLIC_REGISTRIES: [&str; 4] =
    ["docker.io", "ghcr.io", "quay.io", "gcr.io"];

#[derive(Debug, Clone)]
pub(crate) struct OciPreseedConfig {
    pub(crate) images: Vec<String>,
    pub(crate) golden_images: HashSet<String>,
    pub(crate) golden_shapes_override: Option<Vec<WarmPoolShape>>,
    pub(crate) golden_nested_kvm: bool,
    pub(crate) refresh_interval: Option<Duration>,
    pub(crate) concurrency: usize,
    pub(crate) egress_token_path: PathBuf,
    pub(crate) egress_token_override: Option<String>,
    pub(crate) pod_uid: Option<Uuid>,
}

impl OciPreseedConfig {
    pub(crate) fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let images = parse_preseed_images(get(CW_METAL_OCI_PRESEED_IMAGES_ENV).as_deref());
        let golden_images = parse_preseed_golden_images(
            get(CW_METAL_OCI_PRESEED_GOLDEN_IMAGES_ENV).as_deref(),
            &images,
        );
        let golden_shapes_override =
            parse_preseed_golden_shapes(get(CW_METAL_OCI_PRESEED_GOLDEN_SHAPES_ENV).as_deref());
        let golden_nested_kvm = parse_preseed_golden_nested_kvm(
            get(CW_METAL_OCI_PRESEED_GOLDEN_NESTED_KVM_ENV).as_deref(),
        );
        let refresh_interval =
            parse_preseed_refresh_interval(get(CW_METAL_OCI_PRESEED_REFRESH_SECS_ENV).as_deref());
        let concurrency =
            parse_preseed_concurrency(get(CW_METAL_OCI_PRESEED_CONCURRENCY_ENV).as_deref());
        let egress_token_path = get(CW_METAL_OCI_PRESEED_EGRESS_TOKEN_PATH_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_EGRESS_TOKEN_PATH));
        let egress_token_override = get(CW_METAL_OCI_PRESEED_EGRESS_TOKEN_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let pod_uid = [
            CW_METAL_OCI_PRESEED_POD_UID_ENV,
            "CODEWIRE_POD_UID",
            "POD_UID",
        ]
        .into_iter()
        .find_map(|key| {
            get(key)
                .and_then(|v| v.trim().parse::<Uuid>().ok())
                .filter(|uid| !uid.is_nil())
        });
        Self {
            images,
            golden_images,
            golden_shapes_override,
            golden_nested_kvm,
            refresh_interval,
            concurrency,
            egress_token_path,
            egress_token_override,
            pod_uid,
        }
    }

    pub(crate) fn should_golden_preseed(&self, normalized_ref: &str) -> bool {
        self.golden_images.contains(normalized_ref)
    }

    pub(crate) fn nested_kvm_variants(&self) -> &'static [bool] {
        if self.golden_nested_kvm {
            &[false, true]
        } else {
            &[false]
        }
    }

    pub(crate) fn resolve_golden_shapes(
        &self,
        warm_pool_targets: &[WarmPoolTarget],
    ) -> Vec<WarmPoolShape> {
        if let Some(override_shapes) = &self.golden_shapes_override {
            return override_shapes.clone();
        }
        if warm_pool_targets.is_empty() {
            return vec![DEFAULT_OCI_PRESEED_GOLDEN_SHAPES[0]];
        }
        let configured: HashSet<WarmPoolShape> =
            warm_pool_targets.iter().map(|t| t.shape).collect();
        let matched: Vec<WarmPoolShape> = DEFAULT_OCI_PRESEED_GOLDEN_SHAPES
            .into_iter()
            .filter(|shape| configured.contains(shape))
            .collect();
        if !matched.is_empty() {
            matched
        } else {
            vec![warm_pool_targets[0].shape]
        }
    }

    /// Total number of `(image, shape, nested_kvm)` golden/warm targets this
    /// pre-seed config expects to register for the given warm-pool targets.
    pub(crate) fn expected_golden_warm_target_count(
        &self,
        warm_pool_targets: &[WarmPoolTarget],
    ) -> usize {
        if self.images.is_empty() || self.golden_images.is_empty() {
            return 0;
        }
        let active_golden_images = self
            .images
            .iter()
            .filter(|img| self.should_golden_preseed(img))
            .count();
        active_golden_images
            .saturating_mul(self.resolve_golden_shapes(warm_pool_targets).len())
            .saturating_mul(self.nested_kvm_variants().len())
    }

    pub(crate) fn resolve_credentials(&self) -> Option<(Uuid, String)> {
        let pod_uid = self.pod_uid?;
        if let Some(token) = &self.egress_token_override
            && !token.is_empty()
        {
            return Some((pod_uid, token.clone()));
        }
        let meta = fs::metadata(&self.egress_token_path).ok()?;
        if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_EGRESS_TOKEN_BYTES {
            return None;
        }
        let token = fs::read_to_string(&self.egress_token_path)
            .ok()?
            .trim()
            .to_owned();
        if token.is_empty() {
            return None;
        }
        Some((pod_uid, token))
    }
}

/// Tracks the last-observed Zot manifest digest (`sha256:...`) per normalized
/// tagged image reference so periodic refresh triggers a Phase 1 re-pull only
/// when an upstream tag moves to a new digest.
pub(crate) struct OciPreseedState {
    pub(crate) config: OciPreseedConfig,
    tag_digests: Mutex<HashMap<String, String>>,
}

impl OciPreseedState {
    pub(crate) fn new(config: OciPreseedConfig) -> Self {
        Self {
            config,
            tag_digests: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn last_digest(&self, normalized_ref: &str) -> Option<String> {
        self.tag_digests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(normalized_ref)
            .cloned()
    }

    pub(crate) fn record_digest(&self, normalized_ref: &str, digest: String) {
        self.tag_digests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(normalized_ref.to_owned(), digest);
    }
}

pub(crate) fn normalize_oci_reference(raw: &str) -> Option<String> {
    let parsed = RegistryReference::parse_normalized(raw.trim()).ok()?;
    if parsed.digest().is_some() {
        Some(format!(
            "{}/{}@{}",
            parsed.registry(),
            parsed.repository(),
            parsed.manifest_reference()
        ))
    } else {
        Some(format!(
            "{}/{}:{}",
            parsed.registry(),
            parsed.repository(),
            parsed.manifest_reference()
        ))
    }
}

pub(crate) fn parse_preseed_images(raw: Option<&str>) -> Vec<String> {
    let raw_entries: Vec<&str> = match raw.map(str::trim) {
        None | Some("") => DEFAULT_OCI_PRESEED_IMAGES.to_vec(),
        Some(v)
            if matches!(
                v.to_ascii_lowercase().as_str(),
                "none" | "off" | "0" | "false"
            ) =>
        {
            return Vec::new();
        }
        Some(v) => v
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect(),
    };
    let mut seen = HashSet::new();
    let mut normalized = Vec::with_capacity(raw_entries.len());
    for entry in raw_entries {
        match normalize_oci_reference(entry) {
            Some(canon) => {
                if seen.insert(canon.clone()) {
                    normalized.push(canon);
                }
            }
            None => {
                tracing::warn!(
                    image = entry,
                    "ignoring invalid OCI image reference in {CW_METAL_OCI_PRESEED_IMAGES_ENV}"
                );
            }
        }
    }
    normalized
}

pub(crate) fn parse_preseed_golden_images(
    raw: Option<&str>,
    preseed_images: &[String],
) -> HashSet<String> {
    let raw_entries: Vec<&str> = match raw.map(str::trim) {
        None | Some("") => DEFAULT_OCI_PRESEED_GOLDEN_IMAGES.to_vec(),
        Some(v)
            if matches!(
                v.to_ascii_lowercase().as_str(),
                "none" | "off" | "0" | "false"
            ) =>
        {
            return HashSet::new();
        }
        Some(v) if v.eq_ignore_ascii_case("all") => {
            return preseed_images.iter().cloned().collect();
        }
        Some(v) => v
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect(),
    };
    let mut out = HashSet::with_capacity(raw_entries.len());
    for entry in raw_entries {
        match normalize_oci_reference(entry) {
            Some(canon) => {
                out.insert(canon);
            }
            None => {
                tracing::warn!(
                    image = entry,
                    "ignoring invalid OCI image reference in {CW_METAL_OCI_PRESEED_GOLDEN_IMAGES_ENV}"
                );
            }
        }
    }
    out
}

pub(crate) fn parse_preseed_golden_shapes(raw: Option<&str>) -> Option<Vec<WarmPoolShape>> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let mut shapes = Vec::new();
    let mut seen = HashSet::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let parts: Vec<&str> = entry.split(':').collect();
        if parts.len() != 3 {
            tracing::warn!(
                entry,
                "ignoring invalid shape in {CW_METAL_OCI_PRESEED_GOLDEN_SHAPES_ENV} (expected vcpus:memory_mib:disk_gib)"
            );
            continue;
        }
        let (Ok(vcpus), Ok(memory_mib), Ok(disk_gib)) = (
            parts[0].parse::<u32>(),
            parts[1].parse::<u32>(),
            parts[2].parse::<u32>(),
        ) else {
            tracing::warn!(
                entry,
                "ignoring non-numeric shape in {CW_METAL_OCI_PRESEED_GOLDEN_SHAPES_ENV}"
            );
            continue;
        };
        if !(1..=64).contains(&vcpus) || memory_mib < 512 || disk_gib < 2 {
            tracing::warn!(
                entry,
                "ignoring out-of-range shape in {CW_METAL_OCI_PRESEED_GOLDEN_SHAPES_ENV}"
            );
            continue;
        }
        let shape = WarmPoolShape {
            vcpus,
            memory_mib,
            disk_gib,
        };
        if seen.insert(shape) {
            shapes.push(shape);
        }
    }
    (!shapes.is_empty()).then_some(shapes)
}

pub(crate) fn parse_preseed_golden_nested_kvm(raw: Option<&str>) -> bool {
    matches!(
        raw.map(str::trim).map(str::to_ascii_lowercase).as_deref(),
        Some("1" | "true" | "on" | "yes" | "both")
    )
}

pub(crate) fn parse_preseed_concurrency(raw: Option<&str>) -> usize {
    raw.and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_OCI_PRESEED_CONCURRENCY)
        .clamp(1, MAX_OCI_PRESEED_CONCURRENCY)
}

/// Run an async operation over `items` with at most `max_concurrency` tasks
/// executing simultaneously, returning once every item completes.
pub(crate) async fn run_bounded_parallel<T, Fut, F>(
    items: impl IntoIterator<Item = T>,
    max_concurrency: usize,
    f: F,
) where
    F: FnMut(T) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    use futures::stream::{self, StreamExt as _};

    stream::iter(items)
        .map(f)
        .buffer_unordered(max_concurrency.max(1))
        .for_each(|()| async {})
        .await;
}

pub(crate) fn parse_preseed_refresh_interval(raw: Option<&str>) -> Option<Duration> {
    match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => Some(Duration::from_secs(DEFAULT_OCI_PRESEED_REFRESH_SECS)),
        Some(v)
            if matches!(
                v.to_ascii_lowercase().as_str(),
                "0" | "off" | "false" | "none"
            ) =>
        {
            None
        }
        Some(v) => v
            .parse::<u64>()
            .ok()
            .map(|secs| {
                Duration::from_secs(
                    secs.clamp(MIN_OCI_PRESEED_REFRESH_SECS, MAX_OCI_PRESEED_REFRESH_SECS),
                )
            })
            .or(Some(Duration::from_secs(DEFAULT_OCI_PRESEED_REFRESH_SECS))),
    }
}

fn is_valid_sha256_digest(raw: &str) -> bool {
    let Some(hex) = raw.strip_prefix("sha256:") else {
        return false;
    };
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Probe the internal Zot mirror with a body-less `HEAD` manifest request to
/// resolve a tagged public image reference to its current
/// `Docker-Content-Digest` (`sha256:<64-lowercase-hex>`).
///
/// Returns `None` for digest-pinned refs, non-mirrored registries, non-200
/// responses, transport failures, or malformed digest headers. Never reads a
/// response body or parses any OCI archive bytes on the host.
pub(crate) async fn head_zot_manifest_digest(
    client: &reqwest::Client,
    mirror_addr: SocketAddrV4,
    normalized_ref: &str,
) -> Option<String> {
    let parsed = RegistryReference::parse_normalized(normalized_ref).ok()?;
    if parsed.digest().is_some() {
        return None;
    }
    if !MIRRORED_PUBLIC_REGISTRIES.contains(&parsed.registry()) {
        return None;
    }
    let url = format!(
        "http://{mirror_addr}/v2/{}/{}/manifests/{}",
        parsed.registry(),
        parsed.repository(),
        parsed.manifest_reference(),
    );
    let resp = client
        .head(&url)
        .header(ACCEPT, ZOT_MANIFEST_ACCEPT)
        .timeout(ZOT_HEAD_TIMEOUT)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let digest = resp
        .headers()
        .get("docker-content-digest")?
        .to_str()
        .ok()?
        .trim();
    is_valid_sha256_digest(digest).then(|| digest.to_owned())
}

/// Atomically publish or swap a newly sealed OCI image cache directory into
/// `final_dir`. If `final_dir` already exists, it is rotated to a temporary
/// eviction directory under `staging_root`, replaced by `target_dir`, and then
/// removed; if the promotion rename fails, the previous `final_dir` is
/// restored so concurrent readers never observe a missing cache entry.
/// Remove a sealed OCI cache directory (`0500`) including an optional sealed
/// `erofs-layers` (`0500`) subdirectory.
pub(crate) fn remove_sealed_oci_cache_dir(dir: &Path) {
    // Best-effort chmod to 0700 so unprivileged test runs can unlink entries
    // inside sealed 0500 cache directories before `remove_dir_all`.
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let erofs_sub = dir.join(codewire_local_vmm::erofs_cache::STAGED_EROFS_LAYERS_DIR);
    let _ = fs::set_permissions(&erofs_sub, fs::Permissions::from_mode(0o700));
    let _ = fs::remove_dir_all(dir);
}

pub(crate) fn swap_oci_cache_dir(
    staging_root: &Path,
    target_dir: &Path,
    final_dir: &Path,
    key: &str,
    seq: u64,
) -> Result<(), WorkerError> {
    if !final_dir.exists() {
        return fs::rename(target_dir, final_dir).map_err(|err| {
            WorkerError::Vmm(format!(
                "publish cached OCI image {}: {err}",
                final_dir.display()
            ))
        });
    }
    let evicted_dir = staging_root.join(format!(".evict-{}-{seq}", &key[..12.min(key.len())]));
    remove_sealed_oci_cache_dir(&evicted_dir);
    fs::rename(final_dir, &evicted_dir).map_err(|err| {
        WorkerError::Vmm(format!(
            "rotate previous cached OCI image {}: {err}",
            final_dir.display()
        ))
    })?;
    if let Err(err) = fs::rename(target_dir, final_dir) {
        let _ = fs::rename(&evicted_dir, final_dir);
        return Err(WorkerError::Vmm(format!(
            "swap refreshed cached OCI image {}: {err}",
            final_dir.display()
        )));
    }
    remove_sealed_oci_cache_dir(&evicted_dir);
    Ok(())
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn default_preseed_images_normalize_top_five_and_honor_env_override_and_disable() {
        let defaults = parse_preseed_images(None);
        assert_eq!(
            defaults,
            vec![
                "docker.io/library/ubuntu:24.04",
                "docker.io/library/alpine:latest",
                "docker.io/library/debian:latest",
                "docker.io/library/python:3.12-slim",
                "docker.io/library/node:22-slim",
            ]
        );
        assert_eq!(parse_preseed_images(Some("")), defaults);
        assert!(parse_preseed_images(Some("none")).is_empty());
        assert!(parse_preseed_images(Some("OFF")).is_empty());
        assert!(parse_preseed_images(Some("0")).is_empty());
        assert!(parse_preseed_images(Some("false")).is_empty());

        let custom = parse_preseed_images(Some(
            "alpine:3.21, docker.io/library/alpine:3.21, ghcr.io/org/app:v1",
        ));
        assert_eq!(
            custom,
            vec!["docker.io/library/alpine:3.21", "ghcr.io/org/app:v1"]
        );
    }

    #[test]
    fn preseed_refresh_interval_parses_clamps_and_disables() {
        assert_eq!(
            parse_preseed_refresh_interval(None),
            Some(Duration::from_secs(DEFAULT_OCI_PRESEED_REFRESH_SECS))
        );
        assert_eq!(parse_preseed_refresh_interval(Some("0")), None);
        assert_eq!(parse_preseed_refresh_interval(Some("off")), None);
        assert_eq!(
            parse_preseed_refresh_interval(Some("10")),
            Some(Duration::from_secs(MIN_OCI_PRESEED_REFRESH_SECS))
        );
        assert_eq!(
            parse_preseed_refresh_interval(Some("999999")),
            Some(Duration::from_secs(MAX_OCI_PRESEED_REFRESH_SECS))
        );
        assert_eq!(
            parse_preseed_refresh_interval(Some("600")),
            Some(Duration::from_secs(600))
        );
    }

    #[tokio::test]
    async fn head_zot_manifest_digest_reads_valid_header_and_rejects_invalid_or_unmirrored() {
        let valid_digest = format!("sha256:{}", "a".repeat(64));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = match listener.local_addr().unwrap() {
            std::net::SocketAddr::V4(v4) => v4,
            other => panic!("expected IPv4 addr, got {other}"),
        };
        let valid_clone = valid_digest.clone();
        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0_u8; 1024];
                let n = stream.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("HEAD /v2/docker.io/library/ubuntu/manifests/24.04 ")
                {
                    format!(
                        "HTTP/1.1 200 OK\r\nDocker-Content-Digest: {valid_clone}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                    )
                } else if req.starts_with("HEAD /v2/docker.io/library/alpine/manifests/latest ") {
                    "HTTP/1.1 200 OK\r\nDocker-Content-Digest: sha256:not-hex\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                        .to_owned()
                } else {
                    "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                        .to_owned()
                };
                stream.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = reqwest::Client::new();
        assert_eq!(
            head_zot_manifest_digest(&client, addr, "docker.io/library/ubuntu:24.04").await,
            Some(valid_digest)
        );
        assert_eq!(
            head_zot_manifest_digest(&client, addr, "docker.io/library/alpine:latest").await,
            None
        );
        assert_eq!(
            head_zot_manifest_digest(&client, addr, "docker.io/library/debian:latest").await,
            None
        );
        // Digest-pinned and non-allowlisted registries must never hit the mirror.
        assert_eq!(
            head_zot_manifest_digest(
                &client,
                addr,
                &format!("docker.io/library/ubuntu@sha256:{}", "b".repeat(64))
            )
            .await,
            None
        );
        assert_eq!(
            head_zot_manifest_digest(&client, addr, "registry.example.com/team/app:1.0").await,
            None
        );
        server.await.unwrap();
    }

    #[test]
    fn swap_oci_cache_dir_publishes_and_atomically_replaces_existing_entry() {
        let root = tempfile::tempdir().unwrap();
        let staging = root.path().join("staging");
        let cache = root.path().join("cache");
        fs::create_dir_all(&staging).unwrap();
        fs::create_dir_all(&cache).unwrap();

        let final_dir = cache.join("deadbeef0123");
        let target_v1 = staging.join("v1");
        fs::create_dir(&target_v1).unwrap();
        fs::write(target_v1.join("record.json"), b"v1").unwrap();

        swap_oci_cache_dir(&staging, &target_v1, &final_dir, "deadbeef0123", 1).unwrap();
        assert_eq!(fs::read(final_dir.join("record.json")).unwrap(), b"v1");

        let target_v2 = staging.join("v2");
        fs::create_dir(&target_v2).unwrap();
        fs::write(target_v2.join("record.json"), b"v2").unwrap();

        swap_oci_cache_dir(&staging, &target_v2, &final_dir, "deadbeef0123", 2).unwrap();
        assert_eq!(fs::read(final_dir.join("record.json")).unwrap(), b"v2");
        assert!(!target_v2.exists());
    }

    #[test]
    fn golden_preseed_config_parses_images_shapes_and_nested_kvm_variants() {
        let shape_2c = WarmPoolShape {
            vcpus: 2,
            memory_mib: 8192,
            disk_gib: 120,
        };
        let shape_1c = WarmPoolShape {
            vcpus: 1,
            memory_mib: 1024,
            disk_gib: 120,
        };
        let default_cfg = OciPreseedConfig::from_lookup(|_| None);
        assert!(default_cfg.should_golden_preseed("docker.io/library/ubuntu:24.04"));
        assert!(!default_cfg.should_golden_preseed("docker.io/library/alpine:latest"));
        assert_eq!(default_cfg.nested_kvm_variants(), &[false]);
        assert_eq!(default_cfg.resolve_golden_shapes(&[]), vec![shape_2c]);
        // Even when 1c/1024MiB appears first in CW_METAL_WARM_POOL_SHAPES,
        // 2c/8192MiB is prioritized first.
        let dev_targets = vec![
            WarmPoolTarget {
                count: 5,
                shape: shape_1c,
            },
            WarmPoolTarget {
                count: 5,
                shape: shape_2c,
            },
        ];
        assert_eq!(
            default_cfg.resolve_golden_shapes(&dev_targets),
            vec![shape_2c, shape_1c]
        );
        assert_eq!(
            default_cfg.expected_golden_warm_target_count(&dev_targets),
            2
        );

        let all_cfg = OciPreseedConfig::from_lookup(|k| match k {
            CW_METAL_OCI_PRESEED_GOLDEN_IMAGES_ENV => Some("all".to_owned()),
            CW_METAL_OCI_PRESEED_GOLDEN_SHAPES_ENV => Some("2:8192:120, 4:4096:120".to_owned()),
            CW_METAL_OCI_PRESEED_GOLDEN_NESTED_KVM_ENV => Some("both".to_owned()),
            _ => None,
        });
        assert!(all_cfg.should_golden_preseed("docker.io/library/ubuntu:24.04"));
        assert!(all_cfg.should_golden_preseed("docker.io/library/alpine:latest"));
        assert_eq!(all_cfg.nested_kvm_variants(), &[false, true]);
        assert_eq!(
            all_cfg.resolve_golden_shapes(&[]),
            vec![
                shape_2c,
                WarmPoolShape {
                    vcpus: 4,
                    memory_mib: 4096,
                    disk_gib: 120,
                },
            ]
        );
        // 5 preseed images x 2 shapes x 2 nested_kvm variants = 20.
        assert_eq!(all_cfg.expected_golden_warm_target_count(&dev_targets), 20);

        let disabled_cfg = OciPreseedConfig::from_lookup(|k| match k {
            CW_METAL_OCI_PRESEED_GOLDEN_IMAGES_ENV => Some("off".to_owned()),
            _ => None,
        });
        assert!(!disabled_cfg.should_golden_preseed("docker.io/library/ubuntu:24.04"));
        assert_eq!(
            disabled_cfg.expected_golden_warm_target_count(&dev_targets),
            0
        );
    }

    #[test]
    fn preseed_concurrency_parses_defaults_and_clamps_bounds() {
        assert_eq!(
            parse_preseed_concurrency(None),
            DEFAULT_OCI_PRESEED_CONCURRENCY
        );
        assert_eq!(
            parse_preseed_concurrency(Some("")),
            DEFAULT_OCI_PRESEED_CONCURRENCY
        );
        assert_eq!(
            parse_preseed_concurrency(Some("invalid")),
            DEFAULT_OCI_PRESEED_CONCURRENCY
        );
        assert_eq!(parse_preseed_concurrency(Some("0")), 1);
        assert_eq!(parse_preseed_concurrency(Some("1")), 1);
        assert_eq!(parse_preseed_concurrency(Some("4")), 4);
        assert_eq!(
            parse_preseed_concurrency(Some("99")),
            MAX_OCI_PRESEED_CONCURRENCY
        );
    }

    #[tokio::test]
    async fn run_bounded_parallel_executes_concurrently_without_exceeding_limit() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let limit = 3usize;
        let items: Vec<usize> = (0..7).collect();

        run_bounded_parallel(items, limit, |_| {
            let active = Arc::clone(&active);
            let peak = Arc::clone(&peak);
            let completed = Arc::clone(&completed);
            async move {
                let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(current, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(25)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                completed.fetch_add(1, Ordering::SeqCst);
            }
        })
        .await;

        assert_eq!(completed.load(Ordering::SeqCst), 7);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(
            peak.load(Ordering::SeqCst),
            limit,
            "bounded parallel preseed must utilize up to `limit` slots and never exceed it"
        );
    }
}
