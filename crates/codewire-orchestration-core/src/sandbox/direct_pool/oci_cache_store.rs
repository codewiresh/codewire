//! PostgreSQL backing store and naming/normalization helpers for
//! `oci_image_cache_entries` (#7140).
//!
//! Cluster-scoped cache of public OCI images unpacked by isolated
//! `CODEWIRE_OCI_PULL_ONLY=true` builder Pods into immutable CSI
//! `VolumeSnapshot`s (`cw-ocicache-<16hex>`). Consuming sandboxes create their
//! own fresh writable PVC cloned copy-on-write from the snapshot.

use std::net::IpAddr;

use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use time::OffsetDateTime;

/// VolumeSnapshot and builder prefix pinned by `direct-warm-pool-authz.yaml`.
pub const OCI_CACHE_PREFIX: &str = "cw-ocicache-";

/// Maximum byte length matching Kyverno and `RegistryReference::parse_normalized`.
const MAX_OCI_IMAGE_BYTES: usize = 512;

/// Closed lifecycle state of one row in `public.oci_image_cache_entries`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OciCacheState {
    Pending,
    Building,
    Snapshotting,
    Ready,
    Evicting,
}

/// Closed lifecycle state of an in-flight blue-green refresh on a `'ready'` row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OciCacheRefreshState {
    Building,
    Snapshotting,
}

impl OciCacheRefreshState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Building => "building",
            Self::Snapshotting => "snapshotting",
        }
    }

    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw {
            "building" => Ok(Self::Building),
            "snapshotting" => Ok(Self::Snapshotting),
            other => anyhow::bail!("unknown oci_image_cache_entries.refresh_state {other:?}"),
        }
    }
}

impl OciCacheState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Building => "building",
            Self::Snapshotting => "snapshotting",
            Self::Ready => "ready",
            Self::Evicting => "evicting",
        }
    }

    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw {
            "pending" => Ok(Self::Pending),
            "building" => Ok(Self::Building),
            "snapshotting" => Ok(Self::Snapshotting),
            "ready" => Ok(Self::Ready),
            "evicting" => Ok(Self::Evicting),
            other => anyhow::bail!("unknown oci_image_cache_entries.state {other:?}"),
        }
    }
}

/// Typed row decoded from `public.oci_image_cache_entries`.
#[derive(Clone, Debug, sqlx::FromRow)]
pub struct OciCacheEntryRow {
    pub cache_key: String,
    pub namespace: String,
    pub canonical_image: String,
    pub storage_class: String,
    pub size_gib: i32,
    pub snapshot_name: String,
    pub storage_node: Option<String>,
    pub builder_pod_name: Option<String>,
    pub builder_pvc_name: Option<String>,
    pub state: String,
    pub last_used_at: OffsetDateTime,
    pub built_at: Option<OffsetDateTime>,
    pub failure_count: i32,
    pub created_at: OffsetDateTime,
    pub updated_at: OffsetDateTime,
    pub refresh_state: Option<String>,
    pub refresh_snapshot_name: Option<String>,
    pub refresh_storage_node: Option<String>,
    pub refresh_pod_name: Option<String>,
    pub refresh_pvc_name: Option<String>,
    pub refresh_started_at: Option<OffsetDateTime>,
    pub retiring_snapshot_name: Option<String>,
}

/// Ready cached OCI image `VolumeSnapshot` and its recorded LINSTOR storage
/// node (when known).
#[derive(Clone, Debug, PartialEq, Eq, sqlx::FromRow)]
pub struct ReadyOciCacheHit {
    pub snapshot_name: String,
    pub storage_node: Option<String>,
}

impl OciCacheEntryRow {
    pub fn entry_state(&self) -> anyhow::Result<OciCacheState> {
        OciCacheState::parse(&self.state)
    }

    pub fn refresh_entry_state(&self) -> anyhow::Result<Option<OciCacheRefreshState>> {
        self.refresh_state
            .as_deref()
            .map(OciCacheRefreshState::parse)
            .transpose()
    }

    pub fn is_digest_pinned(&self) -> bool {
        self.canonical_image.contains("@sha256:")
    }
}

/// Normalize a public OCI image reference into canonical `registry/repo:tag` or
/// `registry/repo@sha256:<64hex>` matching `codewire-local-vmm`'s
/// `RegistryReference::parse_normalized`.
///
/// Returns `None` for invalid references, ports, IP literals, single-label
/// registries, or private/internal host suffixes so private registries are
/// never admitted to the cluster-shared public image cache.
pub fn normalize_public_oci_image(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.is_empty()
        || value.len() > MAX_OCI_IMAGE_BYTES
        || !value.is_ascii()
        || !value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
        })
    {
        return None;
    }

    let (name_and_tag, digest) = match value.split_once('@') {
        Some((name, digest)) if !name.contains('@') && !digest.contains('@') => {
            let hex = digest.strip_prefix("sha256:")?;
            if hex.len() != 64 || !hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                return None;
            }
            (name, Some(digest))
        }
        Some(_) => return None,
        None => (value, None),
    };

    let (registry, repo_and_tag) = match name_and_tag.split_once('/') {
        Some((first, rest))
            if first.contains('.')
                || first.contains(':')
                || first.eq_ignore_ascii_case("localhost") =>
        {
            let lower = first.to_ascii_lowercase();
            let canonical_registry = match lower.as_str() {
                "index.docker.io" | "registry-1.docker.io" => "docker.io".to_owned(),
                _ => lower,
            };
            (canonical_registry, rest)
        }
        _ => ("docker.io".to_owned(), name_and_tag),
    };

    if !is_public_registry_host(&registry) {
        return None;
    }

    let (raw_repo, tag) = match repo_and_tag.rfind(':') {
        Some(colon) if colon > repo_and_tag.rfind('/').unwrap_or(0) => {
            (&repo_and_tag[..colon], Some(&repo_and_tag[colon + 1..]))
        }
        _ => (repo_and_tag, None),
    };
    if raw_repo.is_empty()
        || raw_repo.starts_with('/')
        || raw_repo.ends_with('/')
        || raw_repo.contains("//")
        || !raw_repo
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-' | b'/'))
    {
        return None;
    }
    if let Some(tag) = tag
        && (tag.is_empty()
            || tag.len() > 128
            || tag.starts_with('.')
            || tag.starts_with('-')
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
    {
        return None;
    }

    let repository = if registry == "docker.io" && !raw_repo.contains('/') {
        format!("library/{raw_repo}")
    } else {
        raw_repo.to_owned()
    };

    let canonical = match (digest, tag) {
        (Some(digest), _) => format!("{registry}/{repository}@{digest}"),
        (None, Some(tag)) => format!("{registry}/{repository}:{tag}"),
        (None, None) => format!("{registry}/{repository}:latest"),
    };
    if canonical.len() > MAX_OCI_IMAGE_BYTES {
        return None;
    }
    Some(canonical)
}

fn is_public_registry_host(host: &str) -> bool {
    if host.is_empty() || host.contains(':') || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    if host == "localhost"
        || !host.contains('.')
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    let blocked_suffixes = [
        ".local",
        ".localhost",
        ".internal",
        ".svc",
        ".cluster.local",
        ".home.arpa",
        ".lan",
        ".test",
        ".invalid",
        ".example",
    ];
    if blocked_suffixes.iter().any(|suffix| host.ends_with(suffix)) {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
    })
}

/// Deterministic 16-hex key for one `(namespace, storage_class, size_gib, canonical_image)` entry.
pub fn oci_cache_key(
    namespace: &str,
    storage_class: &str,
    size_gib: i32,
    canonical_image: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(namespace.as_bytes());
    hasher.update([0]);
    hasher.update(storage_class.as_bytes());
    hasher.update([0]);
    hasher.update(size_gib.to_string().as_bytes());
    hasher.update([0]);
    hasher.update(canonical_image.as_bytes());
    let digest = format!("{:x}", hasher.finalize());
    digest[..16].to_owned()
}

pub fn oci_cache_snapshot_name(cache_key: &str) -> String {
    format!("{OCI_CACHE_PREFIX}{cache_key}")
}

/// Generate a fresh `cw-ocicache-<16hex>` replacement snapshot name distinct
/// from `current_snapshot_name` for blue-green cache refreshes.
pub fn generate_oci_cache_refresh_snapshot_name(current_snapshot_name: &str) -> String {
    loop {
        let suffix = &uuid::Uuid::new_v4().simple().to_string()[..16];
        let candidate = format!("{OCI_CACHE_PREFIX}{suffix}");
        if candidate != current_snapshot_name {
            return candidate;
        }
    }
}

pub fn is_oci_cache_key(key: &str) -> bool {
    key.len() == 16 && key.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_oci_cache_snapshot_name(name: &str) -> bool {
    name.strip_prefix(OCI_CACHE_PREFIX)
        .is_some_and(is_oci_cache_key)
}

pub fn generate_oci_cache_build_pod_name(cache_key: &str) -> anyhow::Result<String> {
    anyhow::ensure!(
        is_oci_cache_key(cache_key),
        "invalid oci cache key {cache_key:?}"
    );
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    Ok(format!("{OCI_CACHE_PREFIX}{cache_key}-build-{suffix}"))
}

pub fn oci_cache_build_pvc_name(pod_name: &str) -> String {
    format!("{pod_name}-workspace")
}

pub fn is_oci_cache_build_pod_name(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(OCI_CACHE_PREFIX) else {
        return false;
    };
    let Some((key, suffix)) = rest.split_once("-build-") else {
        return false;
    };
    is_oci_cache_key(key)
        && suffix.len() == 8
        && suffix
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_oci_cache_build_pvc_name(name: &str) -> bool {
    name.strip_suffix("-workspace")
        .is_some_and(is_oci_cache_build_pod_name)
}

/// Look up a `'ready'` cached `VolumeSnapshot` for `(namespace, storage_class,
/// canonical_image)` whose snapshot size fits within `max_size_gib`, refreshing
/// `last_used_at` for LRU retention.
pub async fn lookup_ready_oci_cache(
    pool: &PgPool,
    namespace: &str,
    storage_class: &str,
    max_size_gib: i32,
    canonical_image: &str,
) -> anyhow::Result<Option<ReadyOciCacheHit>> {
    let hit: Option<ReadyOciCacheHit> = sqlx::query_as(
        r#"UPDATE oci_image_cache_entries
              SET last_used_at = now(), updated_at = now()
            WHERE cache_key = (
                SELECT cache_key
                  FROM oci_image_cache_entries
                 WHERE namespace = $1
                   AND storage_class = $2
                   AND canonical_image = $3
                   AND size_gib <= $4
                   AND state = 'ready'
                 ORDER BY size_gib ASC, built_at DESC NULLS LAST
                 LIMIT 1
            )
           RETURNING snapshot_name, storage_node"#,
    )
    .bind(namespace)
    .bind(storage_class)
    .bind(canonical_image)
    .bind(max_size_gib)
    .fetch_optional(pool)
    .await?;
    Ok(hit)
}

/// Record demand for a public OCI image so the background reconciler builds and
/// snapshots it for subsequent cold starts. Idempotent on conflict.
pub async fn record_oci_cache_demand(
    pool: &PgPool,
    namespace: &str,
    storage_class: &str,
    size_gib: i32,
    canonical_image: &str,
) -> anyhow::Result<()> {
    let cache_key = oci_cache_key(namespace, storage_class, size_gib, canonical_image);
    let snapshot_name = oci_cache_snapshot_name(&cache_key);
    sqlx::query(
        r#"INSERT INTO oci_image_cache_entries
               (cache_key, namespace, canonical_image, storage_class, size_gib, snapshot_name, state)
           VALUES ($1, $2, $3, $4, $5, $6, 'pending')
           ON CONFLICT (cache_key) DO UPDATE
               SET last_used_at = now(),
                   updated_at = now()"#,
    )
    .bind(&cache_key)
    .bind(namespace)
    .bind(canonical_image)
    .bind(storage_class)
    .bind(size_gib)
    .bind(&snapshot_name)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn list_oci_cache_entries(
    pool: &PgPool,
    namespace: &str,
) -> anyhow::Result<Vec<OciCacheEntryRow>> {
    let rows = sqlx::query_as(
        r#"SELECT cache_key, namespace, canonical_image, storage_class, size_gib,
                  snapshot_name, storage_node, builder_pod_name, builder_pvc_name, state,
                  last_used_at, built_at, failure_count, created_at, updated_at,
                  refresh_state, refresh_snapshot_name, refresh_storage_node,
                  refresh_pod_name, refresh_pvc_name, refresh_started_at,
                  retiring_snapshot_name
             FROM oci_image_cache_entries
            WHERE namespace = $1
            ORDER BY last_used_at DESC, created_at ASC"#,
    )
    .bind(namespace)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn mark_oci_cache_building(
    pool: &PgPool,
    cache_key: &str,
    builder_pod_name: &str,
    builder_pvc_name: &str,
) -> anyhow::Result<bool> {
    let res = sqlx::query(
        r#"UPDATE oci_image_cache_entries
              SET state = 'building',
                  builder_pod_name = $2,
                  builder_pvc_name = $3,
                  updated_at = now()
            WHERE cache_key = $1 AND state = 'pending'"#,
    )
    .bind(cache_key)
    .bind(builder_pod_name)
    .bind(builder_pvc_name)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

pub async fn mark_oci_cache_snapshotting(
    pool: &PgPool,
    cache_key: &str,
    storage_node: Option<&str>,
) -> anyhow::Result<bool> {
    let normalized_node = storage_node.map(str::trim).filter(|s| !s.is_empty());
    let res = sqlx::query(
        r#"UPDATE oci_image_cache_entries
              SET state = 'snapshotting',
                  storage_node = $2,
                  builder_pod_name = NULL,
                  updated_at = now()
            WHERE cache_key = $1 AND state = 'building'"#,
    )
    .bind(cache_key)
    .bind(normalized_node)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

pub async fn mark_oci_cache_ready(pool: &PgPool, cache_key: &str) -> anyhow::Result<bool> {
    let res = sqlx::query(
        r#"UPDATE oci_image_cache_entries
              SET state = 'ready',
                  builder_pod_name = NULL,
                  builder_pvc_name = NULL,
                  built_at = now(),
                  failure_count = 0,
                  updated_at = now()
            WHERE cache_key = $1 AND state = 'snapshotting'"#,
    )
    .bind(cache_key)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

pub async fn mark_oci_cache_retry_pending(pool: &PgPool, cache_key: &str) -> anyhow::Result<bool> {
    let res = sqlx::query(
        r#"UPDATE oci_image_cache_entries
              SET state = 'pending',
                  storage_node = NULL,
                  builder_pod_name = NULL,
                  builder_pvc_name = NULL,
                  failure_count = failure_count + 1,
                  updated_at = now()
            WHERE cache_key = $1 AND state IN ('building', 'snapshotting')"#,
    )
    .bind(cache_key)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

pub async fn mark_oci_cache_evicting(pool: &PgPool, cache_key: &str) -> anyhow::Result<bool> {
    let res = sqlx::query(
        r#"UPDATE oci_image_cache_entries
              SET state = 'evicting',
                  builder_pod_name = NULL,
                  refresh_state = NULL,
                  updated_at = now()
            WHERE cache_key = $1 AND state <> 'evicting'"#,
    )
    .bind(cache_key)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Start a blue-green replacement build on a `'ready'` row while leaving its
/// active `snapshot_name` and `'ready'` state untouched.
pub async fn mark_oci_cache_refresh_building(
    pool: &PgPool,
    cache_key: &str,
    refresh_snapshot_name: &str,
    refresh_pod_name: &str,
    refresh_pvc_name: &str,
) -> anyhow::Result<bool> {
    let res = sqlx::query(
        r#"UPDATE oci_image_cache_entries
              SET refresh_state = 'building',
                  refresh_snapshot_name = $2,
                  refresh_pod_name = $3,
                  refresh_pvc_name = $4,
                  refresh_started_at = now(),
                  updated_at = now()
            WHERE cache_key = $1
              AND state = 'ready'
              AND refresh_state IS NULL
              AND retiring_snapshot_name IS NULL"#,
    )
    .bind(cache_key)
    .bind(refresh_snapshot_name)
    .bind(refresh_pod_name)
    .bind(refresh_pvc_name)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Advance an in-flight blue-green refresh from `'building'` to `'snapshotting'`.
pub async fn mark_oci_cache_refresh_snapshotting(
    pool: &PgPool,
    cache_key: &str,
    refresh_storage_node: Option<&str>,
) -> anyhow::Result<bool> {
    let normalized_node = refresh_storage_node
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let res = sqlx::query(
        r#"UPDATE oci_image_cache_entries
              SET refresh_state = 'snapshotting',
                  refresh_storage_node = $2,
                  refresh_pod_name = NULL,
                  refresh_started_at = now(),
                  updated_at = now()
            WHERE cache_key = $1
              AND state = 'ready'
              AND refresh_state = 'building'"#,
    )
    .bind(cache_key)
    .bind(normalized_node)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Atomically promote a ready blue-green replacement snapshot into
/// `snapshot_name`, returning the retired snapshot name to delete from K8s.
pub async fn swap_oci_cache_refresh_ready(
    pool: &PgPool,
    cache_key: &str,
) -> anyhow::Result<Option<String>> {
    let retired: Option<String> = sqlx::query_scalar(
        r#"UPDATE oci_image_cache_entries
              SET retiring_snapshot_name = snapshot_name,
                  snapshot_name = refresh_snapshot_name,
                  storage_node = refresh_storage_node,
                  built_at = now(),
                  failure_count = 0,
                  refresh_state = NULL,
                  refresh_snapshot_name = NULL,
                  refresh_storage_node = NULL,
                  refresh_pod_name = NULL,
                  refresh_pvc_name = NULL,
                  refresh_started_at = NULL,
                  updated_at = now()
            WHERE cache_key = $1
              AND state = 'ready'
              AND refresh_state = 'snapshotting'
              AND refresh_snapshot_name IS NOT NULL
           RETURNING retiring_snapshot_name"#,
    )
    .bind(cache_key)
    .fetch_optional(pool)
    .await?;
    Ok(retired)
}

/// Clear a failed or stuck blue-green refresh while preserving the active
/// `'ready'` snapshot.
pub async fn abort_oci_cache_refresh(pool: &PgPool, cache_key: &str) -> anyhow::Result<bool> {
    let res = sqlx::query(
        r#"UPDATE oci_image_cache_entries
              SET refresh_state = NULL,
                  refresh_snapshot_name = NULL,
                  refresh_storage_node = NULL,
                  refresh_pod_name = NULL,
                  refresh_pvc_name = NULL,
                  refresh_started_at = NULL,
                  updated_at = now()
            WHERE cache_key = $1
              AND state = 'ready'
              AND refresh_state IS NOT NULL"#,
    )
    .bind(cache_key)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

/// Clear `retiring_snapshot_name` once the previous snapshot has been deleted
/// from Kubernetes.
pub async fn clear_oci_cache_retiring_snapshot(
    pool: &PgPool,
    cache_key: &str,
) -> anyhow::Result<bool> {
    let res = sqlx::query(
        r#"UPDATE oci_image_cache_entries
              SET retiring_snapshot_name = NULL,
                  updated_at = now()
            WHERE cache_key = $1
              AND retiring_snapshot_name IS NOT NULL"#,
    )
    .bind(cache_key)
    .execute(pool)
    .await?;
    Ok(res.rows_affected() == 1)
}

pub async fn delete_oci_cache_row(pool: &PgPool, cache_key: &str) -> anyhow::Result<()> {
    sqlx::query("DELETE FROM oci_image_cache_entries WHERE cache_key = $1")
        .bind(cache_key)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_public_oci_image_handles_short_names_and_rejects_private_hosts() {
        assert_eq!(
            normalize_public_oci_image("ubuntu:24.04").as_deref(),
            Some("docker.io/library/ubuntu:24.04")
        );
        assert_eq!(
            normalize_public_oci_image("alpine").as_deref(),
            Some("docker.io/library/alpine:latest")
        );
        assert_eq!(
            normalize_public_oci_image("index.docker.io/library/python:3.12-slim").as_deref(),
            Some("docker.io/library/python:3.12-slim")
        );
        assert_eq!(
            normalize_public_oci_image("ghcr.io/codewiresh/workspace:v1").as_deref(),
            Some("ghcr.io/codewiresh/workspace:v1")
        );
        let digest = "a".repeat(64);
        assert_eq!(
            normalize_public_oci_image(&format!("ubuntu:24.04@sha256:{digest}")).as_deref(),
            Some(format!("docker.io/library/ubuntu@sha256:{digest}").as_str())
        );

        // Private / local / IP / port-bearing hosts are refused.
        for bad in [
            "",
            "localhost/app:1",
            "127.0.0.1/app:1",
            "10.0.0.1/app:1",
            "registry.local/app:1",
            "zot.oci-mirror.svc/app:1",
            "registry.internal/app:1",
            "registry.example.com:5000/app:1",
            "ubuntu:24.04;rm -rf /",
        ] {
            assert!(
                normalize_public_oci_image(bad).is_none(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn naming_and_key_helpers_match_vap_regexes() {
        let key = oci_cache_key(
            "prod",
            "linstor-local",
            20,
            "docker.io/library/ubuntu:24.04",
        );
        assert!(is_oci_cache_key(&key));
        let snap = oci_cache_snapshot_name(&key);
        assert!(is_oci_cache_snapshot_name(&snap));
        let pod = generate_oci_cache_build_pod_name(&key).unwrap();
        assert!(is_oci_cache_build_pod_name(&pod));
        let pvc = oci_cache_build_pvc_name(&pod);
        assert!(is_oci_cache_build_pvc_name(&pvc));
    }

    #[tokio::test]
    #[ignore = "requires TEST_DATABASE_URL"]
    async fn storage_node_persists_through_build_lookup_refresh_swap_and_abort()
    -> anyhow::Result<()> {
        let base_url = std::env::var("TEST_DATABASE_URL")?;
        let mut parsed = url::Url::parse(&base_url)?;
        let temp_db = format!("cw_ocicache_test_{}", uuid::Uuid::new_v4().simple());

        let admin_pool = PgPool::connect(&base_url).await?;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE \"{temp_db}\""
        )))
        .execute(&admin_pool)
        .await?;
        parsed.set_path(&format!("/{temp_db}"));
        let test_url = parsed.to_string();

        let result = async {
            codewire_server_core::migrate::ensure_schema(&test_url).await?;
            let pool = PgPool::connect(&test_url).await?;

            let ns = "sandboxes";
            let sc = "linstor-local";
            let img = "docker.io/library/ubuntu:24.04";
            let key = oci_cache_key(ns, sc, 20, img);
            let snap = oci_cache_snapshot_name(&key);
            let pod = generate_oci_cache_build_pod_name(&key)?;
            let pvc = oci_cache_build_pvc_name(&pod);

            record_oci_cache_demand(&pool, ns, sc, 20, img).await?;
            assert!(mark_oci_cache_building(&pool, &key, &pod, &pvc).await?);
            assert!(mark_oci_cache_snapshotting(&pool, &key, Some("node-2")).await?);
            assert!(mark_oci_cache_ready(&pool, &key).await?);

            let hit = lookup_ready_oci_cache(&pool, ns, sc, 20, img)
                .await?
                .expect("ready cache hit");
            assert_eq!(hit.snapshot_name, snap);
            assert_eq!(hit.storage_node.as_deref(), Some("node-2"));

            // Blue-green refresh abort clears refresh_storage_node while preserving active storage_node.
            let refresh_snap_1 = generate_oci_cache_refresh_snapshot_name(&snap);
            let refresh_pod_1 = generate_oci_cache_build_pod_name(&key)?;
            let refresh_pvc_1 = oci_cache_build_pvc_name(&refresh_pod_1);
            assert!(
                mark_oci_cache_refresh_building(
                    &pool,
                    &key,
                    &refresh_snap_1,
                    &refresh_pod_1,
                    &refresh_pvc_1,
                )
                .await?
            );
            assert!(mark_oci_cache_refresh_snapshotting(&pool, &key, Some("node-3")).await?);
            assert!(abort_oci_cache_refresh(&pool, &key).await?);

            let rows = list_oci_cache_entries(&pool, ns).await?;
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].storage_node.as_deref(), Some("node-2"));
            assert_eq!(rows[0].refresh_storage_node, None);

            // Blue-green refresh swap atomically promotes refresh_storage_node -> storage_node.
            let refresh_snap_2 = generate_oci_cache_refresh_snapshot_name(&snap);
            let refresh_pod_2 = generate_oci_cache_build_pod_name(&key)?;
            let refresh_pvc_2 = oci_cache_build_pvc_name(&refresh_pod_2);
            assert!(
                mark_oci_cache_refresh_building(
                    &pool,
                    &key,
                    &refresh_snap_2,
                    &refresh_pod_2,
                    &refresh_pvc_2,
                )
                .await?
            );
            assert!(mark_oci_cache_refresh_snapshotting(&pool, &key, Some("node-4")).await?);
            let retired = swap_oci_cache_refresh_ready(&pool, &key).await?;
            assert_eq!(retired.as_deref(), Some(snap.as_str()));

            let hit_after = lookup_ready_oci_cache(&pool, ns, sc, 20, img)
                .await?
                .expect("swapped cache hit");
            assert_eq!(hit_after.snapshot_name, refresh_snap_2);
            assert_eq!(hit_after.storage_node.as_deref(), Some("node-4"));

            let rows_after = list_oci_cache_entries(&pool, ns).await?;
            assert_eq!(rows_after[0].refresh_storage_node, None);

            pool.close().await;
            anyhow::Ok(())
        }
        .await;

        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP DATABASE IF EXISTS \"{temp_db}\" WITH (FORCE)"
        )))
        .execute(&admin_pool)
        .await;
        admin_pool.close().await;
        result
    }
}
