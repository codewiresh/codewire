//! Environment configuration for `codewire-cache`.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, bail};
use url::{Host, Url};

use crate::disk_lru::DEFAULT_LOCAL_CACHE_MAX_BYTES;
use crate::sweeper::{
    DEFAULT_DELETION_CONCURRENCY, DEFAULT_SWEEP_INTERVAL_SECS, DEFAULT_SWEEPER_BATCH_SIZE,
};
use crate::token::SigningKeyRing;

/// Default maximum cached object size (64 MiB).
///
/// Sized for 512 MiB cache pods so a single PUT cannot OOMKill the pod.
pub const DEFAULT_MAX_OBJECT_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum aggregate in-flight PUT body bytes buffered across concurrent requests (128 MiB).
pub const DEFAULT_MAX_INFLIGHT_BODY_BYTES: u64 = 128 * 1024 * 1024;
/// Default policy-version in-memory cache TTL (5 seconds).
pub const DEFAULT_POLICY_CACHE_TTL_SECS: u64 = 5;

#[derive(Clone, Debug)]
pub struct CacheConfig {
    pub listen_addr: SocketAddr,
    pub cache_origin: String,
    pub identity_issuer_base: Option<String>,
    pub allowlisted_issuers: HashSet<String>,
    pub database_url: String,
    pub index_database_url: Option<String>,
    pub max_object_bytes: u64,
    pub max_inflight_body_bytes: u64,
    pub policy_cache_ttl_secs: u64,
    pub local_cache_dir: Option<PathBuf>,
    pub local_cache_max_bytes: u64,
    pub sweep_interval_secs: u64,
    pub sweeper_batch_size: i64,
    pub deletion_concurrency: usize,
    pub s3: S3Config,
    pub signing_keys: SigningKeyRing,
}

#[derive(Clone)]
pub struct S3Config {
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub access_key_id: String,
    pub secret_access_key: String,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("region", &self.region)
            .field("access_key_id", &"<redacted>")
            .field("secret_access_key", &"<redacted>")
            .finish()
    }
}

fn parse_https_origin(name: &str, raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    let url = Url::parse(trimmed).with_context(|| format!("{name} must be a valid URL"))?;
    let dns_host = matches!(url.host(), Some(Host::Domain(host)) if host.contains('.'));
    if url.scheme() != "https"
        || !dns_host
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("{name} must be an https URL with a DNS host and no credentials, query, or fragment");
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

fn required_env(name: &str) -> anyhow::Result<String> {
    let value = std::env::var(name).with_context(|| format!("{name} is required"))?;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        bail!("{name} must not be empty");
    }
    Ok(trimmed.to_owned())
}

impl CacheConfig {
    pub fn from_env() -> anyhow::Result<Self> {
        let listen_addr: SocketAddr = std::env::var("CACHE_LISTEN_ADDR")
            .unwrap_or_else(|_| "0.0.0.0:8092".to_owned())
            .parse()
            .context("parse CACHE_LISTEN_ADDR")?;
        let cache_origin = parse_https_origin(
            "CODEWIRE_CACHE_ORIGIN",
            &required_env("CODEWIRE_CACHE_ORIGIN")?,
        )?;
        let identity_issuer_base = std::env::var("CODEWIRE_IDENTITY_ISSUER_BASE")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(|v| parse_https_origin("CODEWIRE_IDENTITY_ISSUER_BASE", &v))
            .transpose()?;
        let allowlisted_issuers = std::env::var("CACHE_ALLOWLISTED_ISSUERS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_end_matches('/').to_owned())
            .collect();
        let database_url = required_env("DATABASE_URL")?;
        let index_database_url = std::env::var("CACHE_INDEX_DATABASE_URL")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let max_object_bytes = std::env::var("CACHE_MAX_OBJECT_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_MAX_OBJECT_BYTES);
        let max_inflight_body_bytes = std::env::var("CACHE_MAX_INFLIGHT_BODY_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_MAX_INFLIGHT_BODY_BYTES);
        let policy_cache_ttl_secs = std::env::var("CACHE_POLICY_CACHE_TTL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(DEFAULT_POLICY_CACHE_TTL_SECS)
            .clamp(1, 5);
        let local_cache_dir = std::env::var("CACHE_LOCAL_DIR")
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let local_cache_max_bytes = std::env::var("CACHE_LOCAL_MAX_BYTES")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_LOCAL_CACHE_MAX_BYTES);
        let sweep_interval_secs = std::env::var("CACHE_SWEEP_INTERVAL_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_SWEEP_INTERVAL_SECS);
        let sweeper_batch_size = std::env::var("CACHE_SWEEPER_BATCH_SIZE")
            .ok()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(DEFAULT_SWEEPER_BATCH_SIZE)
            .clamp(1, 1000);
        let deletion_concurrency = std::env::var("CACHE_DELETION_CONCURRENCY")
            .ok()
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(DEFAULT_DELETION_CONCURRENCY)
            .clamp(1, 64);

        let s3 = S3Config {
            endpoint: required_env("CACHE_S3_ENDPOINT")?
                .trim_end_matches('/')
                .to_owned(),
            bucket: required_env("CACHE_S3_BUCKET")?,
            region: std::env::var("CACHE_S3_REGION")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "auto".to_owned()),
            access_key_id: required_env("CACHE_S3_ACCESS_KEY_ID")?,
            secret_access_key: required_env("CACHE_S3_SECRET_ACCESS_KEY")?,
        };

        let signing_keys = if let Ok(json) = std::env::var("CACHE_SIGNING_KEYRING_JSON")
            && !json.trim().is_empty()
        {
            SigningKeyRing::from_json(&json).context("parse CACHE_SIGNING_KEYRING_JSON")?
        } else {
            let key = required_env("CACHE_SIGNING_KEY")?;
            let kid = std::env::var("CACHE_SIGNING_KID")
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "v1".to_owned());
            SigningKeyRing::single(kid, key.as_bytes())?
        };

        Ok(Self {
            listen_addr,
            cache_origin,
            identity_issuer_base,
            allowlisted_issuers,
            database_url,
            index_database_url,
            max_object_bytes,
            max_inflight_body_bytes,
            policy_cache_ttl_secs,
            local_cache_dir,
            local_cache_max_bytes,
            sweep_interval_secs,
            sweeper_batch_size,
            deletion_concurrency,
            s3,
            signing_keys,
        })
    }
}
