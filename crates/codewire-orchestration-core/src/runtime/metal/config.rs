//! Environment configuration and fail-closed parser for [`super::MetalDriver`]
//! (#8109).

use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_types::migration::EpochAuthority;
use zeroize::Zeroize as _;

use crate::sandbox::template::{METAL_V2_ALLOWED_ORG_IDS_ENV, MetalV2OrgGate};

use super::endpoints::{
    CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV, MetalEndpointSliceDiscoveryConfig,
};
use super::tls::MetalTlsConfig;

/// Comma-separated list of `cw-metal-worker` endpoints (`node=http://host:9443`
/// or `http://host:9443`). Unset or blank keeps `MetalDriver` strictly dormant.
pub const CW_METAL_WORKER_ENDPOINTS_ENV: &str = "CW_METAL_WORKER_ENDPOINTS";
/// Shared bearer token authenticating `MetalDriver` calls to `cw-metal-worker`.
/// Required whenever `CW_METAL_WORKER_ENDPOINTS` is set.
pub const CW_METAL_AUTH_TOKEN_ENV: &str = "CW_METAL_AUTH_TOKEN";
/// Comma-separated allowlist of organization IDs opted into `metal-v2` (#8109),
/// or `*` to allow all organizations. Falls back to `METAL_V2_ALLOWED_ORG_IDS`
/// when unset; empty fails closed.
pub const CW_METAL_V2_ALLOWED_ORGS_ENV: &str = "CW_METAL_V2_ALLOWED_ORGS";
/// Optional golden snapshot ID for `MAP_PRIVATE` CoW forks (`shared=off`).
pub const CW_METAL_DEFAULT_GOLDEN_SNAPSHOT_ID_ENV: &str = "CW_METAL_DEFAULT_GOLDEN_SNAPSHOT_ID";
/// Optional HTTP request timeout (seconds) for `cw-metal-worker` calls.
pub const CW_METAL_REQUEST_TIMEOUT_SECS_ENV: &str = "CW_METAL_REQUEST_TIMEOUT_SECS";
/// Optional path to a file containing the 64-char hex Ed25519 signing seed for
/// control-plane [`EpochAuthority`] certificates (preferred for mounted K8s /
/// OpenBao secrets so multi-replica orchestration and workers share one key).
pub const CW_METAL_EPOCH_AUTHORITY_SEED_FILE_ENV: &str = "CW_METAL_EPOCH_AUTHORITY_SEED_FILE";
/// Optional inline 64-char hex Ed25519 signing seed for [`EpochAuthority`].
/// Mutually exclusive with `CW_METAL_EPOCH_AUTHORITY_SEED_FILE`.
pub const CW_METAL_EPOCH_AUTHORITY_SEED_HEX_ENV: &str = "CW_METAL_EPOCH_AUTHORITY_SEED_HEX";
/// When set to `true` (mandatory for Production), requires `https://` worker
/// endpoints and complete mTLS configuration (CA + client cert + client key).
pub const CW_METAL_REQUIRE_TLS_ENV: &str = "CW_METAL_REQUIRE_TLS";
/// Explicit dev-only opt-in permitting plaintext `http://` worker endpoints
/// when TLS/mTLS is not configured. Never set in Production.
pub const CW_METAL_ALLOW_INSECURE_HTTP_ENV: &str = "CW_METAL_ALLOW_INSECURE_HTTP";
/// Optional default node-local IGVM firmware path (`stage0.igvm`) forwarded on
/// confidential SEV-SNP `CreateVmRequest`s. When unset, each worker uses its
/// own admitted `stage0.igvm`.
pub const CW_METAL_DEFAULT_IGVM_PATH_ENV: &str = "CW_METAL_DEFAULT_IGVM_PATH";
/// Optional internal R2 HTTP gateway base URL (`https://...` or dev-only
/// `http://...`) enabling AEAD UFFD snapshot upload (`POST /v1/snapshots/{id}/upload-r2`)
/// and cold R2 UFFD lazy wakes. Unset or blank keeps R2 UFFD strictly disabled
/// (fail-closed).
pub const CW_METAL_R2_GATEWAY_URL_ENV: &str = "CW_METAL_R2_GATEWAY_URL";

const DEFAULT_METAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Connection target for one dedicated, tainted `metal-v2` Talos worker node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MetalWorkerEndpoint {
    pub node_name: String,
    pub base_url: String,
}

/// Configuration for [`super::MetalDriver`].
#[derive(Clone)]
pub struct MetalDriverConfig {
    /// Static `cw-metal-worker` endpoints (`CW_METAL_WORKER_ENDPOINTS`), or
    /// optional seed endpoints when `discovery` is enabled.
    pub endpoints: Vec<MetalWorkerEndpoint>,
    /// Optional single-namespace Kubernetes `EndpointSlice` discovery
    /// (`CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE`). When `None`, `MetalDriver`
    /// uses static `endpoints` unchanged.
    pub discovery: Option<MetalEndpointSliceDiscoveryConfig>,
    pub auth_token: String,
    /// Optional golden snapshot ID for `MAP_PRIVATE` CoW forks (`shared=off`).
    pub default_golden_snapshot_id: Option<String>,
    /// Organization allowlist (`*` or explicit org IDs); empty by default (fail-closed).
    pub org_gate: MetalV2OrgGate,
    pub request_timeout: Duration,
    /// Optional TLS/mTLS configuration for `cw-metal-worker` connections.
    pub tls: Option<MetalTlsConfig>,
    /// Optional persistent control-plane Ed25519 epoch signing authority.
    /// When `None`, `MetalDriver::new` generates an ephemeral keypair.
    pub epoch_authority: Option<EpochAuthority>,
    /// Optional default node-local IGVM firmware path (`stage0.igvm`) for
    /// confidential SEV-SNP launches.
    pub default_igvm_path: Option<String>,
    /// Optional internal R2 HTTP gateway base URL for AEAD UFFD snapshot
    /// uploads and cold lazy wakes (`CW_METAL_R2_GATEWAY_URL`).
    pub r2_gateway_url: Option<String>,
    /// Optional deployment confidential rendering config used to render
    /// measured `init_data.toml` payloads with Kubernetes parity.
    pub confidential_render: Option<crate::runtime::kubernetes::rendering::KubernetesRenderConfig>,
}

impl MetalDriverConfig {
    /// Load `MetalDriver` configuration from process environment variables.
    ///
    /// Returns `Ok(None)` when both `CW_METAL_WORKER_ENDPOINTS` and
    /// `CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE` are unset or blank so
    /// standard Kubernetes deployments stay strictly dormant and untouched.
    pub fn from_env() -> anyhow::Result<Option<Self>> {
        Self::from_env_lookup(|key| std::env::var(key).ok())
    }

    /// Pure environment parser for unit testing without mutating process env.
    pub fn from_env_lookup<F>(get: F) -> anyhow::Result<Option<Self>>
    where
        F: Fn(&str) -> Option<String>,
    {
        let raw_endpoints = get(CW_METAL_WORKER_ENDPOINTS_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let has_discovery =
            get(CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV).is_some_and(|v| !v.trim().is_empty());
        if raw_endpoints.is_none() && !has_discovery {
            return Ok(None);
        }

        let endpoints = match raw_endpoints {
            Some(raw) => parse_metal_worker_endpoints(&raw)?,
            None => Vec::new(),
        };
        let auth_token = get(CW_METAL_AUTH_TOKEN_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                anyhow!(
                    "{CW_METAL_AUTH_TOKEN_ENV} must be set when {CW_METAL_WORKER_ENDPOINTS_ENV} or {CW_METAL_DISCOVERY_ENDPOINTSLICE_SERVICE_ENV} is configured"
                )
            })?;
        let raw_orgs = get(CW_METAL_V2_ALLOWED_ORGS_ENV)
            .or_else(|| get(METAL_V2_ALLOWED_ORG_IDS_ENV))
            .unwrap_or_default();
        let org_gate = MetalV2OrgGate::parse(&raw_orgs)
            .map_err(|msg| anyhow!("{CW_METAL_V2_ALLOWED_ORGS_ENV}: {msg}"))?;
        let default_golden_snapshot_id = get(CW_METAL_DEFAULT_GOLDEN_SNAPSHOT_ID_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let request_timeout = match get(CW_METAL_REQUEST_TIMEOUT_SECS_ENV) {
            Some(raw) if !raw.trim().is_empty() => {
                let secs: u64 = raw.trim().parse().with_context(|| {
                    format!("{CW_METAL_REQUEST_TIMEOUT_SECS_ENV} must be a positive integer")
                })?;
                anyhow::ensure!(
                    secs > 0,
                    "{CW_METAL_REQUEST_TIMEOUT_SECS_ENV} must be greater than zero"
                );
                Duration::from_secs(secs)
            }
            _ => DEFAULT_METAL_REQUEST_TIMEOUT,
        };
        let tls = MetalTlsConfig::from_env_lookup(&get)?;
        let require_tls = parse_env_bool(get(CW_METAL_REQUIRE_TLS_ENV), CW_METAL_REQUIRE_TLS_ENV)?;
        let allow_insecure_http = parse_env_bool(
            get(CW_METAL_ALLOW_INSECURE_HTTP_ENV),
            CW_METAL_ALLOW_INSECURE_HTTP_ENV,
        )?;
        anyhow::ensure!(
            !(require_tls && allow_insecure_http),
            "{CW_METAL_REQUIRE_TLS_ENV}=true and {CW_METAL_ALLOW_INSECURE_HTTP_ENV}=true are mutually exclusive"
        );
        anyhow::ensure!(
            !(tls.is_some() && allow_insecure_http),
            "{CW_METAL_ALLOW_INSECURE_HTTP_ENV}=true cannot be combined with TLS/mTLS configuration"
        );
        if require_tls {
            let Some(ref tls_cfg) = tls else {
                bail!(
                    "{CW_METAL_REQUIRE_TLS_ENV}=true requires mTLS configuration (CA cert, client cert, and client key)"
                );
            };
            anyhow::ensure!(
                tls_cfg.ca_cert_path.is_some()
                    && tls_cfg.client_cert_path.is_some()
                    && tls_cfg.client_key_path.is_some(),
                "{CW_METAL_REQUIRE_TLS_ENV}=true requires CA cert, client cert, and client key"
            );
        }
        let discovery = MetalEndpointSliceDiscoveryConfig::from_env_lookup(
            &get,
            require_tls,
            tls.is_some(),
            allow_insecure_http,
        )?;
        for ep in &endpoints {
            if !ep.base_url.starts_with("https://") {
                if require_tls || tls.is_some() {
                    bail!(
                        "{CW_METAL_WORKER_ENDPOINTS_ENV}: plaintext http:// endpoint {:?} is forbidden when TLS/mTLS is configured",
                        ep.base_url
                    );
                }
                anyhow::ensure!(
                    allow_insecure_http,
                    "{CW_METAL_WORKER_ENDPOINTS_ENV}: plaintext http:// endpoint {:?} is forbidden unless dev-only {CW_METAL_ALLOW_INSECURE_HTTP_ENV}=true is explicitly set",
                    ep.base_url
                );
            }
        }
        let epoch_authority = load_epoch_authority_from_env_lookup(&get)?;
        let default_igvm_path = get(CW_METAL_DEFAULT_IGVM_PATH_ENV)
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty());
        let r2_gateway_url = parse_r2_gateway_url(
            get(CW_METAL_R2_GATEWAY_URL_ENV).as_deref(),
            require_tls,
            tls.is_some(),
            allow_insecure_http,
        )?;
        Ok(Some(Self {
            endpoints,
            discovery,
            auth_token,
            default_golden_snapshot_id,
            org_gate,
            request_timeout,
            tls,
            epoch_authority,
            default_igvm_path,
            r2_gateway_url,
            confidential_render: None,
        }))
    }
}

fn parse_env_bool(raw: Option<String>, env_key: &str) -> anyhow::Result<bool> {
    match raw {
        Some(val) => match val.trim().to_ascii_lowercase().as_str() {
            "" | "false" | "0" => Ok(false),
            "true" | "1" => Ok(true),
            other => bail!("{env_key}: invalid boolean value {other:?}"),
        },
        None => Ok(false),
    }
}

fn load_epoch_authority_from_env_lookup<F>(get: &F) -> anyhow::Result<Option<EpochAuthority>>
where
    F: Fn(&str) -> Option<String>,
{
    let seed_file = get(CW_METAL_EPOCH_AUTHORITY_SEED_FILE_ENV)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    let mut seed_hex = get(CW_METAL_EPOCH_AUTHORITY_SEED_HEX_ENV)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());

    if seed_file.is_some() && seed_hex.is_some() {
        if let Some(hex) = &mut seed_hex {
            hex.zeroize();
        }
        bail!(
            "{CW_METAL_EPOCH_AUTHORITY_SEED_FILE_ENV} and {CW_METAL_EPOCH_AUTHORITY_SEED_HEX_ENV} are mutually exclusive"
        );
    }

    if let Some(path) = seed_file {
        let mut raw = std::fs::read_to_string(&path).with_context(|| {
            format!("read {CW_METAL_EPOCH_AUTHORITY_SEED_FILE_ENV} at {path:?}")
        })?;
        let parsed = EpochAuthority::from_seed_hex(raw.trim())
            .with_context(|| format!("parse {CW_METAL_EPOCH_AUTHORITY_SEED_FILE_ENV} at {path:?}"));
        raw.zeroize();
        return Ok(Some(parsed?));
    }

    if let Some(mut hex) = seed_hex {
        let parsed = EpochAuthority::from_seed_hex(hex.trim())
            .with_context(|| format!("parse {CW_METAL_EPOCH_AUTHORITY_SEED_HEX_ENV}"));
        hex.zeroize();
        return Ok(Some(parsed?));
    }

    Ok(None)
}

fn parse_r2_gateway_url(
    raw: Option<&str>,
    require_tls: bool,
    tls_configured: bool,
    allow_insecure_http: bool,
) -> anyhow::Result<Option<String>> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let parsed = reqwest::Url::parse(trimmed)
        .with_context(|| format!("{CW_METAL_R2_GATEWAY_URL_ENV}: invalid URL {trimmed:?}"))?;
    anyhow::ensure!(
        matches!(parsed.scheme(), "http" | "https"),
        "{CW_METAL_R2_GATEWAY_URL_ENV}: URL {trimmed:?} must use http or https"
    );
    anyhow::ensure!(
        parsed.host_str().is_some(),
        "{CW_METAL_R2_GATEWAY_URL_ENV}: URL {trimmed:?} has no host"
    );
    anyhow::ensure!(
        parsed.username().is_empty() && parsed.password().is_none(),
        "{CW_METAL_R2_GATEWAY_URL_ENV}: URL must not embed credentials"
    );
    if parsed.scheme() != "https" {
        if require_tls || tls_configured {
            bail!(
                "{CW_METAL_R2_GATEWAY_URL_ENV}: plaintext http:// URL {trimmed:?} is forbidden when TLS/mTLS is configured"
            );
        }
        anyhow::ensure!(
            allow_insecure_http,
            "{CW_METAL_R2_GATEWAY_URL_ENV}: plaintext http:// URL {trimmed:?} is forbidden unless dev-only {CW_METAL_ALLOW_INSECURE_HTTP_ENV}=true is explicitly set"
        );
    }
    Ok(Some(trimmed.trim_end_matches('/').to_owned()))
}

fn parse_metal_worker_endpoints(raw: &str) -> anyhow::Result<Vec<MetalWorkerEndpoint>> {
    let mut endpoints = Vec::new();
    let mut seen_nodes = std::collections::BTreeSet::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (explicit_name, raw_url) = match entry.split_once('=') {
            Some((name, url)) => (Some(name.trim()), url.trim()),
            None => (None, entry),
        };
        let parsed = reqwest::Url::parse(raw_url).with_context(|| {
            format!("{CW_METAL_WORKER_ENDPOINTS_ENV}: invalid endpoint URL {raw_url:?}")
        })?;
        anyhow::ensure!(
            matches!(parsed.scheme(), "http" | "https"),
            "{CW_METAL_WORKER_ENDPOINTS_ENV}: endpoint URL {raw_url:?} must use http or https"
        );
        let host = parsed.host_str().ok_or_else(|| {
            anyhow!("{CW_METAL_WORKER_ENDPOINTS_ENV}: endpoint URL {raw_url:?} has no host")
        })?;
        let node_name = match explicit_name {
            Some(name) if !name.is_empty() => name.to_owned(),
            Some(_) => {
                bail!("{CW_METAL_WORKER_ENDPOINTS_ENV}: empty node name in entry {entry:?}")
            }
            None => host.to_owned(),
        };
        anyhow::ensure!(
            seen_nodes.insert(node_name.clone()),
            "{CW_METAL_WORKER_ENDPOINTS_ENV}: duplicate node name {node_name:?}"
        );
        endpoints.push(MetalWorkerEndpoint {
            node_name,
            base_url: raw_url.trim_end_matches('/').to_owned(),
        });
    }
    anyhow::ensure!(
        !endpoints.is_empty(),
        "{CW_METAL_WORKER_ENDPOINTS_ENV} must contain at least one endpoint"
    );
    Ok(endpoints)
}

impl std::fmt::Debug for MetalDriverConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetalDriverConfig")
            .field("endpoints", &self.endpoints)
            .field("discovery", &self.discovery)
            .field("auth_token", &"[REDACTED]")
            .field(
                "default_golden_snapshot_id",
                &self.default_golden_snapshot_id,
            )
            .field("org_gate", &self.org_gate)
            .field("request_timeout", &self.request_timeout)
            .field("tls", &self.tls)
            .field("epoch_authority", &self.epoch_authority)
            .field("default_igvm_path", &self.default_igvm_path)
            .field("r2_gateway_url", &self.r2_gateway_url)
            .field(
                "has_confidential_render",
                &self.confidential_render.is_some(),
            )
            .finish()
    }
}
