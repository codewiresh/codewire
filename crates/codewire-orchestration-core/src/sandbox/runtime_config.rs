//! Typed JSON configuration for sandbox runtime profile, `standard` VM
//! image/disk metadata, and shared warm pools (#6735).
//!
//! Replaces the 6 scattered `SANDBOX_RUNTIME_PROFILE`, `SANDBOX_WARM_POOL_*`,
//! and `SANDBOX_STANDARD_*` environment variables with one closed schema
//! (`#[serde(deny_unknown_fields)]`) loaded from [`SANDBOX_RUNTIME_CONFIG_JSON_ENV`]
//! or [`SANDBOX_RUNTIME_CONFIG_FILE_ENV`]. When neither is set, callers fall
//! back to the legacy environment variables during the `codewire/deploy`
//! cutover.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::runtime_images::RuntimeImages;
use super::template::{
    RUNTIME_PROFILE_COMMODITY, RUNTIME_PROFILE_CONFIDENTIAL, RUNTIME_PROFILE_GVISOR,
    RUNTIME_PROFILE_NONE, RUNTIME_PROFILE_RUNC, RUNTIME_PROFILE_STANDARD, StandardRuntime,
};
use super::warm_pool::{ConfiguredShape, MAX_POOL_MEMBERS, WorkspaceShape};

/// Inline JSON configuration environment variable.
pub const SANDBOX_RUNTIME_CONFIG_JSON_ENV: &str = "SANDBOX_RUNTIME_CONFIG_JSON";
/// Path to a mounted JSON configuration file.
pub const SANDBOX_RUNTIME_CONFIG_FILE_ENV: &str = "SANDBOX_RUNTIME_CONFIG_FILE";
/// Default percentage of each schedulable runtime node all warm pools together
/// may reserve when `warm_pool.max_node_percent` is omitted.
pub const DEFAULT_WARM_POOL_MAX_NODE_PERCENT: u8 = 25;

/// Failure to load, parse, or validate [`SandboxRuntimeConfig`].
#[derive(Debug, thiserror::Error)]
pub enum RuntimeConfigError {
    #[error(
        "both {SANDBOX_RUNTIME_CONFIG_JSON_ENV} and {SANDBOX_RUNTIME_CONFIG_FILE_ENV} are set; set only one"
    )]
    BothJsonAndFileSet,
    #[error("read {SANDBOX_RUNTIME_CONFIG_FILE_ENV} ({path}): {source}")]
    ReadFile {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("{SANDBOX_RUNTIME_CONFIG_FILE_ENV} ({path}) is empty")]
    EmptyFile { path: String },
    #[error("parse sandbox runtime JSON config: {0}")]
    ParseJson(#[from] serde_json::Error),
    #[error("invalid sandbox runtime config: {0}")]
    Validation(String),
}

/// Top-level typed sandbox runtime configuration (`SANDBOX_RUNTIME_CONFIG_JSON`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SandboxRuntimeConfig {
    /// Default runtime profile for standard-tier environments (`commodity`,
    /// `standard`, `confidential`, `runc`, or `none`).
    pub default_profile: String,
    /// `standard` VM runtime image and dm-verity workspace disk catalog.
    #[serde(default)]
    pub standard: Option<StandardRuntimeConfig>,
    /// Optional configuration enabling Codewire's own `pod-runtime` Cloud
    /// Hypervisor AMD SEV-SNP confidential sandbox path (`For #76`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidential: Option<ConfidentialPodRuntimeConfig>,
    /// Shared warm-pool budget and configured pool entries.
    #[serde(default)]
    pub warm_pool: Option<WarmPoolJsonConfig>,
}

/// Configuration for the `confidential` SEV-SNP `pod-runtime` path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfidentialPodRuntimeConfig {
    /// 64-character lowercase hex SHA-256 of the sealed `CWRUNTM1` runtime
    /// catalog baked into `standard.runtime_image`, measured into `init_data`.
    pub cw_runtime_catalog_sha256: String,
}

/// Configuration for the `standard` VM runtime profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandardRuntimeConfig {
    /// Digest-pinned `pod-runtime` container image (`<ref>@sha256:<64 hex>`).
    pub runtime_image: String,
    /// Published dm-verity workspace disks keyed by `workspace_image`.
    pub workspace_disks: Vec<WorkspaceDiskConfig>,
    /// Allow arbitrary Linux OCI images not listed in `workspace_disks` to run
    /// on `standard` via Phase 1 isolated in-Pod pull (`CODEWIRE_IMAGE_SOURCE=oci-pull`).
    /// Defaults to `false` until cluster admission policies admit `oci-pull` Pods.
    #[serde(default)]
    pub allow_arbitrary_images: bool,
}

/// One published dm-verity disk entry for a `standard` workspace image.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceDiskConfig {
    /// Digest-pinned workspace image the disk was built from.
    pub workspace_image: String,
    /// Digest-pinned OCI image carrying the published dm-verity disk.
    pub disk_image: String,
    /// 64-character lowercase hex image disk identifier (`CODEWIRE_IMAGE_DISK_ID`).
    pub verity_root_hash: String,
    /// 32-character lowercase hex build id / dm-verity salt (`CODEWIRE_IMAGE_DISK_BUILD_ID`).
    pub verity_salt: String,
    /// Optional 64-character lowercase hex Linux `dm-verity` v1 SHA-256 Merkle
    /// root hash emitted by `workspace-disk.sh append-verity` for measured
    /// confidential guest verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_verity_root_hash: Option<String>,
    /// Optional count of 4 KiB ext4 data blocks preceding the appended
    /// `dm-verity` hash tree (`>= 2`), required whenever `dm_verity_root_hash`
    /// is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dm_verity_data_blocks: Option<u64>,
}

/// Warm-pool budget and pool list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmPoolJsonConfig {
    /// Maximum percentage (1..=100) of each schedulable runtime node all
    /// unclaimed warm pools together may reserve. Defaults to
    /// [`DEFAULT_WARM_POOL_MAX_NODE_PERCENT`].
    #[serde(default)]
    pub max_node_percent: Option<u8>,
    /// Configured warm pools in clamping order.
    #[serde(default)]
    pub pools: Vec<WarmPoolEntryConfig>,
}

/// Supported `warm_pool.pools[].preload` value for pre-warming headless
/// Chromium before a `standard` warm-pool VM pauses (#7566).
pub const WARM_POOL_PRELOAD_BROWSER: &str = "browser";

/// One warm pool's exact workspace shape, member count, optional runtime
/// profile override, and optional workload preload mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmPoolEntryConfig {
    pub cpu_millicores: i64,
    pub memory_mib: i64,
    pub disk_gib: i64,
    pub members: i32,
    /// Optional runtime profile override for this pool; omitted inherits
    /// [`SandboxRuntimeConfig::default_profile`].
    #[serde(default)]
    pub profile: Option<String>,
    /// Optional workload preload mode (`"browser"` on `standard` direct warm
    /// pools; omitted for normal shared Sandbox pools).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preload: Option<String>,
}

impl WarmPoolEntryConfig {
    /// Exact workspace shape for this pool entry.
    pub fn shape(&self) -> WorkspaceShape {
        WorkspaceShape {
            cpu_millicores: self.cpu_millicores,
            memory_mib: self.memory_mib,
            disk_gib: self.disk_gib,
        }
    }
}

/// One resolved warm pool entry consumed by the warm-pool reconciler and
/// create router, unified across JSON and legacy env var sources.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedWarmPool {
    pub configured: ConfiguredShape,
    /// Optional runtime profile override; `None` inherits the deployment's
    /// default runtime profile.
    pub profile: Option<String>,
    /// Whether members of this pool pre-warm headless Chromium before pausing
    /// (`preload: "browser"`, #7566).
    pub prewarm_browser: bool,
}

/// Resolved warm-pool configuration consumed by the warm-pool reconciler and
/// create router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedWarmPools {
    pub max_node_percent: u8,
    pub pools: Vec<ResolvedWarmPool>,
}

impl SandboxRuntimeConfig {
    /// Parse and validate a JSON configuration string using the active
    /// `CODEWIRE_DIRECT_WARM_POOL` setting.
    pub fn parse_json(raw: &str) -> Result<Self, RuntimeConfigError> {
        Self::parse_json_with_direct_pool(
            raw,
            crate::sandbox::direct_pool::direct_warm_pool_enabled(),
        )
    }

    /// Parse and validate a JSON configuration string with explicit direct
    /// warm-pool mode.
    pub fn parse_json_with_direct_pool(
        raw: &str,
        direct_warm_pool: bool,
    ) -> Result<Self, RuntimeConfigError> {
        let config: Self = serde_json::from_str(raw)?;
        config.validate_with_direct_pool(direct_warm_pool)?;
        Ok(config)
    }

    /// Load and validate from [`SANDBOX_RUNTIME_CONFIG_JSON_ENV`] or
    /// [`SANDBOX_RUNTIME_CONFIG_FILE_ENV`]. Returns `Ok(None)` when neither is
    /// set (or both are empty/whitespace), signaling callers to use the legacy
    /// `SANDBOX_*` environment variables.
    pub fn from_env() -> Result<Option<Self>, RuntimeConfigError> {
        Self::from_env_with(|name| std::env::var(name).ok())
    }

    /// Load and validate using a custom environment lookup (for tests).
    pub fn from_env_with(
        getenv: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>, RuntimeConfigError> {
        let read = |name: &str| {
            getenv(name)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        match (
            read(SANDBOX_RUNTIME_CONFIG_JSON_ENV),
            read(SANDBOX_RUNTIME_CONFIG_FILE_ENV),
        ) {
            (None, None) => Ok(None),
            (Some(_), Some(_)) => Err(RuntimeConfigError::BothJsonAndFileSet),
            (Some(json), None) => Self::parse_json(&json).map(Some),
            (None, Some(path)) => {
                let raw = std::fs::read_to_string(&path).map_err(|source| {
                    RuntimeConfigError::ReadFile {
                        path: path.clone(),
                        source,
                    }
                })?;
                if raw.trim().is_empty() {
                    return Err(RuntimeConfigError::EmptyFile { path });
                }
                Self::parse_json(&raw).map(Some)
            }
        }
    }

    /// Build the validated [`StandardRuntime`] with systemd repository
    /// classification, or `Ok(None)` if `standard` is not configured.
    ///
    /// Re-validates the `standard` section so programmatically constructed or
    /// mutated [`SandboxRuntimeConfig`] values cannot panic.
    pub fn standard_runtime(
        &self,
        images: &RuntimeImages,
    ) -> Result<Option<StandardRuntime>, RuntimeConfigError> {
        let Some(standard) = self.standard.as_ref() else {
            return Ok(None);
        };
        let parsed =
            StandardRuntime::from_config(&standard.runtime_image, &standard.workspace_disks)
                .map_err(RuntimeConfigError::Validation)?
                .with_arbitrary_images(standard.allow_arbitrary_images);
        Ok(Some(parsed.with_systemd_repository(images)))
    }

    /// Measured `CWRUNTM1` catalog SHA-256 for confidential SEV-SNP
    /// `pod-runtime` sandboxes, or `None` when the legacy Kata path is active.
    pub fn confidential_cw_runtime_catalog_sha256(&self) -> Option<&str> {
        self.confidential
            .as_ref()
            .map(|cfg| cfg.cw_runtime_catalog_sha256.trim())
            .filter(|sha| !sha.is_empty())
    }

    /// Whether any warm-pool entry is configured.
    pub fn has_warm_pools(&self) -> bool {
        self.warm_pool
            .as_ref()
            .is_some_and(|wp| !wp.pools.is_empty())
    }

    /// Resolved warm pools and node reservation ceiling, or `None` when no
    /// warm pools are configured.
    pub fn resolved_warm_pools(&self) -> Option<ResolvedWarmPools> {
        let wp = self.warm_pool.as_ref()?;
        if wp.pools.is_empty() {
            return None;
        }
        let max_node_percent = wp
            .max_node_percent
            .unwrap_or(DEFAULT_WARM_POOL_MAX_NODE_PERCENT);
        let pools = wp
            .pools
            .iter()
            .map(|entry| ResolvedWarmPool {
                configured: ConfiguredShape {
                    shape: entry.shape(),
                    members: entry.members,
                },
                profile: entry.profile.clone(),
                prewarm_browser: entry.preload.as_deref() == Some(WARM_POOL_PRELOAD_BROWSER),
            })
            .collect();
        Some(ResolvedWarmPools {
            max_node_percent,
            pools,
        })
    }

    /// Validate all invariants of this configuration.
    pub fn validate(&self) -> Result<(), RuntimeConfigError> {
        self.validate_with_direct_pool(crate::sandbox::direct_pool::direct_warm_pool_enabled())
    }

    fn validate_with_direct_pool(&self, direct_warm_pool: bool) -> Result<(), RuntimeConfigError> {
        if self.default_profile == RUNTIME_PROFILE_COMMODITY {
            return Err(RuntimeConfigError::Validation(
                "default_profile \"commodity\" is retired (#7506); supported profiles are \
                 standard, gvisor, and confidential"
                    .to_owned(),
            ));
        }
        if !is_known_profile(&self.default_profile) {
            return Err(RuntimeConfigError::Validation(format!(
                "default_profile {:?} must be one of {RUNTIME_PROFILE_STANDARD}, \
                 {RUNTIME_PROFILE_GVISOR}, {RUNTIME_PROFILE_CONFIDENTIAL}, \
                 {RUNTIME_PROFILE_RUNC}, or {RUNTIME_PROFILE_NONE}",
                self.default_profile
            )));
        }
        if let Some(standard) = &self.standard {
            StandardRuntime::from_config(&standard.runtime_image, &standard.workspace_disks)
                .map_err(RuntimeConfigError::Validation)?;
        } else if self.default_profile == RUNTIME_PROFILE_STANDARD {
            return Err(RuntimeConfigError::Validation(
                "default_profile is \"standard\" but \"standard\" configuration is missing"
                    .to_owned(),
            ));
        }
        if let Some(confidential) = &self.confidential {
            if self.standard.is_none() {
                return Err(RuntimeConfigError::Validation(
                    "\"confidential\" pod-runtime configuration requires \"standard\" configuration"
                        .to_owned(),
                ));
            }
            let sha = confidential.cw_runtime_catalog_sha256.trim();
            if sha.len() != 64
                || !sha
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            {
                return Err(RuntimeConfigError::Validation(
                    "confidential.cw_runtime_catalog_sha256 must be 64 lowercase hex characters"
                        .to_owned(),
                ));
            }
        }
        if let Some(warm_pool) = &self.warm_pool {
            if let Some(percent) = warm_pool.max_node_percent
                && !(1..=100).contains(&percent)
            {
                return Err(RuntimeConfigError::Validation(format!(
                    "warm_pool.max_node_percent must be from 1 to 100, got {percent}"
                )));
            }
            let max_members = if direct_warm_pool {
                crate::sandbox::direct_pool::MAX_DIRECT_POOL_MEMBERS
            } else {
                MAX_POOL_MEMBERS
            };
            let mut seen_shapes: BTreeSet<WorkspaceShape> = BTreeSet::new();
            let mut seen_pools: BTreeSet<(WorkspaceShape, &str, Option<&str>)> = BTreeSet::new();
            for (index, pool) in warm_pool.pools.iter().enumerate() {
                let entry_num = index + 1;
                for (name, value) in [
                    ("cpu_millicores", pool.cpu_millicores),
                    ("memory_mib", pool.memory_mib),
                    ("disk_gib", pool.disk_gib),
                ] {
                    if !(1..=i64::from(i32::MAX)).contains(&value) {
                        return Err(RuntimeConfigError::Validation(format!(
                            "warm_pool.pools[{entry_num}].{name} must be positive and fit in i32, got {value}"
                        )));
                    }
                }
                if !(0..=max_members).contains(&pool.members) {
                    return Err(RuntimeConfigError::Validation(format!(
                        "warm_pool.pools[{entry_num}].members must be 0..={max_members}, got {}",
                        pool.members
                    )));
                }
                let effective_profile = match pool.profile.as_deref() {
                    Some(RUNTIME_PROFILE_COMMODITY) => {
                        return Err(RuntimeConfigError::Validation(format!(
                            "warm_pool.pools[{entry_num}].profile \"commodity\" is retired (#7506); \
                             supported warm-pool profiles are standard and gvisor"
                        )));
                    }
                    Some(profile) => {
                        if !is_known_profile(profile) {
                            return Err(RuntimeConfigError::Validation(format!(
                                "warm_pool.pools[{entry_num}].profile {:?} is not a supported runtime profile",
                                profile
                            )));
                        }
                        profile
                    }
                    None => self.default_profile.as_str(),
                };
                if effective_profile == RUNTIME_PROFILE_CONFIDENTIAL {
                    return Err(RuntimeConfigError::Validation(format!(
                        "warm_pool.pools[{entry_num}] resolves to confidential; confidential workspaces are never pooled"
                    )));
                }
                if effective_profile == RUNTIME_PROFILE_STANDARD && self.standard.is_none() {
                    return Err(RuntimeConfigError::Validation(format!(
                        "warm_pool.pools[{entry_num}] uses profile \"standard\" but \"standard\" configuration is missing"
                    )));
                }
                let preload = match pool.preload.as_deref() {
                    None => None,
                    Some(WARM_POOL_PRELOAD_BROWSER) => {
                        if !direct_warm_pool {
                            return Err(RuntimeConfigError::Validation(format!(
                                "warm_pool.pools[{entry_num}].preload \"browser\" requires CODEWIRE_DIRECT_WARM_POOL=true"
                            )));
                        }
                        if effective_profile != RUNTIME_PROFILE_STANDARD {
                            return Err(RuntimeConfigError::Validation(format!(
                                "warm_pool.pools[{entry_num}].preload \"browser\" is only supported on profile \"standard\", got {effective_profile:?}"
                            )));
                        }
                        Some(WARM_POOL_PRELOAD_BROWSER)
                    }
                    Some(other) => {
                        return Err(RuntimeConfigError::Validation(format!(
                            "warm_pool.pools[{entry_num}].preload {other:?} is not supported (expected {WARM_POOL_PRELOAD_BROWSER:?})"
                        )));
                    }
                };
                if direct_warm_pool {
                    if !seen_pools.insert((pool.shape(), effective_profile, preload)) {
                        return Err(RuntimeConfigError::Validation(format!(
                            "warm_pool.pools[{entry_num}] duplicates an earlier (shape, profile, preload)"
                        )));
                    }
                } else if !seen_shapes.insert(pool.shape()) {
                    return Err(RuntimeConfigError::Validation(format!(
                        "warm_pool.pools[{entry_num}] duplicates an earlier shape"
                    )));
                }
            }
        }
        Ok(())
    }
}

fn is_known_profile(profile: &str) -> bool {
    matches!(
        profile,
        RUNTIME_PROFILE_CONFIDENTIAL
            | RUNTIME_PROFILE_STANDARD
            | RUNTIME_PROFILE_GVISOR
            | RUNTIME_PROFILE_RUNC
            | RUNTIME_PROFILE_NONE
    )
}

#[cfg(test)]
#[path = "runtime_config_tests.rs"]
mod tests;
