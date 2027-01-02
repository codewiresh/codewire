//! Control-plane capability token minting and feature-flag configuration for
//! [`super::MetalDriver`] (#9266).

use anyhow::{Context as _, anyhow, bail};
use codewire_metal_types::capability::{
    CapabilityAudience, CapabilityAuthority, CapabilityIssueParams, CapabilityScope,
    CapabilityVerifier, DEFAULT_CAPABILITY_TTL_SECS, MAX_CAPABILITY_TTL_SECS,
    MintedCapabilityToken,
};
use codewire_metal_types::types::VmRecord;
use zeroize::Zeroize as _;

use super::MetalDriver;

/// Feature flag enabling short-lived Ed25519 capability tokens on `MetalDriver`
/// tunnel opens (`POST /v1/vms/{vm_id}/tunnel/{target}` and
/// `GET /v1/vms/{vm_id}/connect/{target}`). Defaults to `false` for safe,
/// backwards-compatible rollout.
pub const CW_METAL_CAPABILITY_TOKENS_ENV: &str = "CW_METAL_CAPABILITY_TOKENS";

/// Optional path to a file containing the 64-char hex Ed25519 signing seed for
/// data-plane capability tokens. Mutually exclusive with
/// [`CW_METAL_CAPABILITY_SIGNING_SEED_HEX_ENV`]. When unset, `MetalDriver`
/// derives a domain-separated [`CapabilityAuthority`] from its
/// `EpochAuthority`.
pub const CW_METAL_CAPABILITY_SIGNING_SEED_FILE_ENV: &str = "CW_METAL_CAPABILITY_SIGNING_SEED_FILE";

/// Optional inline 64-char hex Ed25519 signing seed for data-plane capability
/// tokens. Mutually exclusive with [`CW_METAL_CAPABILITY_SIGNING_SEED_FILE_ENV`].
pub const CW_METAL_CAPABILITY_SIGNING_SEED_HEX_ENV: &str = "CW_METAL_CAPABILITY_SIGNING_SEED_HEX";

/// Optional lifetime in seconds (`1..=60`) for minted data-plane capability
/// tokens (defaults to `60`).
pub const CW_METAL_CAPABILITY_TTL_SECS_ENV: &str = "CW_METAL_CAPABILITY_TTL_SECS";

/// Parsed capability-token minting configuration for [`MetalDriver`].
#[derive(Clone, Debug)]
pub struct CapabilityMintConfig {
    pub enabled: bool,
    pub authority: Option<CapabilityAuthority>,
    pub ttl_secs: i64,
}

impl Default for CapabilityMintConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            authority: None,
            ttl_secs: DEFAULT_CAPABILITY_TTL_SECS,
        }
    }
}

impl CapabilityMintConfig {
    /// Load capability minting config from process environment variables.
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_env_lookup(|key| std::env::var(key).ok())
    }

    /// Pure environment parser for unit testing without mutating process env.
    pub fn from_env_lookup<F>(get: F) -> anyhow::Result<Self>
    where
        F: Fn(&str) -> Option<String>,
    {
        let enabled = match get(CW_METAL_CAPABILITY_TOKENS_ENV) {
            Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                "" | "false" | "0" => false,
                "true" | "1" => true,
                other => bail!("{CW_METAL_CAPABILITY_TOKENS_ENV}: invalid boolean value {other:?}"),
            },
            None => false,
        };

        let ttl_secs = match get(CW_METAL_CAPABILITY_TTL_SECS_ENV) {
            Some(raw) if !raw.trim().is_empty() => {
                let parsed: i64 = raw.trim().parse().with_context(|| {
                    format!("{CW_METAL_CAPABILITY_TTL_SECS_ENV} must be an integer in 1..={MAX_CAPABILITY_TTL_SECS}")
                })?;
                anyhow::ensure!(
                    (1..=MAX_CAPABILITY_TTL_SECS).contains(&parsed),
                    "{CW_METAL_CAPABILITY_TTL_SECS_ENV} must be in 1..={MAX_CAPABILITY_TTL_SECS}"
                );
                parsed
            }
            _ => DEFAULT_CAPABILITY_TTL_SECS,
        };

        let authority = load_capability_authority_from_env_lookup(&get)?;
        Ok(Self {
            enabled,
            authority,
            ttl_secs,
        })
    }
}

fn load_capability_authority_from_env_lookup<F>(
    get: &F,
) -> anyhow::Result<Option<CapabilityAuthority>>
where
    F: Fn(&str) -> Option<String>,
{
    let seed_file = get(CW_METAL_CAPABILITY_SIGNING_SEED_FILE_ENV)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());
    let mut seed_hex = get(CW_METAL_CAPABILITY_SIGNING_SEED_HEX_ENV)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty());

    if seed_file.is_some() && seed_hex.is_some() {
        if let Some(hex) = &mut seed_hex {
            hex.zeroize();
        }
        bail!(
            "{CW_METAL_CAPABILITY_SIGNING_SEED_FILE_ENV} and {CW_METAL_CAPABILITY_SIGNING_SEED_HEX_ENV} are mutually exclusive"
        );
    }

    if let Some(path) = seed_file {
        let mut raw = std::fs::read_to_string(&path).with_context(|| {
            format!("read {CW_METAL_CAPABILITY_SIGNING_SEED_FILE_ENV} at {path:?}")
        })?;
        let parsed = CapabilityAuthority::from_seed_hex(raw.trim()).with_context(|| {
            format!("parse {CW_METAL_CAPABILITY_SIGNING_SEED_FILE_ENV} at {path:?}")
        });
        raw.zeroize();
        return Ok(Some(parsed?));
    }

    if let Some(mut hex) = seed_hex {
        let parsed = CapabilityAuthority::from_seed_hex(hex.trim())
            .with_context(|| format!("parse {CW_METAL_CAPABILITY_SIGNING_SEED_HEX_ENV}"));
        hex.zeroize();
        return Ok(Some(parsed?));
    }

    Ok(None)
}

/// Signed capability token and routing coordinates for opening a direct
/// Edge-to-Node or control-plane guest vsock tunnel on a specific worker node.
#[derive(Clone, Debug)]
pub struct MintedTunnelCapability {
    pub node_name: String,
    pub worker_base_url: String,
    pub vm_id: String,
    pub environment_id: String,
    pub organization_id: String,
    pub scope: CapabilityScope,
    pub token: MintedCapabilityToken,
}

impl MetalDriver {
    /// Override the Ed25519 [`CapabilityAuthority`] used to mint short-lived
    /// data-plane capability tokens.
    pub fn with_capability_authority(mut self, authority: CapabilityAuthority) -> Self {
        self.capability_authority = authority;
        self
    }

    /// Enable or disable attaching short-lived signed capability tokens to
    /// `MetalDriver` tunnel opens (`CW_METAL_CAPABILITY_TOKENS`).
    pub fn with_capability_tokens_enabled(mut self, enabled: bool) -> Self {
        self.capability_tokens_enabled = enabled;
        self
    }

    /// Return whether `MetalDriver` attaches signed capability tokens on
    /// tunnel opens.
    pub fn capability_tokens_enabled(&self) -> bool {
        self.capability_tokens_enabled
    }

    /// Export the public-key-only [`CapabilityVerifier`] matching this driver's
    /// signing authority.
    pub fn capability_verifier(&self) -> CapabilityVerifier {
        self.capability_authority.verifier()
    }

    /// Mint a short-lived (`<= 60 s`) Ed25519 capability token directly from an
    /// already-known [`VmRecord`] with zero network RTT.
    pub fn mint_capability_for_record(
        &self,
        record: &VmRecord,
        scope: CapabilityScope,
        single_use: bool,
    ) -> anyhow::Result<MintedTunnelCapability> {
        anyhow::ensure!(
            !record.confidential,
            "direct data-plane capability tokens are disabled for confidential SEV-SNP VMs; use guest-terminated WireGuard tailnet"
        );
        let ep = self.endpoints.get(&record.node_name).ok_or_else(|| {
            anyhow!(
                "metal worker node {:?} is not active for VM {}",
                record.node_name,
                record.vm_id
            )
        })?;
        let epoch = self
            .authoritative_epoch_for(&record.vm_id)
            .unwrap_or(record.migration_epoch)
            .max(record.migration_epoch)
            .max(1);
        let now_unix_secs = time::OffsetDateTime::now_utc().unix_timestamp();
        let token = self
            .capability_authority
            .mint(CapabilityIssueParams {
                org_id: record.organization_id.clone(),
                environment_id: record.environment_id.clone(),
                vm_id: record.vm_id.clone(),
                node_id: record.node_name.clone(),
                scope,
                aud: CapabilityAudience::MetalWorkerDataPlane,
                migration_epoch: epoch,
                now_unix_secs,
                ttl_secs: self.capability_ttl_secs,
                single_use,
            })
            .context("mint data-plane capability token")?;
        Ok(MintedTunnelCapability {
            node_name: record.node_name.clone(),
            worker_base_url: ep.base_url,
            vm_id: record.vm_id.clone(),
            environment_id: record.environment_id.clone(),
            organization_id: record.organization_id.clone(),
            scope,
            token,
        })
    }

    /// Mint a short-lived (`<= 60 s`) capability token for an authorized
    /// `(org_id, environment_id, scope)` tuple. Reuses the warm local
    /// `verified_claims` cache (zero network RTT) and falls back to `find_vm`
    /// only on cold cache miss. Strictly verifies tenant `org_id` ownership
    /// before minting.
    pub async fn mint_data_plane_capability(
        &self,
        org_id: &str,
        environment_id: &str,
        scope: CapabilityScope,
        single_use: bool,
    ) -> anyhow::Result<MintedTunnelCapability> {
        let cached_vm_id = self
            .env_vm_index
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(environment_id)
            .cloned()
            .unwrap_or_else(|| Self::vm_id_for_env(environment_id));
        let record = if let Some((cached, _)) = self.lookup_verified_claim(&cached_vm_id) {
            cached
        } else {
            let vm_id = self.resolve_vm_id_for_env(environment_id).await;
            let (_, live) = self
                .find_vm(&vm_id)
                .await?
                .ok_or_else(|| anyhow!("metal VM {vm_id} not found"))?;
            let _ = self.update_verified_claim_from_live(&live);
            live
        };
        anyhow::ensure!(
            codewire_metal_types::capability::constant_time_str_eq(&record.organization_id, org_id),
            "organization mismatch minting capability token for VM {}",
            record.vm_id
        );
        anyhow::ensure!(
            codewire_metal_types::capability::constant_time_str_eq(
                &record.environment_id,
                environment_id
            ),
            "environment mismatch minting capability token for VM {}",
            record.vm_id
        );
        self.mint_capability_for_record(&record, scope, single_use)
    }

    /// Resolve an optional `X-Codewire-Capability-Token` header value for a
    /// `MetalDriver` tunnel request when `CW_METAL_CAPABILITY_TOKENS` is
    /// enabled. Returns `Ok(None)` when disabled or for control-plane health
    /// `daemon` tunnels on confidential SEV-SNP VMs.
    pub(super) async fn resolve_tunnel_capability_header(
        &self,
        node_name: &str,
        vm_id: &str,
        target: &str,
    ) -> anyhow::Result<Option<String>> {
        if !self.capability_tokens_enabled {
            return Ok(None);
        }
        let Some(scope) = CapabilityScope::for_tunnel_target(target) else {
            return Ok(None);
        };
        let record = match self.lookup_verified_claim(vm_id) {
            Some((cached, _)) if cached.node_name == node_name => cached,
            Some(_) => {
                self.invalidate_verified_claim(vm_id);
                let Some((_, live)) = self.find_vm(vm_id).await? else {
                    return Ok(None);
                };
                let _ = self.update_verified_claim_from_live(&live);
                live
            }
            None => {
                let Some((_, live)) = self.find_vm(vm_id).await? else {
                    return Ok(None);
                };
                let _ = self.update_verified_claim_from_live(&live);
                live
            }
        };
        if record.confidential {
            if target == "daemon" {
                return Ok(None);
            }
            bail!(
                "direct data-plane capability tokens are disabled for confidential SEV-SNP VMs; use guest-terminated WireGuard tailnet"
            );
        }
        if record.node_name != node_name {
            bail!(
                "cached VM {vm_id} owner node {:?} does not match target tunnel node {node_name:?}",
                record.node_name
            );
        }
        let minted = self.mint_capability_for_record(&record, scope, false)?;
        Ok(Some(minted.token.into_token()))
    }
}
