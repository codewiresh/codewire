//! Pure sandbox runtime-profile and resource policy.

use super::{
    CONFIDENTIAL_WORKSPACE_STORAGE_CLASS_ENV, DEFAULT_DIND_IMAGE, TemplateOpts,
    WORKSPACE_STORAGE_CLASS_ENV,
};

pub const RUNTIME_CLASS_RUNC: &str = "runc";
pub const RUNTIME_CLASS_COMMODITY: &str = "commodity";
pub const RUNTIME_CLASS_COMMODITY_32G: &str = "commodity-32g";
pub const RUNTIME_CLASS_CONFIDENTIAL: &str = "confidential";
/// The node's ordinary handler, with the Pod overhead of the VM process
/// ([`STANDARD_VMM_CPU_MILLICORES`], [`STANDARD_VMM_MEMORY_MIB`]).
pub const RUNTIME_CLASS_STANDARD: &str = "standard";
/// gVisor (`runsc` user-space Sentry kernel) runtime class (#6935).
pub const RUNTIME_CLASS_GVISOR: &str = "gvisor";
/// Dedicated bare-metal Talos worker (`cw-metal-worker`) runtime class (#8109).
pub const RUNTIME_CLASS_METAL_V2: &str = "metal-v2";
pub const RUNTIME_PROFILE_NONE: &str = "none";
pub const RUNTIME_PROFILE_RUNC: &str = "runc";
pub const RUNTIME_PROFILE_COMMODITY: &str = "commodity";
pub const RUNTIME_PROFILE_CONFIDENTIAL: &str = "confidential";
/// Codewire's own VM runtime in the Pod (#5602; `SPEC.md` section 4).
pub const RUNTIME_PROFILE_STANDARD: &str = "standard";
/// Organization opt-in, discounted gVisor (`runsc`) runtime profile (#6935).
pub const RUNTIME_PROFILE_GVISOR: &str = "gvisor";
/// Organization opt-in bare-metal Talos worker runtime profile (`cw-metal-worker`
/// + `MetalDriver`, #8109). Never enabled by default.
pub const RUNTIME_PROFILE_METAL_V2: &str = "metal-v2";

/// Whether `(runtime_profile, isolation_tier)` supports VM suspend/resume and
/// hibernate/restore. Confidential SEV-SNP sandboxes (including on `metal-v2`)
/// never support VM sleep/hibernate.
pub fn supports_vm_sleep(runtime_profile: &str, isolation_tier: &str) -> bool {
    isolation_tier != RUNTIME_PROFILE_CONFIDENTIAL
        && matches!(
            runtime_profile,
            RUNTIME_PROFILE_STANDARD | RUNTIME_PROFILE_METAL_V2
        )
}
/// Comma-separated list of organization IDs permitted to use `metal-v2` (#8109),
/// or `*` to allow all organizations. Empty by default (disabled for all
/// organizations unless explicitly opted in).
pub const METAL_V2_ALLOWED_ORG_IDS_ENV: &str = "METAL_V2_ALLOWED_ORG_IDS";

#[derive(Clone, Debug, PartialEq, Eq)]
enum MetalV2OrgAllowlist {
    Explicit(std::collections::BTreeSet<String>),
    AllowAll,
}

impl Default for MetalV2OrgAllowlist {
    fn default() -> Self {
        Self::Explicit(std::collections::BTreeSet::new())
    }
}

/// Fail-closed organization allowlist for the `metal-v2` runtime profile (#8109).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetalV2OrgGate {
    allowlist: MetalV2OrgAllowlist,
}

impl MetalV2OrgGate {
    /// Parse a comma-separated allowlist or the explicit `*` wildcard.
    ///
    /// Empty or whitespace-only input produces a closed gate that denies all
    /// organizations. A sole `*` (with optional surrounding whitespace) allows
    /// all non-empty organization IDs. Mixing `*` with other entries, empty
    /// comma-separated segments, or malformed organization tokens fails closed.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self::default());
        }
        if trimmed == "*" {
            return Ok(Self {
                allowlist: MetalV2OrgAllowlist::AllowAll,
            });
        }

        let mut allowed_org_ids = std::collections::BTreeSet::new();
        for segment in trimmed.split(',') {
            let entry = segment.trim();
            if entry.is_empty() {
                return Err(format!(
                    "{METAL_V2_ALLOWED_ORG_IDS_ENV} contains an empty organization entry"
                ));
            }
            if entry == "*" {
                return Err(format!(
                    "{METAL_V2_ALLOWED_ORG_IDS_ENV} wildcard '*' cannot be combined with other entries"
                ));
            }
            if !is_valid_org_id_token(entry) {
                return Err(format!(
                    "{METAL_V2_ALLOWED_ORG_IDS_ENV} contains invalid organization token {entry:?}"
                ));
            }
            allowed_org_ids.insert(entry.to_owned());
        }
        Ok(Self {
            allowlist: MetalV2OrgAllowlist::Explicit(allowed_org_ids),
        })
    }

    pub fn from_env() -> Result<Self, String> {
        match std::env::var(METAL_V2_ALLOWED_ORG_IDS_ENV) {
            Ok(raw) => Self::parse(&raw),
            Err(_) => Ok(Self::default()),
        }
    }

    pub fn is_allowed(&self, organization_id: &str) -> bool {
        if organization_id.trim().is_empty() {
            return false;
        }
        match &self.allowlist {
            MetalV2OrgAllowlist::AllowAll => true,
            MetalV2OrgAllowlist::Explicit(allowed_org_ids) => {
                allowed_org_ids.contains(organization_id)
            }
        }
    }

    pub fn is_allow_all(&self) -> bool {
        matches!(self.allowlist, MetalV2OrgAllowlist::AllowAll)
    }

    pub fn is_empty(&self) -> bool {
        match &self.allowlist {
            MetalV2OrgAllowlist::AllowAll => false,
            MetalV2OrgAllowlist::Explicit(allowed_org_ids) => allowed_org_ids.is_empty(),
        }
    }
}

fn is_valid_org_id_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
/// What a `standard` workspace container's limits hold beyond the user's
/// size: the VM process and the runtime beside the guest. The request stays
/// the user's size, and billing subtracts this from the CPU limit, so a
/// change here changes what every running `standard` Sandbox is billed.
pub const STANDARD_VMM_CPU_MILLICORES: i32 = 1_000;
pub const STANDARD_VMM_MEMORY_MIB: i32 = 1_024;
pub const DOCKER_MODE_PROFILE_DEFAULT: &str = "profile-default";
pub const DOCKER_MODE_NONE: &str = "none";
pub const DOCKER_MODE_LOCAL_DIND_DIRECT: &str = "local-dind-direct";
pub const DOCKER_MODE_GUEST_DIND: &str = "guest-dind";

/// The StorageClass `standard` workspaces using raw Block PVCs claim
/// (`volumeMode: Block`, `ReadWriteMany` for migration cutover,
/// `placementCount: 1` at rest; #8023). Optional at startup.
pub const STANDARD_BLOCK_STORAGE_CLASS_ENV: &str = "SANDBOX_STANDARD_BLOCK_STORAGE_CLASS";

/// Default workspace PVC storage layout for newly created `standard`
/// Sandboxes and warm-pool members (`filesystem` | `block`; defaults to
/// `filesystem` when unset; #8023).
pub const STANDARD_STORAGE_LAYOUT_ENV: &str = "SANDBOX_STANDARD_STORAGE_LAYOUT";

/// Workspace PVC storage layout for `standard` Sandboxes (#8023).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StandardStorageLayout {
    /// Legacy/existing ext4 Filesystem PVC mounted at `/state` containing
    /// `state.raw`.
    #[default]
    Filesystem,
    /// Raw Block PVC (`volumeMode: Block`, `ReadWriteMany`) attached directly
    /// at `/dev/codewire-workspace` without a host filesystem or `state.raw`
    /// wrapper.
    Block,
}

impl StandardStorageLayout {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Filesystem => "filesystem",
            Self::Block => "block",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim() {
            "filesystem" => Ok(Self::Filesystem),
            "block" => Ok(Self::Block),
            other => Err(format!(
                "unsupported standard storage layout {other:?}; expected \"filesystem\" or \"block\""
            )),
        }
    }
}

/// Validates the configured `standard` raw Block workspace StorageClass at
/// startup (`SANDBOX_STANDARD_BLOCK_STORAGE_CLASS`). May be empty when raw
/// Block `standard` Sandboxes are not enabled in this cluster.
pub fn standard_block_storage_class(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.chars().any(char::is_whitespace) {
        return Err(format!(
            "{STANDARD_BLOCK_STORAGE_CLASS_ENV} must be one StorageClass name"
        ));
    }
    Ok(value.to_owned())
}

/// Validates the configured default `standard` workspace storage layout at
/// startup (`SANDBOX_STANDARD_STORAGE_LAYOUT`). Defaults to
/// [`StandardStorageLayout::Filesystem`] when unset or empty; requesting
/// `block` requires a non-empty [`STANDARD_BLOCK_STORAGE_CLASS_ENV`].
pub fn configured_standard_storage_layout(
    raw: Option<&str>,
    block_storage_class: &str,
) -> Result<StandardStorageLayout, String> {
    let layout = match raw.map(str::trim).filter(|s| !s.is_empty()) {
        None => StandardStorageLayout::Filesystem,
        Some(value) => StandardStorageLayout::parse(value)
            .map_err(|err| format!("invalid {STANDARD_STORAGE_LAYOUT_ENV}: {err}"))?,
    };
    if layout == StandardStorageLayout::Block && block_storage_class.trim().is_empty() {
        return Err(format!(
            "{STANDARD_STORAGE_LAYOUT_ENV}=block requires {STANDARD_BLOCK_STORAGE_CLASS_ENV} to be set"
        ));
    }
    Ok(layout)
}

#[derive(Debug, Clone, Default, Eq, PartialEq)]
pub struct RuntimeProfileSpec {
    pub profile: String,
    pub runtime_class_name: String,
    pub docker_mode: String,
}

pub fn runtime_profile_spec(
    profile: &str,
    docker_mode: &str,
    dind_enabled: bool,
) -> RuntimeProfileSpec {
    let profile = profile.trim().to_string();

    RuntimeProfileSpec {
        runtime_class_name: runtime_class_for_profile(&profile),
        docker_mode: resolve_docker_mode(&profile, docker_mode, dind_enabled),
        profile,
    }
}

pub fn validate_managed_runtime_profile(
    spec: &RuntimeProfileSpec,
    allow_diagnostic: bool,
) -> Result<(), String> {
    match spec.profile.as_str() {
        RUNTIME_PROFILE_COMMODITY => Err(
            "the commodity runtime profile is retired (#7506); supported managed profiles are \
             standard, gvisor, and confidential"
                .to_string(),
        ),
        RUNTIME_PROFILE_CONFIDENTIAL => Ok(()),
        // Docker runs inside the VM; the Pod has no Docker container.
        RUNTIME_PROFILE_STANDARD if spec.docker_mode != DOCKER_MODE_NONE => Err(format!(
            "the standard runtime profile runs Docker inside its VM; Docker mode {:?} is not supported",
            spec.docker_mode
        )),
        RUNTIME_PROFILE_STANDARD => Ok(()),
        // gVisor disallows Docker (`docker_mode: none`); any other mode is refused (#6935).
        RUNTIME_PROFILE_GVISOR if spec.docker_mode != DOCKER_MODE_NONE => Err(format!(
            "the gvisor runtime profile does not support Docker; Docker mode {:?} is refused",
            spec.docker_mode
        )),
        RUNTIME_PROFILE_GVISOR => Ok(()),
        // `metal-v2` runs Docker inside the Cloud Hypervisor guest VM (#8109).
        RUNTIME_PROFILE_METAL_V2 if spec.docker_mode != DOCKER_MODE_NONE => Err(format!(
            "the metal-v2 runtime profile runs Docker inside its VM; Docker mode {:?} is not supported",
            spec.docker_mode
        )),
        RUNTIME_PROFILE_METAL_V2 => Ok(()),
        RUNTIME_PROFILE_RUNC | RUNTIME_PROFILE_NONE => {
            if allow_diagnostic {
                Ok(())
            } else {
                Err(format!(
                    "managed sandboxes require an approved runtime profile; {:?} is diagnostic-only",
                    spec.profile
                ))
            }
        }
        "" => Err("managed sandboxes require SANDBOX_RUNTIME_PROFILE".to_string()),
        other => Err(format!(
            "unsupported managed sandbox runtime profile {other:?}"
        )),
    }?;
    match spec.docker_mode.as_str() {
        DOCKER_MODE_NONE | DOCKER_MODE_LOCAL_DIND_DIRECT | DOCKER_MODE_GUEST_DIND => Ok(()),
        other => Err(format!("unsupported managed sandbox Docker mode {other:?}")),
    }
}

/// The commodity RuntimeClasses by the largest workspace memory each takes,
/// in MiB. Kubernetes takes Pod overhead only from the RuntimeClass, and the
/// margin a commodity VM needs grows with its size (#3718), so each tier is
/// its own class; the last one takes any larger workspace. They differ only
/// in overhead.
const COMMODITY_TIERS: [(i64, &str); 2] = [
    (16 * 1024, RUNTIME_CLASS_COMMODITY),
    (i64::MAX, RUNTIME_CLASS_COMMODITY_32G),
];

/// The commodity RuntimeClass of a workspace with `memory_mib` of memory.
pub fn commodity_runtime_class(memory_mib: i64) -> &'static str {
    COMMODITY_TIERS
        .iter()
        .find(|(largest, _)| memory_mib <= *largest)
        .map_or(RUNTIME_CLASS_COMMODITY, |(_, class)| class)
}

/// Whether `runtime_class` is one of the commodity tiers.
pub fn is_commodity_runtime_class(runtime_class: &str) -> bool {
    COMMODITY_TIERS
        .iter()
        .any(|(_, class)| *class == runtime_class)
}

fn runtime_class_for_profile(profile: &str) -> String {
    match profile {
        RUNTIME_PROFILE_NONE => String::new(),
        RUNTIME_PROFILE_RUNC => RUNTIME_CLASS_RUNC.to_string(),
        RUNTIME_PROFILE_COMMODITY => RUNTIME_CLASS_COMMODITY.to_string(),
        RUNTIME_PROFILE_CONFIDENTIAL => RUNTIME_CLASS_CONFIDENTIAL.to_string(),
        RUNTIME_PROFILE_STANDARD => RUNTIME_CLASS_STANDARD.to_string(),
        RUNTIME_PROFILE_GVISOR => RUNTIME_CLASS_GVISOR.to_string(),
        RUNTIME_PROFILE_METAL_V2 => RUNTIME_CLASS_METAL_V2.to_string(),
        _ => profile.to_string(),
    }
}

fn resolve_docker_mode(profile: &str, docker_mode: &str, dind_enabled: bool) -> String {
    let docker_mode = docker_mode.trim();
    if !docker_mode.is_empty() && docker_mode != DOCKER_MODE_PROFILE_DEFAULT {
        return docker_mode.to_string();
    }
    if dind_enabled {
        return DOCKER_MODE_LOCAL_DIND_DIRECT.to_string();
    }
    match profile {
        RUNTIME_PROFILE_COMMODITY | RUNTIME_PROFILE_CONFIDENTIAL => {
            DOCKER_MODE_GUEST_DIND.to_string()
        }
        _ => DOCKER_MODE_NONE.to_string(),
    }
}

/// The StorageClass of this workspace's claim. The create path chooses it
/// per environment: the confidential class for a confidential environment,
/// otherwise the commodity class.
pub(super) fn workspace_storage_class(opts: &TemplateOpts) -> &str {
    opts.workspace_storage_class.trim()
}

/// Validates the configured confidential workspace StorageClass at startup.
/// It may be empty, because only a cluster that serves confidential
/// environments needs one; a confidential environment is then refused before
/// any workload mutation. When set it must be exactly one name.
pub fn confidential_workspace_storage_class(value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.chars().any(char::is_whitespace) {
        return Err(format!(
            "{CONFIDENTIAL_WORKSPACE_STORAGE_CLASS_ENV} must be one StorageClass name"
        ));
    }
    Ok(value.to_owned())
}

/// Validates the configured commodity workspace StorageClass at startup. There
/// is no built-in class: every profile except confidential, which uses
/// [`CONFIDENTIAL_WORKSPACE_STORAGE_CLASS_ENV`] instead, must name one.
pub fn required_workspace_storage_class(profile: &str, value: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() {
        if profile.trim() == RUNTIME_PROFILE_CONFIDENTIAL {
            return Ok(String::new());
        }
        return Err(format!(
            "{WORKSPACE_STORAGE_CLASS_ENV} must name the StorageClass for workspace volumes; \
             it has no default (see docs/CONFIGURATION.md)"
        ));
    }
    if value.chars().any(char::is_whitespace) {
        return Err(format!(
            "{WORKSPACE_STORAGE_CLASS_ENV} must be one StorageClass name"
        ));
    }
    Ok(value.to_owned())
}

/// The DinD data image for a workspace disk: all of it but 2 GiB. A resize
/// re-renders it for the grown disk, and the bootstrap grows the image to it.
pub(crate) fn docker_data_size_gib(disk_gib: i64) -> i64 {
    if disk_gib <= 0 {
        return 8;
    }
    if disk_gib <= 4 {
        return 2;
    }
    disk_gib - 2
}

pub(super) fn dind_memory_limit_gib(memory_mib: i64) -> i64 {
    if memory_mib >= 8192 { 4 } else { 2 }
}

pub(crate) fn dind_image(opts: &TemplateOpts) -> &str {
    let image = opts.dind_image.trim();
    if image.is_empty() {
        DEFAULT_DIND_IMAGE
    } else {
        image
    }
}

#[cfg(test)]
mod tests {
    use super::MetalV2OrgGate;

    #[test]
    fn metal_v2_org_gate_empty_and_default_fail_closed() {
        for gate in [
            MetalV2OrgGate::default(),
            MetalV2OrgGate::parse("").expect("empty input"),
            MetalV2OrgGate::parse("   \t\n ").expect("whitespace-only input"),
        ] {
            assert!(gate.is_empty());
            assert!(!gate.is_allow_all());
            assert!(!gate.is_allowed("org-1"));
            assert!(!gate.is_allowed(""));
            assert!(!gate.is_allowed("   "));
        }
    }

    #[test]
    fn metal_v2_org_gate_wildcard_allows_all_non_empty_orgs() {
        for raw in ["*", " * ", "\t*\n"] {
            let gate = MetalV2OrgGate::parse(raw).expect("sole wildcard");
            assert!(!gate.is_empty());
            assert!(gate.is_allow_all());
            assert!(gate.is_allowed("org-alpha"));
            assert!(gate.is_allowed("550e8400-e29b-41d4-a716-446655440000"));
            assert!(!gate.is_allowed(""));
            assert!(!gate.is_allowed("   "));
        }
    }

    #[test]
    fn metal_v2_org_gate_explicit_allowlist_matches_exact_org_ids() {
        let gate = MetalV2OrgGate::parse(" org-alpha , org_beta-2 , org-alpha ")
            .expect("explicit allowlist");
        assert!(!gate.is_empty());
        assert!(!gate.is_allow_all());
        assert!(gate.is_allowed("org-alpha"));
        assert!(gate.is_allowed("org_beta-2"));
        assert!(!gate.is_allowed("org-gamma"));
        assert!(!gate.is_allowed(""));
        assert!(!gate.is_allowed("   "));
    }

    #[test]
    fn metal_v2_org_gate_rejects_mixed_wildcards_and_malformed_tokens() {
        for invalid in [
            "org-1, *",
            "*, org-1",
            "*, *",
            "*,",
            ",*",
            ",",
            " , ",
            "org-1,",
            ",org-1",
            "org-1,,org-2",
            "*=invalid",
            "org-1, *=invalid",
            "org-*",
            "*org",
            "**",
            "org 1",
            "org=1",
            "org/1",
        ] {
            assert!(
                MetalV2OrgGate::parse(invalid).is_err(),
                "expected {invalid:?} to fail closed"
            );
        }
    }
}
