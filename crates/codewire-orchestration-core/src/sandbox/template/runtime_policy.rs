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
pub const RUNTIME_PROFILE_NONE: &str = "none";
pub const RUNTIME_PROFILE_RUNC: &str = "runc";
pub const RUNTIME_PROFILE_COMMODITY: &str = "commodity";
pub const RUNTIME_PROFILE_CONFIDENTIAL: &str = "confidential";
/// Codewire's own VM runtime in the Pod (#5602; `SPEC.md` section 4).
pub const RUNTIME_PROFILE_STANDARD: &str = "standard";
/// Organization opt-in, discounted gVisor (`runsc`) runtime profile (#6935).
pub const RUNTIME_PROFILE_GVISOR: &str = "gvisor";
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
pub const KATA_COCO_IMAGE_RESOURCE_TIMEOUT_SECS: u32 = 300;
const KATA_AGENT_LOG_VPORT: u16 = 1025;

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

pub(super) fn uses_kata_policy_init_data(
    opts: &TemplateOpts,
    runtime_spec: &RuntimeProfileSpec,
) -> bool {
    let profile = runtime_spec.profile.as_str();
    (opts.kata_agent_policy_enabled
        && matches!(
            profile,
            RUNTIME_PROFILE_COMMODITY | RUNTIME_PROFILE_CONFIDENTIAL
        ))
        || (opts.kata_coco_init_data_enabled && matches!(profile, RUNTIME_PROFILE_CONFIDENTIAL))
}

pub(super) fn kata_coco_kernel_params_annotation(
    opts: &TemplateOpts,
    runtime_spec: &RuntimeProfileSpec,
) -> Option<String> {
    if runtime_spec.profile != RUNTIME_PROFILE_CONFIDENTIAL || !opts.kata_coco_init_data_enabled {
        return None;
    }
    let kbs_url = kernel_param_value(&opts.kata_coco_kbs_url)?;
    let mut params = Vec::new();
    let auth_uri = opts.kata_coco_image_registry_auth_uri.trim();
    if !auth_uri.is_empty() {
        let auth_uri = kernel_param_value(auth_uri)?;
        params.push(format!("agent.image_registry_auth={auth_uri}"));
    }
    params.push(format!(
        "agent.image_resource_timeout_secs={KATA_COCO_IMAGE_RESOURCE_TIMEOUT_SECS}"
    ));
    // The Pod shares the guest network namespace. Starting api-server-rest
    // would therefore expose its unauthenticated resource and attestation
    // routes to workload containers. The Agent needs AA and CDH only.
    params.push("agent.guest_components_procs=confidential-data-hub".to_string());
    params.push(format!("agent.aa_kbc_params=cc_kbc::{kbs_url}"));
    // runtime-rs already forwards the guest agent's bounded INFO+ log stream
    // from this vsock port. Without the guest listener, CDH failures collapse
    // to a generic ttRPC status before they reach the node's CRI log.
    params.push(format!("agent.log_vport={KATA_AGENT_LOG_VPORT}"));
    Some(params.join(" "))
}

fn kernel_param_value(raw: &str) -> Option<&str> {
    let value = raw.trim();
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        None
    } else {
        Some(value)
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
