//! Agent-sandbox CRD identifiers and CR renderers.
//!
//! The Rust renderer owns these live CR shapes. Checked-in fixtures under
//! `tests/fixtures/sandbox` pin the serialized output by value (`crate::test_golden`; regenerate
//! them with `CODEWIRE_BLESS_GOLDENS=1`).

pub mod client;
pub mod daemon_exec;
pub mod direct_pool;
pub mod exec;
pub mod host_keys;
pub mod image_cache;
pub mod runtime_config;
pub mod runtime_images;
pub mod sidecar;
pub mod snapshots;
pub mod standard_move;
pub mod systemd_workspace;
pub mod template;
pub mod warm_pool;

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

/// CRD coordinates, mirroring `sandbox.SandboxGVR` et al.
pub const SANDBOX_GROUP: &str = "agents.x-k8s.io";
pub const EXTENSIONS_GROUP: &str = "extensions.agents.x-k8s.io";
pub const CRD_VERSION: &str = "v1beta1";
pub const EXTENSIONS_API_VERSION: &str = "extensions.agents.x-k8s.io/v1beta1";

/// Labels, mirroring `sandbox.LabelEnvID` / `LabelOrgID` / `LabelType`.
pub const LABEL_ENV_ID: &str = "codewire.sh/environment-id";
pub const LABEL_ORG_ID: &str = "codewire.sh/org-id";
pub const LABEL_TYPE: &str = "codewire.sh/type";

/// Direct warm-Pod pool label, static NetworkPolicy names, and claim prefix (#7060, #7140).
pub const DIRECT_WARM_POOL_LABEL: &str = "codewire.sh/direct-warm-pool";
/// Low-cardinality boolean marker (`"true"`) stamped on claimed direct Pods
/// alongside the per-environment identity labels so `cw-direct-warm-claimed`
/// and `cw-live-migration` can select claimed Pods without depending on
/// per-sandbox UUID `codewire.sh/environment-id` in CNI identities (#7838).
pub const LABEL_CLAIMED: &str = "codewire.sh/claimed";
pub const RUNTIME_PROFILE_LABEL: &str = "codewire.sh/runtime-profile";
/// Label gating a `standard` raw Block live-migration target Pod in the
/// `codewire-orchestration-direct-warm-pool` VAP and `cw-live-migration`
/// NetworkPolicy (#8023).
pub const MIGRATION_TARGET_LABEL: &str = "codewire.sh/migration-target";
pub const DIRECT_WARM_POOL_NETWORK_POLICY: &str = "cw-direct-warm-pool";
pub const DIRECT_WARM_CLAIMED_NETWORK_POLICY: &str = "cw-direct-warm-claimed";
pub const DIRECT_WARM_CLAIMED_GVISOR_NETWORK_POLICY: &str = "cw-direct-warm-claimed-gvisor";
pub const CONFIDENTIAL_CLAIMED_NETWORK_POLICY: &str = "cw-confidential-claimed";
pub const LIVE_MIGRATION_NETWORK_POLICY: &str = "cw-live-migration";
pub const DIRECT_CLAIM_PREFIX: &str = "direct-";

const DELETION_PROTECTION_FINALIZER: &str = "codewire.sh/deletion-protection";

/// The published workspace digest at this deployment's configured repository
/// ([`runtime_images`]): the image a Sandbox runs when it chooses none.
pub fn canonical_workspace_runtime_image() -> &'static str {
    runtime_images::configured().workspace_image()
}

/// The canonical workspace digest at its public GHCR mirror, which cw and
/// the dashboard send. It and the earlier published digests older clients or
/// stored presets still send all resolve to
/// [`canonical_workspace_runtime_image`].
pub const PUBLIC_CANONICAL_WORKSPACE_RUNTIME_IMAGE: &str = codewire_workspace_image::PUBLIC_IMAGE;

/// Mirrors `sandbox.IsCanonicalWorkspaceRuntimeImage`.
pub fn is_canonical_workspace_runtime_image(image_ref: &str) -> bool {
    runtime_images::configured().is_canonical_workspace(image_ref)
}

/// Mirrors `sandbox.CanonicalWorkspaceRuntimeTemplateName`.
pub const CANONICAL_WORKSPACE_RUNTIME_TEMPLATE_NAME: &str = "workspace";

/// Mirrors `sandbox.EnvironmentTemplateName`: base + "-" + envID,
/// base truncated so the whole name fits the 253-char k8s limit.
pub fn environment_template_name(base: &str, env_id: &str) -> String {
    const MAX_LEN: usize = 253;
    let suffix_len = 1 + env_id.len();
    let base = if base.len() + suffix_len > MAX_LEN {
        &base[..MAX_LEN - suffix_len]
    } else {
        base
    };
    format!("{base}-{env_id}")
}

pub fn truncate_kubernetes_name(name: &str) -> String {
    const MAX_LEN: usize = 63;
    let truncated = if name.len() > MAX_LEN {
        name[..MAX_LEN].to_string()
    } else {
        name.to_string()
    };
    truncated.trim_end_matches(['-', '.']).to_string()
}

/// Derive the zero-replica pool used by one per-environment template.
///
/// Short names remain readable. Long template references need a digest suffix:
/// truncating only from the right can discard the environment
/// UUID and make cleanup for one environment delete another environment's
/// pool.
pub fn shadow_warm_pool_name(template_ref: &str) -> String {
    const PREFIX: &str = "shadow-pool-";
    const MAX_LEN: usize = 63;
    const HASH_BYTES: usize = 16;

    let full_name = format!("{PREFIX}{template_ref}");
    if full_name.len() <= MAX_LEN {
        return full_name;
    }

    let suffix = sha256_hex_prefix(template_ref.as_bytes(), HASH_BYTES);
    let stem_len = MAX_LEN - PREFIX.len() - 1 - suffix.len();
    let stem = truncate_kubernetes_name(&template_ref[..stem_len]);
    format!("{PREFIX}{stem}-{suffix}")
}

fn sha256_hex_prefix(input: &[u8], bytes: usize) -> String {
    let digest = Sha256::digest(input);
    let mut hex = String::with_capacity(bytes * 2);
    for b in digest.iter().take(bytes) {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

/// Unsigned workspace binding inputs passed from `try_metal_v2_inline_create`
/// into `MetalDriver::claim_with_details` so `MetalDriver` can sign a
/// `SignedInlineBinding` bound to the per-VM `daemon_token` and carry it over
/// `HostedMessage::Tokens` (#8109).
#[derive(Clone)]
pub struct InlineBindingSpec {
    pub pod_uid: String,
    pub daemon_credential: String,
    pub projection_selection_sha256: String,
    pub managed_credential_clients: String,
    pub working_directory: String,
    pub server_url: String,
    pub interception: bool,
    pub has_defaults: bool,
    pub defaults_environment: std::collections::BTreeMap<String, String>,
    pub git_email: Option<String>,
    pub git_name: Option<String>,
}

impl std::fmt::Debug for InlineBindingSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InlineBindingSpec")
            .field("pod_uid", &self.pod_uid)
            .field("daemon_credential", &"[REDACTED]")
            .field(
                "projection_selection_sha256",
                &self.projection_selection_sha256,
            )
            .field(
                "managed_credential_clients",
                &self.managed_credential_clients,
            )
            .field("working_directory", &self.working_directory)
            .field("server_url", &self.server_url)
            .field("interception", &self.interception)
            .field("has_defaults", &self.has_defaults)
            .field("defaults_environment_len", &self.defaults_environment.len())
            .field("has_git_identity", &self.git_email.is_some())
            .finish()
    }
}

impl Drop for InlineBindingSpec {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.daemon_credential);
    }
}

pub use codewire_metal_types::types::VmmBackend;

/// Inputs for one environment-scoped SandboxClaim.
#[derive(Debug, Clone, Default)]
pub struct ClaimOpts {
    pub environment_id: String,
    pub org_id: String,
    /// Existing Temporal operation authority; never a separate runtime counter.
    pub operation_generation: i64,
    /// Name of the SandboxTemplate CR in k8s.
    pub template_ref: String,
    /// Name of the SandboxWarmPool CR in k8s.
    pub warm_pool_ref: String,
    /// Per-container env overrides.
    pub env_overrides: BTreeMap<String, BTreeMap<String, String>>,
    /// Labels propagated onto the Sandbox Pod through additionalPodMetadata.
    pub additional_pod_labels: BTreeMap<String, String>,
    pub cpu_millicores: i64,
    pub memory_mib: i64,
    pub disk_gib: i64,
    /// When `true`, the sandbox requested dedicated 1:1 CPU allocation and must
    /// not receive burstable vCPU headroom on `metal-v2`.
    pub dedicated_cpu: bool,
    /// When `true`, enable opt-in nested KVM (`--cpus ...,nested=on` and
    /// `/dev/kvm`) on non-confidential `metal-v2` sandboxes for an explicitly
    /// opted-in organization. Strictly `false` by default.
    pub nested_kvm: bool,
    /// Optional arbitrary OCI image reference for `metal-v2` custom-image
    /// sandboxes (`None` boots the node's baked default `systemd` image).
    pub image_ref: Option<String>,
    /// Optional explicit Kubernetes `SandboxClaim` name (used by in-place
    /// checkpoint restore to stage `sandbox-<env_id>-r<gen>` alongside the
    /// untouched prior incarnation, #6819). Defaults to `claim_name(&environment_id)`.
    pub claim_name_override: Option<String>,
    /// Optional pre-allocated `claim_uid` / `pod_uid` for `metal-v2` inline
    /// snapshot/fork restores where `sandbox_workspace_bindings` is committed
    /// before `POST /v1/vms` so the guest's `BindWorkspace` succeeds on attempt #1.
    pub claim_uid_override: Option<String>,
    /// When `true` on `metal-v2` live `CaptureRestore`, asks `cw-metal-worker`
    /// to complete the restore synchronously (`?sync_live_restore=true`) rather
    /// than returning early in `VmPhase::Creating`. Requires the caller to have
    /// pre-committed `sandbox_workspace_bindings` before `POST /v1/vms`.
    pub sync_live_restore: bool,
    /// Optional plain non-intercepted inline workspace binding spec for
    /// `metal-v2` warm claims (#8109).
    pub inline_binding: Option<InlineBindingSpec>,
    /// Optional persistent volumes attached to this sandbox on `metal-v2`.
    pub volumes: Vec<codewire_metal_types::types::VmVolumeAttachment>,
    /// Host VMM backend selected for this sandbox on `metal-v2`
    /// (`cloud-hypervisor` default or `wirevm`).
    pub vmm_backend: codewire_metal_types::types::VmmBackend,
    /// Optional hard node affinity (`home_node`) when attaching existing
    /// node-local persistent volumes on `metal-v2`.
    pub required_node: Option<String>,
    /// Optional single-object presigned R2 download grant for portable
    /// `metal-v2` disk snapshot restores (#8109). When present and the
    /// originating node lacks capacity, is cordoned/down, or lacks the local
    /// capture, `MetalDriver` hydrates the encrypted disk snapshot from R2
    /// onto any healthy `metal-v2` node.
    pub metal_snapshot_r2_download: Option<MetalSnapshotR2Download>,
}

/// One-shot single-object presigned R2 download grant passed into
/// `MetalDriver::claim_with_details` for cross-node portable disk snapshot
/// hydration (#8109). Secrets and presigned URLs are redacted in `Debug`.
#[derive(Clone, PartialEq, Eq)]
pub struct MetalSnapshotR2Download {
    pub presigned_get_url: String,
    pub dek_hex: zeroize::Zeroizing<String>,
    pub expected_sha256_hex: Option<String>,
}

impl std::fmt::Debug for MetalSnapshotR2Download {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetalSnapshotR2Download")
            .field("presigned_get_url", &"[REDACTED]")
            .field("dek_hex", &"[REDACTED]")
            .field("expected_sha256_hex", &self.expected_sha256_hex)
            .finish()
    }
}

/// Build `sandbox-` + environment ID, truncated to the 63-character
/// Kubernetes name limit.
pub fn claim_name(env_id: &str) -> String {
    const PREFIX: &str = "sandbox-";
    const MAX_ENV_ID_LEN: usize = 63 - PREFIX.len();
    let env_id = if env_id.len() > MAX_ENV_ID_LEN {
        &env_id[..MAX_ENV_ID_LEN]
    } else {
        env_id
    };
    format!("{PREFIX}{env_id}")
}

/// Generation-scoped `SandboxClaim` name for a staged in-place checkpoint
/// restore (`sandbox-<env_id>-r<gen>`, #6819), keeping the prior incarnation's
/// claim and PVC untouched until the restored Pod proves healthy.
pub fn restore_claim_name(env_id: &str, operation_generation: i64) -> String {
    const PREFIX: &str = "sandbox-";
    let suffix = format!("-r{operation_generation}");
    let max_env_len = 63usize.saturating_sub(PREFIX.len() + suffix.len());
    let truncated = if env_id.len() > max_env_len {
        env_id[..max_env_len].trim_end_matches('-')
    } else {
        env_id
    };
    format!("{PREFIX}{truncated}{suffix}")
}

pub fn environment_pod_selector(env_id: &str) -> BTreeMap<String, String> {
    BTreeMap::from([(LABEL_ENV_ID.to_string(), env_id.to_string())])
}

pub const LABEL_OPERATION_GENERATION: &str = "codewire.sh/environment-operation-generation";

pub fn runtime_identity_labels(
    environment_id: &str,
    organization_id: &str,
    generation: i64,
    role: &str,
) -> BTreeMap<String, String> {
    BTreeMap::from([
        (LABEL_ENV_ID.to_owned(), environment_id.to_owned()),
        (LABEL_ORG_ID.to_owned(), organization_id.to_owned()),
        (LABEL_TYPE.to_owned(), role.to_owned()),
        (
            LABEL_OPERATION_GENERATION.to_owned(),
            generation.to_string(),
        ),
    ])
}

/// Render the Rust-owned SandboxClaim CR for `opts`.
pub fn render_sandbox_claim(namespace: &str, opts: &ClaimOpts) -> Value {
    let mut spec = Map::new();
    let warm_pool_ref = if opts.warm_pool_ref.is_empty() {
        shadow_warm_pool_name(&opts.template_ref)
    } else {
        opts.warm_pool_ref.clone()
    };
    spec.insert("warmPoolRef".into(), json!({ "name": warm_pool_ref }));
    if !opts.env_overrides.is_empty() {
        let env: Vec<Value> = opts
            .env_overrides
            .iter()
            .flat_map(|(container, vars)| {
                vars.iter().map(move |(name, value)| {
                    json!({
                        "containerName": container,
                        "name": name,
                        "value": value,
                    })
                })
            })
            .collect();
        spec.insert("env".into(), Value::Array(env));
    }
    let mut additional_pod_labels = opts.additional_pod_labels.clone();
    additional_pod_labels.extend(runtime_identity_labels(
        &opts.environment_id,
        &opts.org_id,
        opts.operation_generation,
        "workspace",
    ));
    if !additional_pod_labels.is_empty() {
        let labels: Map<String, Value> = additional_pod_labels
            .iter()
            .map(|(k, v)| (k.clone(), Value::String(v.clone())))
            .collect();
        spec.insert(
            "additionalPodMetadata".into(),
            json!({ "labels": Value::Object(labels) }),
        );
    }
    if opts.cpu_millicores > 0 || opts.memory_mib > 0 || opts.disk_gib > 0 {
        let mut requests = Map::new();
        let mut limits = Map::new();
        if opts.cpu_millicores > 0 {
            let quantity = format!("{}m", opts.cpu_millicores);
            requests.insert("cpu".into(), json!(quantity));
            limits.insert("cpu".into(), json!(quantity));
        }
        if opts.memory_mib > 0 {
            let quantity = format!("{}Mi", opts.memory_mib);
            requests.insert("memory".into(), json!(quantity));
            limits.insert("memory".into(), json!(quantity));
        }
        if opts.disk_gib > 0 {
            let quantity = format!("{}Gi", opts.disk_gib);
            requests.insert("ephemeral-storage".into(), json!(quantity));
            limits.insert("ephemeral-storage".into(), json!(quantity));
        }
        spec.insert(
            "workspaceResources".into(),
            json!([{
                "containerName": "workspace",
                "resources": {
                    "requests": Value::Object(requests),
                    "limits": Value::Object(limits),
                },
            }]),
        );
    }

    let claim = opts
        .claim_name_override
        .clone()
        .unwrap_or_else(|| claim_name(&opts.environment_id));
    json!({
        "apiVersion": EXTENSIONS_API_VERSION,
        "kind": "SandboxClaim",
        "metadata": {
            "name": claim,
            "namespace": namespace,
            "labels": {
                LABEL_ENV_ID: opts.environment_id,
                LABEL_ORG_ID: opts.org_id,
                LABEL_TYPE: "sandbox",
                LABEL_OPERATION_GENERATION: opts.operation_generation.to_string(),
            },
            "finalizers": [DELETION_PROTECTION_FINALIZER],
        },
        "spec": Value::Object(spec),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inputs covering the complete Rust-owned SandboxClaim fixture.
    fn golden_fixture() -> ClaimOpts {
        ClaimOpts {
            environment_id: "env-golden-fixture-1234".into(),
            org_id: "org-golden-fixture".into(),
            operation_generation: 7,
            template_ref: "tmpl-golden".into(),
            cpu_millicores: 2000,
            memory_mib: 4096,
            disk_gib: 10,
            env_overrides: BTreeMap::from([(
                "workspace".into(),
                BTreeMap::from([
                    ("CODEWIRE_ENV_ID".into(), "env-golden-fixture-1234".into()),
                    ("GIT_BRANCH".into(), "main".into()),
                ]),
            )]),
            ..Default::default()
        }
    }

    #[test]
    fn sandbox_claim_matches_golden_file() {
        crate::test_golden::assert_golden(
            "sandboxclaim.golden.json",
            &render_sandbox_claim("codewire-runtime", &golden_fixture()),
        );
    }

    #[test]
    fn truncate_kubernetes_name_removes_trailing_separator_after_truncation() {
        let name = "shadow-pool-codewiresh-workspace-sha256-d864f5f3afec8f7e56e38e-ignored";
        let got = truncate_kubernetes_name(name);
        assert_eq!(
            got,
            "shadow-pool-codewiresh-workspace-sha256-d864f5f3afec8f7e56e38e"
        );
    }

    #[test]
    fn shadow_warm_pool_name_handles_digest_derived_template_refs() {
        let template_ref = "codewiresh-workspace-sha256-d864f5f3afec8f7e56e38ee8f6aaba2af33ed2d984316a90c68f3dd5fcdb2d9a";
        let got = shadow_warm_pool_name(template_ref);
        assert!(got.starts_with("shadow-pool-codewiresh-workspa-"));
        assert!(got.len() <= 63);
        assert!(got.ends_with(|c: char| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn long_shadow_warm_pool_names_preserve_per_environment_identity() {
        let template_base = "codewiresh-workspace-sha256-2058b7f1fd76f6f77b1dba";
        let first = format!("{template_base}-3d6bb495-efac-419f-bf3a-91696e7c7ca4");
        let second = format!("{template_base}-76169e1f-3bbf-46be-96e0-cac68e0ac910");

        // This is the live collision shape that the old right-truncation
        // produced.
        assert_eq!(
            truncate_kubernetes_name(&format!("shadow-pool-{first}")),
            truncate_kubernetes_name(&format!("shadow-pool-{second}"))
        );

        let first_pool = shadow_warm_pool_name(&first);
        let second_pool = shadow_warm_pool_name(&second);
        assert_ne!(first_pool, second_pool);
        assert_eq!(first_pool.len(), 63);
        assert_eq!(second_pool.len(), 63);
        assert_eq!(first_pool, shadow_warm_pool_name(&first));
    }

    #[test]
    fn claim_name_truncates_to_63_chars() {
        let long = format!("env-{}", "a".repeat(80));
        let name = claim_name(&long);
        assert_eq!(name.len(), 63);
        assert!(name.starts_with("sandbox-"));
        assert_eq!(claim_name("env-1"), "sandbox-env-1");
        assert_eq!(
            restore_claim_name("550e8400-e29b-41d4-a716-446655440000", 7),
            "sandbox-550e8400-e29b-41d4-a716-446655440000-r7"
        );
        assert!(restore_claim_name(&long, 99999).len() <= 63);
    }

    #[test]
    fn sandbox_claim_renders_environment_pod_label() {
        let got = render_sandbox_claim(
            "codewire-runtime",
            &ClaimOpts {
                environment_id: "env-1".into(),
                org_id: "org-1".into(),
                operation_generation: 7,
                template_ref: "tmpl-1".into(),
                additional_pod_labels: BTreeMap::from([
                    (LABEL_ENV_ID.to_owned(), "spoofed-environment".to_owned()),
                    (LABEL_TYPE.to_owned(), "sandbox".to_owned()),
                    ("fixture".to_owned(), "preserve".to_owned()),
                ]),
                ..Default::default()
            },
        );

        assert_eq!(
            got["spec"]["additionalPodMetadata"]["labels"][LABEL_ENV_ID].as_str(),
            Some("env-1")
        );
        assert_eq!(got["metadata"]["labels"][LABEL_TYPE], "sandbox");
        assert_eq!(got["metadata"]["labels"][LABEL_OPERATION_GENERATION], "7");
        assert_eq!(
            got["spec"]["additionalPodMetadata"]["labels"][LABEL_TYPE],
            "workspace"
        );
        assert_eq!(
            got["spec"]["additionalPodMetadata"]["labels"][LABEL_ORG_ID],
            "org-1"
        );
        assert_eq!(
            got["spec"]["additionalPodMetadata"]["labels"][LABEL_OPERATION_GENERATION],
            "7"
        );
        assert_eq!(
            got["spec"]["additionalPodMetadata"]["labels"]["fixture"],
            "preserve"
        );
    }

    #[test]
    fn pick_preferred_sandbox_claim_prefers_highest_restore_generation_deterministically() {
        let make = |name: &str| {
            let mut obj = kube::api::DynamicObject::new(
                name,
                &kube::discovery::ApiResource::from_gvk(&kube::core::GroupVersionKind::gvk(
                    "extensions.agents.x-k8s.io",
                    "v1alpha1",
                    "SandboxClaim",
                )),
            );
            obj.metadata.name = Some(name.to_owned());
            obj
        };
        let picked = client::pick_preferred_sandbox_claim(vec![
            make("sandbox-env-1-r2"),
            make("sandbox-env-1-r10"),
            make("sandbox-env-1"),
            make("sandbox-env-1-r3"),
        ])
        .expect("preferred claim");
        assert_eq!(picked.metadata.name.as_deref(), Some("sandbox-env-1-r10"));
    }
}
