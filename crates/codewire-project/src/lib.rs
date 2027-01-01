//! Versioned, placement-neutral Codewire project intent.
//!
//! This crate deliberately performs no filesystem, network, credential-store,
//! registry, VMM, or orchestration I/O. Callers supply document bytes and keep
//! placement-specific resolution in their own adapters.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use codewire_access::AccessProfileReference;

pub mod compute_defaults;
pub mod create_input;
mod environment_name;
mod idle_hibernate;
mod idle_stop;
mod idle_suspend;
pub mod labels;
mod normalize;
mod oci_image;
mod overrides;
mod platform_projection;
mod repository;
mod selection;
pub mod tailscale;
mod vm_only;
mod yaml;

#[cfg(test)]
mod overrides_tests;
#[cfg(test)]
mod selection_tests;
#[cfg(test)]
mod yaml_tests;

pub use environment_name::{EnvironmentPlacement, environment_name_taken};
pub use idle_hibernate::{
    IDLE_HIBERNATE_FIELD, IDLE_HIBERNATE_ON_SECONDS, format_idle_hibernate, parse_idle_hibernate,
    validate_idle_hibernate_after_suspend, validate_idle_hibernate_seconds,
};
pub use idle_stop::{
    IDLE_STOP_FIELD, IDLE_STOP_ON_SECONDS, MAX_IDLE_STOP_SECONDS, MIN_IDLE_STOP_SECONDS,
    format_idle_stop, idle_stop_notice, idle_stop_reason, idle_stop_words, parse_idle_stop,
    validate_idle_stop_seconds,
};
pub use idle_suspend::{
    IDLE_SUSPEND_FIELD, IDLE_SUSPEND_ON_SECONDS, format_idle_suspend, parse_idle_suspend,
    validate_idle_suspend_seconds,
};
pub use normalize::{validate_opt_in_cache_scope, validate_vmm_backend};
pub use oci_image::{
    MAX_OCI_IMAGE_REF_BYTES, OciImageRefError, is_valid_oci_image_ref, registry_host_of,
    validate_oci_image_ref,
};
pub use overrides::{ProjectYamlFile, merge_project_files};
pub use platform_projection::{
    PlatformProjectionSelection, PlatformProjectionSelectionError, ReservedNamesVersion,
    platform_projection_reserved_keys, platform_projection_reserved_keys_at,
};
pub use repository::{
    GITHUB_SSH_KNOWN_HOSTS, GitHubSourceForm, GitHubSshSource, RepositorySshHost,
    canonical_repository_known_hosts, github_known_hosts_additions, github_repository_path,
    github_ssh_source, is_canonical_known_host_line, parse_repository_ssh_host,
};
pub use selection::{ProjectSecretSelector, StoragePlacement, StorageReference};
pub use tailscale::{
    MAX_TAILSCALE_CONNECTION_REF_BYTES, MAX_TAILSCALE_CONTROL_URL_BYTES, TAILSCALE_FIELD,
    TailscaleConfig, normalize_tailscale_connection_ref, normalize_tailscale_control_url,
};
pub use vm_only::{
    MAX_VM_ONLY_DEPTH, MAX_VM_ONLY_MATCH_STEPS, MAX_VM_ONLY_MATCHES, MAX_VM_ONLY_PATH_BYTES,
    MAX_VM_ONLY_PATTERNS, MAX_VM_ONLY_WALK_DIRECTORIES, MAX_VM_ONLY_WALK_ENTRIES, VmOnlyCursor,
    VmOnlyExpansion, VmOnlyMatch, VmOnlyPatternError, VmOnlyPatterns, VmOnlyTree, expand_vm_only,
    normalize_vm_only_pattern, valid_vm_only_patterns,
};

pub const PROJECT_SCHEMA_VERSION: u32 = 1;
pub const MAX_PROJECT_DOCUMENT_BYTES: usize = 256 * 1024;
pub const MAX_REPOSITORIES: usize = 64;
pub const MAX_REPOSITORY_KNOWN_HOSTS: usize = 32;
pub const MAX_REPOSITORY_KNOWN_HOST_LINE_BYTES: usize = 8 * 1024;
pub const MAX_REPOSITORY_KNOWN_HOSTS_BYTES: usize = 64 * 1024;
pub const MAX_ENVIRONMENT_VALUES: usize = 256;
pub const MAX_APPLICATION_PORTS: usize = 128;
pub const MAX_AGENTS: usize = 32;
pub const MAX_SKILLS: usize = 256;
pub const MAX_LOCAL_MOUNTS: usize = 64;
/// The codewire.yaml setting whose patterns name project folders kept on the
/// VM's own disk instead of the host share or copy. Its YAML key is the one
/// serde attribute on `RawWorkspaceBlock`.
pub const VM_ONLY_FIELD: &str = "workspace.vm_only";
/// Kept on the VM's own disk when codewire.yaml does not set `workspace.vm_only`:
/// top-level folders only.
pub const DEFAULT_VM_ONLY_PATTERNS: [&str; 3] = ["node_modules", "target", ".venv"];
/// Environment names reserved for Codewire-owned runtime control channels.
/// A change here is also a new version of the platform reserved names in
/// `platform_projection.rs`, which a test enforces (#6005).
pub const RESERVED_RUNTIME_ENVIRONMENT_KEYS: [&str; 6] = [
    "CODEWIRE_MESH_URL",
    "CODEWIRE_MESH_AUTH_TOKEN",
    "CODEWIRE_MESH_NETWORK",
    "CODEWIRE_MESH_INVITE_CODE",
    "CODEWIRE_MANAGED_CREDENTIAL_CLIENTS",
    // A standard Pod's hosted daemon's inherited listener (#5602).
    "CODEWIRE_WORKSPACE_SHIM_LISTEN_FD",
];
/// Maximum key size accepted by canonical project and guest workload boundaries.
pub const MAX_ENVIRONMENT_KEY_BYTES: usize =
    codewire_workload_secrets::MAX_WORKLOAD_SECRET_KEY_BYTES;

/// Returns whether a name is valid across project, guest, and secret-resolution boundaries.
pub fn is_valid_environment_key(key: &str) -> bool {
    codewire_workload_secrets::validate_workload_secret_key(key).is_ok()
}

/// The workspace every repository, mount and working directory lies in, or is.
pub const WORKSPACE_ROOT: &str = "/workspace";
const MAX_SHORT_VALUE_BYTES: usize = 1024;
const MAX_COMMAND_BYTES: usize = 64 * 1024;
const MAX_ENVIRONMENT_VALUE_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum ProjectError {
    #[error("codewire project document is {actual} bytes; maximum is {maximum}")]
    DocumentTooLarge { actual: usize, maximum: usize },
    /// Not YAML, or not this schema. The parser's message is the whole text:
    /// the key path, what it expected, and that value's line and column.
    /// It is not also the error's source, so a caller that prints the error
    /// chain (`{:#}`) prints it once.
    #[error("{0}")]
    Yaml(YamlError),
    #[error("unsupported codewire project schema version {0}")]
    UnsupportedSchema(u32),
    #[error("{field} exceeds the maximum of {maximum} entries")]
    TooManyEntries { field: &'static str, maximum: usize },
    #[error("invalid {field}: {detail}")]
    InvalidField { field: &'static str, detail: String },
    #[error("{field} is local-only and is not supported by platform placement")]
    PlatformUnsupported { field: &'static str },
    #[error("serialize canonical codewire project: {0}")]
    CanonicalJson(serde_json::Error),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectDocument {
    pub spec: ProjectSpec,
    pub local: LocalProjectIntent,
    /// `idle_stop` in seconds, 0 for off; `None` when the file does not say.
    /// A setting of a cloud environment, so never part of `spec` (#3384).
    pub idle_stop_seconds: Option<i32>,
    /// `idle_suspend` in seconds, 0 for off; `None` when the file does not
    /// say. Like `idle_stop`, never part of `spec` (#5529).
    pub idle_suspend_seconds: Option<i32>,
    /// `idle_hibernate` in seconds, 0 for off; `None` when the file does not
    /// say. Like `idle_stop` and `idle_suspend`, never part of `spec` (#6647).
    pub idle_hibernate_seconds: Option<i32>,
    /// `reserved_cpu`: opt into Reserved VM (1:1 dedicated host CPU) on cloud
    /// clusters (#7982). Never part of `spec`.
    pub reserved_cpu: Option<bool>,
    /// Declarative managed userspace Tailscale configuration for cloud
    /// Sandboxes; `None` when the file does not configure one. Like
    /// `idle_stop`, never part of `spec`.
    pub tailscale: Option<TailscaleConfig>,
    working_directory_explicit: bool,
}

impl ProjectDocument {
    pub fn working_directory_is_explicit(&self) -> bool {
        self.working_directory_explicit
    }

    pub fn ensure_platform_compatible(&self) -> Result<(), ProjectError> {
        if !self.local.mounts.is_empty() {
            return Err(ProjectError::PlatformUnsupported { field: "mounts" });
        }
        if !self.local.host_ports.is_empty() {
            return Err(ProjectError::PlatformUnsupported {
                field: "ports.host_port",
            });
        }
        self.spec.ensure_platform_compatible()?;
        Ok(())
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, ProjectError> {
        self.spec.canonical_json()
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct ProjectSpec {
    pub schema_version: u32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub preset: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub image: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<RepositorySpec>,
    pub working_directory: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub install_command: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub startup_script: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<SkillSelection>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub application_ports: Vec<ApplicationPort>,
    #[serde(default, skip_serializing_if = "ResourceSpec::is_empty")]
    pub resources: ResourceSpec,
    #[serde(default, skip_serializing_if = "SecretBindings::is_empty")]
    pub secrets: SecretBindings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<CredentialBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<NetworkBinding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmm: Option<String>,
}

/// Accepts and discards any legacy value on deserialize so persisted specs and
/// older `codewire.yaml` files still load cleanly without emitting the field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct IgnoredLegacyField;

impl<'de> Deserialize<'de> for IgnoredLegacyField {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
        Ok(Self)
    }
}

impl<'de> Deserialize<'de> for ProjectSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ProjectSpecWire {
            schema_version: u32,
            #[serde(default)]
            preset: String,
            #[serde(default)]
            image: String,
            #[serde(default)]
            repositories: Vec<RepositorySpec>,
            working_directory: String,
            #[serde(default)]
            install_command: String,
            #[serde(default)]
            startup_script: String,
            #[serde(default)]
            environment: BTreeMap<String, String>,
            #[serde(default, rename = "agents")]
            _legacy_agents: IgnoredLegacyField,
            #[serde(default)]
            skills: Vec<SkillSelection>,
            #[serde(default)]
            application_ports: Vec<ApplicationPort>,
            #[serde(default)]
            resources: ResourceSpec,
            #[serde(default)]
            secrets: SecretBindings,
            #[serde(default)]
            credentials: Option<CredentialBinding>,
            #[serde(default)]
            network: Option<NetworkBinding>,
            #[serde(default)]
            cache_scope: Option<String>,
            #[serde(default)]
            vmm: Option<String>,
        }
        let wire = ProjectSpecWire::deserialize(deserializer)?;
        Ok(Self {
            schema_version: wire.schema_version,
            preset: wire.preset,
            image: wire.image,
            repositories: wire.repositories,
            working_directory: wire.working_directory,
            install_command: wire.install_command,
            startup_script: wire.startup_script,
            environment: wire.environment,
            skills: wire.skills,
            application_ports: wire.application_ports,
            resources: wire.resources,
            secrets: wire.secrets,
            credentials: wire.credentials,
            network: wire.network,
            cache_scope: wire.cache_scope,
            vmm: wire.vmm,
        })
    }
}

impl Default for ProjectSpec {
    fn default() -> Self {
        Self {
            schema_version: PROJECT_SCHEMA_VERSION,
            preset: String::new(),
            image: String::new(),
            repositories: Vec::new(),
            working_directory: WORKSPACE_ROOT.to_string(),
            install_command: String::new(),
            startup_script: String::new(),
            environment: BTreeMap::new(),
            skills: Vec::new(),
            application_ports: Vec::new(),
            resources: ResourceSpec::default(),
            secrets: SecretBindings::default(),
            credentials: None,
            network: None,
            cache_scope: None,
            vmm: None,
        }
    }
}

impl ProjectSpec {
    /// Reject explicitly local selections before a platform adapter performs I/O.
    /// Bare names still require exact resolution in the adapter's authority.
    pub fn ensure_platform_compatible(&self) -> Result<(), ProjectError> {
        self.validate()?;
        if self.secrets.user == Some(StoragePlacement::Local) {
            return Err(ProjectError::PlatformUnsupported {
                field: "secrets.user",
            });
        }
        if !self.secrets.project.is_empty()
            && self.secrets.project_reference()?.placement == Some(StoragePlacement::Local)
        {
            return Err(ProjectError::PlatformUnsupported {
                field: "secrets.project",
            });
        }
        if !self.secrets.environment.is_empty()
            && self.secrets.environment_reference()?.placement == Some(StoragePlacement::Local)
        {
            return Err(ProjectError::PlatformUnsupported {
                field: "secrets.environment",
            });
        }
        if let Some(credentials) = &self.credentials
            && credentials.reference()?.placement == Some(StoragePlacement::Local)
        {
            return Err(ProjectError::PlatformUnsupported {
                field: "credentials.profile",
            });
        }
        // Hosted Sandboxes cannot select a policy from the project file yet
        // (#4000); refusing it is never a silent fallback to the default.
        if self.network.is_some() {
            return Err(ProjectError::PlatformUnsupported {
                field: "network.policy",
            });
        }
        Ok(())
    }

    /// Validate that a typed or persisted spec is already in canonical form.
    /// Parser callers receive this guarantee automatically; protobuf and
    /// stored-row adapters use it to reject malformed typed input.
    pub fn validate(&self) -> Result<(), ProjectError> {
        normalize::validate_project_spec(self)
    }

    pub fn canonical_json(&self) -> Result<Vec<u8>, ProjectError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(ProjectError::CanonicalJson)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RepositorySpec {
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revision: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub branch: String,
    pub destination: String,
    /// Canonical, direct OpenSSH host-key lines for this exact SSH source.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub known_hosts: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SkillSource {
    #[default]
    Repository,
    User,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct SkillSelection {
    pub source: SkillSource,
    pub reference: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agents: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ApplicationPort {
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub label: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub access: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResourceSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_millicores: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disk_gib: Option<u64>,
}

impl ResourceSpec {
    pub fn is_empty(&self) -> bool {
        self.cpu_millicores.is_none() && self.memory_mib.is_none() && self.disk_gib.is_none()
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecretBindings {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub project: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub environment: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub organization: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<StoragePlacement>,
}

impl SecretBindings {
    pub fn is_empty(&self) -> bool {
        self.project.is_empty()
            && self.environment.is_empty()
            && !self.organization
            && self.user.is_none()
    }

    /// Parse origin without choosing an account, owner or fallback store.
    pub fn project_reference(&self) -> Result<StorageReference<'_>, ProjectError> {
        StorageReference::project(&self.project)
    }

    /// Parse the optional project environment selection (#6314).
    pub fn environment_reference(&self) -> Result<StorageReference<'_>, ProjectError> {
        StorageReference::project_environment(&self.environment)
    }
}

fn is_false(value: &bool) -> bool {
    !value
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CredentialBinding {
    pub profile: String,
}

impl CredentialBinding {
    /// Parse the requested profile without resolving or granting it.
    pub fn reference(&self) -> Result<StorageReference<'_>, ProjectError> {
        StorageReference::profile(&self.profile)
    }
}

/// Selects one named network policy by reference (#2537). The project file
/// only names a policy and never defines rules, so a cloned repository cannot
/// widen its own egress.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkBinding {
    pub policy: String,
}

impl NetworkBinding {
    /// Parse the requested policy without resolving it.
    pub fn reference(
        &self,
    ) -> Result<codewire_egress_policy::reference::PolicyReference, ProjectError> {
        codewire_egress_policy::reference::PolicyReference::parse(&self.policy).map_err(|error| {
            ProjectError::InvalidField {
                field: "network.policy",
                detail: error.to_string(),
            }
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalProjectIntent {
    pub mounts: Vec<LocalMountIntent>,
    pub host_ports: Vec<HostPortBinding>,
    /// `workspace.vm_only` patterns as written (canonical): `None` when
    /// absent, so the default list applies; `Some([])` turns it off.
    pub vm_only: Option<Vec<String>>,
    /// `workspace.path_mode`: how a local create turns the project folder
    /// into the workspace when `--path-mode` does not say.
    pub path_mode: Option<WorkspacePathMode>,
}

/// How a local create turns the project folder into the workspace, as
/// `--path-mode` and `workspace.path_mode` name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkspacePathMode {
    Mount,
    Copy,
    Clone,
    Empty,
}

impl WorkspacePathMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mount => "mount",
            Self::Copy => "copy",
            Self::Clone => "clone",
            Self::Empty => "empty",
        }
    }
}

impl LocalProjectIntent {
    /// The patterns kept on the VM's own disk: the declared list, or the
    /// default list when codewire.yaml does not set one.
    pub fn effective_vm_only(&self) -> Vec<String> {
        effective_vm_only(self.vm_only.as_deref())
    }
}

/// The patterns kept on the VM's own disk for a `workspace.vm_only` as
/// written: the default list when absent.
pub fn effective_vm_only(declared: Option<&[String]>) -> Vec<String> {
    match declared {
        Some(patterns) => patterns.to_vec(),
        None => DEFAULT_VM_ONLY_PATTERNS.map(str::to_owned).to_vec(),
    }
}

/// The create review's line for the effective `workspace.vm_only` patterns.
pub fn vm_only_summary(patterns: &[String]) -> String {
    if patterns.is_empty() {
        "Kept in the VM: none".to_owned()
    } else {
        format!("Kept in the VM: {}", patterns.join(", "))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalMountIntent {
    pub source: String,
    pub destination: String,
    pub mode: LocalMountMode,
    pub read_only: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalMountMode {
    Copy,
    Direct,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostPortBinding {
    pub host_port: u16,
    pub guest_port: u16,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProject {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    preset: String,
    #[serde(default)]
    image: String,
    #[serde(default)]
    repositories: Vec<RawRepository>,
    #[serde(default)]
    working_directory: String,
    #[serde(default)]
    install_command: String,
    #[serde(default)]
    startup_script: String,
    #[serde(default)]
    environment: BTreeMap<String, Option<String>>,
    #[serde(default, rename = "agents")]
    _legacy_agents: IgnoredLegacyField,
    #[serde(default, rename = "install_agents")]
    _legacy_install_agents: IgnoredLegacyField,
    #[serde(default)]
    skills: Vec<RawSkillBlock>,
    #[serde(default)]
    ports: Vec<RawPortBlock>,
    #[serde(default, deserialize_with = "raw_cpu")]
    cpu: Option<RawQuantity>,
    #[serde(default, deserialize_with = "raw_memory")]
    memory: Option<RawQuantity>,
    #[serde(default, deserialize_with = "raw_disk")]
    disk: Option<RawQuantity>,
    #[serde(default)]
    secrets: Option<RawSecretsBlock>,
    #[serde(default)]
    credentials: Option<CredentialBinding>,
    #[serde(default)]
    network: Option<NetworkBinding>,
    #[serde(default)]
    cache_scope: Option<String>,
    #[serde(default)]
    vmm: Option<String>,
    #[serde(default)]
    mounts: Vec<RawMountBlock>,
    #[serde(default)]
    workspace: Option<RawWorkspaceBlock>,
    #[serde(default)]
    idle_stop: Option<idle_stop::IdleStopValue>,
    #[serde(default)]
    idle_suspend: Option<idle_suspend::IdleSuspendValue>,
    #[serde(default)]
    idle_hibernate: Option<idle_hibernate::IdleHibernateValue>,
    #[serde(default)]
    reserved_cpu: Option<bool>,
    #[serde(default)]
    tailscale: Option<tailscale::RawTailscaleBlock>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWorkspaceBlock {
    #[serde(default, rename = "vm_only")]
    vm_only: Option<Vec<String>>,
    #[serde(default)]
    path_mode: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRepository {
    #[serde(default)]
    source: String,
    #[serde(default)]
    revision: String,
    #[serde(default)]
    branch: String,
    #[serde(default)]
    destination: String,
    #[serde(default)]
    known_hosts: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSkillBlock {
    source: SkillSource,
    #[serde(default)]
    path: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    agents: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPortBlock {
    #[serde(default)]
    port: i64,
    #[serde(default)]
    host_port: i64,
    #[serde(default)]
    guest_port: i64,
    #[serde(default)]
    label: String,
    #[serde(default)]
    access: String,
}

/// A resource quantity as written: a YAML string such as `"8"` or `"16Gi"`.
#[derive(Debug, Clone)]
struct RawQuantity(String);

/// Accepts only a string, and refuses anything else inside the value's own
/// deserializer, so the parser reports that key's path and position (not the
/// document's) with the quoted form expected. `null` leaves it unset.
struct QuantityVisitor {
    example: &'static str,
}

impl serde::de::Visitor<'_> for QuantityVisitor {
    type Value = Option<RawQuantity>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(formatter, "a quoted quantity such as {}", self.example)
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
        Ok(Some(RawQuantity(value.to_owned())))
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
}

fn raw_quantity<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
    example: &'static str,
) -> Result<Option<RawQuantity>, D::Error> {
    deserializer.deserialize_any(QuantityVisitor { example })
}

fn raw_cpu<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RawQuantity>, D::Error> {
    raw_quantity(deserializer, "\"8\"")
}

fn raw_memory<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RawQuantity>, D::Error> {
    raw_quantity(deserializer, "\"16Gi\"")
}

fn raw_disk<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<RawQuantity>, D::Error> {
    raw_quantity(deserializer, "\"100Gi\"")
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecretsBlock {
    #[serde(default)]
    organization: bool,
    #[serde(default)]
    user: Option<StoragePlacement>,
    #[serde(default)]
    project: String,
    #[serde(default)]
    environment: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMountBlock {
    #[serde(default)]
    source: String,
    #[serde(default)]
    destination: String,
    #[serde(default)]
    mode: String,
    #[serde(default)]
    read_only: Option<bool>,
}

/// A codewire.yaml that is not YAML or not this schema: the whole message,
/// with the key path, what was expected and the position, and the position on
/// its own when the text gave one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YamlError {
    message: String,
    position: Option<(u64, u64)>,
}

impl YamlError {
    /// The line and column the error points at, both from 1.
    pub fn position(&self) -> Option<(u64, u64)> {
        self.position
    }
}

impl fmt::Display for YamlError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl From<serde_path_to_error::Error<serde_json::Error>> for YamlError {
    fn from(error: serde_path_to_error::Error<serde_json::Error>) -> Self {
        Self {
            message: error.to_string(),
            position: None,
        }
    }
}

/// How codewire.yaml is read (#4278). It comes from users, so a value a YAML
/// 1.1 reader would take differently is refused or kept a string: only
/// `true`/`false` are booleans; numbers with a leading zero or an underscore
/// stay strings; merge keys, duplicate keys and tags other than YAML's own are
/// refused. `codewire-egress-policy` reads policy documents the same way.
pub(crate) fn yaml_options() -> serde_saphyr::Options {
    let mut options = serde_saphyr::Options::default();
    options.strict_booleans = true;
    options.leading_zero_numbers_as_strings = true;
    options.underscored_numbers_as_strings = true;
    options.merge_keys = serde_saphyr::MergeKeyPolicy::Error;
    options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
    options.reject_unsupported_tags = true;
    options.with_snippet = false;
    options
}

/// `content` read as `T`, with an error naming the key path and position.
pub(crate) fn read_yaml<T: serde::de::DeserializeOwned>(content: &str) -> Result<T, YamlError> {
    // A value error stops the read part-way, and the reader then reports the
    // unread rest as a second document; the value error is the real one.
    let mut value_error = None;
    let read = serde_saphyr::with_deserializer_from_str_with_options(
        content,
        yaml_options(),
        |deserializer| match serde_path_to_error::deserialize::<_, T>(deserializer) {
            Ok(value) => Ok(Some(value)),
            Err(error) => {
                value_error = Some(error);
                Ok(None)
            }
        },
    );
    let error = match (value_error, read) {
        (None, Ok(Some(value))) => return Ok(value),
        (Some(error), _) => {
            let position = error.inner().location().map(|at| (at.line(), at.column()));
            (error.to_string(), position)
        }
        (None, Err(error)) => {
            let position = error.location().map(|at| (at.line(), at.column()));
            (error.to_string(), position)
        }
        (None, Ok(None)) => unreachable!("no value is read only with an error"),
    };
    Err(YamlError {
        message: error.0,
        position: error.1,
    })
}

pub fn parse_project_yaml(content: &str) -> Result<ProjectDocument, ProjectError> {
    if content.len() > MAX_PROJECT_DOCUMENT_BYTES {
        return Err(ProjectError::DocumentTooLarge {
            actual: content.len(),
            maximum: MAX_PROJECT_DOCUMENT_BYTES,
        });
    }
    let raw: RawProject = read_yaml(content).map_err(ProjectError::Yaml)?;
    if let Some(key) = raw
        .environment
        .iter()
        .find_map(|(key, value)| value.is_none().then_some(key))
    {
        return Err(null_environment_value(content, key));
    }
    normalize::normalize_raw_project(raw)
}

/// Where each environment value is written, read only to place an error.
#[derive(Deserialize)]
struct EnvironmentPositions {
    #[serde(default)]
    environment: BTreeMap<String, serde_saphyr::Spanned<Option<String>>>,
}

/// A null environment value (`~`, `null` or nothing after the colon) in a
/// codewire.yaml, named with its line. serde_yaml used to read it as the
/// literal text, so the error says how to write that on purpose (#4278).
fn null_environment_value(content: &str, key: &str) -> ProjectError {
    let line = read_yaml::<EnvironmentPositions>(content)
        .ok()
        .and_then(|positions| {
            positions
                .environment
                .get(key)
                .map(|value| value.referenced.line())
        })
        .filter(|line| *line > 0);
    normalize::null_environment_value(key, line)
}

pub use normalize::{
    CANONICAL_AGENT_IDS, canonical_agent_id, destination_depths, destination_parents,
    display_agent_id, repository_name, validate_repository_destinations,
};

#[cfg(test)]
mod tests;
