//! The inverse of [`parse_project_yaml`](crate::parse_project_yaml): a
//! codewire.yaml document for a saved project. Parsing what
//! [`ProjectDocument::to_yaml`] writes yields the same document.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::{
    CredentialBinding, LocalMountMode, LocalProjectIntent, NetworkBinding, ProjectDocument,
    ProjectError, ProjectSpec, RepositorySpec, SecretBindings, SkillSource, TailscaleConfig,
    WorkspacePathMode,
};

impl ProjectDocument {
    /// A document for a saved spec and its local-only intent. When
    /// `working_directory_explicit` is false, [`Self::to_yaml`] leaves the
    /// working directory out, so whoever creates from the file derives it.
    pub fn new(
        spec: ProjectSpec,
        local: LocalProjectIntent,
        working_directory_explicit: bool,
    ) -> Self {
        Self {
            spec,
            local,
            idle_stop_seconds: None,
            idle_suspend_seconds: None,
            idle_hibernate_seconds: None,
            reserved_cpu: None,
            tailscale: None,
            working_directory_explicit,
        }
    }

    /// The same document with `idle_stop` set: seconds, 0 for off.
    pub fn with_idle_stop(mut self, seconds: Option<i32>) -> Self {
        self.idle_stop_seconds = seconds;
        self
    }

    /// The same document with `idle_suspend` set: seconds, 0 for off.
    pub fn with_idle_suspend(mut self, seconds: Option<i32>) -> Self {
        self.idle_suspend_seconds = seconds;
        self
    }

    /// The same document with `idle_hibernate` set: seconds, 0 for off.
    pub fn with_idle_hibernate(mut self, seconds: Option<i32>) -> Self {
        self.idle_hibernate_seconds = seconds;
        self
    }

    /// The same document with `reserved_cpu` set.
    pub fn with_reserved_cpu(mut self, reserved_cpu: Option<bool>) -> Self {
        self.reserved_cpu = reserved_cpu;
        self
    }

    /// The same document with managed `tailscale` configuration set.
    pub fn with_tailscale(mut self, tailscale: Option<TailscaleConfig>) -> Self {
        self.tailscale = tailscale;
        self
    }

    /// The document as codewire.yaml, in the schema's key order. A host port
    /// binding is written as its application port's `host_port`/`guest_port`
    /// pair; a binding whose guest port is not an application port is
    /// appended, and so becomes one when the file is parsed.
    pub fn to_yaml(&self) -> Result<String, ProjectError> {
        self.spec.validate()?;
        if let Some(tailscale) = &self.tailscale {
            tailscale.validate()?;
        }
        let spec = &self.spec;
        let local = &self.local;
        let mut ports = spec
            .application_ports
            .iter()
            .map(|port| {
                let host = local
                    .host_ports
                    .iter()
                    .find(|binding| binding.guest_port == port.port);
                YamlPort {
                    port: host.is_none().then_some(port.port),
                    host_port: host.map(|binding| binding.host_port),
                    guest_port: host.map(|binding| binding.guest_port),
                    label: &port.label,
                    access: &port.access,
                }
            })
            .collect::<Vec<_>>();
        ports.extend(
            local
                .host_ports
                .iter()
                .filter(|binding| {
                    !spec
                        .application_ports
                        .iter()
                        .any(|port| port.port == binding.guest_port)
                })
                .map(|binding| YamlPort {
                    port: None,
                    host_port: Some(binding.host_port),
                    guest_port: Some(binding.guest_port),
                    label: "",
                    access: "",
                }),
        );
        let document = YamlProject {
            version: spec.schema_version,
            preset: &spec.preset,
            image: &spec.image,
            repositories: &spec.repositories,
            working_directory: self
                .working_directory_explicit
                .then_some(spec.working_directory.as_str()),
            install_command: &spec.install_command,
            startup_script: &spec.startup_script,
            secrets: (!spec.secrets.is_empty()).then_some(&spec.secrets),
            environment: &spec.environment,
            skills: spec
                .skills
                .iter()
                .map(|skill| match skill.source {
                    SkillSource::Repository => YamlSkill {
                        source: "repository",
                        path: &skill.reference,
                        name: "",
                        agents: &skill.agents,
                    },
                    SkillSource::User => YamlSkill {
                        source: "user",
                        path: "",
                        name: &skill.reference,
                        agents: &skill.agents,
                    },
                })
                .collect(),
            ports,
            cpu: spec.resources.cpu_millicores.map(cpu_quantity),
            memory: spec.resources.memory_mib.map(memory_quantity),
            disk: spec.resources.disk_gib.map(|value| format!("{value}Gi")),
            credentials: spec.credentials.as_ref(),
            network: spec.network.as_ref(),
            cache_scope: spec.cache_scope.as_deref(),
            vmm: spec.vmm.as_deref(),
            mounts: local
                .mounts
                .iter()
                .map(|mount| YamlMount {
                    source: &mount.source,
                    destination: &mount.destination,
                    mode: match mount.mode {
                        LocalMountMode::Copy => "copy",
                        LocalMountMode::Direct => "direct",
                    },
                    read_only: mount.read_only,
                })
                .collect(),
            workspace: (local.vm_only.is_some() || local.path_mode.is_some()).then(|| {
                YamlWorkspace {
                    vm_only: local.vm_only.as_deref(),
                    path_mode: local.path_mode.map(WorkspacePathMode::as_str),
                }
            }),
            idle_stop: self.idle_stop_seconds.map(crate::format_idle_stop),
            idle_suspend: self.idle_suspend_seconds.map(crate::format_idle_suspend),
            idle_hibernate: self
                .idle_hibernate_seconds
                .map(crate::format_idle_hibernate),
            reserved_cpu: self.reserved_cpu,
            tailscale: self.tailscale.as_ref().map(|config| match config {
                TailscaleConfig::Connection { connection } => YamlTailscale {
                    connection: Some(connection.as_str()),
                    interactive: None,
                    control_url: None,
                    accept_routes: None,
                },
                TailscaleConfig::Interactive {
                    control_url,
                    accept_routes,
                } => YamlTailscale {
                    connection: None,
                    interactive: Some(true),
                    control_url: control_url.as_deref(),
                    accept_routes: (*accept_routes).then_some(true),
                },
            }),
        };
        // Long one-line values, such as a pinned image or a known_hosts
        // line, stay on one line; text with newlines is a literal block.
        let mut options = serde_saphyr::SerializerOptions::default();
        options.folded_wrap_chars = usize::MAX;
        serde_saphyr::to_string_with_options(&document, options).map_err(|error| {
            ProjectError::Yaml(crate::YamlError {
                message: error.to_string(),
                position: None,
            })
        })
    }
}

/// Whole CPUs as a count, as people write them; otherwise millicores.
fn cpu_quantity(millicores: u32) -> String {
    if millicores.is_multiple_of(1000) {
        (millicores / 1000).to_string()
    } else {
        format!("{millicores}m")
    }
}

/// Whole GiB as `Gi`; otherwise MiB.
fn memory_quantity(mib: u64) -> String {
    if mib.is_multiple_of(1024) {
        format!("{}Gi", mib / 1024)
    } else {
        format!("{mib}Mi")
    }
}

#[derive(Serialize)]
struct YamlProject<'a> {
    version: u32,
    #[serde(skip_serializing_if = "str::is_empty")]
    preset: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    image: &'a str,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    repositories: &'a [RepositorySpec],
    #[serde(skip_serializing_if = "Option::is_none")]
    working_directory: Option<&'a str>,
    #[serde(skip_serializing_if = "str::is_empty")]
    install_command: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    startup_script: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    secrets: Option<&'a SecretBindings>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    environment: &'a BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    skills: Vec<YamlSkill<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ports: Vec<YamlPort<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cpu: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    credentials: Option<&'a CredentialBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    network: Option<&'a NetworkBinding>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cache_scope: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vmm: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    mounts: Vec<YamlMount<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    workspace: Option<YamlWorkspace<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_stop: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_suspend: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idle_hibernate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reserved_cpu: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tailscale: Option<YamlTailscale<'a>>,
}

#[derive(Serialize)]
struct YamlTailscale<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    connection: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    interactive: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    control_url: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    accept_routes: Option<bool>,
}

#[derive(Serialize)]
struct YamlSkill<'a> {
    source: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    path: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    name: &'a str,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    agents: &'a [String],
}

#[derive(Serialize)]
struct YamlPort<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    host_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    guest_port: Option<u16>,
    #[serde(skip_serializing_if = "str::is_empty")]
    label: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    access: &'a str,
}

#[derive(Serialize)]
struct YamlMount<'a> {
    source: &'a str,
    destination: &'a str,
    mode: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_only: Option<bool>,
}

#[derive(Serialize)]
struct YamlWorkspace<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    vm_only: Option<&'a [String]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_mode: Option<&'static str>,
}
