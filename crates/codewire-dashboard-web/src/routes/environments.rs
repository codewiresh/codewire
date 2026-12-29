use std::{
    borrow::Cow,
    collections::{BTreeMap, HashMap},
    pin::Pin,
};

use axum::{
    Form,
    extract::{
        Path, Query, RawForm, RawQuery, State,
        rejection::{QueryRejection, RawFormRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse as _, Response},
};
use codewire_project::ProjectSpec;
use codewire_project::create_input::{
    CreateError, CreateField, CreateInput, CreateReason, MAX_APP_PORTS, MAX_FIELD,
    MAX_REPOSITORIES, PortInput, PresetDefaults, RepositoryInput, allowlisted_access,
    ttl_uses_default, valid_port_label, valid_repository_url,
};
use codewire_proto::codewire::v1::{
    CreateEnvironmentRequest, CreatePortRequest, DeletePortRequest,
    EnvironmentResizeDisruptionPolicy, PortAccess, ResizeEnvironmentRequest,
};
use connectrpc::{ConnectError, ErrorCode};
use serde::Deserialize;
use url::Url;

use crate::{
    auth::enforce_two_factor,
    environment_connect::{self, EnvironmentCreateOptions},
    error::WebError,
    response::{
        HTMX_REQUEST, error_page, login_redirect, redirect,
        render_billing_page_with_connect_origin, render_page_with_connect_origin, render_template,
        render_template_with_connect_origin,
    },
    routes::organization_governance::{
        action_context, action_context_without_rail, connect_page_error, get_context,
        get_context_without_rail, mutation_redirect, valid_identifier,
    },
    security::{
        canonical_cookie, csrf_cookie, csrf_cookie_value, page_csrf_token, with_csrf_cookie,
    },
    state::AppState,
    templates::{
        EnvironmentCreateFormTemplate, EnvironmentListTemplate, EnvironmentResizeOperationTemplate,
        OrganizationEnvironmentsContentTemplate, OrganizationEnvironmentsTemplate,
        SandboxRailTemplate,
    },
    view::{
        EnvironmentAppPortFormRow, EnvironmentCreateFormView, EnvironmentPortPanelView,
        EnvironmentRepositoryFormRow, EnvironmentRow, EnvironmentsPageView, OrganizationContext,
        SandboxListContext, bad_request_fields, connect_error_reason,
    },
};

const PROTECTED_SECRET_ACCESS_UNAVAILABLE: &str =
    crate::environment_source_forms::INVALID_SELECTION;
const PROJECT_SPEC_INVALID: &str = "The Sandbox service returned an invalid project configuration.";
const PROJECT_FEATURE_UNAVAILABLE: &str =
    "This project uses features that the current platform Sandbox editor cannot execute safely.";

#[derive(Debug, Default, Deserialize)]
pub(super) struct EnvironmentsQuery {
    #[serde(default)]
    pub(super) search: String,
    /// `start` when the list on screen is the empty organization's start
    /// panel, sent back by its refresh.
    #[serde(default)]
    showing: String,
    #[serde(default)]
    pub(super) state: String,
    #[serde(default)]
    destroyed: bool,
    #[serde(default)]
    ports: String,
    #[serde(default)]
    sources: String,
    #[serde(default)]
    trust: String,
    #[serde(default)]
    resize_environment: String,
    #[serde(default)]
    resize_operation: String,
    #[serde(default)]
    snapshot: String,
    #[serde(default)]
    placement: String,
    #[serde(default)]
    message: String,
    /// The Sandbox a Delete named, so the list can say what became of it.
    #[serde(default)]
    environment: String,
    #[serde(default)]
    error: String,
}

impl EnvironmentsQuery {
    fn has_detail_selector(&self) -> bool {
        !self.ports.is_empty()
            || !self.sources.is_empty()
            || !self.trust.is_empty()
            || !self.resize_environment.is_empty()
            || !self.resize_operation.is_empty()
            || !self.snapshot.is_empty()
    }
}

#[derive(Debug, Deserialize)]
pub(super) struct EnvironmentIdSubmission {
    #[serde(rename = "_csrf")]
    pub(super) csrf: String,
    pub(super) environment_id: String,
    #[serde(default)]
    pub(super) return_to: String,
    #[serde(flatten)]
    pub(super) list_context: SandboxListContext,
}

#[derive(Debug, Deserialize)]
pub(super) struct PortCreateSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    port: String,
    label: String,
    access: String,
    #[serde(default)]
    dialog: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct PortDeleteSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    port_id: String,
    #[serde(default)]
    dialog: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct ResizePlanSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    cpu_millicores: String,
    memory_mb: String,
    disk_gb: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct ResizeApplySubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    environment_id: String,
    cpu_millicores: String,
    memory_mb: String,
    disk_gb: String,
    request_id: String,
    #[serde(default)]
    allow_restart: String,
    #[serde(default)]
    force: String,
}

// Deliberately not Debug. Secret-source inputs must not become available to
// derived diagnostics, retained form models, or errors.
struct EnvironmentSubmission {
    csrf: String,
    draft_id: String,
    dedicated_cpu: bool,
    input: CreateInput,
    environment_vars_raw: String,
    environment_vars_error: Option<String>,
    repository_skills_raw: String,
    repository_skills_error: Option<String>,
    network_policy: String,
    mesh_network_selection: String,
    mesh_network_custom: String,
    mesh_network_access: String,
    tailscale_selection: String,
    tailscale_control_url: String,
    tailscale_accept_routes: bool,
    visibility: String,
    desktop_wallpaper: String,
    placement: String,
    region: String,
    source_snapshot_id: String,
    preset_name: String,
    save_preset: bool,
    agent_secret_supplied: bool,
    sources: Result<crate::environment_source_forms::SourceSubmission, ()>,
    inbound_channels: Option<(
        crate::assistant_channels_connect::InboundChannelsView,
        String,
    )>,
}

impl EnvironmentSubmission {
    fn parse(bytes: &[u8]) -> Result<Self, ()> {
        let mut values = HashMap::<String, String>::new();
        let mut repositories = BTreeMap::<usize, RepositoryInput>::new();
        let mut app_ports = BTreeMap::<usize, PortInput>::new();
        let mut agent_secret_supplied = false;

        for (key, value) in url::form_urlencoded::parse(bytes) {
            // Browsers serialize textarea line breaks as CRLF. Bash needs LF,
            // and the size limit applies to the script that will run.
            let value = if key == "startup_script" && value.contains("\r\n") {
                value.replace("\r\n", "\n")
            } else {
                value.into_owned()
            };
            if key.len() > 128 || value.len() > MAX_FIELD {
                return Err(());
            }
            let key = key.into_owned();
            if let Some(index) = indexed_key(&key, "repo_url_") {
                if index >= MAX_REPOSITORIES {
                    return Err(());
                }
                repositories.entry(index).or_default().url = value;
            } else if let Some(index) = indexed_key(&key, "repo_branch_") {
                if index >= MAX_REPOSITORIES {
                    return Err(());
                }
                repositories.entry(index).or_default().branch = value;
            } else if let Some(index) = indexed_key(&key, "repo_mount_") {
                if index >= MAX_REPOSITORIES {
                    return Err(());
                }
                repositories.entry(index).or_default().mount_path = value;
            } else if let Some(index) = indexed_key(&key, "app_port_") {
                if index >= MAX_APP_PORTS {
                    return Err(());
                }
                app_ports.entry(index).or_default().port = value;
            } else if let Some(index) = indexed_key(&key, "app_label_") {
                if index >= MAX_APP_PORTS {
                    return Err(());
                }
                app_ports.entry(index).or_default().label = value;
            } else if let Some(index) = indexed_key(&key, "app_access_") {
                if index >= MAX_APP_PORTS {
                    return Err(());
                }
                app_ports.entry(index).or_default().access = value;
            } else if matches!(
                key.as_str(),
                "secret_project" | "secret_project_environment" | "credential_profile"
            ) {
                // Parsed exactly once by the metadata-only source adapter below.
            } else if key.starts_with("agent_secret_") {
                if !value.trim().is_empty() {
                    agent_secret_supplied = true;
                }
            } else {
                values.entry(key).or_insert(value);
            }
        }

        let inbound_channels_enabled = matches!(
            take(&mut values, "inbound_channels_enabled").as_str(),
            "1" | "true" | "on"
        );
        let inbound_channels = if inbound_channels_enabled {
            let agent = take(&mut values, "inbound_channels_agent");
            let view = crate::assistant_channels_connect::InboundChannelsView {
                environment_id: String::new(),
                enabled: true,
                agent: if agent.trim().is_empty() {
                    "claude".to_owned()
                } else {
                    agent.trim().to_owned()
                },
                wake_on_event: matches!(
                    take(&mut values, "inbound_channels_wake_on_event").as_str(),
                    "1" | "true" | "on"
                ),
                gmail_enabled: matches!(
                    take(&mut values, "inbound_channels_gmail").as_str(),
                    "1" | "true" | "on"
                ),
                gmail_filter: take(&mut values, "inbound_channels_gmail_filter"),
                slack_enabled: matches!(
                    take(&mut values, "inbound_channels_slack").as_str(),
                    "1" | "true" | "on"
                ),
                slack_channel_ids: take(&mut values, "inbound_channels_slack_channels"),
                messaging_enabled: matches!(
                    take(&mut values, "inbound_channels_messaging").as_str(),
                    "1" | "true" | "on"
                ),
                messaging_allowed_senders: take(&mut values, "inbound_channels_messaging_senders"),
                messaging_webhook_path: String::new(),
                messaging_webhook_secret_configured: false,
                messaging_verified_sender: String::new(),
                messaging_default: false,
            };
            Some((
                view,
                take(&mut values, "inbound_channels_messaging_webhook_secret"),
            ))
        } else {
            None
        };

        let environment_vars_raw = take(&mut values, "environment_vars");
        let (environment, environment_vars_error) =
            match super::project_yaml_import::parse_environment_vars_text(&environment_vars_raw) {
                Ok(env) => (env, None),
                Err(err) => (BTreeMap::new(), Some(err)),
            };
        let repository_skills_raw = take(&mut values, "repository_skills");
        let (skills, repository_skills_error) =
            match super::project_yaml_import::parse_repository_skills_text(&repository_skills_raw) {
                Ok(skills) => (skills, None),
                Err(err) => (Vec::new(), Some(err)),
            };

        Ok(Self {
            csrf: take(&mut values, "_csrf"),
            draft_id: take(&mut values, "creation_draft"),
            environment_vars_raw,
            environment_vars_error,
            repository_skills_raw,
            repository_skills_error,
            network_policy: take(&mut values, "network_policy"),
            mesh_network_selection: take(&mut values, "mesh_network_selection"),
            mesh_network_custom: take(&mut values, "mesh_network_custom"),
            mesh_network_access: take(&mut values, "mesh_network_access"),
            tailscale_selection: take(&mut values, "tailscale_selection"),
            tailscale_control_url: take(&mut values, "tailscale_control_url"),
            tailscale_accept_routes: !take(&mut values, "tailscale_accept_routes").is_empty(),
            visibility: normalize_visibility(&take(&mut values, "visibility")).to_owned(),
            desktop_wallpaper: normalize_desktop_wallpaper(&take(&mut values, "desktop_wallpaper"))
                .to_owned(),
            placement: take(&mut values, "placement").trim().to_owned(),
            region: take(&mut values, "region").trim().to_owned(),
            source_snapshot_id: take(&mut values, "source_snapshot_id").trim().to_owned(),
            preset_name: take(&mut values, "preset_name"),
            save_preset: take(&mut values, "save_preset") == "true",
            dedicated_cpu: matches!(
                take(&mut values, "dedicated_cpu").as_str(),
                "1" | "true" | "on"
            ),
            input: CreateInput {
                name: take(&mut values, "name"),
                preset_id: take(&mut values, "preset_id"),
                image: take(&mut values, "image"),
                install_command: take(&mut values, "install_command"),
                startup_script: take(&mut values, "startup_script"),
                cpu: take(&mut values, "cpu"),
                memory: take(&mut values, "memory"),
                disk: take(&mut values, "disk"),
                ttl: take(&mut values, "ttl"),
                idle_stop: take(&mut values, "idle_stop"),
                idle_suspend: take(&mut values, "idle_suspend"),
                idle_hibernate: take(&mut values, "idle_hibernate"),
                isolation_tier: take(&mut values, "isolation_tier"),
                repositories: repositories.into_values().collect(),
                app_ports: app_ports.into_values().collect(),
                application_previews_explicit: take(&mut values, "application_previews_explicit")
                    == "true",
                environment,
                skills,
            },
            agent_secret_supplied,
            sources: crate::environment_source_forms::SourceSubmission::parse(bytes),
            inbound_channels,
        })
    }

    fn form_view(&self, token: String) -> EnvironmentCreateFormView {
        let mut sources = crate::view::EnvironmentSourceFieldsView::default();
        if let Ok(submission) = &self.sources {
            submission.hydrate(&mut sources);
        }
        let input = &self.input;
        EnvironmentCreateFormView {
            csrf_token: token,
            draft_actor: String::new(),
            draft_organization: String::new(),
            draft_id: if crate::environment_drafts::canonical_id(&self.draft_id) {
                self.draft_id.clone()
            } else {
                uuid::Uuid::new_v4().to_string()
            },
            draft_return: crate::environment_drafts::DraftReturn::default(),
            draft_restore_allowed: false,
            draft_restored: false,
            options_loading: false,
            expanded: true,
            name: input.name.trim().to_owned(),
            placement: self.placement.clone(),
            region: self.region.clone(),
            regions: Vec::new(),
            preset_id: input.preset_id.trim().to_owned(),
            source_snapshot_id: self.source_snapshot_id.clone(),
            snapshot_query: String::new(),
            preset_name: self.preset_name.trim().to_owned(),
            preset_error: String::new(),
            preset_saved: false,
            network_policy: self.network_policy.trim().to_owned(),
            network_policies: None,
            mesh_network_selection: self.mesh_network_selection.trim().to_owned(),
            mesh_network_custom: self.mesh_network_custom.trim().to_owned(),
            mesh_network_access: self.mesh_network_access.trim().to_owned(),
            mesh_networks: Vec::new(),
            tailscale_selection: self.tailscale_selection.trim().to_owned(),
            tailscale_control_url: self.tailscale_control_url.trim().to_owned(),
            tailscale_accept_routes: self.tailscale_accept_routes,
            tailscale_connections: None,
            visibility: normalize_visibility(&self.visibility).to_owned(),
            desktop_wallpaper: normalize_desktop_wallpaper(&self.desktop_wallpaper).to_owned(),
            image: input.image.trim().to_owned(),
            repositories: repository_rows(&input.repositories),
            install_command: input.install_command.clone(),
            startup_script: input.startup_script.clone(),
            environment_vars: self.environment_vars_raw.clone(),
            environment_vars_error: String::new(),
            repository_skills: self.repository_skills_raw.clone(),
            repository_skills_error: String::new(),
            cpu: input.cpu.trim().to_owned(),
            memory: input.memory.trim().to_owned(),
            disk: input.disk.trim().to_owned(),
            // Legacy `0`, `infinity` and `∞` mean the default; never echo them.
            ttl: if ttl_uses_default(&input.ttl) {
                String::new()
            } else {
                input.ttl.trim().to_owned()
            },
            idle_stop: input.idle_stop.trim().to_owned(),
            idle_suspend: input.idle_suspend.trim().to_owned(),
            idle_hibernate: input.idle_hibernate.trim().to_owned(),
            dedicated_cpu: self.dedicated_cpu,
            isolation_tier: input.isolation_tier.trim().to_owned(),
            confidential_available: false,
            show_confidential_controls: false,
            gvisor_available: false,
            preview_base_domain: String::new(),
            github_install_url: String::new(),
            app_ports: app_port_rows(&input.app_ports),
            presets: Vec::new(),
            snapshots: Vec::new(),
            hosts: Vec::new(),
            sources,
            placement_error: String::new(),
            snapshot_error: String::new(),
            repo_error: String::new(),
            image_error: String::new(),
            name_error: String::new(),
            cpu_error: String::new(),
            memory_error: String::new(),
            disk_error: String::new(),
            ttl_error: String::new(),
            idle_stop_error: String::new(),
            idle_suspend_error: String::new(),
            idle_hibernate_error: String::new(),
            form_error: String::new(),
            credit_refusal: None,
            account_locked: false,
            plan_gate: None,
            plan_limits: None,
            reserved_cpu_allowed: true,
            gvisor_discount_percent: None,
        }
    }

    fn apply_selected_preset_defaults(&mut self, options: &EnvironmentCreateOptions) {
        let Some(preset) = options
            .presets
            .iter()
            .find(|preset| preset.id == self.input.preset_id.trim())
        else {
            return;
        };
        self.input.apply_preset_defaults(&PresetDefaults {
            image: preset.image.clone(),
            cpu_millicores: preset.default_cpu_millicores,
            memory_mib: preset.default_memory_mib,
            disk_gib: preset.default_disk_gib,
            ttl_seconds: preset.default_ttl_seconds,
            install_command: preset.default_install_command.clone(),
            startup_script: preset.default_startup_script.clone(),
            app_ports: preset
                .default_app_ports
                .iter()
                .map(|port| PortInput {
                    port: port.port.clone(),
                    label: port.label.clone(),
                    access: port.access.clone(),
                })
                .collect(),
        });
    }

    fn validate_and_draft(
        &self,
        org_id: &str,
        form: &mut EnvironmentCreateFormView,
    ) -> Option<CreateEnvironmentRequest> {
        self.validate_and_draft_inner(org_id, form, true)
    }

    fn validate_and_draft_preset(
        &self,
        org_id: &str,
        form: &mut EnvironmentCreateFormView,
    ) -> Option<CreateEnvironmentRequest> {
        self.validate_and_draft_inner(org_id, form, false)
    }

    fn validate_and_draft_inner(
        &self,
        org_id: &str,
        form: &mut EnvironmentCreateFormView,
        require_sources: bool,
    ) -> Option<CreateEnvironmentRequest> {
        let mut project_invalid = false;
        if let Some(error) = &self.environment_vars_error {
            form.environment_vars_error = error.clone();
            project_invalid = true;
        }
        if let Some(error) = &self.repository_skills_error {
            form.repository_skills_error = error.clone();
            project_invalid = true;
        }
        let draft = match self
            .input
            .draft_with_tiers(form.confidential_available, form.gvisor_available)
        {
            Ok(mut draft) => {
                if !self.network_policy.trim().is_empty() {
                    draft.project_spec.network = Some(codewire_project::NetworkBinding {
                        policy: self.network_policy.trim().to_owned(),
                    });
                }
                Some(draft)
            }
            Err(errors) => {
                for error in errors {
                    if error.reason == CreateReason::ProjectInvalid {
                        project_invalid = true;
                    } else {
                        place_create_error(form, error);
                    }
                }
                None
            }
        };
        if self.source_snapshot_id.is_empty() {
            let trimmed_image = self.input.image.trim();
            if !trimmed_image.is_empty()
                && form.image_error.is_empty()
                && let Err(error) = codewire_project::validate_oci_image_ref(trimmed_image)
            {
                form.image_error = error.to_string();
            }
        }
        if require_sources && (self.agent_secret_supplied || self.sources.is_err()) {
            form.form_error = PROTECTED_SECRET_ACCESS_UNAVAILABLE.to_owned();
        }
        let selected_host = if self.placement.is_empty() {
            None
        } else if let Some(host) = self.placement.strip_prefix("host:") {
            if host.is_empty() || !valid_identifier(host) {
                form.placement_error = "Choose Cloud or an enrolled host.".to_owned();
                None
            } else {
                if !require_sources {
                    form.preset_error =
                        "Presets cannot pin a host placement. Choose Cloud first.".to_owned();
                }
                if self.dedicated_cpu {
                    form.placement_error =
                        "Reserved CPU is only supported on hosted cloud VMs, not enrolled hosts."
                            .to_owned();
                }
                if !self.source_snapshot_id.is_empty() {
                    form.placement_error =
                        "Environments on a host cannot start from a hosted snapshot.".to_owned();
                }
                Some(host.to_owned())
            }
        } else {
            form.placement_error = "Choose Cloud or an enrolled host.".to_owned();
            None
        };
        if !self.source_snapshot_id.is_empty() {
            if !valid_identifier(&self.source_snapshot_id) {
                form.snapshot_error = "Choose a valid snapshot.".to_owned();
            }
            if !require_sources {
                form.preset_error =
                    "Presets cannot include a private snapshot. Choose No snapshot first."
                        .to_owned();
            }
            if self.input.isolation_tier.trim() == "confidential" {
                form.snapshot_error =
                    "Confidential Sandboxes cannot start from a snapshot.".to_owned();
            }
            if self
                .input
                .repositories
                .iter()
                .any(|repo| !repo.url.trim().is_empty())
            {
                form.repo_error =
                    "A Sandbox started from a snapshot takes its files from the snapshot, not a repository."
                        .to_owned();
            }
            if form
                .presets
                .iter()
                .find(|preset| preset.id == self.input.preset_id.trim())
                .is_some_and(|preset| preset.has_repositories)
            {
                form.snapshot_error =
                    "This preset clones repositories, which cannot be combined with a snapshot. Choose No preset or a preset without repositories."
                        .to_owned();
            }
            let min_gib = form.selected_snapshot_min_disk_gib();
            if min_gib > 0
                && let Ok(requested) = self.input.disk.trim().parse::<u64>()
                && requested < min_gib
            {
                form.disk_error =
                    format!("Disk must be at least {min_gib} GiB for the selected snapshot.");
            }
        }
        let has_errors = if require_sources {
            form.has_errors()
        } else {
            form.has_non_source_errors()
        };
        if has_errors {
            return None;
        }
        // Reported only when nothing else is wrong, as the project is built
        // only from fields that passed.
        if project_invalid {
            form.form_error = CreateError {
                field: CreateField::Form,
                reason: CreateReason::ProjectInvalid,
            }
            .to_string();
        }
        let default_selection = Default::default();
        let selection = if require_sources {
            &self.sources.as_ref().ok()?.selection
        } else {
            &default_selection
        };
        let mut request = codewire_project_proto::create_request(org_id, draft?, selection);
        request.dedicated_cpu = self.dedicated_cpu
            && selected_host.is_none()
            && request.isolation_tier.as_known()
                == Some(codewire_proto::codewire::v1::IsolationTier::Standard);
        if !self.source_snapshot_id.is_empty() {
            request.source_snapshot_id = self.source_snapshot_id.clone();
        }
        if let Some(host) = selected_host {
            request.placement = Some(codewire_proto::codewire::v1::EnvironmentPlacement {
                host,
                ..Default::default()
            })
            .into();
            request.request_id = uuid::Uuid::new_v4().to_string();
        } else if !self.region.is_empty() && self.source_snapshot_id.is_empty() {
            // A snapshot pins the new sandbox's immutable (region, cell_id);
            // omit the region dropdown value so creating from a non-default
            // region snapshot inherits its region instead of conflicting.
            request.region = Some(self.region.clone());
        }
        if let Some(network) = self.selected_mesh_network() {
            request.network = network.to_owned();
            if let Some(access) = crate::mesh_connect::parse_access_value(&self.mesh_network_access)
            {
                request.network_access = access.into();
            }
        }
        request.tailscale = self.tailscale_selection_proto().into();
        request.visibility = match self.visibility.trim() {
            "organization" => codewire_proto::codewire::v1::EnvironmentVisibility::Organization,
            _ => codewire_proto::codewire::v1::EnvironmentVisibility::Private,
        }
        .into();
        request.desktop_wallpaper = match self.desktop_wallpaper.trim() {
            "black" => codewire_proto::codewire::v1::EnvironmentDesktopWallpaper::Black,
            _ => codewire_proto::codewire::v1::EnvironmentDesktopWallpaper::Anime,
        }
        .into();
        Some(request)
    }

    fn selected_mesh_network(&self) -> Option<&str> {
        let selected = self.mesh_network_selection.trim();
        if let Some(name) = selected.strip_prefix("net:") {
            let trimmed = name.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        } else if selected == "custom" {
            let trimmed = self.mesh_network_custom.trim();
            (!trimmed.is_empty()).then_some(trimmed)
        } else {
            None
        }
    }

    fn tailscale_selection_proto(
        &self,
    ) -> Option<codewire_proto::codewire::v1::CreateEnvironmentTailscaleSelection> {
        let selected = self.tailscale_selection.trim();
        if selected.is_empty() {
            return None;
        }
        if let Some(connection_id) = selected.strip_prefix("conn:") {
            let connection_id = connection_id.trim();
            if connection_id.is_empty() {
                return None;
            }
            return Some(
                codewire_proto::codewire::v1::CreateEnvironmentTailscaleSelection {
                    connection_id: connection_id.to_owned(),
                    ..Default::default()
                },
            );
        }
        if selected == "interactive" {
            return Some(
                codewire_proto::codewire::v1::CreateEnvironmentTailscaleSelection {
                    interactive: true,
                    control_url: self.tailscale_control_url.trim().to_owned(),
                    accept_routes: self.tailscale_accept_routes,
                    ..Default::default()
                },
            );
        }
        None
    }
}

/// Puts a refusal on the form field it belongs to.
fn place_create_error(form: &mut EnvironmentCreateFormView, error: CreateError) {
    let message = error.to_string();
    let slot = match error.field {
        CreateField::Repositories => &mut form.repo_error,
        CreateField::Image => &mut form.image_error,
        CreateField::Name => &mut form.name_error,
        CreateField::Cpu => &mut form.cpu_error,
        CreateField::Memory => &mut form.memory_error,
        CreateField::Disk => &mut form.disk_error,
        CreateField::Ttl => &mut form.ttl_error,
        CreateField::IdleStop => &mut form.idle_stop_error,
        CreateField::IdleSuspend => &mut form.idle_suspend_error,
        CreateField::IdleHibernate => &mut form.idle_hibernate_error,
        CreateField::Form => &mut form.form_error,
        CreateField::PortNumber(row) => &mut form.app_ports[row].port_error,
        CreateField::PortLabel(row) => &mut form.app_ports[row].label_error,
        CreateField::PortAccess(row) => &mut form.app_ports[row].access_error,
    };
    *slot = message;
}

fn validated_dashboard_project_spec(
    draft: &CreateEnvironmentRequest,
    presets: &[crate::view::EnvironmentPresetOption],
) -> Result<ProjectSpec, &'static str> {
    let project_spec = dashboard_project_spec(draft)?;
    let preset_is_safe = match draft
        .preset_id
        .as_deref()
        .map(str::trim)
        .filter(|preset_id| !preset_id.is_empty())
    {
        Some(preset_id) => presets
            .iter()
            .find(|preset| preset.id == preset_id)
            .is_some_and(|preset| !preset.uses_protected_secret_bindings),
        None => true,
    };
    if crate::environment_source_forms::create_selection(draft).is_err() || !preset_is_safe {
        return Err(PROTECTED_SECRET_ACCESS_UNAVAILABLE);
    }
    if (project_spec.secrets.user.is_some() && !draft.confirm_personal_secrets)
        || (project_spec.credentials.is_some() && !draft.confirm_personal_credentials)
    {
        return Err(
            "Confirm personal application secrets and provider access independently before creating the Sandbox.",
        );
    }
    ensure_dashboard_project_support(&project_spec)?;
    Ok(project_spec)
}

fn dashboard_project_spec(draft: &CreateEnvironmentRequest) -> Result<ProjectSpec, &'static str> {
    draft
        .project_spec
        .as_option()
        .cloned()
        .ok_or(PROJECT_SPEC_INVALID)
        .and_then(|project_spec| {
            codewire_project_proto::from_proto(project_spec).map_err(|_| PROJECT_SPEC_INVALID)
        })
}

fn ensure_dashboard_project_support(project_spec: &ProjectSpec) -> Result<(), &'static str> {
    let expected_working_directory = match project_spec.repositories.as_slice() {
        [repository] => repository.destination.as_str(),
        _ => "/workspace",
    };
    let repositories_supported = project_spec.repositories.iter().all(|repository| {
        repository.revision.is_empty()
            && valid_repository_url(&repository.source)
            && repository.destination.starts_with("/workspace/")
    });
    let ports_supported = project_spec.application_ports.len() <= MAX_APP_PORTS
        && project_spec.application_ports.iter().all(|port| {
            valid_port_label(&port.label)
                && matches!(port.access.as_str(), "creator" | "org_members" | "public")
        });
    let skills_supported = project_spec
        .skills
        .iter()
        .all(|skill| skill.source == codewire_project::SkillSource::Repository);
    if !project_spec.preset.is_empty()
        || project_spec.working_directory != expected_working_directory
        || !skills_supported
        || !repositories_supported
        || !ports_supported
        || project_spec.install_command.len() > MAX_FIELD
        || project_spec.startup_script.len() > MAX_FIELD
    {
        return Err(PROJECT_FEATURE_UNAVAILABLE);
    }
    Ok(())
}

fn with_dashboard_draft<T>(
    draft: CreateEnvironmentRequest,
    presets: &[crate::view::EnvironmentPresetOption],
    dispatch: impl FnOnce(CreateEnvironmentRequest) -> T,
) -> Result<T, &'static str> {
    validated_dashboard_project_spec(&draft, presets)?;
    Ok(dispatch(draft))
}

pub(super) async fn page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<EnvironmentsQuery>,
    headers: HeaderMap,
) -> Response {
    render_page(
        state,
        slug,
        query,
        headers,
        false,
        Default::default(),
        false,
    )
    .await
}

pub(super) async fn new_page(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    query: Result<Query<EnvironmentsQuery>, QueryRejection>,
    RawQuery(raw): RawQuery,
    headers: HeaderMap,
) -> Response {
    let draft_return = crate::environment_drafts::DraftReturn::parse(raw.as_deref());
    // Explicit returns have no inventory/source-editor selectors. A malformed
    // discarded selector must not reject navigation before authentication.
    let query = match create_return_query(query, &draft_return) {
        Ok(query) => query,
        Err(error) => return error.into_response(),
    };
    let canonicalize = draft_return.requested() && !draft_return.canonical_query(raw.as_deref());
    render_page(
        state,
        slug,
        query,
        headers,
        true,
        draft_return,
        canonicalize,
    )
    .await
}

fn create_return_query(
    query: Result<Query<EnvironmentsQuery>, QueryRejection>,
    draft_return: &crate::environment_drafts::DraftReturn,
) -> Result<EnvironmentsQuery, QueryRejection> {
    if draft_return.requested() {
        Ok(EnvironmentsQuery::default())
    } else {
        query.map(|Query(query)| query)
    }
}

#[cfg(test)]
mod draft_return_tests {
    use super::*;

    #[test]
    fn explicit_return_discards_invalid_and_conflicting_inventory_selectors() {
        for uri in [
            "/org/new/?creation_draft=00000000-0000-4000-8000-000000000003&destroyed=bogus",
            "/org/new/?sources=first&sources=second&creation_draft=unavailable",
            "/org/new/?creation_draft=unavailable&sources=editor&ports=other&resize_environment=another&search=private-canary",
        ] {
            let uri: axum::http::Uri = uri.parse().unwrap();
            let navigation = crate::environment_drafts::DraftReturn::parse(uri.query());
            assert!(navigation.requested());
            let query = create_return_query(Query::try_from_uri(&uri), &navigation).unwrap();
            assert!(query.sources.is_empty() && query.ports.is_empty());
            assert!(query.resize_environment.is_empty() && query.search.is_empty());
            assert!(!query.destroyed);
        }
    }

    #[test]
    fn ordinary_inventory_query_keeps_original_values_and_rejection() {
        let uri = axum::http::Uri::from_static("/org/new/?search=app&state=running");
        let query = create_return_query(Query::try_from_uri(&uri), &Default::default()).unwrap();
        assert_eq!(query.search, "app");
        assert_eq!(query.state, "running");
        let invalid = axum::http::Uri::from_static("/org/new/?destroyed=bogus");
        let response =
            create_return_query(Query::try_from_uri(&invalid), &Default::default()).unwrap_err();
        assert_eq!(response.into_response().status(), StatusCode::BAD_REQUEST);
    }
}

async fn render_page(
    state: AppState,
    slug: String,
    query: EnvironmentsQuery,
    headers: HeaderMap,
    create_open: bool,
    draft_return: crate::environment_drafts::DraftReturn,
    canonicalize: bool,
) -> Response {
    let continuation = if create_open {
        let draft_query = draft_return.query();
        if !draft_query.is_empty() {
            format!("/{slug}/new/{draft_query}")
        } else if valid_identifier(&query.snapshot) {
            let mut encoded = url::form_urlencoded::Serializer::new(String::new());
            encoded.append_pair("snapshot", &query.snapshot);
            format!("/{slug}/new/?{}", encoded.finish())
        } else {
            format!("/{slug}/new/")
        }
    } else {
        environments_path(&slug)
    };
    let mut timing = crate::server_timing::ServerTiming::start();
    // The page shell renders without waiting for inventory: the rail, the
    // Sandbox list and the Create choices load as fragments after it. Only a
    // page that opens one Sandbox's panel, or reports a deletion, reads
    // inventory before it renders.
    let shell_first = !query.has_detail_selector() && query.message != "environment-destroying";
    let (dashboard, organization, cookie) = match if shell_first {
        get_context_without_rail(&state, &headers, &slug, &continuation).await
    } else {
        get_context(&state, &headers, &slug, &continuation).await
    } {
        Ok(context) => context,
        Err(response) => return response,
    };
    timing.mark("shell");
    if canonicalize {
        return redirect(
            format!("/{}/new/{}", organization.slug, draft_return.query()),
            &headers,
        );
    }
    let token = page_csrf_token(&headers);
    let mut form = default_create_form(token.clone(), create_open);
    form.account_locked = organization.cloud_activation_pending;
    if let Some(host_id) = query.placement.strip_prefix("host:")
        && valid_identifier(host_id)
    {
        form.placement = format!("host:{host_id}");
    }
    if let crate::environment_drafts::DraftReturn::Exact(id) = &draft_return {
        form.draft_id.clone_from(id);
    }
    form.draft_return = draft_return;
    if create_open && !form.account_locked && !form.has_selected_host_placement() {
        let return_to = super::onboarding::safe_plan_return_to(&organization.slug, &continuation)
            .unwrap_or_else(|| format!("/{}/new/", organization.slug));
        if let Some(mut gate) = crate::billing_connect::create_plan_gate(
            &state,
            cookie.clone(),
            &organization.id,
            organization.can_admin,
            return_to,
        )
        .await
        {
            gate.error = plan_gate_error(&query.error).to_owned();
            form.plan_gate = Some(gate);
        }
    }
    let page = if shell_first {
        form.draft_actor = match crate::environment_drafts::view_actor(&dashboard) {
            Ok(actor) => actor,
            Err(error) => return connect_page_error(error, &continuation, &headers),
        };
        form.draft_organization.clone_from(&organization.id);
        form.options_loading = !form.account_locked && !form.plan_gated();
        form.show_confidential_controls = state.confidential_storage_enabled;
        form.github_install_url =
            super::credentials::github_app_installation_url(&state.github_app_slug);
        form.gvisor_available = organization.gvisor_environments;
        EnvironmentsPageView {
            environments: Vec::new(),
            environments_loading: true,
            create_form: form,
            source_editor: None,
            port_panel: None,
            trust_summary: None,
            resize_confirmation: None,
            resize_operation: None,
            search: bounded_query(&query.search),
            state: allowlisted_state(&query.state).to_owned(),
            message: page_message(&query.message).to_owned(),
            error: page_error(&query.error).to_owned(),
            start: None,
        }
    } else {
        match build_page(&state, cookie, &organization, &query, form, &dashboard).await {
            Ok(page) => page,
            Err(error) => return connect_page_error(error, &continuation, &headers),
        }
    };
    let websocket_origin = match crate::routes::terminal::browser_websocket_origin(
        &state.public_origin,
        &state.browser_api_origin,
    ) {
        Some(origin) => origin,
        None => return error_page(WebError::BrowserConfigurationUnavailable),
    };
    timing.mark("reads");
    let template = OrganizationEnvironmentsTemplate {
        view: &dashboard,
        organization: &organization,
        page: &page,
    };
    let rendered = if organization.can_admin && page.create_form.plan_gate.is_some() {
        render_billing_page_with_connect_origin(template, &websocket_origin)
    } else {
        render_page_with_connect_origin(template, &websocket_origin)
    };
    let mut response = with_csrf_cookie(rendered, csrf_cookie(&state.public_origin, &token));
    timing.apply(&mut response);
    response
}

pub(super) async fn list_fragment(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<EnvironmentsQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = environments_path(&slug);
    let mut timing = crate::server_timing::ServerTiming::start();
    let (dashboard, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    timing.mark("shell");
    let mut environments =
        match filtered_environments(&state, cookie.clone(), &organization.id, &query).await {
            Ok(environments) => environments,
            Err(error) => return connect_page_error(error, &continuation, &headers),
        };
    timing.mark("reads");
    for environment in &mut environments {
        apply_confidential_visibility(&state, environment);
        apply_sandbox_visibility_presentation(
            &dashboard.account_id,
            organization.can_admin,
            environment,
        );
    }
    // An organization with no Sandboxes at all, not merely none matching a
    // search, gets the start panel. Its refresh says it is showing, and while
    // the organization stays empty the answer changes nothing on screen: the
    // panel keeps its focus and copy feedback and billing is read once.
    let unfiltered = query.search.trim().is_empty()
        && allowlisted_state(&query.state) == "all"
        && !query.destroyed;
    let start = if environments.is_empty() && unfiltered {
        if query.showing == "start" {
            return StatusCode::NO_CONTENT.into_response();
        }
        Some(crate::billing_connect::sandbox_start(&state, cookie.clone(), &organization.id).await)
    } else {
        None
    };
    environment_connect::mark_credential_attention(&state, cookie, &mut environments).await;
    timing.mark("attention");
    let page = super::sandbox_rows::list_page(environments, &query, &headers, start);
    let mut response = render_template(
        StatusCode::OK,
        EnvironmentListTemplate {
            organization: &organization,
            page: &page,
        },
    );
    timing.apply(&mut response);
    response
}

pub(super) async fn rail_fragment(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
) -> Response {
    let continuation = environments_path(&slug);
    let (dashboard, _, _) = match get_context(&state, &headers, &slug, &continuation).await {
        Ok(context) => context,
        Err(response) => return response,
    };
    render_template(StatusCode::OK, SandboxRailTemplate { view: &dashboard })
}

struct CreateOptionsRequest {
    csrf: String,
    actor: String,
    organization: String,
    draft_id: String,
    draft_return: crate::environment_drafts::DraftReturn,
}

impl CreateOptionsRequest {
    fn parse(bytes: &[u8]) -> Result<Self, ()> {
        if bytes.len() > 1024 {
            return Err(());
        }
        let mut values = BTreeMap::new();
        for (key, value) in url::form_urlencoded::parse(bytes) {
            if !matches!(
                key.as_ref(),
                "_csrf" | "actor" | "organization" | "draft_id" | "draft_return"
            ) || values
                .insert(key.into_owned(), value.into_owned())
                .is_some()
            {
                return Err(());
            }
        }
        let csrf = values.remove("_csrf").ok_or(())?;
        let actor = values.remove("actor").ok_or(())?;
        let organization = values.remove("organization").ok_or(())?;
        let draft_id = values.remove("draft_id").ok_or(())?;
        let raw_return = values.remove("draft_return").ok_or(())?;
        let draft_return =
            crate::environment_drafts::DraftReturn::parse(Some(raw_return.trim_start_matches('?')));
        if !values.is_empty()
            || csrf.len() > 64
            || !crate::environment_drafts::actor_id(&actor)
            || !crate::environment_drafts::organization_id(&organization)
            || !crate::environment_drafts::canonical_id(&draft_id)
            || draft_return.query() != raw_return
            || matches!(&draft_return, crate::environment_drafts::DraftReturn::Exact(id) if id != &draft_id)
        {
            return Err(());
        }
        Ok(Self {
            csrf,
            actor,
            organization,
            draft_id,
            draft_return,
        })
    }
}

fn create_options_error(status: StatusCode) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
            (header::CACHE_CONTROL, "private, no-store"),
            (header::VARY, "Cookie"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        "Sandbox choices could not be loaded. Retry without leaving this form.",
    )
        .into_response()
}

/// Fetch optional choices after the editable Create shell has rendered. This
/// endpoint does not create anything and never trusts the submitted identity.
pub(super) async fn create_options_fragment(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    body: Result<RawForm, RawFormRejection>,
) -> Response {
    let request = match body
        .ok()
        .and_then(|body| CreateOptionsRequest::parse(&body.0).ok())
    {
        Some(request) => request,
        None => return create_options_error(StatusCode::BAD_REQUEST),
    };
    if !super::environment_drafts::valid_authority(&headers, &state.public_origin, &request.csrf) {
        return create_options_error(StatusCode::FORBIDDEN);
    }
    let cookie = canonical_cookie(&headers).expect("options authority validated canonical cookie");
    let (identity, organizations) =
        super::dashboard::identity_and_organizations(&state, &headers, cookie.clone()).await;
    let identity = match identity {
        Ok(identity) => identity,
        Err(WebError::Unauthorized) => return create_options_error(StatusCode::UNAUTHORIZED),
        Err(_) => return create_options_error(StatusCode::SERVICE_UNAVAILABLE),
    };
    if enforce_two_factor(&identity).is_err() || identity.id != request.actor {
        return create_options_error(StatusCode::FORBIDDEN);
    }
    let organizations = match organizations {
        Ok(organizations) => organizations,
        Err(_) => return create_options_error(StatusCode::SERVICE_UNAVAILABLE),
    };
    let Some(row) = organizations.iter().find(|row| row.slug == slug) else {
        return create_options_error(StatusCode::NOT_FOUND);
    };
    if row.id != request.organization {
        return create_options_error(StatusCode::FORBIDDEN);
    }
    let organization = OrganizationContext::from_row(row).with_i18n(crate::i18n::I18n::new(
        identity
            .preferred_locale()
            .unwrap_or_else(|| crate::i18n::Locale::from_headers(&headers)),
    ));
    let mut form = default_create_form(request.csrf, true);
    form.account_locked = organization.cloud_activation_pending || !identity.cloud_activated();
    form.draft_actor = identity.id;
    form.draft_organization.clone_from(&organization.id);
    form.draft_id = request.draft_id;
    form.draft_return = request.draft_return;
    form.show_confidential_controls = state.confidential_storage_enabled;
    form.github_install_url =
        super::credentials::github_app_installation_url(&state.github_app_slug);
    form.gvisor_available = organization.gvisor_environments;
    if !form.account_locked {
        let mut options =
            match environment_connect::create_options(&state, cookie.clone(), &organization.id)
                .await
            {
                Ok(options) => options,
                Err(_) => return create_options_error(StatusCode::SERVICE_UNAVAILABLE),
            };
        let billing_overview = options.billing_overview.take();
        hydrate_options(&mut form, options);
        let candidate_return = if form.draft_return.requested() {
            format!("/{}/new/{}", organization.slug, form.draft_return.query())
        } else if !form.draft_id.is_empty() {
            format!(
                "/{}/new/?creation_draft={}",
                organization.slug, form.draft_id
            )
        } else {
            format!("/{}/new/", organization.slug)
        };
        let return_to =
            super::onboarding::safe_plan_return_to(&organization.slug, &candidate_return)
                .unwrap_or_else(|| format!("/{}/new/", organization.slug));
        if let Some(overview) = billing_overview.as_ref() {
            form.plan_gate = crate::billing_connect::plan_gate_from_overview(
                &state,
                cookie,
                &organization.id,
                organization.can_admin,
                return_to,
                overview,
            )
            .await;
        }
    }
    form.show_confidential_controls =
        state.confidential_storage_enabled || form.confidential_available;
    let mut response = render_template(
        StatusCode::OK,
        EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        },
    );
    response
        .headers_mut()
        .insert(header::VARY, HeaderValue::from_static("Cookie"));
    response
}

pub(super) async fn create(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    RawForm(bytes): RawForm,
) -> Response {
    let mut submission = match EnvironmentSubmission::parse(&bytes) {
        Ok(submission) => submission,
        Err(()) => return error_page(WebError::CsrfRejected),
    };
    let (dashboard, organization, cookie) = match action_context_without_rail(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        environments_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if organization.cloud_activation_pending {
        let mut form = default_create_form(submission.csrf, true);
        form.account_locked = true;
        return render_create_action_page(
            &state,
            &headers,
            dashboard,
            organization,
            form,
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    }
    let options =
        match environment_connect::create_options(&state, cookie.clone(), &organization.id).await {
            Ok(options) => options,
            Err(error) => return connect_page_error(error, &environments_path(&slug), &headers),
        };
    submission.apply_selected_preset_defaults(&options);
    let mut form = submission.form_view(submission.csrf.clone());
    hydrate_options(&mut form, options);
    form.gvisor_available = organization.gvisor_environments;
    if submission.save_preset {
        let Some(draft) = submission.validate_and_draft_preset(&organization.id, &mut form) else {
            return render_create_action_page(
                &state,
                &headers,
                dashboard,
                organization,
                form,
                StatusCode::UNPROCESSABLE_ENTITY,
            );
        };
        save_create_preset(&state, cookie, &organization, draft, &mut form).await;
        let status = if form.preset_saved {
            StatusCode::OK
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        };
        return render_create_action_page(&state, &headers, dashboard, organization, form, status);
    }

    crate::environment_sources::hydrate_selected_project_environments(
        &state,
        cookie.clone(),
        &organization.id,
        &mut form.sources,
    )
    .await;

    let Some(draft) = submission.validate_and_draft(&organization.id, &mut form) else {
        return render_create_action_page(
            &state,
            &headers,
            dashboard,
            organization,
            form,
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    };

    let create = match with_dashboard_draft(draft, &form.presets, |draft| {
        environment_connect::create_environment(&state, cookie.clone(), draft)
    }) {
        Ok(create) => create,
        Err(message) => {
            form.form_error = message.to_owned();
            return render_create_action_page(
                &state,
                &headers,
                dashboard,
                organization,
                form,
                StatusCode::UNPROCESSABLE_ENTITY,
            );
        }
    };
    match create.await {
        // Land on the new Sandbox, where its setup stages stream live (A5c).
        Ok(environment_id) => {
            if organization.assistant_channels
                && let Some((mut inbound, webhook_secret)) = submission.inbound_channels
            {
                inbound.environment_id = environment_id.clone();
                let _ = crate::assistant_channels_connect::set_environment_inbound_channels(
                    &state,
                    cookie,
                    &organization.id,
                    &inbound,
                    &webhook_secret,
                )
                .await;
            }
            mutation_redirect(
                super::terminal::terminal_path(&slug, &environment_id),
                "environment-created",
                "",
                &headers,
            )
        }
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            login_redirect(&environments_path(&slug), &headers)
        }
        Err(error) => {
            if connect_error_reason(&error)
                .as_deref()
                .and_then(codewire_server_core::connect_error::RefusalReason::from_wire_str)
                == Some(codewire_server_core::connect_error::RefusalReason::PlanRequired)
                && !form.has_selected_host_placement()
            {
                let candidate_return = if !form.draft_id.is_empty() {
                    format!(
                        "/{}/new/?creation_draft={}",
                        organization.slug, form.draft_id
                    )
                } else {
                    format!("/{}/new/", organization.slug)
                };
                let return_to =
                    super::onboarding::safe_plan_return_to(&organization.slug, &candidate_return)
                        .unwrap_or_else(|| format!("/{}/new/", organization.slug));
                form.plan_gate = crate::billing_connect::create_plan_gate(
                    &state,
                    cookie,
                    &organization.id,
                    organization.can_admin,
                    return_to.clone(),
                )
                .await
                .or_else(|| {
                    Some(crate::view::PlanGateView {
                        state: "none".to_owned(),
                        return_to,
                        ..Default::default()
                    })
                });
            } else {
                apply_create_error(&mut form, &error);
            }
            render_create_action_page(
                &state,
                &headers,
                dashboard,
                organization,
                form,
                StatusCode::UNPROCESSABLE_ENTITY,
            )
        }
    }
}

async fn save_create_preset(
    state: &AppState,
    cookie: HeaderValue,
    organization: &OrganizationContext,
    draft: CreateEnvironmentRequest,
    form: &mut EnvironmentCreateFormView,
) {
    let name = form.preset_name.trim();
    if !organization.can_admin || !form.preset_id.is_empty() || !form.source_snapshot_id.is_empty()
    {
        form.preset_error =
            "Choose No preset and No snapshot, and ask an organization admin to save these settings."
                .into();
        return;
    }
    if name.is_empty() || name.chars().count() > 80 {
        form.preset_error = "Enter a name of up to 80 characters.".into();
        return;
    }
    let mut project = match dashboard_project_spec(&draft).and_then(|project| {
        ensure_dashboard_project_support(&project)?;
        Ok(project)
    }) {
        Ok(project) => project,
        Err(message) => {
            form.preset_error = message.to_owned();
            return;
        }
    };
    // Organization presets share workspace settings. Source access is chosen
    // for each Sandbox and confirmed under that Sandbox's creator identity.
    project.secrets = Default::default();
    project.credentials = None;
    let request = codewire_proto::codewire::v1::CreatePresetRequest {
        org_id: organization.id.clone(),
        name: name.to_owned(),
        project_spec: Some(codewire_project_proto::to_proto(project)).into(),
        default_ttl_seconds: draft.ttl_seconds,
        ..Default::default()
    };
    match crate::secrets_presets_connect::create_preset(state, cookie.clone(), request).await {
        Ok(preset_id) => {
            form.preset_name.clear();
            form.preset_saved = true;
            match environment_connect::create_options(
                state,
                cookie,
                &organization.id,
            )
            .await
            {
                Ok(options) => {
                    form.preset_id = preset_id;
                    hydrate_options(form, options);
                }
                Err(_) => form.form_error = "Preset saved. Open Manage presets to verify it.".into(),
            }
        }
        Err(_) => form.preset_error = "The preset could not be saved. Review the settings or check Manage presets before retrying.".into(),
    }
}

pub(super) async fn start(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<EnvironmentIdSubmission>,
) -> Response {
    lifecycle_action(
        &state,
        &headers,
        &slug,
        submission,
        "environment-started",
        |state, cookie, org_id, environment_id| {
            Box::pin(environment_connect::start_environment(
                state,
                cookie,
                org_id,
                environment_id,
            ))
        },
    )
    .await
}

pub(super) async fn update_sources(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    RawForm(bytes): RawForm,
) -> Response {
    let mut identity = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(&bytes) {
        if matches!(key.as_ref(), "_csrf" | "environment_id" | "return_to")
            && (value.len() > MAX_FIELD
                || identity
                    .insert(key.into_owned(), value.into_owned())
                    .is_some())
        {
            return error_page(WebError::CsrfRejected);
        }
    }
    let csrf = take(&mut identity, "_csrf");
    let environment = take(&mut identity, "environment_id");
    if !valid_identifier(&environment) {
        return error_page(WebError::CsrfRejected);
    }
    if !codewire_server_core::organization_slug::valid_organization_slug(&slug) {
        return error_page(WebError::NotFound);
    }
    let detail = take(&mut identity, "return_to") == "detail";
    let target = if detail {
        super::terminal::terminal_path(&slug, &environment)
    } else {
        environments_path(&slug)
    };
    let (_, organization, cookie) =
        match action_context(&state, &headers, &slug, &csrf, target.clone()).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let request = match crate::environment_source_forms::update_request(
        &bytes,
        &organization.id,
        &environment,
    ) {
        Ok(request) => request,
        Err(()) => {
            return mutation_redirect(target, "", "source-selection-invalid", &headers);
        }
    };
    match environment_connect::update_environment_sources(&state, cookie, request).await {
        Ok(outcome) => mutation_redirect(target, outcome, "", &headers),
        Err(error) if error.code == ErrorCode::Unauthenticated => login_redirect(&target, &headers),
        Err(error) => mutation_redirect(
            target,
            "",
            match error.code {
                ErrorCode::Aborted | ErrorCode::AlreadyExists => "source-selection-stale",
                ErrorCode::FailedPrecondition => "source-confirmation-required",
                ErrorCode::PermissionDenied => "not-authorized",
                _ => "source-change-unconfirmed",
            },
            &headers,
        ),
    }
}

pub(super) async fn stop(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<EnvironmentIdSubmission>,
) -> Response {
    lifecycle_action(
        &state,
        &headers,
        &slug,
        submission,
        "environment-stopping",
        |state, cookie, org_id, environment_id| {
            Box::pin(environment_connect::stop_environment(
                state,
                cookie,
                org_id,
                environment_id,
            ))
        },
    )
    .await
}

pub(super) async fn delete(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<EnvironmentIdSubmission>,
) -> Response {
    lifecycle_action(
        &state,
        &headers,
        &slug,
        submission,
        "environment-destroying",
        |state, cookie, org_id, environment_id| {
            Box::pin(environment_connect::delete_environment(
                state,
                cookie,
                org_id,
                environment_id,
            ))
        },
    )
    .await
}

pub(super) async fn resize_plan(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<ResizePlanSubmission>,
) -> Response {
    let (dashboard, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        environments_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let Some((cpu_millicores, memory_mb, disk_gb)) = resize_submission_resources(
        &submission.environment_id,
        &submission.cpu_millicores,
        &submission.memory_mb,
        &submission.disk_gb,
    ) else {
        return mutation_redirect(environments_path(&slug), "", "invalid", &headers);
    };
    let result = environment_connect::plan_environment_resize(
        &state,
        cookie.clone(),
        organization.id.clone(),
        submission.environment_id,
        cpu_millicores,
        memory_mb,
        disk_gb,
    )
    .await;
    let response = match result {
        Ok(response) => response,
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(&environments_path(&slug), &headers);
        }
        Err(error) => {
            let code = if environment_connect::resize_refused_during_setup(&error) {
                "setup-running"
            } else {
                mutation_error(&error)
            };
            return mutation_redirect(environments_path(&slug), "", code, &headers);
        }
    };
    let (plan, environment) = response;
    let form = default_create_form(submission.csrf, false);
    let query = EnvironmentsQuery::default();
    let mut page = match build_page(&state, cookie, &organization, &query, form, &dashboard).await {
        Ok(page) => page,
        Err(error) => return connect_page_error(error, &environments_path(&slug), &headers),
    };
    page.resize_confirmation = Some(environment_connect::resize_confirmation(
        environment,
        plan,
        uuid::Uuid::new_v4().simple().to_string(),
    ));
    render_environments_page(
        &state,
        &headers,
        dashboard,
        organization,
        page,
        StatusCode::OK,
    )
}

pub(super) async fn resize_apply(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<ResizeApplySubmission>,
) -> Response {
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        environments_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let Some((cpu_millicores, memory_mb, disk_gb)) = resize_submission_resources(
        &submission.environment_id,
        &submission.cpu_millicores,
        &submission.memory_mb,
        &submission.disk_gb,
    ) else {
        return mutation_redirect(environments_path(&slug), "", "invalid", &headers);
    };
    if submission.request_id.trim().is_empty() || submission.request_id.len() > 128 {
        return mutation_redirect(environments_path(&slug), "", "invalid", &headers);
    }
    let allow_restart = checkbox_checked(&submission.allow_restart);
    let force = checkbox_checked(&submission.force);
    let response = environment_connect::resize_environment(
        &state,
        cookie,
        ResizeEnvironmentRequest {
            org_id: organization.id,
            environment_id: submission.environment_id.clone(),
            cpu_millicores,
            memory_mb,
            disk_gb,
            request_id: submission.request_id,
            force,
            disruption_policy: if allow_restart {
                EnvironmentResizeDisruptionPolicy::AllowRestart
            } else {
                EnvironmentResizeDisruptionPolicy::LiveOnly
            }
            .into(),
            ..Default::default()
        },
    )
    .await;
    let response = match response {
        Ok(response) => response,
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(&environments_path(&slug), &headers);
        }
        Err(error) => {
            return mutation_redirect(
                environments_path(&slug),
                "",
                mutation_error(&error),
                &headers,
            );
        }
    };
    resize_operation_redirect(&headers, &slug, &submission.environment_id, &response.id)
}

pub(super) async fn resize_operation_fragment(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    Query(query): Query<EnvironmentsQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = environments_path(&slug);
    let (_, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    if !valid_identifier(&query.resize_environment) || !valid_identifier(&query.resize_operation) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let operation = environment_connect::environment_resize_operation(
        &state,
        cookie,
        organization.id.clone(),
        query.resize_environment,
        query.resize_operation,
    )
    .await;
    let (operation, _) = match operation {
        Ok(operation) => operation,
        Err(error) => return connect_page_error(error, &continuation, &headers),
    };
    render_template(
        StatusCode::OK,
        EnvironmentResizeOperationTemplate {
            organization: &organization,
            operation: &environment_connect::resize_operation_view(operation),
        },
    )
}

pub(super) async fn create_port(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<PortCreateSubmission>,
) -> Response {
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        environments_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !valid_identifier(&submission.environment_id) {
        if submission.dialog && headers.contains_key(HTMX_REQUEST) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        return mutation_redirect(environments_path(&slug), "", "invalid", &headers);
    }
    let port = submission
        .port
        .parse::<i32>()
        .ok()
        .filter(|port| (1..=65_535).contains(port));
    let result = match port {
        None => "invalid-port",
        Some(2222) => "reserved-port",
        Some(_) if !valid_port_label(&submission.label) => "invalid-port-label",
        Some(_)
            if !matches!(
                submission.access.as_str(),
                "creator" | "org_members" | "public"
            ) =>
        {
            "invalid-port-access"
        }
        Some(port) => match environment_connect::create_port(
            &state,
            cookie.clone(),
            CreatePortRequest {
                org_id: organization.id.clone(),
                environment_id: submission.environment_id.clone(),
                port,
                label: submission.label.clone(),
                access: port_access(&submission.access).into(),
                ..Default::default()
            },
        )
        .await
        {
            Ok(()) => "port-created",
            Err(error) if error.code == ErrorCode::Unauthenticated => {
                return login_redirect(&environments_path(&slug), &headers);
            }
            Err(error) if error.code == ErrorCode::PermissionDenied => "not-authorized",
            Err(error) if error.code == ErrorCode::AlreadyExists => "port-conflict",
            Err(_) => "port-unavailable",
        },
    };
    port_response(
        &state,
        &headers,
        &organization,
        cookie,
        PortActionView {
            environment_id: &submission.environment_id,
            modal: submission.dialog,
            result,
            draft: Some((&submission.port, &submission.label, &submission.access)),
        },
    )
    .await
}

pub(super) async fn delete_port(
    State(state): State<AppState>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Form(submission): Form<PortDeleteSubmission>,
) -> Response {
    let (_, organization, cookie) = match action_context(
        &state,
        &headers,
        &slug,
        &submission.csrf,
        environments_path(&slug),
    )
    .await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    if !valid_identifier(&submission.environment_id) || !valid_identifier(&submission.port_id) {
        if submission.dialog && headers.contains_key(HTMX_REQUEST) {
            return StatusCode::BAD_REQUEST.into_response();
        }
        return mutation_redirect(environments_path(&slug), "", "invalid", &headers);
    }
    let result = match environment_connect::delete_port(
        &state,
        cookie.clone(),
        DeletePortRequest {
            org_id: organization.id.clone(),
            environment_id: submission.environment_id.clone(),
            port_id: submission.port_id,
            ..Default::default()
        },
    )
    .await
    {
        Ok(()) => "port-deleted",
        Err(error) if error.code == ErrorCode::Unauthenticated => {
            return login_redirect(&environments_path(&slug), &headers);
        }
        Err(error) if error.code == ErrorCode::PermissionDenied => "not-authorized",
        Err(_) => "port-unavailable",
    };
    port_response(
        &state,
        &headers,
        &organization,
        cookie,
        PortActionView {
            environment_id: &submission.environment_id,
            modal: submission.dialog,
            result,
            draft: None,
        },
    )
    .await
}

pub(super) async fn port_fragment(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !super::terminal::canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let continuation = super::terminal::terminal_path(&slug, &environment_id);
    let (_, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    render_port_dialog(
        &state,
        &headers,
        &organization,
        cookie,
        PortActionView {
            environment_id: &environment_id,
            modal: true,
            result: "",
            draft: None,
        },
    )
    .await
}

pub(super) async fn trust_report_fragment(
    State(state): State<AppState>,
    Path((slug, environment_id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    if !super::terminal::canonical_environment_id(&environment_id)
        || !codewire_server_core::organization_slug::valid_organization_slug(&slug)
    {
        return error_page(WebError::NotFound);
    }
    let continuation = super::terminal::terminal_path(&slug, &environment_id);
    let (_, organization, cookie) =
        match get_context_without_rail(&state, &headers, &slug, &continuation).await {
            Ok(context) => context,
            Err(response) => return response,
        };
    let environment_name = environment_connect::environment_data(
        &state,
        cookie.clone(),
        &organization.id,
        &environment_id,
    )
    .await
    .map(|env| env.name)
    .unwrap_or_default();
    let trust = match environment_connect::environment_trust_summary(
        &state,
        cookie,
        &organization.id,
        &environment_id,
        environment_name,
    )
    .await
    {
        Ok(trust) => trust,
        Err(error) => return connect_page_error(error, &continuation, &headers),
    };
    render_template(
        StatusCode::OK,
        &crate::templates::SandboxTrustReportTemplate { trust: &trust },
    )
}

struct PortActionView<'a> {
    environment_id: &'a str,
    modal: bool,
    result: &'a str,
    draft: Option<(&'a str, &'a str, &'a str)>,
}

async fn port_response(
    state: &AppState,
    headers: &HeaderMap,
    organization: &OrganizationContext,
    cookie: HeaderValue,
    action: PortActionView<'_>,
) -> Response {
    if action.modal && headers.contains_key(HTMX_REQUEST) {
        render_port_dialog(state, headers, organization, cookie, action).await
    } else {
        ports_redirect(
            headers,
            &organization.slug,
            action.environment_id,
            action.result,
        )
    }
}

async fn render_port_dialog(
    state: &AppState,
    headers: &HeaderMap,
    organization: &OrganizationContext,
    cookie: HeaderValue,
    action: PortActionView<'_>,
) -> Response {
    if !super::terminal::canonical_environment_id(action.environment_id) {
        return error_page(WebError::NotFound);
    }
    let continuation = super::terminal::terminal_path(&organization.slug, action.environment_id);
    let mut environment = match environment_connect::environment(
        state,
        cookie.clone(),
        &organization.id,
        action.environment_id,
    )
    .await
    {
        Ok(environment) => environment,
        Err(error) => return connect_page_error(error, &continuation, headers),
    };
    apply_confidential_visibility(state, &mut environment);
    if !environment.confidential_actions_allowed {
        return error_page(WebError::Forbidden);
    }
    let ports =
        match environment_connect::ports(state, cookie, &organization.id, action.environment_id)
            .await
        {
            Ok(ports) => ports,
            Err(error) => return connect_page_error(error, &continuation, headers),
        };
    let error = port_error(action.result);
    let (port, label, access) = if error.is_empty() {
        ("", "", "creator")
    } else {
        action.draft.unwrap_or(("", "", "creator"))
    };
    let panel = EnvironmentPortPanelView {
        environment_id: environment.id,
        environment_name: environment.name,
        mesh_network: environment.mesh_network,
        ports,
        port: port.chars().take(16).collect(),
        label: label.chars().take(128).collect(),
        access: allowlisted_access(access).to_owned(),
        form_error: error.to_owned(),
        port_error: if matches!(
            action.result,
            "invalid-port" | "reserved-port" | "port-conflict"
        ) {
            error.into()
        } else {
            String::new()
        },
        label_error: if matches!(action.result, "invalid-port-label" | "port-conflict") {
            error.into()
        } else {
            String::new()
        },
        access_error: if action.result == "invalid-port-access" {
            error.into()
        } else {
            String::new()
        },
    };
    // A partial response must not rotate the page's CSRF cookie or navigate
    // away: the terminal and every unswapped form still belong to that page.
    render_port_panel(
        organization,
        &panel,
        csrf_cookie_value(headers).unwrap_or_default(),
        page_message(action.result),
    )
}

fn render_port_panel(
    organization: &OrganizationContext,
    panel: &EnvironmentPortPanelView,
    csrf_token: &str,
    message: &str,
) -> Response {
    render_template(
        if panel.form_error.is_empty() {
            StatusCode::OK
        } else {
            StatusCode::UNPROCESSABLE_ENTITY
        },
        crate::templates::EnvironmentPortsTemplate {
            organization,
            panel,
            csrf_token,
            in_dialog: true,
            message,
        },
    )
}

type LifecycleFuture<'a> = Pin<Box<dyn Future<Output = Result<(), ConnectError>> + Send + 'a>>;

async fn lifecycle_action<F>(
    state: &AppState,
    headers: &HeaderMap,
    slug: &str,
    submission: EnvironmentIdSubmission,
    message: &'static str,
    operation: F,
) -> Response
where
    F: for<'a> FnOnce(&'a AppState, HeaderValue, String, String) -> LifecycleFuture<'a>,
{
    super::sandbox_lifecycle::lifecycle_action(state, headers, slug, submission, message, operation)
        .await
}

pub(super) fn lifecycle_return_path(
    slug: &str,
    environment_id: &str,
    return_to: &str,
    context: &SandboxListContext,
) -> String {
    if return_to == "detail" && super::terminal::canonical_environment_id(environment_id) {
        context.detail_url(slug, environment_id)
    } else {
        context.list_url(slug)
    }
}

/// Delete lands on the list and names the Sandbox there, so the page can say
/// what became of it. Only a canonical Sandbox id is ever echoed.
pub(super) fn deletion_feedback_path(path: &str, environment_id: &str) -> String {
    let mut target = lifecycle_feedback_path(path, "environment-destroying", "");
    if super::terminal::canonical_environment_id(environment_id) {
        target.push_str("&environment=");
        target.push_str(environment_id);
    }
    target
}

pub(super) fn lifecycle_feedback_path(path: &str, message: &str, error: &str) -> String {
    // The path is constructed above, never supplied as a browser return URL.
    let mut target = Url::parse(&format!("https://codewire.invalid{path}"))
        .expect("server-owned lifecycle path");
    if matches!(
        message,
        "environment-started"
            | "environment-stopping"
            | "environment-restarting"
            | "environment-destroying"
            | "environment-suspended"
            | "environment-resumed"
            | "environment-hibernating"
            | "environment-forked"
            | "snapshot-capturing"
            | "snapshot-deleting"
            | "checkpoint-capturing"
            | "checkpoint-restoring"
            | "checkpoint-deleting"
    ) {
        target.query_pairs_mut().append_pair("message", message);
    } else if matches!(
        error,
        "credit"
            | "activation-pending"
            | "invalid"
            | "not-authorized"
            | "not-found"
            | "quota"
            | "rate-limited"
            | "unconfirmed"
            | "unavailable"
            | "suspend-unsupported"
            | "suspend-refused"
            | "hibernate-unsupported"
            | "hibernate-stopped"
            | "name-taken"
            | "snapshot-name-invalid"
            | "snapshot-name-taken"
            | "snapshot-limit"
            | "snapshot-unavailable"
            | "snapshot-not-authorized"
            | "snapshot-not-found"
            | "snapshot-not-ready"
            | "snapshot-busy"
            | "checkpoint-name-invalid"
            | "checkpoint-name-taken"
            | "checkpoint-limit"
            | "checkpoint-unavailable"
            | "checkpoint-not-authorized"
            | "checkpoint-not-found"
            | "checkpoint-not-ready"
            | "checkpoint-busy"
            | "checkpoint-in-use"
            | "checkpoint-confirmation-required"
            | "checkpoint-not-live-restorable"
            | "checkpoint-disk-too-small"
            | "fork-unavailable"
            | "fork-not-authorized"
    ) {
        target.query_pairs_mut().append_pair("error", error);
    }
    let mut result = target.path().to_owned();
    if let Some(query) = target.query() {
        result.push('?');
        result.push_str(query);
    }
    result
}

pub(super) fn normalize_visibility(value: &str) -> &'static str {
    if value.trim() == "organization" {
        "organization"
    } else {
        "private"
    }
}

pub(super) fn normalize_desktop_wallpaper(value: &str) -> &'static str {
    if value.trim() == "black" {
        "black"
    } else {
        "anime"
    }
}

/// Confidential actions follow the deployment's switch. Whether the
/// organization has opted in, and the caller is its member, is the server's
/// decision; it refuses with its reason.
pub(super) fn apply_confidential_visibility(
    state: &AppState,
    environment: &mut crate::view::EnvironmentRow,
) {
    environment.confidential_actions_allowed = confidential_interaction_visible(
        environment.isolation_tier,
        state.confidential_storage_enabled,
    );
}

/// Marks another member's `private` Sandbox as lifecycle-only for an
/// organization admin (presentation only; orchestration enforces authorization).
pub(super) fn apply_sandbox_visibility_presentation(
    viewer_account_id: &str,
    organization_can_admin: bool,
    environment: &mut crate::view::EnvironmentRow,
) {
    environment.lifecycle_only = organization_can_admin
        && !environment.is_organization_visible()
        && !environment.created_by.is_empty()
        && environment.created_by != viewer_account_id;
}

fn confidential_interaction_visible(tier: &str, enabled: bool) -> bool {
    tier != "confidential" || enabled
}

async fn build_page(
    state: &AppState,
    cookie: HeaderValue,
    organization: &OrganizationContext,
    query: &EnvironmentsQuery,
    mut form: EnvironmentCreateFormView,
    dashboard: &crate::view::DashboardView,
) -> Result<EnvironmentsPageView, ConnectError> {
    form.draft_actor = crate::environment_drafts::view_actor(dashboard)?;
    form.draft_organization.clone_from(&organization.id);
    let mut environments =
        filtered_environments(state, cookie.clone(), &organization.id, query).await?;
    let message = if query.message == "environment-destroying" {
        deletion_announcement(state, cookie.clone(), &organization.id, &query.environment).await
    } else {
        page_message(&query.message).to_owned()
    };
    let confidential_actions_allowed = state.confidential_storage_enabled;
    for environment in &mut environments {
        apply_confidential_visibility(state, environment);
        apply_sandbox_visibility_presentation(
            &dashboard.account_id,
            organization.can_admin,
            environment,
        );
    }
    let (options, ()) = tokio::join!(
        environment_connect::create_options(state, cookie.clone(), &organization.id,),
        environment_connect::mark_credential_attention(state, cookie.clone(), &mut environments),
    );
    hydrate_options(&mut form, options?);
    if !query.snapshot.is_empty() {
        // Explicit snapshot launches pre-select the snapshot, disk floor, and
        // suggested name; do not auto-restore a stale non-snapshot draft over them.
        form.draft_restore_allowed = false;
        if valid_identifier(&query.snapshot) {
            form.snapshot_query = query.snapshot.clone();
        }
        if form.source_snapshot_id.is_empty() {
            if valid_identifier(&query.snapshot)
                && let Some(snapshot) = form
                    .snapshots
                    .iter()
                    .find(|snapshot| snapshot.id == query.snapshot)
                    .cloned()
            {
                form.source_snapshot_id = snapshot.id;
                if snapshot.size_gib > form.disk.parse::<u64>().unwrap_or(0) {
                    form.disk = snapshot.size_gib.to_string();
                }
                if form.name.is_empty() {
                    let mut suggested = format!("{}-fork", snapshot.name);
                    if suggested.chars().count() > 128 {
                        suggested = suggested.chars().take(128).collect();
                    }
                    form.name = suggested;
                }
            } else {
                form.snapshot_error = "That snapshot is not ready or no longer exists.".to_owned();
            }
        }
    }
    let source_editor = if valid_identifier(&query.sources) {
        environments
            .iter()
            .find(|environment| {
                environment.id == query.sources
                    && environment.can_destroy
                    && environment.confidential_actions_allowed
            })
            .and_then(|environment| edit_sources_view(environment, form.sources.clone()))
    } else {
        None
    };
    form.show_confidential_controls = confidential_actions_allowed || form.confidential_available;
    form.github_install_url =
        super::credentials::github_app_installation_url(&state.github_app_slug);
    form.gvisor_available = organization.gvisor_environments;
    let port_panel = if valid_identifier(&query.ports) {
        environments
            .iter()
            .find(|environment| {
                environment.id == query.ports && environment.confidential_actions_allowed
            })
            .map(|environment| {
                (
                    environment.id.clone(),
                    environment.name.clone(),
                    environment.mesh_network.clone(),
                )
            })
    } else {
        None
    };
    let port_panel = match port_panel {
        Some((environment_id, environment_name, mesh_network)) => Some(EnvironmentPortPanelView {
            ports: environment_connect::ports(
                state,
                cookie.clone(),
                &organization.id,
                &environment_id,
            )
            .await?,
            environment_id,
            environment_name,
            mesh_network,
            port: String::new(),
            label: String::new(),
            access: "creator".to_owned(),
            form_error: port_error(&query.error).to_owned(),
            port_error: String::new(),
            label_error: String::new(),
            access_error: String::new(),
        }),
        None => None,
    };
    let trust_summary = if valid_identifier(&query.trust) {
        match environments.iter().find(|environment| {
            environment.id == query.trust && environment.confidential_actions_allowed
        }) {
            Some(environment) => Some(
                environment_connect::environment_trust_summary(
                    state,
                    cookie.clone(),
                    &organization.id,
                    &environment.id,
                    environment.name.clone(),
                )
                .await?,
            ),
            None => None,
        }
    } else {
        None
    };
    let resize_operation = if valid_identifier(&query.resize_environment)
        && valid_identifier(&query.resize_operation)
        && environments.iter().any(|environment| {
            environment.id == query.resize_environment && environment.confidential_actions_allowed
        }) {
        let (operation, _) = environment_connect::environment_resize_operation(
            state,
            cookie.clone(),
            organization.id.clone(),
            query.resize_environment.clone(),
            query.resize_operation.clone(),
        )
        .await?;
        Some(environment_connect::resize_operation_view(operation))
    } else {
        None
    };
    Ok(EnvironmentsPageView {
        environments,
        environments_loading: false,
        create_form: form,
        source_editor,
        port_panel,
        trust_summary,
        resize_confirmation: None,
        resize_operation,
        search: bounded_query(&query.search),
        state: allowlisted_state(&query.state).to_owned(),
        message,
        error: page_error(&query.error).to_owned(),
        start: None,
    })
}

/// What became of the Sandbox a Delete named: still deleting, deleted, or not
/// deleted. Reading it is presentation only; when it cannot be read, the page
/// still confirms the accepted request.
async fn deletion_announcement(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    environment_id: &str,
) -> String {
    const REQUESTED: &str = "Sandbox deletion requested.";
    if !super::terminal::canonical_environment_id(environment_id) {
        return REQUESTED.to_owned();
    }
    match environment_connect::environment_data(state, cookie, org_id, environment_id).await {
        Ok(environment) if environment.id == environment_id => deletion_outcome(environment),
        _ => REQUESTED.to_owned(),
    }
}

fn deletion_outcome(environment: codewire_proto::codewire::v1::Environment) -> String {
    let deleting = environment.desired_state.to_i32()
        == codewire_proto::codewire::v1::DesiredState::Destroyed as i32;
    let sandbox = environment_connect::environment_row(environment);
    match sandbox.state {
        "destroying" => format!("Deleting {}…", sandbox.name),
        "destroyed" => format!("{} deleted.", sandbox.name),
        "error" if deleting => format!("{} could not be deleted.", sandbox.name),
        // A later lifecycle superseded the deletion: the list says the rest.
        _ => String::new(),
    }
}

pub(super) async fn filtered_environments(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    query: &EnvironmentsQuery,
) -> Result<Vec<crate::view::EnvironmentRow>, ConnectError> {
    let mut environments = environment_connect::inventory(
        state,
        cookie.clone(),
        org_id,
        query.destroyed || query.state == "destroyed",
    )
    .await?;
    let search = bounded_query(&query.search).to_lowercase();
    let state_filter = allowlisted_state(&query.state);
    environments.retain(|environment| {
        (state_filter == "all" || environment.state == state_filter)
            && (search.is_empty()
                || environment.id.to_lowercase().contains(&search)
                || environment.name.to_lowercase().contains(&search)
                || environment.preset_name.to_lowercase().contains(&search))
    });
    // The rate card prices each row's usage (#5186). An empty list reads no
    // billing, so the start panel's refresh stays free; billing that does not
    // answer leaves the rows unpriced, never the list unread.
    if !environments.is_empty()
        && let Some(facts) = crate::billing_connect::credit_facts(state, cookie, org_id).await
    {
        for environment in &mut environments {
            crate::billing_banner::price_sandbox(&facts, environment);
        }
    }
    Ok(environments)
}

fn render_create_action_page(
    state: &AppState,
    headers: &HeaderMap,
    dashboard: crate::view::DashboardView,
    organization: OrganizationContext,
    mut form: EnvironmentCreateFormView,
    status: StatusCode,
) -> Response {
    form.draft_actor = match crate::environment_drafts::view_actor(&dashboard) {
        Ok(actor) => actor,
        Err(error) => {
            return connect_page_error(error, &environments_path(&organization.slug), headers);
        }
    };
    form.draft_organization.clone_from(&organization.id);
    form.show_confidential_controls =
        state.confidential_storage_enabled || form.confidential_available;
    form.github_install_url =
        super::credentials::github_app_installation_url(&state.github_app_slug);
    form.gvisor_available = organization.gvisor_environments;
    let page = EnvironmentsPageView {
        environments: Vec::new(),
        environments_loading: true,
        create_form: form,
        source_editor: None,
        port_panel: None,
        trust_summary: None,
        resize_confirmation: None,
        resize_operation: None,
        search: String::new(),
        state: String::new(),
        message: String::new(),
        error: String::new(),
        start: None,
    };
    let websocket_origin = match crate::routes::terminal::browser_websocket_origin(
        &state.public_origin,
        &state.browser_api_origin,
    ) {
        Some(origin) => origin,
        None => return error_page(WebError::BrowserConfigurationUnavailable),
    };
    if headers.contains_key(HTMX_REQUEST) {
        render_template(
            status,
            OrganizationEnvironmentsContentTemplate {
                organization: &organization,
                page: &page,
            },
        )
    } else {
        render_template_with_connect_origin(
            status,
            OrganizationEnvironmentsTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
            },
            &websocket_origin,
        )
    }
}

fn render_environments_page(
    state: &AppState,
    headers: &HeaderMap,
    dashboard: crate::view::DashboardView,
    organization: OrganizationContext,
    page: EnvironmentsPageView,
    status: StatusCode,
) -> Response {
    let websocket_origin = match crate::routes::terminal::browser_websocket_origin(
        &state.public_origin,
        &state.browser_api_origin,
    ) {
        Some(origin) => origin,
        None => return error_page(WebError::BrowserConfigurationUnavailable),
    };
    if headers.contains_key(HTMX_REQUEST) {
        render_template(
            status,
            OrganizationEnvironmentsContentTemplate {
                organization: &organization,
                page: &page,
            },
        )
    } else {
        render_template_with_connect_origin(
            status,
            OrganizationEnvironmentsTemplate {
                view: &dashboard,
                organization: &organization,
                page: &page,
            },
            &websocket_origin,
        )
    }
}

pub(super) fn default_create_form(token: String, expanded: bool) -> EnvironmentCreateFormView {
    EnvironmentCreateFormView {
        csrf_token: token,
        draft_actor: String::new(),
        draft_organization: String::new(),
        draft_id: uuid::Uuid::new_v4().to_string(),
        draft_return: crate::environment_drafts::DraftReturn::default(),
        draft_restore_allowed: true,
        draft_restored: false,
        options_loading: false,
        expanded,
        name: String::new(),
        placement: String::new(),
        region: String::new(),
        regions: Vec::new(),
        preset_id: String::new(),
        source_snapshot_id: String::new(),
        snapshot_query: String::new(),
        preset_name: String::new(),
        preset_error: String::new(),
        preset_saved: false,
        network_policy: String::new(),
        network_policies: None,
        mesh_network_selection: String::new(),
        mesh_network_custom: String::new(),
        mesh_network_access: String::new(),
        mesh_networks: Vec::new(),
        tailscale_selection: String::new(),
        tailscale_control_url: String::new(),
        tailscale_accept_routes: true,
        tailscale_connections: None,
        visibility: "private".to_owned(),
        desktop_wallpaper: "anime".to_owned(),
        image: codewire_workspace_image::PUBLIC_IMAGE.to_owned(),
        repositories: vec![EnvironmentRepositoryFormRow {
            index: 100,
            url: String::new(),
            branch: String::new(),
            mount_path: String::new(),
        }],
        install_command: String::new(),
        startup_script: String::new(),
        environment_vars: String::new(),
        environment_vars_error: String::new(),
        repository_skills: String::new(),
        repository_skills_error: String::new(),
        // The platform default size matching the default warm-pool shape so a
        // dashboard create can start warm.
        cpu: codewire_project::compute_defaults::CLOUD_DEFAULT_CPU_MILLICORES.to_string(),
        memory: codewire_project::compute_defaults::CLOUD_DEFAULT_MEMORY_MIB.to_string(),
        disk: codewire_project::compute_defaults::CLOUD_DEFAULT_DISK_GIB.to_string(),
        ttl: String::new(),
        idle_stop: String::new(),
        idle_suspend: String::new(),
        idle_hibernate: String::new(),
        dedicated_cpu: false,
        isolation_tier: "standard".to_owned(),
        confidential_available: false,
        show_confidential_controls: false,
        gvisor_available: false,
        preview_base_domain: String::new(),
        github_install_url: String::new(),
        app_ports: Vec::new(),
        presets: Vec::new(),
        snapshots: Vec::new(),
        hosts: Vec::new(),
        sources: Default::default(),
        placement_error: String::new(),
        snapshot_error: String::new(),
        repo_error: String::new(),
        image_error: String::new(),
        name_error: String::new(),
        cpu_error: String::new(),
        memory_error: String::new(),
        disk_error: String::new(),
        ttl_error: String::new(),
        idle_stop_error: String::new(),
        idle_suspend_error: String::new(),
        idle_hibernate_error: String::new(),
        form_error: String::new(),
        credit_refusal: None,
        account_locked: false,
        plan_gate: None,
        plan_limits: None,
        reserved_cpu_allowed: true,
        gvisor_discount_percent: None,
    }
}

fn plan_gate_error(code: &str) -> &'static str {
    match code {
        "payg-card-required" => "Add a payment card to activate Pay as you go.",
        "checkout-failed" => "Could not start checkout right now. Try again in a moment.",
        "reconcile-failed" => {
            "Payment confirmation is still processing. Reload in a moment to continue."
        }
        "card-unfinished" => "Your card was saved, but finishing setup failed. Try again.",
        "card-not-confirmed" => "Your bank did not confirm the card. Nothing was saved.",
        _ => page_error(code),
    }
}

pub(super) fn hydrate_options(
    form: &mut EnvironmentCreateFormView,
    options: EnvironmentCreateOptions,
) {
    form.preview_base_domain = options.preview_base_domain;
    form.presets = options.presets;
    form.snapshots = options.snapshots;
    form.hosts = options.hosts;
    form.regions = options.regions;
    if form.region.is_empty()
        && let Some(default) = form
            .regions
            .iter()
            .find(|region| region.is_default)
            .or_else(|| form.regions.first())
    {
        form.region = default.id.clone();
    }
    form.network_policies = options.network_policies;
    form.mesh_networks = options.mesh_networks;
    form.tailscale_connections = options.tailscale_connections;
    form.confidential_available = options.confidential_available;
    form.credit_refusal = options.credit_refusal;
    form.account_locked |= options.cloud_activation_pending;
    form.plan_limits = options.plan_limits;
    form.reserved_cpu_allowed = options.reserved_cpu_allowed;
    if !form.reserved_cpu_allowed {
        form.dedicated_cpu = false;
    }
    form.gvisor_discount_percent = options.gvisor_discount_percent;
    let mut sources = options.sources;
    let fresh_selection = form.sources.selection.is_none() && form.draft_restore_allowed;
    sources.retain_submission(&form.sources);
    if fresh_selection {
        sources.select_default_profile();
    }
    form.sources = sources;
}

pub(super) fn edit_sources_view(
    environment: &EnvironmentRow,
    mut fields: crate::view::EnvironmentSourceFieldsView,
) -> Option<crate::view::EnvironmentSourcesEditView> {
    let expected = environment.sources.as_ref()?;
    fields.select_bound(&expected.selection);
    fields.personal_secrets_confirmed = false;
    fields.personal_credentials_confirmed = false;
    Some(crate::view::EnvironmentSourcesEditView {
        environment_id: environment.id.clone(),
        environment_name: environment.name.clone(),
        expected: expected.clone(),
        fields,
    })
}

fn apply_create_error(form: &mut EnvironmentCreateFormView, error: &ConnectError) {
    for (field, description) in bad_request_fields(error) {
        match field.trim_start_matches('/') {
            "project_spec.repositories" | "project_spec.repositories.source" => {
                form.repo_error = description;
            }
            "project_spec.image" | "preset_id" => form.image_error = description,
            "name" => form.name_error = description,
            "project_spec.resources.cpu_millicores" => form.cpu_error = description,
            "project_spec.resources.memory_mib" => form.memory_error = description,
            "project_spec.resources.disk_gib" => form.disk_error = description,
            "ttl_seconds" => form.ttl_error = description,
            "idle_stop_seconds" => form.idle_stop_error = description,
            "idle_suspend_seconds" => form.idle_suspend_error = description,
            "idle_hibernate_seconds" => form.idle_hibernate_error = description,
            _ => {}
        }
    }
    if let Some(reason) = connect_error_reason(error)
        .as_deref()
        .and_then(codewire_server_core::connect_error::RefusalReason::from_wire_str)
    {
        match reason {
            codewire_server_core::connect_error::RefusalReason::OrgNotActivated => {
                form.account_locked = true;
                return;
            }
            codewire_server_core::connect_error::RefusalReason::SnapshotDiskTooSmall => {
                form.disk_error = page_error("snapshot-disk-too-small").to_owned();
                return;
            }
            _ => {}
        }
    }
    if !form.has_errors() {
        let message = create_error_message(error).into_owned();
        if error.code == ErrorCode::AlreadyExists {
            form.name_error = message;
        } else {
            form.form_error = message;
        }
    }
}

const MAX_SAFE_SERVER_MESSAGE_CHARS: usize = 300;

fn safe_server_sentence(error: &ConnectError) -> Option<String> {
    let raw = error.message.as_deref()?.trim();
    if raw.is_empty()
        || raw.chars().count() > MAX_SAFE_SERVER_MESSAGE_CHARS
        || raw.chars().any(char::is_control)
    {
        return None;
    }
    let mut chars = raw.chars();
    let first = chars.next()?;
    let rest = chars.as_str();
    let suffix = if raw.ends_with(['.', '!', '?']) {
        ""
    } else {
        "."
    };
    Some(format!("{}{}{suffix}", first.to_uppercase(), rest))
}

fn create_error_message(error: &ConnectError) -> Cow<'static, str> {
    use codewire_server_core::connect_error::RefusalReason;

    let raw_reason = connect_error_reason(error);
    if let Some(reason) = raw_reason.as_deref().and_then(RefusalReason::from_wire_str) {
        return match reason {
            RefusalReason::CreditExhausted => Cow::Borrowed(page_error("credit")),
            RefusalReason::OrgNotActivated => Cow::Borrowed(page_error("activation-pending")),
            RefusalReason::PlanRequired => Cow::Borrowed(page_error("plan-required")),
            RefusalReason::ReservedCpuPlanRequired => {
                Cow::Borrowed(page_error("reserved-cpu-plan-required"))
            }
            RefusalReason::PlanVmSizeExceeded => match safe_server_sentence(error) {
                Some(message) => Cow::Owned(message),
                None => Cow::Borrowed(page_error("plan-vm-size")),
            },
            RefusalReason::PlanSandboxLimitReached => match safe_server_sentence(error) {
                Some(message) => Cow::Owned(message),
                None => Cow::Borrowed(page_error("plan-sandbox-limit")),
            },
            RefusalReason::QuotaExceeded => match safe_server_sentence(error) {
                Some(message) => Cow::Owned(format!(
                    "{message} Stop or delete a Sandbox, or check your limits on Billing."
                )),
                None => Cow::Borrowed(page_error("quota")),
            },
            RefusalReason::ResourceLimitExceeded => match safe_server_sentence(error) {
                Some(message) => Cow::Owned(format!(
                    "{message} Lower the requested CPU or memory, stop another Sandbox, or check your limits on Billing."
                )),
                None => Cow::Borrowed(page_error("resource-limit")),
            },
            RefusalReason::OrganizationSuspended => {
                Cow::Borrowed(page_error("organization-suspended"))
            }
            RefusalReason::ConfidentialNotEnabled => {
                Cow::Borrowed(page_error("confidential-not-enabled"))
            }
            RefusalReason::ConfidentialStorageDisabled => {
                Cow::Borrowed(page_error("confidential-storage-disabled"))
            }
            RefusalReason::ConfidentialDiskLimitExceeded => {
                Cow::Borrowed(page_error("confidential-disk-limit"))
            }
            RefusalReason::SystemdWorkspaceNotEnabled => {
                Cow::Borrowed(page_error("systemd-not-enabled"))
            }
            RefusalReason::GvisorNotEnabled => Cow::Borrowed(page_error("gvisor-not-enabled")),
            RefusalReason::GvisorRequiresHostedEgress => {
                Cow::Borrowed(page_error("gvisor-hosted-egress"))
            }
            RefusalReason::NestedKvmAccessRequired => {
                Cow::Borrowed(page_error("nested-kvm-access-required"))
            }
            RefusalReason::SnapshotNotFound => Cow::Borrowed(page_error("snapshot-not-found")),
            RefusalReason::SnapshotNotReady => Cow::Borrowed(page_error("snapshot-not-ready")),
            RefusalReason::SnapshotsUnavailable => {
                Cow::Borrowed(page_error("snapshot-unavailable"))
            }
            RefusalReason::SnapshotSourceConfidential => {
                Cow::Borrowed(page_error("snapshot-source-confidential"))
            }
            RefusalReason::SnapshotSourceRepository => {
                Cow::Borrowed(page_error("snapshot-source-repository"))
            }
            RefusalReason::SnapshotDiskTooSmall => {
                Cow::Borrowed(page_error("snapshot-disk-too-small"))
            }
        };
    }

    match raw_reason.as_deref() {
        Some("PROJECT_FEATURE_PENDING") => {
            return Cow::Borrowed(
                "This repository has no saved Sandbox configuration. Enter a workspace image or use a configured repository.",
            );
        }
        Some("INVALID_REPO_URL") => return Cow::Borrowed("Enter a valid repository URL."),
        Some("REPO_NOT_FOUND") => {
            return Cow::Borrowed(
                "The repository was not found. Check the URL and repository access.",
            );
        }
        Some("REPO_NOT_ACCESSIBLE") => {
            return Cow::Borrowed(
                "The repository could not be read. Check its URL and repository access.",
            );
        }
        _ => {}
    }
    Cow::Borrowed(match error.code {
        ErrorCode::InvalidArgument => "The repository or Sandbox options are invalid.",
        ErrorCode::AlreadyExists => "A Sandbox with that name already exists.",
        ErrorCode::FailedPrecondition => "This Sandbox configuration cannot be created yet.",
        ErrorCode::PermissionDenied => "You do not have permission to create this Sandbox.",
        ErrorCode::ResourceExhausted => page_error("rate-limited"),
        ErrorCode::DeadlineExceeded => "Sandbox creation took too long and was cancelled.",
        _ => "Sandbox creation is temporarily unavailable.",
    })
}

fn indexed_key(key: &str, prefix: &str) -> Option<usize> {
    key.strip_prefix(prefix)?.parse().ok()
}

fn take(values: &mut HashMap<String, String>, key: &str) -> String {
    values.remove(key).unwrap_or_default()
}

fn repository_rows(values: &[RepositoryInput]) -> Vec<EnvironmentRepositoryFormRow> {
    let values = if values.is_empty() {
        vec![RepositoryInput::default()]
    } else {
        values.to_vec()
    };
    values
        .into_iter()
        .enumerate()
        .map(|(index, row)| EnvironmentRepositoryFormRow {
            index: index + 100,
            url: row.url,
            branch: row.branch,
            mount_path: row.mount_path,
        })
        .collect()
}

fn app_port_rows(values: &[PortInput]) -> Vec<EnvironmentAppPortFormRow> {
    values
        .iter()
        .enumerate()
        .map(|(index, row)| EnvironmentAppPortFormRow {
            index,
            port: row.port.clone(),
            label: row.label.clone(),
            access: allowlisted_access(&row.access).to_owned(),
            ..Default::default()
        })
        .collect()
}

fn port_access(value: &str) -> PortAccess {
    match value {
        "public" => PortAccess::Public,
        "org_members" => PortAccess::OrgMembers,
        _ => PortAccess::Creator,
    }
}

pub(super) fn bounded_query(value: &str) -> String {
    SandboxListContext::new(value, "all").list_search
}

pub(super) fn allowlisted_state(value: &str) -> &'static str {
    SandboxListContext::state(value)
}

pub(super) fn mutation_error(error: &ConnectError) -> &'static str {
    use codewire_server_core::connect_error::RefusalReason;

    if let Some(reason) = connect_error_reason(error)
        .as_deref()
        .and_then(RefusalReason::from_wire_str)
    {
        return match reason {
            RefusalReason::CreditExhausted => "credit",
            RefusalReason::OrgNotActivated => "activation-pending",
            RefusalReason::PlanRequired => "plan-required",
            RefusalReason::ReservedCpuPlanRequired => "reserved-cpu-plan-required",
            RefusalReason::PlanVmSizeExceeded => "plan-vm-size",
            RefusalReason::PlanSandboxLimitReached => "plan-sandbox-limit",
            RefusalReason::QuotaExceeded | RefusalReason::ResourceLimitExceeded => "quota",
            RefusalReason::OrganizationSuspended => "organization-suspended",
            RefusalReason::ConfidentialNotEnabled => "confidential-not-enabled",
            RefusalReason::ConfidentialStorageDisabled => "confidential-storage-disabled",
            RefusalReason::ConfidentialDiskLimitExceeded => "confidential-disk-limit",
            RefusalReason::SystemdWorkspaceNotEnabled => "systemd-not-enabled",
            RefusalReason::GvisorNotEnabled => "gvisor-not-enabled",
            RefusalReason::GvisorRequiresHostedEgress => "gvisor-hosted-egress",
            RefusalReason::NestedKvmAccessRequired => "nested-kvm-access-required",
            RefusalReason::SnapshotNotFound => "snapshot-not-found",
            RefusalReason::SnapshotNotReady => "snapshot-not-ready",
            RefusalReason::SnapshotsUnavailable => "snapshot-unavailable",
            RefusalReason::SnapshotSourceConfidential => "snapshot-source-confidential",
            RefusalReason::SnapshotSourceRepository => "snapshot-source-repository",
            RefusalReason::SnapshotDiskTooSmall => "snapshot-disk-too-small",
        };
    }
    match error.code {
        ErrorCode::InvalidArgument | ErrorCode::FailedPrecondition => "invalid",
        ErrorCode::PermissionDenied => "not-authorized",
        ErrorCode::NotFound => "not-found",
        ErrorCode::ResourceExhausted => "rate-limited",
        // The request may have been applied: never suggest a blind retry.
        ErrorCode::Internal | ErrorCode::Unknown | ErrorCode::DeadlineExceeded => "unconfirmed",
        _ => "unavailable",
    }
}

pub(super) fn page_message(value: &str) -> &'static str {
    match value {
        "environment-created" => "Sandbox creation started.",
        "environment-started" => "Sandbox start requested.",
        "environment-stopping" => "Sandbox stop requested.",
        "environment-restarting" => "Sandbox restart requested. Workspace files are kept.",
        "environment-suspended" => {
            "Sandbox suspended. Processes are paused in memory; resume or open it to wake."
        }
        "environment-resumed" => "Sandbox resumed.",
        "environment-hibernating" => {
            "Sandbox hibernate requested. Processes and files are being saved and will restore on Start."
        }
        "environment-forked" => "Forked Sandbox creation started.",
        "snapshot-capturing" => {
            "Snapshot capture started. Open Snapshots to check progress or create a Sandbox once it is ready."
        }
        "snapshot-renamed" => "Snapshot renamed.",
        "snapshot-deleting" => "Snapshot deletion requested.",
        "checkpoint-capturing" => {
            "Checkpoint capture started. Open Restore checkpoint to check progress or restore once it is ready."
        }
        "checkpoint-restoring" => {
            "Checkpoint restore started. This Sandbox is rewinding to the selected checkpoint."
        }
        "checkpoint-deleting" => "Checkpoint deletion requested.",
        "environment-sources-unchanged" => "Sandbox sources are unchanged.",
        "environment-sources-stored" => "Sandbox sources saved. The Sandbox remains stopped.",
        "environment-sources-restarting" => "Sandbox sources saved; managed restart requested.",
        "port-created" => "Port created.",
        "port-deleted" => "Port deleted.",
        "network-policy-updated" => "Network policy saved.",
        "tailscale-updated" => "Tailscale settings updated.",
        "visibility-updated" => "Sandbox privacy saved.",
        "desktop-wallpaper-updated" => {
            "Desktop wallpaper saved. Takes effect on next desktop start."
        }
        "identity-group-granted" => "Identity group granted.",
        "identity-group-revoked" => "Identity group revoked.",
        _ => "",
    }
}

fn resize_submission_resources(
    environment_id: &str,
    cpu_millicores: &str,
    memory_mb: &str,
    disk_gb: &str,
) -> Option<(i32, i32, i32)> {
    if !valid_identifier(environment_id) {
        return None;
    }
    Some((
        cpu_millicores
            .trim()
            .parse()
            .ok()
            .filter(|value: &i32| (100..=128_000).contains(value))?,
        memory_mb
            .trim()
            .parse()
            .ok()
            .filter(|value: &i32| (128..=1_048_576).contains(value))?,
        disk_gb
            .trim()
            .parse()
            .ok()
            .filter(|value: &i32| (1..=16_384).contains(value))?,
    ))
}

fn checkbox_checked(value: &str) -> bool {
    matches!(value, "on" | "true")
}

fn resize_operation_redirect(
    headers: &HeaderMap,
    slug: &str,
    environment_id: &str,
    operation_id: &str,
) -> Response {
    let mut target = Url::parse(&format!(
        "http://codewire.invalid{}",
        environments_path(slug)
    ))
    .expect("fixed dashboard URL is valid");
    target
        .query_pairs_mut()
        .append_pair("resize_environment", environment_id)
        .append_pair("resize_operation", operation_id);
    let target = format!(
        "{}{}",
        target.path(),
        target
            .query()
            .map(|query| format!("?{query}"))
            .unwrap_or_default()
    );
    mutation_redirect(target, "", "", headers)
}

pub(super) fn page_error(value: &str) -> &'static str {
    match value {
        "invalid" => "The Sandbox request was invalid for its current state.",
        "setup-running" => {
            "Setup is still running. Nothing was applied. You can resize when it finishes."
        }
        "not-authorized" => "You do not have permission to change that Sandbox.",
        "not-found" => "The Sandbox no longer exists.",
        "quota" => {
            "This would exceed your organization's Sandbox quota. Stop or delete a Sandbox, then try again."
        }
        "resource-limit" => {
            "This Sandbox exceeds your organization's CPU or memory limit. Lower the requested resources, stop another Sandbox, or check your limits on Billing."
        }
        "credit" => {
            "This organization has no compute credit left. Add a card or credit on the Billing page, then try again."
        }
        "activation-pending" => {
            "This organization is waiting for cloud activation while we scale up capacity. Local sandboxes stay free: cw create --local"
        }
        "plan-required" => {
            "This organization does not have an active plan. Choose a plan on Billing, or create a free local Sandbox with cw create --local."
        }
        "reserved-cpu-plan-required" => "Reserved CPU requires a Pro, Max, or Ultra plan.",
        "plan-vm-size" => {
            "This Sandbox size exceeds your current plan's limits. Choose a smaller size or upgrade your plan on Billing."
        }
        "plan-sandbox-limit" => {
            "Your organization has reached its plan's concurrent Sandbox limit. Stop a Sandbox or upgrade your plan on Billing."
        }
        "organization-suspended" => {
            "This organization is suspended. Contact hello@codewire.sh if you think this is a mistake."
        }
        "confidential-not-enabled" => {
            "Confidential Sandboxes are not enabled for this organization."
        }
        "confidential-storage-disabled" => {
            "Confidential persistent storage is not enabled on this deployment."
        }
        "confidential-disk-limit" => {
            "Confidential Sandboxes support at most 50 GiB of persistent disk."
        }
        "systemd-not-enabled" => "Systemd workspaces are not enabled for this organization.",
        "gvisor-not-enabled" => "gVisor Sandboxes are not enabled for this organization.",
        "nested-kvm-access-required" => {
            "Nested KVM access is not enabled for this organization. Request access in Organization Settings or run `cw org request-access nested-kvm --reason \"...\"`."
        }
        "gvisor-hosted-egress" => "gVisor Sandboxes require hosted egress on this deployment.",
        "snapshot-source-confidential" => "Confidential Sandboxes cannot start from a snapshot.",
        "snapshot-source-repository" => {
            "Sandboxes started from a snapshot take their files from the snapshot, not a repository."
        }
        "snapshot-disk-too-small" => "The disk must be at least as large as the selected snapshot.",
        "rate-limited" => "Too many Sandbox changes at once. Wait a moment, then try again.",
        "unconfirmed" => {
            "The Sandbox change could not be confirmed. Check its current state before trying again."
        }
        "unavailable" => "The Sandbox service is temporarily unavailable.",
        "source-selection-invalid" => {
            "The source selection is invalid. Open Edit again to review it."
        }
        "source-selection-stale" => {
            "The Sandbox operation or sources changed. Open Edit again to review them."
        }
        "source-confirmation-required" => {
            "Review the profile revision, personal-access confirmations and restart confirmation, then try again."
        }
        "source-change-unconfirmed" => {
            "The source change could not be confirmed. Check the current selection before trying again."
        }
        "network-policy-change-failed" => {
            "The network policy could not be saved. Open Edit again to review the current policy."
        }
        "tailscale-change-failed" => {
            "Tailscale settings could not be updated. Open Edit again to check the current status."
        }
        "visibility-change-failed" => {
            "Sandbox privacy could not be saved. Open Edit again to review the current setting."
        }
        "visibility-not-authorized" => "Only the Sandbox owner can change its privacy.",
        "desktop-wallpaper-change-failed" => {
            "Could not update the desktop wallpaper right now. Try again."
        }
        "desktop-wallpaper-not-authorized" => {
            "You do not have permission to change this Sandbox's desktop wallpaper."
        }
        "identity-groups-not-authorized" => {
            "Only an organization owner or admin can change identity groups."
        }
        "identity-group-invalid" => {
            "Enter a valid group name (lowercase letters, digits, hyphens) and TTL between 1 minute and 24 hours."
        }
        "identity-group-change-failed" => "Identity groups could not be updated. Try again.",
        "suspend-unsupported" => "Only standard Sandboxes can be suspended or resumed.",
        "suspend-refused" => "The Sandbox could not suspend right now. Try again in a moment.",
        "hibernate-unsupported" => "Only standard Sandboxes can be hibernated.",
        "hibernate-stopped" => "A stopped Sandbox has no running VM to hibernate.",
        "name-taken" => "A Sandbox with that name already exists.",
        "snapshot-name-invalid" => {
            "Enter a snapshot name starting with a letter or digit (up to 128 letters, digits, dots, underscores, or hyphens)."
        }
        "snapshot-name-taken" => {
            "You already have a snapshot with that name. Choose a different name."
        }
        "snapshot-limit" => {
            "This organization has reached its snapshot limit. Delete an existing snapshot first."
        }
        "snapshot-unavailable" => "Hosted disk snapshots are not available on this deployment.",
        "snapshot-not-authorized" => "Only the Sandbox's creator can snapshot it.",
        "snapshot-not-found" => "That snapshot no longer exists.",
        "snapshot-not-ready" => {
            "That snapshot is not ready yet. Wait for capture to finish, then try again."
        }
        "snapshot-busy" => {
            "That snapshot is currently capturing or being used to create a Sandbox. Try again shortly."
        }
        "checkpoint-name-invalid" => {
            "Enter a checkpoint name starting with a letter or digit (up to 128 letters, digits, dots, underscores, or hyphens)."
        }
        "checkpoint-name-taken" => {
            "This Sandbox already has a checkpoint with that name. Choose a different name."
        }
        "checkpoint-limit" => {
            "This Sandbox has reached its 10-checkpoint limit. Delete an existing checkpoint first."
        }
        "checkpoint-unavailable" => "Hosted VM checkpoints are not available for this Sandbox.",
        "checkpoint-not-authorized" => "Only the Sandbox's creator can manage its checkpoints.",
        "checkpoint-not-found" => "That checkpoint no longer exists.",
        "checkpoint-not-ready" => {
            "That checkpoint is not ready yet. Wait for capture to finish, then try again."
        }
        "checkpoint-busy" => {
            "A checkpoint capture or restore is already in progress for this Sandbox. Try again shortly."
        }
        "checkpoint-in-use" => "A restore is using this checkpoint. Try again when it finishes.",
        "checkpoint-confirmation-required" => {
            "Confirm that you want to discard this Sandbox's current state before restoring."
        }
        "checkpoint-not-live-restorable" => {
            "Live memory restore is unavailable for this checkpoint (for example after a runtime upgrade). Enable cold disk boot fallback to restore its disk."
        }
        "checkpoint-disk-too-small" => {
            "This Sandbox's disk is smaller than the checkpoint's disk and cannot be restored."
        }
        "fork-unavailable" => {
            "Live forks are only available for running or suspended standard Sandboxes."
        }
        "fork-not-authorized" => "Only the Sandbox's creator can fork it.",
        _ => "",
    }
}

fn port_error(value: &str) -> &'static str {
    match value {
        "not-authorized" => "You do not have permission to change this preview.",
        "invalid-port" => "Enter an internal port from 1 to 65535.",
        "reserved-port" => "Port 2222 is reserved for the Sandbox runtime.",
        "invalid-port-label" => {
            "Use a 2–22 character lowercase preview label, starting and ending with a letter or digit."
        }
        "invalid-port-access" => "Choose who can open the HTTPS preview.",
        "port-conflict" => {
            "This internal port or preview label is already registered. Choose a different port or label."
        }
        "port-unavailable" => {
            "The port change could not be confirmed. Check the current list before trying again."
        }
        _ => "",
    }
}

fn ports_redirect(headers: &HeaderMap, slug: &str, environment_id: &str, result: &str) -> Response {
    let mut target = environments_path(slug);
    target.push_str("?ports=");
    target.push_str(environment_id);
    if result.starts_with("port-") && matches!(result, "port-created" | "port-deleted") {
        target.push_str("&message=");
    } else {
        target.push_str("&error=");
    }
    target.push_str(result);
    mutation_redirect(target, "", "", headers)
}

pub(super) fn environments_path(slug: &str) -> String {
    format!("/{slug}/")
}

#[cfg(test)]
mod tests {
    mod inventory_columns;
    mod journey;
    mod mesh_network;
    use super::*;
    use crate::templates::EnvironmentCreateFormTemplate;
    use askama::Template as _;

    fn setup_hrefs(html: &str) -> Vec<&str> {
        html.split("href=\"")
            .skip(1)
            .filter_map(|tail| tail.split('"').next())
            .filter(|href| href.contains("/settings/credentials/") || href.contains("/secrets/"))
            .collect()
    }

    #[test]
    fn create_setup_links_use_only_the_final_canonical_draft_handle() {
        let organization = test_organization();
        for kind in ["fresh", "restored", "error"] {
            let mut form = default_create_form("csrf-not-navigation".into(), true);
            form.draft_id = "00000000-0000-4000-8000-000000000003".into();
            form.draft_actor = "actor-not-navigation".into();
            form.name = "name-not-navigation".into();
            form.draft_restored = kind == "restored";
            if kind == "error" {
                form.form_error = "Review your selections".into();
                form.draft_restore_allowed = false;
            }
            // Options replace source fields. Navigation derives from the
            // final form, so hydration cannot drop or replace the handle.
            hydrate_options(
                &mut form,
                EnvironmentCreateOptions {
                    regions: Vec::new(),
                    network_policies: None,
                    mesh_networks: Vec::new(),
                    tailscale_connections: None,
                    presets: vec![],
                    hosts: vec![],
                    snapshots: vec![],
                    sources: Default::default(),
                    preview_base_domain: String::new(),
                    confidential_available: false,
                    credit_refusal: None,
                    cloud_activation_pending: false,
                    plan_limits: None,
                    reserved_cpu_allowed: true,
                    gvisor_discount_percent: None,
                    billing_overview: None,
                },
            );
            let html = EnvironmentCreateFormTemplate {
                organization: &organization,
                form: &form,
            }
            .render()
            .unwrap();
            let hrefs = setup_hrefs(&html);
            assert_eq!(hrefs.len(), 6);
            for href in hrefs {
                // Only the GitHub setup link names a dialog after the draft.
                let href = href.trim_end_matches("&#38;dialog=connect-github#connect-github");
                assert!(href.ends_with("creation_draft=00000000-0000-4000-8000-000000000003"));
                assert!(!href.contains("not-navigation"));
                assert!(
                    href.starts_with(&format!("/{}/secrets/", organization.slug))
                        || href.starts_with("/settings/secrets/?creation_draft=")
                        || href.starts_with("/settings/credentials/?creation_draft=")
                );
            }
        }
    }

    /// #4905: the GitHub browser's setup link opens the Credentials dialog
    /// its label names, keeping the draft, in every connection state.
    #[test]
    fn github_setup_link_opens_the_dialog_its_label_names() {
        use crate::view::{EnvironmentGithubConnectionOption, GithubConnectionState};
        const GITHUB: &str = "00000000-0000-4000-8000-000000000017";
        let organization = test_organization();
        let connection = |connection| EnvironmentGithubConnectionOption {
            credential_id: GITHUB.into(),
            account: "synthetic-user".into(),
            connection,
        };
        let draft = "?creation_draft=00000000-0000-4000-8000-000000000003";
        let reconnect = format!("credential-{GITHUB}-reconnect");
        for (state, connections, error, label, href) in [
            (
                "not-configured",
                vec![],
                "",
                "Connect GitHub",
                format!("{draft}&dialog=connect-github#connect-github"),
            ),
            (
                "inactive",
                vec![connection(GithubConnectionState::Inactive)],
                "",
                "Reconnect GitHub",
                format!("{draft}&dialog={reconnect}#{reconnect}"),
            ),
            (
                "connected",
                vec![connection(GithubConnectionState::Connected)],
                "",
                "Manage GitHub connection",
                draft.to_owned(),
            ),
            // The Connect dialog says when the account is already connected.
            (
                "unavailable",
                vec![],
                "GitHub connections could not be loaded.",
                "Connect GitHub",
                format!("{draft}&dialog=connect-github#connect-github"),
            ),
        ] {
            let mut form = default_create_form("csrf-token".into(), true);
            form.draft_id = "00000000-0000-4000-8000-000000000003".into();
            form.github_install_url =
                "https://github.com/apps/codewire-synthetic/installations/new".into();
            form.sources.github_connections = connections;
            form.sources.github_connection_error = error.into();
            assert_eq!(form.sources.github_connection_state(), state);
            let html = EnvironmentCreateFormTemplate {
                organization: &organization,
                form: &form,
            }
            .render()
            .unwrap();
            let link = format!(
                "<a href=\"/settings/credentials/{}\" data-github-setup-link data-create-draft-setup>{label}</a>",
                href.replace('&', "&#38;")
            );
            assert_eq!(html.matches(&link).count(), 1, "{state}: {link}");
            assert!(html.contains("https://github.com/apps/codewire-synthetic/installations/new"));
            assert!(html.contains("data-github-refresh"));
            assert!(html.contains("placeholder=\"Search GitHub or paste a Git URL\""));
            assert!(
                html.contains(
                    "<h4 id=\"github-browser-title\" class=\"cw-sr-only\">From GitHub</h4>"
                )
            );
            assert!(!html.contains("id=\"sandbox-pasted-repository\""));
            assert!(html.contains("data-sandbox-add-url hidden"));
            assert_eq!(
                html.contains("data-github-connected-actions hidden"),
                state != "connected",
                "{state}"
            );
        }
    }

    #[test]
    fn invalid_create_draft_ids_do_not_enter_setup_links() {
        let organization = test_organization();
        for id in [
            "",
            "00000000-0000-0000-0000-000000000000",
            "00000000-0000-4000-8000-ABCDEF123456",
            "https://canary.invalid/?private=value",
        ] {
            let mut form = default_create_form("current-csrf".into(), true);
            form.draft_id = id.into();
            assert!(form.creation_draft_parameter().is_empty());
            let html = EnvironmentCreateFormTemplate {
                organization: &organization,
                form: &form,
            }
            .render()
            .unwrap();
            assert!(
                setup_hrefs(&html).into_iter().all(
                    |href| !href.contains("creation_draft") && !href.contains("canary.invalid")
                )
            );
        }
    }

    #[test]
    fn edit_source_setup_links_do_not_inherit_the_inventory_create_handle() {
        let organization = test_organization();
        let page = EnvironmentsPageView {
            environments: vec![],
            environments_loading: false,
            create_form: default_create_form("current-csrf".into(), false),
            source_editor: Some(crate::view::EnvironmentSourcesEditView {
                environment_id: "00000000-0000-4000-8000-000000000004".into(),
                environment_name: "Existing Sandbox".into(),
                fields: Default::default(),
                expected: crate::view::EnvironmentSourcesSummaryView {
                    selection: Default::default(),
                    operation_generation: 1,
                    project: String::new(),
                    project_name: String::new(),
                    organization: false,
                    personal: false,
                    profile: String::new(),
                    profile_revision: String::new(),
                    profile_name: String::new(),
                },
            }),
            port_panel: None,
            trust_summary: None,
            resize_confirmation: None,
            resize_operation: None,
            search: String::new(),
            state: "all".into(),
            message: String::new(),
            error: String::new(),
            start: None,
        };
        let html = OrganizationEnvironmentsContentTemplate {
            organization: &organization,
            page: &page,
        }
        .render()
        .unwrap();
        let hrefs = setup_hrefs(&html);
        assert_eq!(hrefs.len(), 4);
        assert!(hrefs.contains(&format!("/{}/secrets/organization/", organization.slug).as_str()));
        assert!(hrefs.contains(&"/settings/secrets/"));
        assert!(hrefs.contains(&organization.secrets_url.as_str()));
        assert!(hrefs.contains(&"/settings/credentials/"));
    }

    #[test]
    fn explicit_return_template_keeps_drawer_url_and_requested_marker_together() {
        use crate::environment_drafts::DraftReturn;
        let organization = test_organization();
        for navigation in [
            DraftReturn::NoRequest,
            DraftReturn::Exact("00000000-0000-4000-8000-000000000003".into()),
            DraftReturn::Unavailable,
        ] {
            let mut form = default_create_form("current-csrf".into(), true);
            if let DraftReturn::Exact(id) = &navigation {
                form.draft_id.clone_from(id);
            }
            form.draft_return = navigation.clone();
            let page = EnvironmentsPageView {
                environments: Vec::new(),
                environments_loading: false,
                create_form: form,
                source_editor: None,
                port_panel: None,
                trust_summary: None,
                resize_confirmation: None,
                resize_operation: None,
                search: String::new(),
                state: "all".into(),
                message: String::new(),
                error: String::new(),
                start: None,
            };
            let html = OrganizationEnvironmentsContentTemplate {
                organization: &organization,
                page: &page,
            }
            .render()
            .unwrap();
            assert!(html.contains(&format!(
                "data-create-url=\"{}new/{}\"",
                organization.environments_url,
                navigation.query()
            )));
            assert!(html.contains(&format!(
                "data-create-draft-exact=\"{}\"",
                navigation.requested()
            )));
            assert!(html.contains("name=\"_csrf\" value=\"current-csrf\""));
            assert!(crate::environment_drafts::canonical_id(
                &page.create_form.draft_id
            ));
        }
    }

    #[test]
    fn create_options_accept_opaque_product_organization_ids() {
        let draft = "00000000-0000-4000-8000-000000000003";
        let body = |organization: &str| {
            format!(
                "_csrf=synthetic&actor=11111111111140008000000000000001&organization={organization}&draft_id={draft}&draft_return="
            )
        };
        // Product organization IDs are opaque 32-hex strings, not UUIDs.
        for organization in [
            "6bf8d155e84c4fc5b479b17022fe41dd",
            "00000000-0000-4000-8000-000000000002",
        ] {
            let request = CreateOptionsRequest::parse(body(organization).as_bytes()).unwrap();
            assert_eq!(request.organization, organization);
        }
        for organization in ["", "organization%3Adelimiter", &"a".repeat(129)] {
            assert!(CreateOptionsRequest::parse(body(organization).as_bytes()).is_err());
        }
    }

    #[test]
    fn only_the_daemon_ssh_port_is_reserved_for_previews() {
        let submission = EnvironmentSubmission::parse(b"image=example.test/workspace&app_port_0=2222&app_label_0=ssh&app_access_0=creator&app_port_1=2223&app_label_1=web&app_access_1=creator").unwrap();
        let mut form = submission.form_view("synthetic-csrf".into());
        let _ = submission.validate_and_draft("org-test", &mut form);
        assert_eq!(
            form.app_ports[0].port_error,
            "Port 2222 is reserved for the Sandbox runtime."
        );
        assert!(form.app_ports[1].port_error.is_empty());
        assert_eq!(
            port_error("reserved-port"),
            "Port 2222 is reserved for the Sandbox runtime."
        );
    }

    #[test]
    fn preview_row_errors_preserve_all_inputs_and_are_field_associated() {
        let submission = EnvironmentSubmission::parse(b"image=example.test/workspace&app_port_0=3000&app_label_0=web&app_access_0=creator&app_port_1=8080&app_label_1=web&app_access_1=public&app_port_2=3000&app_label_2=api&app_access_2=org_members&app_port_3=2222&app_label_3=ssh&app_access_3=creator&app_port_4=65536&app_label_4=Bad&app_access_4=private").unwrap();
        let mut form = submission.form_view("synthetic-csrf".into());
        assert!(
            submission
                .validate_and_draft("org-test", &mut form)
                .is_none()
        );
        assert_eq!(form.app_ports.len(), 5);
        assert!(form.app_ports[0].port_error.is_empty());
        assert!(form.app_ports[1].label_error.contains("already used"));
        assert!(form.app_ports[2].port_error.contains("already used"));
        assert!(form.app_ports[3].port_error.contains("reserved"));
        assert!(!form.app_ports[4].port_error.is_empty());
        assert!(!form.app_ports[4].label_error.is_empty());
        assert!(!form.app_ports[4].access_error.is_empty());
        assert_eq!(form.app_ports[4].port, "65536");
        assert_eq!(form.app_ports[4].label, "Bad");
        let organization = test_organization();
        let html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .unwrap();
        assert!(html.contains("aria-describedby=\"app-label-error-1\""));
        assert!(html.contains("aria-describedby=\"app-port-error-2\""));
        assert!(html.contains("aria-describedby=\"app-access-error-4\""));
        assert!(html.contains("name=\"app_port_4\" type=\"number\""));
        assert!(html.contains("value=\"65536\""));
    }

    #[test]
    fn browser_startup_script_uses_bash_line_endings_at_the_size_limit() {
        let script = "echo test\r\n".to_owned() + &" ".repeat(MAX_FIELD - "echo test\n".len());
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("startup_script", &script)
            .finish();
        let submission = EnvironmentSubmission::parse(form.as_bytes()).unwrap();
        assert_eq!(submission.input.startup_script.len(), MAX_FIELD);
        assert!(submission.input.startup_script.starts_with("echo test\n"));
        assert!(!submission.input.startup_script.contains('\r'));
    }

    #[test]
    fn advanced_creation_disclosures_open_for_errors_and_preserve_exact_values() {
        let organization = test_organization();
        let render = |form: &EnvironmentCreateFormView| {
            EnvironmentCreateFormTemplate {
                organization: &organization,
                form,
            }
            .render()
            .unwrap()
        };
        let mut form = default_create_form("synthetic-csrf".into(), true);
        let html = render(&form);
        assert!(html.contains("data-create-resources aria-labelledby=\"create-resources-title\">"));
        assert!(html.contains("data-create-runtime data-sandbox-detail=\"runtime\">"));
        assert!(html.contains("1 vCPU</option>"));
        assert!(html.contains("2 GiB</option>"));
        assert!(html.contains("not an idle timeout"));
        assert!(!html.contains("cw-snapshot-meter"));
        assert!(!html.contains("Use 0 for infinity"));
        form.cpu = "750".into();
        form.cpu_error = "Choose a valid resource value".into();
        form.install_command = "printf '<preserved-command>'".into();
        let html = render(&form);
        assert!(html.contains("data-create-runtime data-sandbox-detail=\"runtime\" open>"));
        assert!(html.contains("value=\"750\" selected>750 millicores"));
        assert!(!html.contains("<preserved-command>"));
        assert!(html.contains("preserved-command"));
    }

    #[test]
    fn configured_preview_pattern_is_provisional_and_never_a_fallback_address() {
        let mut form = default_create_form("synthetic-csrf".into(), true);
        let organization = test_organization();
        let render = |form: &EnvironmentCreateFormView| {
            EnvironmentCreateFormTemplate {
                organization: &organization,
                form,
            }
            .render()
            .unwrap()
        };
        let missing = render(&form);
        assert!(missing.contains("Preview URLs are unavailable on this deployment."));
        assert!(!missing.contains("cwpreview.sh"));
        form.preview_base_domain = "preview.example.test".into();
        let configured = render(&form);
        assert!(
            configured.contains("https://{label}-{sandbox-id-prefix}-test.preview.example.test")
        );
        assert!(configured.contains("not an assigned URL"));
        assert!(!configured.contains("href=\"https://{label}"));
        assert!(configured.contains("does not block every other form of network access"));
    }

    #[test]
    fn digit_first_preview_labels_and_default_creator_access_are_preserved() {
        let submission = EnvironmentSubmission::parse(
            b"image=example.test/workspace&app_port_0=3000&app_label_0=9web&app_access_0=",
        )
        .unwrap();
        let mut form = submission.form_view("synthetic-csrf".into());
        let request = submission
            .validate_and_draft("org-test", &mut form)
            .unwrap();
        let spec = codewire_project_proto::from_proto(request.project_spec.into_option().unwrap())
            .unwrap();
        assert_eq!(spec.application_ports[0].label, "9web");
        assert_eq!(spec.application_ports[0].access, "creator");
    }

    #[tokio::test]
    async fn port_fragments_preserve_the_existing_csrf_token_and_terminal_document() {
        let panel = EnvironmentPortPanelView {
            environment_id: "5d1db799-4300-4ab3-b957-efb980760542".into(),
            environment_name: "Example".into(),
            mesh_network: None,
            ports: vec![crate::view::EnvironmentPortRow {
                id: "port-id".into(),
                port: 3000,
                label: "web".into(),
                access: "Sandbox creator",
                preview_url: "https://web-5d1db-test.preview.example".into(),
                has_preview: true,
            }],
            port: "8080".into(),
            label: "<invalid>".into(),
            access: "creator".into(),
            form_error: "Check the preview label.".into(),
            port_error: String::new(),
            label_error: "Check the preview label.".into(),
            access_error: String::new(),
        };
        let response =
            render_port_panel(&test_organization(), &panel, "existing-synthetic-csrf", "");
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        for absent in [
            "set-cookie",
            "hx-redirect",
            "hx-location",
            "hx-refresh",
            "location",
        ] {
            assert!(
                !response.headers().contains_key(absent),
                "unexpected {absent}"
            );
        }
        let body = axum::body::to_bytes(response.into_body(), 1_048_576)
            .await
            .unwrap();
        let html = std::str::from_utf8(&body).unwrap();
        assert_eq!(
            html.matches("name=\"_csrf\" value=\"existing-synthetic-csrf\"")
                .count(),
            2
        );
        assert!(html.contains("hx-target=\"#sandbox-ports-content\""));
        assert!(html.contains("Internal port 3000 · Sandbox creator"));
        assert!(html.contains("https://web-5d1db-test.preview.example"));
        assert!(html.contains("name=\"port\" type=\"number\""));
        assert!(html.contains("value=\"8080\""));
        assert!(html.contains("Check the preview label."));
        assert!(!html.contains("<invalid>"));
        assert!(html.contains("Sandbox creator"));
        for forbidden in [
            "<html",
            "<script",
            "data-terminal-root",
            "Only me",
            "External port",
        ] {
            assert!(!html.contains(forbidden), "unexpected {forbidden}");
        }
        let plain = crate::templates::EnvironmentPortsTemplate {
            organization: &test_organization(),
            panel: &panel,
            csrf_token: "synthetic",
            in_dialog: false,
            message: "",
        }
        .render()
        .unwrap();
        assert!(!plain.contains("hx-post="));
        assert!(plain.contains("method=\"post\""));
    }

    #[test]
    fn lifecycle_returns_only_to_the_validated_current_sandbox() {
        let id = "5d1db799-4300-4ab3-b957-efb980760542";
        let context = SandboxListContext::default();
        assert_eq!(
            lifecycle_return_path("my-org", id, "detail", &context),
            format!("/my-org/{id}/")
        );
        for target in [
            "",
            "list",
            "//evil.test",
            "https://evil.test/",
            "/other-org/",
            "Detail",
        ] {
            assert_eq!(
                lifecycle_return_path("my-org", id, target, &context),
                "/my-org/"
            );
        }
        for invalid in [
            "",
            "other-env",
            "../other",
            "5D1DB799-4300-4AB3-B957-EFB980760542",
        ] {
            assert_eq!(
                lifecycle_return_path("my-org", invalid, "detail", &context),
                "/my-org/"
            );
        }
        let legacy: EnvironmentIdSubmission = serde_json::from_value(serde_json::json!({
            "_csrf": "synthetic", "environment_id": id,
        }))
        .unwrap();
        assert_eq!(legacy.return_to, "");
        assert_eq!(legacy.list_context.list_search, "");
        assert_eq!(legacy.list_context.normalized().list_state, "all");
    }

    #[test]
    fn lifecycle_feedback_preserves_encoded_same_org_list_context() {
        let id = "5d1db799-4300-4ab3-b957-efb980760542";
        let context = SandboxListContext::new("a&state=destroyed ☃", "running");
        for (destination, message, error, expected_path, expected_search_key) in [
            (
                "detail",
                "environment-started",
                "",
                format!("/my-org/{id}/"),
                "list_search",
            ),
            (
                "detail",
                "environment-stopping",
                "",
                format!("/my-org/{id}/"),
                "list_search",
            ),
            (
                "list",
                "environment-destroying",
                "",
                "/my-org/".to_owned(),
                "search",
            ),
            (
                "detail",
                "",
                "not-authorized",
                format!("/my-org/{id}/"),
                "list_search",
            ),
            (
                "detail",
                "",
                "quota",
                format!("/my-org/{id}/"),
                "list_search",
            ),
            (
                "detail",
                "",
                "rate-limited",
                format!("/my-org/{id}/"),
                "list_search",
            ),
            (
                "detail",
                "",
                "unconfirmed",
                format!("/my-org/{id}/"),
                "list_search",
            ),
        ] {
            let path = lifecycle_return_path("my-org", id, destination, &context);
            let target = lifecycle_feedback_path(&path, message, error);
            let url = Url::parse(&format!("https://codewire.invalid{target}")).unwrap();
            assert_eq!(url.path(), expected_path);
            assert_eq!(
                url.query_pairs()
                    .find(|(key, _)| key == expected_search_key)
                    .unwrap()
                    .1,
                "a&state=destroyed ☃"
            );
            let feedback = if message.is_empty() {
                ("error", error)
            } else {
                ("message", message)
            };
            assert_eq!(
                url.query_pairs()
                    .find(|(key, _)| key == feedback.0)
                    .unwrap()
                    .1,
                feedback.1
            );
            assert_eq!(url.query_pairs().count(), 3);
            assert_eq!(target.matches('?').count(), 1);
        }
        let path = lifecycle_return_path("my-org", id, "https://foreign.test/", &context);
        assert!(path.starts_with("/my-org/?search="));
        assert_eq!(
            lifecycle_feedback_path(&path, "unknown", "token=forbidden"),
            path
        );
    }

    #[tokio::test]
    async fn native_lifecycle_forms_decode_navigation_metadata_and_reject_duplicate_csrf() {
        use axum::extract::FromRequest as _;
        let request = |body: &str| {
            axum::http::Request::builder()
                .method("POST")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(axum::body::Body::from(body.to_owned()))
                .unwrap()
        };
        let Form(form) = Form::<EnvironmentIdSubmission>::from_request(request("_csrf=synthetic&environment_id=bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb&return_to=detail&list_search=a%26state%3Ddestroyed&list_state=running"), &()).await.unwrap();
        assert_eq!(form.csrf, "synthetic");
        assert_eq!(form.return_to, "detail");
        assert_eq!(form.list_context.list_search, "a&state=destroyed");
        assert_eq!(form.list_context.list_state, "running");
        assert!(Form::<EnvironmentIdSubmission>::from_request(request("_csrf=first&_csrf=second&environment_id=bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb&list_search=test"), &()).await.is_err());
    }

    #[test]
    fn confidential_visibility_is_identical_for_pages_and_fragments() {
        for enabled in [false, true] {
            assert!(confidential_interaction_visible("standard", enabled));
            assert_eq!(
                confidential_interaction_visible("confidential", enabled),
                enabled
            );
        }
    }

    fn test_organization() -> OrganizationContext {
        OrganizationContext {
            id: "org-test".into(),
            name: "Test".into(),
            slug: "test".into(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            environments_url: "/test/".into(),
            presets_url: "/test/presets/".into(),
            secrets_url: "/test/secrets/".into(),
            api_keys_url: "/test/api-keys/".into(),
            members_url: "/test/members/".into(),
            billing_url: "/test/billing/".into(),
            i18n: Default::default(),
        }
    }

    fn test_preset(
        id: &str,
        uses_protected_secret_bindings: bool,
    ) -> crate::view::EnvironmentPresetOption {
        crate::view::EnvironmentPresetOption {
            id: id.to_owned(),
            name: "Preset".to_owned(),
            description: String::new(),
            image: "example.test/workspace@sha256:abc".to_owned(),
            default_cpu_millicores: Some(1_000),
            default_memory_mib: Some(2_048),
            default_disk_gib: Some(10),
            default_ttl_seconds: None,
            default_install_command: String::new(),
            default_startup_script: String::new(),
            default_app_ports: Vec::new(),
            has_repositories: false,
            uses_protected_secret_bindings,
            official: false,
        }
    }

    #[test]
    fn isolation_choices_respect_independent_organization_gates() {
        let organization = test_organization();
        let mut form = default_create_form("csrf".into(), true);
        form.confidential_available = true;
        form.show_confidential_controls = false;
        let hidden = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .unwrap();
        assert!(hidden.contains("environment-isolation-tier"));
        assert!(hidden.contains("data-sandbox-open=\"isolation\""));
        assert!(hidden.contains("data-create-reserved-cpu"));
        assert!(hidden.contains(r#"value="standard" selected>Standard</option>"#));
        assert!(!hidden.contains(r#"value="gvisor""#));
        assert!(!hidden.contains(r#"value="confidential""#));

        form.show_confidential_controls = true;
        form.gvisor_available = true;
        form.isolation_tier = "gvisor".to_owned();
        let gvisor_only = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .unwrap();
        assert!(gvisor_only.contains("environment-isolation-tier"));
        assert!(gvisor_only.contains("data-sandbox-open=\"isolation\""));
        assert!(
            gvisor_only.contains(r#"value="gvisor" selected>gVisor (50% off compute)</option>"#)
        );
        assert!(gvisor_only.contains(
            "<span class=\"cw-sandbox-section-name\">Isolation</span> <span class=\"cw-sandbox-section-value\" data-sandbox-summary>gVisor (50% off compute)</span>"
        ));

        for available in [true, false] {
            form.confidential_available = available;
            let both = EnvironmentCreateFormTemplate {
                organization: &organization,
                form: &form,
            }
            .render()
            .unwrap();
            assert!(both.contains(r#"value="gvisor" selected"#));
            assert_eq!(
                both.contains(r#"value="confidential" disabled"#),
                !available
            );
            assert_eq!(both.contains(r#"value="confidential">"#), available);
        }

        form.options_loading = true;
        let loading = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .unwrap();
        assert!(loading.contains("data-create-isolation hidden"));
        assert!(!loading.contains("data-sandbox-open=\"isolation\""));
        assert_eq!(loading.matches("name=\"isolation_tier\"").count(), 1);
    }

    #[test]
    fn resource_values_outside_the_catalog_round_trip_in_the_form() {
        let organization = test_organization();
        let mut form = default_create_form("csrf".into(), true);
        form.cpu = "750".to_owned();
        form.memory = "1024".to_owned();
        form.disk = "5".to_owned();

        let html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .expect("environment create form");

        assert!(html.contains("<option value=\"750\" selected>750 millicores</option><option value=\"1000\">1 vCPU</option><option value=\"2000\">2 vCPU</option><option value=\"4000\">4 vCPU</option><option value=\"8000\">8 vCPU</option></select>"));
        assert!(html.contains(
            "<option value=\"1024\" selected>1024 MiB</option><option value=\"2048\">2 GiB</option>"
        ));
        assert!(html.contains(
            "<option value=\"5\" selected>5 GiB</option><option value=\"10\">10 GiB</option>"
        ));

        let defaults = default_create_form("csrf".into(), true);
        let html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &defaults,
        }
        .render()
        .expect("environment create form");
        assert!(html.contains("name=\"cpu\" aria-describedby=\"environment-cpu-help\"><option value=\"1000\">1 vCPU</option><option value=\"2000\" selected>2 vCPU</option>"));
        assert!(html.contains("<option value=\"2048\">2 GiB</option><option value=\"4096\">4 GiB</option><option value=\"8192\" selected>8 GiB</option><option value=\"16384\">16 GiB</option></select>"));
        assert!(html.contains(
            "<option value=\"10\">10 GiB</option><option value=\"20\">20 GiB</option><option value=\"40\">40 GiB</option><option value=\"80\">80 GiB</option><option value=\"120\" selected>120 GiB</option><option value=\"160\">160 GiB</option><option value=\"200\">200 GiB</option></select>"
        ));
        assert!(!html.contains("Platform default"));
    }

    #[test]
    fn confidential_interactive_actions_hide_without_hiding_stop_or_destroy() {
        let organization = test_organization();
        let page = EnvironmentsPageView {
            environments: vec![crate::view::EnvironmentRow {
                id: "env-test".into(),
                created_by: "user-1".into(),
                visibility: "private",
                desktop_wallpaper: "anime",
                lifecycle_only: false,
                name: "Confidential test".into(),
                state: "running",
                state_tone: "success",
                state_symbol: "●",
                stop_reason: "",
                idle_stop_seconds: 0,
                idle_stop_at: None,
                suspended: false,
                suspended_at: String::new(),
                hibernated: false,
                hibernate_reason: "",
                hibernated_at: String::new(),
                idle_hibernate_seconds: 0,
                hibernate_fallback_reason: String::new(),
                preset_name: String::new(),
                image: String::new(),
                region: String::new(),
                isolation_tier: "confidential",
                dedicated_cpu: true,
                last_event: String::new(),
                created: String::new(),
                deletion_state: "unscheduled",
                shutdown_at: None,
                shutdown_at_label: "Not currently scheduled".into(),
                ttl_label: "—".into(),
                cost: String::new(),
                running_seconds: 0,
                running_time: String::new(),
                resources: String::new(),
                cpu_millicores: 1000,
                memory_mb: 2048,
                disk_gb: 10,
                hourly_rate: String::new(),
                can_start: false,
                can_stop: true,
                can_destroy: true,
                setup_running: false,
                setup_failure: String::new(),
                status_message: String::new(),
                status_tone: "info",
                status_code: String::new(),
                desired_state: "started",
                confidential_actions_allowed: false,
                vscode_url: "https://vscode.invalid".into(),
                ports: Vec::new(),
                sources: None,
                network_policy: String::new(),
                egress_enforcement: "",
                egress_failure: String::new(),
                mesh_network: None,
                tailscale: None,
                credential_attention: Vec::new(),
            }],
            environments_loading: false,
            create_form: default_create_form("csrf".into(), false),
            source_editor: None,
            port_panel: None,
            trust_summary: None,
            resize_confirmation: None,
            resize_operation: None,
            search: String::new(),
            state: "all".into(),
            message: String::new(),
            error: String::new(),
            start: None,
        };
        let rendered = EnvironmentListTemplate {
            organization: &organization,
            page: &page,
        }
        .render()
        .unwrap();
        assert!(rendered.contains(">Stop</button>"));
        assert!(rendered.contains("Delete permanently"));
        assert_eq!(rendered.matches("scope=\"col\"").count(), 8);
        assert!(!rendered.contains("<th>"));
        assert!(!rendered.contains("Snapshots are coming soon"));
        assert!(!rendered.contains("Region unavailable"));
        for hidden in [
            ">Start</button>",
            ">Resize</button>",
            ">Ports</a>",
            ">Terminal</a>",
            ">VS Code</a>",
        ] {
            assert!(!rendered.contains(hidden), "unexpected action {hidden}");
        }
        let mut empty = page.clone();
        empty.environments.clear();
        let rendered = EnvironmentListTemplate {
            organization: &organization,
            page: &empty,
        }
        .render()
        .unwrap();
        assert_eq!(rendered.matches("scope=\"col\"").count(), 8);
        assert!(rendered.contains("colspan=\"8\""));
        assert!(!rendered.contains("Region unavailable"));
    }

    fn resize_test_row(
        id: &str,
        cpu_millicores: i32,
        memory_mb: i32,
    ) -> crate::view::EnvironmentRow {
        crate::view::EnvironmentRow {
            id: id.into(),
            created_by: "user-1".into(),
            visibility: "private",
            desktop_wallpaper: "anime",
            lifecycle_only: false,
            name: "Resize test".into(),
            state: "running",
            state_tone: "success",
            state_symbol: "●",
            stop_reason: "",
            idle_stop_seconds: 0,
            idle_stop_at: None,
            suspended: false,
            suspended_at: String::new(),
            hibernated: false,
            hibernate_reason: "",
            hibernated_at: String::new(),
            idle_hibernate_seconds: 0,
            hibernate_fallback_reason: String::new(),
            preset_name: String::new(),
            image: String::new(),
            region: String::new(),
            isolation_tier: "standard",
            dedicated_cpu: false,
            last_event: String::new(),
            created: String::new(),
            deletion_state: "unscheduled",
            shutdown_at: None,
            shutdown_at_label: "Not currently scheduled".into(),
            ttl_label: "—".into(),
            cost: String::new(),
            running_seconds: 0,
            running_time: String::new(),
            resources: String::new(),
            cpu_millicores,
            memory_mb,
            disk_gb: 10,
            hourly_rate: String::new(),
            can_start: false,
            can_stop: true,
            can_destroy: true,
            setup_running: false,
            setup_failure: String::new(),
            status_message: String::new(),
            status_tone: "info",
            status_code: String::new(),
            desired_state: "started",
            confidential_actions_allowed: true,
            vscode_url: "https://vscode.invalid".into(),
            ports: Vec::new(),
            sources: None,
            network_policy: String::new(),
            egress_enforcement: "",
            egress_failure: String::new(),
            mesh_network: None,
            tailscale: None,
            credential_attention: Vec::new(),
        }
    }

    fn render_terminal(
        organization: &OrganizationContext,
        environment: crate::view::EnvironmentRow,
    ) -> String {
        render_terminal_with(organization, environment, String::new())
    }

    /// The page as the terminal route renders it after a Retry setup.
    fn render_terminal_with(
        organization: &OrganizationContext,
        environment: crate::view::EnvironmentRow,
        setup_retry_since: String,
    ) -> String {
        let view = crate::view::DashboardView {
            account_id: "synthetic-account".to_owned(),
            user_name: "Resize".into(),
            csrf_token: Default::default(),
            is_admin: false,
            organizations: Vec::new(),
            has_organizations: false,
            organization_navigation_unavailable: false,
            new_organization_url: "/organizations/new/".into(),
            settings_url: "/settings/".into(),
            has_selected_organization: false,
            selected_organization_name: String::new(),
            selected_organization_slug: String::new(),
            selected_organization_url: String::new(),
            selected_organization_can_admin: false,
            selected_organization_automations: false,
            selected_organization_assistant_channels: false,
            selected_organization_tailscale: false,
            selected_organization_artifacts: false,
            selected_organization_mesh_inbox: false,
            selected_organization_otel_export: false,
            sandboxes: Vec::new(),
            recent_sandboxes: Vec::new(),
            sandbox_rail_available: false,
            sandbox_rail_loading: false,
            sandbox_total: 0,
            sandbox_running: 0,
            sandbox_stopped: 0,
            sandbox_attention: 0,
            provisioned_cpu_millicores: 0,
            provisioned_memory_mb: 0,
            provisioned_disk_gb: 0,
            sidebar_collapsed: false,
            support_mailto: String::new(),
            updates_enabled: false,
            updates_active: false,
            i18n: Default::default(),
        };
        let terminal_page = crate::view::TerminalPageView {
            account_id: "account".into(),
            organization_id: organization.id.clone(),
            environment,
            skills: Vec::new(),
            websocket_origin: "wss://dashboard.invalid".into(),
            list_context: SandboxListContext::default(),
            list_url: "/test/".into(),
            message: String::new(),
            error: String::new(),
        };
        crate::templates::TerminalTemplate {
            setup_retry_since,
            ..crate::templates::TerminalTemplate::for_test(&view, organization, &terminal_page)
        }
        .render()
        .unwrap()
    }

    fn resize_ids(html: &str) -> Vec<&str> {
        html.split(" id=\"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .filter(|id| id.starts_with("resize"))
            .collect()
    }

    #[test]
    fn every_resize_form_offers_create_choices_and_keeps_an_off_catalog_current_value() {
        const OFF: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        const ON: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";
        let organization = test_organization();
        let off_catalog = resize_test_row(OFF, 750, 1_536);
        let page = EnvironmentsPageView {
            environments: vec![off_catalog.clone(), resize_test_row(ON, 2_000, 4_096)],
            environments_loading: false,
            create_form: default_create_form("csrf".into(), false),
            source_editor: None,
            port_panel: None,
            trust_summary: None,
            resize_confirmation: None,
            resize_operation: None,
            search: String::new(),
            state: "all".into(),
            message: String::new(),
            error: String::new(),
            start: None,
        };
        let list = EnvironmentListTemplate {
            organization: &organization,
            page: &page,
        }
        .render()
        .unwrap();
        assert!(list.contains(&format!(
            "<label class=\"cw-label\" for=\"resize-{OFF}-cpu\">CPU</label><select class=\"cw-select cw-select--small\" id=\"resize-{OFF}-cpu\" name=\"cpu_millicores\" required><option value=\"750\" selected data-resize-current>750 millicores (current)</option><option value=\"1000\">1 vCPU</option><option value=\"2000\">2 vCPU</option><option value=\"4000\">4 vCPU</option><option value=\"8000\">8 vCPU</option></select>"
        )));
        assert!(list.contains(&format!(
            "<label class=\"cw-label\" for=\"resize-{OFF}-memory\">Memory</label><select class=\"cw-select cw-select--small\" id=\"resize-{OFF}-memory\" name=\"memory_mb\" required><option value=\"1536\" selected data-resize-current>1536 MiB (current)</option><option value=\"2048\">2 GiB</option>"
        )));
        assert!(list.contains(&format!(
            "id=\"resize-{ON}-cpu\" name=\"cpu_millicores\" required><option value=\"1000\">1 vCPU</option><option value=\"2000\" selected>2 vCPU</option><option value=\"4000\">4 vCPU</option>"
        )));
        assert!(list.contains(&format!(
            "id=\"resize-{ON}-memory\" name=\"memory_mb\" required><option value=\"2048\">2 GiB</option><option value=\"4096\" selected>4 GiB</option>"
        )));
        assert!(list.contains(&format!(
            "<label class=\"cw-label\" for=\"resize-{ON}-disk\">Disk (GiB)</label><input class=\"cw-input cw-input--small\" id=\"resize-{ON}-disk\" name=\"disk_gb\" type=\"number\" min=\"1\" max=\"200\" value=\"10\" required>"
        )));
        assert_eq!(list.matches("data-resize-current").count(), 2);
        assert!(!list.contains("millicores)"));

        let terminal = render_terminal(&organization, off_catalog);
        // The Resize dialog (embedded under Edit -> Resources) renders the same fields.
        let form = "resize";
        assert!(terminal.contains(&format!(
            "<label class=\"cw-label\" for=\"{form}-cpu\">CPU</label><select class=\"cw-select cw-select--small\" id=\"{form}-cpu\" name=\"cpu_millicores\" required><option value=\"750\" selected data-resize-current>750 millicores (current)</option><option value=\"1000\">1 vCPU</option>"
        )));
        assert!(terminal.contains(&format!(
            "id=\"{form}-memory\" name=\"memory_mb\" required><option value=\"1536\" selected data-resize-current>1536 MiB (current)</option>"
        )));
        assert!(!terminal.contains("millicores)"));
        // One footer submits each step's form; no text Close duplicates
        // Cancel or Done. Only controllers from v2 reveal Apply in that footer,
        // so a cached v1 script must not pair with this markup.
        assert!(terminal.contains(crate::assets::SANDBOX_RESIZE_SCRIPT_PATH));
        assert_eq!(
            crate::assets::SANDBOX_RESIZE_SCRIPT_PATH,
            "/assets/codewire/sandbox-resize-v3.js"
        );
        let resize_dialog = terminal
            .split_once("id=\"sandbox-resize\"")
            .and_then(|(_, rest)| rest.split_once("</dialog>"))
            .map(|(dialog, _)| dialog)
            .expect("Resize dialog");
        assert_eq!(resize_dialog.matches("<footer").count(), 1);
        assert!(!resize_dialog.contains(">Close<"));
        for form in ["sandbox-resize-plan-form", "sandbox-resize-apply-form"] {
            assert!(resize_dialog.contains(&format!("<form id=\"{form}\"")));
            assert!(resize_dialog.contains(&format!("type=\"submit\" form=\"{form}\"")));
        }

        for html in [&list, &terminal] {
            let ids = resize_ids(html);
            let unique: std::collections::BTreeSet<_> = ids.iter().collect();
            assert_eq!(
                unique.len(),
                ids.len(),
                "duplicate Resize field id in {ids:?}"
            );
            for id in ids.iter().filter(|id| {
                id.ends_with("-cpu") || id.ends_with("-memory") || id.ends_with("-disk")
            }) {
                assert!(
                    html.contains(&format!("for=\"{id}\"")),
                    "unlabelled Resize field {id}"
                );
            }
        }
    }

    /// A5c: the Sandbox page follows live setup stages only while a start is
    /// in flight or setup still owns the running Sandbox, with a heading, a
    /// live status, an alert for failure and an ordered list of stages.
    #[test]
    fn sandbox_page_streams_setup_only_while_setup_runs() {
        const READY: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        const SETUP: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";
        let organization = test_organization();
        let section =
            "<section class=\"cw-setup-progress\" aria-labelledby=\"setup-progress-title\"";
        let ready = render_terminal(&organization, resize_test_row(READY, 1_000, 2_048));
        assert!(!ready.contains(section));
        assert!(ready.contains(crate::assets::SETUP_PROGRESS_SCRIPT_PATH));
        for row in [
            crate::view::EnvironmentRow {
                setup_running: true,
                setup_failure: String::new(),
                ..resize_test_row(SETUP, 1_000, 2_048)
            },
            crate::view::EnvironmentRow {
                state: "creating",
                ..resize_test_row(SETUP, 1_000, 2_048)
            },
        ] {
            let page = render_terminal(&organization, row);
            assert!(page.contains(section));
            assert!(page.contains(&format!(
                "data-setup-environment-id=\"{SETUP}\" data-setup-org-slug=\"{}\"><h2 id=\"setup-progress-title\">Starting your Sandbox</h2><p class=\"cw-sr-only\" role=\"status\" data-setup-announce>Waiting for setup progress…</p><p class=\"cw-setup-progress-status\" role=\"status\" data-setup-status></p>",
                organization.slug
            )));
            assert!(page.contains("<p class=\"cw-alert cw-alert--error\" role=\"alert\" data-setup-failure hidden></p><div class=\"cw-setup-window\" data-setup-window hidden><ol class=\"cw-setup-stages\" data-setup-stages></ol></div><div class=\"cw-setup-bar\" role=\"progressbar\""));
        }
    }

    /// A recorded setup failure stays on the page after a reload, without
    /// script, escaped like any other text: a banner over the terminals,
    /// which open under it, with Retry setup (#4767).
    #[test]
    fn a_failed_setup_keeps_its_banner_after_a_reload() {
        const FAILED: &str = "dddddddd-dddd-dddd-dddd-dddddddddddd";
        let organization = test_organization();
        let page = render_terminal(
            &organization,
            crate::view::EnvironmentRow {
                setup_failure: "Setup failed at Cloning repositories: exited 128 <b>x</b>".into(),
                ..resize_test_row(FAILED, 1_000, 2_048)
            },
        );
        assert!(page.contains("data-sandbox-notice data-kind=\"banner\" data-tone=\"danger\""));
        assert!(page.contains(
            "data-sandbox-notice-text>Setup failed at Cloning repositories: exited 128 &#60;b&#62;x&#60;/b&#62;</p>"
        ));
        assert!(page.contains("data-sandbox-notice-action=\"retry-setup\">Retry setup</button>"));
        // The step list waits, hidden, for a Retry to follow.
        assert!(page.contains(" hidden data-setup-progress data-setup-retry data-setup-since="));
    }

    /// #3772: the reason the API wrote is on the Sandbox page, said once, and
    /// in the list, escaped, in its tone. Beside a usable terminal it is a
    /// banner that can be dismissed; where nothing runs it is a centred
    /// message with its drawing and only the action it allows; once deletion
    /// started, the page says neither.
    #[test]
    fn a_sandboxs_status_message_is_on_its_page_and_in_the_list() {
        const RESTARTED: &str = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee";
        const CRASHED: &str = "ffffffff-ffff-ffff-ffff-ffffffffffff";
        let organization = test_organization();
        let restarted = crate::view::EnvironmentRow {
            status_message: "Restarted at 20:31 UTC after its runtime was replaced. <b>x</b>"
                .into(),
            status_tone: "info",
            ..resize_test_row(RESTARTED, 1_000, 2_048)
        };
        let crashed = crate::view::EnvironmentRow {
            state: "error",
            status_code: "sandbox_stopped".into(),
            status_message: "This sandbox stopped unexpectedly and is restarting.".into(),
            status_tone: "danger",
            ..resize_test_row(CRASHED, 1_000, 2_048)
        };
        // A restart beside a usable terminal: a dismissible banner.
        let page = render_terminal(&organization, restarted.clone());
        assert!(page.contains(
            "data-sandbox-notice data-kind=\"banner\" data-tone=\"info\" data-graphic=\"\">"
        ));
        assert!(page.contains(
            "data-sandbox-notice-text>Restarted at 20:31 UTC after its runtime was replaced. &#60;b&#62;x&#60;/b&#62;</p>"
        ));
        assert!(
            page.contains("data-sandbox-notice-dismiss aria-label=\"Dismiss\" title=\"Dismiss\">")
        );
        // A crash: a centred message with its drawing and its reason, and
        // Start again only when a start is allowed.
        let page = render_terminal(&organization, crashed.clone());
        assert!(page.contains(
            "data-sandbox-notice data-kind=\"message\" data-tone=\"danger\" data-graphic=\"crashed\">"
        ));
        assert!(page.contains(
            "data-sandbox-notice-text>This sandbox stopped unexpectedly and is restarting.</p>"
        ));
        assert!(page.contains(
            "data-sandbox-notice-dismiss aria-label=\"Dismiss\" title=\"Dismiss\" hidden>"
        ));
        assert!(!page.contains("Choose Start"));
        for action in ["start", "delete", "refresh"] {
            let marker = format!("data-sandbox-notice-action=\"{action}\" hidden");
            assert!(page.contains(&marker), "{action} offered");
        }
        let page = render_terminal(
            &organization,
            crate::view::EnvironmentRow {
                can_start: true,
                ..crashed.clone()
            },
        );
        assert!(page.contains("data-sandbox-notice-action=\"start\">"));
        assert!(page.contains("data-sandbox-notice-start-label>Start again</span></button>"));
        // The message offers Start again, so the header's own Start waits
        // (owner, 2026-11-13, #3772).
        assert!(
            page.contains("type=\"submit\" data-sandbox-action=\"start\" hidden>Start</button>")
        );
        // A refusal for capacity: one line, and Try again as its one action.
        let full = crate::view::EnvironmentRow {
            state: "stopped",
            desired_state: "stopped",
            status_code: "no_capacity".into(),
            can_start: true,
            can_stop: false,
            status_message: "The node holding this sandbox is full.".into(),
            ..resize_test_row(CRASHED, 1_000, 2_048)
        };
        let page = render_terminal(&organization, full);
        assert!(page.contains("data-graphic=\"no-capacity\">"));
        assert!(
            page.contains("data-sandbox-notice-text>No room to start this sandbox right now.</p>")
        );
        assert!(page.contains("data-sandbox-notice-action=\"start\">"));
        assert!(page.contains("data-sandbox-notice-start-label>Try again</span></button>"));
        let page = render_terminal(
            &organization,
            crate::view::EnvironmentRow {
                state: "destroying",
                ..restarted.clone()
            },
        );
        assert!(page.contains("data-sandbox-notice data-kind=\"none\""));
        assert!(page.contains("data-graphic=\"\" hidden>"));

        let view = EnvironmentsPageView {
            environments: vec![
                restarted,
                crashed,
                resize_test_row("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", 1_000, 2_048),
            ],
            environments_loading: false,
            create_form: default_create_form("csrf".into(), false),
            source_editor: None,
            port_panel: None,
            trust_summary: None,
            resize_confirmation: None,
            resize_operation: None,
            search: String::new(),
            state: "all".into(),
            message: String::new(),
            error: String::new(),
            start: None,
        };
        let list = EnvironmentListTemplate {
            organization: &organization,
            page: &view,
        }
        .render()
        .unwrap();
        assert!(list.contains(
            "<small class=\"cw-environment-preset cw-environment-status\" data-tone=\"info\" title=\"Restarted at 20:31 UTC after its runtime was replaced. &#60;b&#62;x&#60;/b&#62;\">Restarted at 20:31 UTC after its runtime was replaced. &#60;b&#62;x&#60;/b&#62;</small>"
        ));
        assert!(list.contains("data-tone=\"danger\" title=\"This sandbox stopped unexpectedly"));
        assert_eq!(list.matches("cw-environment-status").count(), 2);
    }

    /// #2333: orchestration refuses Resize while setup owns a running Sandbox.
    /// Without script, neither the detail page nor the inventory may offer it
    /// then without saying why.
    #[test]
    fn resize_waits_for_setup_and_says_why_without_script() {
        const READY: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        const SETUP: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";
        let organization = test_organization();
        let ready = resize_test_row(READY, 1_000, 2_048);
        let setup = crate::view::EnvironmentRow {
            setup_running: true,
            setup_failure: String::new(),
            ..resize_test_row(SETUP, 1_000, 2_048)
        };
        let page = EnvironmentsPageView {
            environments: vec![ready.clone(), setup.clone()],
            environments_loading: false,
            create_form: default_create_form("csrf".into(), false),
            source_editor: None,
            port_panel: None,
            trust_summary: None,
            resize_confirmation: None,
            resize_operation: None,
            search: String::new(),
            state: "all".into(),
            message: String::new(),
            error: String::new(),
            start: None,
        };
        let list = EnvironmentListTemplate {
            organization: &organization,
            page: &page,
        }
        .render()
        .unwrap();
        assert_eq!(list.matches(">Resize</button>").count(), 0);
        assert!(list.contains(&format!("id=\"resize-{READY}-cpu\"")));
        assert!(!list.contains(&format!("id=\"resize-{SETUP}-cpu\"")));

        let waiting = render_terminal(&organization, setup);
        assert!(!waiting.contains(">Resize</button>"));
        assert!(waiting.contains("data-resize-review>Review resize</button>"));

        let offered = render_terminal(&organization, ready);
        assert!(!offered.contains(">Resize</button>"));
        assert!(offered.contains("data-resize-review>Review resize</button>"));
        // Only the readiness v4 and Resize v3 controllers keep this reason
        // and the Resize button in step. A cached older script would leave
        // the reason stale beside an enabled Resize, so both URLs moved.
        for path in [
            crate::assets::TERMINAL_READINESS_SCRIPT_PATH,
            crate::assets::SANDBOX_RESIZE_SCRIPT_PATH,
        ] {
            assert!(waiting.contains(path), "{path}");
        }
        assert_eq!(
            crate::assets::TERMINAL_READINESS_SCRIPT_PATH,
            "/assets/codewire/terminal-readiness-v9.js"
        );
        assert_eq!(
            page_error("setup-running"),
            "Setup is still running. Nothing was applied. You can resize when it finishes."
        );
    }

    fn lifecycle_test_row(
        id: &str,
        name: &str,
        state: codewire_proto::codewire::v1::EnvironmentState,
    ) -> crate::view::EnvironmentRow {
        environment_connect::environment_row(codewire_proto::codewire::v1::Environment {
            id: id.into(),
            name: name.into(),
            state: state.into(),
            setup_complete: true,
            ..Default::default()
        })
    }

    fn lifecycle_test_page(environments: Vec<crate::view::EnvironmentRow>) -> EnvironmentsPageView {
        EnvironmentsPageView {
            environments,
            environments_loading: false,
            create_form: default_create_form("csrf".into(), false),
            source_editor: None,
            port_panel: None,
            trust_summary: None,
            resize_confirmation: None,
            resize_operation: None,
            search: String::new(),
            state: "all".into(),
            message: String::new(),
            error: String::new(),
            start: None,
        }
    }

    fn render_start(start: Option<crate::view::SandboxStartView>, can_admin: bool) -> String {
        let mut organization = test_organization();
        organization.can_admin = can_admin;
        let mut page = lifecycle_test_page(Vec::new());
        page.start = start;
        EnvironmentListTemplate {
            organization: &organization,
            page: &page,
        }
        .render()
        .unwrap()
    }

    /// An organization with no Sandboxes gets the start panel (owner,
    /// 2026-11-10): a free local Sandbox with copyable commands, and a cloud one
    /// whose price and next step follow billing.
    #[test]
    fn the_start_panel_follows_billing_and_the_viewer() {
        use crate::view::SandboxStartView;
        let metered = |has_payment_method| SandboxStartView {
            hourly: Some("$0.2091".into()),
            has_payment_method,
            can_launch_cloud: has_payment_method,
            has_active_plan: true,
            metered: true,
            cloud_activation_pending: false,
            pending_plan: None,
            is_payg: false,
            card_added_credit_text: None,
        };
        // No card yet: the price, and Add a card for an owner or admin.
        let html = render_start(Some(metered(false)), true);
        assert!(html.contains("Start your first sandbox"));
        assert!(html.contains(
            r#"<input type="hidden" name="showing" value="start" data-sandbox-start-state>"#
        ));
        assert!(html.contains("<code>curl -fsSL https://get.codewire.sh | sh</code>"));
        assert!(html.contains("<code>cw setup --local</code>"));
        assert!(html.contains("<code>cw create --local --name app --path .</code>"));
        assert!(html.contains("data-copy-prompt"));
        assert!(html.contains(r#"<span class="cw-badge">$0.2091 / hour</span>"#));
        // A card added while the balance is empty is charged a top-up at once
        // when credit is enforced, so the panel never claims it costs nothing.
        assert!(html.contains("120 GB disk at that price."));
        assert!(!html.contains("charges nothing"));
        assert!(html.contains(
            r#"<a class="cw-button cw-button--accent" href="/test/billing/?dialog=add-card">Add a card</a>"#
        ));
        assert!(!html.contains("<table"));
        // A member who cannot manage billing is told who can.
        let html = render_start(Some(metered(false)), false);
        assert!(html.contains("An organization owner or admin adds a card on the Billing page."));
        assert!(!html.contains("Add a card</a>"));
        // A card on file: the price and Create Sandbox.
        let html = render_start(Some(metered(true)), true);
        assert!(html.contains("$0.2091 / hour"));
        assert!(!html.contains("charges nothing"));
        assert!(html.contains(r#"href="/test/new/" data-drawer-trigger data-umami-event="dashboard-create-sandbox" data-umami-event-surface="ready">"#));
        // Unmetered, or billing unavailable: no price, Create Sandbox.
        let html = render_start(Some(SandboxStartView::default()), true);
        assert!(!html.contains(" / hour"));
        assert!(!html.contains("at that price"));
        assert!(html.contains(r#"href="/test/new/" data-drawer-trigger data-umami-event="dashboard-create-sandbox" data-umami-event-surface="ready">"#));
        // No start panel (a search that matches nothing): the table says so.
        let html = render_start(None, true);
        assert!(html.contains("No Sandboxes found"));
        assert!(!html.contains("Start your first sandbox"));
    }

    #[test]
    fn waiting_start_panel_never_claims_payment_method_saved_without_card() {
        use codewire_proto::codewire::console::v1::GetBillingOverviewResponse;

        let default_payg_no_card = GetBillingOverviewResponse {
            billing_enabled: true,
            unmetered: false,
            plan: "payg".into(),
            status: "active".into(),
            has_payment_method: false,
            credit_balance_nano_eur: 3_000_000_000,
            cloud_activation_pending: true,
            ..Default::default()
        };
        let start = crate::billing_connect::sandbox_start_from_overview(&default_payg_no_card);
        assert!(!start.has_payment_method);
        assert!(start.can_launch_cloud);
        let html = render_start(Some(start), true);
        assert!(!html.contains("Payment method saved"));
        assert!(html.contains("Billing optional until activation"));

        let payg_with_card = GetBillingOverviewResponse {
            has_payment_method: true,
            ..default_payg_no_card
        };
        let start_with_card = crate::billing_connect::sandbox_start_from_overview(&payg_with_card);
        assert!(start_with_card.has_payment_method);
        let html_with_card = render_start(Some(start_with_card), true);
        assert!(html_with_card.contains("Payment method saved ($0 charged today)"));
    }

    /// Owner report (2026-10-01): a deleted Sandbox vanished at once behind a
    /// green "destruction requested" banner. It now stays listed, read as
    /// Deleting and offering only its detail page, until it is gone; a
    /// failed deletion offers Delete again.
    #[test]
    fn deleting_sandbox_stays_listed_as_deleting_with_no_lifecycle_actions() {
        use codewire_proto::codewire::v1::EnvironmentState;
        const RUNNING: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        const DELETING: &str = "cccccccc-cccc-cccc-cccc-cccccccccccc";
        const FAILED: &str = "dddddddd-dddd-dddd-dddd-dddddddddddd";
        let organization = test_organization();
        let page = lifecycle_test_page(vec![
            lifecycle_test_row(RUNNING, "quiet-mesa", EnvironmentState::Running),
            lifecycle_test_row(DELETING, "old-pier", EnvironmentState::Destroying),
            lifecycle_test_row(FAILED, "dry-harbor", EnvironmentState::Error),
        ]);
        let list = EnvironmentListTemplate {
            organization: &organization,
            page: &page,
        }
        .render()
        .unwrap();
        let sandbox = |id: &str| {
            list.split_once(&format!("<tr data-environment-id=\"{id}\""))
                .and_then(|(_, rest)| rest.split_once("</tr>"))
                .map(|(row, _)| row)
                .expect("listed Sandbox")
        };
        let deleting = sandbox(DELETING);
        assert!(deleting.starts_with(
            " data-environment-name=\"old-pier\" data-environment-state=\"destroying\" data-environment-state-label=\"deleting…\" data-environment-visibility=\"private\">"
        ));
        assert!(deleting.contains("data-tone=\"warning\"><span class=\"cw-sr-only\" aria-hidden=\"true\">◌</span>deleting…</span>"));
        assert!(deleting.contains(&format!("href=\"/test/{DELETING}/\">Open Sandbox</a>")));
        assert!(deleting.contains(
            "<p class=\"cw-row-menu-note\">Deletion in progress. No other actions are available.</p>"
        ));
        for action in [
            ">Stop</button>",
            "<summary>Stop</summary>",
            ">Start</button>",
            ">Resize</button>",
            ">Ports</a>",
            ">Terminal</a>",
            ">VS Code</a>",
            ">Delete</button>",
            "Secrets and credentials",
            "<form",
        ] {
            assert!(
                !deleting.contains(action),
                "a deleting Sandbox offers {action}"
            );
        }
        let running = sandbox(RUNNING);
        for action in [
            ">Open Sandbox</a>",
            "<span>Edit</span><span class=\"cw-menu-meta\" aria-hidden=\"true\">(ports, network, size, etc.)</span>",
            "<span>Open in VS Code</span>",
            ">Audit log</a>",
            ">Stop</button>",
            ">Delete</button>",
        ] {
            assert!(running.contains(action), "a running Sandbox lacks {action}");
        }
        for removed in [
            "Secrets and credentials",
            ">Ports</button>",
            ">Resize</button>",
            ">Terminal</a>",
        ] {
            assert!(
                !running.contains(removed),
                "standardized row menu should not scatter {removed} at top level"
            );
        }
        let failed = sandbox(FAILED);
        assert!(failed.contains(">error</span>"));
        assert!(failed.contains(">Start</button>"));
        assert!(failed.contains("Delete permanently"));
        // Script compares refreshes only under the same search and filter.
        assert!(list.contains("data-list-search=\"\" data-list-state=\"all\">"));
    }

    #[test]
    fn delete_names_the_sandbox_in_a_polite_status_instead_of_a_success_banner() {
        use codewire_proto::codewire::v1::{DesiredState, Environment, EnvironmentState};
        let id = "5d1db799-4300-4ab3-b957-efb980760542";
        let list = SandboxListContext::new("a&b", "running").list_url("my-org");
        let target = deletion_feedback_path(&list, id);
        let url = Url::parse(&format!("https://codewire.invalid{target}")).unwrap();
        assert_eq!(url.path(), "/my-org/");
        assert_eq!(
            url.query_pairs().collect::<Vec<_>>(),
            [
                ("search".into(), "a&b".into()),
                ("state".into(), "running".into()),
                ("message".into(), "environment-destroying".into()),
                ("environment".into(), id.into()),
            ]
        );
        for invalid in ["", "../other", "5D1DB799-4300-4AB3-B957-EFB980760542"] {
            assert_eq!(
                deletion_feedback_path("/my-org/", invalid),
                "/my-org/?message=environment-destroying"
            );
        }
        // No green banner: the polite status says what became of it.
        assert_eq!(page_message("environment-destroying"), "");
        let outcome = |state: EnvironmentState, desired: DesiredState| {
            deletion_outcome(Environment {
                id: id.into(),
                name: "quiet-mesa".into(),
                state: state.into(),
                desired_state: desired.into(),
                ..Default::default()
            })
        };
        assert_eq!(
            outcome(EnvironmentState::Destroying, DesiredState::Destroyed),
            "Deleting quiet-mesa…"
        );
        assert_eq!(
            outcome(EnvironmentState::Destroyed, DesiredState::Destroyed),
            "quiet-mesa deleted."
        );
        assert_eq!(
            outcome(EnvironmentState::Error, DesiredState::Destroyed),
            "quiet-mesa could not be deleted."
        );
        assert_eq!(outcome(EnvironmentState::Error, DesiredState::Started), "");
        assert_eq!(
            outcome(EnvironmentState::Running, DesiredState::Started),
            ""
        );

        let organization = test_organization();
        let mut page = lifecycle_test_page(vec![lifecycle_test_row(
            id,
            "quiet-mesa",
            EnvironmentState::Destroying,
        )]);
        page.message = "Deleting quiet-mesa…".into();
        let render = |page: &EnvironmentsPageView| {
            OrganizationEnvironmentsContentTemplate {
                organization: &organization,
                page,
            }
            .render()
            .unwrap()
        };
        let html = render(&page);
        assert!(html.contains(
            "<p class=\"cw-toast\" role=\"status\" data-inventory-status>Deleting quiet-mesa…</p>"
        ));
        assert!(!html.contains("cw-alert--success"));
        assert!(html.contains(&format!("<tr data-environment-id=\"{id}\"")));
        // Background refreshes stay quiet; the status speaks for transitions.
        assert!(html.contains("<div id=\"environment-list\" aria-live=\"off\" "));
        page.message.clear();
        assert!(
            render(&page)
                .contains("<p class=\"cw-toast\" role=\"status\" data-inventory-status></p>")
        );
        // Kind found a second status after Create: the list page has exactly
        // one polite status, empty or carrying any action's outcome, and the
        // refresh-failure note speaks through it rather than as its own.
        for message in ["", "Sandbox creation started.", "Deleting quiet-mesa…"] {
            page.message = message.into();
            let html = render(&page);
            // The closed Create drawer is hidden, so its form statuses are
            // not on the page until it opens.
            let (before, drawer) = html.split_once("<div class=\"cw-drawer-layer\"").unwrap();
            let (drawer, after) = drawer.split_once("<div id=\"environment-list\"").unwrap();
            assert!(drawer.contains("data-open=\"false\" hidden>"));
            let page_statuses = before.matches("role=\"status\"").count()
                + after.matches("role=\"status\"").count();
            assert_eq!(page_statuses, 1, "{message:?}");
            assert!(html.contains(&format!(
                "<p class=\"cw-toast\" role=\"status\" data-inventory-status>{message}</p>"
            )));
            assert!(
                html.contains("<p class=\"cw-field-help\" data-environment-list-error hidden>")
            );
        }
    }

    #[test]
    fn detail_page_of_a_deleting_or_deleted_sandbox_offers_no_dead_controls() {
        use codewire_proto::codewire::v1::EnvironmentState;
        const ID: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        let organization = test_organization();
        let detail =
            |state| render_terminal(&organization, lifecycle_test_row(ID, "quiet-mesa", state));
        let deleting = detail(EnvironmentState::Destroying);
        assert!(deleting.contains("data-sandbox-state data-tone=\"warning\">deleting…</span>"));
        assert!(deleting.contains("data-sandbox-observation-status role=\"status\" hidden></p>"));
        assert!(
            deleting.contains("<div class=\"cw-workspace-actions\" data-sandbox-actions hidden>")
        );
        assert!(deleting.contains("data-terminal-running=\"false\" hidden>"));
        assert!(deleting.contains("data-sandbox-deleted data-deletion-mode=\"deleting\">"));
        assert!(deleting.contains("Deleting Sandbox…"));
        assert!(deleting.contains("data-sandbox-deleted-action hidden>"));
        let deleted = detail(EnvironmentState::Destroyed);
        assert!(deleted.contains("data-sandbox-state data-tone=\"neutral\">deleted</span>"));
        assert!(deleted.contains("data-sandbox-observation-status role=\"status\" hidden></p>"));
        assert!(deleted.contains("data-sandbox-deleted data-deletion-mode=\"deleted\">"));
        assert!(deleted.contains("This Sandbox was deleted"));
        assert!(deleted.contains("quiet-mesa and its workspace files were permanently removed."));
        assert!(
            deleted.contains("<a class=\"cw-button\" href=\"/test/\" data-sandbox-deleted-action>")
        );
        assert!(
            deleted.contains("<div class=\"cw-workspace-actions\" data-sandbox-actions hidden>")
        );
        assert!(deleted.contains("data-terminal-running=\"false\" hidden>"));
        let running = detail(EnvironmentState::Running);
        assert!(running.contains("data-sandbox-observation-status role=\"status\" hidden></p>"));
        assert!(running.contains("<div class=\"cw-workspace-actions\" data-sandbox-actions>"));
        assert!(running.contains("data-sandbox-deleted data-deletion-mode=\"\" hidden>"));
        assert!(running.contains("data-terminal-running=\"true\">"));
    }

    /// The workspace reads like a desktop terminal: the header names the
    /// Sandbox, its state and resources; the status bar reads the last event
    /// and automatic deletion in short words after their labels.
    #[test]
    fn workspace_header_and_status_bar_read_the_sandbox_in_short_words() {
        use codewire_proto::codewire::v1::EnvironmentState;
        const ID: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        let organization = test_organization();
        let mut row = lifecycle_test_row(ID, "quiet-mesa", EnvironmentState::Running);
        row.resources = "1 vCPU · 2 GiB · 10 GiB".into();
        row.region = "eu-west".into();
        row.last_event = "6m ago".into();
        let html = render_terminal(&organization, row.clone());
        let header_end = html.find("</header>").expect("workspace header closes");
        let header_html = &html[..header_end];
        let footer_start = html
            .find("<footer class=\"cw-workspace-statusbar\">")
            .expect("workspace statusbar present");
        let footer_html = &html[footer_start..];
        assert!(html.contains("<h1><button class=\"cw-workspace-title-trigger\" type=\"button\" popovertarget=\"sandbox-details-card\" popovertargetaction=\"toggle\" data-field-help-trigger data-sandbox-info-trigger><span>quiet-mesa</span><svg class=\"cw-icon cw-workspace-info-icon\" aria-hidden=\"true\"><use href=\"/assets/codewire/icons-v2.svg#icon-info\"/></svg></button></h1><div class=\"cw-field-help-popover cw-workspace-details-popover\" id=\"sandbox-details-card\" popover=\"auto\" data-field-help-popover><section class=\"cw-metrics-panel\""));
        assert!(html.contains("<span class=\"cw-status cw-status--pill\" data-sandbox-state data-tone=\"success\">running</span>"));
        assert!(!html.contains("cw-visibility-pill"));
        assert!(!header_html.contains("cw-workspace-specs"));
        assert!(footer_html.contains("<div class=\"cw-workspace-specs\" data-workspace-specs><span class=\"cw-workspace-region\" data-sandbox-region>EU-WEST</span><span class=\"cw-workspace-resources\" data-sandbox-resources>1 vCPU · 2 GiB · 10 GiB</span><span class=\"cw-workspace-latency\" data-sandbox-latency hidden></span></div>"));
        assert!(html.contains("<span data-sandbox-resources>1 vCPU · 2 GiB · 10 GiB</span>"));
        assert_eq!(html.matches("data-sandbox-resources").count(), 2);
        assert_eq!(html.matches("data-sandbox-latency").count(), 2);
        let mut no_region_row = row.clone();
        no_region_row.region.clear();
        let no_region_html = render_terminal(&organization, no_region_row);
        assert!(!no_region_html.contains("data-sandbox-region"));
        assert!(!html.contains("sandbox-details-title"));
        assert!(!html.contains(">Sandbox</h2>"));
        assert_eq!(
            html.matches(
                "<section class=\"cw-workspace-details\" aria-label=\"Sandbox details\"><dl>"
            )
            .count(),
            1
        );
        assert!(html.contains("<dt>Last event</dt><dd data-sandbox-last-event>6m ago</dd>"));
        assert!(html.contains("<dt>Privacy</dt><dd><button class=\"cw-link-button\" type=\"button\" data-dialog-open=\"sandbox-ports\" data-open-workspace-detail=\"privacy\""));
        assert!(html.contains(&format!("href=\"vscode://vscode-remote/ssh-remote+cw-cloud-{ID}/workspace\" data-sandbox-action=\"connect\"><span>Open in VS Code</span><svg class=\"cw-icon\" aria-hidden=\"true\"><use href=\"/assets/codewire/icons-v2.svg#icon-external\"/></svg></a>")));
        for (state, label) in [
            ("unscheduled", "off"),
            ("protected", "off (protected)"),
            ("unavailable", "unavailable"),
        ] {
            row.deletion_state = state;
            let html = render_terminal(&organization, row.clone());
            assert!(
                html.contains(&format!(
                    "<dt>TTL</dt><dd data-sandbox-lifetime>{label}</dd>"
                )),
                "{state}"
            );
        }
        row.deletion_state = "scheduled";
        row.shutdown_at = Some("2026-09-17T00:26:00.123456789Z".into());
        row.shutdown_at_label = "17 Sep 2026, 00:26 UTC".into();
        let html = render_terminal(&organization, row);
        assert!(html.contains("<dt>TTL</dt><dd data-sandbox-lifetime><time datetime=\"2026-09-17T00:26:00.123456789Z\">17 Sep 2026, 00:26 UTC</time></dd>"));
    }

    #[test]
    fn sandbox_detail_with_populated_rail_keeps_data_sandbox_state_unique_to_workspace_header() {
        use codewire_proto::codewire::v1::EnvironmentState;
        const ID: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        let organization = test_organization();
        let row = lifecycle_test_row(ID, "quiet-mesa", EnvironmentState::Running);
        let view = crate::view::DashboardView {
            has_selected_organization: true,
            selected_organization_slug: organization.slug.clone(),
            sandbox_rail_available: true,
            sandboxes: vec![row.clone()],
            ..Default::default()
        };
        let terminal_page = crate::view::TerminalPageView {
            account_id: "account".into(),
            organization_id: organization.id.clone(),
            environment: row,
            skills: Vec::new(),
            websocket_origin: "wss://dashboard.invalid".into(),
            list_context: SandboxListContext::default(),
            list_url: "/test/".into(),
            message: String::new(),
            error: String::new(),
        };
        let html =
            crate::templates::TerminalTemplate::for_test(&view, &organization, &terminal_page)
                .render()
                .expect("render terminal page");
        assert_eq!(html.matches("class=\"cw-rail-item\"").count(), 2);
        assert_eq!(html.matches("data-sandbox-state").count(), 1);
    }

    #[test]
    fn sandbox_details_card_renders_credential_profile_secrets_and_network_policy_in_menu_and_title_popover()
     {
        use codewire_proto::codewire::v1::{
            Environment, EnvironmentNetworkPolicy, EnvironmentState,
        };
        const ID: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        const PROJECT_ID: &str = "11111111-1111-4111-8111-111111111111";
        const PROFILE_ID: &str = "22222222-2222-4222-8222-222222222222";
        let organization = test_organization();

        // Empty sources and unset network policy default to None.
        let bare = lifecycle_test_row(ID, "quiet-mesa", EnvironmentState::Running);
        assert_eq!(bare.credential_profile_label(), "None");
        assert_eq!(bare.secrets_label(), "None");
        assert_eq!(bare.network_policy_label(), "None");
        let bare_html = render_terminal(&organization, bare);
        for expected in [
            "<dt>Credential profile</dt><dd>None</dd>",
            "<dt>Secrets</dt><dd>None</dd>",
            "<dt>Network policy</dt><dd data-sandbox-network-policy>None</dd>",
        ] {
            assert_eq!(bare_html.matches(expected).count(), 1, "missing {expected}");
        }

        // Bound profile, secret project + personal + organization secrets, and custom network policy.
        let mut hydrated = environment_connect::environment_row(Environment {
            id: ID.into(),
            name: "quiet-mesa".into(),
            state: EnvironmentState::Running.into(),
            preset_name: "Rust".into(),
            cpu_millicores: 2000,
            memory_mb: 4096,
            disk_gb: 20,
            total_running_seconds: 3660,
            network_policy: Some(EnvironmentNetworkPolicy {
                reference: format!("platform:id:{PROJECT_ID}"),
                name: "docs-and-crates".into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        });
        hydrated.hourly_rate = "$0.14487/h".into();
        hydrated.sources = Some(crate::view::EnvironmentSourcesSummaryView {
            selection: Default::default(),
            operation_generation: 3,
            project: format!("platform:id:{PROJECT_ID}"),
            project_name: "backend-api".into(),
            organization: true,
            personal: true,
            profile: format!("platform:id:{PROFILE_ID}"),
            profile_revision: "2".into(),
            profile_name: "Work".into(),
        });
        assert_eq!(hydrated.credential_profile_label(), "Work");
        assert_eq!(
            hydrated.secrets_label(),
            "backend-api · Personal · Organization"
        );
        assert_eq!(hydrated.network_policy_label(), "docs-and-crates");
        let html = render_terminal(&organization, hydrated);
        assert!(!html.contains("sandbox-details-title"));
        assert!(!html.contains(">Sandbox</h2>"));
        assert_eq!(
            html.matches(
                "<section class=\"cw-workspace-details\" aria-label=\"Sandbox details\"><dl>"
            )
            .count(),
            1
        );
        for expected in [
            "<dt>Preset</dt><dd>Rust</dd>",
            "<dt>Resources</dt><dd><span data-sandbox-resources>2 vCPU · 4 GiB · 20 GiB</span>",
            "<dt>Credential profile</dt><dd>Work</dd>",
            "<dt>Secrets</dt><dd>backend-api · Personal · Organization</dd>",
            "<dt>Network policy</dt><dd data-sandbox-network-policy>docs-and-crates</dd>",
            "<dt>Running time</dt><dd>1h 1m</dd>",
            "<dt>Rate</dt><dd>$0.14487/h</dd>",
            &format!("<dt>ID</dt><dd>{ID}</dd>"),
        ] {
            assert_eq!(
                html.matches(expected).count(),
                1,
                "expected 1 copy of {expected} in the unified Info panel"
            );
        }
    }

    /// Rows and lifecycle copy say "deleted"; the list filter says it too,
    /// while its value keeps the API state name.
    #[test]
    fn the_state_filter_names_deleted_sandboxes_as_the_rows_do() {
        let template = include_str!("../../templates/organization-environments-content.html");
        assert!(template.contains(
            "<option value=\"destroyed\"{% if page.state_selected(\"destroyed\") %} selected{% endif %}>{{ organization.i18n.t(\"sandbox.state.deleted\") }}</option>"
        ));
        assert_eq!(
            crate::i18n::I18n::default().t("sandbox.state.deleted"),
            "Deleted"
        );
        assert!(!template.contains(">Destroyed<"));
    }

    #[test]
    fn lifecycle_failures_name_quota_rate_limits_and_unconfirmed_outcomes() {
        // As the server renders them: the wire's reason is upper-case.
        let wire = |status, code| {
            codewire_server_core::connect::app_error_to_wire(
                &codewire_server_core::AppError::Coded {
                    status,
                    code,
                    detail: "untrusted upstream detail".into(),
                },
                None,
            )
        };
        let quota = wire(axum::http::StatusCode::CONFLICT, "quota_exceeded");
        assert_eq!(mutation_error(&quota), "quota");
        let credit = wire(axum::http::StatusCode::PAYMENT_REQUIRED, "credit_exhausted");
        assert_eq!(mutation_error(&credit), "credit");
        assert!(page_error("credit").contains("no compute credit left"));
        // The create form says so too, not the generic precondition message.
        assert_eq!(create_error_message(&credit), page_error("credit"));
        // A refused start returns to the page with its reason, not silently.
        assert_eq!(
            lifecycle_feedback_path("/org/sandbox/", "", mutation_error(&credit)),
            "/org/sandbox/?error=credit"
        );
        assert_eq!(
            mutation_error(&ConnectError::resource_exhausted("slow down")),
            "rate-limited"
        );
        assert_eq!(
            mutation_error(&ConnectError::internal("boom")),
            "unconfirmed"
        );
        assert_eq!(
            mutation_error(&ConnectError::deadline_exceeded("late")),
            "unconfirmed"
        );
        assert_eq!(
            mutation_error(&ConnectError::unavailable("down")),
            "unavailable"
        );
        assert_eq!(
            mutation_error(&ConnectError::failed_precondition("stopped")),
            "invalid"
        );
        for code in ["quota", "rate-limited", "unconfirmed"] {
            assert!(!page_error(code).is_empty(), "{code}");
            assert!(!page_error(code).contains("untrusted"));
        }
    }

    #[test]
    fn unknown_repository_configuration_maps_to_a_bounded_create_error() {
        let detail = codewire_proto::google::rpc::ErrorInfo {
            reason: "PROJECT_FEATURE_PENDING".to_owned(),
            domain: "codewire.dev".to_owned(),
            ..Default::default()
        };
        let error = ConnectError::invalid_argument("untrusted upstream detail").with_detail(
            connectrpc::ErrorDetail::from_message("google.rpc.ErrorInfo", &detail),
        );
        let mut form = default_create_form("token".to_owned(), true);

        apply_create_error(&mut form, &error);

        assert_eq!(
            form.form_error,
            "This repository has no saved Sandbox configuration. Enter a workspace image or use a configured repository."
        );
        assert!(form.repo_error.is_empty());
        assert!(!form.form_error.contains("untrusted upstream detail"));
    }

    #[test]
    fn duplicate_sandbox_name_maps_to_bounded_name_error() {
        let detail = codewire_proto::google::rpc::ErrorInfo {
            reason: "ENVIRONMENT_NAME_TAKEN".to_owned(),
            domain: "codewire.dev".to_owned(),
            ..Default::default()
        };
        let error = ConnectError::already_exists("untrusted upstream detail").with_detail(
            connectrpc::ErrorDetail::from_message("google.rpc.ErrorInfo", &detail),
        );
        let mut form = default_create_form("token".to_owned(), true);

        apply_create_error(&mut form, &error);

        assert_eq!(form.name_error, "A Sandbox with that name already exists.");
        assert!(form.form_error.is_empty());
        assert!(!form.name_error.contains("untrusted upstream detail"));
    }

    #[test]
    fn create_error_message_explains_plan_quota_and_feature_refusal_reasons() {
        let wire = |status: StatusCode, code: &'static str, detail: &str| {
            codewire_server_core::connect::app_error_to_wire(
                &codewire_server_core::AppError::Coded {
                    status,
                    code,
                    detail: detail.to_owned().into(),
                },
                None,
            )
        };

        let vm_size = wire(
            StatusCode::FORBIDDEN,
            "plan_vm_size_exceeded",
            "Pay as you go allows up to 8 vCPU, 16 GB RAM, and 120 GB disk per sandbox; upgrade your plan on Billing for larger sizes",
        );
        let mut form = default_create_form("token".to_owned(), true);
        apply_create_error(&mut form, &vm_size);
        assert_eq!(
            form.form_error,
            "Pay as you go allows up to 8 vCPU, 16 GB RAM, and 120 GB disk per sandbox; upgrade your plan on Billing for larger sizes."
        );
        let vm_size_fallback = wire(
            StatusCode::FORBIDDEN,
            "plan_vm_size_exceeded",
            "line1\nline2",
        );
        assert!(create_error_message(&vm_size_fallback).contains("Billing"));
        assert!(!create_error_message(&vm_size_fallback).contains("line1"));

        let sandbox_limit = wire(
            StatusCode::FORBIDDEN,
            "plan_sandbox_limit_reached",
            "Pay as you go allows up to 5 concurrent sandboxes; stop one or upgrade your plan on Billing",
        );
        assert_eq!(
            create_error_message(&sandbox_limit),
            "Pay as you go allows up to 5 concurrent sandboxes; stop one or upgrade your plan on Billing."
        );
        let sandbox_limit_fallback = wire(StatusCode::FORBIDDEN, "plan_sandbox_limit_reached", "");
        assert!(create_error_message(&sandbox_limit_fallback).contains("concurrent Sandbox limit"));
        assert!(create_error_message(&sandbox_limit_fallback).contains("Billing"));

        let quota = wire(
            StatusCode::FORBIDDEN,
            "quota_exceeded",
            "sandbox environment limit reached (2/2)",
        );
        assert_eq!(
            create_error_message(&quota),
            "Sandbox environment limit reached (2/2). Stop or delete a Sandbox, or check your limits on Billing."
        );
        let quota_fallback = wire(StatusCode::FORBIDDEN, "quota_exceeded", "");
        assert_eq!(create_error_message(&quota_fallback), page_error("quota"));

        let resource_limit = wire(
            StatusCode::FORBIDDEN,
            "resource_limit_exceeded",
            "CPU limit would be exceeded (4000+4000 > 6000 millicores)",
        );
        assert_eq!(
            create_error_message(&resource_limit),
            "CPU limit would be exceeded (4000+4000 > 6000 millicores). Lower the requested CPU or memory, stop another Sandbox, or check your limits on Billing."
        );
        let resource_limit_fallback = wire(StatusCode::FORBIDDEN, "resource_limit_exceeded", "");
        assert!(create_error_message(&resource_limit_fallback).contains("CPU or memory limit"));
        assert!(create_error_message(&resource_limit_fallback).contains("Billing"));

        for (status, code, expected_fragment) in [
            (
                StatusCode::FORBIDDEN,
                "organization_suspended",
                "organization is suspended",
            ),
            (
                StatusCode::FORBIDDEN,
                "confidential_not_enabled",
                "Confidential Sandboxes are not enabled",
            ),
            (
                StatusCode::FORBIDDEN,
                "systemd_workspace_not_enabled",
                "Systemd workspaces are not enabled",
            ),
            (
                StatusCode::PAYMENT_REQUIRED,
                "plan_required",
                "does not have an active plan",
            ),
            (
                StatusCode::PRECONDITION_FAILED,
                "gvisor_not_enabled",
                "gVisor Sandboxes are not enabled",
            ),
            (
                StatusCode::PRECONDITION_FAILED,
                "gvisor_requires_hosted_egress",
                "gVisor Sandboxes require hosted egress",
            ),
        ] {
            let error = wire(status, code, "untrusted upstream detail");
            let message = create_error_message(&error);
            assert!(
                message.contains(expected_fragment),
                "{code}: got {message:?}, expected {expected_fragment:?}"
            );
            assert!(
                !message.contains("untrusted upstream detail"),
                "{code}: leaked untrusted detail in {message:?}"
            );
            assert_ne!(
                message, "You do not have permission to create this Sandbox.",
                "{code}: fell back to generic permission error"
            );
        }

        let unmapped_permission = ConnectError::permission_denied("raw denial");
        assert_eq!(
            create_error_message(&unmapped_permission),
            "You do not have permission to create this Sandbox."
        );
        let unmapped_rate_limit = ConnectError::resource_exhausted("slow down");
        assert_eq!(
            create_error_message(&unmapped_rate_limit),
            page_error("rate-limited")
        );
    }

    #[test]
    fn every_refusal_reason_has_distinct_create_and_mutation_copy() {
        for &reason in codewire_server_core::connect_error::RefusalReason::ALL {
            let error = codewire_server_core::connect::app_error_to_wire(
                &codewire_server_core::AppError::Coded {
                    status: StatusCode::FORBIDDEN,
                    code: reason.as_coded_str(),
                    detail: String::new().into(),
                },
                None,
            );
            let create_msg = create_error_message(&error);
            assert!(
                !create_msg.is_empty()
                    && create_msg != "You do not have permission to create this Sandbox.",
                "{reason:?} create_error_message: {create_msg:?}"
            );
            let key = mutation_error(&error);
            assert!(
                key != "not-authorized" && key != "invalid" && key != "unavailable",
                "{reason:?} mutation_error fell back to {key:?}"
            );
            assert!(
                !page_error(key).is_empty(),
                "{reason:?} page_error({key:?}) is empty"
            );
        }
    }

    #[test]
    fn create_submission_preserves_valid_creation_draft_id_for_retry() {
        let draft = "00000000-0000-4000-8000-000000000003";
        let submission =
            EnvironmentSubmission::parse(format!("creation_draft={draft}&name=taken").as_bytes())
                .expect("submission");
        let form = submission.form_view("token".to_owned());
        assert_eq!(form.draft_id, draft);

        let invalid = EnvironmentSubmission::parse(b"creation_draft=not-a-uuid&name=taken")
            .expect("submission");
        let fallback = invalid.form_view("token".to_owned());
        assert_ne!(fallback.draft_id, "not-a-uuid");
        assert!(crate::environment_drafts::canonical_id(&fallback.draft_id));
    }

    #[test]
    fn invalid_or_retired_source_fields_are_rejected_without_retaining_values() {
        for bytes in [
            &b"image=example.test%2Fworkspace&secret_project=development"[..],
            &b"image=example.test%2Fworkspace&secret_project=&secret_project=development"[..],
            &b"image=example.test%2Fworkspace&include_org_secrets=true"[..],
            &b"image=example.test%2Fworkspace&include_user_secrets=true"[..],
            &b"image=example.test%2Fworkspace&credential_profile=profile-id%407"[..],
            &b"image=example.test%2Fworkspace&credential_profile=&credential_profile=profile-id%407"[..],
            &b"image=example.test%2Fworkspace&agent_secret_OPENAI_API_KEY=write-only-marker"[..],
            &b"image=example.test%2Fworkspace&agent_secret_forged-name=write-only-marker"[..],
            &b"image=example.test%2Fworkspace&agent_secret_OPENAI_API_KEY=&agent_secret_OPENAI_API_KEY=write-only-marker&agent_secret_OPENAI_API_KEY="[..],
        ] {
            let submission = EnvironmentSubmission::parse(bytes).expect("submission");
            let mut form = submission.form_view("token".to_owned());

            assert!(
                submission
                    .validate_and_draft("org-test", &mut form)
                    .is_none()
            );
            assert_eq!(form.form_error, PROTECTED_SECRET_ACCESS_UNAVAILABLE);
            assert!(!form.form_error.contains("write-only-marker"));
        }
    }

    #[test]
    fn no_selection_emits_one_canonical_source_free_project_spec() {
        let submission =
            EnvironmentSubmission::parse(b"image=example.test%2Fworkspace").expect("submission");
        let mut form = submission.form_view("token".to_owned());

        let draft = submission
            .validate_and_draft("org-test", &mut form)
            .expect("safe draft");

        let project_spec = validated_dashboard_project_spec(&draft, &[]).expect("project spec");
        assert_eq!(project_spec.image, "example.test/workspace");
        assert!(project_spec.secrets.is_empty());
    }

    #[test]
    fn selected_create_preserves_explicit_source_intent_on_rerender() {
        let id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let submission = EnvironmentSubmission::parse(format!(
            "image=example.test%2Fworkspace&secret_project={id}&credential_profile={id}%407&include_user_secrets=platform"
        ).as_bytes()).unwrap();
        let mut form = submission.form_view("token".into());
        let options = || EnvironmentCreateOptions {
            regions: Vec::new(),
            network_policies: None,
            mesh_networks: Vec::new(),
            tailscale_connections: None,
            presets: vec![],
            hosts: vec![],
            snapshots: vec![],
            preview_base_domain: String::new(),
            confidential_available: false,
            credit_refusal: None,
            cloud_activation_pending: false,
            plan_limits: None,
            reserved_cpu_allowed: true,
            gvisor_discount_percent: None,
            billing_overview: None,
            sources: crate::view::EnvironmentSourceFieldsView {
                application_selection_enabled: true,
                credential_selection_enabled: true,
                projects: vec![crate::view::EnvironmentSecretProjectOption {
                    id: id.into(),
                    name: "development".into(),
                    environment_count: 0,
                    selected: false,
                    synthetic: false,
                }],
                profiles: vec![crate::view::EnvironmentCredentialProfileOption {
                    id: id.into(),
                    name: "work".into(),
                    revision: 7,
                    identity_count: 2,
                    is_default: false,
                    bound_revision: false,
                    synthetic: false,
                    selected: false,
                }],
                ..Default::default()
            },
        };
        hydrate_options(&mut form, options());
        let draft = submission
            .validate_and_draft("org-test", &mut form)
            .unwrap();
        let spec = validated_dashboard_project_spec(&draft, &[]).unwrap();
        assert_eq!(spec.secrets.project, format!("platform:id:{id}"));
        assert_eq!(draft.expected_profile_revision, Some(7));
        assert!(draft.confirm_personal_secrets && draft.confirm_personal_credentials);
        form.name_error = "Choose another name.".into();
        hydrate_options(&mut form, options());
        assert!(form.sources.projects[0].selected && form.sources.profiles[0].selected);
        assert!(
            form.sources.personal_secrets_confirmed && form.sources.personal_credentials_confirmed
        );
        let mut no_credentials_consent = draft;
        no_credentials_consent.confirm_personal_credentials = false;
        assert!(validated_dashboard_project_spec(&no_credentials_consent, &[]).is_err());
    }

    #[test]
    fn create_rejects_stale_sources_before_dispatch_and_accepts_explicit_recovery() {
        let id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let options = || EnvironmentCreateOptions {
            regions: Vec::new(),
            network_policies: None,
            mesh_networks: Vec::new(),
            tailscale_connections: None,
            presets: vec![],
            hosts: vec![],
            snapshots: vec![],
            preview_base_domain: String::new(),
            confidential_available: false,
            credit_refusal: None,
            cloud_activation_pending: false,
            plan_limits: None,
            reserved_cpu_allowed: true,
            gvisor_discount_percent: None,
            billing_overview: None,
            sources: crate::view::EnvironmentSourceFieldsView {
                application_selection_enabled: true,
                credential_selection_enabled: true,
                projects: vec![crate::view::EnvironmentSecretProjectOption {
                    id: "315dd4c2-6bf2-4c3b-9d8f-68fc97654a76".into(),
                    name: "development".into(),
                    environment_count: 0,
                    selected: false,
                    synthetic: false,
                }],
                profiles: vec![crate::view::EnvironmentCredentialProfileOption {
                    id: id.into(),
                    name: "work".into(),
                    revision: 8,
                    identity_count: 2,
                    is_default: false,
                    bound_revision: false,
                    synthetic: false,
                    selected: false,
                }],
                ..Default::default()
            },
        };
        for selection in [
            format!("secret_project={id}"),
            format!("credential_profile={id}%407"),
            "credential_profile=315dd4c2-6bf2-4c3b-9d8f-68fc97654a76%407".into(),
        ] {
            let submission = EnvironmentSubmission::parse(
                format!("image=example.test%2Fworkspace&{selection}").as_bytes(),
            )
            .unwrap();
            let mut form = submission.form_view("synthetic-csrf".into());
            hydrate_options(&mut form, options());
            assert!(form.sources.complete());
            assert!(form.has_errors());
            assert!(
                submission
                    .validate_and_draft("org-test", &mut form)
                    .is_none()
            );
        }
        let alternate_project_id = "315dd4c2-6bf2-4c3b-9d8f-68fc97654a76";
        for selection in [
            "secret_project=&credential_profile=".into(),
            format!("credential_profile={id}%408"),
            format!("secret_project={alternate_project_id}"),
        ] {
            let submission = EnvironmentSubmission::parse(
                format!("image=example.test%2Fworkspace&{selection}").as_bytes(),
            )
            .unwrap();
            let mut form = submission.form_view("synthetic-csrf".into());
            hydrate_options(&mut form, options());
            assert!(!form.has_errors());
            let draft = submission
                .validate_and_draft("org-test", &mut form)
                .unwrap();
            assert_eq!(
                draft.expected_profile_revision,
                if selection.ends_with("408") {
                    Some(8)
                } else {
                    None
                }
            );
        }
    }

    #[test]
    fn fresh_create_form_preselects_default_profile_while_explicit_none_stays_cleared() {
        let default_id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let other_id = "315dd4c2-6bf2-4c3b-9d8f-68fc97654a76";
        let options = || EnvironmentCreateOptions {
            regions: Vec::new(),
            network_policies: None,
            mesh_networks: Vec::new(),
            tailscale_connections: None,
            presets: vec![],
            hosts: vec![],
            snapshots: vec![],
            preview_base_domain: String::new(),
            confidential_available: false,
            credit_refusal: None,
            cloud_activation_pending: false,
            plan_limits: None,
            reserved_cpu_allowed: true,
            gvisor_discount_percent: None,
            billing_overview: None,
            sources: crate::view::EnvironmentSourceFieldsView {
                application_selection_enabled: true,
                credential_selection_enabled: true,
                profiles: vec![
                    crate::view::EnvironmentCredentialProfileOption {
                        id: default_id.into(),
                        name: "work".into(),
                        revision: 4,
                        identity_count: 2,
                        is_default: true,
                        bound_revision: false,
                        synthetic: false,
                        selected: false,
                    },
                    crate::view::EnvironmentCredentialProfileOption {
                        id: other_id.into(),
                        name: "alpha".into(),
                        revision: 1,
                        identity_count: 1,
                        is_default: false,
                        bound_revision: false,
                        synthetic: false,
                        selected: false,
                    },
                ],
                ..Default::default()
            },
        };

        let mut fresh = default_create_form("token".into(), true);
        hydrate_options(&mut fresh, options());
        assert!(fresh.sources.profiles[0].selected);
        assert!(!fresh.sources.profiles[1].selected);

        // Editing an existing sandbox with no bound profile clears the create default.
        let mut edit_fields = fresh.sources.clone();
        edit_fields.select_bound(&Default::default());
        assert!(!edit_fields.has_selected_profile());

        // Submitting "No provider credentials" keeps no profile selected on rerender.
        let submission = EnvironmentSubmission::parse(
            b"image=example.test%2Fworkspace&credential_profile=&secret_project=",
        )
        .unwrap();
        let mut submitted = submission.form_view("token".into());
        hydrate_options(&mut submitted, options());
        assert!(!submitted.sources.has_selected_profile());
        let draft = submission
            .validate_and_draft("org-test", &mut submitted)
            .unwrap();
        assert!(draft.expected_profile_revision.is_none());
        assert!(!draft.confirm_personal_credentials);
    }

    #[test]
    fn edit_form_preserves_exact_cas_and_can_clear_a_deleted_bound_project() {
        let id = "6bf8d155-e84c-4fc5-b479-b17022fe41dd";
        let selection = crate::environment_source_forms::SourceSubmission::parse(
            format!("secret_project={id}&include_user_secrets=platform").as_bytes(),
        )
        .unwrap()
        .selection;
        let mut fields = crate::view::EnvironmentSourceFieldsView {
            application_selection_enabled: true,
            credential_selection_enabled: true,
            ..Default::default()
        };
        fields.select_bound(&selection);
        let mut page = EnvironmentsPageView {
            environments: vec![],
            environments_loading: false,
            create_form: default_create_form("csrf-token".into(), false),
            source_editor: Some(crate::view::EnvironmentSourcesEditView {
                environment_id: id.into(),
                environment_name: "<unsafe>".into(),
                fields,
                expected: crate::view::EnvironmentSourcesSummaryView {
                    selection,
                    operation_generation: 9,
                    project: format!("platform:id:{id}"),
                    project_name: String::new(),
                    organization: false,
                    personal: true,
                    profile: String::new(),
                    profile_revision: String::new(),
                    profile_name: String::new(),
                },
            }),
            port_panel: None,
            trust_summary: None,
            resize_confirmation: None,
            resize_operation: None,
            search: String::new(),
            state: "all".into(),
            message: String::new(),
            error: String::new(),
            start: None,
        };
        let organization = test_organization();
        let render = |page: &EnvironmentsPageView| {
            OrganizationEnvironmentsContentTemplate {
                organization: &organization,
                page,
            }
            .render()
            .unwrap()
        };
        let html = render(&page);
        assert!(html.contains("name=\"expected_operation_generation\" value=\"9\""));
        assert!(html.contains(&format!("name=\"expected_secret_project\" value=\"{id}\"")));
        assert!(html.contains("name=\"expected_include_user_secrets\" value=\"platform\""));
        assert!(!html.contains("name=\"confirm_personal_secrets\""));
        assert!(!html.contains("name=\"confirm_personal_credentials\""));
        assert!(html.contains("type=\"submit\">Save sources</button>"));
        assert!(!html.contains("<unsafe>"));
        let request = crate::environment_source_forms::update_request(format!(
            "expected_operation_generation=9&expected_secret_project={id}&expected_include_user_secrets=platform&secret_project=&credential_profile="
        ).as_bytes(), "org", id).unwrap();
        assert_eq!(
            request
                .expected
                .as_option()
                .unwrap()
                .secrets
                .as_option()
                .unwrap()
                .project,
            format!("platform:id:{id}")
        );
        assert!(
            request
                .replacement
                .as_option()
                .unwrap()
                .secrets
                .as_option()
                .unwrap()
                .project
                .is_empty()
        );
        assert!(!request.confirm_personal_secrets && !request.confirm_personal_credentials);
        page.source_editor.as_mut().unwrap().fields.project_error = "Catalog unavailable".into();
        assert!(render(&page).contains("type=\"submit\" disabled>Save sources</button>"));
        let fields = &mut page.source_editor.as_mut().unwrap().fields;
        fields.project_error.clear();
        fields.select_bound(&codewire_proto::codewire::v1::EnvironmentSourceSelection {
            profile_revision: Some(7),
            ..Default::default()
        });
        assert!(render(&page).contains("type=\"submit\" disabled>Save sources</button>"));
    }

    #[test]
    fn unsafe_drafts_never_invoke_the_dispatch_closure() {
        fn assert_not_dispatched(
            draft: CreateEnvironmentRequest,
            presets: &[crate::view::EnvironmentPresetOption],
        ) {
            let dispatched = std::cell::Cell::new(false);
            let result = with_dashboard_draft(draft, presets, |_| dispatched.set(true));
            assert_eq!(result, Err(PROTECTED_SECRET_ACCESS_UNAVAILABLE));
            assert!(!dispatched.get());
        }

        let safe_project_spec = ProjectSpec {
            image: "example.test/workspace@sha256:abc".to_owned(),
            ..Default::default()
        };
        let dispatched = std::cell::Cell::new(false);
        let missing = with_dashboard_draft(CreateEnvironmentRequest::default(), &[], |_| {
            dispatched.set(true)
        });
        assert_eq!(missing, Err(PROJECT_SPEC_INVALID));
        assert!(!dispatched.get());
        for secrets in [
            codewire_project::SecretBindings {
                project: "development".to_owned(),
                ..Default::default()
            },
            codewire_project::SecretBindings {
                user: Some(codewire_project::StoragePlacement::Local),
                ..Default::default()
            },
        ] {
            let project_spec = ProjectSpec {
                secrets,
                ..safe_project_spec.clone()
            };
            assert_not_dispatched(
                CreateEnvironmentRequest {
                    project_spec: Some(codewire_project_proto::to_proto(project_spec)).into(),
                    ..Default::default()
                },
                &[],
            );
        }
        let safe = CreateEnvironmentRequest {
            project_spec: Some(codewire_project_proto::to_proto(safe_project_spec)).into(),
            ..Default::default()
        };
        assert_not_dispatched(
            CreateEnvironmentRequest {
                preset_id: Some("missing-preset".to_owned()),
                ..safe.clone()
            },
            &[],
        );
        assert_not_dispatched(
            CreateEnvironmentRequest {
                preset_id: Some("unsafe-preset".to_owned()),
                ..safe.clone()
            },
            &[test_preset("unsafe-preset", true)],
        );

        let dispatched = std::cell::Cell::new(false);
        let result = with_dashboard_draft(
            CreateEnvironmentRequest {
                preset_id: Some("safe-preset".to_owned()),
                ..safe
            },
            &[test_preset("safe-preset", false)],
            |_| {
                dispatched.set(true);
                "sent"
            },
        );
        assert_eq!(result, Ok("sent"));
        assert!(dispatched.get());
    }

    #[test]
    fn preset_defaults_fill_missing_resources_without_overwriting_edits() {
        let mut submission =
            EnvironmentSubmission::parse(b"preset_id=preset-id&cpu=750").expect("submission");
        let options = EnvironmentCreateOptions {
            regions: Vec::new(),
            preview_base_domain: String::new(),
            hosts: vec![],
            confidential_available: false,
            credit_refusal: None,
            cloud_activation_pending: false,
            plan_limits: None,
            reserved_cpu_allowed: true,
            gvisor_discount_percent: None,
            billing_overview: None,
            snapshots: vec![],
            presets: vec![crate::view::EnvironmentPresetOption {
                id: "preset-id".to_owned(),
                name: "Preset".to_owned(),
                description: String::new(),
                image: "example.test/workspace@sha256:0000000000000000000000000000000000000000000000000000000000000000".to_owned(),
                default_cpu_millicores: Some(500),
                default_memory_mib: Some(1_024),
                default_disk_gib: Some(5),
                default_ttl_seconds: Some(3_600),
                default_install_command: "install-dependencies".to_owned(),
                default_startup_script: "start-services".to_owned(),
                default_app_ports: vec![EnvironmentAppPortFormRow {
                    index: 0,
                    port: "3000".to_owned(),
                    label: "web".to_owned(),
                    access: "creator".to_owned(),
                    ..Default::default()
                }],
                has_repositories: false,
                uses_protected_secret_bindings: true,
                official: false,
            }],
            sources: Default::default(),
            network_policies: None,
            mesh_networks: Vec::new(),
            tailscale_connections: None,
        };

        submission.apply_selected_preset_defaults(&options);

        assert_eq!(submission.input.cpu, "750");
        assert_eq!(submission.input.memory, "1024");
        assert_eq!(submission.input.disk, "5");
        assert_eq!(submission.input.ttl, "1h");
        assert_eq!(
            submission.input.image,
            "example.test/workspace@sha256:0000000000000000000000000000000000000000000000000000000000000000"
        );
        assert_eq!(submission.input.install_command, "install-dependencies");
        assert_eq!(submission.input.startup_script, "start-services");
        let sources = submission.sources.as_ref().ok().unwrap();
        assert!(sources.selection.credentials.is_unset());
        assert_eq!(
            sources.selection.secrets.as_option().unwrap(),
            &codewire_proto::codewire::v1::ProjectSecretBindings::default()
        );
        assert_eq!(submission.input.app_ports[0].port, "3000");
        assert!(!submission.input.application_previews_explicit);

        let mut explicit = EnvironmentSubmission::parse(
            b"preset_id=preset-id&cpu=750&application_previews_explicit=true",
        )
        .unwrap();
        explicit.apply_selected_preset_defaults(&options);
        assert!(explicit.input.app_ports.is_empty());
        assert_eq!(explicit.input.memory, "1024");
        let mut explicit_form = explicit.form_view("token".into());
        let explicit_draft = explicit
            .validate_and_draft("org-test", &mut explicit_form)
            .unwrap();
        assert!(explicit_draft.omit_application_previews);
        assert!(
            explicit_draft
                .project_spec
                .as_option()
                .unwrap()
                .application_ports
                .is_empty()
        );

        let mut form = submission.form_view("token".to_owned());
        form.presets = options.presets;
        let draft = submission
            .validate_and_draft("org-test", &mut form)
            .expect("source-free submitted fields");
        assert_eq!(
            validated_dashboard_project_spec(&draft, &form.presets),
            Err(PROTECTED_SECRET_ACCESS_UNAVAILABLE)
        );
    }

    #[test]
    fn workspace_image_and_repositories_are_complementary_inputs() {
        let submission = EnvironmentSubmission::parse(
            b"image=ghcr.io%2Fcodewiresh%2Fworkspace%40sha256%3Aeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee&repo_url_0=https%3A%2F%2Fexample.test%2Frepo&preset_id=preset-id",
        )
        .expect("combined submission");
        assert_eq!(submission.input.repositories.len(), 1);
        assert_eq!(
            submission.input.image,
            "ghcr.io/codewiresh/workspace@sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
        );
        assert_eq!(submission.input.preset_id, "preset-id");
    }

    #[test]
    fn dashboard_draft_admits_environment_vars_and_repository_skills_but_rejects_user_skills() {
        let submission = EnvironmentSubmission::parse(
            b"cpu=2000&memory=4096&disk=40&repo_url_100=https%3A%2F%2Fgithub.com%2Facme%2Fdemo.git&environment_vars=APP_ENV%3Dstaging&repository_skills=.agents%2Fskills%2Frust%20codex%2Cclaude-code",
        )
        .expect("parse submission with env vars and repo skills");
        let mut form = submission.form_view("token".to_owned());
        let draft = submission
            .validate_and_draft("org-test", &mut form)
            .expect("draft with env vars and repo skills");
        let spec = validated_dashboard_project_spec(&draft, &[]).expect("admitted by dashboard");
        assert_eq!(
            spec.environment.get("APP_ENV").map(String::as_str),
            Some("staging")
        );
        assert_eq!(spec.skills.len(), 1);
        assert_eq!(spec.skills[0].reference, ".agents/skills/rust");
        assert_eq!(spec.skills[0].agents, vec!["claude-code", "codex"]);

        let mut with_user_skill = spec;
        with_user_skill
            .skills
            .push(codewire_project::SkillSelection {
                source: codewire_project::SkillSource::User,
                reference: "personal".to_owned(),
                agents: Vec::new(),
            });
        assert_eq!(
            ensure_dashboard_project_support(&with_user_skill),
            Err(PROJECT_FEATURE_UNAVAILABLE)
        );
    }

    #[test]
    fn delete_after_shows_the_preset_default_and_never_infinity() {
        let organization = test_organization();
        let render = |form: &EnvironmentCreateFormView| {
            EnvironmentCreateFormTemplate {
                organization: &organization,
                form,
            }
            .render()
            .expect("environment create form")
        };
        let field = |value: &str, placeholder: &str| {
            format!("name=\"ttl\" value=\"{value}\" placeholder=\"{placeholder}\"")
        };

        let mut form = default_create_form("csrf".into(), true);
        let html = render(&form);
        assert!(html.contains(&field("", "Not scheduled")), "{html}");
        assert!(!html.to_lowercase().contains("infinity"));
        assert!(html.contains("without one, the Sandbox is not scheduled for automatic deletion"));

        // A preset without a default lifetime leaves the Sandbox unscheduled.
        form.preset_id = "preset-id".into();
        form.presets = vec![test_preset("preset-id", false)];
        form.follow_preset_ttl();
        assert!(render(&form).contains(&field("", "Not scheduled")));

        let mut preset = test_preset("preset-id", false);
        preset.default_ttl_seconds = Some(604_800);
        form.presets = vec![preset];
        for legacy in ["", "0", "infinity", "Infinity", "∞"] {
            form.ttl = legacy.into();
            form.follow_preset_ttl();
            assert!(render(&form).contains(&field("7d", "7d")), "{legacy}");
        }
        // The user's own value is kept; clearing it shows what empty resolves to.
        form.ttl = "8h".into();
        form.follow_preset_ttl();
        assert!(render(&form).contains(&field("8h", "7d")));
        form.ttl = String::new();
        assert!(render(&form).contains(&field("", "7d")));

        // Legacy input without a preset default comes back empty, not "infinity".
        let submission = EnvironmentSubmission::parse(b"ttl=infinity").unwrap();
        assert_eq!(submission.form_view("csrf".into()).ttl, "");
        let submission = EnvironmentSubmission::parse(b"ttl=%E2%88%9E").unwrap();
        assert_eq!(submission.form_view("csrf".into()).ttl, "");
        let submission = EnvironmentSubmission::parse(b"ttl=8h").unwrap();
        assert_eq!(submission.form_view("csrf".into()).ttl, "8h");
    }

    #[test]
    fn environment_form_escapes_metadata_and_omits_retired_repository_surfaces() {
        let mut form = default_create_form("csrf-token".to_owned(), true);
        form.repositories = vec![EnvironmentRepositoryFormRow {
            index: 0,
            url: "https://example.test/<b>unsafe repository</b>".to_owned(),
            branch: "<b>unsafe branch</b>".to_owned(),
            mount_path: "/workspace/repository".to_owned(),
        }];
        form.presets = vec![crate::view::EnvironmentPresetOption {
            id: "preset-id".to_owned(),
            name: "<b>unsafe preset</b>".to_owned(),
            description: "<b>unsafe preset description</b>".to_owned(),
            image: "example.test/<b>unsafe image</b>".to_owned(),
            default_cpu_millicores: Some(1_000),
            default_memory_mib: Some(2_048),
            default_disk_gib: Some(10),
            default_ttl_seconds: Some(3_600),
            default_install_command: String::new(),
            default_startup_script: String::new(),
            default_app_ports: Vec::new(),
            has_repositories: false,
            uses_protected_secret_bindings: false,
            official: false,
        }];
        let organization = OrganizationContext {
            id: "organization-id".to_owned(),
            name: "Organization".to_owned(),
            slug: "organization".to_owned(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            environments_url: "/organization/".to_owned(),
            presets_url: "/organization/presets/".to_owned(),
            secrets_url: "/organization/secrets/".to_owned(),
            api_keys_url: "/organization/api-keys/".to_owned(),
            members_url: "/organization/members/".to_owned(),
            billing_url: "/organization/billing/".to_owned(),
            i18n: Default::default(),
        };

        let html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .expect("environment form");

        assert!(html.contains("unsafe repository"));
        assert!(html.contains("unsafe preset"));
        assert!(!html.contains("<b>unsafe"));
        assert!(html.contains("data-manual-repositories"));
        assert!(html.contains("value=\"repository\" placeholder=\"repo\""));
        assert!(!html.contains("value=\"/workspace/repository\""));
        for retired in [
            "GitHub connected",
            "/api/v1/github/",
            "data-repository-virtual-list",
            "data-show-github-repositories",
            "Analyze and generate from repo",
            "/_actions/sandboxes/prepare",
            "/_events/sandboxes/prepare",
            "data-environment-prepare",
            "cw-detection-summary",
        ] {
            assert!(
                !html.contains(retired),
                "retired surface remains: {retired}"
            );
        }
        assert!(
            html.contains("Application-secret selection is not available in this dashboard yet.")
        );
        assert!(
            html.contains("Credential-profile selection is not available in this dashboard yet.")
        );
        assert!(html.contains("<fieldset class=\"cw-source-fields\" aria-describedby=\"environment-create-secrets-help\" disabled>"));
        assert!(html.contains("<fieldset class=\"cw-source-fields\" aria-describedby=\"environment-create-credentials-help\" disabled>"));
        for forbidden in ["name=\"agent_secret_", "name=\"exposed", "name=\"exposure"] {
            assert!(!html.contains(forbidden), "unexpected field {forbidden}");
        }
    }

    #[test]
    fn resize_confirmation_requires_explicit_restart_and_session_consent() {
        let organization = OrganizationContext {
            id: "organization-id".to_owned(),
            name: "Organization".to_owned(),
            slug: "organization".to_owned(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            environments_url: "/organization/".to_owned(),
            presets_url: String::new(),
            secrets_url: String::new(),
            api_keys_url: String::new(),
            members_url: String::new(),
            billing_url: String::new(),
            i18n: Default::default(),
        };
        let page = EnvironmentsPageView {
            environments: Vec::new(),
            environments_loading: false,
            create_form: default_create_form("csrf-token".to_owned(), false),
            source_editor: None,
            port_panel: None,
            trust_summary: None,
            resize_confirmation: Some(crate::view::EnvironmentResizeConfirmationView {
                environment_id: "environment-id".to_owned(),
                environment_name: "<unsafe>".to_owned(),
                request_id: "stable-request".to_owned(),
                previous_resources: "1 vCPU / 2 GiB / 10 GiB disk".to_owned(),
                desired_resources: "2 vCPU / 4 GiB / 20 GiB disk".to_owned(),
                cpu_millicores: 2_000,
                memory_mb: 4_096,
                disk_gb: 20,
                execution_mode: "restart required",
                requires_restart: true,
                active_session_count: 2,
                active_sessions_will_be_terminated: true,
                reason: "live resize is unavailable".to_owned(),
                warnings: vec!["<unsafe warning>".to_owned()],
            }),
            resize_operation: None,
            search: String::new(),
            state: "all".to_owned(),
            message: String::new(),
            error: String::new(),
            start: None,
        };

        let html = OrganizationEnvironmentsContentTemplate {
            organization: &organization,
            page: &page,
        }
        .render()
        .expect("resize confirmation template");

        assert!(html.contains("name=\"allow_restart\""));
        assert!(html.contains("name=\"force\""));
        assert!(html.contains("name=\"request_id\" value=\"stable-request\""));
        assert!(html.contains("does not delete or recreate storage"));
        assert!(!html.contains("<unsafe>"));
        assert!(!html.contains("<unsafe warning>"));
    }

    #[test]
    fn resize_inputs_are_bounded_before_any_connect_call() {
        assert_eq!(
            resize_submission_resources("environment-id", "2000", "4096", "20"),
            Some((2_000, 4_096, 20))
        );
        assert_eq!(
            resize_submission_resources("environment-id", "99", "4096", "20"),
            None
        );
        assert_eq!(
            resize_submission_resources("environment-id", "2000", "4096", "19"),
            Some((2_000, 4_096, 19))
        );
        assert!(checkbox_checked("true"));
        assert!(!checkbox_checked("yes"));
    }

    #[test]
    fn active_resize_operation_refreshes_only_until_terminal() {
        let organization = OrganizationContext {
            id: "organization-id".to_owned(),
            name: "Organization".to_owned(),
            slug: "organization".to_owned(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            environments_url: String::new(),
            presets_url: String::new(),
            secrets_url: String::new(),
            api_keys_url: String::new(),
            members_url: String::new(),
            billing_url: String::new(),
            i18n: Default::default(),
        };
        let active = crate::view::EnvironmentResizeOperationView {
            environment_id: "environment-id".to_owned(),
            operation_id: "operation-id".to_owned(),
            state: "applying",
            desired_resources: "2 vCPU / 4 GiB / 20 GiB disk".to_owned(),
            applied_resources: "1 vCPU / 2 GiB / 10 GiB disk".to_owned(),
            failure: String::new(),
            active: true,
            pod_replaced: false,
        };
        let active_html = EnvironmentResizeOperationTemplate {
            organization: &organization,
            operation: &active,
        }
        .render()
        .expect("active resize operation template");
        assert!(
            active_html.contains("_fragments/sandbox-resize?resize_environment=environment-id")
        );
        assert!(
            active_html
                .contains(r#"hx-trigger="load delay:1s, codewire:resize-operation-refresh""#)
        );
        assert!(active_html.contains(r#"data-environment-id="environment-id""#));

        let completed = crate::view::EnvironmentResizeOperationView {
            state: "completed",
            active: false,
            ..active
        };
        let completed_html = EnvironmentResizeOperationTemplate {
            organization: &organization,
            operation: &completed,
        }
        .render()
        .expect("completed resize operation template");
        assert!(!completed_html.contains("hx-trigger"));
        assert!(completed_html.contains("Close"));
    }

    #[test]
    fn manual_repository_entry_coexists_with_unavailable_github_profile_selection() {
        let form = default_create_form("csrf-token".to_owned(), true);
        let organization = OrganizationContext {
            id: "organization-id".to_owned(),
            name: "Organization".to_owned(),
            slug: "organization".to_owned(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            environments_url: "/organization/".to_owned(),
            presets_url: "/organization/presets/".to_owned(),
            secrets_url: "/organization/secrets/".to_owned(),
            api_keys_url: "/organization/api-keys/".to_owned(),
            members_url: "/organization/members/".to_owned(),
            billing_url: "/organization/billing/".to_owned(),
            i18n: Default::default(),
        };

        let html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .expect("environment form");

        assert!(html.contains("Repository URL"));
        assert!(html.contains("Branch"));
        assert!(html.contains("Mount path"));
        assert!(html.contains("data-manual-repositories"));
        assert!(html.contains("Add repository by URL"));
        let index = form.repositories[0].index;
        for (name_prefix, id_prefix) in [
            ("repo_url", "repo-url"),
            ("repo_branch", "repo-branch"),
            ("repo_mount", "repo-mount"),
        ] {
            let name = format!("{name_prefix}_{index}");
            let id = format!("{id_prefix}-{index}");
            assert!(html.contains(&format!("for=\"{id}\"")));
            let input = html
                .split("<input ")
                .skip(1)
                .filter_map(|element| element.split('>').next())
                .find(|tag| tag.contains(&format!("name=\"{name}\"")))
                .expect("manual input outside the picker");
            assert!(input.contains(&format!("id=\"{id}\"")));
            assert!(!input.split_ascii_whitespace().any(|attribute| {
                attribute == "disabled" || attribute.starts_with("disabled=")
            }));
        }
        assert!(html.contains(&format!(
            "<a href=\"/settings/credentials/?{}&#38;dialog=connect-github#connect-github\" data-github-setup-link data-create-draft-setup>Connect GitHub</a>",
            form.creation_draft_parameter()
        )));
        assert!(html.contains("data-github-browser data-github-state=\"not-configured\""));
        assert!(
            html.contains("data-repositories-url=\"/organization/_fragments/github-repositories\"")
        );
        assert!(html.contains("<h4 id=\"github-browser-title\""));
        assert!(!html.contains("data-github-repository-picker"));
        // The browser stops offering repositories at the count the form
        // parser accepts, and says why.
        assert!(html.contains(&format!(
            "data-repository-rows data-repository-limit=\"{MAX_REPOSITORIES}\""
        )));
        assert!(html.contains(&format!(
            "<p class=\"cw-field-help\" hidden data-github-repository-limit>This Sandbox has the most repositories it can take ({MAX_REPOSITORIES}). Remove one to add another.</p>"
        )));
        // Loaded choices render the list idle: no spinner, skeleton or busy list.
        assert!(html.contains("data-github-results></section><ul class=\"cw-github-repository-list\" aria-hidden=\"true\" data-github-placeholder hidden>"));
        assert_eq!(html.matches("<li class=\"cw-row-skeleton\">").count(), 4);
        assert!(html.contains("<span class=\"cw-spinner\" aria-hidden=\"true\" data-github-spinner hidden></span><p class=\"cw-field-help\" role=\"status\" data-github-status>"));
        assert!(!form.sources.credential_selection_enabled);
        // Browsing uses the account's one GitHub connection; profiles never
        // select or gate it.
        assert!(!html.contains("data-github-profile"));
        assert!(!html.contains("data-show-github-repositories"));
        assert!(!html.contains("GitHub connected"));

        // While choices load, the account is unknown and the list is busy.
        let mut loading = form;
        loading.options_loading = true;
        let html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &loading,
        }
        .render()
        .expect("loading environment form");
        assert!(html.contains("data-github-results aria-busy=\"true\"></section><ul class=\"cw-github-repository-list\" aria-hidden=\"true\" data-github-placeholder>"));
        assert!(html.contains("<span class=\"cw-spinner\" aria-hidden=\"true\" data-github-spinner></span><p class=\"cw-field-help\" role=\"status\" data-github-status>Loading GitHub account…</p>"));
    }

    #[test]
    fn create_form_places_optional_options_outside_manual_fieldset_as_primary() {
        let mut form = default_create_form("csrf-token".to_owned(), true);
        form.gvisor_available = true;
        let organization = OrganizationContext {
            id: "organization-id".to_owned(),
            name: "Organization".to_owned(),
            slug: "organization".to_owned(),
            can_admin: true,
            agent_chat: false,
            automations: false,
            gvisor_environments: true,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
            environments_url: "/organization/".to_owned(),
            presets_url: "/organization/presets/".to_owned(),
            secrets_url: "/organization/secrets/".to_owned(),
            api_keys_url: "/organization/api-keys/".to_owned(),
            members_url: "/organization/members/".to_owned(),
            billing_url: "/organization/billing/".to_owned(),
            i18n: Default::default(),
        };

        let html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .expect("environment form");

        // Main screen order (docs/journeys/sandbox-settings.md): Name, Preset,
        // Repositories, Resources drill-in, Credentials & secrets drill-in,
        // Privacy, Network policy, Ports, Workspace image, Runtime commands,
        // then Isolation at the bottom outside both manual fieldsets.
        let at = |marker: &str| {
            html.find(marker)
                .unwrap_or_else(|| panic!("missing {marker}"))
        };
        let manual = "<fieldset class=\"cw-sandbox-manual\" data-sandbox-manual";
        let first_manual = at(manual);
        let first_close = first_manual + html[first_manual..].find("</fieldset>").unwrap();
        let optional = at("<div class=\"cw-create-stack\" data-create-optional-options>");
        let second_manual = optional + html[optional..].find(manual).expect("second fieldset");
        let second_close = second_manual + html[second_manual..].find("</fieldset>").unwrap();
        let isolation = at("<div class=\"cw-create-stack\" data-create-isolation>");
        let order = [
            at("id=\"environment-name\""),
            at("id=\"environment-preset\""),
            first_manual,
            at("id=\"create-repositories-title\""),
            at("data-sandbox-open=\"resources\""),
            at("data-sandbox-detail=\"resources\""),
            at("id=\"create-resources-title\""),
            first_close,
            optional,
            at("data-sandbox-open=\"sources\""),
            at("data-sandbox-detail=\"sources\""),
            at("id=\"environment-create-credentials-title\""),
            second_manual,
            at("data-sandbox-open=\"network\""),
            at("data-sandbox-open=\"ports\""),
            at("data-sandbox-open=\"image\""),
            at("data-sandbox-open=\"runtime\""),
            at("data-sandbox-open=\"wallpaper\""),
            at("data-sandbox-detail=\"image\""),
            at("data-sandbox-detail=\"ports\""),
            at("data-sandbox-detail=\"wallpaper\""),
            second_close,
            isolation,
            at("data-sandbox-open=\"isolation\""),
            at("data-sandbox-detail=\"isolation\""),
            at("id=\"isolation-tier-title\""),
            at("id=\"environment-isolation-tier\""),
        ];
        assert!(
            order.windows(2).all(|pair| pair[0] < pair[1]),
            "create form order {order:?}"
        );
        // Presets keep source and isolation controls active, so they sit
        // outside both manual fieldsets; preview choices stay with Ports.
        let previews = at("name=\"application_previews_explicit\"");
        assert!(second_manual < previews && previews < second_close);
        assert_eq!(html.matches(manual).count(), 2);
        for (name, summary) in [
            ("Runtime image", "Codewire default"),
            ("Runtime commands", "Not set"),
            ("Network policy", "Hosted default"),
            ("Ports", "No preview ports"),
            ("Isolation", "Standard"),
        ] {
            assert!(
                html.contains(&format!(
                    "<span class=\"cw-sandbox-section-name\">{name}</span> <span class=\"cw-sandbox-section-value\" data-sandbox-summary>{summary}</span>"
                )),
                "missing whitespace between {name} and {summary}"
            );
        }
        assert!(html.contains("<h3 id=\"ports-title\" data-sandbox-detail-heading>Ports</h3>"));
        assert!(html.contains("<div class=\"cw-create-panel-heading\" data-sandbox-detail-heading><h3 id=\"isolation-tier-title\">Isolation</h3></div>"));
    }

    #[test]
    fn create_ports_row_counts_the_configured_preview_ports() {
        let organization = test_organization();
        for (ports, summary) in [(1, "1 preview port"), (2, "2 preview ports")] {
            let mut form = default_create_form("csrf-token".to_owned(), true);
            form.app_ports = (0..ports)
                .map(|index| crate::view::EnvironmentAppPortFormRow {
                    index,
                    port: format!("{}", 3000 + index),
                    label: format!("web{index}"),
                    ..Default::default()
                })
                .collect();
            let html = EnvironmentCreateFormTemplate {
                organization: &organization,
                form: &form,
            }
            .render()
            .unwrap();
            assert!(
                html.contains(&format!("data-sandbox-summary>{summary}</span>")),
                "{summary}"
            );
        }
    }

    #[test]
    fn create_name_is_not_offered_to_password_managers_and_draft_saves_silently() {
        let organization = test_organization();
        let html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &default_create_form("csrf-token".to_owned(), true),
        }
        .render()
        .unwrap();
        let name = html
            .split("<input class=\"cw-input\" id=\"environment-name\"")
            .nth(1)
            .and_then(|tail| tail.split('>').next())
            .expect("name input");
        for attribute in [
            "autocomplete=\"off\"",
            " data-1p-ignore",
            "data-lpignore=\"true\"",
            " data-bwignore",
            "data-form-type=\"other\"",
        ] {
            assert!(name.contains(attribute), "Name lacks {attribute}");
        }
        assert!(!html.contains("Draft saved"));
        let environments_script =
            include_str!("../../../../packages/codewire-design/environments.js");
        assert!(!environments_script.contains("Draft saved"));
    }

    #[test]
    fn create_sandbox_allows_custom_workspace_image_validates_refs_and_surfaces_registry_hint() {
        let organization = test_organization();
        let mut form = default_create_form("csrf-token".to_owned(), true);
        form.presets = vec![crate::view::EnvironmentPresetOption {
            id: "preset-custom".to_owned(),
            name: "Custom Team Image".to_owned(),
            description: "Custom image".to_owned(),
            image: "ghcr.io/example/custom:1".to_owned(),
            default_cpu_millicores: Some(2_000),
            default_memory_mib: Some(8_192),
            default_disk_gib: Some(120),
            default_ttl_seconds: None,
            default_install_command: String::new(),
            default_startup_script: String::new(),
            default_app_ports: Vec::new(),
            has_repositories: false,
            uses_protected_secret_bindings: false,
            official: false,
        }];
        let default_image = codewire_workspace_image::PUBLIC_IMAGE;
        let html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .expect("environment form");

        let visible_image_input = html
            .split("<input id=\"environment-image\"")
            .nth(1)
            .and_then(|tail| tail.split('>').next())
            .expect("visible workspace image input");
        assert!(!visible_image_input.contains(" disabled"));
        assert!(visible_image_input.contains("name=\"image\""));
        assert!(visible_image_input.contains(&format!("value=\"{default_image}\"")));
        assert!(html.contains("data-reset-workspace-image"));
        assert!(html.contains(
            "<option value=\"ghcr.io/example/custom:1\" label=\"Custom Team Image\"></option>"
        ));
        assert!(!html.contains("Custom workspace images are coming soon"));
        assert!(html.contains("data-custom-image-registry-hint hidden"));

        // Entering a custom image reveals the registry credential hint and updates summary.
        form.image = "ghcr.io/org/private-app:v2".to_owned();
        let custom_html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .expect("custom image form");
        assert!(custom_html.contains("ghcr.io/org/private-app:v2"));
        assert!(custom_html.contains("data-custom-image-registry-hint>"));
        assert!(custom_html.contains("data-sandbox-jump=\"sources\""));

        // Valid public and private-registry OCI refs pass validation.
        for valid in ["python:3.12-slim", "ghcr.io/org/image:tag"] {
            let body =
                format!("image={valid}&cpu=2000&memory=8192&disk=120&isolation_tier=standard");
            let submission = EnvironmentSubmission::parse(body.as_bytes()).expect("submission");
            let mut f = submission.form_view("csrf".into());
            let draft = submission
                .validate_and_draft("org-test", &mut f)
                .expect("valid custom image");
            assert!(f.image_error.is_empty(), "{valid}");
            assert_eq!(draft.project_spec.as_option().unwrap().image, valid);
        }

        // Malformed and private/internal SSRF registry refs are rejected inline.
        for invalid in [
            "https://ghcr.io/org/image:tag",
            "ubuntu:24.04; id",
            "localhost:5000/org/app:latest",
            "127.0.0.1:5000/org/app:latest",
            "169.254.169.254/latest/meta-data:1",
            "registry.internal/org/app:latest",
        ] {
            let body =
                format!("image={invalid}&cpu=2000&memory=8192&disk=120&isolation_tier=standard");
            let submission = EnvironmentSubmission::parse(body.as_bytes()).expect("submission");
            let mut f = submission.form_view("csrf".into());
            assert!(
                submission.validate_and_draft("org-test", &mut f).is_none(),
                "expected refusal for {invalid}"
            );
            assert!(
                !f.image_error.is_empty(),
                "expected inline image_error for {invalid}"
            );
        }

        // Sandbox details view renders custom image clearly and default cleanly.
        let mut custom_env = resize_test_row("env-custom-img", 2000, 8192);
        custom_env.image = "python:3.12-slim".into();
        assert!(custom_env.is_custom_image());
        assert_eq!(custom_env.image_display(), "python:3.12-slim");

        let mut default_env = resize_test_row("env-default-img", 2000, 8192);
        default_env.image = default_image.into();
        assert!(!default_env.is_custom_image());
        assert_eq!(default_env.image_display(), "Codewire workspace");
    }

    #[test]
    fn shared_inventory_stop_dialog_closes_originating_row_menu_on_submit() {
        let organization = test_organization();
        let env_id = "00000000-0000-4000-8000-000000000074";
        let page = EnvironmentsPageView {
            environments: vec![crate::view::EnvironmentRow {
                id: env_id.into(),
                created_by: "user-1".into(),
                visibility: "private",
                desktop_wallpaper: "anime",
                lifecycle_only: false,
                name: "stop-menu-test".into(),
                state: "running",
                state_tone: "success",
                state_symbol: "●",
                stop_reason: "",
                idle_stop_seconds: 0,
                idle_stop_at: None,
                suspended: false,
                suspended_at: String::new(),
                hibernated: false,
                hibernate_reason: "",
                hibernated_at: String::new(),
                idle_hibernate_seconds: 0,
                hibernate_fallback_reason: String::new(),
                preset_name: String::new(),
                image: String::new(),
                region: String::new(),
                isolation_tier: "standard",
                dedicated_cpu: false,
                last_event: String::new(),
                created: String::new(),
                deletion_state: "unscheduled",
                shutdown_at: None,
                shutdown_at_label: "Not currently scheduled".into(),
                ttl_label: "—".into(),
                cost: String::new(),
                running_seconds: 0,
                running_time: String::new(),
                resources: String::new(),
                cpu_millicores: 1000,
                memory_mb: 2048,
                disk_gb: 10,
                hourly_rate: String::new(),
                can_start: false,
                can_stop: true,
                can_destroy: true,
                setup_running: false,
                setup_failure: String::new(),
                status_message: String::new(),
                status_tone: "info",
                status_code: String::new(),
                desired_state: "started",
                confidential_actions_allowed: true,
                vscode_url: "https://vscode.invalid".into(),
                ports: Vec::new(),
                sources: None,
                network_policy: String::new(),
                egress_enforcement: "",
                egress_failure: String::new(),
                mesh_network: None,
                tailscale: None,
                credential_attention: Vec::new(),
            }],
            environments_loading: false,
            create_form: default_create_form("csrf-stop".into(), false),
            source_editor: None,
            port_panel: None,
            trust_summary: None,
            resize_confirmation: None,
            resize_operation: None,
            search: String::new(),
            state: "all".into(),
            message: String::new(),
            error: String::new(),
            start: None,
        };
        let html = OrganizationEnvironmentsContentTemplate {
            organization: &organization,
            page: &page,
        }
        .render()
        .expect("organization environments content");

        assert!(html.contains(&format!(
            "<tr data-environment-id=\"{env_id}\" data-environment-name=\"stop-menu-test\""
        )));
        assert!(html.contains("<details class=\"cw-menu cw-row-menu\">"));
        assert!(html.contains(&format!(
            "data-inventory-stop data-environment-id=\"{env_id}\""
        )));
        let stop_dialog = html
            .split("<dialog class=\"cw-dialog\" data-dialog data-inventory-stop-dialog")
            .nth(1)
            .and_then(|tail| tail.split("</dialog>").next())
            .expect("shared inventory stop dialog");
        assert!(stop_dialog.contains(&format!(
            "action=\"/{}/_actions/sandboxes/stop\"",
            organization.slug
        )));
        assert!(stop_dialog.contains("<input type=\"hidden\" name=\"environment_id\">"));

        let environments_script =
            include_str!("../../../../packages/codewire-design/environments.js");
        assert!(environments_script.contains(
            "form.closest(\"#organization-content, .cw-org-content, dialog[data-inventory-stop-dialog]\")"
        ));
        assert!(
            environments_script
                .contains("liveRow(list, envId)?.querySelectorAll(\"details[open]\")")
        );
    }

    #[test]
    fn save_preset_draft_ignores_stale_source_selection_errors() {
        let submission = EnvironmentSubmission::parse(
            b"image=ghcr.io%2Fcodewiresh%2Fworkspace%40sha256%3Aeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee&save_preset=true&preset_name=Team",
        )
        .expect("submission");
        let mut form = submission.form_view("csrf".into());
        form.sources.profile_selection_error =
            "The selected profile revision is unavailable.".into();

        assert!(submission.validate_and_draft("org-id", &mut form).is_none());
        let preset_draft = submission
            .validate_and_draft_preset("org-id", &mut form)
            .expect("save preset should ignore source selection errors");
        let project = dashboard_project_spec(&preset_draft).expect("project spec");
        assert!(project.credentials.is_none());
        assert_eq!(project.secrets, Default::default());
    }

    #[tokio::test]
    async fn update_sources_detail_redirects_back_to_sandbox_on_relogin() {
        use axum::{Json, Router, http::header, response::IntoResponse as _, routing::any};
        use buffa::Message as _;
        use codewire_proto::codewire::v1::{
            ListEnvironmentsResponse, ListOrganizationsResponse, OrgRole, Organization,
            OrganizationMembership,
        };

        const ORIGIN: &str = "https://dashboard.synthetic.invalid";
        const ORG: &str = "00000000-0000-4000-8000-000000000002";
        const ENV_ID: &str = "00000000-0000-4000-8000-000000000005";
        const CSRF: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        async fn serve_router(router: Router) -> (String, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            (origin, task)
        }

        let (upstream_origin, upstream_task) = serve_router(Router::new().fallback(any(
            |request: axum::extract::Request| async move {
                let path = request.uri().path().to_owned();
                let cookie = request
                    .headers()
                    .get(header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                if path == "/api/auth/get-session" {
                    if cookie.contains("expired-before-action") {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    return Json(serde_json::json!({"user": {"id": "synthetic-account", "email": "synthetic@example.test", "two_factor_enabled": true}})).into_response();
                }
                if path.ends_with("/UpdateEnvironmentSources") {
                    return (
                        StatusCode::UNAUTHORIZED,
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"code":"unauthenticated","message":"session expired"}"#,
                    )
                        .into_response();
                }
                let bytes = if path.ends_with("/ListOrganizations") {
                    ListOrganizationsResponse {
                        organizations: vec![OrganizationMembership {
                            organization: Some(Organization {
                                id: ORG.into(),
                                name: "Synthetic".into(),
                                slug: "synthetic".into(),
                                ..Default::default()
                            })
                            .into(),
                            role: OrgRole::Admin.into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }
                    .encode_to_vec()
                } else if path.ends_with("/ListEnvironments") {
                    ListEnvironmentsResponse::default().encode_to_vec()
                } else {
                    return StatusCode::SERVICE_UNAVAILABLE.into_response();
                };
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/proto")],
                    bytes,
                )
                    .into_response()
            },
        )))
        .await;

        let config = crate::Config {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            runtime_mode: crate::RuntimeMode::CurrentThread,
            public_origin: ORIGIN.into(),
            api_origin: upstream_origin.parse().unwrap(),
            credential_origin: upstream_origin.parse().unwrap(),
            identity_origin_string: upstream_origin.clone(),
            browser_api_origin: ORIGIN.into(),
            billing_origin: upstream_origin.parse().unwrap(),
            docs_root: std::path::PathBuf::new(),
            confidential_storage_enabled: false,
            turnstile_site_key: String::new(),
            github_app_slug: String::new(),
            github_app_client_id: String::new(),
            support_email: None,
            updates_site: None,
            analytics: None,
        };
        let (dashboard_origin, dashboard_task) = serve_router(crate::app(config)).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();
        let expected_login = format!("/login?return_to=%2Fsynthetic%2F{ENV_ID}%2F");

        for session_token in ["expired-before-action", "expired-on-rpc"] {
            let response = client
                .post(format!(
                    "{dashboard_origin}/synthetic/_actions/sandboxes/sources"
                ))
                .header(header::ORIGIN, ORIGIN)
                .header(
                    header::COOKIE,
                    format!("codewire.session_token={session_token}; codewire_ssr_csrf={CSRF}"),
                )
                .form(&[
                    ("_csrf", CSRF),
                    ("environment_id", ENV_ID),
                    ("return_to", "detail"),
                    ("expected_operation_generation", "1"),
                ])
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                response
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok()),
                Some(expected_login.as_str()),
                "session scenario `{session_token}` must continue back to the Sandbox detail page"
            );
        }

        dashboard_task.abort();
        upstream_task.abort();
    }

    #[tokio::test]
    async fn new_page_with_snapshot_query_preserves_drawer_url_and_blocks_draft_restore() {
        use axum::{
            Json, Router, extract::Request, http::header, response::IntoResponse as _, routing::any,
        };
        use buffa::Message as _;
        use codewire_proto::codewire::v1::{
            ListEnvironmentsResponse, ListOrganizationsResponse, ListSnapshotsResponse, OrgRole,
            Organization, OrganizationMembership, Snapshot, SnapshotState,
        };

        const ORIGIN: &str = "https://dashboard.example.test";
        const ORG: &str = "org-snap-test";
        const SNAP_ID: &str = "11111111-2222-4333-8444-555555555555";

        async fn serve_router(router: Router) -> (String, tokio::task::JoinHandle<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
            (origin, task)
        }

        let (upstream_origin, upstream_task) = serve_router(Router::new().fallback(any(
            move |request: Request| async move {
                let path = request.uri().path().to_owned();
                let cookie = request
                    .headers()
                    .get(header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                if path == "/api/auth/get-session" {
                    if !cookie.contains("codewire.session_token=valid-session") {
                        return StatusCode::UNAUTHORIZED.into_response();
                    }
                    return Json(serde_json::json!({
                        "user": {
                            "id": "synthetic-account",
                            "email": "owner@example.com",
                            "two_factor_enabled": true
                        }
                    }))
                    .into_response();
                }
                let bytes = if path.ends_with("/ListOrganizations") {
                    ListOrganizationsResponse {
                        organizations: vec![OrganizationMembership {
                            organization: Some(Organization {
                                id: ORG.into(),
                                name: "Synthetic".into(),
                                slug: "synthetic".into(),
                                ..Default::default()
                            })
                            .into(),
                            role: OrgRole::Member.into(),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }
                    .encode_to_vec()
                } else if path.ends_with("/ListEnvironments") {
                    ListEnvironmentsResponse::default().encode_to_vec()
                } else if path.ends_with("/ListSnapshots") {
                    ListSnapshotsResponse {
                        snapshots: vec![Snapshot {
                            id: SNAP_ID.into(),
                            org_id: ORG.into(),
                            name: "before-refactor".into(),
                            state: SnapshotState::Ready.into(),
                            size_bytes: Some(120 * 1024 * 1024 * 1024),
                            ..Default::default()
                        }],
                        ..Default::default()
                    }
                    .encode_to_vec()
                } else {
                    Vec::new()
                };
                (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, "application/proto")],
                    bytes,
                )
                    .into_response()
            },
        )))
        .await;

        let config = crate::Config {
            listen_addr: "127.0.0.1:0".parse().unwrap(),
            runtime_mode: crate::RuntimeMode::CurrentThread,
            public_origin: ORIGIN.into(),
            api_origin: upstream_origin.parse().unwrap(),
            credential_origin: upstream_origin.parse().unwrap(),
            identity_origin_string: upstream_origin.clone(),
            browser_api_origin: ORIGIN.into(),
            billing_origin: upstream_origin.parse().unwrap(),
            docs_root: std::path::PathBuf::new(),
            confidential_storage_enabled: false,
            turnstile_site_key: String::new(),
            github_app_slug: String::new(),
            github_app_client_id: String::new(),
            support_email: None,
            updates_site: None,
            analytics: None,
        };
        let (dashboard_origin, dashboard_task) = serve_router(crate::app(config)).await;
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(crate::test_support::LOOPBACK_HANG_GUARD)
            .build()
            .unwrap();

        // Unauthenticated visitors preserve ?snapshot={id} across login redirect.
        let unauth = client
            .get(format!(
                "{dashboard_origin}/synthetic/new/?snapshot={SNAP_ID}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            unauth
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok()),
            Some(format!("/login?return_to=%2Fsynthetic%2Fnew%2F%3Fsnapshot%3D{SNAP_ID}").as_str())
        );

        // Authenticated launch with ready snapshot keeps data-create-url aligned with ?snapshot={id}.
        let ready = client
            .get(format!(
                "{dashboard_origin}/synthetic/new/?snapshot={SNAP_ID}"
            ))
            .header(header::COOKIE, "codewire.session_token=valid-session")
            .send()
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
        let ready_html = ready.text().await.unwrap();
        assert!(
            ready_html.contains(&format!(
                r#"data-create-url="/synthetic/new/?snapshot={SNAP_ID}""#
            )),
            "data-create-url must include ?snapshot={{id}} so dashboard.js does not hide the drawer on load"
        );
        assert!(ready_html.contains(r#"data-open="true""#));
        assert!(ready_html.contains(r#"data-create-draft-fresh="false""#));
        assert!(ready_html.contains(r#"value="before-refactor-fork""#));

        // Missing snapshot also keeps the drawer URL aligned so the inline error remains visible.
        let missing = client
            .get(format!(
                "{dashboard_origin}/synthetic/new/?snapshot=missing-snap"
            ))
            .header(header::COOKIE, "codewire.session_token=valid-session")
            .send()
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::OK);
        let missing_html = missing.text().await.unwrap();
        assert!(
            missing_html.contains(r#"data-create-url="/synthetic/new/?snapshot=missing-snap""#)
        );
        assert!(missing_html.contains(r#"data-open="true""#));
        assert!(missing_html.contains("That snapshot is not ready or no longer exists."));

        dashboard_task.abort();
        upstream_task.abort();
    }

    #[test]
    fn feedback_query_values_are_bounded() {
        assert_eq!(
            page_message("environment-created"),
            "Sandbox creation started."
        );
        assert_eq!(page_message("<script>"), "");
    }

    #[test]
    fn create_form_reflects_plan_limits_and_live_gvisor_discount() {
        let organization = test_organization();
        let mut payg_form = default_create_form("csrf-plan".into(), true);
        payg_form.gvisor_available = true;
        hydrate_options(
            &mut payg_form,
            EnvironmentCreateOptions {
                regions: Vec::new(),
                network_policies: None,
                mesh_networks: Vec::new(),
                tailscale_connections: None,
                presets: vec![],
                hosts: vec![],
                snapshots: vec![],
                sources: Default::default(),
                preview_base_domain: String::new(),
                confidential_available: false,
                credit_refusal: None,
                cloud_activation_pending: false,
                plan_limits: Some(crate::billing_connect::PlanResourceLimits {
                    plan_name: "Pay as you go".into(),
                    max_vcpu: 8,
                    max_memory_gib: 16,
                    max_disk_gib: 120,
                }),
                reserved_cpu_allowed: false,
                gvisor_discount_percent: Some(50),
                billing_overview: None,
            },
        );
        let payg_html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &payg_form,
        }
        .render()
        .unwrap();
        assert!(payg_html.contains("data-plan-limits-help"));
        assert!(payg_html.contains(
            "Pay as you go allows up to 8 vCPU · 16 GiB RAM · 120 GiB disk per Sandbox."
        ));
        assert!(payg_html.contains("<option value=\"120\" selected>120 GiB</option>"));
        assert!(
            payg_html
                .contains("<option value=\"160\" disabled>160 GiB (Requires upgrade)</option>")
        );
        assert!(
            payg_html
                .contains("<option value=\"200\" disabled>200 GiB (Requires upgrade)</option>")
        );
        assert!(payg_html.contains("gVisor (50% off compute)"));
        assert!(
            payg_html
                .contains(r#"name="dedicated_cpu" value="1" disabled data-plan-disallowed="true""#)
        );
        assert!(payg_html.contains("data-reserved-cpu-plan-help"));
        assert!(payg_html.contains("Available on Pro, Max, and Ultra plans."));
        assert!(payg_html.contains(&format!(r#"href="{}""#, organization.billing_url)));

        let mut member_org = test_organization();
        member_org.can_admin = false;
        let member_payg_html = EnvironmentCreateFormTemplate {
            organization: &member_org,
            form: &payg_form,
        }
        .render()
        .unwrap();
        assert!(member_payg_html.contains("Available on Pro, Max, and Ultra plans."));
        assert!(!member_payg_html.contains("Upgrade on Billing"));

        // Higher plans expose extended vCPU/RAM tiers up to their cap, and 0% discount shows plain gVisor.
        let mut max_form = default_create_form("csrf-max".into(), true);
        max_form.gvisor_available = true;
        hydrate_options(
            &mut max_form,
            EnvironmentCreateOptions {
                regions: Vec::new(),
                network_policies: None,
                mesh_networks: Vec::new(),
                tailscale_connections: None,
                presets: vec![],
                hosts: vec![],
                snapshots: vec![],
                sources: Default::default(),
                preview_base_domain: String::new(),
                confidential_available: false,
                credit_refusal: None,
                cloud_activation_pending: false,
                plan_limits: Some(crate::billing_connect::PlanResourceLimits {
                    plan_name: "Max".into(),
                    max_vcpu: 16,
                    max_memory_gib: 32,
                    max_disk_gib: 200,
                }),
                reserved_cpu_allowed: true,
                gvisor_discount_percent: Some(0),
                billing_overview: None,
            },
        );
        let max_html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &max_form,
        }
        .render()
        .unwrap();
        assert!(max_html.contains("<option value=\"16000\">16 vCPU</option>"));
        assert!(max_html.contains("<option value=\"32768\">32 GiB</option>"));
        assert!(max_html.contains("<option value=\"200\">200 GiB</option>"));
        assert!(!max_html.contains("(Requires upgrade)"));
        assert!(max_html.contains("<option value=\"gvisor\">gVisor</option>"));
        assert!(!max_html.contains("off compute"));
        assert!(max_html.contains(r#"name="dedicated_cpu" value="1">"#));
        assert!(!max_html.contains("data-plan-disallowed"));
        assert!(!max_html.contains("data-reserved-cpu-plan-help"));
    }

    #[test]
    fn host_placement_submission_sets_proto_placement_and_refuses_invalid_or_snapshot() {
        let host_id = "22222222-2222-4222-8222-222222222222";
        let host_submission = EnvironmentSubmission::parse(
            format!("_csrf=tok&name=app&image=example.test/workspace&cpu=2000&memory=4096&disk=20&isolation_tier=standard&placement=host:{host_id}")
                .as_bytes(),
        )
        .unwrap();
        let mut form = host_submission.form_view("tok".into());
        let request = host_submission
            .validate_and_draft("org-1", &mut form)
            .expect("host placement builds CreateEnvironmentRequest");
        assert_eq!(
            request.placement.as_option().map(|p| p.host.as_str()),
            Some(host_id)
        );
        assert!(!request.request_id.is_empty());

        let cloud_submission = EnvironmentSubmission::parse(
            b"_csrf=tok&name=app&image=example.test/workspace&cpu=2000&memory=4096&disk=20&isolation_tier=standard&placement=",
        )
        .unwrap();
        let mut cloud_form = cloud_submission.form_view("tok".into());
        let cloud_request = cloud_submission
            .validate_and_draft("org-1", &mut cloud_form)
            .expect("cloud placement builds CreateEnvironmentRequest");
        assert!(cloud_request.placement.as_option().is_none());

        let bad_submission = EnvironmentSubmission::parse(
            b"_csrf=tok&name=app&image=example.test/workspace&cpu=2000&memory=4096&disk=20&isolation_tier=standard&placement=invalid",
        )
        .unwrap();
        let mut bad_form = bad_submission.form_view("tok".into());
        assert!(
            bad_submission
                .validate_and_draft("org-1", &mut bad_form)
                .is_none()
        );
        assert!(!bad_form.placement_error.is_empty());

        let snapshot_conflict = EnvironmentSubmission::parse(
            format!("_csrf=tok&name=app&image=example.test/workspace&cpu=2000&memory=4096&disk=20&isolation_tier=standard&placement=host:{host_id}&source_snapshot_id=snap-1")
                .as_bytes(),
        )
        .unwrap();
        let mut conflict_form = snapshot_conflict.form_view("tok".into());
        assert!(
            snapshot_conflict
                .validate_and_draft("org-1", &mut conflict_form)
                .is_none()
        );
        assert!(!conflict_form.placement_error.is_empty());
    }

    #[test]
    fn confidential_trust_report_template_renders_verified_and_unverified_states() {
        let verified = crate::view::EnvironmentTrustSummaryView {
            environment_id: "11111111-1111-4111-8111-111111111111".into(),
            environment_name: "keen-knoll".into(),
            trust_level: "dev_proof".into(),
            production_verified: false,
            attestation_status: "verified".into(),
            tee: "sev-snp".into(),
            report_source: "trustee-ear-verified".into(),
            attested_at: "2026-12-13T12:00:00Z".into(),
            verified_at: "2026-12-13T12:00:01Z".into(),
            report_version: "5".into(),
            vmpl: "0".into(),
            firmware_current: "1.58.1".into(),
            firmware_committed: "1.58.1".into(),
            reported_tcb_summary: "bootloader=7 · tee=0 · snp=24 · microcode=115".into(),
            guest_policy_summary: "Debug disabled · Migration disabled · SMT allowed · ABI 1.52"
                .into(),
            trustee_status: "affirming".into(),
            trustee_policy: "codewire-cpv-v2".into(),
            trustee_reference_values: "rvps_verified".into(),
            trustee_resource_uri: "kbs:///default/codewire-storage-manifests/env-1".into(),
            ear_trustworthiness_summary: "executables=3 · hardware=2 · configuration=2".into(),
            provenance_status: "verified".into(),
            provenance_source: "registry.example.test/codewire/pod-runtime@sha256:aaaa".into(),
            provenance_guest_image: "registry.example.test/codewire/workspace-disk@sha256:bbbb"
                .into(),
            provenance_notes: vec!["cw_runtime_catalog_sha256: cccc".into()],
            warnings: vec!["Dev trust roots active.".into()],
        };
        let html = crate::templates::SandboxTrustReportTemplate { trust: &verified }
            .render()
            .unwrap();
        assert!(html.contains("Attestation verified"));
        assert!(html.contains("data-tone=\"success\""));
        assert!(html.contains("AMD SEV-SNP"));
        assert!(html.contains("VMPL 0 (report v5)"));
        assert!(html.contains("codewire-cpv-v2"));
        assert!(html.contains("cw trust keen-knoll"));

        let unverified = crate::view::EnvironmentTrustSummaryView {
            environment_id: "11111111-1111-4111-8111-111111111111".into(),
            environment_name: "keen-knoll".into(),
            trust_level: "unverified".into(),
            production_verified: false,
            attestation_status: "unverified".into(),
            tee: "sev-snp".into(),
            report_source: String::new(),
            attested_at: String::new(),
            verified_at: String::new(),
            report_version: String::new(),
            vmpl: String::new(),
            firmware_current: String::new(),
            firmware_committed: String::new(),
            reported_tcb_summary: String::new(),
            guest_policy_summary: String::new(),
            trustee_status: "unverified".into(),
            trustee_policy: String::new(),
            trustee_reference_values: String::new(),
            trustee_resource_uri: String::new(),
            ear_trustworthiness_summary: String::new(),
            provenance_status: "not_available".into(),
            provenance_source: String::new(),
            provenance_guest_image: String::new(),
            provenance_notes: Vec::new(),
            warnings: vec!["No verified attestation receipt yet.".into()],
        };
        let unverified_html = crate::templates::SandboxTrustReportTemplate { trust: &unverified }
            .render()
            .unwrap();
        assert!(unverified_html.contains("data-tone=\"warning\""));
        assert!(unverified_html.contains("Unverified"));
    }

    #[test]
    fn region_submission_wires_region_and_omits_it_for_snapshots_and_hosts() {
        let host_id = "11111111-1111-4111-8111-111111111111";

        let cloud_us = EnvironmentSubmission::parse(
            b"_csrf=tok&name=us-app&image=example.test/workspace&cpu=2000&memory=4096&disk=120&isolation_tier=standard&region=us",
        )
        .unwrap();
        let mut form = cloud_us.form_view("tok".into());
        let request = cloud_us.validate_and_draft("org-1", &mut form).unwrap();
        assert_eq!(request.region.as_deref(), Some("us"));

        let from_snapshot = EnvironmentSubmission::parse(
            b"_csrf=tok&name=snap-app&image=example.test/workspace&cpu=2000&memory=4096&disk=120&isolation_tier=standard&source_snapshot_id=snap-us-1&region=eu",
        )
        .unwrap();
        let mut snap_form = from_snapshot.form_view("tok".into());
        let snap_request = from_snapshot
            .validate_and_draft("org-1", &mut snap_form)
            .unwrap();
        assert_eq!(snap_request.source_snapshot_id, "snap-us-1");
        assert_eq!(
            snap_request.region, None,
            "snapshot create must omit region so the snapshot's immutable region is inherited"
        );

        let on_host = EnvironmentSubmission::parse(
            format!(
                "_csrf=tok&name=host-app&image=example.test/workspace&cpu=2000&memory=4096&disk=120&isolation_tier=standard&placement=host:{host_id}&region=us"
            )
            .as_bytes(),
        )
        .unwrap();
        let mut host_form = on_host.form_view("tok".into());
        let host_request = on_host.validate_and_draft("org-1", &mut host_form).unwrap();
        assert_eq!(
            host_request.placement.as_option().map(|p| p.host.as_str()),
            Some(host_id)
        );
        assert_eq!(host_request.region, None);
    }

    #[test]
    fn reserved_cpu_checkbox_sets_dedicated_cpu_on_create_request() {
        let reserved = EnvironmentSubmission::parse(
            b"_csrf=tok&name=res-app&image=example.test/workspace&cpu=2000&memory=8192&disk=120&isolation_tier=standard&dedicated_cpu=1",
        )
        .unwrap();
        let mut form = reserved.form_view("tok".into());
        let request = reserved.validate_and_draft("org-1", &mut form).unwrap();
        assert!(request.dedicated_cpu);
        assert_eq!(
            request.isolation_tier.as_known(),
            Some(codewire_proto::codewire::v1::IsolationTier::Standard)
        );
    }

    #[test]
    fn create_form_template_renders_region_slot_for_shell_first_and_multi_region() {
        let org = test_organization();

        let mut shell_form = default_create_form("tok".into(), false);
        shell_form.options_loading = true;
        let shell_html = crate::templates::EnvironmentCreateFormTemplate {
            organization: &org,
            form: &shell_form,
        }
        .render()
        .unwrap();
        assert!(
            shell_html.contains("data-create-region")
                && shell_html.contains("id=\"environment-region\""),
            "shell-first render must keep data-create-region slot for create-options hydration"
        );

        let mut hydrated_form = default_create_form("tok".into(), false);
        hydrated_form.preview_base_domain = "cwpreview.sh".into();
        hydrated_form.region = "eu".into();
        hydrated_form.regions = vec![
            crate::environment_connect::RegionOptionView {
                id: "eu".into(),
                label: "Europe (Frankfurt)".into(),
                preview_base_domain: "cwpreview.sh".into(),
                is_default: true,
            },
            crate::environment_connect::RegionOptionView {
                id: "us".into(),
                label: "US East (Newark)".into(),
                preview_base_domain: "us.cwpreview.sh".into(),
                is_default: false,
            },
        ];
        let hydrated_html = crate::templates::EnvironmentCreateFormTemplate {
            organization: &org,
            form: &hydrated_form,
        }
        .render()
        .unwrap();
        assert!(hydrated_html.contains(r#"data-region-preview-domain="us.cwpreview.sh""#));
        assert!(hydrated_html.contains("US East (Newark)"));
        assert!(hydrated_html.contains(r#"data-default-preview-domain="cwpreview.sh""#));
    }

    #[test]
    fn dashboard_renders_egress_refusal_and_unavailable_in_workspace_details_and_list() {
        use codewire_proto::codewire::v1::{
            DesiredState, Environment, EnvironmentNetworkPolicy, EnvironmentState,
            NetworkPolicyEnforcement,
        };

        let organization = test_organization();

        let refused = environment_connect::environment_row(Environment {
            id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc".into(),
            name: "refused-box".into(),
            state: EnvironmentState::Running.into(),
            desired_state: DesiredState::Started.into(),
            setup_complete: true,
            network_policy: Some(EnvironmentNetworkPolicy {
                reference: "web".into(),
                name: "web".into(),
                enforcement: NetworkPolicyEnforcement::FailedClosed.into(),
                failure_code: "lockdown_not_applied".into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        });
        let refused_workspace = render_terminal(&organization, refused.clone());
        assert!(refused_workspace.contains(r#"data-kind="banner" data-tone="danger""#));
        assert!(refused_workspace.contains(
            "Outbound network access is blocked: the platform&#39;s egress lockdown is not in place."
        ));
        assert!(refused_workspace.contains(
            "<dt>Egress</dt><dd data-sandbox-egress-status>Blocked: platform egress lockdown is not in place</dd>"
        ));

        let unavailable = environment_connect::environment_row(Environment {
            id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd".into(),
            name: "unavailable-box".into(),
            state: EnvironmentState::Running.into(),
            desired_state: DesiredState::Started.into(),
            setup_complete: true,
            network_policy: Some(EnvironmentNetworkPolicy {
                reference: "open".into(),
                name: "open".into(),
                enforcement: NetworkPolicyEnforcement::Unconfirmed.into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        });
        let unavailable_workspace = render_terminal(&organization, unavailable.clone());
        assert!(unavailable_workspace.contains(r#"data-kind="banner" data-tone="warning""#));
        assert!(unavailable_workspace.contains(
            "Outbound network access is unavailable: we can&#39;t confirm network policy open is applied to this Sandbox right now."
        ));
        assert!(unavailable_workspace.contains(
            "<dt>Egress</dt><dd data-sandbox-egress-status>Unavailable (enforcement unconfirmed)</dd>"
        ));

        let list_page = lifecycle_test_page(vec![refused, unavailable]);
        let list_html = EnvironmentListTemplate {
            organization: &organization,
            page: &list_page,
        }
        .render()
        .unwrap();
        assert!(list_html.contains(
            r#"data-tone="danger" title="Egress blocked: platform lockdown not in place">Egress blocked: platform lockdown not in place</small>"#
        ));
        assert!(list_html.contains(
            r#"data-tone="warning" title="Egress unavailable (enforcement unconfirmed)">Egress unavailable (enforcement unconfirmed)</small>"#
        ));
    }

    #[test]
    fn create_form_renders_validates_and_wires_idle_lifecycle_fields() {
        let organization = test_organization();
        let form = default_create_form("csrf-token".into(), true);
        let html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &form,
        }
        .render()
        .unwrap();
        for (id, name, label, help_id) in [
            (
                "environment-idle-stop",
                "idle_stop",
                "Idle stop",
                "environment-idle-stop-help",
            ),
            (
                "environment-idle-suspend",
                "idle_suspend",
                "Idle suspend",
                "environment-idle-suspend-help",
            ),
            (
                "environment-idle-hibernate",
                "idle_hibernate",
                "Idle hibernate",
                "environment-idle-hibernate-help",
            ),
        ] {
            assert!(
                html.contains(&format!(r#"for="{id}">{label}</label>"#)),
                "missing label for {name}"
            );
            assert!(
                html.contains(&format!(r#"id="{id}" name="{name}""#)),
                "missing input for {name}"
            );
            assert!(
                html.contains(&format!(r#"aria-describedby="{help_id}""#)),
                "missing aria-describedby for {name}"
            );
        }

        // Valid submission populates CreateEnvironmentRequest idle_*_seconds.
        let valid = EnvironmentSubmission::parse(
            b"image=ghcr.io%2Fcodewiresh%2Fworkspace%40sha256%3A0000000000000000000000000000000000000000000000000000000000000000&isolation_tier=standard&idle_stop=45m&idle_suspend=15m&idle_hibernate=6h",
        )
        .unwrap();
        let mut valid_form = valid.form_view("csrf".into());
        assert!(
            valid_form
                .resources_summary()
                .contains("idle stop 45m · idle suspend 15m · idle hibernate 6h"),
            "{}",
            valid_form.resources_summary()
        );
        let request = valid
            .validate_and_draft("org-1", &mut valid_form)
            .expect("valid idle submission builds request");
        assert_eq!(request.idle_stop_seconds, Some(2_700));
        assert_eq!(request.idle_suspend_seconds, Some(900));
        assert_eq!(request.idle_hibernate_seconds, Some(21_600));

        // Invalid range + hibernate <= suspend + non-standard runtime errors render inline.
        let bad_ordering = EnvironmentSubmission::parse(
            b"image=ghcr.io%2Fcodewiresh%2Fworkspace%40sha256%3A0000000000000000000000000000000000000000000000000000000000000000&isolation_tier=standard&idle_stop=2m&idle_suspend=30m&idle_hibernate=15m",
        )
        .unwrap();
        let mut bad_form = bad_ordering.form_view("csrf".into());
        assert!(
            bad_ordering
                .validate_and_draft("org-1", &mut bad_form)
                .is_none()
        );
        assert!(!bad_form.idle_stop_error.is_empty());
        assert!(bad_form.idle_suspend_error.is_empty());
        assert!(
            bad_form
                .idle_hibernate_error
                .contains("longer than idle suspend"),
            "{}",
            bad_form.idle_hibernate_error
        );
        let bad_html = EnvironmentCreateFormTemplate {
            organization: &organization,
            form: &bad_form,
        }
        .render()
        .unwrap();
        assert!(bad_html.contains(
            r#"id="environment-idle-stop" name="idle_stop" value="2m" placeholder="Off" inputmode="text" autocapitalize="none" spellcheck="false" aria-describedby="environment-idle-stop-help environment-idle-stop-error" aria-invalid="true""#
        ));
        assert!(bad_html.contains(r#"id="environment-idle-hibernate-error" role="alert""#));

        // Non-standard isolation refuses idle_suspend and idle_hibernate.
        let non_standard = EnvironmentSubmission::parse(
            b"image=ghcr.io%2Fcodewiresh%2Fworkspace%40sha256%3A0000000000000000000000000000000000000000000000000000000000000000&isolation_tier=gvisor&idle_suspend=15m&idle_hibernate=6h",
        )
        .unwrap();
        let mut gvisor_form = non_standard.form_view("csrf".into());
        gvisor_form.gvisor_available = true;
        assert!(
            non_standard
                .validate_and_draft("org-1", &mut gvisor_form)
                .is_none()
        );
        assert!(gvisor_form.idle_suspend_error.contains("Standard"));
        assert!(gvisor_form.idle_hibernate_error.contains("Standard"));
    }
}

#[cfg(test)]
#[path = "sandbox_credential_attention_tests.rs"]
mod sandbox_credential_attention_tests;

#[cfg(test)]
#[path = "preset_visibility_tests.rs"]
mod preset_visibility_tests;

#[cfg(test)]
#[path = "shell_first_tests.rs"]
mod shell_first_tests;

#[cfg(test)]
#[path = "locked_create_sandbox_tests.rs"]
mod locked_create_sandbox_tests;
