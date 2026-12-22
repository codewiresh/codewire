use crate::view::DashboardView;
use crate::view::OrganizationContext;
use crate::view::TerminalPageView;
use askama::Template;

#[derive(Template)]
#[template(path = "terminal.html")]
pub(crate) struct TerminalTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a TerminalPageView,
    pub(crate) csrf_token: &'a str,
    pub(crate) style_nonce: &'a str,
    /// A Retry setup was refused until its reclone is confirmed, so the page
    /// opens that confirmation (#4767).
    pub(crate) confirm_reclone: bool,
    /// When a Retry setup that started was asked for, so the step list
    /// follows it (#4767); empty otherwise.
    pub(crate) setup_retry_since: String,
    /// Canonical query code for `page.message` (e.g. `"environment-stopping"`),
    /// so the detail page clears it once that lifecycle transition settles.
    pub(crate) message_code: &'static str,
}

impl<'a> TerminalTemplate<'a> {
    pub(crate) fn new(
        view: &'a DashboardView,
        organization: &'a OrganizationContext,
        page: &'a TerminalPageView,
        csrf_token: &'a str,
        style_nonce: &'a str,
    ) -> Self {
        Self {
            view,
            organization,
            page,
            csrf_token,
            style_nonce,
            confirm_reclone: false,
            setup_retry_since: String::new(),
            message_code: "",
        }
    }

    /// A page as a test renders it, with a fixed token and nonce.
    #[cfg(test)]
    pub(crate) fn for_test(
        view: &'a DashboardView,
        organization: &'a OrganizationContext,
        page: &'a TerminalPageView,
    ) -> Self {
        Self::new(view, organization, page, "csrf", "nonce")
    }
}

impl TerminalTemplate<'_> {
    /// When this page was rendered, by the server's clock. A starting page's
    /// setup stream skips only a run that ended before it (#3772).
    pub(crate) fn rendered_at(&self) -> String {
        crate::time_display::format_rfc3339_millis(time::OffsetDateTime::now_utc())
    }
}

#[derive(Template)]
#[template(path = "sandbox-snapshots.html")]
pub(crate) struct SandboxSnapshotsTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) environment_id: &'a str,
    pub(crate) environment_name: &'a str,
    pub(crate) can_snapshot: bool,
    pub(crate) is_live_snapshot: bool,
    pub(crate) suggested_snapshot_name: &'a str,
    pub(crate) return_to: &'a str,
    pub(crate) list_context: &'a crate::view::SandboxListContext,
    pub(crate) csrf_token: &'a str,
    pub(crate) target_id: &'a str,
    pub(crate) refresh_url: &'a str,
    pub(crate) sandbox_snapshots: &'a [crate::snapshot_connect::SnapshotRow],
    pub(crate) other_ready_snapshots: &'a [crate::snapshot_connect::SnapshotRow],
    pub(crate) has_capturing_snapshots: bool,
    pub(crate) message: &'a str,
    pub(crate) error: &'a str,
}

#[derive(Template)]
#[template(path = "sandbox-checkpoints.html")]
pub(crate) struct SandboxCheckpointsTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) environment_id: &'a str,
    pub(crate) environment_name: &'a str,
    pub(crate) can_save_checkpoint: bool,
    pub(crate) can_restore_checkpoint: bool,
    pub(crate) suggested_checkpoint_name: &'a str,
    pub(crate) return_to: &'a str,
    pub(crate) list_context: &'a crate::view::SandboxListContext,
    pub(crate) csrf_token: &'a str,
    pub(crate) target_id: &'a str,
    pub(crate) refresh_url: &'a str,
    pub(crate) checkpoints: &'a [crate::checkpoint_connect::CheckpointRow],
    pub(crate) checkpoint_count: usize,
    pub(crate) max_checkpoints: usize,
    pub(crate) at_checkpoint_limit: bool,
    pub(crate) has_capturing_checkpoints: bool,
    pub(crate) message: &'a str,
    pub(crate) error: &'a str,
}

#[derive(Template)]
#[template(path = "environment-ports.html")]
pub(crate) struct EnvironmentPortsTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) panel: &'a crate::view::EnvironmentPortPanelView,
    pub(crate) csrf_token: &'a str,
    pub(crate) in_dialog: bool,
    pub(crate) message: &'a str,
}

#[derive(Template)]
#[template(path = "sandbox-trust-report.html")]
pub(crate) struct SandboxTrustReportTemplate<'a> {
    pub(crate) trust: &'a crate::view::EnvironmentTrustSummaryView,
}

#[derive(Template)]
#[template(path = "sandbox-settings.html")]
pub(crate) struct SandboxSettingsTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) environment_id: &'a str,
    pub(crate) environment_resources: &'a str,
    pub(crate) editor: Option<crate::view::EnvironmentSourcesEditView>,
    pub(crate) visibility: &'a str,
    pub(crate) can_edit_visibility: bool,
    pub(crate) desktop_wallpaper: &'a str,
    pub(crate) has_personal_sources: bool,
    pub(crate) network_selection: &'a str,
    pub(crate) network_policies: Option<crate::network_policies_connect::PolicyList>,
    pub(crate) tailscale: Option<&'a crate::tailscale_connect::EnvironmentTailscaleView>,
    pub(crate) tailscale_connections: Option<crate::tailscale_connect::TailscaleConnectionsList>,
    pub(crate) identity_groups:
        Option<crate::sandbox_identity_connect::EnvironmentIdentityGroupsView>,
    pub(crate) csrf_token: &'a str,
}

impl SandboxSettingsTemplate<'_> {
    pub(crate) fn is_black_wallpaper(&self) -> bool {
        self.desktop_wallpaper == "black"
    }

    pub(crate) fn desktop_wallpaper_summary(&self) -> &'static str {
        if self.is_black_wallpaper() {
            "Black"
        } else {
            "Anime"
        }
    }

    pub(crate) fn sources_summary(&self) -> String {
        let Some(editor) = self.editor.as_ref() else {
            return "None".to_owned();
        };
        let mut parts = Vec::new();
        if let Some(profile) = editor.fields.profiles.iter().find(|p| p.selected) {
            parts.push(profile.name.clone());
        }
        let mut secret_parts = Vec::new();
        if let Some(project) = editor.fields.projects.iter().find(|p| p.selected) {
            secret_parts.push(project.name.clone());
        }
        if editor.fields.organization_selected {
            secret_parts.push("org".to_owned());
        }
        if editor.fields.personal_selected {
            secret_parts.push("personal".to_owned());
        }
        if !secret_parts.is_empty() {
            parts.push(format!("{} secrets", secret_parts.join(" + ")));
        }
        if parts.is_empty() {
            "None".to_owned()
        } else {
            parts.join(" · ")
        }
    }

    pub(crate) fn show_tailscale(&self) -> bool {
        true
    }

    pub(crate) fn identity_groups_summary(&self) -> String {
        let Some(groups) = self.identity_groups.as_ref() else {
            return "None".to_owned();
        };
        match groups.grants.len() {
            0 => "None".to_owned(),
            1 => groups.grants[0].group.clone(),
            n => format!("{n} groups"),
        }
    }

    pub(crate) fn tailscale_summary_label(&self) -> String {
        match self.tailscale {
            Some(ts) => ts.summary_label(),
            None => "Off".to_owned(),
        }
    }

    pub(crate) fn is_organization_visible(&self) -> bool {
        self.visibility == "organization"
    }

    pub(crate) fn visibility_icon(&self) -> &'static str {
        if self.is_organization_visible() {
            "icon-eye"
        } else {
            "icon-eye-off"
        }
    }

    pub(crate) fn visibility_summary(&self) -> String {
        if self.is_organization_visible() {
            format!("Organization · {}", self.organization.name)
        } else {
            "Private · Only you".to_owned()
        }
    }

    pub(crate) fn network_selection_label(&self) -> &str {
        match self.network_selection {
            "" | "hosted-default" => "Hosted default",
            "open" => "Open",
            "web" => "Web",
            "locked" => "Locked",
            other => other,
        }
    }
}

#[derive(Template)]
#[template(path = "sandbox-inbound-channels.html")]
pub(crate) struct SandboxInboundChannelsTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) environment_id: &'a str,
    pub(crate) channels: &'a crate::assistant_channels_connect::InboundChannelsView,
    pub(crate) csrf_token: &'a str,
}

#[derive(Template)]
#[template(path = "sandbox-network-refusals.html")]
pub(crate) struct SandboxNetworkRefusalsTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) environment_id: &'a str,
    pub(crate) unavailable: bool,
    pub(crate) error: &'a str,
    pub(crate) rows: &'a [crate::routes::sandbox_audit::view::Row],
    pub(crate) csrf_token: &'a str,
}
