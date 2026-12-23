use crate::account_home::PaygPromptKind;
use crate::billing_banner::BillingBannerView;
use crate::billing_connect::BillingPageView;
use crate::i18n::I18n;
use crate::view::DashboardView;
use crate::view::EnvironmentCreateFormView;
use crate::view::EnvironmentRow;
use crate::view::EnvironmentSourceFieldsView;
use crate::view::EnvironmentsPageView;
use crate::view::OrganizationContext;
use askama::Template;

#[derive(Template)]
#[template(path = "organization-environments.html")]
pub(crate) struct OrganizationEnvironmentsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a EnvironmentsPageView,
}

#[derive(Template)]
#[template(path = "organization-environments-content.html")]
pub(crate) struct OrganizationEnvironmentsContentTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a EnvironmentsPageView,
}

#[derive(Template)]
#[template(path = "organization-network-policies.html")]
pub(crate) struct NetworkPoliciesTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::network_policies::ListPageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "organization-network-policies-list.html")]
pub(crate) struct NetworkPoliciesListFragmentTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::network_policies::ListPageView,
}

#[derive(Template)]
#[template(path = "organization-network-policy.html")]
pub(crate) struct NetworkPolicyTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::network_policies::PolicyPageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "organization-tailscale.html")]
pub(crate) struct OrganizationTailscaleTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::tailscale::TailscalePageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "organization-opentelemetry.html")]
pub(crate) struct OrganizationOtelTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::org_otel::OrgOtelPageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "organization-cache.html")]
pub(crate) struct OrganizationCacheTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::org_cache::OrgCachePageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "workspace-tailscale-indicator.html")]
pub(crate) struct WorkspaceTailscaleIndicatorTemplate<'a> {
    pub(crate) tailscale: Option<&'a crate::tailscale_connect::EnvironmentTailscaleView>,
}

#[derive(Template)]
#[template(path = "sandbox-audit.html")]
pub(crate) struct SandboxAuditTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::sandbox_audit::AuditPageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "hosts.html")]
pub(crate) struct HostsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) hosts: Vec<crate::hosts_connect::HostRow>,
    /// Why the hosts could not be read; empty when they were.
    pub(crate) error: String,
}

#[derive(Template)]
#[template(path = "mesh-networks.html")]
pub(crate) struct MeshNetworksTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) networks: Vec<crate::mesh_connect::MeshNetworkSummaryRow>,
    pub(crate) notice: String,
    pub(crate) error: String,
    pub(crate) csrf_token: String,
}

#[derive(Template)]
#[template(path = "mesh-network-detail.html")]
pub(crate) struct MeshNetworkDetailTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) detail: crate::mesh_connect::MeshNetworkDetail,
    pub(crate) rex_config: Option<crate::mesh_connect::MeshRexConfigView>,
    pub(crate) rex_tailscale_connections: Vec<crate::tailscale_connect::TailscaleConnectionRow>,
    pub(crate) notice: String,
    pub(crate) error: String,
    pub(crate) csrf_token: String,
}

#[derive(Template)]
#[template(path = "mesh-messages.html")]
pub(crate) struct MeshMessagesTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) inbox: crate::routes::mesh_messages::MeshMessagesView,
    pub(crate) notice: String,
    pub(crate) error: String,
    pub(crate) csrf_token: String,
}

#[derive(Template)]
#[template(path = "mesh-messages-feed.html")]
pub(crate) struct MeshMessagesFeedTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) inbox: crate::routes::mesh_messages::MeshMessagesView,
    pub(crate) csrf_token: String,
}

#[derive(Template)]
#[template(path = "snapshots.html")]
pub(crate) struct SnapshotsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::snapshots::SnapshotsPageView,
}

#[derive(Template)]
#[template(path = "snapshots-list.html")]
pub(crate) struct SnapshotsListTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::snapshots::SnapshotsPageView,
}

#[derive(Template)]
#[template(path = "environment-create-form.html")]
pub(crate) struct EnvironmentCreateFormTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) form: &'a EnvironmentCreateFormView,
}

#[derive(Template)]
#[template(path = "environment-secret-project-environment-field.html")]
pub(crate) struct EnvironmentSecretProjectEnvironmentFieldTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) source_fields_id: &'a str,
    pub(crate) sources: &'a EnvironmentSourceFieldsView,
}

#[derive(Template)]
#[template(path = "environment-list.html")]
pub(crate) struct EnvironmentListTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a EnvironmentsPageView,
}

/// One row of the Sandboxes list, for a live update of that row (#4762).
#[derive(Template)]
#[template(path = "environment-row.html")]
pub(crate) struct EnvironmentRowTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a EnvironmentsPageView,
    pub(crate) sandbox: &'a EnvironmentRow,
}

/// The billing banner fragment: one `.cw-banner`, or a hidden placeholder.
/// Either re-fetches itself when the organization's credit changes or the
/// live stream resyncs (#4762), so a banner appears and goes without a
/// reload.
#[derive(Template)]
#[template(path = "billing-banner.html")]
pub(crate) struct BillingBannerTemplate<'a> {
    pub(crate) banner: Option<BillingBannerView>,
    pub(crate) slug: &'a str,
}

#[derive(Template)]
#[template(path = "payg-prompt-strip.html")]
pub(crate) struct PaygPromptStripTemplate<'a> {
    pub(crate) prompt: Option<crate::account_home::PaygPromptView>,
    pub(crate) slug: &'a str,
    pub(crate) i18n: I18n,
}

/// The Billing page's live part, which its fragment re-renders.
#[derive(Template)]
#[template(path = "organization-billing-stack.html")]
pub(crate) struct BillingStackTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) billing: &'a BillingPageView,
}

#[derive(Template)]
#[template(path = "sandbox-rail.html")]
pub(crate) struct SandboxRailTemplate<'a> {
    pub(crate) view: &'a DashboardView,
}

#[derive(Template)]
#[template(path = "environment-resize-operation.html")]
pub(crate) struct EnvironmentResizeOperationTemplate<'a> {
    pub(crate) organization: &'a crate::view::OrganizationContext,
    pub(crate) operation: &'a crate::view::EnvironmentResizeOperationView,
}
