use askama::Template;

use crate::account_home::Balance;
use crate::admin_connect::{
    AdminCatalogView, AdminOrganizationView, AdminOrganizations, AdminStatsView, AuditLogRow,
    FeedbackFilter, FeedbackRow, FeedbackSenderView, QuotaView, pricing::PricingPageView,
};
use crate::admin_organization_deletion::AdminOrganizationDeletionView;
use crate::billing_banner::BillingBannerView;
use crate::billing_connect::BillingPageView;
use crate::view::EnvironmentCreateFormView;
use crate::view::InvitationState;
use crate::view::{
    AccountAccessView, AccountDeletionPageView, AdminAccountDeletionView, ApiKeysPageView,
    AuthFormView, CredentialSettingsView, DashboardView, DevicePageView, EnvironmentRow,
    EnvironmentsPageView, GithubAcceptView, InvitationPageView, MembersPageView,
    OrganizationContext, OrganizationFormView, OrganizationRow, PersonalApiKeysPageView,
    PersonalSecretsPageView, PresetsPageView, ProfileDeliveryView, SecretBucketPageView,
    SecretProjectsPageView, SettingsPageView, TerminalPageView, TwoFactorRecoveryView,
};

#[derive(Template)]
#[template(path = "home.html")]
pub(crate) struct HomeTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
}

#[derive(Template)]
#[template(path = "pricing.html")]
pub(crate) struct PricingTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
    /// The sign-up credit as the page says it ("€10"), or `None` when there
    /// is none and the page promises nothing.
    pub(crate) signup_credit: Option<String>,
    /// Regular's rates, or `None` when billing has never answered and the
    /// page shows no prices.
    pub(crate) rates: Option<crate::public_rates::PricingRatesView>,
}

#[derive(Template)]
#[template(path = "privacy.html")]
pub(crate) struct PrivacyTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
}

#[derive(Template)]
#[template(path = "terms.html")]
pub(crate) struct TermsTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
}

/// The public Updates page. `posts` is `None` when Liminal has never answered.
#[derive(Template)]
#[template(path = "updates.html")]
pub(crate) struct UpdatesTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
    pub(crate) posts: Option<std::sync::Arc<Vec<crate::updates_connect::UpdatePost>>>,
}

/// The Updates feed rendered inside the signed-in dashboard chrome (#6842).
#[derive(Template)]
#[template(path = "dashboard-updates.html")]
pub(crate) struct DashboardUpdatesTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) posts: Option<std::sync::Arc<Vec<crate::updates_connect::UpdatePost>>>,
}

#[derive(Template)]
#[template(path = "settings-secrets.html")]
pub(crate) struct SettingsSecretsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) page: &'a PersonalSecretsPageView,
}

#[derive(Template)]
#[template(path = "settings-api-keys.html")]
pub(crate) struct SettingsApiKeysTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) page: &'a PersonalApiKeysPageView,
    pub(crate) user_tokens: &'a crate::account_user_tokens::UserTokensView,
}

#[derive(Template)]
#[template(path = "admin-overview.html")]
pub(crate) struct AdminOverviewTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) stats: &'a AdminStatsView,
}

#[derive(Template)]
#[template(path = "admin-organizations.html")]
pub(crate) struct AdminOrganizationsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organizations: &'a AdminOrganizations,
    pub(crate) defaults: &'a QuotaView,
    pub(crate) csrf_token: &'a str,
    pub(crate) message: &'a str,
    pub(crate) error: &'a str,
}

#[derive(Template)]
#[template(path = "admin-organization.html")]
pub(crate) struct AdminOrganizationTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a AdminOrganizationView,
    pub(crate) csrf_token: &'a str,
    /// A fresh key for the credit form, so a resubmitted form applies its
    /// adjustment once (#3381).
    pub(crate) credit_key: &'a str,
    /// An adjustment below zero awaiting the administrator's answer (#4754).
    pub(crate) credit_confirmation: Option<&'a crate::admin_connect::CreditConfirmationView>,
    pub(crate) message: &'a str,
    pub(crate) error: &'a str,
}

#[derive(Template)]
#[template(path = "admin-accounts.html")]
pub(crate) struct AdminAccountsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) accounts: &'a [AccountAccessView],
    /// Narrowed to one account, as from a feedback row.
    pub(crate) one_account: bool,
    pub(crate) filter: &'a str,
    pub(crate) total_count: usize,
    pub(crate) waiting_count: usize,
    pub(crate) ready_count: usize,
    pub(crate) csrf_token: &'a str,
    pub(crate) message: &'a str,
    pub(crate) error: &'a str,
}

#[derive(Template)]
#[template(path = "admin-account-delete.html")]
pub(crate) struct AdminAccountDeleteTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) page: &'a AdminAccountDeletionView,
}

#[derive(Template)]
#[template(path = "admin-organization-delete.html")]
pub(crate) struct AdminOrganizationDeleteTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) page: &'a AdminOrganizationDeletionView,
}

#[derive(Template)]
#[template(path = "admin-audit.html")]
pub(crate) struct AdminAuditTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) logs: &'a [AuditLogRow],
    pub(crate) action: &'a str,
    pub(crate) info_selected: bool,
    pub(crate) warn_selected: bool,
    pub(crate) error_selected: bool,
    pub(crate) has_previous: bool,
    pub(crate) has_next: bool,
    pub(crate) previous_url: &'a str,
    pub(crate) next_url: &'a str,
}

#[derive(Template)]
#[template(path = "admin-feedback.html")]
pub(crate) struct AdminFeedbackTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) rows: &'a [FeedbackRow],
    pub(crate) filter: FeedbackFilter,
    /// Showing a page after the first, so an empty one is not "no feedback yet".
    pub(crate) later_page: bool,
    pub(crate) first_page_url: &'a str,
    pub(crate) next_page_url: &'a str,
}

#[derive(Template)]
#[template(path = "admin-billing.html")]
pub(crate) struct AdminBillingTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) catalog: &'a AdminCatalogView,
}

#[derive(Template)]
#[template(path = "admin-pricing.html")]
pub(crate) struct AdminPricingTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) page: &'a PricingPageView,
}

#[derive(Template)]
#[template(path = "auth-form.html")]
pub(crate) struct AuthFormTemplate<'a> {
    pub(crate) view: &'a AuthFormView,
}

#[derive(Template)]
#[template(path = "settings-delete-account.html")]
pub(crate) struct AccountDeletionTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) page: &'a AccountDeletionPageView,
}

#[derive(Template)]
#[template(path = "auth-status.html")]
pub(crate) struct AuthStatusTemplate<'a> {
    pub(crate) title: &'a str,
    pub(crate) description: &'a str,
    pub(crate) primary_label: &'a str,
    pub(crate) primary_url: &'a str,
}

#[derive(Template)]
#[template(path = "two-factor-recovery.html")]
pub(crate) struct TwoFactorRecoveryTemplate<'a> {
    pub(crate) view: &'a TwoFactorRecoveryView,
}

#[derive(Template)]
#[template(path = "device.html")]
pub(crate) struct DeviceTemplate<'a> {
    pub(crate) view: &'a DevicePageView,
}

#[derive(Template)]
#[template(path = "invitation.html")]
pub(crate) struct InvitationTemplate<'a> {
    pub(crate) view: &'a InvitationPageView,
}

/// The invitation page before it knows which invitation (#3840): its script
/// posts the link's fragment token, or says there is nothing to open.
#[derive(Template)]
#[template(path = "invitation-opening.html")]
pub(crate) struct InvitationOpeningTemplate<'a> {
    pub(crate) csrf_token: &'a str,
}

#[derive(Template)]
#[template(path = "settings.html")]
pub(crate) struct SettingsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) settings: &'a SettingsPageView,
}

#[derive(Template)]
#[template(path = "settings-credentials.html")]
pub(crate) struct CredentialSettingsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) page: &'a CredentialSettingsView,
    /// A sign-in edit's confirmation, open on arrival.
    pub(crate) delivery: Option<&'a ProfileDeliveryView>,
}

#[derive(Template)]
#[template(path = "settings-github-permissions.html")]
pub(crate) struct GithubPermissionsTemplate<'a> {
    pub(crate) pending: &'a [GithubAcceptView],
}

#[derive(Template)]
#[template(path = "dashboard.html")]
pub(crate) struct DashboardTemplate<'a> {
    pub(crate) view: &'a DashboardView,
}

/// The account home's shell: the checklist and organization cards load
/// after it as `AccountOverviewTemplate`.
#[derive(Template)]
#[template(path = "account-home.html")]
pub(crate) struct AccountHomeTemplate<'a> {
    pub(crate) view: &'a DashboardView,
}

#[derive(Template)]
#[template(path = "account-overview.html")]
pub(crate) struct AccountOverviewTemplate<'a> {
    pub(crate) overview: &'a crate::account_home::AccountOverviewView,
}

#[derive(Template)]
#[template(path = "organization-list.html")]
pub(crate) struct OrganizationListTemplate<'a> {
    pub(crate) organizations: &'a [OrganizationRow],
    pub(crate) has_organizations: bool,
}

#[derive(Template)]
#[template(path = "new-organization.html")]
pub(crate) struct NewOrganizationTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) form: &'a OrganizationFormView,
    pub(crate) csrf_token: &'a str,
}

#[derive(Template)]
#[template(path = "organization-form.html")]
pub(crate) struct OrganizationFormTemplate<'a> {
    pub(crate) form: &'a OrganizationFormView,
    pub(crate) csrf_token: &'a str,
}

#[derive(Template)]
#[template(path = "organization-members.html")]
pub(crate) struct OrganizationMembersTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a MembersPageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "organization-members-content.html")]
pub(crate) struct OrganizationMembersContentTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a MembersPageView,
}

#[derive(Template)]
#[template(path = "organization-api-keys.html")]
pub(crate) struct OrganizationApiKeysTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a ApiKeysPageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "organization-billing.html")]
pub(crate) struct OrganizationBillingTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) billing: &'a BillingPageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "organization-api-keys-content.html")]
pub(crate) struct OrganizationApiKeysContentTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a ApiKeysPageView,
}

#[derive(Template)]
#[template(path = "organization-secrets.html")]
pub(crate) struct OrganizationSecretsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a SecretProjectsPageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "organization-secrets-content.html")]
pub(crate) struct OrganizationSecretsContentTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a SecretProjectsPageView,
}

#[derive(Template)]
#[template(path = "organization-secret-bucket.html")]
pub(crate) struct OrganizationSecretBucketTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a SecretBucketPageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "organization-secret-bucket-content.html")]
pub(crate) struct OrganizationSecretBucketContentTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a SecretBucketPageView,
}

#[derive(Template)]
#[template(path = "organization-presets.html")]
pub(crate) struct OrganizationPresetsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a PresetsPageView,
    pub(crate) active_tab: &'static str,
}

#[derive(Template)]
#[template(path = "organization-presets-content.html")]
pub(crate) struct OrganizationPresetsContentTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a PresetsPageView,
}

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
        chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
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
#[template(path = "sandbox-settings.html")]
pub(crate) struct SandboxSettingsTemplate<'a> {
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) environment_id: &'a str,
    pub(crate) environment_resources: &'a str,
    pub(crate) editor: Option<crate::view::EnvironmentSourcesEditView>,
    pub(crate) visibility: &'a str,
    pub(crate) can_edit_visibility: bool,
    pub(crate) has_personal_sources: bool,
    pub(crate) network_selection: &'a str,
    pub(crate) network_policies: Option<crate::network_policies_connect::PolicyList>,
    pub(crate) tailscale: Option<&'a crate::tailscale_connect::EnvironmentTailscaleView>,
    pub(crate) tailscale_connections: Option<crate::tailscale_connect::TailscaleConnectionsList>,
    pub(crate) csrf_token: &'a str,
}

impl SandboxSettingsTemplate<'_> {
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
        self.organization.tailscale || self.tailscale.is_some_and(|ts| ts.is_active())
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
#[template(path = "error.html")]
pub(crate) struct ErrorTemplate<'a> {
    pub(crate) message: &'a str,
}

/// Shared chrome rendered across the onboarding overlay (#6659, #6823).
pub(crate) struct OnboardingChrome {
    pub(crate) step: u8,
    pub(crate) email: String,
    pub(crate) org_slug: String,
    pub(crate) csrf_token: String,
    /// Live completion state of Steps 1..=6: `[workspace, plan, 2fa, code, ai, cli]`.
    pub(crate) step_done: [bool; 6],
    /// When true (creating a new org as an already-onboarded user), show only
    /// the 2-step org-creation progress bar and finish directly on `/{slug}/`.
    pub(crate) org_only: bool,
}

#[derive(Template)]
#[template(path = "onboarding-welcome.html")]
pub(crate) struct OnboardingWelcomeTemplate<'a> {
    pub(crate) chrome: &'a OnboardingChrome,
}

#[derive(Template)]
#[template(path = "onboarding-workspace.html")]
pub(crate) struct OnboardingWorkspaceTemplate<'a> {
    pub(crate) chrome: &'a OnboardingChrome,
    pub(crate) form: &'a OrganizationFormView,
}

#[derive(Template)]
#[template(path = "onboarding-plan.html")]
pub(crate) struct OnboardingPlanTemplate<'a> {
    pub(crate) chrome: &'a OnboardingChrome,
    pub(crate) billing_enabled: bool,
    pub(crate) has_payment_method: bool,
    pub(crate) credit_balance: Option<&'a str>,
    pub(crate) waiting_activation: bool,
    pub(crate) selected_plan: &'a str,
    pub(crate) stripe_publishable_key: &'a str,
    pub(crate) error: &'a str,
}

#[derive(Template)]
#[template(path = "onboarding-two-factor.html")]
pub(crate) struct OnboardingTwoFactorTemplate<'a> {
    pub(crate) chrome: &'a OnboardingChrome,
    pub(crate) two_factor_enabled: bool,
    pub(crate) return_to: &'a str,
    pub(crate) qr_svg: &'a str,
    pub(crate) secret: &'a str,
    pub(crate) grouped_secret: &'a str,
    pub(crate) masked_secret: &'a str,
    pub(crate) error: &'a str,
}

#[derive(Template)]
#[template(path = "onboarding-code.html")]
pub(crate) struct OnboardingCodeTemplate<'a> {
    pub(crate) chrome: &'a OnboardingChrome,
    pub(crate) page: &'a crate::routes::onboarding::credentials::OnboardingCredentialDialogView,
    pub(crate) github_connected: bool,
    pub(crate) ssh_connected: bool,
    pub(crate) message: &'a str,
}

#[derive(Template)]
#[template(path = "onboarding-ai.html")]
pub(crate) struct OnboardingAiTemplate<'a> {
    pub(crate) chrome: &'a OnboardingChrome,
    pub(crate) page: &'a crate::routes::onboarding::credentials::OnboardingCredentialDialogView,
    pub(crate) claude_connected: bool,
    pub(crate) codex_connected: bool,
    pub(crate) antigravity_connected: bool,
    pub(crate) api_key_connected: bool,
    pub(crate) message: &'a str,
}

#[derive(Template)]
#[template(path = "onboarding-cli.html")]
pub(crate) struct OnboardingCliTemplate<'a> {
    pub(crate) chrome: &'a OnboardingChrome,
    pub(crate) cli_signed_in: bool,
    pub(crate) waiting_activation: bool,
}

#[derive(Template)]
#[template(path = "onboarding-waiting.html")]
pub(crate) struct OnboardingWaitingTemplate<'a> {
    pub(crate) chrome: &'a OnboardingChrome,
    pub(crate) org_name: &'a str,
    pub(crate) billing_summary: &'a str,
    pub(crate) billing_badge_label: &'a str,
    pub(crate) billing_badge_tone: &'a str,
}

#[derive(Template)]
#[template(path = "organization-automations.html")]
pub(crate) struct OrganizationAutomationsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::automations::AutomationsListPageView,
    pub(crate) active_tab: &'a str,
}

#[derive(Template)]
#[template(path = "organization-automation-detail.html")]
pub(crate) struct OrganizationAutomationDetailTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::automations::AutomationDetailPageView,
    pub(crate) active_tab: &'a str,
}

#[derive(Template)]
#[template(path = "organization-automation-run.html")]
pub(crate) struct OrganizationAutomationRunTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::automations::AutomationRunPageView,
    pub(crate) active_tab: &'a str,
}
