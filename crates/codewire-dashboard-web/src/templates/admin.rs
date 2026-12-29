use crate::admin_connect::AdminCatalogView;
use crate::admin_connect::AdminOrganizationView;
use crate::admin_connect::AdminOrganizations;
use crate::admin_connect::AdminStatsView;
use crate::admin_connect::AuditLogRow;
use crate::admin_connect::FeedbackFilter;
use crate::admin_connect::FeedbackRow;
use crate::admin_connect::FeedbackSenderView;
use crate::admin_connect::QuotaView;
use crate::admin_connect::fleet::FleetHealthView;
use crate::admin_connect::pricing::PricingPageView;
use crate::admin_connect::rate_limits::RateLimitsPageView;
use crate::admin_organization_deletion::AdminOrganizationDeletionView;
use crate::routes::AdminNoticesPageView;
use crate::routes::admin::table_query::{FilterTabView, SortHeaderView, TablePaginationView};
use crate::view::AccountAccessView;
use crate::view::AccountRateLimitOverrideView;
use crate::view::AdminAccountDeletionView;
use crate::view::AdminAccountSignInsView;
use crate::view::DashboardView;
use askama::Template;

#[derive(Template)]
#[template(path = "admin-overview.html")]
pub(crate) struct AdminOverviewTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) stats: &'a AdminStatsView,
}

#[derive(Template)]
#[template(path = "admin-fleet.html")]
pub(crate) struct AdminFleetTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) fleet: &'a FleetHealthView,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct AdminOrganizationsTableView {
    pub(crate) q: String,
    pub(crate) filter: &'static str,
    pub(crate) sort: &'static str,
    pub(crate) dir: &'static str,
    pub(crate) has_active_filters: bool,
    pub(crate) clear_search_url: String,
    pub(crate) clear_all_url: String,
    pub(crate) filters: Vec<FilterTabView>,
    pub(crate) sort_name: SortHeaderView,
    pub(crate) sort_plan: SortHeaderView,
    pub(crate) sort_card: SortHeaderView,
    pub(crate) sort_credit: SortHeaderView,
    pub(crate) sort_abuse: SortHeaderView,
    pub(crate) sort_running: SortHeaderView,
    pub(crate) sort_sandboxes: SortHeaderView,
    pub(crate) sort_last_sandbox: SortHeaderView,
    pub(crate) sort_created: SortHeaderView,
    pub(crate) pagination: TablePaginationView,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct AdminAccountsTableView {
    pub(crate) q: String,
    pub(crate) filter: &'static str,
    pub(crate) sort: &'static str,
    pub(crate) dir: &'static str,
    pub(crate) has_active_filters: bool,
    pub(crate) clear_search_url: String,
    pub(crate) clear_all_url: String,
    pub(crate) filters: Vec<FilterTabView>,
    pub(crate) sort_name: SortHeaderView,
    pub(crate) sort_status: SortHeaderView,
    pub(crate) sort_created: SortHeaderView,
    pub(crate) pagination: TablePaginationView,
}

#[derive(Template)]
#[template(path = "admin-organizations.html")]
pub(crate) struct AdminOrganizationsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organizations: &'a AdminOrganizations,
    pub(crate) table: &'a AdminOrganizationsTableView,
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
    pub(crate) table: &'a AdminAccountsTableView,
    /// Narrowed to one account, as from a feedback row.
    pub(crate) one_account: bool,
    pub(crate) account_filter_id: &'a str,
    pub(crate) rate_limit_overrides: &'a [AccountRateLimitOverrideView],
    pub(crate) rate_limit_overrides_unavailable: bool,
    pub(crate) filter: &'a str,
    pub(crate) total_count: usize,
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
#[template(path = "admin-account-sign-ins.html")]
pub(crate) struct AdminAccountSignInsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) page: &'a AdminAccountSignInsView,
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
#[template(path = "admin-nested-kvm.html")]
pub(crate) struct AdminNestedKvmTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) rows: &'a [crate::admin_connect::AdminNestedKvmAccessRequestRow],
    pub(crate) status_filter: &'a str,
    pub(crate) csrf_token: &'a str,
    pub(crate) message: &'a str,
    pub(crate) error: &'a str,
}

#[derive(Template)]
#[template(path = "admin-rate-limits.html")]
pub(crate) struct AdminRateLimitsTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) page: &'a RateLimitsPageView,
}

#[derive(Template)]
#[template(path = "admin-notices.html")]
pub(crate) struct AdminNoticesTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) page: &'a AdminNoticesPageView,
}
