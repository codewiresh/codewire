use crate::view::DashboardView;
use crate::view::OrganizationContext;
use askama::Template;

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
