use crate::billing_connect::BillingPageView;
use crate::i18n::I18n;
use crate::view::ApiKeysPageView;
use crate::view::DashboardView;
use crate::view::MembersPageView;
use crate::view::OrganizationContext;
use crate::view::OrganizationFormView;
use crate::view::OrganizationRow;
use crate::view::PresetsPageView;
use crate::view::SecretBucketPageView;
use crate::view::SecretProjectsPageView;
use askama::Template;

use crate::account_home::{Balance, PaygPromptKind};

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
    pub(crate) i18n: I18n,
}

#[derive(Template)]
#[template(path = "organization-list.html")]
pub(crate) struct OrganizationListTemplate<'a> {
    pub(crate) organizations: &'a [OrganizationRow],
    pub(crate) has_organizations: bool,
    pub(crate) i18n: I18n,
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
    pub(crate) i18n: I18n,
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
#[template(path = "organization-identity-audit.html")]
pub(crate) struct OrganizationIdentityAuditTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) logs: &'a [crate::sandbox_identity_connect::IdentityAuditRow],
    pub(crate) environment_id: &'a str,
    pub(crate) action: &'a str,
    pub(crate) has_previous: bool,
    pub(crate) has_next: bool,
    pub(crate) previous_url: &'a str,
    pub(crate) next_url: &'a str,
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
#[template(path = "organization-nested-kvm.html")]
pub(crate) struct OrganizationNestedKvmTemplate<'a> {
    pub(crate) view: &'a DashboardView,
    pub(crate) organization: &'a OrganizationContext,
    pub(crate) page: &'a crate::routes::org_nested_kvm::OrgNestedKvmPageView,
    pub(crate) active_tab: &'static str,
}
