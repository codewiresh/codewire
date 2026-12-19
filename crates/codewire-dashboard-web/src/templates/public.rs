use crate::view::DashboardView;
use crate::view::PersonalApiKeysPageView;
use crate::view::PersonalSecretsPageView;
use askama::Template;
use chrono::Datelike as _;

pub(crate) fn copyright_year() -> i32 {
    chrono::Utc::now().year()
}

macro_rules! impl_copyright_year {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl $ty {
                pub(crate) fn copyright_year(&self) -> i32 {
                    copyright_year()
                }
            }
        )+
    };
}

#[derive(Template)]
#[template(path = "home.html")]
pub(crate) struct HomeTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
    pub(crate) i18n: crate::i18n::I18n,
    pub(crate) csrf_token: crate::view::PageCsrfToken,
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
    pub(crate) i18n: crate::i18n::I18n,
    pub(crate) csrf_token: crate::view::PageCsrfToken,
}

impl PricingTemplate {
    pub(crate) fn plan_limits(&self, plan_key: &str) -> crate::public_rates::PublicPlanLimits {
        match &self.rates {
            Some(rates) => rates.plan_limits(plan_key),
            None => crate::public_rates::PublicPlanLimits::fallback_for(plan_key),
        }
    }
}

#[derive(Template)]
#[template(path = "clusters.html")]
pub(crate) struct ClustersTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
    pub(crate) i18n: crate::i18n::I18n,
    pub(crate) csrf_token: crate::view::PageCsrfToken,
}

#[derive(Template)]
#[template(path = "privacy.html")]
pub(crate) struct PrivacyTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
    pub(crate) i18n: crate::i18n::I18n,
    pub(crate) csrf_token: crate::view::PageCsrfToken,
}

#[derive(Template)]
#[template(path = "terms.html")]
pub(crate) struct TermsTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
    pub(crate) i18n: crate::i18n::I18n,
    pub(crate) csrf_token: crate::view::PageCsrfToken,
}

#[derive(Template)]
#[template(path = "about.html")]
pub(crate) struct AboutTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
    pub(crate) i18n: crate::i18n::I18n,
    pub(crate) csrf_token: crate::view::PageCsrfToken,
}

#[derive(Template)]
#[template(path = "contact.html")]
pub(crate) struct ContactTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
    pub(crate) i18n: crate::i18n::I18n,
    pub(crate) csrf_token: crate::view::PageCsrfToken,
}

/// The public Updates page. `posts` is `None` when Liminal has never answered.
#[derive(Template)]
#[template(path = "updates.html")]
pub(crate) struct UpdatesTemplate {
    /// Where this deployment is served, for the share tags' absolute URLs.
    pub(crate) public_origin: String,
    pub(crate) posts: Option<std::sync::Arc<Vec<crate::updates_connect::UpdatePost>>>,
    pub(crate) i18n: crate::i18n::I18n,
}

impl_copyright_year!(
    HomeTemplate,
    PricingTemplate,
    ClustersTemplate,
    PrivacyTemplate,
    TermsTemplate,
    AboutTemplate,
    ContactTemplate,
    UpdatesTemplate,
);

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
