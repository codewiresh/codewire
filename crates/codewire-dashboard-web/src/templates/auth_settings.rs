use crate::i18n::I18n;
use crate::view::AccountDeletionPageView;
use crate::view::AuthFormView;
use crate::view::CredentialSettingsView;
use crate::view::DashboardView;
use crate::view::DevicePageView;
use crate::view::GithubAcceptView;
use crate::view::InvitationPageView;
use crate::view::InvitationState;
use crate::view::ProfileDeliveryView;
use crate::view::SettingsPageView;
use crate::view::TwoFactorRecoveryView;
use askama::Template;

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
    pub(crate) i18n: I18n,
}

#[derive(Template)]
#[template(path = "device.html")]
pub(crate) struct DeviceTemplate<'a> {
    pub(crate) view: &'a DevicePageView,
    pub(crate) i18n: I18n,
}

#[derive(Template)]
#[template(path = "invitation.html")]
pub(crate) struct InvitationTemplate<'a> {
    pub(crate) view: &'a InvitationPageView,
    pub(crate) i18n: I18n,
}

/// The invitation page before it knows which invitation (#3840): its script
/// posts the link's fragment token, or says there is nothing to open.
#[derive(Template)]
#[template(path = "invitation-opening.html")]
pub(crate) struct InvitationOpeningTemplate<'a> {
    pub(crate) csrf_token: &'a str,
    pub(crate) i18n: I18n,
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
