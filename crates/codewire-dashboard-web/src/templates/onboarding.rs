use crate::i18n::I18n;
use crate::view::OrganizationFormView;
use askama::Template;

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
    pub(crate) i18n: I18n,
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
    pub(crate) signup_credit: Option<&'a str>,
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
