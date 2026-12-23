use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use buffa::Message as _;
use codewire_proto::google::rpc::{BadRequest, ErrorInfo};
use connectrpc::{ConnectError, ErrorCode};
use serde::Deserialize;
use std::fmt;

mod account_access;
mod credential_row;
mod environment_display;
mod invitation;
mod mesh_network;
mod profile_delivery;

pub use account_access::{
    AccountAccessView, AccountDeletionOffer, AccountOrganizationView, AccountRateLimitOverrideView,
    LinkedIdentityView,
};
pub use invitation::{
    InvitationOpenSubmission, InvitationPageView, InvitationState, InvitationView,
};
pub use mesh_network::EnvironmentMeshNetworkView;
pub use profile_delivery::{ProfileDeliveryView, edit_reach};

#[derive(Default, Deserialize)]
pub struct AuthQuery {
    #[serde(default, rename = "authRequestID")]
    pub auth_request_id: String,
    #[serde(default)]
    pub return_to: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub user_code: String,
    /// A fixed code the IdP sends a failed provider sign-in back with.
    #[serde(default)]
    pub oauth_error: String,
    /// A fixed code the IdP sends a provider sign-in back with when it needs
    /// the person's attention but did not fail (`link_sent`).
    #[serde(default)]
    pub oauth_notice: String,
    /// The provider an `oauth_notice` names (`github` or `google`).
    #[serde(default)]
    pub provider: String,
    /// Optional plan choice carried from `/pricing` (`pro`, `max`, `payg`).
    #[serde(default)]
    pub plan: String,
}

impl fmt::Debug for AuthQuery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthQuery")
            .field("auth_request_id", &redacted(&self.auth_request_id))
            .field("return_to", &redacted(&self.return_to))
            .field("token", &redacted(&self.token))
            .field("user_code", &redacted(&self.user_code))
            .field("oauth_error", &self.oauth_error)
            .field("oauth_notice", &self.oauth_notice)
            .field("provider", &self.provider)
            .field("plan", &self.plan)
            .finish()
    }
}

/// A "Continue with …" link on the sign-in and sign-up pages. It is a plain
/// link (`GET`) to the IdP's start endpoint, so the page's
/// `form-action 'self'` policy is unchanged.
pub struct OAuthProviderLink {
    pub label: &'static str,
    /// The `icons-v2.svg` symbol.
    pub icon: &'static str,
    pub href: String,
}

#[derive(Deserialize)]
pub struct AuthFormSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub confirm_password: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub invite_code: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default, rename = "cf-turnstile-response")]
    pub turnstile_response: String,
    #[serde(default)]
    pub code: String,
    #[serde(default, rename = "authRequestID")]
    pub auth_request_id: String,
    #[serde(default)]
    pub return_to: String,
    /// Sign-up from an invitation (#3840): its hand-off token, only ever in
    /// a POST body, and the invited address, masked.
    #[serde(default)]
    pub invitation_token: String,
    #[serde(default)]
    pub email_hint: String,
}

impl fmt::Debug for AuthFormSubmission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthFormSubmission")
            .field("csrf", &redacted(&self.csrf))
            .field("email", &redacted(&self.email))
            .field("password", &redacted(&self.password))
            .field("confirm_password", &redacted(&self.confirm_password))
            .field("name", &redacted(&self.name))
            .field("invite_code", &redacted(&self.invite_code))
            .field("reason", &redacted(&self.reason))
            .field("turnstile_response", &redacted(&self.turnstile_response))
            .field("code", &redacted(&self.code))
            .field("auth_request_id", &redacted(&self.auth_request_id))
            .field("return_to", &redacted(&self.return_to))
            .field("invitation_token", &redacted(&self.invitation_token))
            .field("email_hint", &redacted(&self.email_hint))
            .finish()
    }
}

pub struct AuthFormView {
    pub title: &'static str,
    pub description: &'static str,
    pub action: &'static str,
    pub submit_label: &'static str,
    pub error: String,
    /// A fixed, non-error message shown above the form.
    pub notice: &'static str,
    /// The single-use token the notice's "Resend verification email" button
    /// posts; empty for no button. It lives only in this form, never a URL.
    pub resend_token: String,
    pub csrf_token: String,
    pub auth_request_id: String,
    pub return_to: String,
    pub show_email: bool,
    pub show_password: bool,
    pub new_password: bool,
    pub show_confirm_password: bool,
    pub show_name: bool,
    pub show_invite_code: bool,
    pub show_reason: bool,
    /// Sign-up admits everyone (`IDP_SIGNUP=open`): the page creates an account
    /// rather than requesting access.
    pub open_signup: bool,
    pub turnstile_site_key: String,
    pub show_totp_code: bool,
    pub forgot_password_link: bool,
    /// Sign-in that finishes at the private-preview handoff; switches fixed copy only.
    pub preview_sign_in: bool,
    pub secondary_label: &'static str,
    pub secondary_url: String,
    /// The configured providers' buttons; empty hides the group.
    pub oauth_providers: Vec<OAuthProviderLink>,
    /// On `/signup/complete`: the provider and the email it verified. On
    /// `/login/link`: the provider and its account (GitHub login or Google
    /// email) the confirmation would connect.
    pub identity_provider: &'static str,
    pub identity_account: String,
    /// Sign-up from an invitation (#3840): the token for a hidden field and
    /// the invited address, masked, for a hint. The person types the address.
    pub invitation_token: String,
    pub invitation_email: String,
    /// On an invite-only server the IdP admits the invitation's sign-up with
    /// no Turnstile, reason or invite code (#4121).
    pub invited: bool,
    pub i18n: crate::i18n::I18n,
}

impl fmt::Debug for AuthFormView {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthFormView")
            .field("title", &self.title)
            .field("action", &self.action)
            .field("error", &self.error)
            .field("csrf_token", &redacted(&self.csrf_token))
            .field("auth_request_id", &redacted(&self.auth_request_id))
            .field("return_to", &redacted(&self.return_to))
            .field("invitation_token", &redacted(&self.invitation_token))
            .finish_non_exhaustive()
    }
}

pub struct TwoFactorRecoveryView {
    pub return_to: String,
    pub backup_codes: Vec<String>,
}

impl fmt::Debug for TwoFactorRecoveryView {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TwoFactorRecoveryView")
            .field("return_to", &redacted(&self.return_to))
            .field("backup_code_count", &self.backup_codes.len())
            .finish()
    }
}

pub struct DevicePageView {
    pub user_code_slots: [String; 8],
    pub csrf_token: String,
    pub error: String,
    pub approved: bool,
}

impl fmt::Debug for DevicePageView {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DevicePageView")
            .field("user_code_slots", &"[REDACTED]")
            .field("csrf_token", &redacted(&self.csrf_token))
            .field("error", &self.error)
            .field("approved", &self.approved)
            .finish()
    }
}

#[derive(Deserialize)]
pub struct CsrfSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
}

impl fmt::Debug for CsrfSubmission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CsrfSubmission")
            .field("csrf", &redacted(&self.csrf))
            .finish()
    }
}

#[derive(Deserialize)]
pub struct DeviceSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub user_code_1: String,
    pub user_code_2: String,
    pub user_code_3: String,
    pub user_code_4: String,
    pub user_code_5: String,
    pub user_code_6: String,
    pub user_code_7: String,
    pub user_code_8: String,
}

impl DeviceSubmission {
    pub fn user_code(&self) -> String {
        [
            self.user_code_1.as_str(),
            self.user_code_2.as_str(),
            self.user_code_3.as_str(),
            self.user_code_4.as_str(),
            self.user_code_5.as_str(),
            self.user_code_6.as_str(),
            self.user_code_7.as_str(),
            self.user_code_8.as_str(),
        ]
        .concat()
    }
}

impl fmt::Debug for DeviceSubmission {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceSubmission")
            .field("csrf", &redacted(&self.csrf))
            .field("user_code", &"[REDACTED]")
            .finish()
    }
}

fn redacted(value: &str) -> Option<&'static str> {
    (!value.is_empty()).then_some("[REDACTED]")
}

#[derive(Debug, Deserialize)]
pub struct GitIdentitySubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub git_name: String,
    pub git_email: String,
}

#[derive(Debug, Default)]
pub struct SettingsData {
    pub git_identity_available: bool,
    pub git_name: String,
    pub git_email: String,
}

#[derive(Default)]
pub struct SettingsPageView {
    pub account_id: String,
    pub account_name: String,
    pub account_email: String,
    pub email_verified: bool,
    pub marketing_opt_in: bool,
    pub email_preferences_message: String,
    pub email_preferences_error: String,
    pub account_created: String,
    pub two_factor_enabled: bool,
    pub sessions_available: bool,
    pub current_session_id: String,
    pub current_session_expiry: String,
    pub sessions: Vec<AccountSessionRowView>,
    // The current session is one of the listed rows, so its row owns sign-out.
    pub current_session_listed: bool,
    // A later page of sessions links back to the first.
    pub later_sessions_page: bool,
    pub next_sessions_url: String,
    pub first_sessions_url: String,
    pub csrf_token: String,
    pub message: String,
    pub error: String,
    /// The outcome of sending a verification email, shown in Account details.
    pub account_message: String,
    pub account_error: String,
    /// An alert in the Security card that belongs to no dialog.
    pub security_error: String,
    /// A confirmed replacement revoked every listed session, including the one
    /// the page was read with, so the list is withheld until the next load.
    pub sessions_replaced: bool,
    pub two_factor: TwoFactorDialogView,
    pub sign_in_methods: SignInMethodsView,
    pub native_sign_ins: NativeSignInsView,
    /// The organizations the account belongs to (#4519), and whether they
    /// could be read; with the outcome of leaving one.
    pub organizations: Vec<OrganizationRow>,
    pub organizations_available: bool,
    pub organizations_message: String,
    pub organizations_error: String,
}

/// The Account page's Sign-in methods card: the password and each configured
/// provider.
#[derive(Default)]
pub struct SignInMethodsView {
    /// The IdP answered; otherwise only a warning is shown.
    pub available: bool,
    pub password: bool,
    pub providers: Vec<SignInProviderView>,
    pub message: String,
    pub error: String,
    /// The Add a password dialog opens with the page (#4528).
    pub add_password_open: bool,
    pub add_password_error: String,
    /// The dialog's error is that this session must sign in again.
    pub reauthenticate: bool,
}

pub struct SignInProviderView {
    /// `github` or `google`: the form value and the row's id.
    pub provider: &'static str,
    /// "GitHub" or "Google".
    pub label: &'static str,
    pub connected: bool,
    /// The provider account it was connected as, when known.
    pub account: String,
    pub connected_at: String,
    /// Another way to sign in remains without this provider.
    pub can_disconnect: bool,
}

/// The open two-factor dialog and the one-time values it shows. The setup key,
/// QR code and recovery codes exist only in the POST response that created
/// them; nothing here implements `Debug`.
#[derive(Default)]
pub struct TwoFactorDialogView {
    pub active: &'static str,
    pub error: String,
    pub replacement_id: String,
    pub qr_svg: String,
    pub setup_key: String,
    pub expires: String,
    pub backup_codes: Vec<String>,
}

/// The page that confirms deleting the account (#3679), or refuses it while
/// the account is the only owner of an organization with other members.
#[derive(Default)]
pub struct AccountDeletionPageView {
    pub account_id: String,
    pub email: String,
    /// The email as an exact-match HTML `pattern`.
    pub email_pattern: String,
    pub csrf_token: String,
    pub personal: Vec<AccountDeletionOrganizationView>,
    pub shared: Vec<AccountDeletionOrganizationView>,
    pub blocking: Vec<AccountDeletionOrganizationView>,
    pub error: String,
}

pub struct AccountDeletionOrganizationView {
    pub name: String,
    pub url: String,
    pub detail: String,
}

/// An admin's confirmation page for deleting someone else's account (#4541):
/// what goes, what stands in the way, and the form.
#[derive(Default)]
pub struct AdminAccountDeletionView {
    pub user_id: String,
    pub email: String,
    /// The email as an exact-match HTML `pattern`.
    pub email_pattern: String,
    /// What the admin typed, kept when the page comes back with an error.
    pub confirm_email: String,
    pub csrf_token: String,
    /// Organizations deleted with the account, each with its sandboxes.
    pub personal: Vec<DeletedOrganizationView>,
    /// Organizations the account leaves.
    pub shared: Vec<String>,
    /// Organizations to transfer or delete first.
    pub blocking: Vec<String>,
    pub is_admin: bool,
    pub deletion_running: bool,
    pub error: String,
}

impl AdminAccountDeletionView {
    /// An admin account or a blocking organization disables the form.
    pub fn refused(&self) -> bool {
        self.is_admin || !self.blocking.is_empty()
    }
}

pub struct DeletedOrganizationView {
    pub name: String,
    pub detail: String,
}

#[derive(Default)]
pub struct AccountSessionRowView {
    pub id: String,
    pub created: String,
    pub expires: String,
    pub current: bool,
}

#[derive(Default)]
pub struct NativeSignInsView {
    pub available: bool,
    pub sign_ins: Vec<AccountNativeSignInRowView>,
    pub later_page: bool,
    pub first_page_url: String,
    pub next_page_url: String,
    pub message: String,
    pub error: String,
}

#[derive(Default)]
pub struct AccountNativeSignInRowView {
    pub id: String,
    pub client_label: String,
    pub created: String,
    pub last_used: String,
    pub expires: String,
    pub active_user_tokens: i64,
}

#[derive(Default)]
pub struct AdminAccountSignInsView {
    pub user_id: String,
    pub available: bool,
    pub sign_ins: Vec<AccountNativeSignInRowView>,
    pub later_page: bool,
    pub first_page_url: String,
    pub next_page_url: String,
    pub csrf_token: String,
    pub message: String,
    pub error: String,
}

#[derive(Clone, Debug)]
pub struct CredentialChoiceView {
    pub id: String,
    pub name: String,
    pub status: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub struct CredentialChoicesView {
    pub codex: Vec<CredentialChoiceView>,
    pub openai: Vec<CredentialChoiceView>,
    pub anthropic: Vec<CredentialChoiceView>,
    pub gemini: Vec<CredentialChoiceView>,
    pub amp: Vec<CredentialChoiceView>,
    pub kimi: Vec<CredentialChoiceView>,
    pub zai: Vec<CredentialChoiceView>,
    pub antigravity: Vec<CredentialChoiceView>,
    pub gmail: Vec<CredentialChoiceView>,
    pub slack: Vec<CredentialChoiceView>,
    pub messaging: Vec<CredentialChoiceView>,
    pub notion: Vec<CredentialChoiceView>,
    pub ssh: Vec<CredentialChoiceView>,
    pub registries: Vec<CredentialChoiceView>,
    pub bound_tokens: Vec<CredentialChoiceView>,
}

#[derive(Clone, Debug)]
pub struct CredentialRowView {
    pub id: String,
    pub name: String,
    /// The registry type's label, such as "Claude (token)".
    pub kind: &'static str,
    pub account_hint: String,
    pub status: &'static str,
    pub status_tone: &'static str,
    pub expires: String,
    pub generation: u64,
    pub ssh_public_key: String,
    pub ssh_fingerprint: String,
    pub public_key_id: String,
    pub api_key: bool,
    /// A generic host-bound token credential (`header` or `basic`), editable
    /// and rotatable in place while preserving existing profile bindings.
    pub bound_token: bool,
    /// Non-secret binding fields for pre-populating the Edit dialog on a
    /// host-bound credential row. Never holds secret token material.
    pub bound_edit: Option<BoundCredentialEditView>,
    pub oauth: bool,
    /// A Claude subscription token, replaced by pasting a new token.
    pub subscription_token: bool,
    /// A Claude sign-in, reconnected by signing in again.
    pub claude_sign_in: bool,
    /// An Antigravity sign-in, reconnected by signing in with Google again.
    pub antigravity_sign_in: bool,
    /// A rotating OAuth refresh failed, or a Claude subscription token was
    /// refused or expired; only the owner's Reconnect or Replace restores it.
    pub reconnect_needed: bool,
    pub revoked: bool,
    pub oauth_provider: &'static str,
    /// Names of profiles whose current revision selects this credential.
    pub used_by_profiles: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CredentialProfileEntryView {
    pub slot: &'static str,
    pub credential: String,
    pub status: &'static str,
    pub status_tone: &'static str,
}

#[derive(Clone, Debug)]
pub struct CredentialProfileRowView {
    pub id: String,
    pub name: String,
    pub revision: u64,
    pub is_default: bool,
    pub entries: Vec<CredentialProfileEntryView>,
    /// This revision's capabilities that the broker withholds now.
    pub attention: Vec<CredentialAttentionView>,
    pub codex: String,
    pub openai: String,
    pub anthropic: String,
    pub gemini: String,
    pub amp: String,
    pub kimi: String,
    pub zai: String,
    pub antigravity: String,
    pub gmail: String,
    pub slack: String,
    pub messaging: String,
    pub notion: String,
    pub ssh: String,
    pub registries: Vec<String>,
    pub bound_tokens: Vec<String>,
}

impl CredentialProfileRowView {
    pub fn has_registry(&self, id: &str) -> bool {
        self.registries.iter().any(|item| item == id)
    }

    pub fn has_bound_token(&self, id: &str) -> bool {
        self.bound_tokens.iter().any(|item| item == id)
    }
}

/// One capability a credential withholds, and where it is put right.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CredentialAttentionView {
    /// In the broker's words: "Codex needs Reconnect", "OpenAI API key needs
    /// replacing".
    pub notice: &'static str,
    /// The Credentials page dialog that resolves it for this credential, or
    /// empty when the page has none and the notice links to the list.
    pub dialog: String,
}

impl CredentialAttentionView {
    pub fn href(&self) -> String {
        credential_settings_href("", &self.dialog)
    }
}

/// The Credentials page, opening `dialog` on arrival, or the list when
/// `dialog` is empty. `creation_draft_parameter` is a Create draft's
/// `creation_draft=<id>` (see
/// [`EnvironmentCreateFormView::creation_draft_parameter`]), kept so the page
/// offers "Return to Create Sandbox". The page opens only a dialog its
/// `approved_dialog` allows for the viewer's current credentials; any other
/// id lands on the list.
pub fn credential_settings_href(creation_draft_parameter: &str, dialog: &str) -> String {
    // Dialog ids are fixed names or `credential-<uuid>-<action>`; anything
    // else would need escaping in the query and the fragment, so it is dropped.
    let dialog = if dialog
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        dialog
    } else {
        ""
    };
    let mut href = String::from("/settings/credentials/");
    let mut separator = '?';
    for (key, value) in [("", creation_draft_parameter), ("dialog=", dialog)] {
        if !value.is_empty() {
            href.push(separator);
            href.push_str(key);
            href.push_str(value);
            separator = '&';
        }
    }
    if !dialog.is_empty() {
        href.push('#');
        href.push_str(dialog);
    }
    href
}

#[cfg(test)]
mod credential_settings_href_tests {
    use super::{CredentialAttentionView, credential_settings_href};

    const DRAFT: &str = "creation_draft=00000000-0000-4000-8000-000000000003";
    const RECONNECT: &str = "credential-00000000-0000-4000-8000-000000000007-reconnect";

    #[test]
    fn names_the_dialog_in_the_query_and_the_fragment_and_keeps_the_draft() {
        assert_eq!(credential_settings_href("", ""), "/settings/credentials/");
        assert_eq!(
            credential_settings_href(DRAFT, ""),
            format!("/settings/credentials/?{DRAFT}")
        );
        assert_eq!(
            credential_settings_href(DRAFT, "connect-github"),
            format!("/settings/credentials/?{DRAFT}&dialog=connect-github#connect-github")
        );
        assert_eq!(
            credential_settings_href("", RECONNECT),
            format!("/settings/credentials/?dialog={RECONNECT}#{RECONNECT}")
        );
    }

    #[test]
    fn a_dialog_that_is_not_an_id_links_to_the_list() {
        for dialog in ["connect-github&org=other", "x#y", "Connect-GitHub", "a b"] {
            assert_eq!(
                credential_settings_href(DRAFT, dialog),
                format!("/settings/credentials/?{DRAFT}")
            );
        }
    }

    #[test]
    fn an_attention_notice_links_to_its_dialog_or_the_list() {
        let notice = |dialog: &str| CredentialAttentionView {
            notice: "Codex needs Reconnect",
            dialog: dialog.into(),
        };
        assert_eq!(
            notice(RECONNECT).href(),
            format!("/settings/credentials/?dialog={RECONNECT}#{RECONNECT}")
        );
        assert_eq!(notice("").href(), "/settings/credentials/");
    }
}

pub struct CredentialSettingsView {
    /// The Claude sign-in dialog shows its code field (#4935), with Claude's
    /// authorize page when the sign-in has just started.
    pub claude_sign_in_code: bool,
    pub claude_sign_in_url: String,
    /// The Antigravity sign-in dialog shows its callback/code field (#6555),
    /// with Google's authorize page when the sign-in has just started.
    pub antigravity_sign_in_code: bool,
    pub antigravity_sign_in_url: String,
    pub navigation_query: String,
    pub creation_return_url: String,
    pub git_identity: SettingsData,
    pub git_identity_feedback: bool,
    pub active_dialog: String,
    pub github_install_url: String,
    /// True when the `#connect-github` dialog reopened after a post-install
    /// `CREDENTIAL_GITHUB_INSTALLATION_REQUIRED` refusal or pending approval
    /// request, promoting **Install GitHub App** to the primary action (#6987).
    pub github_installation_required: bool,
    pub credentials: Vec<CredentialRowView>,
    pub profiles: Vec<CredentialProfileRowView>,
    pub choices: CredentialChoicesView,
    pub csrf_token: String,
    pub message: String,
    pub error: String,
    /// The credential name a failed addition keeps for its reopened dialog.
    /// No secret field has a retained value; those always render empty.
    pub retained_name: String,
    /// Non-secret fields kept when the Add container registry dialog reopens
    /// after a validation or service rejection. The password/access token is
    /// never stored here and always renders empty.
    pub retained_registry: RetainedRegistryForm,
    /// Non-secret fields kept when the Add host-bound token dialog reopens
    /// after a validation or service rejection. The token value is never stored
    /// here and always renders empty.
    pub retained_bound: RetainedBoundForm,
    /// The person's GitHub connection may have installations that have not yet
    /// granted what Codewire needs (#2712): the page asks for the notice after
    /// it has loaded, so GitHub never holds the page up (#5206).
    pub github_notice_deferred: bool,
    /// Active tab on Settings → Credentials (`"credentials"` or `"profiles"`).
    pub active_tab: String,
    /// Active text-first Sendblue pairing step rendered inside `#connect-sendblue`.
    pub sendblue_pairing: Option<SendbluePairingView>,
}

/// Non-secret display state for an active Sendblue phone pairing step (#6875).
/// Authoritative ownership verification is enforced server-side in orchestration.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SendbluePairingView {
    pub pairing_id: String,
    pub code: String,
    pub sendblue_number: String,
    pub phone_number: String,
    pub credential_name: String,
}

/// Format an E.164 phone number for human display.
///
/// NANP 11-digit `+1XXXXXXXXXX` numbers render as `+1 (XXX) XXX-XXXX` (for
/// example `+1 (555) 123-4567`). Non-NANP numbers are returned as-is.
pub fn format_phone_for_display(e164: &str) -> String {
    let trimmed = e164.trim();
    if let Some(rest) = trimmed.strip_prefix("+1")
        && rest.len() == 10
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return format!("+1 ({}) {}-{}", &rest[0..3], &rest[3..6], &rest[6..10]);
    }
    trimmed.to_owned()
}

impl SendbluePairingView {
    pub fn sms_href(&self) -> String {
        format!("sms:{}?&body={}", self.sendblue_number, self.code)
    }

    pub fn display_sendblue_number(&self) -> String {
        format_phone_for_display(&self.sendblue_number)
    }

    pub fn display_phone_number(&self) -> String {
        format_phone_for_display(&self.phone_number)
    }
}

/// Non-secret values retained across a rejected container registry submission.
/// Deliberately omits the password/access token so write-only secret material
/// can never enter a rendered page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetainedRegistryForm {
    pub preset: String,
    pub username: String,
    pub registry_hosts: String,
    pub token_endpoint: String,
    pub expiration_utc: String,
}

/// Non-secret values retained across a rejected host-bound token submission.
/// Deliberately omits the token value so write-only secret material can never
/// enter a rendered page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RetainedBoundForm {
    pub presentation: String,
    pub hosts: String,
    pub headers: String,
    pub scheme: String,
    pub env_var: String,
    pub prefix: String,
    pub username: String,
    pub expiration_utc: String,
}

/// Non-secret binding fields used to pre-populate the Edit dialog for an
/// existing host-bound token credential. Never holds secret token material.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BoundCredentialEditView {
    pub presentation: String,
    pub hosts: String,
    pub headers: String,
    pub scheme: String,
    pub env_var: String,
    pub prefix: String,
    pub username: String,
    pub expiration_utc: String,
}

/// One installation still short of the permissions Codewire needs: its login
/// and its GitHub settings page, built from validated parts. The page is
/// empty for an enterprise, which accepts in its own settings.
pub struct GithubAcceptView {
    pub account: String,
    pub url: String,
}

impl CredentialSettingsView {
    /// The retained name, only inside the dialog whose addition failed.
    pub fn retained_name_for(&self, dialog: &str) -> &str {
        if self.active_dialog == dialog {
            &self.retained_name
        } else {
            ""
        }
    }

    /// Selected container registry preset for `#add-registry` (`docker-hub`,
    /// `ghcr`, or `custom`), defaulting to `docker-hub`.
    pub fn retained_registry_preset(&self) -> &str {
        if self.active_dialog == "add-registry"
            && matches!(
                self.retained_registry.preset.as_str(),
                "docker-hub" | "ghcr" | "custom"
            )
        {
            &self.retained_registry.preset
        } else {
            "docker-hub"
        }
    }

    pub fn retained_registry_username(&self) -> &str {
        if self.active_dialog == "add-registry" {
            &self.retained_registry.username
        } else {
            ""
        }
    }

    pub fn retained_registry_hosts(&self) -> &str {
        if self.active_dialog == "add-registry" {
            &self.retained_registry.registry_hosts
        } else {
            ""
        }
    }

    pub fn retained_registry_token_endpoint(&self) -> &str {
        if self.active_dialog == "add-registry" {
            &self.retained_registry.token_endpoint
        } else {
            ""
        }
    }

    pub fn retained_registry_expiration_utc(&self) -> &str {
        if self.active_dialog == "add-registry" {
            &self.retained_registry.expiration_utc
        } else {
            ""
        }
    }

    /// Selected presentation for `#add-bound` (`header` or `basic`), defaulting
    /// to `header`.
    pub fn retained_bound_presentation(&self) -> &str {
        if self.active_dialog == "add-bound"
            && matches!(
                self.retained_bound.presentation.as_str(),
                "header" | "basic"
            )
        {
            &self.retained_bound.presentation
        } else {
            "header"
        }
    }

    pub fn retained_bound_hosts(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.hosts
        } else {
            ""
        }
    }

    pub fn retained_bound_headers(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.headers
        } else {
            ""
        }
    }

    pub fn retained_bound_scheme(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.scheme
        } else {
            ""
        }
    }

    pub fn retained_bound_env_var(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.env_var
        } else {
            ""
        }
    }

    pub fn retained_bound_prefix(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.prefix
        } else {
            ""
        }
    }

    pub fn retained_bound_username(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.username
        } else {
            ""
        }
    }

    pub fn retained_bound_expiration_utc(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.expiration_utc
        } else {
            ""
        }
    }

    fn is_active_bound_edit(&self, credential: &CredentialRowView) -> bool {
        self.active_dialog == format!("credential-{}-edit", credential.id) && !self.error.is_empty()
    }

    pub fn edit_bound_name<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
        if self.is_active_bound_edit(credential) {
            &self.retained_name
        } else {
            &credential.name
        }
    }

    pub fn edit_bound_presentation<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
        if self.is_active_bound_edit(credential)
            && matches!(
                self.retained_bound.presentation.as_str(),
                "header" | "basic"
            )
        {
            &self.retained_bound.presentation
        } else if let Some(edit) = credential.bound_edit.as_ref()
            && matches!(edit.presentation.as_str(), "header" | "basic")
        {
            &edit.presentation
        } else {
            "header"
        }
    }

    pub fn edit_bound_hosts<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
        if self.is_active_bound_edit(credential) {
            &self.retained_bound.hosts
        } else {
            credential
                .bound_edit
                .as_ref()
                .map(|edit| edit.hosts.as_str())
                .unwrap_or("")
        }
    }

    pub fn edit_bound_headers<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
        if self.is_active_bound_edit(credential) {
            &self.retained_bound.headers
        } else {
            credential
                .bound_edit
                .as_ref()
                .map(|edit| edit.headers.as_str())
                .unwrap_or("")
        }
    }

    pub fn edit_bound_scheme<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
        if self.is_active_bound_edit(credential) {
            &self.retained_bound.scheme
        } else {
            credential
                .bound_edit
                .as_ref()
                .map(|edit| edit.scheme.as_str())
                .unwrap_or("")
        }
    }

    pub fn edit_bound_env_var<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
        if self.is_active_bound_edit(credential) {
            &self.retained_bound.env_var
        } else {
            credential
                .bound_edit
                .as_ref()
                .map(|edit| edit.env_var.as_str())
                .unwrap_or("")
        }
    }

    pub fn edit_bound_prefix<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
        if self.is_active_bound_edit(credential) {
            &self.retained_bound.prefix
        } else {
            credential
                .bound_edit
                .as_ref()
                .map(|edit| edit.prefix.as_str())
                .unwrap_or("")
        }
    }

    pub fn edit_bound_username<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
        if self.is_active_bound_edit(credential) {
            &self.retained_bound.username
        } else {
            credential
                .bound_edit
                .as_ref()
                .map(|edit| edit.username.as_str())
                .unwrap_or("")
        }
    }

    pub fn edit_bound_expiration_utc<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
        if self.is_active_bound_edit(credential) {
            &self.retained_bound.expiration_utc
        } else {
            credential
                .bound_edit
                .as_ref()
                .map(|edit| edit.expiration_utc.as_str())
                .unwrap_or("")
        }
    }

    /// The exact Create draft this page returns to, carried by the GET forms
    /// that open a dialog without scripting.
    pub fn creation_draft(&self) -> String {
        url::form_urlencoded::parse(self.navigation_query.trim_start_matches('?').as_bytes())
            .find(|(name, _)| name == "creation_draft")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default()
    }

    pub fn is_profiles_tab(&self) -> bool {
        self.active_tab == "profiles"
    }

    /// URL for the Credentials tab, preserving `org` and `creation_draft`.
    pub fn credentials_tab_url(&self) -> String {
        let mut params = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in
            url::form_urlencoded::parse(self.navigation_query.trim_start_matches('?').as_bytes())
        {
            if k != "tab" {
                params.append_pair(&k, &v);
            }
        }
        let q = params.finish();
        if q.is_empty() {
            "/settings/credentials/".to_owned()
        } else {
            format!("/settings/credentials/?{q}")
        }
    }

    /// URL for the Profiles tab, preserving `org` and `creation_draft`.
    pub fn profiles_tab_url(&self) -> String {
        let mut params = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in
            url::form_urlencoded::parse(self.navigation_query.trim_start_matches('?').as_bytes())
        {
            if k != "tab" {
                params.append_pair(&k, &v);
            }
        }
        params.append_pair("tab", "profiles");
        format!("/settings/credentials/?{}", params.finish())
    }

    /// Credentials belonging to one of the 4 UI sections (`"ai-providers"`,
    /// `"git-infra"`, `"bound-tokens"`, `"connected-apps"`).
    pub fn credentials_in_group(&self, group: &str) -> Vec<&CredentialRowView> {
        self.credentials
            .iter()
            .filter(|credential| credential.category() == group)
            .collect()
    }

    pub fn has_github_connections(&self) -> bool {
        self.github_connection().is_some()
    }

    pub fn github_connection(&self) -> Option<&CredentialRowView> {
        self.credentials
            .iter()
            .find(|credential| credential.oauth_provider == "github")
    }
}

impl fmt::Debug for CredentialSettingsView {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialSettingsView")
            .field("credential_count", &self.credentials.len())
            .field("profile_count", &self.profiles.len())
            .field("csrf_token", &redacted(&self.csrf_token))
            .field("message", &self.message)
            .field("error", &self.error)
            .field("has_retained_name", &!self.retained_name.is_empty())
            .finish()
    }
}

#[derive(Deserialize)]
pub struct CredentialProfileCreateSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub name: String,
    #[serde(default)]
    pub codex: String,
    #[serde(default)]
    pub openai: String,
    #[serde(default)]
    pub anthropic: String,
    #[serde(default)]
    pub gemini: String,
    #[serde(default)]
    pub amp: String,
    #[serde(default)]
    pub kimi: String,
    #[serde(default)]
    pub zai: String,
    #[serde(default)]
    pub antigravity: String,
    #[serde(default)]
    pub gmail: String,
    #[serde(default)]
    pub slack: String,
    #[serde(default)]
    pub messaging: String,
    #[serde(default)]
    pub notion: String,
    #[serde(default)]
    pub ssh: String,
    #[serde(default)]
    pub registries: Vec<String>,
    #[serde(default)]
    pub bound_tokens: Vec<String>,
}

#[derive(Deserialize)]
pub struct CredentialProfileUpdateSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub profile_id: String,
    pub expected_revision: u64,
    #[serde(default)]
    pub codex: String,
    #[serde(default)]
    pub openai: String,
    #[serde(default)]
    pub anthropic: String,
    #[serde(default)]
    pub gemini: Option<String>,
    #[serde(default)]
    pub amp: Option<String>,
    #[serde(default)]
    pub kimi: Option<String>,
    #[serde(default)]
    pub zai: Option<String>,
    #[serde(default)]
    pub antigravity: Option<String>,
    #[serde(default)]
    pub gmail: Option<String>,
    #[serde(default)]
    pub slack: Option<String>,
    #[serde(default)]
    pub messaging: Option<String>,
    #[serde(default)]
    pub notion: Option<String>,
    #[serde(default)]
    pub ssh: String,
    #[serde(default)]
    pub registries: Option<Vec<String>>,
    #[serde(default)]
    pub bound_tokens: Option<Vec<String>>,
    /// The environments a confirmation dialog listed, space-separated;
    /// absent from the edit itself (#6339).
    #[serde(default)]
    pub confirmed_environments: Option<String>,
}

#[derive(Deserialize)]
pub struct CredentialProfileRenameSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub profile_id: String,
    pub expected_revision: u64,
    pub expected_name: String,
    pub name: String,
}

#[derive(Deserialize)]
pub struct CredentialProfileDeleteSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub profile_id: String,
    pub expected_revision: u64,
}

#[derive(Deserialize)]
pub struct CredentialProfileDefaultSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub profile_id: String,
}

// Deliberately not Debug: submitted API-key material must not enter derived
// diagnostics or a retained form model.
#[derive(Deserialize)]
pub struct CredentialApiKeySubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub provider: String,
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub expiration_utc: String,
}

// Deliberately not Debug: submitted registry password/token material must not
// enter derived diagnostics or a retained form model.
#[derive(Deserialize)]
pub struct CredentialRegistrySubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    #[serde(default)]
    pub preset: String,
    pub name: String,
    #[serde(default)]
    pub registry_hosts: String,
    pub username: String,
    #[serde(default)]
    pub token_endpoint: String,
    pub password: String,
    #[serde(default)]
    pub expiration_utc: String,
}

// Deliberately not Debug: submitted host-bound token material must not enter
// derived diagnostics or a retained form model.
#[derive(Deserialize)]
pub struct CredentialBoundSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub name: String,
    #[serde(default)]
    pub presentation: String,
    #[serde(default)]
    pub hosts: String,
    #[serde(default)]
    pub headers: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub env_var: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub username: String,
    pub token: String,
    #[serde(default)]
    pub expiration_utc: String,
}

// Deliberately not Debug: submitted replacement token material must not enter
// derived diagnostics or a retained form model.
#[derive(Deserialize)]
pub struct CredentialBoundEditSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub credential_id: String,
    pub expected_revocation_generation: u64,
    pub name: String,
    #[serde(default)]
    pub presentation: String,
    #[serde(default)]
    pub hosts: String,
    #[serde(default)]
    pub headers: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub env_var: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub token: String,
    #[serde(default)]
    pub expiration_utc: String,
}

#[derive(Deserialize)]
pub struct CredentialSshGenerateSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub name: String,
    #[serde(default)]
    pub expiration_utc: String,
}

// Deliberately not Debug: private key and passphrase are write-only inputs.
#[derive(Deserialize)]
pub struct CredentialSshImportSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub name: String,
    pub private_key: String,
    #[serde(default)]
    pub passphrase: String,
    #[serde(default)]
    pub expiration_utc: String,
}

#[derive(Deserialize)]
pub struct CredentialRenameSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub credential_id: String,
    pub expected_revocation_generation: u64,
    pub expected_name: String,
    pub name: String,
}

// Deliberately not Debug: a pasted Claude subscription token is write-only.
// Both replacement fields are present together to replace an exact token.
#[derive(Deserialize)]
pub struct CredentialSubscriptionTokenSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub name: String,
    pub token: String,
    #[serde(default)]
    pub credential_id: String,
    #[serde(default)]
    pub expected_revocation_generation: Option<u64>,
}

// Deliberately not Debug: replacement API-key material is write-only.
#[derive(Deserialize)]
pub struct CredentialRotateSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub credential_id: String,
    pub expected_revocation_generation: u64,
    pub value: String,
    #[serde(default)]
    pub expiration_utc: String,
}

#[derive(Deserialize)]
pub struct CredentialRevisionSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub credential_id: String,
    pub expected_revocation_generation: u64,
}

// Deliberately not Debug: the stream may expose a one-time device code only in
// its no-store response, never through a retained submission diagnostic.
#[derive(Deserialize)]
pub struct CredentialOAuthSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub provider: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub credential_id: String,
    #[serde(default)]
    pub expected_revocation_generation: Option<u64>,
    #[serde(default)]
    pub confirm_reconnect: String,
}

// Deliberately not Debug: although this form has no provider material, it
// starts an authorization redirect and carries a session-bound CSRF token.
#[derive(Deserialize)]
pub struct GitHubAppAuthorizationSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    #[serde(default)]
    pub credential_id: String,
    #[serde(default)]
    pub expected_revocation_generation: Option<u64>,
    #[serde(default)]
    pub confirm_reconnect: String,
}

/// The CSRF token rendered into the shared navigation's forms. It is written
/// into HTML but kept out of debug output.
#[derive(Clone, Default)]
pub struct PageCsrfToken(String);

impl PageCsrfToken {
    pub fn from_headers(headers: &axum::http::HeaderMap) -> Self {
        Self(crate::security::page_csrf_token(headers))
    }
}

impl fmt::Display for PageCsrfToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl fmt::Debug for PageCsrfToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&redacted(&self.0), formatter)
    }
}

#[derive(Debug, Default)]
pub struct DashboardView {
    /// The IdP's immutable account ID from this request's session check.
    /// Routes reuse it within the request instead of asking the IdP again.
    pub account_id: String,
    pub user_name: String,
    pub csrf_token: PageCsrfToken,
    pub is_admin: bool,
    pub organizations: Vec<OrganizationRow>,
    pub has_organizations: bool,
    pub organization_navigation_unavailable: bool,
    pub new_organization_url: String,
    pub settings_url: String,
    pub has_selected_organization: bool,
    pub selected_organization_name: String,
    pub selected_organization_slug: String,
    pub selected_organization_url: String,
    /// Caller holds owner or admin role in the selected organization (#7761).
    pub selected_organization_can_admin: bool,
    /// Active organization opted in to Automations (#6750).
    pub selected_organization_automations: bool,
    /// Active organization opted in to Assistant channels (#6875).
    pub selected_organization_assistant_channels: bool,
    /// Active organization opted in to managed Tailscale (#5741).
    pub selected_organization_tailscale: bool,
    /// Active organization opted in to Codewire Artifacts (#8074).
    pub selected_organization_artifacts: bool,
    /// Active organization opted in to the Agent Mesh Inbox & Orbit view.
    pub selected_organization_mesh_inbox: bool,
    /// Active organization opted in to Organization OpenTelemetry export (#8418).
    pub selected_organization_otel_export: bool,
    pub sandboxes: Vec<EnvironmentRow>,
    pub recent_sandboxes: Vec<EnvironmentRow>,
    pub sandbox_rail_available: bool,
    pub sandbox_rail_loading: bool,
    pub sandbox_total: usize,
    pub sandbox_running: usize,
    pub sandbox_stopped: usize,
    pub sandbox_attention: usize,
    pub provisioned_cpu_millicores: i64,
    pub provisioned_memory_mb: i64,
    pub provisioned_disk_gb: i64,
    /// This browser collapsed the desktop sidebar to its rail.
    pub sidebar_collapsed: bool,
    /// The header's Support link (`mailto:`); empty hides the button.
    pub support_mailto: String,
    /// This deployment serves the public Updates page, so the sidebar links it.
    pub updates_enabled: bool,
    /// Currently viewing the signed-in Updates page, so the sidebar marks it active.
    pub updates_active: bool,
    /// Resolved UI locale and translation helper for this request.
    pub i18n: crate::i18n::I18n,
}

impl DashboardView {
    /// The switcher's monogram: the selected organization's first letter.
    pub fn selected_organization_initial(&self) -> String {
        self.selected_organization_name
            .chars()
            .find(|character| character.is_alphanumeric())
            .map_or_else(
                || "·".to_owned(),
                |initial| initial.to_uppercase().collect(),
            )
    }

    /// The account row's monogram: the signed-in user's first letter.
    pub fn user_initial(&self) -> String {
        self.user_name
            .chars()
            .find(|character| character.is_alphanumeric())
            .map_or_else(
                || "·".to_owned(),
                |initial| initial.to_uppercase().collect(),
            )
    }

    /// Unique sorted Mesh network names referenced by Sandboxes in the rail.
    pub fn sidebar_mesh_networks(&self) -> Vec<String> {
        let mut networks: Vec<String> = self
            .sandboxes
            .iter()
            .map(|sb| sb.mesh_network_name().trim())
            .filter(|name| !name.is_empty())
            .map(str::to_owned)
            .collect();
        networks.sort();
        networks.dedup();
        networks
    }

    pub fn selected_organization_plan_key(&self) -> &str {
        if !self.has_selected_organization {
            return "";
        }
        self.organizations
            .iter()
            .find(|org| org.slug == self.selected_organization_slug)
            .map(|org| org.billing_plan.as_str())
            .unwrap_or("")
    }

    pub fn selected_organization_plan_label(&self) -> &'static str {
        match self
            .selected_organization_plan_key()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "payg" => "PAYG",
            "pro" => "Pro",
            "max" => "Max",
            "ultra" => "Ultra",
            _ => "",
        }
    }

    pub fn show_upgrade_plan_menu_item(&self) -> bool {
        self.has_selected_organization
            && self.selected_organization_can_admin
            && matches!(
                self.selected_organization_plan_key()
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "payg" | "pro" | "max"
            )
    }

    pub fn select_organization(
        &mut self,
        organization: &OrganizationContext,
        sandboxes: Vec<EnvironmentRow>,
        rail_available: bool,
    ) {
        self.has_selected_organization = true;
        self.selected_organization_name = organization.name.clone();
        self.selected_organization_slug = organization.slug.clone();
        self.selected_organization_url = organization.environments_url.clone();
        self.selected_organization_can_admin = organization.can_admin;
        self.selected_organization_automations = organization.automations;
        self.selected_organization_assistant_channels = organization.assistant_channels;
        self.selected_organization_tailscale = organization.tailscale;
        self.selected_organization_artifacts = organization.artifacts;
        self.selected_organization_mesh_inbox = organization.mesh_inbox;
        self.selected_organization_otel_export = organization.otel_export;
        self.sandbox_total = sandboxes.len();
        self.sandbox_running = sandboxes
            .iter()
            .filter(|sandbox| sandbox.state == "running")
            .count();
        self.sandbox_stopped = sandboxes
            .iter()
            .filter(|sandbox| sandbox.state == "stopped")
            .count();
        self.sandbox_attention = sandboxes
            .iter()
            .filter(|sandbox| sandbox.state == "error")
            .count();
        self.provisioned_cpu_millicores = sandboxes
            .iter()
            .map(|sandbox| i64::from(sandbox.cpu_millicores))
            .sum();
        self.provisioned_memory_mb = sandboxes
            .iter()
            .map(|sandbox| i64::from(sandbox.memory_mb))
            .sum();
        self.provisioned_disk_gb = sandboxes
            .iter()
            .map(|sandbox| i64::from(sandbox.disk_gb))
            .sum();
        self.recent_sandboxes = sandboxes.iter().take(5).cloned().collect();
        self.sandboxes = sandboxes;
        self.sandbox_rail_available = rail_available;
    }
}

#[derive(Clone, Debug)]
pub struct OrganizationRow {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub role: &'static str,
    pub can_admin: bool,
    pub billing_plan: String,
    pub url: String,
    /// When the user joined, for the account page (#4519); empty if unknown.
    pub joined: String,
    /// The user is its only owner, so cannot leave it.
    pub only_owner: bool,
    /// Agent chat tabs enabled in the Sandbox view (on by default; can be
    /// disabled per organization by a global admin).
    pub agent_chat: bool,
    /// Organization opted in to Automations (#6750).
    pub automations: bool,
    /// Organization opted in to gVisor environments (#6935).
    pub gvisor_environments: bool,
    /// Organization opted in to managed Tailscale (#5741).
    pub tailscale: bool,
    /// Organization is waiting for cloud capacity activation.
    pub cloud_activation_pending: bool,
    /// Organization opted in to Assistant channels (#6875).
    pub assistant_channels: bool,
    /// Organization opted in to Codewire Artifacts (#8074).
    pub artifacts: bool,
    /// Organization opted in to the Agent Mesh Inbox & Orbit view.
    pub mesh_inbox: bool,
    /// Organization opted in to Organization OpenTelemetry export (#8418).
    pub otel_export: bool,
}

impl OrganizationRow {
    /// A readable organization name; an empty name falls back to its slug so
    /// a missing value never renders blank.
    pub fn display_name(&self) -> &str {
        if self.name.trim().is_empty() {
            &self.slug
        } else {
            &self.name
        }
    }
}

#[cfg(test)]
mod organization_row_tests {
    use super::OrganizationRow;

    #[test]
    fn display_name_falls_back_to_the_slug_only_when_the_name_is_empty() {
        let row = |name: &str| OrganizationRow {
            id: "org".into(),
            name: name.into(),
            slug: "alpha-team".into(),
            role: "owner",
            can_admin: true,
            billing_plan: String::new(),
            url: String::new(),
            joined: String::new(),
            only_owner: false,
            agent_chat: false,
            automations: false,
            gvisor_environments: false,
            tailscale: false,
            cloud_activation_pending: false,
            assistant_channels: false,
            artifacts: false,
            mesh_inbox: false,
            otel_export: false,
        };
        assert_eq!(row("Alpha team").display_name(), "Alpha team");
        assert_eq!(row("  ").display_name(), "alpha-team");
        assert_eq!(row("").display_name(), "alpha-team");
    }
}

#[derive(Debug)]
pub struct OrganizationContext {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub can_admin: bool,
    pub agent_chat: bool,
    pub automations: bool,
    pub gvisor_environments: bool,
    pub tailscale: bool,
    pub cloud_activation_pending: bool,
    pub assistant_channels: bool,
    pub artifacts: bool,
    pub mesh_inbox: bool,
    pub otel_export: bool,
    pub environments_url: String,
    pub presets_url: String,
    pub secrets_url: String,
    pub api_keys_url: String,
    pub members_url: String,
    pub billing_url: String,
    pub i18n: crate::i18n::I18n,
}

impl OrganizationContext {
    pub fn from_row(row: &OrganizationRow) -> Self {
        let local_base = format!("/{}", row.slug);
        Self {
            id: row.id.clone(),
            name: row.name.clone(),
            slug: row.slug.clone(),
            can_admin: row.can_admin,
            agent_chat: row.agent_chat,
            automations: row.automations,
            gvisor_environments: row.gvisor_environments,
            tailscale: row.tailscale,
            cloud_activation_pending: row.cloud_activation_pending,
            assistant_channels: row.assistant_channels,
            artifacts: row.artifacts,
            mesh_inbox: row.mesh_inbox,
            otel_export: row.otel_export,
            environments_url: format!("{local_base}/"),
            presets_url: format!("{local_base}/presets/"),
            secrets_url: format!("{local_base}/secrets/"),
            api_keys_url: format!("{local_base}/api-keys/"),
            members_url: format!("{local_base}/members/"),
            billing_url: format!("{local_base}/billing/"),
            i18n: crate::i18n::I18n::default(),
        }
    }

    pub fn with_i18n(mut self, i18n: crate::i18n::I18n) -> Self {
        self.i18n = i18n;
        self
    }
}

#[derive(Clone, Debug)]
pub struct EnvironmentPortRow {
    pub id: String,
    pub port: i32,
    pub label: String,
    pub access: &'static str,
    pub preview_url: String,
    pub has_preview: bool,
}

#[derive(Clone, Debug)]
pub struct EnvironmentRow {
    pub id: String,
    pub created_by: String,
    pub visibility: &'static str,
    pub desktop_wallpaper: &'static str,
    pub lifecycle_only: bool,
    pub name: String,
    pub state: &'static str,
    pub state_tone: &'static str,
    pub state_symbol: &'static str,
    /// "idle" when it stopped itself (#3384), "credit" when the 24-hour credit
    /// stop stopped it (#6108), or a hibernate transition reason. The state
    /// pill reads "stopped (credit)" for a credit stop and plain "stopped"
    /// otherwise.
    pub stop_reason: &'static str,
    /// Its idle timeout in seconds, 0 for off (#3384).
    pub idle_stop_seconds: i32,
    /// Projected Unix timestamp when an idle Sandbox will stop, set once it
    /// enters its pre-stop warning window (#6109).
    pub idle_stop_at: Option<i64>,
    /// Whether this running `standard` Sandbox's VM is paused in memory (#5529).
    /// Its stored state stays "running"; the state pill reads "suspended".
    pub suspended: bool,
    /// Relative time it suspended, or "" (#5529).
    pub suspended_at: String,
    /// Whether this stopped `standard` Sandbox holds a restorable hibernate
    /// memory image (#6647). The state pill reads "hibernated".
    pub hibernated: bool,
    /// Why it hibernated: "idle", "user", or "" (#6647).
    pub hibernate_reason: &'static str,
    /// Relative time it hibernated, or "" (#6647).
    pub hibernated_at: String,
    /// Its idle hibernate timeout in seconds, 0 for off (#6647).
    pub idle_hibernate_seconds: i32,
    /// Set when the last start could not restore from hibernate and booted
    /// cold from disks (processes lost, files kept), naming the reason (#6647).
    pub hibernate_fallback_reason: String,
    pub preset_name: String,
    pub image: String,
    pub region: String,
    pub isolation_tier: &'static str,
    pub dedicated_cpu: bool,
    pub last_event: String,
    pub created: String,
    pub deletion_state: &'static str,
    pub shutdown_at: Option<String>,
    pub shutdown_at_label: String,
    pub ttl_label: String,
    /// What its running time has cost at the organization's rate card, such
    /// as "€0.42"; empty where nothing is charged or billing is unavailable
    /// (`billing_banner::price_sandbox`).
    pub cost: String,
    /// Seconds it has run, which `cost` is priced from.
    pub running_seconds: i64,
    pub running_time: String,
    pub resources: String,
    pub cpu_millicores: i32,
    pub memory_mb: i32,
    pub disk_gb: i32,
    /// Its size at the rate card, such as "€0.20127/h"; empty as `cost` is.
    pub hourly_rate: String,
    pub can_start: bool,
    pub can_stop: bool,
    pub can_destroy: bool,
    /// Setup still owns this running Sandbox: it has neither completed nor
    /// recorded a failure. Orchestration refuses Resize in this window, so
    /// Resize waits and says why. Presentation only, never authorization.
    pub setup_running: bool,
    /// What the page says of a running Sandbox whose setup failed and has not
    /// completed since, bounded for display; empty otherwise. Its terminals
    /// open under it (#4767). The viewer already receives it from GetEnvironment.
    pub setup_failure: String,
    /// What the Sandbox's state says to its user beside the state: the reason
    /// the API wrote, bounded for display, such as a crash, a runtime being
    /// replaced, a restart or a refusal for capacity (#3772). Empty when there
    /// is none.
    pub status_message: String,
    /// `danger` for a failure, `warning` for a refusal for capacity, `info`
    /// for a notice.
    pub status_tone: &'static str,
    /// The code the API wrote beside [`Self::status_message`], if any.
    pub status_code: String,
    /// The lifecycle state the Sandbox was asked to reach.
    pub desired_state: &'static str,
    pub confidential_actions_allowed: bool,
    pub vscode_url: String,
    pub ports: Vec<EnvironmentPortRow>,
    pub sources: Option<EnvironmentSourcesSummaryView>,
    /// Selected network policy name (`open`, `web`, `locked`, or custom policy
    /// name), or empty when platform network policies are off.
    pub network_policy: String,
    /// Hosted egress enforcement state (`enforced`, `enforcing`, `not_enforced`,
    /// `unconfirmed`, `failed_closed`, `unknown`, or empty when absent).
    pub egress_enforcement: &'static str,
    /// Hosted egress fail-closed code (`self_check_failed`,
    /// `policy_digest_mismatch`, `lockdown_not_applied`, or another code),
    /// non-empty only when `egress_enforcement == "failed_closed"`.
    pub egress_failure: String,
    /// Hosted Mesh Network attachment and state (`Environment.network`,
    /// `network_state`, `network_failure`, #5115).
    pub mesh_network: Option<EnvironmentMeshNetworkView>,
    /// Managed userspace Tailscale state (#5741), if configured.
    pub tailscale: Option<crate::tailscale_connect::EnvironmentTailscaleView>,
    /// Capabilities of the bound profile revision whose credential needs the
    /// viewer now, in the broker's words. Empty unless the viewer owns that
    /// profile and its credential metadata could be read for this render.
    pub credential_attention: Vec<CredentialAttentionView>,
}

impl EnvironmentRow {
    pub fn is_custom_image(&self) -> bool {
        let trimmed = self.image.trim();
        !trimmed.is_empty()
            && trimmed != codewire_workspace_image::PUBLIC_IMAGE
            && !trimmed.starts_with("ghcr.io/codewiresh/workspace@")
            && !trimmed.starts_with("ghcr.io/codewiresh/workspace-systemd@")
    }

    pub fn image_display(&self) -> &str {
        let trimmed = self.image.trim();
        if trimmed.is_empty() || !self.is_custom_image() {
            "Codewire workspace"
        } else {
            trimmed
        }
    }

    /// A start is in flight or setup still owns this running Sandbox, so the
    /// page follows its live setup stages. A failed setup is a banner over
    /// the terminal instead (#4767). Presentation only.
    pub fn setup_progress_visible(&self) -> bool {
        !self.deletion_started()
            && (self.setup_running || matches!(self.state, "pending" | "creating" | "starting"))
    }

    /// The exact credential profile revision this Sandbox is bound to.
    pub fn bound_profile(&self) -> Option<(&str, u64)> {
        let sources = self.sources.as_ref()?;
        let revision = sources.selection.profile_revision?;
        let id = sources.profile_id();
        (!id.is_empty()).then_some((id, revision))
    }

    /// The bound secret project ID, when one is selected.
    pub fn bound_secret_project(&self) -> Option<&str> {
        let id = self.sources.as_ref()?.project_id();
        (!id.is_empty()).then_some(id)
    }

    /// Display label for the Sandbox's bound credential profile.
    pub fn credential_profile_label(&self) -> &str {
        let Some(sources) = self.sources.as_ref() else {
            return "None";
        };
        if sources.profile.is_empty() {
            "None"
        } else if !sources.profile_name.is_empty() {
            &sources.profile_name
        } else {
            &sources.profile
        }
    }

    /// Display summary for the Sandbox's selected application secrets.
    pub fn secrets_label(&self) -> String {
        let Some(sources) = self.sources.as_ref() else {
            return "None".to_owned();
        };
        let mut parts: Vec<&str> = Vec::new();
        if !sources.project.is_empty() {
            if !sources.project_name.is_empty() {
                parts.push(&sources.project_name);
            } else {
                parts.push(&sources.project);
            }
        }
        if sources.personal {
            parts.push("Personal");
        }
        if sources.organization {
            parts.push("Organization");
        }
        if parts.is_empty() {
            "None".to_owned()
        } else {
            parts.join(" · ")
        }
    }

    /// Display label for the Sandbox's selected network policy.
    pub fn network_policy_label(&self) -> &str {
        if self.network_policy.is_empty() {
            "None"
        } else {
            &self.network_policy
        }
    }

    /// Whether the Sandbox has a hosted egress enforcement status to display.
    pub fn has_egress_status(&self) -> bool {
        !self.egress_enforcement.is_empty()
    }

    /// Hosted egress status in words for the Sandbox details card.
    pub fn egress_label(&self) -> String {
        match self.egress_enforcement {
            "not_enforced" => "Not enforced".to_owned(),
            "unconfirmed" => {
                if self.state == "running" {
                    "Unavailable (enforcement unconfirmed)".to_owned()
                } else {
                    "Unconfirmed".to_owned()
                }
            }
            "enforced" => "Enforced".to_owned(),
            "enforcing" => "Applying the selected policy".to_owned(),
            "failed_closed" => match self.egress_failure.as_str() {
                "self_check_failed" => "Blocked: egress self-check failed".to_owned(),
                "policy_digest_mismatch" => "Blocked: policy could not be confirmed".to_owned(),
                "lockdown_not_applied" => {
                    "Blocked: platform egress lockdown is not in place".to_owned()
                }
                "" => "Blocked".to_owned(),
                code => format!("Blocked ({code})"),
            },
            other => other.to_owned(),
        }
    }

    /// Banner `(tone, text)` for a running Sandbox whose egress is refused or
    /// unavailable, or `None` when egress is healthy or the Sandbox is not running.
    pub fn egress_banner_notice(&self) -> Option<(&'static str, String)> {
        if self.state != "running" {
            return None;
        }
        match self.egress_enforcement {
            "failed_closed" => {
                let text = match self.egress_failure.as_str() {
                    "self_check_failed" => {
                        "Outbound network access is blocked: this Sandbox's egress self-check failed."
                            .to_owned()
                    }
                    "policy_digest_mismatch" => {
                        "Outbound network access is blocked: this Sandbox's network policy could not be confirmed."
                            .to_owned()
                    }
                    "lockdown_not_applied" => {
                        "Outbound network access is blocked: the platform's egress lockdown is not in place."
                            .to_owned()
                    }
                    "" => {
                        "Outbound network access is blocked: network policy enforcement failed."
                            .to_owned()
                    }
                    code => format!("Outbound network access is blocked ({code})."),
                };
                Some(("danger", text))
            }
            "unconfirmed" => {
                let text = if self.network_policy.is_empty() {
                    "Outbound network access is unavailable: network policy enforcement could not be confirmed on this Sandbox right now."
                        .to_owned()
                } else {
                    format!(
                        "Outbound network access is unavailable: we can't confirm network policy {} is applied to this Sandbox right now.",
                        self.network_policy
                    )
                };
                Some(("warning", text))
            }
            _ => None,
        }
    }

    pub fn has_active_tailscale(&self) -> bool {
        self.tailscale.as_ref().is_some_and(|ts| ts.is_active())
    }

    pub fn is_tailscale_connected(&self) -> bool {
        self.tailscale.as_ref().is_some_and(|ts| ts.is_connected())
    }

    pub fn tailscale_details_label(&self) -> String {
        match &self.tailscale {
            Some(ts) => ts.details_label(),
            None => "Off".to_owned(),
        }
    }

    pub fn is_organization_visible(&self) -> bool {
        self.visibility == "organization"
    }

    pub fn visibility_label(&self) -> &'static str {
        if self.is_organization_visible() {
            "Organization"
        } else {
            "Private"
        }
    }

    pub fn visibility_icon(&self) -> &'static str {
        if self.is_organization_visible() {
            "icon-eye"
        } else {
            "icon-eye-off"
        }
    }

    pub fn visibility_tooltip(&self) -> &'static str {
        if self.is_organization_visible() {
            "Organization — usable by organization members"
        } else if self.lifecycle_only {
            "Private — only its creator can open or use; organization admins can Stop or Delete"
        } else {
            "Private — only you can open or use"
        }
    }

    pub fn interactive_actions_allowed(&self) -> bool {
        self.confidential_actions_allowed && !self.lifecycle_only
    }
    /// What the Sandbox's page says about its state (#3772).
    pub fn notice(&self) -> crate::environment_connect::SandboxNotice {
        crate::environment_connect::sandbox_notice(self)
    }

    /// The lifecycle state as people read it.
    pub fn state_label(&self) -> &'static str {
        crate::environment_connect::lifecycle::state_label(self)
    }

    pub fn sleep_overlay_mode(&self) -> &'static str {
        crate::environment_connect::lifecycle::sleep_overlay_mode(self)
    }

    pub fn hibernated_meta(&self) -> String {
        crate::environment_connect::lifecycle::hibernated_meta(self)
    }

    pub fn waking(&self) -> bool {
        crate::environment_connect::lifecycle::is_waking(self)
    }

    pub fn can_suspend(&self) -> bool {
        self.state == "running" && !self.suspended && self.isolation_tier == "standard"
    }

    pub fn can_resume(&self) -> bool {
        self.state == "running" && self.suspended && self.isolation_tier == "standard"
    }

    pub fn can_hibernate(&self) -> bool {
        self.state == "running" && self.isolation_tier == "standard"
    }

    pub fn can_snapshot(&self) -> bool {
        self.isolation_tier != "confidential"
            && (self.state == "stopped"
                || (self.state == "running" && self.isolation_tier == "standard"))
    }

    pub fn is_live_snapshot_source(&self) -> bool {
        self.state == "running" && self.isolation_tier == "standard"
    }

    pub fn can_fork(&self) -> bool {
        !self.deletion_started() && self.isolation_tier != "confidential"
    }

    pub fn can_checkpoint(&self) -> bool {
        self.state == "running" && self.isolation_tier == "standard"
    }

    pub fn can_restore_checkpoint(&self) -> bool {
        !self.deletion_started()
            && self.isolation_tier == "standard"
            && matches!(self.state, "running" | "stopped")
    }

    pub fn can_live_fork(&self) -> bool {
        self.state == "running" && self.isolation_tier == "standard"
    }

    pub fn is_standard_tier(&self) -> bool {
        self.isolation_tier == "standard"
    }

    fn slug_prefix(&self) -> String {
        let mut slug = String::new();
        for ch in self.name.chars() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
                if slug.is_empty() && !ch.is_ascii_alphanumeric() {
                    continue;
                }
                slug.push(ch.to_ascii_lowercase());
            } else if !slug.is_empty() && !slug.ends_with('-') {
                slug.push('-');
            }
            if slug.len() >= 100 {
                break;
            }
        }
        slug.trim_end_matches('-').to_owned()
    }

    /// Suggests a valid default snapshot name derived from this Sandbox's name.
    pub fn suggested_snapshot_name(&self) -> String {
        let base = self.slug_prefix();
        if base.is_empty() {
            "sandbox-snapshot".to_owned()
        } else {
            format!("{base}-snapshot")
        }
    }

    /// Suggests a valid default checkpoint name derived from this Sandbox's name.
    pub fn suggested_checkpoint_name(&self) -> String {
        let base = self.slug_prefix();
        if base.is_empty() {
            "sandbox-checkpoint".to_owned()
        } else {
            format!("{base}-checkpoint")
        }
    }

    /// Suggests a default name for a live fork of this Sandbox.
    pub fn suggested_fork_name(&self) -> String {
        let base = self.slug_prefix();
        if base.is_empty() {
            "sandbox-fork".to_owned()
        } else {
            format!("{base}-fork")
        }
    }

    /// The workspace status bar's short automatic-deletion value, read after
    /// "TTL". A scheduled deadline renders its `<time>` instead.
    pub fn auto_delete_label(&self) -> &'static str {
        match self.deletion_state {
            "protected" => "off (protected)",
            "unavailable" => "unavailable",
            _ => "off",
        }
    }

    /// Delete was accepted: the Sandbox is going or gone, so no lifecycle,
    /// resource or connection action applies to it any more.
    pub fn deletion_started(&self) -> bool {
        matches!(self.state, "destroying" | "destroyed")
    }

    pub fn cpu_resize_choices(&self) -> Vec<ResourceChoice> {
        current_resource_choices(CPU_CHOICES, self.cpu_millicores, "millicores")
    }

    pub fn memory_resize_choices(&self) -> Vec<ResourceChoice> {
        current_resource_choices(MEMORY_CHOICES, self.memory_mb, "MiB")
    }

    /// The disk field's upper bound: the hosted limit, or a larger disk's own
    /// size, so a CPU or memory resize can still submit it unchanged.
    pub fn disk_resize_max(&self) -> i64 {
        i64::from(DISK_MAX_GIB).max(i64::from(self.disk_gb))
    }

    /// Field ids for this Sandbox's row Resize form; unique within the list.
    pub fn row_resize_fields_id(&self) -> String {
        format!("resize-{}", self.id)
    }
}

#[derive(Clone, Debug)]
pub struct EnvironmentSourcesSummaryView {
    pub selection: codewire_proto::codewire::v1::EnvironmentSourceSelection,
    pub operation_generation: u64,
    pub project: String,
    /// The organization's name for the bound secret project, when readable.
    pub project_name: String,
    pub organization: bool,
    pub personal: bool,
    pub profile: String,
    pub profile_revision: String,
    /// The viewer's own name for the bound profile, when they can read it.
    pub profile_name: String,
}

impl EnvironmentSourcesSummaryView {
    pub fn project_id(&self) -> &str {
        self.project
            .strip_prefix("platform:id:")
            .unwrap_or_default()
    }

    pub fn environment_id(&self) -> &str {
        self.selection
            .secrets
            .as_option()
            .and_then(|secrets| secrets.environment.strip_prefix("platform:id:"))
            .unwrap_or_default()
    }

    pub fn profile_id(&self) -> &str {
        self.profile
            .strip_prefix("platform:id:")
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug)]
pub struct EnvironmentSourcesEditView {
    pub environment_id: String,
    pub environment_name: String,
    pub expected: EnvironmentSourcesSummaryView,
    pub fields: EnvironmentSourceFieldsView,
}

#[derive(Clone, Debug)]
pub struct EnvironmentResizeConfirmationView {
    pub environment_id: String,
    pub environment_name: String,
    pub request_id: String,
    pub previous_resources: String,
    pub desired_resources: String,
    pub cpu_millicores: i32,
    pub memory_mb: i32,
    pub disk_gb: i32,
    pub execution_mode: &'static str,
    pub requires_restart: bool,
    pub active_session_count: i32,
    pub active_sessions_will_be_terminated: bool,
    pub reason: String,
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct EnvironmentResizeOperationView {
    pub environment_id: String,
    pub operation_id: String,
    pub state: &'static str,
    pub desired_resources: String,
    pub applied_resources: String,
    pub failure: String,
    pub active: bool,
    pub pod_replaced: bool,
}

fn resize_detail_url(slug: &str, environment_id: &str) -> Option<String> {
    if !codewire_server_core::organization_slug::valid_organization_slug(slug)
        || !uuid::Uuid::parse_str(environment_id).is_ok_and(|id| id.to_string() == environment_id)
    {
        return None;
    }
    Some(format!("/{slug}/{environment_id}/"))
}

impl EnvironmentResizeConfirmationView {
    pub fn detail_url(&self, slug: &str) -> Option<String> {
        resize_detail_url(slug, &self.environment_id)
    }
}

impl EnvironmentResizeOperationView {
    pub fn detail_url(&self, slug: &str) -> Option<String> {
        resize_detail_url(slug, &self.environment_id)
    }
}

#[cfg(test)]
mod resize_detail_link_tests {
    use super::resize_detail_url;

    #[test]
    fn native_resize_return_links_only_use_canonical_same_org_paths() {
        let environment = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
        assert_eq!(
            resize_detail_url("example-org", environment),
            Some(format!("/example-org/{environment}/"))
        );
        for slug in [
            "../foreign",
            "//foreign",
            "https://foreign.test",
            "",
            "UPPERCASE",
        ] {
            assert!(resize_detail_url(slug, environment).is_none());
        }
        for environment in [
            "../foreign",
            "environment-id",
            "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB",
            "",
        ] {
            assert!(resize_detail_url("example-org", environment).is_none());
        }
    }
}

#[derive(Clone, Debug)]
pub struct TerminalPageView {
    pub account_id: String,
    pub organization_id: String,
    pub environment: EnvironmentRow,
    pub skills: Vec<String>,
    pub websocket_origin: String,
    pub list_context: SandboxListContext,
    pub list_url: String,
    pub message: String,
    pub error: String,
}

/// Navigation metadata only: neither an organization authority nor a return URL.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct SandboxListContext {
    #[serde(default)]
    pub list_search: String,
    #[serde(default)]
    pub list_state: String,
}

impl SandboxListContext {
    pub fn new(search: &str, state: &str) -> Self {
        Self {
            list_search: search
                .chars()
                .filter(|character| !character.is_control())
                .take(128)
                .collect(),
            list_state: Self::state(state).to_owned(),
        }
    }

    pub fn normalized(&self) -> Self {
        Self::new(&self.list_search, &self.list_state)
    }

    pub fn state(value: &str) -> &'static str {
        match value {
            "running" => "running",
            "stopped" => "stopped",
            "pending" => "pending",
            "creating" => "creating",
            "starting" => "starting",
            "stopping" => "stopping",
            "error" => "error",
            "destroyed" => "destroyed",
            _ => "all",
        }
    }

    pub fn list_url(&self, slug: &str) -> String {
        self.path(slug, None)
    }

    pub fn detail_url(&self, slug: &str, environment_id: &str) -> String {
        self.path(slug, Some(environment_id))
    }

    pub fn snapshots_fragment_url(
        &self,
        slug: &str,
        environment_id: &str,
        return_to: &str,
    ) -> String {
        self.sandbox_fragment_url(slug, environment_id, "sandbox-snapshots", return_to)
    }

    pub fn checkpoints_fragment_url(
        &self,
        slug: &str,
        environment_id: &str,
        return_to: &str,
    ) -> String {
        self.sandbox_fragment_url(slug, environment_id, "sandbox-checkpoints", return_to)
    }

    fn sandbox_fragment_url(
        &self,
        slug: &str,
        environment_id: &str,
        fragment: &str,
        return_to: &str,
    ) -> String {
        if !codewire_server_core::organization_slug::valid_organization_slug(slug)
            || !uuid::Uuid::parse_str(environment_id)
                .is_ok_and(|id| id.to_string() == environment_id)
        {
            return String::new();
        }
        let context = self.normalized();
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        query.append_pair(
            "return_to",
            if return_to == "detail" {
                "detail"
            } else {
                "list"
            },
        );
        if !context.list_search.is_empty() {
            query.append_pair("list_search", &context.list_search);
        }
        if context.list_state != "all" {
            query.append_pair("list_state", &context.list_state);
        }
        format!(
            "/{slug}/{environment_id}/_fragments/{fragment}?{}",
            query.finish()
        )
    }

    fn path(&self, slug: &str, environment_id: Option<&str>) -> String {
        if !codewire_server_core::organization_slug::valid_organization_slug(slug) {
            return "/dashboard/".to_owned();
        }
        let detail = environment_id.and_then(|id| resize_detail_url(slug, id));
        let mut path = detail.clone().unwrap_or_else(|| format!("/{slug}/"));
        let context = self.normalized();
        let mut query = url::form_urlencoded::Serializer::new(String::new());
        if !context.list_search.is_empty() {
            query.append_pair(
                if detail.is_some() {
                    "list_search"
                } else {
                    "search"
                },
                &context.list_search,
            );
        }
        if context.list_state != "all" {
            query.append_pair(
                if detail.is_some() {
                    "list_state"
                } else {
                    "state"
                },
                &context.list_state,
            );
        }
        let query = query.finish();
        if !query.is_empty() {
            path.push('?');
            path.push_str(&query);
        }
        path
    }
}

#[cfg(test)]
mod sandbox_list_context_tests {
    use super::SandboxListContext;

    const ENVIRONMENT: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

    #[test]
    fn navigation_context_is_bounded_metadata_not_a_return_url() {
        let context = SandboxListContext::new(
            &format!("\n{}\t", "界".repeat(129)),
            "https://other.invalid/",
        );
        assert_eq!(context.list_search, "界".repeat(128));
        assert_eq!(context.list_state, "all");
        assert_eq!(SandboxListContext::default().list_url("my-org"), "/my-org/");
        assert_eq!(
            SandboxListContext::default().detail_url("my-org", ENVIRONMENT),
            format!("/my-org/{ENVIRONMENT}/")
        );
        assert_eq!(
            context.detail_url("../other-org", ENVIRONMENT),
            "/dashboard/"
        );
        assert_eq!(
            context.detail_url("//other.invalid", ENVIRONMENT),
            "/dashboard/"
        );
        assert!(
            context
                .detail_url("my-org", "../other-org")
                .starts_with("/my-org/?search=")
        );
    }

    #[test]
    fn list_and_detail_encode_search_without_changing_path_or_state() {
        let search = "雪 &state=destroyed?return_to=https://other.invalid/#fragment";
        let context = SandboxListContext::new(search, "running");
        for (path, expected_path, search_key, state_key) in [
            (
                context.list_url("my-org"),
                "/my-org/".to_owned(),
                "search",
                "state",
            ),
            (
                context.detail_url("my-org", ENVIRONMENT),
                format!("/my-org/{ENVIRONMENT}/"),
                "list_search",
                "list_state",
            ),
        ] {
            let parsed = url::Url::parse(&format!("https://dashboard.invalid{path}")).unwrap();
            assert_eq!(parsed.path(), expected_path);
            assert_eq!(parsed.host_str(), Some("dashboard.invalid"));
            assert_eq!(parsed.fragment(), None);
            assert_eq!(
                parsed.query_pairs().collect::<Vec<_>>(),
                vec![
                    (search_key.into(), search.into()),
                    (state_key.into(), "running".into())
                ]
            );
        }
    }
}

#[derive(Clone, Debug)]
pub struct EnvironmentPresetOption {
    pub id: String,
    pub name: String,
    pub description: String,
    pub image: String,
    pub default_cpu_millicores: Option<u32>,
    pub default_memory_mib: Option<u64>,
    pub default_disk_gib: Option<u64>,
    pub default_ttl_seconds: Option<i32>,
    pub default_install_command: String,
    pub default_startup_script: String,
    pub default_app_ports: Vec<EnvironmentAppPortFormRow>,
    pub has_repositories: bool,
    pub uses_protected_secret_bindings: bool,
    #[allow(dead_code)]
    pub official: bool,
}

#[derive(Clone, Debug)]
pub struct EnvironmentRepositoryFormRow {
    pub index: usize,
    pub url: String,
    pub branch: String,
    pub mount_path: String,
}

impl EnvironmentRepositoryFormRow {
    pub fn mount_suffix(&self) -> &str {
        workspace_mount_suffix(&self.mount_path)
    }
}

#[derive(Clone, Debug, Default)]
pub struct EnvironmentAppPortFormRow {
    pub index: usize,
    pub port: String,
    pub label: String,
    pub access: String,
    pub port_error: String,
    pub label_error: String,
    pub access_error: String,
}

impl EnvironmentAppPortFormRow {
    pub fn access_selected(&self, value: &str) -> bool {
        self.access == value
    }
}

/// Selection metadata only. No application value or provider material belongs
/// in a form model, including when an upstream selection cannot be loaded.
#[derive(Clone, Debug, Default)]
pub struct EnvironmentSourceFieldsView {
    pub selection: Option<codewire_proto::codewire::v1::EnvironmentSourceSelection>,
    pub personal_selected: bool,
    pub organization_selected: bool,
    pub projects: Vec<EnvironmentSecretProjectOption>,
    pub project_environments: Vec<EnvironmentSecretProjectEnvironmentOption>,
    pub profiles: Vec<EnvironmentCredentialProfileOption>,
    pub github_connections: Vec<EnvironmentGithubConnectionOption>,
    pub project_error: String,
    pub project_environment_error: String,
    pub profile_error: String,
    pub github_connection_error: String,
    pub project_selection_error: String,
    pub project_environment_selection_error: String,
    pub profile_selection_error: String,
    // Readable metadata is not proof that a placement can deliver it. The
    // mutation adapter enables these only with the corresponding backend path.
    pub application_selection_enabled: bool,
    pub credential_selection_enabled: bool,
    pub personal_credentials_confirmed: bool,
    pub personal_secrets_confirmed: bool,
}

#[derive(Clone, Debug)]
pub struct EnvironmentSecretProjectOption {
    pub id: String,
    pub name: String,
    pub environment_count: i64,
    pub selected: bool,
    pub synthetic: bool,
}

#[derive(Clone, Debug)]
pub struct EnvironmentSecretProjectEnvironmentOption {
    pub id: String,
    pub name: String,
    pub selected: bool,
    pub synthetic: bool,
}

#[derive(Clone, Debug)]
pub struct EnvironmentCredentialProfileOption {
    pub id: String,
    pub name: String,
    pub revision: u64,
    pub identity_count: usize,
    pub is_default: bool,
    pub bound_revision: bool,
    pub synthetic: bool,
    pub selected: bool,
}

#[derive(Clone, Debug)]
pub struct EnvironmentGithubConnectionOption {
    /// The credential's id, which names its row dialogs on the Credentials
    /// page.
    pub credential_id: String,
    pub account: String,
    pub connection: GithubConnectionState,
}

impl EnvironmentGithubConnectionOption {
    pub fn state(&self) -> &'static str {
        match self.connection {
            GithubConnectionState::Inactive => "inactive",
            GithubConnectionState::Connected => "connected",
        }
    }
}

impl EnvironmentSourceFieldsView {
    pub fn has_selected_profile(&self) -> bool {
        self.profiles.iter().any(|profile| profile.selected)
    }

    pub fn has_connected_github(&self) -> bool {
        self.github_connections
            .iter()
            .any(|connection| connection.connection == GithubConnectionState::Connected)
    }

    pub fn github_connection(&self) -> Option<&EnvironmentGithubConnectionOption> {
        self.github_connections.first()
    }

    /// One of `connected`, `inactive` (reconnect required), `unavailable`
    /// (the connection could not be loaded) or `not-configured`.
    pub fn github_connection_state(&self) -> &'static str {
        if !self.github_connection_error.is_empty() {
            return "unavailable";
        }
        self.github_connection()
            .map_or("not-configured", EnvironmentGithubConnectionOption::state)
    }

    pub fn github_connection_account(&self) -> &str {
        self.github_connection()
            .map_or("", |connection| connection.account.as_str())
    }

    /// The Credentials dialog behind the GitHub browser's setup link, chosen
    /// as its label is: "Manage GitHub connection" opens the list, "Reconnect
    /// GitHub" that connection's Reconnect, and "Connect GitHub" the Connect
    /// dialog, which also says so when the account turns out to be connected.
    pub fn github_setup_dialog(&self) -> String {
        if self.has_connected_github() {
            String::new()
        } else if let Some(connection) = self
            .github_connection()
            .filter(|_| self.github_connection_state() == "inactive")
        {
            format!("credential-{}-reconnect", connection.credential_id)
        } else {
            "connect-github".to_owned()
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GithubConnectionState {
    Inactive,
    Connected,
}

/// Create's fixed resource choices, as `(value, label)`. Resize offers the
/// same CPU and memory catalog; this is the only copy of it.
pub const CPU_CHOICES: &[(u32, &str)] = &[
    (1_000, "1 vCPU"),
    (2_000, "2 vCPU"),
    (4_000, "4 vCPU"),
    (8_000, "8 vCPU"),
];
const CPU_CHOICES_EXTENDED: &[(u32, &str)] = &[
    (1_000, "1 vCPU"),
    (2_000, "2 vCPU"),
    (4_000, "4 vCPU"),
    (8_000, "8 vCPU"),
    (16_000, "16 vCPU"),
];
pub const MEMORY_CHOICES: &[(u32, &str)] = &[
    (2_048, "2 GiB"),
    (4_096, "4 GiB"),
    (8_192, "8 GiB"),
    (16_384, "16 GiB"),
];
const MEMORY_CHOICES_EXTENDED: &[(u32, &str)] = &[
    (2_048, "2 GiB"),
    (4_096, "4 GiB"),
    (8_192, "8 GiB"),
    (16_384, "16 GiB"),
    (32_768, "32 GiB"),
];
/// Disk choices run up to the hosted limit of 200 GiB (#3554); 120 GiB is the
/// default.
pub const DISK_CHOICES: &[(u32, &str)] = &[
    (10, "10 GiB"),
    (20, "20 GiB"),
    (40, "40 GiB"),
    (80, "80 GiB"),
    (120, "120 GiB"),
    (160, "160 GiB"),
    (200, "200 GiB"),
];

/// The largest disk a hosted create or resize accepts. The resize form's number
/// field stops here.
pub const DISK_MAX_GIB: u32 = codewire_project::compute_defaults::HOSTED_MAX_DISK_GIB as u32;

/// One native `<option>` of a resource select.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceChoice {
    pub value: String,
    pub label: String,
    pub selected: bool,
    /// The one extra option for a value outside the catalog.
    pub off_catalog: bool,
    /// True when this catalog choice exceeds the organization's active plan.
    pub disabled: bool,
}

fn catalog_has(catalog: &[(u32, &str)], value: &str) -> bool {
    catalog
        .iter()
        .any(|(choice, _)| choice.to_string() == value)
}

/// The catalog choices with `current` selected. A value outside the catalog
/// comes first as its own selected option, so the select never shows a
/// different value than the one it holds.
fn resource_choices(
    catalog: &[(u32, &str)],
    current: &str,
    off_catalog_label: impl FnOnce() -> String,
) -> Vec<ResourceChoice> {
    resource_choices_with_cap(catalog, current, None, off_catalog_label)
}

fn resource_choices_with_cap(
    catalog: &[(u32, &str)],
    current: &str,
    plan_cap: Option<u32>,
    off_catalog_label: impl FnOnce() -> String,
) -> Vec<ResourceChoice> {
    let off_catalog = (!catalog_has(catalog, current)).then(|| ResourceChoice {
        value: current.to_owned(),
        label: off_catalog_label(),
        selected: true,
        off_catalog: true,
        disabled: false,
    });
    off_catalog
        .into_iter()
        .chain(catalog.iter().map(|(numeric, label)| {
            let value = numeric.to_string();
            let selected = value == current;
            let exceeds_plan = plan_cap.is_some_and(|cap| *numeric > cap);
            ResourceChoice {
                selected,
                value,
                label: if exceeds_plan {
                    format!("{label} (Requires upgrade)")
                } else {
                    (*label).to_owned()
                },
                off_catalog: false,
                disabled: exceeds_plan && !selected,
            }
        }))
        .collect()
}

/// Create labels a submitted or restored value outside the catalog by its
/// unit; an empty value leaves the platform default.
fn create_off_catalog_label(value: &str, unit: &str) -> String {
    if value.is_empty() {
        "Platform default".to_owned()
    } else {
        format!("{value} {unit}")
    }
}

/// Resize choices for a Sandbox's current value. A value outside the catalog
/// is offered, and selected, as the Sandbox's current value.
fn current_resource_choices(
    catalog: &[(u32, &str)],
    current: i32,
    unit: &str,
) -> Vec<ResourceChoice> {
    let value = current.to_string();
    resource_choices(catalog, &value, || format!("{value} {unit} (current)"))
}

use codewire_project::create_input::{lifetime_field_value, ttl_uses_default};

#[derive(Clone, Debug)]
pub struct EnvironmentCreateFormView {
    pub csrf_token: String,
    pub draft_actor: String,
    pub draft_organization: String,
    pub draft_id: String,
    pub draft_return: crate::environment_drafts::DraftReturn,
    pub draft_restore_allowed: bool,
    pub draft_restored: bool,
    pub options_loading: bool,
    pub expanded: bool,
    pub name: String,
    pub placement: String,
    pub region: String,
    pub regions: Vec<crate::environment_connect::RegionOptionView>,
    pub preset_id: String,
    pub source_snapshot_id: String,
    pub snapshot_query: String,
    pub preset_name: String,
    pub preset_error: String,
    pub preset_saved: bool,
    pub network_policy: String,
    pub network_policies: Option<crate::network_policies_connect::PolicyList>,
    pub mesh_network_selection: String,
    pub mesh_network_custom: String,
    pub mesh_network_access: String,
    pub mesh_networks: Vec<crate::mesh_connect::MeshNetworkSummaryRow>,
    pub tailscale_selection: String,
    pub tailscale_control_url: String,
    pub tailscale_accept_routes: bool,
    pub tailscale_connections: Option<crate::tailscale_connect::TailscaleConnectionsList>,
    pub visibility: String,
    pub desktop_wallpaper: String,
    pub image: String,
    pub repositories: Vec<EnvironmentRepositoryFormRow>,
    pub install_command: String,
    pub startup_script: String,
    pub environment_vars: String,
    pub environment_vars_error: String,
    pub repository_skills: String,
    pub repository_skills_error: String,
    pub cpu: String,
    pub memory: String,
    pub disk: String,
    pub ttl: String,
    pub idle_stop: String,
    pub idle_suspend: String,
    pub idle_hibernate: String,
    pub dedicated_cpu: bool,
    pub isolation_tier: String,
    pub confidential_available: bool,
    pub show_confidential_controls: bool,
    pub gvisor_available: bool,
    pub preview_base_domain: String,
    pub github_install_url: String,
    pub app_ports: Vec<EnvironmentAppPortFormRow>,
    pub presets: Vec<EnvironmentPresetOption>,
    pub snapshots: Vec<crate::snapshot_connect::SnapshotRow>,
    pub hosts: Vec<crate::hosts_connect::PlacementHostOption>,
    pub sources: EnvironmentSourceFieldsView,
    pub placement_error: String,
    pub snapshot_error: String,
    pub repo_error: String,
    pub image_error: String,
    pub name_error: String,
    pub cpu_error: String,
    pub memory_error: String,
    pub disk_error: String,
    pub ttl_error: String,
    pub idle_stop_error: String,
    pub idle_suspend_error: String,
    pub idle_hibernate_error: String,
    pub form_error: String,
    /// Billing refuses cloud Sandboxes for this organization: the drawer says
    /// why and offers billing in place of Create. Read with the choices.
    pub credit_refusal: Option<crate::billing_banner::CreditRefusal>,
    /// The account or organization is locked (e.g. awaiting activation), so
    /// Create Sandbox renders only the lock icon and explanation with no form.
    pub account_locked: bool,
    /// Inline plan gate shown instead of the Create form when a metered,
    /// non-exempt, activated organization has no active Cloud plan (#7762).
    pub plan_gate: Option<PlanGateView>,
    /// Active plan resource limits for the organization, when metered.
    pub plan_limits: Option<crate::billing_connect::PlanResourceLimits>,
    /// Whether the organization's plan or rate card allows Reserved CPU.
    pub reserved_cpu_allowed: bool,
    /// Cached gVisor compute discount percentage (`0..=100`), defaulting to
    /// `50%` when unset.
    pub gvisor_discount_percent: Option<u32>,
}

/// Inline plan-selection gate shown inside Create Sandbox (`/{slug}/new/`)
/// when a metered, non-exempt, activated organization has no active plan (#7762).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlanGateView {
    /// `"none"` (no plan selected) or `"inactive"` (canceled/unpaid/etc.).
    pub state: String,
    pub credit_balance: Option<String>,
    pub signup_credit: Option<String>,
    pub has_payment_method: bool,
    pub stripe_publishable_key: String,
    pub return_to: String,
    pub error: String,
}

impl PlanGateView {
    pub fn is_inactive(&self) -> bool {
        self.state == "inactive"
    }
}

/// Repository rows one Create form may submit (indexes `0..MAX`). The browser
/// stops offering GitHub repositories at this count instead of submitting a
/// form the server refuses.
pub const MAX_CREATE_REPOSITORIES: usize = 108;

impl EnvironmentCreateFormView {
    pub fn plan_gated(&self) -> bool {
        self.plan_gate.is_some() && !self.has_selected_host_placement()
    }

    pub fn first_selectable_host_id(&self) -> Option<&str> {
        self.hosts
            .iter()
            .find(|host| host.selectable)
            .map(|host| host.id.as_str())
    }
    /// The product's default workspace image at its public mirror, rendered
    /// as the image field's placeholder so the browser reset control needs no
    /// copy of it. Orchestration resolves it to the same digest at the
    /// deployment's configured repository.
    pub fn default_image(&self) -> &'static str {
        codewire_workspace_image::PUBLIC_IMAGE
    }

    pub fn uses_custom_image(&self) -> bool {
        let trimmed = self.image.trim();
        !trimmed.is_empty() && trimmed != self.default_image()
    }

    pub fn image_summary(&self) -> &str {
        if !self.source_snapshot_id.trim().is_empty() {
            return "From snapshot";
        }
        let trimmed = self.image.trim();
        if trimmed.is_empty() || trimmed == self.default_image() {
            "Codewire default"
        } else {
            trimmed
        }
    }

    pub fn repository_limit(&self) -> usize {
        MAX_CREATE_REPOSITORIES
    }

    pub fn mesh_network_summary(&self) -> String {
        let network = if let Some(name) = self.mesh_network_selection.strip_prefix("net:") {
            name.trim()
        } else if self.mesh_network_selection == "custom" {
            self.mesh_network_custom.trim()
        } else {
            ""
        };
        if network.is_empty() {
            return "None".to_owned();
        }
        match self.mesh_network_access.trim() {
            "ports" => format!("{network} (ports)"),
            "managed" => format!("{network} (managed)"),
            "commands" => format!("{network} (commands)"),
            _ => network.to_owned(),
        }
    }

    pub fn tailscale_summary(&self) -> String {
        if self.tailscale_selection.is_empty() {
            return "Off".to_owned();
        }
        if self.tailscale_selection == "interactive" {
            return "Interactive sign-in".to_owned();
        }
        if let Some(id) = self.tailscale_selection.strip_prefix("conn:")
            && let Some(list) = &self.tailscale_connections
            && let Some(conn) = list.connections.iter().find(|c| c.id == id)
        {
            return conn.name.clone();
        }
        "Configured".to_owned()
    }
}

impl EnvironmentCreateFormView {
    /// Navigation metadata only; derive it from the final form, not catalogs.
    pub fn creation_draft_parameter(&self) -> String {
        if crate::environment_drafts::canonical_id(&self.draft_id) {
            format!("creation_draft={}", self.draft_id)
        } else {
            String::new()
        }
    }

    /// Canonical URL that opens this rendered Create Sandbox drawer
    /// (`data-create-url`), matching `window.location` so `dashboard.js` keeps
    /// the drawer open on load and fragment refreshes.
    pub fn create_url(&self, environments_url: &str) -> String {
        let draft_query = self.draft_return.query();
        if !draft_query.is_empty() {
            return format!("{environments_url}new/{draft_query}");
        }
        if !self.snapshot_query.is_empty() {
            let mut encoded = url::form_urlencoded::Serializer::new(String::new());
            encoded.append_pair("snapshot", &self.snapshot_query);
            return format!("{environments_url}new/?{}", encoded.finish());
        }
        format!("{environments_url}new/")
    }

    /// The GitHub browser's setup link: the Credentials page with the dialog
    /// its label names already open, keeping this draft.
    pub fn github_setup_href(&self) -> String {
        credential_settings_href(
            &self.creation_draft_parameter(),
            &self.sources.github_setup_dialog(),
        )
    }

    pub fn cpu_choices(&self) -> Vec<ResourceChoice> {
        let cap = self
            .plan_limits
            .as_ref()
            .map(|limits| limits.max_vcpu.saturating_mul(1_000));
        let catalog = if cap.is_some_and(|max| max > 8_000) {
            CPU_CHOICES_EXTENDED
        } else {
            CPU_CHOICES
        };
        resource_choices_with_cap(catalog, &self.cpu, cap, || {
            create_off_catalog_label(&self.cpu, "millicores")
        })
    }

    pub fn memory_choices(&self) -> Vec<ResourceChoice> {
        let cap = self
            .plan_limits
            .as_ref()
            .map(|limits| limits.max_memory_gib.saturating_mul(1_024));
        let catalog = if cap.is_some_and(|max| max > 16_384) {
            MEMORY_CHOICES_EXTENDED
        } else {
            MEMORY_CHOICES
        };
        resource_choices_with_cap(catalog, &self.memory, cap, || {
            create_off_catalog_label(&self.memory, "MiB")
        })
    }

    pub fn disk_choices(&self) -> Vec<ResourceChoice> {
        let cap = self.plan_limits.as_ref().map(|limits| limits.max_disk_gib);
        resource_choices_with_cap(DISK_CHOICES, &self.disk, cap, || {
            create_off_catalog_label(&self.disk, "GiB")
        })
    }

    pub fn plan_limits_note(&self) -> Option<String> {
        let limits = self.plan_limits.as_ref()?;
        Some(format!(
            "{} allows up to {} vCPU · {} GiB RAM · {} GiB disk per Sandbox.",
            limits.plan_name, limits.max_vcpu, limits.max_memory_gib, limits.max_disk_gib
        ))
    }

    pub fn gvisor_option_label(&self) -> String {
        match self.gvisor_discount_percent.unwrap_or(50) {
            0 => "gVisor".to_owned(),
            percent => format!("gVisor ({percent}% off compute)"),
        }
    }

    pub fn resources_summary(&self) -> String {
        let mut parts = Vec::new();
        if let Some(cpu) = self
            .cpu_choices()
            .into_iter()
            .find(|choice| choice.selected)
        {
            if self.dedicated_cpu {
                parts.push(format!("{} reserved", cpu.label));
            } else {
                parts.push(cpu.label);
            }
        }
        if let Some(mem) = self
            .memory_choices()
            .into_iter()
            .find(|choice| choice.selected)
        {
            parts.push(mem.label);
        }
        if let Some(disk) = self
            .disk_choices()
            .into_iter()
            .find(|choice| choice.selected)
        {
            parts.push(disk.label);
        }
        let ttl = self.ttl.trim();
        if !ttl.is_empty() {
            parts.push(format!("delete after {ttl}"));
        }
        for (label, value) in [
            ("idle stop", self.idle_stop.trim()),
            ("idle suspend", self.idle_suspend.trim()),
            ("idle hibernate", self.idle_hibernate.trim()),
        ] {
            if !value.is_empty()
                && !matches!(value.to_ascii_lowercase().as_str(), "off" | "false" | "0")
            {
                parts.push(format!("{label} {value}"));
            }
        }
        if parts.is_empty() {
            "Default".to_owned()
        } else {
            parts.join(" · ")
        }
    }

    /// The Delete after value that an empty field resolves to: the selected
    /// preset's default lifetime, if it has one.
    fn preset_ttl(&self) -> Option<String> {
        let preset_id = self.preset_id.trim();
        self.presets
            .iter()
            .find(|preset| !preset_id.is_empty() && preset.id == preset_id)
            .and_then(|preset| preset.default_ttl_seconds)
            .map(lifetime_field_value)
    }

    /// An empty field uses the configuration's default lifetime. Without a
    /// default, Create leaves the Sandbox off the automatic deletion schedule.
    pub fn ttl_placeholder(&self) -> String {
        self.preset_ttl()
            .unwrap_or_else(|| "Not scheduled".to_owned())
    }

    /// Show the selected preset's default lifetime unless the field holds the
    /// user's own value. Legacy `0`, `infinity` and `∞` also ask for the
    /// default, and never come back as field text.
    pub fn follow_preset_ttl(&mut self) {
        if ttl_uses_default(&self.ttl) {
            self.ttl = self.preset_ttl().unwrap_or_default();
        }
    }

    pub fn isolation_selected(&self, value: &str) -> bool {
        self.isolation_tier == value
    }

    pub fn isolation_summary(&self) -> String {
        match self.isolation_tier.as_str() {
            "gvisor" if self.gvisor_available => self.gvisor_option_label(),
            "confidential" if self.confidential_available => "Confidential".to_owned(),
            _ => "Standard".to_owned(),
        }
    }

    pub fn visibility_selected(&self, value: &str) -> bool {
        let current = if self.visibility == "organization" {
            "organization"
        } else {
            "private"
        };
        current == value
    }

    pub fn is_organization_visible(&self) -> bool {
        self.visibility == "organization"
    }

    pub fn visibility_icon(&self) -> &'static str {
        if self.is_organization_visible() {
            "icon-eye"
        } else {
            "icon-eye-off"
        }
    }

    pub fn visibility_summary(&self, org_name: &str) -> String {
        if self.is_organization_visible() {
            format!("Organization · {org_name}")
        } else {
            "Private · Only you".to_owned()
        }
    }

    pub fn desktop_wallpaper_selected(&self, value: &str) -> bool {
        let current = if self.desktop_wallpaper == "black" {
            "black"
        } else {
            "anime"
        };
        current == value
    }

    pub fn desktop_wallpaper_summary(&self) -> &'static str {
        if self.desktop_wallpaper == "black" {
            "Black"
        } else {
            "Anime"
        }
    }

    pub fn has_selected_snapshot(&self) -> bool {
        !self.source_snapshot_id.is_empty()
    }

    pub fn selected_snapshot_min_disk_gib(&self) -> u64 {
        self.snapshots
            .iter()
            .find(|snapshot| snapshot.id == self.source_snapshot_id)
            .map(|snapshot| snapshot.size_gib)
            .unwrap_or(0)
    }

    pub fn has_selected_host_placement(&self) -> bool {
        self.placement.starts_with("host:")
    }

    pub fn placement_is_host(&self, id: &str) -> bool {
        self.placement.strip_prefix("host:") == Some(id)
    }

    pub fn has_non_source_errors(&self) -> bool {
        !self.placement_error.is_empty()
            || !self.snapshot_error.is_empty()
            || !self.repo_error.is_empty()
            || !self.image_error.is_empty()
            || !self.name_error.is_empty()
            || !self.cpu_error.is_empty()
            || !self.memory_error.is_empty()
            || !self.disk_error.is_empty()
            || !self.ttl_error.is_empty()
            || !self.idle_stop_error.is_empty()
            || !self.idle_suspend_error.is_empty()
            || !self.idle_hibernate_error.is_empty()
            || !self.form_error.is_empty()
            || self.app_ports.iter().any(|row| {
                !row.port_error.is_empty()
                    || !row.label_error.is_empty()
                    || !row.access_error.is_empty()
            })
    }

    pub fn has_errors(&self) -> bool {
        self.has_non_source_errors()
            || !self.sources.project_error.is_empty()
            || !self.sources.project_environment_error.is_empty()
            || !self.sources.profile_error.is_empty()
            || !self.sources.project_selection_error.is_empty()
            || !self.sources.project_environment_selection_error.is_empty()
            || !self.sources.profile_selection_error.is_empty()
    }
}

fn workspace_mount_suffix(value: &str) -> &str {
    if value == "/workspace" {
        ""
    } else {
        value
            .strip_prefix("/workspace/")
            .or_else(|| value.strip_prefix('/'))
            .unwrap_or(value)
    }
}

#[derive(Clone, Debug)]
pub struct EnvironmentPortPanelView {
    pub environment_id: String,
    pub environment_name: String,
    pub mesh_network: Option<EnvironmentMeshNetworkView>,
    pub ports: Vec<EnvironmentPortRow>,
    pub port: String,
    pub label: String,
    pub access: String,
    pub form_error: String,
    pub port_error: String,
    pub label_error: String,
    pub access_error: String,
}

#[derive(Clone, Debug)]
pub struct EnvironmentTrustSummaryView {
    pub environment_id: String,
    pub environment_name: String,
    pub trust_level: String,
    pub production_verified: bool,
    pub attestation_status: String,
    pub tee: String,
    pub report_source: String,
    pub attested_at: String,
    pub verified_at: String,
    pub report_version: String,
    pub vmpl: String,
    pub firmware_current: String,
    pub firmware_committed: String,
    pub reported_tcb_summary: String,
    pub guest_policy_summary: String,
    pub trustee_status: String,
    pub trustee_policy: String,
    pub trustee_reference_values: String,
    pub trustee_resource_uri: String,
    pub ear_trustworthiness_summary: String,
    pub provenance_status: String,
    pub provenance_source: String,
    pub provenance_guest_image: String,
    pub provenance_notes: Vec<String>,
    pub warnings: Vec<String>,
}

impl EnvironmentTrustSummaryView {
    pub fn status_tone(&self) -> &'static str {
        match self.attestation_status.as_str() {
            "verified" => "success",
            "unverified" => "warning",
            _ => "neutral",
        }
    }

    pub fn status_label(&self) -> &'static str {
        match self.attestation_status.as_str() {
            "verified" => "Attestation verified",
            "unverified" => "Unverified",
            _ => "Not confidential",
        }
    }

    pub fn tee_label(&self) -> &str {
        match self.tee.as_str() {
            "sev-snp" => "AMD SEV-SNP",
            "none" | "" => "None",
            other => other,
        }
    }

    pub fn trust_level_label(&self) -> &str {
        match self.trust_level.as_str() {
            "verified" => "Verified (Production trust roots)",
            "dev_proof" => "Verified (Dev trust roots)",
            "unverified" => "Unverified",
            "not_confidential" => "Not confidential",
            other => other,
        }
    }
}

impl EnvironmentPortPanelView {
    pub fn access_selected(&self, value: &str) -> bool {
        self.access == value
    }
}

#[derive(Clone, Debug)]
pub struct EnvironmentsPageView {
    pub environments: Vec<EnvironmentRow>,
    pub environments_loading: bool,
    pub create_form: EnvironmentCreateFormView,
    pub source_editor: Option<EnvironmentSourcesEditView>,
    pub port_panel: Option<EnvironmentPortPanelView>,
    pub trust_summary: Option<EnvironmentTrustSummaryView>,
    pub resize_confirmation: Option<EnvironmentResizeConfirmationView>,
    pub resize_operation: Option<EnvironmentResizeOperationView>,
    pub search: String,
    pub state: String,
    /// The inventory's one polite status: an action's outcome, including what
    /// became of a Sandbox just deleted. Script replaces it as later list
    /// refreshes observe transitions.
    pub message: String,
    pub error: String,
    /// Shown instead of an empty table while the organization has no
    /// Sandboxes at all (not merely none matching a search).
    pub start: Option<SandboxStartView>,
}

/// The first-run panel of an organization with no Sandboxes: a free local
/// Sandbox on one side, a cloud one on the other. The cloud side says what the
/// standard size costs on this organization's rate card and whether a card or
/// credit is still needed; without billing it offers no price.
#[derive(Clone, Debug, Default)]
pub struct SandboxStartView {
    /// What the standard cloud size costs an hour ("€0.2091"), when metered.
    pub hourly: Option<String>,
    /// A real saved payment method is on file (`overview.has_payment_method`).
    pub has_payment_method: bool,
    /// A saved payment method or positive credit balance is on file, so a cloud
    /// Sandbox can be created now without adding a card first.
    pub can_launch_cloud: bool,
    /// The organization has an active Cloud plan (or is unmetered / billing-disabled).
    pub has_active_plan: bool,
    /// The organization pays for cloud use (billing on and not unmetered).
    pub metered: bool,
    /// Organization is waiting for cloud capacity activation.
    pub cloud_activation_pending: bool,
    /// Reserved plan display label while waiting (e.g. "Pro", "Max", "Pay as you go").
    pub pending_plan: Option<String>,
    /// True when the organization is on the Pay as you go plan.
    pub is_payg: bool,
    /// Live card-added bonus credit text (e.g. "$20") when eligible and no card is on file.
    pub card_added_credit_text: Option<String>,
}

impl EnvironmentsPageView {
    pub fn detail_url(&self, slug: &str, environment_id: &str) -> String {
        SandboxListContext::new(&self.search, &self.state).detail_url(slug, environment_id)
    }

    pub fn snapshots_fragment_url(&self, slug: &str, environment_id: &str) -> String {
        SandboxListContext::new(&self.search, &self.state).snapshots_fragment_url(
            slug,
            environment_id,
            "list",
        )
    }

    pub fn checkpoints_fragment_url(&self, slug: &str, environment_id: &str) -> String {
        SandboxListContext::new(&self.search, &self.state).checkpoints_fragment_url(
            slug,
            environment_id,
            "list",
        )
    }

    pub fn state_selected(&self, value: &str) -> bool {
        self.state == value
    }
}

#[derive(Debug)]
pub struct MemberRow {
    pub id: String,
    pub user_id: String,
    pub display_name: String,
    pub email: String,
    pub initial: char,
    pub role: &'static str,
    pub is_owner: bool,
    pub assignments: Vec<AssignmentView>,
    pub selected_assignments: Vec<String>,
}

impl MemberRow {
    pub fn assignment_selected(&self, value: &str) -> bool {
        self.selected_assignments.iter().any(|item| item == value)
    }
}

#[derive(Debug)]
pub struct InvitationRow {
    pub id: String,
    pub email: String,
    pub inviter_name: String,
    pub role: &'static str,
    pub expires: String,
}

#[derive(Clone, Copy, Debug)]
pub struct AssignmentView {
    pub value: &'static str,
    pub label: &'static str,
    pub tone: &'static str,
}

pub const ASSIGNMENTS: [AssignmentView; 7] = [
    AssignmentView {
        value: "viewer",
        label: "Viewer",
        tone: "neutral",
    },
    AssignmentView {
        value: "developer",
        label: "Developer",
        tone: "info",
    },
    AssignmentView {
        value: "environments_admin",
        label: "Sandboxes Admin",
        tone: "success",
    },
    AssignmentView {
        value: "sandboxes_admin",
        label: "Sandboxes Admin",
        tone: "purple",
    },
    AssignmentView {
        value: "billing_admin",
        label: "Billing Admin",
        tone: "warning",
    },
    AssignmentView {
        value: "auditor",
        label: "Auditor",
        tone: "orange",
    },
    AssignmentView {
        value: "super_admin",
        label: "Super Admin",
        tone: "danger",
    },
];

#[derive(Debug, Default)]
pub struct InviteFormView {
    pub email: String,
    pub role: String,
    pub assignments: Vec<String>,
    pub email_error: String,
    pub role_error: String,
    pub form_error: String,
    pub expanded: bool,
}

impl InviteFormView {
    pub fn assignment_selected(&self, value: &str) -> bool {
        value == "viewer" || self.assignments.iter().any(|item| item == value)
    }

    pub fn has_errors(&self) -> bool {
        !self.email_error.is_empty() || !self.role_error.is_empty() || !self.form_error.is_empty()
    }
}

#[derive(Debug, Deserialize)]
pub struct InviteSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub email: String,
    pub role: String,
    #[serde(default)]
    pub developer: Option<String>,
    #[serde(default)]
    pub environments_admin: Option<String>,
    #[serde(default)]
    pub sandboxes_admin: Option<String>,
    #[serde(default)]
    pub billing_admin: Option<String>,
    #[serde(default)]
    pub auditor: Option<String>,
    #[serde(default)]
    pub super_admin: Option<String>,
}

impl InviteSubmission {
    pub fn assignments(&self) -> Vec<String> {
        let mut selected = vec!["viewer".to_owned()];
        for (value, present) in [
            ("developer", &self.developer),
            ("environments_admin", &self.environments_admin),
            ("sandboxes_admin", &self.sandboxes_admin),
            ("billing_admin", &self.billing_admin),
            ("auditor", &self.auditor),
            ("super_admin", &self.super_admin),
        ] {
            if present.is_some() {
                selected.push(value.to_owned());
            }
        }
        selected
    }
}

#[derive(Debug, Deserialize)]
pub struct MemberRoleSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub user_id: String,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct MemberIdSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub member_id: String,
    #[serde(default)]
    pub developer: Option<String>,
    #[serde(default)]
    pub environments_admin: Option<String>,
    #[serde(default)]
    pub sandboxes_admin: Option<String>,
    #[serde(default)]
    pub billing_admin: Option<String>,
    #[serde(default)]
    pub auditor: Option<String>,
    #[serde(default)]
    pub super_admin: Option<String>,
}

impl MemberIdSubmission {
    pub fn assignments(&self) -> Vec<String> {
        let mut selected = vec!["viewer".to_owned()];
        for (value, present) in [
            ("developer", &self.developer),
            ("environments_admin", &self.environments_admin),
            ("sandboxes_admin", &self.sandboxes_admin),
            ("billing_admin", &self.billing_admin),
            ("auditor", &self.auditor),
            ("super_admin", &self.super_admin),
        ] {
            if present.is_some() {
                selected.push(value.to_owned());
            }
        }
        selected
    }
}

#[derive(Debug, Deserialize)]
pub struct RemoveMemberSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub user_id: String,
}

#[derive(Debug, Deserialize)]
pub struct InvitationIdSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub invitation_id: String,
}

// Deliberately not Debug: a post-create rendering may contain the one-time
// invitation URL. List/read paths always leave that field empty.
pub struct MembersPageView {
    pub members: Vec<MemberRow>,
    pub invitations: Vec<InvitationRow>,
    pub assignment_options: &'static [AssignmentView],
    pub invite_form: InviteFormView,
    pub csrf_token: String,
    pub one_time_invitation_url: String,
    pub has_one_time_invitation: bool,
    pub message: String,
    pub error: String,
}

pub use crate::api_key_permissions::{
    API_KEY_PERMISSION_OPTIONS, ApiKeyCreateSubmission, ApiKeyFilterView, ApiKeyFormView,
    ApiKeyIdSubmission, ApiKeyRow, ApiKeyToggleSubmission, ApiKeysPageView, EVERY_KEY_REACH,
    PersonalApiKeyFormView, PersonalApiKeyGroupView, PersonalApiKeyRow, PersonalApiKeysPageView,
};

#[derive(Debug)]
pub struct SecretProjectRow {
    pub id: String,
    pub name: String,
    pub secret_count: i64,
    pub environment_count: i64,
    pub created: String,
}

#[derive(Debug, Clone)]
pub struct SecretRow {
    pub key: String,
    pub updated: String,
    pub binding: Option<crate::secret_binding::SecretBindingView>,
    pub chips: Vec<String>,
}

impl SecretRow {
    pub fn is_bound(&self) -> bool {
        self.binding.is_some()
    }

    pub fn delivery_label(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.delivery_summary.as_str())
            .unwrap_or("Plain in environment")
    }

    pub fn sent_as_label(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.sent_as.as_str())
            .unwrap_or("Authorization: Bearer")
    }

    pub fn hosts_text(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.hosts_text.as_str())
            .unwrap_or("")
    }

    pub fn preset(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.preset.as_str())
            .unwrap_or("")
    }

    pub fn header(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.header.as_str())
            .unwrap_or("")
    }

    pub fn scheme(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.scheme.as_str())
            .unwrap_or("")
    }

    pub fn presentation_kind(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.presentation_kind)
            .unwrap_or("header")
    }

    pub fn username(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.username.as_str())
            .unwrap_or("")
    }

    pub fn prefix(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.prefix.as_str())
            .unwrap_or("")
    }
}

#[derive(Debug, Clone)]
pub struct SecretProjectEnvironmentTab {
    pub id: String,
    pub name: String,
    pub secret_count: i64,
    pub active: bool,
    pub url: String,
}

#[derive(Debug, Default)]
pub struct SecretProjectFormView {
    pub name: String,
    pub name_error: String,
    pub form_error: String,
    pub expanded: bool,
}

#[derive(Debug)]
pub struct SecretProjectsPageView {
    pub creation_draft_query: String,
    pub projects: Vec<SecretProjectRow>,
    pub form: SecretProjectFormView,
    pub csrf_token: String,
    pub message: String,
    pub error: String,
}

// Deliberately has no secret-value field. The renderer can preserve a
// non-sensitive key and host-binding metadata after validation, but every
// response renders the value input blank so secret material cannot enter
// retained HTML.
#[derive(Debug, Default)]
pub struct SecretFormView {
    pub key: String,
    pub key_error: String,
    pub delivery: String,
    pub presentation: String,
    pub preset: String,
    pub preset_error: String,
    pub hosts: String,
    pub hosts_error: String,
    pub header: String,
    pub header_error: String,
    pub scheme: String,
    pub scheme_error: String,
    pub username: String,
    pub username_error: String,
    pub prefix: String,
    pub prefix_error: String,
    pub value_error: String,
    pub form_error: String,
    pub expanded: bool,
    pub action_key: String,
    pub action_mode: String,
}

impl SecretFormView {
    pub fn has_errors(&self) -> bool {
        !self.key_error.is_empty()
            || !self.preset_error.is_empty()
            || !self.hosts_error.is_empty()
            || !self.header_error.is_empty()
            || !self.scheme_error.is_empty()
            || !self.username_error.is_empty()
            || !self.prefix_error.is_empty()
            || !self.value_error.is_empty()
            || !self.form_error.is_empty()
    }

    pub fn has_sent_as_errors(&self) -> bool {
        !self.header_error.is_empty()
            || !self.scheme_error.is_empty()
            || !self.username_error.is_empty()
            || !self.prefix_error.is_empty()
    }

    pub fn is_row_action(&self, key: &str, mode: &str) -> bool {
        self.action_key == key && self.action_mode == mode
    }

    /// Selected delivery mode in the Add Secret dialog (`"plain"` or `"bound"`).
    pub fn selected_delivery(&self) -> &str {
        if self.delivery == "bound" {
            return "bound";
        }
        if self.delivery == "plain" {
            return "plain";
        }
        if !self.preset.is_empty()
            || !self.hosts.is_empty()
            || !self.header.is_empty()
            || !self.scheme.is_empty()
            || !self.username.is_empty()
            || !self.prefix.is_empty()
            || matches!(self.presentation.as_str(), "basic" | "basic_user")
            || !self.hosts_error.is_empty()
            || !self.preset_error.is_empty()
            || self.has_sent_as_errors()
        {
            "bound"
        } else {
            "plain"
        }
    }

    /// Selected presentation mode (`"header"`, `"basic"`, or `"basic_user"`),
    /// falling back to `fallback` (or `"header"`).
    pub fn selected_presentation<'a>(&'a self, fallback: &'a str) -> &'a str {
        if matches!(
            self.presentation.as_str(),
            "header" | "basic" | "basic_user"
        ) {
            &self.presentation
        } else if matches!(fallback, "header" | "basic" | "basic_user") {
            fallback
        } else {
            "header"
        }
    }
}

// Only metadata is retained. Submitted values must never enter a page view.
#[derive(Default)]
pub struct PersonalSecretsPageView {
    pub creation_return_url: String,
    pub credentials_url: String,
    pub reload_url: String,
    pub account_id: String,
    pub secrets: Vec<SecretRow>,
    pub available: bool,
    pub form: SecretFormView,
    pub new_key: String,
    pub csrf_token: String,
    pub message: String,
    pub error: String,
    pub active_dialog: String,
    pub first_page_url: String,
    pub next_page_url: String,
    pub action_query: String,
}

impl PersonalSecretsPageView {
    pub fn edit_delivery(&self, active: bool, row: &SecretRow) -> &str {
        if active {
            match self.form.delivery.as_str() {
                "plain" => "plain",
                "bound" => "bound",
                _ if self.form.action_mode == "plain" => "plain",
                _ if row.is_bound() => "bound",
                _ => "plain",
            }
        } else if row.is_bound() {
            "bound"
        } else {
            "plain"
        }
    }

    pub fn edit_presentation<'a>(&'a self, active: bool, row: &'a SecretRow) -> &'a str {
        let default = if row.is_bound() {
            row.presentation_kind()
        } else {
            "header"
        };
        if active {
            self.form.selected_presentation(default)
        } else {
            default
        }
    }

    pub fn edit_preset<'a>(&'a self, active: bool, row: &'a SecretRow) -> &'a str {
        if active {
            self.form.preset.as_str()
        } else {
            row.preset()
        }
    }

    pub fn add_delivery(&self) -> &str {
        if self.active_dialog == "add-secret" {
            self.form.selected_delivery()
        } else {
            "plain"
        }
    }

    pub fn add_presentation(&self) -> &str {
        if self.active_dialog == "add-secret" {
            self.form.selected_presentation("header")
        } else {
            "header"
        }
    }
}

impl fmt::Debug for PersonalSecretsPageView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PersonalSecretsPageView")
            .field("account_id", &self.account_id)
            .field("secret_count", &self.secrets.len())
            .field("available", &self.available)
            .field("csrf_token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct SecretBucketPageView {
    pub creation_draft_query: String,
    pub title: String,
    pub description: String,
    pub bucket: String,
    pub is_project: bool,
    pub project_name: String,
    pub project_url: String,
    pub environments: Vec<SecretProjectEnvironmentTab>,
    pub active_env: Option<SecretProjectEnvironmentTab>,
    pub active_env_id: String,
    pub selected_by_summary: String,
    pub selected_by_count: usize,
    pub key_list_heading: String,
    pub key_list_description: String,
    pub secrets: Vec<SecretRow>,
    pub inherited_secrets: Vec<SecretRow>,
    pub can_manage: bool,
    pub form: SecretFormView,
    pub csrf_token: String,
    pub message: String,
    pub error: String,
}

impl SecretBucketPageView {
    pub fn creation_draft_id(&self) -> &str {
        self.creation_draft_query
            .strip_prefix("?creation_draft=")
            .unwrap_or_default()
    }
}

#[derive(Deserialize)]
pub struct SecretSetSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub key: String,
    #[serde(default)]
    pub value: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub delivery: String,
    #[serde(default)]
    pub presentation: String,
    #[serde(default)]
    pub preset: String,
    #[serde(default)]
    pub hosts: String,
    #[serde(default)]
    pub header: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default)]
    pub remove_host: String,
    #[serde(default)]
    pub env_id: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretKeySubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub key: String,
    #[serde(default)]
    pub env_id: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretRenameSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub key: String,
    pub new_key: String,
    #[serde(default)]
    pub env_id: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretProjectEnvCreateSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretProjectEnvRenameSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub env_id: String,
    pub new_name: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretProjectEnvDeleteSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub env_id: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretProjectCreateSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub name: String,
}

#[derive(Debug, Deserialize)]
pub struct SecretProjectDeleteSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub project_id: String,
}

#[derive(Debug, Default, Clone)]
pub struct PresetFormView {
    pub name: String,
    pub slug: String,
    pub description: String,
    pub image: String,
    pub cpu: String,
    pub memory: String,
    pub disk: String,
    pub ttl: String,
    pub install_command: String,
    pub startup_script: String,
    pub repositories: String,
    pub environment_vars: String,
    pub repository_skills: String,
    pub name_error: String,
    pub slug_error: String,
    pub image_error: String,
    pub cpu_error: String,
    pub memory_error: String,
    pub disk_error: String,
    pub ttl_error: String,
    pub repositories_error: String,
    pub environment_vars_error: String,
    pub repository_skills_error: String,
    pub form_error: String,
    pub expanded: bool,
}

#[derive(Debug)]
pub struct PresetRow {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub description: String,
    pub image: String,
    pub cpu: String,
    pub memory: String,
    pub disk: String,
    pub ttl: String,
    pub skills: Vec<String>,
    pub official: bool,
    pub organization_owned: bool,
    pub form: PresetFormView,
}

#[derive(Debug)]
pub struct PresetsPageView {
    pub presets: Vec<PresetRow>,
    pub create_form: PresetFormView,
    pub csrf_token: String,
    pub message: String,
    pub error: String,
}

impl PresetsPageView {
    pub fn default_image(&self) -> &'static str {
        codewire_workspace_image::PUBLIC_IMAGE
    }
}

#[derive(Deserialize)]
pub struct PresetCreateSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub name: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub image: String,
    pub cpu: String,
    pub memory: String,
    pub disk: String,
    #[serde(default)]
    pub ttl: String,
    #[serde(default)]
    pub install_command: String,
    #[serde(default)]
    pub startup_script: String,
    #[serde(default)]
    pub repositories: String,
    #[serde(default)]
    pub environment_vars: String,
    #[serde(default)]
    pub repository_skills: String,
}

#[derive(Deserialize)]
pub struct PresetUpdateSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub preset_id: String,
    pub name: String,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub image: String,
    pub cpu: String,
    pub memory: String,
    pub disk: String,
    #[serde(default)]
    pub ttl: String,
    #[serde(default)]
    pub install_command: String,
    #[serde(default)]
    pub startup_script: String,
    #[serde(default)]
    pub repositories: String,
    #[serde(default)]
    pub environment_vars: String,
    #[serde(default)]
    pub repository_skills: String,
}

#[derive(Debug, Deserialize)]
pub struct PresetDeleteSubmission {
    #[serde(rename = "_csrf")]
    pub csrf: String,
    pub preset_id: String,
}

#[derive(Debug, Deserialize)]
pub struct OrganizationFormSubmission {
    pub name: String,
    pub slug: String,
    #[serde(rename = "_csrf")]
    pub csrf: String,
}

#[derive(Debug, Default)]
pub struct OrganizationFormView {
    pub name: String,
    pub slug: String,
    pub name_error: String,
    pub slug_error: String,
    pub form_error: String,
}

impl OrganizationFormView {
    pub fn has_errors(&self) -> bool {
        !self.name_error.is_empty() || !self.slug_error.is_empty() || !self.form_error.is_empty()
    }
}

pub fn validate_organization_form(form: &mut OrganizationFormView) {
    if form.name.is_empty() {
        form.name_error = "Name is required".to_owned();
    }
    if form.slug.len() < 3 || form.slug.len() > 48 {
        form.slug_error = "Slug must be between 3 and 48 characters".to_owned();
    } else if !valid_organization_slug(&form.slug) {
        form.slug_error =
            "Slug is reserved or must contain only lowercase letters, numbers, and single hyphens"
                .to_owned();
    }
}

pub fn valid_organization_slug(slug: &str) -> bool {
    codewire_server_core::organization_slug::valid_organization_slug(slug)
}

pub fn apply_organization_error(form: &mut OrganizationFormView, error: &ConnectError) {
    for (field, description) in bad_request_fields(error) {
        match field.trim_start_matches('/') {
            "name" => form.name_error = description,
            "slug" => form.slug_error = description,
            _ => {}
        }
    }
    if matches!(error.code, ErrorCode::AlreadyExists | ErrorCode::Aborted) {
        form.slug_error = "An organization with this slug already exists".to_owned();
    }
    if form.name_error.is_empty() && form.slug_error.is_empty() {
        form.form_error = "The organization could not be created. Please try again.".to_owned();
    }
}

pub fn bad_request_fields(error: &ConnectError) -> Vec<(String, String)> {
    error
        .details
        .iter()
        .filter(|detail| {
            detail.type_url == "google.rpc.BadRequest"
                || detail.type_url.rsplit('/').next() == Some("google.rpc.BadRequest")
        })
        .filter_map(|detail| detail.value.as_deref())
        .filter_map(|encoded| {
            STANDARD_NO_PAD
                .decode(encoded)
                .or_else(|_| STANDARD.decode(encoded))
                .ok()
        })
        .filter_map(|bytes| BadRequest::decode_from_slice(&bytes).ok())
        .flat_map(|detail| detail.field_violations)
        .map(|violation| (violation.field, violation.description))
        .collect()
}

pub fn connect_error_reason(error: &ConnectError) -> Option<String> {
    error
        .details
        .iter()
        .find(|detail| {
            detail.type_url == "google.rpc.ErrorInfo"
                || detail.type_url.rsplit('/').next() == Some("google.rpc.ErrorInfo")
        })
        .and_then(|detail| detail.value.as_deref())
        .and_then(|encoded| {
            STANDARD_NO_PAD
                .decode(encoded)
                .or_else(|_| STANDARD.decode(encoded))
                .ok()
        })
        .and_then(|bytes| ErrorInfo::decode_from_slice(&bytes).ok())
        .map(|detail| detail.reason)
        .filter(|reason| !reason.is_empty())
}

#[cfg(test)]
mod secret_debug_tests {
    use super::*;

    const MARKER: &str = "synthetic-secret-capability-marker";

    fn assert_value_blind(diagnostic: &str) {
        assert!(!diagnostic.contains(MARKER));
        assert!(diagnostic.contains("[REDACTED]"));
    }

    #[test]
    fn auth_input_debug_redacts_credentials_and_continuations() {
        let query = AuthQuery {
            auth_request_id: MARKER.into(),
            return_to: format!("/accept-invite?token={MARKER}"),
            token: MARKER.into(),
            user_code: MARKER.into(),
            oauth_error: String::new(),
            oauth_notice: String::new(),
            provider: String::new(),
            plan: String::new(),
        };
        let submission = AuthFormSubmission {
            csrf: MARKER.into(),
            email: MARKER.into(),
            password: MARKER.into(),
            confirm_password: MARKER.into(),
            name: MARKER.into(),
            invite_code: MARKER.into(),
            reason: MARKER.into(),
            turnstile_response: MARKER.into(),
            code: MARKER.into(),
            auth_request_id: MARKER.into(),
            return_to: MARKER.into(),
            invitation_token: MARKER.into(),
            email_hint: MARKER.into(),
        };

        assert_value_blind(&format!("{query:?}"));
        assert_value_blind(&format!("{submission:?}"));
        assert_value_blind(&format!(
            "{:?}",
            CsrfSubmission {
                csrf: MARKER.into()
            }
        ));
    }

    #[test]
    fn two_factor_and_device_debug_redact_capabilities() {
        let recovery = TwoFactorRecoveryView {
            return_to: MARKER.into(),
            backup_codes: vec![MARKER.into()],
        };
        let device = DevicePageView {
            user_code_slots: std::array::from_fn(|_| MARKER.into()),
            csrf_token: MARKER.into(),
            error: String::new(),
            approved: false,
        };
        let submission = DeviceSubmission {
            csrf: MARKER.into(),
            user_code_1: MARKER.into(),
            user_code_2: MARKER.into(),
            user_code_3: MARKER.into(),
            user_code_4: MARKER.into(),
            user_code_5: MARKER.into(),
            user_code_6: MARKER.into(),
            user_code_7: MARKER.into(),
            user_code_8: MARKER.into(),
        };

        for diagnostic in [
            format!("{recovery:?}"),
            format!("{device:?}"),
            format!("{submission:?}"),
        ] {
            assert_value_blind(&diagnostic);
        }
    }

    #[test]
    fn credential_settings_debug_redacts_csrf_capability() {
        let page = CredentialSettingsView {
            claude_sign_in_code: false,
            claude_sign_in_url: String::new(),
            antigravity_sign_in_code: false,
            antigravity_sign_in_url: String::new(),
            navigation_query: String::new(),
            creation_return_url: String::new(),
            git_identity: SettingsData::default(),
            git_identity_feedback: false,
            active_dialog: String::new(),
            github_install_url: String::new(),
            github_installation_required: false,
            credentials: Vec::new(),
            profiles: Vec::new(),
            choices: CredentialChoicesView::default(),
            csrf_token: MARKER.into(),
            message: String::new(),
            error: String::new(),
            retained_name: MARKER.into(),
            retained_registry: RetainedRegistryForm::default(),
            retained_bound: RetainedBoundForm::default(),
            github_notice_deferred: false,
            active_tab: String::from("credentials"),
            sendblue_pairing: None,
        };

        assert_value_blind(&format!("{page:?}"));
    }

    #[test]
    fn invitation_debug_redacts_the_token() {
        let page = InvitationPageView {
            invitation: InvitationView {
                organization_name: "Synthetic Organization".into(),
                email: "i\u{2022}\u{2022}\u{2022}@example.test".into(),
                inviter_name: "Synthetic Owner".into(),
                role: "Member",
                expires_at: 0,
            },
            state: InvitationState::SignedOut,
            signed_in_as: String::new(),
            csrf_token: MARKER.into(),
            signup_token: MARKER.into(),
            login_url: "/login?return_to=%2Faccept-invite".into(),
            error: String::new(),
        };
        let submission = InvitationOpenSubmission {
            csrf: MARKER.into(),
            t: MARKER.into(),
        };

        assert_value_blind(&format!("{page:?}"));
        assert_value_blind(&format!("{submission:?}"));
    }
}

#[cfg(test)]
mod resource_choice_tests {
    use super::{CPU_CHOICES, MEMORY_CHOICES, ResourceChoice, current_resource_choices};

    fn choice(value: &str, label: &str, selected: bool, off_catalog: bool) -> ResourceChoice {
        ResourceChoice {
            value: value.into(),
            label: label.into(),
            selected,
            off_catalog,
            disabled: false,
        }
    }

    #[test]
    fn resize_selects_the_matching_create_choice() {
        assert_eq!(
            current_resource_choices(CPU_CHOICES, 2_000, "millicores"),
            vec![
                choice("1000", "1 vCPU", false, false),
                choice("2000", "2 vCPU", true, false),
                choice("4000", "4 vCPU", false, false),
                choice("8000", "8 vCPU", false, false),
            ]
        );
        assert_eq!(
            current_resource_choices(MEMORY_CHOICES, 16_384, "MiB"),
            vec![
                choice("2048", "2 GiB", false, false),
                choice("4096", "4 GiB", false, false),
                choice("8192", "8 GiB", false, false),
                choice("16384", "16 GiB", true, false),
            ]
        );
    }

    #[test]
    fn resize_keeps_an_off_catalog_current_value_as_its_selected_first_choice() {
        let cpu = current_resource_choices(CPU_CHOICES, 750, "millicores");
        assert_eq!(
            cpu[0],
            choice("750", "750 millicores (current)", true, true)
        );
        assert_eq!(cpu.len(), CPU_CHOICES.len() + 1);
        assert_eq!(cpu.iter().filter(|choice| choice.selected).count(), 1);
        let memory = current_resource_choices(MEMORY_CHOICES, 1_536, "MiB");
        assert_eq!(memory[0], choice("1536", "1536 MiB (current)", true, true));
        assert!(
            memory[1..]
                .iter()
                .all(|choice| !choice.selected && !choice.off_catalog)
        );
        assert_eq!(
            memory[1..]
                .iter()
                .map(|choice| (choice.value.clone(), choice.label.clone()))
                .collect::<Vec<_>>(),
            MEMORY_CHOICES
                .iter()
                .map(|(value, label)| (value.to_string(), (*label).to_owned()))
                .collect::<Vec<_>>()
        );
    }
}
