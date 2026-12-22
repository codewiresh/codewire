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

pub(crate) use account_access::{
    AccountAccessView, AccountDeletionOffer, AccountOrganizationView, AccountRateLimitOverrideView,
    LinkedIdentityView,
};
pub(crate) use invitation::{
    InvitationOpenSubmission, InvitationPageView, InvitationState, InvitationView,
};
pub(crate) use mesh_network::EnvironmentMeshNetworkView;
pub(crate) use profile_delivery::{ProfileDeliveryView, edit_reach};

#[derive(Default, Deserialize)]
pub(crate) struct AuthQuery {
    #[serde(default, rename = "authRequestID")]
    pub(crate) auth_request_id: String,
    #[serde(default)]
    pub(crate) return_to: String,
    #[serde(default)]
    pub(crate) token: String,
    #[serde(default)]
    pub(crate) user_code: String,
    /// A fixed code the IdP sends a failed provider sign-in back with.
    #[serde(default)]
    pub(crate) oauth_error: String,
    /// A fixed code the IdP sends a provider sign-in back with when it needs
    /// the person's attention but did not fail (`link_sent`).
    #[serde(default)]
    pub(crate) oauth_notice: String,
    /// The provider an `oauth_notice` names (`github` or `google`).
    #[serde(default)]
    pub(crate) provider: String,
    /// Optional plan choice carried from `/pricing` (`pro`, `max`, `payg`).
    #[serde(default)]
    pub(crate) plan: String,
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
pub(crate) struct OAuthProviderLink {
    pub(crate) label: &'static str,
    /// The `icons-v2.svg` symbol.
    pub(crate) icon: &'static str,
    pub(crate) href: String,
}

#[derive(Deserialize)]
pub(crate) struct AuthFormSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    #[serde(default)]
    pub(crate) email: String,
    #[serde(default)]
    pub(crate) password: String,
    #[serde(default)]
    pub(crate) confirm_password: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) invite_code: String,
    #[serde(default)]
    pub(crate) reason: String,
    #[serde(default, rename = "cf-turnstile-response")]
    pub(crate) turnstile_response: String,
    #[serde(default)]
    pub(crate) code: String,
    #[serde(default, rename = "authRequestID")]
    pub(crate) auth_request_id: String,
    #[serde(default)]
    pub(crate) return_to: String,
    /// Sign-up from an invitation (#3840): its hand-off token, only ever in
    /// a POST body, and the invited address, masked.
    #[serde(default)]
    pub(crate) invitation_token: String,
    #[serde(default)]
    pub(crate) email_hint: String,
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

pub(crate) struct AuthFormView {
    pub(crate) title: &'static str,
    pub(crate) description: &'static str,
    pub(crate) action: &'static str,
    pub(crate) submit_label: &'static str,
    pub(crate) error: String,
    /// A fixed, non-error message shown above the form.
    pub(crate) notice: &'static str,
    /// The single-use token the notice's "Resend verification email" button
    /// posts; empty for no button. It lives only in this form, never a URL.
    pub(crate) resend_token: String,
    pub(crate) csrf_token: String,
    pub(crate) auth_request_id: String,
    pub(crate) return_to: String,
    pub(crate) show_email: bool,
    pub(crate) show_password: bool,
    pub(crate) new_password: bool,
    pub(crate) show_confirm_password: bool,
    pub(crate) show_name: bool,
    pub(crate) show_invite_code: bool,
    pub(crate) show_reason: bool,
    /// Sign-up admits everyone (`IDP_SIGNUP=open`): the page creates an account
    /// rather than requesting access.
    pub(crate) open_signup: bool,
    pub(crate) turnstile_site_key: String,
    pub(crate) show_totp_code: bool,
    pub(crate) forgot_password_link: bool,
    /// Sign-in that finishes at the private-preview handoff; switches fixed copy only.
    pub(crate) preview_sign_in: bool,
    pub(crate) secondary_label: &'static str,
    pub(crate) secondary_url: String,
    /// The configured providers' buttons; empty hides the group.
    pub(crate) oauth_providers: Vec<OAuthProviderLink>,
    /// On `/signup/complete`: the provider and the email it verified. On
    /// `/login/link`: the provider and its account (GitHub login or Google
    /// email) the confirmation would connect.
    pub(crate) identity_provider: &'static str,
    pub(crate) identity_account: String,
    /// Sign-up from an invitation (#3840): the token for a hidden field and
    /// the invited address, masked, for a hint. The person types the address.
    pub(crate) invitation_token: String,
    pub(crate) invitation_email: String,
    /// On an invite-only server the IdP admits the invitation's sign-up with
    /// no Turnstile, reason or invite code (#4121).
    pub(crate) invited: bool,
    pub(crate) i18n: crate::i18n::I18n,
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

pub(crate) struct TwoFactorRecoveryView {
    pub(crate) return_to: String,
    pub(crate) backup_codes: Vec<String>,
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

pub(crate) struct DevicePageView {
    pub(crate) user_code_slots: [String; 8],
    pub(crate) csrf_token: String,
    pub(crate) error: String,
    pub(crate) approved: bool,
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
pub(crate) struct CsrfSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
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
pub(crate) struct DeviceSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) user_code_1: String,
    pub(crate) user_code_2: String,
    pub(crate) user_code_3: String,
    pub(crate) user_code_4: String,
    pub(crate) user_code_5: String,
    pub(crate) user_code_6: String,
    pub(crate) user_code_7: String,
    pub(crate) user_code_8: String,
}

impl DeviceSubmission {
    pub(crate) fn user_code(&self) -> String {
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
pub(crate) struct GitIdentitySubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) git_name: String,
    pub(crate) git_email: String,
}

#[derive(Debug, Default)]
pub(crate) struct SettingsData {
    pub(crate) git_identity_available: bool,
    pub(crate) git_name: String,
    pub(crate) git_email: String,
}

#[derive(Default)]
pub(crate) struct SettingsPageView {
    pub(crate) account_id: String,
    pub(crate) account_name: String,
    pub(crate) account_email: String,
    pub(crate) email_verified: bool,
    pub(crate) marketing_opt_in: bool,
    pub(crate) email_preferences_message: String,
    pub(crate) email_preferences_error: String,
    pub(crate) account_created: String,
    pub(crate) two_factor_enabled: bool,
    pub(crate) sessions_available: bool,
    pub(crate) current_session_id: String,
    pub(crate) current_session_expiry: String,
    pub(crate) sessions: Vec<AccountSessionRowView>,
    // The current session is one of the listed rows, so its row owns sign-out.
    pub(crate) current_session_listed: bool,
    // A later page of sessions links back to the first.
    pub(crate) later_sessions_page: bool,
    pub(crate) next_sessions_url: String,
    pub(crate) first_sessions_url: String,
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) error: String,
    /// The outcome of sending a verification email, shown in Account details.
    pub(crate) account_message: String,
    pub(crate) account_error: String,
    /// An alert in the Security card that belongs to no dialog.
    pub(crate) security_error: String,
    /// A confirmed replacement revoked every listed session, including the one
    /// the page was read with, so the list is withheld until the next load.
    pub(crate) sessions_replaced: bool,
    pub(crate) two_factor: TwoFactorDialogView,
    pub(crate) sign_in_methods: SignInMethodsView,
    pub(crate) native_sign_ins: NativeSignInsView,
    /// The organizations the account belongs to (#4519), and whether they
    /// could be read; with the outcome of leaving one.
    pub(crate) organizations: Vec<OrganizationRow>,
    pub(crate) organizations_available: bool,
    pub(crate) organizations_message: String,
    pub(crate) organizations_error: String,
}

/// The Account page's Sign-in methods card: the password and each configured
/// provider.
#[derive(Default)]
pub(crate) struct SignInMethodsView {
    /// The IdP answered; otherwise only a warning is shown.
    pub(crate) available: bool,
    pub(crate) password: bool,
    pub(crate) providers: Vec<SignInProviderView>,
    pub(crate) message: String,
    pub(crate) error: String,
    /// The Add a password dialog opens with the page (#4528).
    pub(crate) add_password_open: bool,
    pub(crate) add_password_error: String,
    /// The dialog's error is that this session must sign in again.
    pub(crate) reauthenticate: bool,
}

pub(crate) struct SignInProviderView {
    /// `github` or `google`: the form value and the row's id.
    pub(crate) provider: &'static str,
    /// "GitHub" or "Google".
    pub(crate) label: &'static str,
    pub(crate) connected: bool,
    /// The provider account it was connected as, when known.
    pub(crate) account: String,
    pub(crate) connected_at: String,
    /// Another way to sign in remains without this provider.
    pub(crate) can_disconnect: bool,
}

/// The open two-factor dialog and the one-time values it shows. The setup key,
/// QR code and recovery codes exist only in the POST response that created
/// them; nothing here implements `Debug`.
#[derive(Default)]
pub(crate) struct TwoFactorDialogView {
    pub(crate) active: &'static str,
    pub(crate) error: String,
    pub(crate) replacement_id: String,
    pub(crate) qr_svg: String,
    pub(crate) setup_key: String,
    pub(crate) expires: String,
    pub(crate) backup_codes: Vec<String>,
}

/// The page that confirms deleting the account (#3679), or refuses it while
/// the account is the only owner of an organization with other members.
#[derive(Default)]
pub(crate) struct AccountDeletionPageView {
    pub(crate) account_id: String,
    pub(crate) email: String,
    /// The email as an exact-match HTML `pattern`.
    pub(crate) email_pattern: String,
    pub(crate) csrf_token: String,
    pub(crate) personal: Vec<AccountDeletionOrganizationView>,
    pub(crate) shared: Vec<AccountDeletionOrganizationView>,
    pub(crate) blocking: Vec<AccountDeletionOrganizationView>,
    pub(crate) error: String,
}

pub(crate) struct AccountDeletionOrganizationView {
    pub(crate) name: String,
    pub(crate) url: String,
    pub(crate) detail: String,
}

/// An admin's confirmation page for deleting someone else's account (#4541):
/// what goes, what stands in the way, and the form.
#[derive(Default)]
pub(crate) struct AdminAccountDeletionView {
    pub(crate) user_id: String,
    pub(crate) email: String,
    /// The email as an exact-match HTML `pattern`.
    pub(crate) email_pattern: String,
    /// What the admin typed, kept when the page comes back with an error.
    pub(crate) confirm_email: String,
    pub(crate) csrf_token: String,
    /// Organizations deleted with the account, each with its sandboxes.
    pub(crate) personal: Vec<DeletedOrganizationView>,
    /// Organizations the account leaves.
    pub(crate) shared: Vec<String>,
    /// Organizations to transfer or delete first.
    pub(crate) blocking: Vec<String>,
    pub(crate) is_admin: bool,
    pub(crate) deletion_running: bool,
    pub(crate) error: String,
}

impl AdminAccountDeletionView {
    /// An admin account or a blocking organization disables the form.
    pub(crate) fn refused(&self) -> bool {
        self.is_admin || !self.blocking.is_empty()
    }
}

pub(crate) struct DeletedOrganizationView {
    pub(crate) name: String,
    pub(crate) detail: String,
}

#[derive(Default)]
pub(crate) struct AccountSessionRowView {
    pub(crate) id: String,
    pub(crate) created: String,
    pub(crate) expires: String,
    pub(crate) current: bool,
}

#[derive(Default)]
pub(crate) struct NativeSignInsView {
    pub(crate) available: bool,
    pub(crate) sign_ins: Vec<AccountNativeSignInRowView>,
    pub(crate) later_page: bool,
    pub(crate) first_page_url: String,
    pub(crate) next_page_url: String,
    pub(crate) message: String,
    pub(crate) error: String,
}

#[derive(Default)]
pub(crate) struct AccountNativeSignInRowView {
    pub(crate) id: String,
    pub(crate) client_label: String,
    pub(crate) created: String,
    pub(crate) last_used: String,
    pub(crate) expires: String,
    pub(crate) active_user_tokens: i64,
}

#[derive(Default)]
pub(crate) struct AdminAccountSignInsView {
    pub(crate) user_id: String,
    pub(crate) available: bool,
    pub(crate) sign_ins: Vec<AccountNativeSignInRowView>,
    pub(crate) later_page: bool,
    pub(crate) first_page_url: String,
    pub(crate) next_page_url: String,
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) error: String,
}

#[derive(Clone, Debug)]
pub(crate) struct CredentialChoiceView {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) status: &'static str,
    pub(crate) detail: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct CredentialChoicesView {
    pub(crate) codex: Vec<CredentialChoiceView>,
    pub(crate) openai: Vec<CredentialChoiceView>,
    pub(crate) anthropic: Vec<CredentialChoiceView>,
    pub(crate) gemini: Vec<CredentialChoiceView>,
    pub(crate) amp: Vec<CredentialChoiceView>,
    pub(crate) kimi: Vec<CredentialChoiceView>,
    pub(crate) zai: Vec<CredentialChoiceView>,
    pub(crate) antigravity: Vec<CredentialChoiceView>,
    pub(crate) gmail: Vec<CredentialChoiceView>,
    pub(crate) slack: Vec<CredentialChoiceView>,
    pub(crate) messaging: Vec<CredentialChoiceView>,
    pub(crate) notion: Vec<CredentialChoiceView>,
    pub(crate) ssh: Vec<CredentialChoiceView>,
    pub(crate) registries: Vec<CredentialChoiceView>,
    pub(crate) bound_tokens: Vec<CredentialChoiceView>,
}

#[derive(Clone, Debug)]
pub(crate) struct CredentialRowView {
    pub(crate) id: String,
    pub(crate) name: String,
    /// The registry type's label, such as "Claude (token)".
    pub(crate) kind: &'static str,
    pub(crate) account_hint: String,
    pub(crate) status: &'static str,
    pub(crate) status_tone: &'static str,
    pub(crate) expires: String,
    pub(crate) generation: u64,
    pub(crate) ssh_public_key: String,
    pub(crate) ssh_fingerprint: String,
    pub(crate) public_key_id: String,
    pub(crate) api_key: bool,
    /// A generic host-bound token credential (`header` or `basic`), editable
    /// and rotatable in place while preserving existing profile bindings.
    pub(crate) bound_token: bool,
    /// Non-secret binding fields for pre-populating the Edit dialog on a
    /// host-bound credential row. Never holds secret token material.
    pub(crate) bound_edit: Option<BoundCredentialEditView>,
    pub(crate) oauth: bool,
    /// A Claude subscription token, replaced by pasting a new token.
    pub(crate) subscription_token: bool,
    /// A Claude sign-in, reconnected by signing in again.
    pub(crate) claude_sign_in: bool,
    /// An Antigravity sign-in, reconnected by signing in with Google again.
    pub(crate) antigravity_sign_in: bool,
    /// A rotating OAuth refresh failed, or a Claude subscription token was
    /// refused or expired; only the owner's Reconnect or Replace restores it.
    pub(crate) reconnect_needed: bool,
    pub(crate) revoked: bool,
    pub(crate) oauth_provider: &'static str,
    /// Names of profiles whose current revision selects this credential.
    pub(crate) used_by_profiles: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct CredentialProfileEntryView {
    pub(crate) slot: &'static str,
    pub(crate) credential: String,
    pub(crate) status: &'static str,
    pub(crate) status_tone: &'static str,
}

#[derive(Clone, Debug)]
pub(crate) struct CredentialProfileRowView {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) revision: u64,
    pub(crate) is_default: bool,
    pub(crate) entries: Vec<CredentialProfileEntryView>,
    /// This revision's capabilities that the broker withholds now.
    pub(crate) attention: Vec<CredentialAttentionView>,
    pub(crate) codex: String,
    pub(crate) openai: String,
    pub(crate) anthropic: String,
    pub(crate) gemini: String,
    pub(crate) amp: String,
    pub(crate) kimi: String,
    pub(crate) zai: String,
    pub(crate) antigravity: String,
    pub(crate) gmail: String,
    pub(crate) slack: String,
    pub(crate) messaging: String,
    pub(crate) notion: String,
    pub(crate) ssh: String,
    pub(crate) registries: Vec<String>,
    pub(crate) bound_tokens: Vec<String>,
}

impl CredentialProfileRowView {
    pub(crate) fn has_registry(&self, id: &str) -> bool {
        self.registries.iter().any(|item| item == id)
    }

    pub(crate) fn has_bound_token(&self, id: &str) -> bool {
        self.bound_tokens.iter().any(|item| item == id)
    }
}

/// One capability a credential withholds, and where it is put right.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CredentialAttentionView {
    /// In the broker's words: "Codex needs Reconnect", "OpenAI API key needs
    /// replacing".
    pub(crate) notice: &'static str,
    /// The Credentials page dialog that resolves it for this credential, or
    /// empty when the page has none and the notice links to the list.
    pub(crate) dialog: String,
}

impl CredentialAttentionView {
    pub(crate) fn href(&self) -> String {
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
pub(crate) fn credential_settings_href(creation_draft_parameter: &str, dialog: &str) -> String {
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

pub(crate) struct CredentialSettingsView {
    /// The Claude sign-in dialog shows its code field (#4935), with Claude's
    /// authorize page when the sign-in has just started.
    pub(crate) claude_sign_in_code: bool,
    pub(crate) claude_sign_in_url: String,
    /// The Antigravity sign-in dialog shows its callback/code field (#6555),
    /// with Google's authorize page when the sign-in has just started.
    pub(crate) antigravity_sign_in_code: bool,
    pub(crate) antigravity_sign_in_url: String,
    pub(crate) navigation_query: String,
    pub(crate) creation_return_url: String,
    pub(crate) git_identity: SettingsData,
    pub(crate) git_identity_feedback: bool,
    pub(crate) active_dialog: String,
    pub(crate) github_install_url: String,
    /// True when the `#connect-github` dialog reopened after a post-install
    /// `CREDENTIAL_GITHUB_INSTALLATION_REQUIRED` refusal or pending approval
    /// request, promoting **Install GitHub App** to the primary action (#6987).
    pub(crate) github_installation_required: bool,
    pub(crate) credentials: Vec<CredentialRowView>,
    pub(crate) profiles: Vec<CredentialProfileRowView>,
    pub(crate) choices: CredentialChoicesView,
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) error: String,
    /// The credential name a failed addition keeps for its reopened dialog.
    /// No secret field has a retained value; those always render empty.
    pub(crate) retained_name: String,
    /// Non-secret fields kept when the Add container registry dialog reopens
    /// after a validation or service rejection. The password/access token is
    /// never stored here and always renders empty.
    pub(crate) retained_registry: RetainedRegistryForm,
    /// Non-secret fields kept when the Add host-bound token dialog reopens
    /// after a validation or service rejection. The token value is never stored
    /// here and always renders empty.
    pub(crate) retained_bound: RetainedBoundForm,
    /// The person's GitHub connection may have installations that have not yet
    /// granted what Codewire needs (#2712): the page asks for the notice after
    /// it has loaded, so GitHub never holds the page up (#5206).
    pub(crate) github_notice_deferred: bool,
    /// Active tab on Settings → Credentials (`"credentials"` or `"profiles"`).
    pub(crate) active_tab: String,
    /// Active text-first Sendblue pairing step rendered inside `#connect-sendblue`.
    pub(crate) sendblue_pairing: Option<SendbluePairingView>,
}

/// Non-secret display state for an active Sendblue phone pairing step (#6875).
/// Authoritative ownership verification is enforced server-side in orchestration.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct SendbluePairingView {
    pub(crate) pairing_id: String,
    pub(crate) code: String,
    pub(crate) sendblue_number: String,
    pub(crate) phone_number: String,
    pub(crate) credential_name: String,
}

/// Format an E.164 phone number for human display.
///
/// NANP 11-digit `+1XXXXXXXXXX` numbers render as `+1 (XXX) XXX-XXXX` (for
/// example `+1 (555) 123-4567`). Non-NANP numbers are returned as-is.
pub(crate) fn format_phone_for_display(e164: &str) -> String {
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
    pub(crate) fn sms_href(&self) -> String {
        format!("sms:{}?&body={}", self.sendblue_number, self.code)
    }

    pub(crate) fn display_sendblue_number(&self) -> String {
        format_phone_for_display(&self.sendblue_number)
    }

    pub(crate) fn display_phone_number(&self) -> String {
        format_phone_for_display(&self.phone_number)
    }
}

/// Non-secret values retained across a rejected container registry submission.
/// Deliberately omits the password/access token so write-only secret material
/// can never enter a rendered page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RetainedRegistryForm {
    pub(crate) preset: String,
    pub(crate) username: String,
    pub(crate) registry_hosts: String,
    pub(crate) token_endpoint: String,
    pub(crate) expiration_utc: String,
}

/// Non-secret values retained across a rejected host-bound token submission.
/// Deliberately omits the token value so write-only secret material can never
/// enter a rendered page.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RetainedBoundForm {
    pub(crate) presentation: String,
    pub(crate) hosts: String,
    pub(crate) headers: String,
    pub(crate) scheme: String,
    pub(crate) env_var: String,
    pub(crate) prefix: String,
    pub(crate) username: String,
    pub(crate) expiration_utc: String,
}

/// Non-secret binding fields used to pre-populate the Edit dialog for an
/// existing host-bound token credential. Never holds secret token material.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BoundCredentialEditView {
    pub(crate) presentation: String,
    pub(crate) hosts: String,
    pub(crate) headers: String,
    pub(crate) scheme: String,
    pub(crate) env_var: String,
    pub(crate) prefix: String,
    pub(crate) username: String,
    pub(crate) expiration_utc: String,
}

/// One installation still short of the permissions Codewire needs: its login
/// and its GitHub settings page, built from validated parts. The page is
/// empty for an enterprise, which accepts in its own settings.
pub(crate) struct GithubAcceptView {
    pub(crate) account: String,
    pub(crate) url: String,
}

impl CredentialSettingsView {
    /// The retained name, only inside the dialog whose addition failed.
    pub(crate) fn retained_name_for(&self, dialog: &str) -> &str {
        if self.active_dialog == dialog {
            &self.retained_name
        } else {
            ""
        }
    }

    /// Selected container registry preset for `#add-registry` (`docker-hub`,
    /// `ghcr`, or `custom`), defaulting to `docker-hub`.
    pub(crate) fn retained_registry_preset(&self) -> &str {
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

    pub(crate) fn retained_registry_username(&self) -> &str {
        if self.active_dialog == "add-registry" {
            &self.retained_registry.username
        } else {
            ""
        }
    }

    pub(crate) fn retained_registry_hosts(&self) -> &str {
        if self.active_dialog == "add-registry" {
            &self.retained_registry.registry_hosts
        } else {
            ""
        }
    }

    pub(crate) fn retained_registry_token_endpoint(&self) -> &str {
        if self.active_dialog == "add-registry" {
            &self.retained_registry.token_endpoint
        } else {
            ""
        }
    }

    pub(crate) fn retained_registry_expiration_utc(&self) -> &str {
        if self.active_dialog == "add-registry" {
            &self.retained_registry.expiration_utc
        } else {
            ""
        }
    }

    /// Selected presentation for `#add-bound` (`header` or `basic`), defaulting
    /// to `header`.
    pub(crate) fn retained_bound_presentation(&self) -> &str {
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

    pub(crate) fn retained_bound_hosts(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.hosts
        } else {
            ""
        }
    }

    pub(crate) fn retained_bound_headers(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.headers
        } else {
            ""
        }
    }

    pub(crate) fn retained_bound_scheme(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.scheme
        } else {
            ""
        }
    }

    pub(crate) fn retained_bound_env_var(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.env_var
        } else {
            ""
        }
    }

    pub(crate) fn retained_bound_prefix(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.prefix
        } else {
            ""
        }
    }

    pub(crate) fn retained_bound_username(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.username
        } else {
            ""
        }
    }

    pub(crate) fn retained_bound_expiration_utc(&self) -> &str {
        if self.active_dialog == "add-bound" {
            &self.retained_bound.expiration_utc
        } else {
            ""
        }
    }

    fn is_active_bound_edit(&self, credential: &CredentialRowView) -> bool {
        self.active_dialog == format!("credential-{}-edit", credential.id) && !self.error.is_empty()
    }

    pub(crate) fn edit_bound_name<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
        if self.is_active_bound_edit(credential) {
            &self.retained_name
        } else {
            &credential.name
        }
    }

    pub(crate) fn edit_bound_presentation<'a>(
        &'a self,
        credential: &'a CredentialRowView,
    ) -> &'a str {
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

    pub(crate) fn edit_bound_hosts<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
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

    pub(crate) fn edit_bound_headers<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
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

    pub(crate) fn edit_bound_scheme<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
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

    pub(crate) fn edit_bound_env_var<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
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

    pub(crate) fn edit_bound_prefix<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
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

    pub(crate) fn edit_bound_username<'a>(&'a self, credential: &'a CredentialRowView) -> &'a str {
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

    pub(crate) fn edit_bound_expiration_utc<'a>(
        &'a self,
        credential: &'a CredentialRowView,
    ) -> &'a str {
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
    pub(crate) fn creation_draft(&self) -> String {
        url::form_urlencoded::parse(self.navigation_query.trim_start_matches('?').as_bytes())
            .find(|(name, _)| name == "creation_draft")
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default()
    }

    pub(crate) fn is_profiles_tab(&self) -> bool {
        self.active_tab == "profiles"
    }

    /// URL for the Credentials tab, preserving `org` and `creation_draft`.
    pub(crate) fn credentials_tab_url(&self) -> String {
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
    pub(crate) fn profiles_tab_url(&self) -> String {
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
    pub(crate) fn credentials_in_group(&self, group: &str) -> Vec<&CredentialRowView> {
        self.credentials
            .iter()
            .filter(|credential| credential.category() == group)
            .collect()
    }

    pub(crate) fn has_github_connections(&self) -> bool {
        self.github_connection().is_some()
    }

    pub(crate) fn github_connection(&self) -> Option<&CredentialRowView> {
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
pub(crate) struct CredentialProfileCreateSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) codex: String,
    #[serde(default)]
    pub(crate) openai: String,
    #[serde(default)]
    pub(crate) anthropic: String,
    #[serde(default)]
    pub(crate) gemini: String,
    #[serde(default)]
    pub(crate) amp: String,
    #[serde(default)]
    pub(crate) kimi: String,
    #[serde(default)]
    pub(crate) zai: String,
    #[serde(default)]
    pub(crate) antigravity: String,
    #[serde(default)]
    pub(crate) gmail: String,
    #[serde(default)]
    pub(crate) slack: String,
    #[serde(default)]
    pub(crate) messaging: String,
    #[serde(default)]
    pub(crate) notion: String,
    #[serde(default)]
    pub(crate) ssh: String,
    #[serde(default)]
    pub(crate) registries: Vec<String>,
    #[serde(default)]
    pub(crate) bound_tokens: Vec<String>,
}

#[derive(Deserialize)]
pub(crate) struct CredentialProfileUpdateSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) profile_id: String,
    pub(crate) expected_revision: u64,
    #[serde(default)]
    pub(crate) codex: String,
    #[serde(default)]
    pub(crate) openai: String,
    #[serde(default)]
    pub(crate) anthropic: String,
    #[serde(default)]
    pub(crate) gemini: Option<String>,
    #[serde(default)]
    pub(crate) amp: Option<String>,
    #[serde(default)]
    pub(crate) kimi: Option<String>,
    #[serde(default)]
    pub(crate) zai: Option<String>,
    #[serde(default)]
    pub(crate) antigravity: Option<String>,
    #[serde(default)]
    pub(crate) gmail: Option<String>,
    #[serde(default)]
    pub(crate) slack: Option<String>,
    #[serde(default)]
    pub(crate) messaging: Option<String>,
    #[serde(default)]
    pub(crate) notion: Option<String>,
    #[serde(default)]
    pub(crate) ssh: String,
    #[serde(default)]
    pub(crate) registries: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) bound_tokens: Option<Vec<String>>,
    /// The environments a confirmation dialog listed, space-separated;
    /// absent from the edit itself (#6339).
    #[serde(default)]
    pub(crate) confirmed_environments: Option<String>,
}

#[derive(Deserialize)]
pub(crate) struct CredentialProfileRenameSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) profile_id: String,
    pub(crate) expected_revision: u64,
    pub(crate) expected_name: String,
    pub(crate) name: String,
}

#[derive(Deserialize)]
pub(crate) struct CredentialProfileDeleteSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) profile_id: String,
    pub(crate) expected_revision: u64,
}

#[derive(Deserialize)]
pub(crate) struct CredentialProfileDefaultSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) profile_id: String,
}

// Deliberately not Debug: submitted API-key material must not enter derived
// diagnostics or a retained form model.
#[derive(Deserialize)]
pub(crate) struct CredentialApiKeySubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) provider: String,
    pub(crate) name: String,
    pub(crate) value: String,
    #[serde(default)]
    pub(crate) expiration_utc: String,
}

// Deliberately not Debug: submitted registry password/token material must not
// enter derived diagnostics or a retained form model.
#[derive(Deserialize)]
pub(crate) struct CredentialRegistrySubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    #[serde(default)]
    pub(crate) preset: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) registry_hosts: String,
    pub(crate) username: String,
    #[serde(default)]
    pub(crate) token_endpoint: String,
    pub(crate) password: String,
    #[serde(default)]
    pub(crate) expiration_utc: String,
}

// Deliberately not Debug: submitted host-bound token material must not enter
// derived diagnostics or a retained form model.
#[derive(Deserialize)]
pub(crate) struct CredentialBoundSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) presentation: String,
    #[serde(default)]
    pub(crate) hosts: String,
    #[serde(default)]
    pub(crate) headers: String,
    #[serde(default)]
    pub(crate) scheme: String,
    #[serde(default)]
    pub(crate) env_var: String,
    #[serde(default)]
    pub(crate) prefix: String,
    #[serde(default)]
    pub(crate) username: String,
    pub(crate) token: String,
    #[serde(default)]
    pub(crate) expiration_utc: String,
}

// Deliberately not Debug: submitted replacement token material must not enter
// derived diagnostics or a retained form model.
#[derive(Deserialize)]
pub(crate) struct CredentialBoundEditSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) credential_id: String,
    pub(crate) expected_revocation_generation: u64,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) presentation: String,
    #[serde(default)]
    pub(crate) hosts: String,
    #[serde(default)]
    pub(crate) headers: String,
    #[serde(default)]
    pub(crate) scheme: String,
    #[serde(default)]
    pub(crate) env_var: String,
    #[serde(default)]
    pub(crate) prefix: String,
    #[serde(default)]
    pub(crate) username: String,
    #[serde(default)]
    pub(crate) token: String,
    #[serde(default)]
    pub(crate) expiration_utc: String,
}

#[derive(Deserialize)]
pub(crate) struct CredentialSshGenerateSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) expiration_utc: String,
}

// Deliberately not Debug: private key and passphrase are write-only inputs.
#[derive(Deserialize)]
pub(crate) struct CredentialSshImportSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) name: String,
    pub(crate) private_key: String,
    #[serde(default)]
    pub(crate) passphrase: String,
    #[serde(default)]
    pub(crate) expiration_utc: String,
}

#[derive(Deserialize)]
pub(crate) struct CredentialRenameSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) credential_id: String,
    pub(crate) expected_revocation_generation: u64,
    pub(crate) expected_name: String,
    pub(crate) name: String,
}

// Deliberately not Debug: a pasted Claude subscription token is write-only.
// Both replacement fields are present together to replace an exact token.
#[derive(Deserialize)]
pub(crate) struct CredentialSubscriptionTokenSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) name: String,
    pub(crate) token: String,
    #[serde(default)]
    pub(crate) credential_id: String,
    #[serde(default)]
    pub(crate) expected_revocation_generation: Option<u64>,
}

// Deliberately not Debug: replacement API-key material is write-only.
#[derive(Deserialize)]
pub(crate) struct CredentialRotateSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) credential_id: String,
    pub(crate) expected_revocation_generation: u64,
    pub(crate) value: String,
    #[serde(default)]
    pub(crate) expiration_utc: String,
}

#[derive(Deserialize)]
pub(crate) struct CredentialRevisionSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) credential_id: String,
    pub(crate) expected_revocation_generation: u64,
}

// Deliberately not Debug: the stream may expose a one-time device code only in
// its no-store response, never through a retained submission diagnostic.
#[derive(Deserialize)]
pub(crate) struct CredentialOAuthSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) provider: String,
    #[serde(default)]
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) credential_id: String,
    #[serde(default)]
    pub(crate) expected_revocation_generation: Option<u64>,
    #[serde(default)]
    pub(crate) confirm_reconnect: String,
}

// Deliberately not Debug: although this form has no provider material, it
// starts an authorization redirect and carries a session-bound CSRF token.
#[derive(Deserialize)]
pub(crate) struct GitHubAppAuthorizationSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    #[serde(default)]
    pub(crate) credential_id: String,
    #[serde(default)]
    pub(crate) expected_revocation_generation: Option<u64>,
    #[serde(default)]
    pub(crate) confirm_reconnect: String,
}

/// The CSRF token rendered into the shared navigation's forms. It is written
/// into HTML but kept out of debug output.
#[derive(Clone, Default)]
pub(crate) struct PageCsrfToken(String);

impl PageCsrfToken {
    pub(crate) fn from_headers(headers: &axum::http::HeaderMap) -> Self {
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
pub(crate) struct DashboardView {
    /// The IdP's immutable account ID from this request's session check.
    /// Routes reuse it within the request instead of asking the IdP again.
    pub(crate) account_id: String,
    pub(crate) user_name: String,
    pub(crate) csrf_token: PageCsrfToken,
    pub(crate) is_admin: bool,
    pub(crate) organizations: Vec<OrganizationRow>,
    pub(crate) has_organizations: bool,
    pub(crate) organization_navigation_unavailable: bool,
    pub(crate) new_organization_url: String,
    pub(crate) settings_url: String,
    pub(crate) has_selected_organization: bool,
    pub(crate) selected_organization_name: String,
    pub(crate) selected_organization_slug: String,
    pub(crate) selected_organization_url: String,
    /// Caller holds owner or admin role in the selected organization (#7761).
    pub(crate) selected_organization_can_admin: bool,
    /// Active organization opted in to Automations (#6750).
    pub(crate) selected_organization_automations: bool,
    /// Active organization opted in to Assistant channels (#6875).
    pub(crate) selected_organization_assistant_channels: bool,
    /// Active organization opted in to managed Tailscale (#5741).
    pub(crate) selected_organization_tailscale: bool,
    /// Active organization opted in to Codewire Artifacts (#8074).
    pub(crate) selected_organization_artifacts: bool,
    /// Active organization opted in to the Agent Mesh Inbox & Orbit view.
    pub(crate) selected_organization_mesh_inbox: bool,
    /// Active organization opted in to Organization OpenTelemetry export (#8418).
    pub(crate) selected_organization_otel_export: bool,
    pub(crate) sandboxes: Vec<EnvironmentRow>,
    pub(crate) recent_sandboxes: Vec<EnvironmentRow>,
    pub(crate) sandbox_rail_available: bool,
    pub(crate) sandbox_rail_loading: bool,
    pub(crate) sandbox_total: usize,
    pub(crate) sandbox_running: usize,
    pub(crate) sandbox_stopped: usize,
    pub(crate) sandbox_attention: usize,
    pub(crate) provisioned_cpu_millicores: i64,
    pub(crate) provisioned_memory_mb: i64,
    pub(crate) provisioned_disk_gb: i64,
    /// This browser collapsed the desktop sidebar to its rail.
    pub(crate) sidebar_collapsed: bool,
    /// The header's Support link (`mailto:`); empty hides the button.
    pub(crate) support_mailto: String,
    /// This deployment serves the public Updates page, so the sidebar links it.
    pub(crate) updates_enabled: bool,
    /// Currently viewing the signed-in Updates page, so the sidebar marks it active.
    pub(crate) updates_active: bool,
    /// Resolved UI locale and translation helper for this request.
    pub(crate) i18n: crate::i18n::I18n,
}

impl DashboardView {
    /// The switcher's monogram: the selected organization's first letter.
    pub(crate) fn selected_organization_initial(&self) -> String {
        self.selected_organization_name
            .chars()
            .find(|character| character.is_alphanumeric())
            .map_or_else(
                || "·".to_owned(),
                |initial| initial.to_uppercase().collect(),
            )
    }

    /// The account row's monogram: the signed-in user's first letter.
    pub(crate) fn user_initial(&self) -> String {
        self.user_name
            .chars()
            .find(|character| character.is_alphanumeric())
            .map_or_else(
                || "·".to_owned(),
                |initial| initial.to_uppercase().collect(),
            )
    }

    /// Unique sorted Mesh network names referenced by Sandboxes in the rail.
    pub(crate) fn sidebar_mesh_networks(&self) -> Vec<String> {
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

    pub(crate) fn select_organization(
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
pub(crate) struct OrganizationRow {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) slug: String,
    pub(crate) role: &'static str,
    pub(crate) can_admin: bool,
    pub(crate) billing_plan: String,
    pub(crate) url: String,
    /// When the user joined, for the account page (#4519); empty if unknown.
    pub(crate) joined: String,
    /// The user is its only owner, so cannot leave it.
    pub(crate) only_owner: bool,
    /// Agent chat tabs enabled in the Sandbox view (on by default; can be
    /// disabled per organization by a global admin).
    pub(crate) agent_chat: bool,
    /// Organization opted in to Automations (#6750).
    pub(crate) automations: bool,
    /// Organization opted in to gVisor environments (#6935).
    pub(crate) gvisor_environments: bool,
    /// Organization opted in to managed Tailscale (#5741).
    pub(crate) tailscale: bool,
    /// Organization is waiting for cloud capacity activation.
    pub(crate) cloud_activation_pending: bool,
    /// Organization opted in to Assistant channels (#6875).
    pub(crate) assistant_channels: bool,
    /// Organization opted in to Codewire Artifacts (#8074).
    pub(crate) artifacts: bool,
    /// Organization opted in to the Agent Mesh Inbox & Orbit view.
    pub(crate) mesh_inbox: bool,
    /// Organization opted in to Organization OpenTelemetry export (#8418).
    pub(crate) otel_export: bool,
}

impl OrganizationRow {
    /// A readable organization name; an empty name falls back to its slug so
    /// a missing value never renders blank.
    pub(crate) fn display_name(&self) -> &str {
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
pub(crate) struct OrganizationContext {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) slug: String,
    pub(crate) can_admin: bool,
    pub(crate) agent_chat: bool,
    pub(crate) automations: bool,
    pub(crate) gvisor_environments: bool,
    pub(crate) tailscale: bool,
    pub(crate) cloud_activation_pending: bool,
    pub(crate) assistant_channels: bool,
    pub(crate) artifacts: bool,
    pub(crate) mesh_inbox: bool,
    pub(crate) otel_export: bool,
    pub(crate) environments_url: String,
    pub(crate) presets_url: String,
    pub(crate) secrets_url: String,
    pub(crate) api_keys_url: String,
    pub(crate) members_url: String,
    pub(crate) billing_url: String,
    pub(crate) i18n: crate::i18n::I18n,
}

impl OrganizationContext {
    pub(crate) fn from_row(row: &OrganizationRow) -> Self {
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

    pub(crate) fn with_i18n(mut self, i18n: crate::i18n::I18n) -> Self {
        self.i18n = i18n;
        self
    }
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentPortRow {
    pub(crate) id: String,
    pub(crate) port: i32,
    pub(crate) label: String,
    pub(crate) access: &'static str,
    pub(crate) preview_url: String,
    pub(crate) has_preview: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentRow {
    pub(crate) id: String,
    pub(crate) created_by: String,
    pub(crate) visibility: &'static str,
    pub(crate) desktop_wallpaper: &'static str,
    pub(crate) lifecycle_only: bool,
    pub(crate) name: String,
    pub(crate) state: &'static str,
    pub(crate) state_tone: &'static str,
    pub(crate) state_symbol: &'static str,
    /// "idle" when it stopped itself (#3384), "credit" when the 24-hour credit
    /// stop stopped it (#6108), or a hibernate transition reason. The state
    /// pill reads "stopped (credit)" for a credit stop and plain "stopped"
    /// otherwise.
    pub(crate) stop_reason: &'static str,
    /// Its idle timeout in seconds, 0 for off (#3384).
    pub(crate) idle_stop_seconds: i32,
    /// Projected Unix timestamp when an idle Sandbox will stop, set once it
    /// enters its pre-stop warning window (#6109).
    pub(crate) idle_stop_at: Option<i64>,
    /// Whether this running `standard` Sandbox's VM is paused in memory (#5529).
    /// Its stored state stays "running"; the state pill reads "suspended".
    pub(crate) suspended: bool,
    /// Relative time it suspended, or "" (#5529).
    pub(crate) suspended_at: String,
    /// Whether this stopped `standard` Sandbox holds a restorable hibernate
    /// memory image (#6647). The state pill reads "hibernated".
    pub(crate) hibernated: bool,
    /// Why it hibernated: "idle", "user", or "" (#6647).
    pub(crate) hibernate_reason: &'static str,
    /// Relative time it hibernated, or "" (#6647).
    pub(crate) hibernated_at: String,
    /// Its idle hibernate timeout in seconds, 0 for off (#6647).
    pub(crate) idle_hibernate_seconds: i32,
    /// Set when the last start could not restore from hibernate and booted
    /// cold from disks (processes lost, files kept), naming the reason (#6647).
    pub(crate) hibernate_fallback_reason: String,
    pub(crate) preset_name: String,
    pub(crate) image: String,
    pub(crate) region: String,
    pub(crate) isolation_tier: &'static str,
    pub(crate) dedicated_cpu: bool,
    pub(crate) last_event: String,
    pub(crate) created: String,
    pub(crate) deletion_state: &'static str,
    pub(crate) shutdown_at: Option<String>,
    pub(crate) shutdown_at_label: String,
    pub(crate) ttl_label: String,
    /// What its running time has cost at the organization's rate card, such
    /// as "€0.42"; empty where nothing is charged or billing is unavailable
    /// (`billing_banner::price_sandbox`).
    pub(crate) cost: String,
    /// Seconds it has run, which `cost` is priced from.
    pub(crate) running_seconds: i64,
    pub(crate) running_time: String,
    pub(crate) resources: String,
    pub(crate) cpu_millicores: i32,
    pub(crate) memory_mb: i32,
    pub(crate) disk_gb: i32,
    /// Its size at the rate card, such as "€0.20127/h"; empty as `cost` is.
    pub(crate) hourly_rate: String,
    pub(crate) can_start: bool,
    pub(crate) can_stop: bool,
    pub(crate) can_destroy: bool,
    /// Setup still owns this running Sandbox: it has neither completed nor
    /// recorded a failure. Orchestration refuses Resize in this window, so
    /// Resize waits and says why. Presentation only, never authorization.
    pub(crate) setup_running: bool,
    /// What the page says of a running Sandbox whose setup failed and has not
    /// completed since, bounded for display; empty otherwise. Its terminals
    /// open under it (#4767). The viewer already receives it from GetEnvironment.
    pub(crate) setup_failure: String,
    /// What the Sandbox's state says to its user beside the state: the reason
    /// the API wrote, bounded for display, such as a crash, a runtime being
    /// replaced, a restart or a refusal for capacity (#3772). Empty when there
    /// is none.
    pub(crate) status_message: String,
    /// `danger` for a failure, `warning` for a refusal for capacity, `info`
    /// for a notice.
    pub(crate) status_tone: &'static str,
    /// The code the API wrote beside [`Self::status_message`], if any.
    pub(crate) status_code: String,
    /// The lifecycle state the Sandbox was asked to reach.
    pub(crate) desired_state: &'static str,
    pub(crate) confidential_actions_allowed: bool,
    pub(crate) vscode_url: String,
    pub(crate) ports: Vec<EnvironmentPortRow>,
    pub(crate) sources: Option<EnvironmentSourcesSummaryView>,
    /// Selected network policy name (`open`, `web`, `locked`, or custom policy
    /// name), or empty when platform network policies are off.
    pub(crate) network_policy: String,
    /// Hosted egress enforcement state (`enforced`, `enforcing`, `not_enforced`,
    /// `unconfirmed`, `failed_closed`, `unknown`, or empty when absent).
    pub(crate) egress_enforcement: &'static str,
    /// Hosted egress fail-closed code (`self_check_failed`,
    /// `policy_digest_mismatch`, `lockdown_not_applied`, or another code),
    /// non-empty only when `egress_enforcement == "failed_closed"`.
    pub(crate) egress_failure: String,
    /// Hosted Mesh Network attachment and state (`Environment.network`,
    /// `network_state`, `network_failure`, #5115).
    pub(crate) mesh_network: Option<EnvironmentMeshNetworkView>,
    /// Managed userspace Tailscale state (#5741), if configured.
    pub(crate) tailscale: Option<crate::tailscale_connect::EnvironmentTailscaleView>,
    /// Capabilities of the bound profile revision whose credential needs the
    /// viewer now, in the broker's words. Empty unless the viewer owns that
    /// profile and its credential metadata could be read for this render.
    pub(crate) credential_attention: Vec<CredentialAttentionView>,
}

impl EnvironmentRow {
    pub(crate) fn is_custom_image(&self) -> bool {
        let trimmed = self.image.trim();
        !trimmed.is_empty()
            && trimmed != codewire_workspace_image::PUBLIC_IMAGE
            && !trimmed.starts_with("ghcr.io/codewiresh/workspace@")
            && !trimmed.starts_with("ghcr.io/codewiresh/workspace-systemd@")
    }

    pub(crate) fn image_display(&self) -> &str {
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
    pub(crate) fn setup_progress_visible(&self) -> bool {
        !self.deletion_started()
            && (self.setup_running || matches!(self.state, "pending" | "creating" | "starting"))
    }

    /// The exact credential profile revision this Sandbox is bound to.
    pub(crate) fn bound_profile(&self) -> Option<(&str, u64)> {
        let sources = self.sources.as_ref()?;
        let revision = sources.selection.profile_revision?;
        let id = sources.profile_id();
        (!id.is_empty()).then_some((id, revision))
    }

    /// The bound secret project ID, when one is selected.
    pub(crate) fn bound_secret_project(&self) -> Option<&str> {
        let id = self.sources.as_ref()?.project_id();
        (!id.is_empty()).then_some(id)
    }

    /// Display label for the Sandbox's bound credential profile.
    pub(crate) fn credential_profile_label(&self) -> &str {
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
    pub(crate) fn secrets_label(&self) -> String {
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
    pub(crate) fn network_policy_label(&self) -> &str {
        if self.network_policy.is_empty() {
            "None"
        } else {
            &self.network_policy
        }
    }

    /// Whether the Sandbox has a hosted egress enforcement status to display.
    pub(crate) fn has_egress_status(&self) -> bool {
        !self.egress_enforcement.is_empty()
    }

    /// Hosted egress status in words for the Sandbox details card.
    pub(crate) fn egress_label(&self) -> String {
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
    pub(crate) fn egress_banner_notice(&self) -> Option<(&'static str, String)> {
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

    pub(crate) fn has_active_tailscale(&self) -> bool {
        self.tailscale.as_ref().is_some_and(|ts| ts.is_active())
    }

    pub(crate) fn is_tailscale_connected(&self) -> bool {
        self.tailscale.as_ref().is_some_and(|ts| ts.is_connected())
    }

    pub(crate) fn tailscale_details_label(&self) -> String {
        match &self.tailscale {
            Some(ts) => ts.details_label(),
            None => "Off".to_owned(),
        }
    }

    pub(crate) fn is_organization_visible(&self) -> bool {
        self.visibility == "organization"
    }

    pub(crate) fn visibility_label(&self) -> &'static str {
        if self.is_organization_visible() {
            "Organization"
        } else {
            "Private"
        }
    }

    pub(crate) fn visibility_icon(&self) -> &'static str {
        if self.is_organization_visible() {
            "icon-eye"
        } else {
            "icon-eye-off"
        }
    }

    pub(crate) fn visibility_tooltip(&self) -> &'static str {
        if self.is_organization_visible() {
            "Organization — usable by organization members"
        } else if self.lifecycle_only {
            "Private — only its creator can open or use; organization admins can Stop or Delete"
        } else {
            "Private — only you can open or use"
        }
    }

    pub(crate) fn interactive_actions_allowed(&self) -> bool {
        self.confidential_actions_allowed && !self.lifecycle_only
    }
    /// What the Sandbox's page says about its state (#3772).
    pub(crate) fn notice(&self) -> crate::environment_connect::SandboxNotice {
        crate::environment_connect::sandbox_notice(self)
    }

    /// The lifecycle state as people read it.
    pub(crate) fn state_label(&self) -> &'static str {
        crate::environment_connect::lifecycle::state_label(self)
    }

    pub(crate) fn sleep_overlay_mode(&self) -> &'static str {
        crate::environment_connect::lifecycle::sleep_overlay_mode(self)
    }

    pub(crate) fn hibernated_meta(&self) -> String {
        crate::environment_connect::lifecycle::hibernated_meta(self)
    }

    pub(crate) fn waking(&self) -> bool {
        crate::environment_connect::lifecycle::is_waking(self)
    }

    pub(crate) fn can_suspend(&self) -> bool {
        self.state == "running" && !self.suspended && self.isolation_tier == "standard"
    }

    pub(crate) fn can_resume(&self) -> bool {
        self.state == "running" && self.suspended && self.isolation_tier == "standard"
    }

    pub(crate) fn can_hibernate(&self) -> bool {
        self.state == "running" && self.isolation_tier == "standard"
    }

    pub(crate) fn can_snapshot(&self) -> bool {
        self.isolation_tier != "confidential"
            && (self.state == "stopped"
                || (self.state == "running" && self.isolation_tier == "standard"))
    }

    pub(crate) fn is_live_snapshot_source(&self) -> bool {
        self.state == "running" && self.isolation_tier == "standard"
    }

    pub(crate) fn can_fork(&self) -> bool {
        !self.deletion_started() && self.isolation_tier != "confidential"
    }

    pub(crate) fn can_checkpoint(&self) -> bool {
        self.state == "running" && self.isolation_tier == "standard"
    }

    pub(crate) fn can_restore_checkpoint(&self) -> bool {
        !self.deletion_started()
            && self.isolation_tier == "standard"
            && matches!(self.state, "running" | "stopped")
    }

    pub(crate) fn can_live_fork(&self) -> bool {
        self.state == "running" && self.isolation_tier == "standard"
    }

    pub(crate) fn is_standard_tier(&self) -> bool {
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
    pub(crate) fn suggested_snapshot_name(&self) -> String {
        let base = self.slug_prefix();
        if base.is_empty() {
            "sandbox-snapshot".to_owned()
        } else {
            format!("{base}-snapshot")
        }
    }

    /// Suggests a valid default checkpoint name derived from this Sandbox's name.
    pub(crate) fn suggested_checkpoint_name(&self) -> String {
        let base = self.slug_prefix();
        if base.is_empty() {
            "sandbox-checkpoint".to_owned()
        } else {
            format!("{base}-checkpoint")
        }
    }

    /// Suggests a default name for a live fork of this Sandbox.
    pub(crate) fn suggested_fork_name(&self) -> String {
        let base = self.slug_prefix();
        if base.is_empty() {
            "sandbox-fork".to_owned()
        } else {
            format!("{base}-fork")
        }
    }

    /// The workspace status bar's short automatic-deletion value, read after
    /// "TTL". A scheduled deadline renders its `<time>` instead.
    pub(crate) fn auto_delete_label(&self) -> &'static str {
        match self.deletion_state {
            "protected" => "off (protected)",
            "unavailable" => "unavailable",
            _ => "off",
        }
    }

    /// Delete was accepted: the Sandbox is going or gone, so no lifecycle,
    /// resource or connection action applies to it any more.
    pub(crate) fn deletion_started(&self) -> bool {
        matches!(self.state, "destroying" | "destroyed")
    }

    pub(crate) fn cpu_resize_choices(&self) -> Vec<ResourceChoice> {
        current_resource_choices(CPU_CHOICES, self.cpu_millicores, "millicores")
    }

    pub(crate) fn memory_resize_choices(&self) -> Vec<ResourceChoice> {
        current_resource_choices(MEMORY_CHOICES, self.memory_mb, "MiB")
    }

    /// The disk field's upper bound: the hosted limit, or a larger disk's own
    /// size, so a CPU or memory resize can still submit it unchanged.
    pub(crate) fn disk_resize_max(&self) -> i64 {
        i64::from(DISK_MAX_GIB).max(i64::from(self.disk_gb))
    }

    /// Field ids for this Sandbox's row Resize form; unique within the list.
    pub(crate) fn row_resize_fields_id(&self) -> String {
        format!("resize-{}", self.id)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentSourcesSummaryView {
    pub(crate) selection: codewire_proto::codewire::v1::EnvironmentSourceSelection,
    pub(crate) operation_generation: u64,
    pub(crate) project: String,
    /// The organization's name for the bound secret project, when readable.
    pub(crate) project_name: String,
    pub(crate) organization: bool,
    pub(crate) personal: bool,
    pub(crate) profile: String,
    pub(crate) profile_revision: String,
    /// The viewer's own name for the bound profile, when they can read it.
    pub(crate) profile_name: String,
}

impl EnvironmentSourcesSummaryView {
    pub(crate) fn project_id(&self) -> &str {
        self.project
            .strip_prefix("platform:id:")
            .unwrap_or_default()
    }

    pub(crate) fn environment_id(&self) -> &str {
        self.selection
            .secrets
            .as_option()
            .and_then(|secrets| secrets.environment.strip_prefix("platform:id:"))
            .unwrap_or_default()
    }

    pub(crate) fn profile_id(&self) -> &str {
        self.profile
            .strip_prefix("platform:id:")
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentSourcesEditView {
    pub(crate) environment_id: String,
    pub(crate) environment_name: String,
    pub(crate) expected: EnvironmentSourcesSummaryView,
    pub(crate) fields: EnvironmentSourceFieldsView,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentResizeConfirmationView {
    pub(crate) environment_id: String,
    pub(crate) environment_name: String,
    pub(crate) request_id: String,
    pub(crate) previous_resources: String,
    pub(crate) desired_resources: String,
    pub(crate) cpu_millicores: i32,
    pub(crate) memory_mb: i32,
    pub(crate) disk_gb: i32,
    pub(crate) execution_mode: &'static str,
    pub(crate) requires_restart: bool,
    pub(crate) active_session_count: i32,
    pub(crate) active_sessions_will_be_terminated: bool,
    pub(crate) reason: String,
    pub(crate) warnings: Vec<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentResizeOperationView {
    pub(crate) environment_id: String,
    pub(crate) operation_id: String,
    pub(crate) state: &'static str,
    pub(crate) desired_resources: String,
    pub(crate) applied_resources: String,
    pub(crate) failure: String,
    pub(crate) active: bool,
    pub(crate) pod_replaced: bool,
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
    pub(crate) fn detail_url(&self, slug: &str) -> Option<String> {
        resize_detail_url(slug, &self.environment_id)
    }
}

impl EnvironmentResizeOperationView {
    pub(crate) fn detail_url(&self, slug: &str) -> Option<String> {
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
pub(crate) struct TerminalPageView {
    pub(crate) account_id: String,
    pub(crate) organization_id: String,
    pub(crate) environment: EnvironmentRow,
    pub(crate) skills: Vec<String>,
    pub(crate) websocket_origin: String,
    pub(crate) list_context: SandboxListContext,
    pub(crate) list_url: String,
    pub(crate) message: String,
    pub(crate) error: String,
}

/// Navigation metadata only: neither an organization authority nor a return URL.
#[derive(Clone, Debug, Default, Deserialize)]
pub(crate) struct SandboxListContext {
    #[serde(default)]
    pub(crate) list_search: String,
    #[serde(default)]
    pub(crate) list_state: String,
}

impl SandboxListContext {
    pub(crate) fn new(search: &str, state: &str) -> Self {
        Self {
            list_search: search
                .chars()
                .filter(|character| !character.is_control())
                .take(128)
                .collect(),
            list_state: Self::state(state).to_owned(),
        }
    }

    pub(crate) fn normalized(&self) -> Self {
        Self::new(&self.list_search, &self.list_state)
    }

    pub(crate) fn state(value: &str) -> &'static str {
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

    pub(crate) fn list_url(&self, slug: &str) -> String {
        self.path(slug, None)
    }

    pub(crate) fn detail_url(&self, slug: &str, environment_id: &str) -> String {
        self.path(slug, Some(environment_id))
    }

    pub(crate) fn snapshots_fragment_url(
        &self,
        slug: &str,
        environment_id: &str,
        return_to: &str,
    ) -> String {
        self.sandbox_fragment_url(slug, environment_id, "sandbox-snapshots", return_to)
    }

    pub(crate) fn checkpoints_fragment_url(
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
pub(crate) struct EnvironmentPresetOption {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) image: String,
    pub(crate) default_cpu_millicores: Option<u32>,
    pub(crate) default_memory_mib: Option<u64>,
    pub(crate) default_disk_gib: Option<u64>,
    pub(crate) default_ttl_seconds: Option<i32>,
    pub(crate) default_install_command: String,
    pub(crate) default_startup_script: String,
    pub(crate) default_app_ports: Vec<EnvironmentAppPortFormRow>,
    pub(crate) has_repositories: bool,
    pub(crate) uses_protected_secret_bindings: bool,
    #[allow(dead_code)]
    pub(crate) official: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentRepositoryFormRow {
    pub(crate) index: usize,
    pub(crate) url: String,
    pub(crate) branch: String,
    pub(crate) mount_path: String,
}

impl EnvironmentRepositoryFormRow {
    pub(crate) fn mount_suffix(&self) -> &str {
        workspace_mount_suffix(&self.mount_path)
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct EnvironmentAppPortFormRow {
    pub(crate) index: usize,
    pub(crate) port: String,
    pub(crate) label: String,
    pub(crate) access: String,
    pub(crate) port_error: String,
    pub(crate) label_error: String,
    pub(crate) access_error: String,
}

impl EnvironmentAppPortFormRow {
    pub(crate) fn access_selected(&self, value: &str) -> bool {
        self.access == value
    }
}

/// Selection metadata only. No application value or provider material belongs
/// in a form model, including when an upstream selection cannot be loaded.
#[derive(Clone, Debug, Default)]
pub(crate) struct EnvironmentSourceFieldsView {
    pub(crate) selection: Option<codewire_proto::codewire::v1::EnvironmentSourceSelection>,
    pub(crate) personal_selected: bool,
    pub(crate) organization_selected: bool,
    pub(crate) projects: Vec<EnvironmentSecretProjectOption>,
    pub(crate) project_environments: Vec<EnvironmentSecretProjectEnvironmentOption>,
    pub(crate) profiles: Vec<EnvironmentCredentialProfileOption>,
    pub(crate) github_connections: Vec<EnvironmentGithubConnectionOption>,
    pub(crate) project_error: String,
    pub(crate) project_environment_error: String,
    pub(crate) profile_error: String,
    pub(crate) github_connection_error: String,
    pub(crate) project_selection_error: String,
    pub(crate) project_environment_selection_error: String,
    pub(crate) profile_selection_error: String,
    // Readable metadata is not proof that a placement can deliver it. The
    // mutation adapter enables these only with the corresponding backend path.
    pub(crate) application_selection_enabled: bool,
    pub(crate) credential_selection_enabled: bool,
    pub(crate) personal_credentials_confirmed: bool,
    pub(crate) personal_secrets_confirmed: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentSecretProjectOption {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) environment_count: i64,
    pub(crate) selected: bool,
    pub(crate) synthetic: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentSecretProjectEnvironmentOption {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) selected: bool,
    pub(crate) synthetic: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentCredentialProfileOption {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) revision: u64,
    pub(crate) identity_count: usize,
    pub(crate) is_default: bool,
    pub(crate) bound_revision: bool,
    pub(crate) synthetic: bool,
    pub(crate) selected: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentGithubConnectionOption {
    /// The credential's id, which names its row dialogs on the Credentials
    /// page.
    pub(crate) credential_id: String,
    pub(crate) account: String,
    pub(crate) connection: GithubConnectionState,
}

impl EnvironmentGithubConnectionOption {
    pub(crate) fn state(&self) -> &'static str {
        match self.connection {
            GithubConnectionState::Inactive => "inactive",
            GithubConnectionState::Connected => "connected",
        }
    }
}

impl EnvironmentSourceFieldsView {
    pub(crate) fn has_selected_profile(&self) -> bool {
        self.profiles.iter().any(|profile| profile.selected)
    }

    pub(crate) fn has_connected_github(&self) -> bool {
        self.github_connections
            .iter()
            .any(|connection| connection.connection == GithubConnectionState::Connected)
    }

    pub(crate) fn github_connection(&self) -> Option<&EnvironmentGithubConnectionOption> {
        self.github_connections.first()
    }

    /// One of `connected`, `inactive` (reconnect required), `unavailable`
    /// (the connection could not be loaded) or `not-configured`.
    pub(crate) fn github_connection_state(&self) -> &'static str {
        if !self.github_connection_error.is_empty() {
            return "unavailable";
        }
        self.github_connection()
            .map_or("not-configured", EnvironmentGithubConnectionOption::state)
    }

    pub(crate) fn github_connection_account(&self) -> &str {
        self.github_connection()
            .map_or("", |connection| connection.account.as_str())
    }

    /// The Credentials dialog behind the GitHub browser's setup link, chosen
    /// as its label is: "Manage GitHub connection" opens the list, "Reconnect
    /// GitHub" that connection's Reconnect, and "Connect GitHub" the Connect
    /// dialog, which also says so when the account turns out to be connected.
    pub(crate) fn github_setup_dialog(&self) -> String {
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
pub(crate) enum GithubConnectionState {
    Inactive,
    Connected,
}

/// Create's fixed resource choices, as `(value, label)`. Resize offers the
/// same CPU and memory catalog; this is the only copy of it.
pub(crate) const CPU_CHOICES: &[(u32, &str)] = &[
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
pub(crate) const MEMORY_CHOICES: &[(u32, &str)] = &[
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
pub(crate) const DISK_CHOICES: &[(u32, &str)] = &[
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
pub(crate) const DISK_MAX_GIB: u32 = codewire_project::compute_defaults::HOSTED_MAX_DISK_GIB as u32;

/// One native `<option>` of a resource select.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ResourceChoice {
    pub(crate) value: String,
    pub(crate) label: String,
    pub(crate) selected: bool,
    /// The one extra option for a value outside the catalog.
    pub(crate) off_catalog: bool,
    /// True when this catalog choice exceeds the organization's active plan.
    pub(crate) disabled: bool,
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
pub(crate) struct EnvironmentCreateFormView {
    pub(crate) csrf_token: String,
    pub(crate) draft_actor: String,
    pub(crate) draft_organization: String,
    pub(crate) draft_id: String,
    pub(crate) draft_return: crate::environment_drafts::DraftReturn,
    pub(crate) draft_restore_allowed: bool,
    pub(crate) draft_restored: bool,
    pub(crate) options_loading: bool,
    pub(crate) expanded: bool,
    pub(crate) name: String,
    pub(crate) placement: String,
    pub(crate) region: String,
    pub(crate) regions: Vec<crate::environment_connect::RegionOptionView>,
    pub(crate) preset_id: String,
    pub(crate) source_snapshot_id: String,
    pub(crate) snapshot_query: String,
    pub(crate) preset_name: String,
    pub(crate) preset_error: String,
    pub(crate) preset_saved: bool,
    pub(crate) network_policy: String,
    pub(crate) network_policies: Option<crate::network_policies_connect::PolicyList>,
    pub(crate) mesh_network_selection: String,
    pub(crate) mesh_network_custom: String,
    pub(crate) mesh_network_access: String,
    pub(crate) mesh_networks: Vec<crate::mesh_connect::MeshNetworkSummaryRow>,
    pub(crate) tailscale_selection: String,
    pub(crate) tailscale_control_url: String,
    pub(crate) tailscale_accept_routes: bool,
    pub(crate) tailscale_connections: Option<crate::tailscale_connect::TailscaleConnectionsList>,
    pub(crate) visibility: String,
    pub(crate) desktop_wallpaper: String,
    pub(crate) image: String,
    pub(crate) repositories: Vec<EnvironmentRepositoryFormRow>,
    pub(crate) install_command: String,
    pub(crate) startup_script: String,
    pub(crate) environment_vars: String,
    pub(crate) environment_vars_error: String,
    pub(crate) repository_skills: String,
    pub(crate) repository_skills_error: String,
    pub(crate) cpu: String,
    pub(crate) memory: String,
    pub(crate) disk: String,
    pub(crate) ttl: String,
    pub(crate) idle_stop: String,
    pub(crate) idle_suspend: String,
    pub(crate) idle_hibernate: String,
    pub(crate) dedicated_cpu: bool,
    pub(crate) isolation_tier: String,
    pub(crate) confidential_available: bool,
    pub(crate) show_confidential_controls: bool,
    pub(crate) gvisor_available: bool,
    pub(crate) preview_base_domain: String,
    pub(crate) github_install_url: String,
    pub(crate) app_ports: Vec<EnvironmentAppPortFormRow>,
    pub(crate) presets: Vec<EnvironmentPresetOption>,
    pub(crate) snapshots: Vec<crate::snapshot_connect::SnapshotRow>,
    pub(crate) hosts: Vec<crate::hosts_connect::PlacementHostOption>,
    pub(crate) sources: EnvironmentSourceFieldsView,
    pub(crate) placement_error: String,
    pub(crate) snapshot_error: String,
    pub(crate) repo_error: String,
    pub(crate) image_error: String,
    pub(crate) name_error: String,
    pub(crate) cpu_error: String,
    pub(crate) memory_error: String,
    pub(crate) disk_error: String,
    pub(crate) ttl_error: String,
    pub(crate) idle_stop_error: String,
    pub(crate) idle_suspend_error: String,
    pub(crate) idle_hibernate_error: String,
    pub(crate) form_error: String,
    /// Billing refuses cloud Sandboxes for this organization: the drawer says
    /// why and offers billing in place of Create. Read with the choices.
    pub(crate) credit_refusal: Option<crate::billing_banner::CreditRefusal>,
    /// The account or organization is locked (e.g. awaiting activation), so
    /// Create Sandbox renders only the lock icon and explanation with no form.
    pub(crate) account_locked: bool,
    /// Inline plan gate shown instead of the Create form when a metered,
    /// non-exempt, activated organization has no active Cloud plan (#7762).
    pub(crate) plan_gate: Option<PlanGateView>,
    /// Active plan resource limits for the organization, when metered.
    pub(crate) plan_limits: Option<crate::billing_connect::PlanResourceLimits>,
    /// Whether the organization's plan or rate card allows Reserved CPU.
    pub(crate) reserved_cpu_allowed: bool,
    /// Cached gVisor compute discount percentage (`0..=100`), defaulting to
    /// `50%` when unset.
    pub(crate) gvisor_discount_percent: Option<u32>,
}

/// Inline plan-selection gate shown inside Create Sandbox (`/{slug}/new/`)
/// when a metered, non-exempt, activated organization has no active plan (#7762).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct PlanGateView {
    /// `"none"` (no plan selected) or `"inactive"` (canceled/unpaid/etc.).
    pub(crate) state: String,
    pub(crate) credit_balance: Option<String>,
    pub(crate) signup_credit: Option<String>,
    pub(crate) has_payment_method: bool,
    pub(crate) stripe_publishable_key: String,
    pub(crate) return_to: String,
    pub(crate) error: String,
}

impl PlanGateView {
    pub(crate) fn is_inactive(&self) -> bool {
        self.state == "inactive"
    }
}

/// Repository rows one Create form may submit (indexes `0..MAX`). The browser
/// stops offering GitHub repositories at this count instead of submitting a
/// form the server refuses.
pub(crate) const MAX_CREATE_REPOSITORIES: usize = 108;

impl EnvironmentCreateFormView {
    pub(crate) fn plan_gated(&self) -> bool {
        self.plan_gate.is_some() && !self.has_selected_host_placement()
    }

    pub(crate) fn first_selectable_host_id(&self) -> Option<&str> {
        self.hosts
            .iter()
            .find(|host| host.selectable)
            .map(|host| host.id.as_str())
    }
    /// The product's default workspace image at its public mirror, rendered
    /// as the image field's placeholder so the browser reset control needs no
    /// copy of it. Orchestration resolves it to the same digest at the
    /// deployment's configured repository.
    pub(crate) fn default_image(&self) -> &'static str {
        codewire_workspace_image::PUBLIC_IMAGE
    }

    pub(crate) fn uses_custom_image(&self) -> bool {
        let trimmed = self.image.trim();
        !trimmed.is_empty() && trimmed != self.default_image()
    }

    pub(crate) fn image_summary(&self) -> &str {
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

    pub(crate) fn repository_limit(&self) -> usize {
        MAX_CREATE_REPOSITORIES
    }

    pub(crate) fn mesh_network_summary(&self) -> String {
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

    pub(crate) fn tailscale_summary(&self) -> String {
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
    pub(crate) fn creation_draft_parameter(&self) -> String {
        if crate::environment_drafts::canonical_id(&self.draft_id) {
            format!("creation_draft={}", self.draft_id)
        } else {
            String::new()
        }
    }

    /// Canonical URL that opens this rendered Create Sandbox drawer
    /// (`data-create-url`), matching `window.location` so `dashboard.js` keeps
    /// the drawer open on load and fragment refreshes.
    pub(crate) fn create_url(&self, environments_url: &str) -> String {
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
    pub(crate) fn github_setup_href(&self) -> String {
        credential_settings_href(
            &self.creation_draft_parameter(),
            &self.sources.github_setup_dialog(),
        )
    }

    pub(crate) fn cpu_choices(&self) -> Vec<ResourceChoice> {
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

    pub(crate) fn memory_choices(&self) -> Vec<ResourceChoice> {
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

    pub(crate) fn disk_choices(&self) -> Vec<ResourceChoice> {
        let cap = self.plan_limits.as_ref().map(|limits| limits.max_disk_gib);
        resource_choices_with_cap(DISK_CHOICES, &self.disk, cap, || {
            create_off_catalog_label(&self.disk, "GiB")
        })
    }

    pub(crate) fn plan_limits_note(&self) -> Option<String> {
        let limits = self.plan_limits.as_ref()?;
        Some(format!(
            "{} allows up to {} vCPU · {} GiB RAM · {} GiB disk per Sandbox.",
            limits.plan_name, limits.max_vcpu, limits.max_memory_gib, limits.max_disk_gib
        ))
    }

    pub(crate) fn gvisor_option_label(&self) -> String {
        match self.gvisor_discount_percent.unwrap_or(50) {
            0 => "gVisor".to_owned(),
            percent => format!("gVisor ({percent}% off compute)"),
        }
    }

    pub(crate) fn resources_summary(&self) -> String {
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
    pub(crate) fn ttl_placeholder(&self) -> String {
        self.preset_ttl()
            .unwrap_or_else(|| "Not scheduled".to_owned())
    }

    /// Show the selected preset's default lifetime unless the field holds the
    /// user's own value. Legacy `0`, `infinity` and `∞` also ask for the
    /// default, and never come back as field text.
    pub(crate) fn follow_preset_ttl(&mut self) {
        if ttl_uses_default(&self.ttl) {
            self.ttl = self.preset_ttl().unwrap_or_default();
        }
    }

    pub(crate) fn isolation_selected(&self, value: &str) -> bool {
        self.isolation_tier == value
    }

    pub(crate) fn isolation_summary(&self) -> String {
        match self.isolation_tier.as_str() {
            "gvisor" if self.gvisor_available => self.gvisor_option_label(),
            "confidential" if self.confidential_available => "Confidential".to_owned(),
            _ => "Standard".to_owned(),
        }
    }

    pub(crate) fn visibility_selected(&self, value: &str) -> bool {
        let current = if self.visibility == "organization" {
            "organization"
        } else {
            "private"
        };
        current == value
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

    pub(crate) fn visibility_summary(&self, org_name: &str) -> String {
        if self.is_organization_visible() {
            format!("Organization · {org_name}")
        } else {
            "Private · Only you".to_owned()
        }
    }

    pub(crate) fn desktop_wallpaper_selected(&self, value: &str) -> bool {
        let current = if self.desktop_wallpaper == "black" {
            "black"
        } else {
            "anime"
        };
        current == value
    }

    pub(crate) fn desktop_wallpaper_summary(&self) -> &'static str {
        if self.desktop_wallpaper == "black" {
            "Black"
        } else {
            "Anime"
        }
    }

    pub(crate) fn has_selected_snapshot(&self) -> bool {
        !self.source_snapshot_id.is_empty()
    }

    pub(crate) fn selected_snapshot_min_disk_gib(&self) -> u64 {
        self.snapshots
            .iter()
            .find(|snapshot| snapshot.id == self.source_snapshot_id)
            .map(|snapshot| snapshot.size_gib)
            .unwrap_or(0)
    }

    pub(crate) fn has_selected_host_placement(&self) -> bool {
        self.placement.starts_with("host:")
    }

    pub(crate) fn placement_is_host(&self, id: &str) -> bool {
        self.placement.strip_prefix("host:") == Some(id)
    }

    pub(crate) fn has_non_source_errors(&self) -> bool {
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

    pub(crate) fn has_errors(&self) -> bool {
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
pub(crate) struct EnvironmentPortPanelView {
    pub(crate) environment_id: String,
    pub(crate) environment_name: String,
    pub(crate) mesh_network: Option<EnvironmentMeshNetworkView>,
    pub(crate) ports: Vec<EnvironmentPortRow>,
    pub(crate) port: String,
    pub(crate) label: String,
    pub(crate) access: String,
    pub(crate) form_error: String,
    pub(crate) port_error: String,
    pub(crate) label_error: String,
    pub(crate) access_error: String,
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentTrustSummaryView {
    pub(crate) environment_id: String,
    pub(crate) environment_name: String,
    pub(crate) trust_level: String,
    pub(crate) production_verified: bool,
    pub(crate) attestation_status: String,
    pub(crate) tee: String,
    pub(crate) report_source: String,
    pub(crate) attested_at: String,
    pub(crate) verified_at: String,
    pub(crate) report_version: String,
    pub(crate) vmpl: String,
    pub(crate) firmware_current: String,
    pub(crate) firmware_committed: String,
    pub(crate) reported_tcb_summary: String,
    pub(crate) guest_policy_summary: String,
    pub(crate) trustee_status: String,
    pub(crate) trustee_policy: String,
    pub(crate) trustee_reference_values: String,
    pub(crate) trustee_resource_uri: String,
    pub(crate) ear_trustworthiness_summary: String,
    pub(crate) provenance_status: String,
    pub(crate) provenance_source: String,
    pub(crate) provenance_guest_image: String,
    pub(crate) provenance_notes: Vec<String>,
    pub(crate) warnings: Vec<String>,
}

impl EnvironmentTrustSummaryView {
    pub(crate) fn status_tone(&self) -> &'static str {
        match self.attestation_status.as_str() {
            "verified" => "success",
            "unverified" => "warning",
            _ => "neutral",
        }
    }

    pub(crate) fn status_label(&self) -> &'static str {
        match self.attestation_status.as_str() {
            "verified" => "Attestation verified",
            "unverified" => "Unverified",
            _ => "Not confidential",
        }
    }

    pub(crate) fn tee_label(&self) -> &str {
        match self.tee.as_str() {
            "sev-snp" => "AMD SEV-SNP",
            "none" | "" => "None",
            other => other,
        }
    }

    pub(crate) fn trust_level_label(&self) -> &str {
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
    pub(crate) fn access_selected(&self, value: &str) -> bool {
        self.access == value
    }
}

#[derive(Clone, Debug)]
pub(crate) struct EnvironmentsPageView {
    pub(crate) environments: Vec<EnvironmentRow>,
    pub(crate) environments_loading: bool,
    pub(crate) create_form: EnvironmentCreateFormView,
    pub(crate) source_editor: Option<EnvironmentSourcesEditView>,
    pub(crate) port_panel: Option<EnvironmentPortPanelView>,
    pub(crate) trust_summary: Option<EnvironmentTrustSummaryView>,
    pub(crate) resize_confirmation: Option<EnvironmentResizeConfirmationView>,
    pub(crate) resize_operation: Option<EnvironmentResizeOperationView>,
    pub(crate) search: String,
    pub(crate) state: String,
    /// The inventory's one polite status: an action's outcome, including what
    /// became of a Sandbox just deleted. Script replaces it as later list
    /// refreshes observe transitions.
    pub(crate) message: String,
    pub(crate) error: String,
    /// Shown instead of an empty table while the organization has no
    /// Sandboxes at all (not merely none matching a search).
    pub(crate) start: Option<SandboxStartView>,
}

/// The first-run panel of an organization with no Sandboxes: a free local
/// Sandbox on one side, a cloud one on the other. The cloud side says what the
/// standard size costs on this organization's rate card and whether a card or
/// credit is still needed; without billing it offers no price.
#[derive(Clone, Debug, Default)]
pub(crate) struct SandboxStartView {
    /// What the standard cloud size costs an hour ("€0.2091"), when metered.
    pub(crate) hourly: Option<String>,
    /// A real saved payment method is on file (`overview.has_payment_method`).
    pub(crate) has_payment_method: bool,
    /// A saved payment method or positive credit balance is on file, so a cloud
    /// Sandbox can be created now without adding a card first.
    pub(crate) can_launch_cloud: bool,
    /// The organization has an active Cloud plan (or is unmetered / billing-disabled).
    pub(crate) has_active_plan: bool,
    /// The organization pays for cloud use (billing on and not unmetered).
    pub(crate) metered: bool,
    /// Organization is waiting for cloud capacity activation.
    pub(crate) cloud_activation_pending: bool,
    /// Reserved plan display label while waiting (e.g. "Pro", "Max", "Pay as you go").
    pub(crate) pending_plan: Option<String>,
}

impl EnvironmentsPageView {
    pub(crate) fn detail_url(&self, slug: &str, environment_id: &str) -> String {
        SandboxListContext::new(&self.search, &self.state).detail_url(slug, environment_id)
    }

    pub(crate) fn snapshots_fragment_url(&self, slug: &str, environment_id: &str) -> String {
        SandboxListContext::new(&self.search, &self.state).snapshots_fragment_url(
            slug,
            environment_id,
            "list",
        )
    }

    pub(crate) fn checkpoints_fragment_url(&self, slug: &str, environment_id: &str) -> String {
        SandboxListContext::new(&self.search, &self.state).checkpoints_fragment_url(
            slug,
            environment_id,
            "list",
        )
    }

    pub(crate) fn state_selected(&self, value: &str) -> bool {
        self.state == value
    }
}

#[derive(Debug)]
pub(crate) struct MemberRow {
    pub(crate) id: String,
    pub(crate) user_id: String,
    pub(crate) display_name: String,
    pub(crate) email: String,
    pub(crate) initial: char,
    pub(crate) role: &'static str,
    pub(crate) is_owner: bool,
    pub(crate) assignments: Vec<AssignmentView>,
    pub(crate) selected_assignments: Vec<String>,
}

impl MemberRow {
    pub(crate) fn assignment_selected(&self, value: &str) -> bool {
        self.selected_assignments.iter().any(|item| item == value)
    }
}

#[derive(Debug)]
pub(crate) struct InvitationRow {
    pub(crate) id: String,
    pub(crate) email: String,
    pub(crate) inviter_name: String,
    pub(crate) role: &'static str,
    pub(crate) expires: String,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct AssignmentView {
    pub(crate) value: &'static str,
    pub(crate) label: &'static str,
    pub(crate) tone: &'static str,
}

pub(crate) const ASSIGNMENTS: [AssignmentView; 7] = [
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
pub(crate) struct InviteFormView {
    pub(crate) email: String,
    pub(crate) role: String,
    pub(crate) assignments: Vec<String>,
    pub(crate) email_error: String,
    pub(crate) role_error: String,
    pub(crate) form_error: String,
    pub(crate) expanded: bool,
}

impl InviteFormView {
    pub(crate) fn assignment_selected(&self, value: &str) -> bool {
        value == "viewer" || self.assignments.iter().any(|item| item == value)
    }

    pub(crate) fn has_errors(&self) -> bool {
        !self.email_error.is_empty() || !self.role_error.is_empty() || !self.form_error.is_empty()
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct InviteSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) email: String,
    pub(crate) role: String,
    #[serde(default)]
    pub(crate) developer: Option<String>,
    #[serde(default)]
    pub(crate) environments_admin: Option<String>,
    #[serde(default)]
    pub(crate) sandboxes_admin: Option<String>,
    #[serde(default)]
    pub(crate) billing_admin: Option<String>,
    #[serde(default)]
    pub(crate) auditor: Option<String>,
    #[serde(default)]
    pub(crate) super_admin: Option<String>,
}

impl InviteSubmission {
    pub(crate) fn assignments(&self) -> Vec<String> {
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
pub(crate) struct MemberRoleSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) user_id: String,
    pub(crate) role: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct MemberIdSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) member_id: String,
    #[serde(default)]
    pub(crate) developer: Option<String>,
    #[serde(default)]
    pub(crate) environments_admin: Option<String>,
    #[serde(default)]
    pub(crate) sandboxes_admin: Option<String>,
    #[serde(default)]
    pub(crate) billing_admin: Option<String>,
    #[serde(default)]
    pub(crate) auditor: Option<String>,
    #[serde(default)]
    pub(crate) super_admin: Option<String>,
}

impl MemberIdSubmission {
    pub(crate) fn assignments(&self) -> Vec<String> {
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
pub(crate) struct RemoveMemberSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) user_id: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct InvitationIdSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) invitation_id: String,
}

// Deliberately not Debug: a post-create rendering may contain the one-time
// invitation URL. List/read paths always leave that field empty.
pub(crate) struct MembersPageView {
    pub(crate) members: Vec<MemberRow>,
    pub(crate) invitations: Vec<InvitationRow>,
    pub(crate) assignment_options: &'static [AssignmentView],
    pub(crate) invite_form: InviteFormView,
    pub(crate) csrf_token: String,
    pub(crate) one_time_invitation_url: String,
    pub(crate) has_one_time_invitation: bool,
    pub(crate) message: String,
    pub(crate) error: String,
}

pub(crate) use crate::api_key_permissions::{
    API_KEY_PERMISSION_OPTIONS, ApiKeyCreateSubmission, ApiKeyFilterView, ApiKeyFormView,
    ApiKeyIdSubmission, ApiKeyRow, ApiKeyToggleSubmission, ApiKeysPageView, EVERY_KEY_REACH,
    PersonalApiKeyFormView, PersonalApiKeyGroupView, PersonalApiKeyRow, PersonalApiKeysPageView,
};

#[derive(Debug)]
pub(crate) struct SecretProjectRow {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) secret_count: i64,
    pub(crate) environment_count: i64,
    pub(crate) created: String,
}

#[derive(Debug, Clone)]
pub(crate) struct SecretRow {
    pub(crate) key: String,
    pub(crate) updated: String,
    pub(crate) binding: Option<crate::secret_binding::SecretBindingView>,
    pub(crate) chips: Vec<String>,
}

impl SecretRow {
    pub(crate) fn is_bound(&self) -> bool {
        self.binding.is_some()
    }

    pub(crate) fn delivery_label(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.delivery_summary.as_str())
            .unwrap_or("Plain in environment")
    }

    pub(crate) fn sent_as_label(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.sent_as.as_str())
            .unwrap_or("Authorization: Bearer")
    }

    pub(crate) fn hosts_text(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.hosts_text.as_str())
            .unwrap_or("")
    }

    pub(crate) fn preset(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.preset.as_str())
            .unwrap_or("")
    }

    pub(crate) fn header(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.header.as_str())
            .unwrap_or("")
    }

    pub(crate) fn scheme(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.scheme.as_str())
            .unwrap_or("")
    }

    pub(crate) fn presentation_kind(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.presentation_kind)
            .unwrap_or("header")
    }

    pub(crate) fn username(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.username.as_str())
            .unwrap_or("")
    }

    pub(crate) fn prefix(&self) -> &str {
        self.binding
            .as_ref()
            .map(|binding| binding.prefix.as_str())
            .unwrap_or("")
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SecretProjectEnvironmentTab {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) secret_count: i64,
    pub(crate) active: bool,
    pub(crate) url: String,
}

#[derive(Debug, Default)]
pub(crate) struct SecretProjectFormView {
    pub(crate) name: String,
    pub(crate) name_error: String,
    pub(crate) form_error: String,
    pub(crate) expanded: bool,
}

#[derive(Debug)]
pub(crate) struct SecretProjectsPageView {
    pub(crate) creation_draft_query: String,
    pub(crate) projects: Vec<SecretProjectRow>,
    pub(crate) form: SecretProjectFormView,
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) error: String,
}

// Deliberately has no secret-value field. The renderer can preserve a
// non-sensitive key and host-binding metadata after validation, but every
// response renders the value input blank so secret material cannot enter
// retained HTML.
#[derive(Debug, Default)]
pub(crate) struct SecretFormView {
    pub(crate) key: String,
    pub(crate) key_error: String,
    pub(crate) delivery: String,
    pub(crate) presentation: String,
    pub(crate) preset: String,
    pub(crate) preset_error: String,
    pub(crate) hosts: String,
    pub(crate) hosts_error: String,
    pub(crate) header: String,
    pub(crate) header_error: String,
    pub(crate) scheme: String,
    pub(crate) scheme_error: String,
    pub(crate) username: String,
    pub(crate) username_error: String,
    pub(crate) prefix: String,
    pub(crate) prefix_error: String,
    pub(crate) value_error: String,
    pub(crate) form_error: String,
    pub(crate) expanded: bool,
    pub(crate) action_key: String,
    pub(crate) action_mode: String,
}

impl SecretFormView {
    pub(crate) fn has_errors(&self) -> bool {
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

    pub(crate) fn has_sent_as_errors(&self) -> bool {
        !self.header_error.is_empty()
            || !self.scheme_error.is_empty()
            || !self.username_error.is_empty()
            || !self.prefix_error.is_empty()
    }

    pub(crate) fn is_row_action(&self, key: &str, mode: &str) -> bool {
        self.action_key == key && self.action_mode == mode
    }

    /// Selected delivery mode in the Add Secret dialog (`"plain"` or `"bound"`).
    pub(crate) fn selected_delivery(&self) -> &str {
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
    pub(crate) fn selected_presentation<'a>(&'a self, fallback: &'a str) -> &'a str {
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
pub(crate) struct PersonalSecretsPageView {
    pub(crate) creation_return_url: String,
    pub(crate) credentials_url: String,
    pub(crate) reload_url: String,
    pub(crate) account_id: String,
    pub(crate) secrets: Vec<SecretRow>,
    pub(crate) available: bool,
    pub(crate) form: SecretFormView,
    pub(crate) new_key: String,
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) error: String,
    pub(crate) active_dialog: String,
    pub(crate) first_page_url: String,
    pub(crate) next_page_url: String,
    pub(crate) action_query: String,
}

impl PersonalSecretsPageView {
    pub(crate) fn edit_delivery(&self, active: bool, row: &SecretRow) -> &str {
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

    pub(crate) fn edit_presentation<'a>(&'a self, active: bool, row: &'a SecretRow) -> &'a str {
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

    pub(crate) fn edit_preset<'a>(&'a self, active: bool, row: &'a SecretRow) -> &'a str {
        if active {
            self.form.preset.as_str()
        } else {
            row.preset()
        }
    }

    pub(crate) fn add_delivery(&self) -> &str {
        if self.active_dialog == "add-secret" {
            self.form.selected_delivery()
        } else {
            "plain"
        }
    }

    pub(crate) fn add_presentation(&self) -> &str {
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
pub(crate) struct SecretBucketPageView {
    pub(crate) creation_draft_query: String,
    pub(crate) title: String,
    pub(crate) description: String,
    pub(crate) bucket: String,
    pub(crate) is_project: bool,
    pub(crate) project_name: String,
    pub(crate) project_url: String,
    pub(crate) environments: Vec<SecretProjectEnvironmentTab>,
    pub(crate) active_env: Option<SecretProjectEnvironmentTab>,
    pub(crate) active_env_id: String,
    pub(crate) selected_by_summary: String,
    pub(crate) selected_by_count: usize,
    pub(crate) key_list_heading: String,
    pub(crate) key_list_description: String,
    pub(crate) secrets: Vec<SecretRow>,
    pub(crate) inherited_secrets: Vec<SecretRow>,
    pub(crate) can_manage: bool,
    pub(crate) form: SecretFormView,
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) error: String,
}

impl SecretBucketPageView {
    pub(crate) fn creation_draft_id(&self) -> &str {
        self.creation_draft_query
            .strip_prefix("?creation_draft=")
            .unwrap_or_default()
    }
}

#[derive(Deserialize)]
pub(crate) struct SecretSetSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) key: String,
    #[serde(default)]
    pub(crate) value: String,
    #[serde(default)]
    pub(crate) mode: String,
    #[serde(default)]
    pub(crate) delivery: String,
    #[serde(default)]
    pub(crate) presentation: String,
    #[serde(default)]
    pub(crate) preset: String,
    #[serde(default)]
    pub(crate) hosts: String,
    #[serde(default)]
    pub(crate) header: String,
    #[serde(default)]
    pub(crate) scheme: String,
    #[serde(default)]
    pub(crate) username: String,
    #[serde(default)]
    pub(crate) prefix: String,
    #[serde(default)]
    pub(crate) remove_host: String,
    #[serde(default)]
    pub(crate) env_id: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SecretKeySubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) key: String,
    #[serde(default)]
    pub(crate) env_id: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SecretRenameSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) key: String,
    pub(crate) new_key: String,
    #[serde(default)]
    pub(crate) env_id: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SecretProjectEnvCreateSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) name: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SecretProjectEnvRenameSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) env_id: String,
    pub(crate) new_name: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SecretProjectEnvDeleteSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) env_id: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SecretProjectCreateSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) name: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SecretProjectDeleteSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) project_id: String,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct PresetFormView {
    pub(crate) name: String,
    pub(crate) slug: String,
    pub(crate) description: String,
    pub(crate) image: String,
    pub(crate) cpu: String,
    pub(crate) memory: String,
    pub(crate) disk: String,
    pub(crate) ttl: String,
    pub(crate) install_command: String,
    pub(crate) startup_script: String,
    pub(crate) repositories: String,
    pub(crate) environment_vars: String,
    pub(crate) repository_skills: String,
    pub(crate) name_error: String,
    pub(crate) slug_error: String,
    pub(crate) image_error: String,
    pub(crate) cpu_error: String,
    pub(crate) memory_error: String,
    pub(crate) disk_error: String,
    pub(crate) ttl_error: String,
    pub(crate) repositories_error: String,
    pub(crate) environment_vars_error: String,
    pub(crate) repository_skills_error: String,
    pub(crate) form_error: String,
    pub(crate) expanded: bool,
}

#[derive(Debug)]
pub(crate) struct PresetRow {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) slug: String,
    pub(crate) description: String,
    pub(crate) image: String,
    pub(crate) cpu: String,
    pub(crate) memory: String,
    pub(crate) disk: String,
    pub(crate) ttl: String,
    pub(crate) skills: Vec<String>,
    pub(crate) official: bool,
    pub(crate) organization_owned: bool,
    pub(crate) form: PresetFormView,
}

#[derive(Debug)]
pub(crate) struct PresetsPageView {
    pub(crate) presets: Vec<PresetRow>,
    pub(crate) create_form: PresetFormView,
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) error: String,
}

impl PresetsPageView {
    pub(crate) fn default_image(&self) -> &'static str {
        codewire_workspace_image::PUBLIC_IMAGE
    }
}

#[derive(Deserialize)]
pub(crate) struct PresetCreateSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) slug: String,
    #[serde(default)]
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) image: String,
    pub(crate) cpu: String,
    pub(crate) memory: String,
    pub(crate) disk: String,
    #[serde(default)]
    pub(crate) ttl: String,
    #[serde(default)]
    pub(crate) install_command: String,
    #[serde(default)]
    pub(crate) startup_script: String,
    #[serde(default)]
    pub(crate) repositories: String,
    #[serde(default)]
    pub(crate) environment_vars: String,
    #[serde(default)]
    pub(crate) repository_skills: String,
}

#[derive(Deserialize)]
pub(crate) struct PresetUpdateSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) preset_id: String,
    pub(crate) name: String,
    #[serde(default)]
    pub(crate) slug: String,
    #[serde(default)]
    pub(crate) description: String,
    #[serde(default)]
    pub(crate) image: String,
    pub(crate) cpu: String,
    pub(crate) memory: String,
    pub(crate) disk: String,
    #[serde(default)]
    pub(crate) ttl: String,
    #[serde(default)]
    pub(crate) install_command: String,
    #[serde(default)]
    pub(crate) startup_script: String,
    #[serde(default)]
    pub(crate) repositories: String,
    #[serde(default)]
    pub(crate) environment_vars: String,
    #[serde(default)]
    pub(crate) repository_skills: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct PresetDeleteSubmission {
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
    pub(crate) preset_id: String,
}

#[derive(Debug, Deserialize)]
pub(crate) struct OrganizationFormSubmission {
    pub(crate) name: String,
    pub(crate) slug: String,
    #[serde(rename = "_csrf")]
    pub(crate) csrf: String,
}

#[derive(Debug, Default)]
pub(crate) struct OrganizationFormView {
    pub(crate) name: String,
    pub(crate) slug: String,
    pub(crate) name_error: String,
    pub(crate) slug_error: String,
    pub(crate) form_error: String,
}

impl OrganizationFormView {
    pub(crate) fn has_errors(&self) -> bool {
        !self.name_error.is_empty() || !self.slug_error.is_empty() || !self.form_error.is_empty()
    }
}

pub(crate) fn validate_organization_form(form: &mut OrganizationFormView) {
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

pub(crate) fn valid_organization_slug(slug: &str) -> bool {
    codewire_server_core::organization_slug::valid_organization_slug(slug)
}

pub(crate) fn apply_organization_error(form: &mut OrganizationFormView, error: &ConnectError) {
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

pub(crate) fn bad_request_fields(error: &ConnectError) -> Vec<(String, String)> {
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

pub(crate) fn connect_error_reason(error: &ConnectError) -> Option<String> {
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
