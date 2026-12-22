//! Admin → Manage account access: one account's row (#3297, #4541, #5769).

pub(crate) struct AccountAccessView {
    pub(crate) id: String,
    pub(crate) email: String,
    pub(crate) name: String,
    pub(crate) email_verified: bool,
    pub(crate) enabled: bool,
    /// Cloud sandboxes are activated (`users.cloud_activated_at IS NOT NULL`).
    pub(crate) cloud_activated: bool,
    /// Account has signed in from `cw login` at least once.
    pub(crate) cli_signed_in: bool,
    /// Waiting account with a reserved plan / card on file or active CLI sign-in.
    pub(crate) ready_for_activation: bool,
    /// Suspended by an administrator: only Unsuspend brings it back.
    pub(crate) suspended: bool,
    /// "Bounced" or "Marked as spam" when SES suppressed the address
    /// (#4548), else empty.
    pub(crate) mail_suppressed: &'static str,
    /// The signed-in administrator's own account, which it can't suspend.
    pub(crate) own: bool,
    pub(crate) reason: String,
    pub(crate) has_reason: bool,
    pub(crate) created_at: String,
    pub(crate) identities: Vec<LinkedIdentityView>,
    pub(crate) organizations: Vec<AccountOrganizationView>,
    pub(crate) rate_limit_overrides: Vec<AccountRateLimitOverrideView>,
    pub(crate) deletion: AccountDeletionOffer,
}

impl AccountAccessView {
    /// Human-readable calendar date for the Created column (#4724).
    pub(crate) fn created_date(&self) -> String {
        crate::time_display::calendar_date_from_iso(&self.created_at)
    }
}

#[derive(Debug)]
pub(crate) struct AccountOrganizationView {
    pub(crate) url: String,
    pub(crate) name: String,
    pub(crate) slug: String,
    pub(crate) billing_summary: String,
}

/// One active per-user rate-limit override surfaced on Admin → Accounts (#7540).
#[derive(Debug, Clone)]
pub(crate) struct AccountRateLimitOverrideView {
    pub(crate) user_id: String,
    pub(crate) user_email: String,
    pub(crate) display_name: String,
    pub(crate) name: String,
    pub(crate) max_requests: i32,
    pub(crate) updated_by: String,
    pub(crate) updated_at_iso: String,
    pub(crate) updated_display: String,
}

/// Whether an account row offers "Delete account" (#4541).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AccountDeletionOffer {
    Offered,
    /// The signed-in admin's own account, deleted from Settings.
    OwnAccount,
    /// Another admin, demoted before their account is deleted.
    Admin,
    /// Its deletion is already running (#5769).
    Deleting,
}

impl AccountDeletionOffer {
    pub(crate) fn is_offered(self) -> bool {
        self == Self::Offered
    }

    /// Its deletion is running, so the row offers no access change either.
    pub(crate) fn is_deleting(self) -> bool {
        self == Self::Deleting
    }

    /// Why the row offers no deletion, empty when it does.
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Offered => "",
            Self::OwnAccount => "Your account. Delete it in Settings.",
            Self::Admin => "An admin. Demote them first.",
            Self::Deleting => "Deleting",
        }
    }
}

/// A GitHub or Google identity that signs in to an account, for admins.
#[derive(Debug)]
pub(crate) struct LinkedIdentityView {
    /// "GitHub" or "Google".
    pub(crate) provider: &'static str,
    /// The provider's stable subject.
    pub(crate) subject: String,
    /// The provider account it was linked as, when known.
    pub(crate) account: String,
    pub(crate) linked_at: String,
}

impl LinkedIdentityView {
    /// Human-readable calendar date for when the identity was linked (#4724).
    pub(crate) fn linked_date(&self) -> String {
        crate::time_display::calendar_date_from_iso(&self.linked_at)
    }
}
