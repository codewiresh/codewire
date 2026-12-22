//! Admin → Manage account access: one account's row (#3297, #4541, #5769).

pub struct AccountAccessView {
    pub id: String,
    pub email: String,
    pub name: String,
    pub email_verified: bool,
    pub enabled: bool,
    /// Cloud sandboxes are activated (`users.cloud_activated_at IS NOT NULL`).
    pub cloud_activated: bool,
    /// Account has signed in from `cw login` at least once.
    pub cli_signed_in: bool,
    /// Waiting account with a reserved plan / card on file or active CLI sign-in.
    pub ready_for_activation: bool,
    /// Suspended by an administrator: only Unsuspend brings it back.
    pub suspended: bool,
    /// "Bounced" or "Marked as spam" when SES suppressed the address
    /// (#4548), else empty.
    pub mail_suppressed: &'static str,
    /// The signed-in administrator's own account, which it can't suspend.
    pub own: bool,
    pub reason: String,
    pub has_reason: bool,
    pub created_at: String,
    pub identities: Vec<LinkedIdentityView>,
    pub organizations: Vec<AccountOrganizationView>,
    pub rate_limit_overrides: Vec<AccountRateLimitOverrideView>,
    pub deletion: AccountDeletionOffer,
}

impl AccountAccessView {
    /// Human-readable calendar date for the Created column (#4724).
    pub fn created_date(&self) -> String {
        crate::time_display::calendar_date_from_iso(&self.created_at)
    }
}

#[derive(Debug)]
pub struct AccountOrganizationView {
    pub url: String,
    pub name: String,
    pub slug: String,
    pub billing_summary: String,
}

/// One active per-user rate-limit override surfaced on Admin → Accounts (#7540).
#[derive(Debug, Clone)]
pub struct AccountRateLimitOverrideView {
    pub user_id: String,
    pub user_email: String,
    pub display_name: String,
    pub name: String,
    pub max_requests: i32,
    pub updated_by: String,
    pub updated_at_iso: String,
    pub updated_display: String,
}

/// Whether an account row offers "Delete account" (#4541).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountDeletionOffer {
    Offered,
    /// The signed-in admin's own account, deleted from Settings.
    OwnAccount,
    /// Another admin, demoted before their account is deleted.
    Admin,
    /// Its deletion is already running (#5769).
    Deleting,
}

impl AccountDeletionOffer {
    pub fn is_offered(self) -> bool {
        self == Self::Offered
    }

    /// Its deletion is running, so the row offers no access change either.
    pub fn is_deleting(self) -> bool {
        self == Self::Deleting
    }

    /// Why the row offers no deletion, empty when it does.
    pub fn reason(self) -> &'static str {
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
pub struct LinkedIdentityView {
    /// "GitHub" or "Google".
    pub provider: &'static str,
    /// The provider's stable subject.
    pub subject: String,
    /// The provider account it was linked as, when known.
    pub account: String,
    pub linked_at: String,
}

impl LinkedIdentityView {
    /// Human-readable calendar date for when the identity was linked (#4724).
    pub fn linked_date(&self) -> String {
        crate::time_display::calendar_date_from_iso(&self.linked_at)
    }
}
