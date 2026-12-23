//! Sign-up email domain policy: blocks known disposable/throwaway email domains
//! using a pinned, checked-in blocklist (zero external runtime API calls) while
//! explicitly allowing legitimate AI-agent inbox providers (`agentmail.to`) and
//! privacy-forwarding relays (Apple Hide My Email, Fastmail masked email,
//! Proton Pass / SimpleLogin, Firefox Relay, DuckDuckGo Email Protection,
//! Addy.io).
//!
//! Policy spec: `docs/dev/AUTH-POLICY.md` ("Sign-up email domain policy") and
//! `docs/journeys/signup-and-verification.md` (`signup-disposable-email`).

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use axum::http::StatusCode;
use codewire_server_core::AppError;

pub const DISPOSABLE_EMAIL_POLICY_ENV: &str = "IDP_SIGNUP_DISPOSABLE_EMAIL_POLICY";
pub const ALLOWED_EMAIL_DOMAINS_ENV: &str = "IDP_SIGNUP_ALLOWED_EMAIL_DOMAINS";
pub const EMAIL_DOMAIN_ALLOWLIST_ENV: &str = "IDP_SIGNUP_EMAIL_DOMAIN_ALLOWLIST";
pub const EMAIL_DOMAIN_BLOCKLIST_ENV: &str = "IDP_SIGNUP_EMAIL_DOMAIN_BLOCKLIST";

/// Machine-readable error code emitted when a sign-up email domain is blocked.
pub const DISPOSABLE_EMAIL_ERROR_CODE: &str = "disposable_email";

/// User-facing detail emitted by the IdP when a sign-up email domain is blocked.
pub const DISPOSABLE_EMAIL_ERROR_DETAIL: &str = "Disposable or temporary email addresses are not allowed. Use a permanent email address or a privacy relay.";

/// Machine-readable error code emitted when `IDP_SIGNUP_ALLOWED_EMAIL_DOMAINS`
/// is configured and a sign-up email's domain is not in the allowlist.
pub const EMAIL_DOMAIN_NOT_ALLOWED_ERROR_CODE: &str = "email_domain_not_allowed";

/// User-facing detail emitted by the IdP when a sign-up email domain is not in
/// `IDP_SIGNUP_ALLOWED_EMAIL_DOMAINS`.
pub const EMAIL_DOMAIN_NOT_ALLOWED_ERROR_DETAIL: &str =
    "Sign-up is restricted to approved email domains.";

/// Why a sign-up email address was refused by [`SignupEmailDomainPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmailDomainRefusal {
    /// The domain is on the built-in disposable list or operator blocklist.
    Disposable,
    /// `IDP_SIGNUP_ALLOWED_EMAIL_DOMAINS` is set and the exact domain is not listed.
    DomainNotAllowed,
}

const RAW_DISPOSABLE_DOMAINS: &str = include_str!("disposable_email_domains.txt");

/// Legitimate AI-agent inbox providers and privacy-forwarding relays that must
/// stay allowed by default unless an operator explicitly blocks them via
/// `IDP_SIGNUP_EMAIL_DOMAIN_BLOCKLIST`. Strictly sorted for binary search.
const PROTECTED_ALLOWED_DOMAINS: &[&str] = &[
    "8alias.com",               // SimpleLogin
    "8shield.net",              // SimpleLogin
    "addy.io",                  // Addy.io
    "agentmail.to",             // AgentMail (AI-agent inbox)
    "aleeas.com",               // SimpleLogin
    "anonaddy.com",             // Addy.io / AnonAddy
    "anonaddy.me",              // Addy.io / AnonAddy
    "dralias.com",              // SimpleLogin
    "duck.com",                 // DuckDuckGo Email Protection
    "fastmail.co.uk",           // Fastmail / Masked Email
    "fastmail.com",             // Fastmail / Masked Email
    "fastmail.de",              // Fastmail / Masked Email
    "fastmail.es",              // Fastmail / Masked Email
    "fastmail.fm",              // Fastmail / Masked Email
    "fastmail.fr",              // Fastmail / Masked Email
    "fastmail.jp",              // Fastmail / Masked Email
    "fastmail.net",             // Fastmail / Masked Email
    "fastmail.nl",              // Fastmail / Masked Email
    "fastmail.org",             // Fastmail / Masked Email
    "fastmail.se",              // Fastmail / Masked Email
    "fastmail.to",              // Fastmail / Masked Email
    "fastmail.us",              // Fastmail / Masked Email
    "icloud.com",               // Apple iCloud
    "messagingengine.com",      // Fastmail
    "mozmail.com",              // Firefox Relay
    "passfwd.com",              // Proton Pass
    "passinbox.com",            // Proton Pass
    "passmail.com",             // Proton Pass
    "passmail.net",             // Proton Pass
    "pm.me",                    // Proton Mail
    "privaterelay.appleid.com", // Apple Hide My Email
    "proton.me",                // Proton Mail
    "protonmail.com",           // Proton Mail
    "sent.com",                 // Fastmail
    "silomails.com",            // SimpleLogin
    "simplelogin.co",           // SimpleLogin
    "simplelogin.com",          // SimpleLogin
    "simplelogin.fr",           // SimpleLogin
    "simplelogin.io",           // SimpleLogin
    "slmail.me",                // SimpleLogin
    "slmails.com",              // SimpleLogin
];

/// Whether the built-in disposable-email blocklist is enforced at sign-up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DisposableEmailPolicy {
    /// Block domains in the pinned disposable list (default).
    #[default]
    Block,
    /// Disable the built-in disposable list; explicit operator blocklist entries
    /// still apply.
    Allow,
}

impl DisposableEmailPolicy {
    pub fn from_env_value(value: Option<&str>) -> anyhow::Result<Self> {
        match value.map(str::trim).unwrap_or_default() {
            "" | "block" => Ok(Self::Block),
            "allow" => Ok(Self::Allow),
            other => anyhow::bail!(
                "{DISPOSABLE_EMAIL_POLICY_ENV} must be `block` or `allow`, not `{other}`"
            ),
        }
    }
}

/// Configuration-owned email domain policy checked on new account sign-ups.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SignupEmailDomainPolicy {
    disposable_policy: DisposableEmailPolicy,
    /// When non-empty (`IDP_SIGNUP_ALLOWED_EMAIL_DOMAINS`), only exact matches
    /// in this set may create a new account; every other domain (including
    /// subdomains and malformed addresses) fails closed.
    restricted_allowed: Arc<BTreeSet<String>>,
    extra_allowed: Arc<BTreeSet<String>>,
    extra_blocked: Arc<BTreeSet<String>>,
}

impl SignupEmailDomainPolicy {
    /// Parse policy and override lists from environment-style key/value lookup.
    pub fn from_values(mut value: impl FnMut(&str) -> Option<String>) -> anyhow::Result<Self> {
        let disposable_policy =
            DisposableEmailPolicy::from_env_value(value(DISPOSABLE_EMAIL_POLICY_ENV).as_deref())?;
        let restricted_allowed = parse_domain_list(
            ALLOWED_EMAIL_DOMAINS_ENV,
            value(ALLOWED_EMAIL_DOMAINS_ENV).as_deref(),
        )?;
        let extra_allowed = parse_domain_list(
            EMAIL_DOMAIN_ALLOWLIST_ENV,
            value(EMAIL_DOMAIN_ALLOWLIST_ENV).as_deref(),
        )?;
        let extra_blocked = parse_domain_list(
            EMAIL_DOMAIN_BLOCKLIST_ENV,
            value(EMAIL_DOMAIN_BLOCKLIST_ENV).as_deref(),
        )?;
        if let Some(conflict) = extra_allowed.intersection(&extra_blocked).next() {
            anyhow::bail!(
                "domain `{conflict}` cannot appear in both {EMAIL_DOMAIN_ALLOWLIST_ENV} and {EMAIL_DOMAIN_BLOCKLIST_ENV}"
            );
        }
        if let Some(conflict) = restricted_allowed.intersection(&extra_blocked).next() {
            anyhow::bail!(
                "domain `{conflict}` cannot appear in both {ALLOWED_EMAIL_DOMAINS_ENV} and {EMAIL_DOMAIN_BLOCKLIST_ENV}"
            );
        }
        Ok(Self {
            disposable_policy,
            restricted_allowed: Arc::new(restricted_allowed),
            extra_allowed: Arc::new(extra_allowed),
            extra_blocked: Arc::new(extra_blocked),
        })
    }

    pub fn with_disposable_policy(mut self, policy: DisposableEmailPolicy) -> Self {
        self.disposable_policy = policy;
        self
    }

    pub fn disposable_policy(&self) -> DisposableEmailPolicy {
        self.disposable_policy
    }

    /// Returns `Ok(())` when `email` is permitted to sign up, or a coded
    /// [`AppError`] (`403 email_domain_not_allowed` or `400 disposable_email`)
    /// when its domain is refused.
    pub fn check_email(&self, email: &str) -> Result<(), AppError> {
        match self.check_email_refusal(email) {
            Ok(()) => Ok(()),
            Err(EmailDomainRefusal::DomainNotAllowed) => Err(AppError::Coded {
                status: StatusCode::FORBIDDEN,
                code: EMAIL_DOMAIN_NOT_ALLOWED_ERROR_CODE,
                detail: EMAIL_DOMAIN_NOT_ALLOWED_ERROR_DETAIL.into(),
            }),
            Err(EmailDomainRefusal::Disposable) => Err(AppError::Coded {
                status: StatusCode::BAD_REQUEST,
                code: DISPOSABLE_EMAIL_ERROR_CODE,
                detail: DISPOSABLE_EMAIL_ERROR_DETAIL.into(),
            }),
        }
    }

    /// Checks whether `email` is permitted to sign up, returning the specific
    /// refusal reason if not.
    ///
    /// Precedence (highest to lowest):
    /// 0. `IDP_SIGNUP_ALLOWED_EMAIL_DOMAINS` (when non-empty): exact domain
    ///    match required; any other domain, subdomain, or malformed address
    ///    fails closed with [`EmailDomainRefusal::DomainNotAllowed`].
    /// 1. `IDP_SIGNUP_EMAIL_DOMAIN_ALLOWLIST` (exact or parent suffix) -> allow
    /// 2. `IDP_SIGNUP_EMAIL_DOMAIN_BLOCKLIST` (exact or parent suffix) -> block
    /// 3. Built-in `PROTECTED_ALLOWED_DOMAINS` (exact or parent suffix) -> allow
    /// 4. Built-in disposable blocklist (when `Block`) -> block
    /// 5. Default -> allow
    pub fn check_email_refusal(&self, email: &str) -> Result<(), EmailDomainRefusal> {
        if !self.restricted_allowed.is_empty() {
            let Some(domain) = extract_strict_domain(email) else {
                return Err(EmailDomainRefusal::DomainNotAllowed);
            };
            if !self.restricted_allowed.contains(&domain) {
                return Err(EmailDomainRefusal::DomainNotAllowed);
            }
        }

        let Some(domain) = extract_normalized_domain(email) else {
            return Ok(());
        };

        if matches_any_suffix(&domain, |candidate| self.extra_allowed.contains(candidate)) {
            return Ok(());
        }
        if matches_any_suffix(&domain, |candidate| self.extra_blocked.contains(candidate)) {
            return Err(EmailDomainRefusal::Disposable);
        }
        if matches_any_suffix(&domain, is_protected_allowed_domain) {
            return Ok(());
        }
        if self.disposable_policy == DisposableEmailPolicy::Block
            && matches_any_suffix(&domain, is_builtin_disposable_domain)
        {
            return Err(EmailDomainRefusal::Disposable);
        }
        Ok(())
    }

    /// Whether `email` is allowed to sign up under this policy.
    pub fn is_email_allowed(&self, email: &str) -> bool {
        self.check_email_refusal(email).is_ok()
    }
}

fn builtin_disposable_domains() -> &'static [&'static str] {
    static DOMAINS: OnceLock<Vec<&'static str>> = OnceLock::new();
    DOMAINS.get_or_init(|| {
        RAW_DISPOSABLE_DOMAINS
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .collect()
    })
}

fn is_builtin_disposable_domain(domain: &str) -> bool {
    builtin_disposable_domains().binary_search(&domain).is_ok()
}

fn is_protected_allowed_domain(domain: &str) -> bool {
    PROTECTED_ALLOWED_DOMAINS.binary_search(&domain).is_ok()
}

/// Extract and normalize the domain part of an email address:
/// trim surrounding whitespace, take the part after the last `@`, strip trailing
/// DNS root dots, and lowercase ASCII.
fn extract_normalized_domain(email: &str) -> Option<String> {
    let trimmed = email.trim();
    let (_, raw_domain) = trimmed.rsplit_once('@')?;
    let domain = raw_domain.trim().trim_end_matches('.');
    if domain.is_empty() {
        return None;
    }
    Some(domain.to_ascii_lowercase())
}

/// Strictly extract and normalize the domain part of an email address for
/// fail-closed allowlist matching: requires exactly one `@`, a non-empty local
/// part with no whitespace, and a syntactically valid domain.
fn extract_strict_domain(email: &str) -> Option<String> {
    let trimmed = email.trim();
    let (local, raw_domain) = trimmed.split_once('@')?;
    if local.is_empty()
        || local.chars().any(char::is_whitespace)
        || raw_domain.contains('@')
        || raw_domain.chars().any(char::is_whitespace)
    {
        return None;
    }
    let domain = raw_domain.trim_end_matches('.').to_ascii_lowercase();
    is_valid_domain(&domain).then_some(domain)
}

/// Test `domain` and each multi-label parent suffix (e.g. `a.b.example.com`,
/// `b.example.com`, `example.com`) against `predicate`. Stops before bare TLDs.
fn matches_any_suffix(domain: &str, mut predicate: impl FnMut(&str) -> bool) -> bool {
    let mut current = domain;
    loop {
        if predicate(current) {
            return true;
        }
        let Some((_, parent)) = current.split_once('.') else {
            return false;
        };
        if !parent.contains('.') {
            return false;
        }
        current = parent;
    }
}

fn parse_domain_list(env_name: &str, value: Option<&str>) -> anyhow::Result<BTreeSet<String>> {
    let Some(value) = value.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(BTreeSet::new());
    };
    let mut domains = BTreeSet::new();
    for raw in value.split(',') {
        let normalized = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if !is_valid_domain(&normalized) {
            anyhow::bail!(
                "{env_name} contains an invalid domain entry `{}`",
                raw.trim()
            );
        }
        domains.insert(normalized);
    }
    Ok(domains)
}

fn is_valid_domain(domain: &str) -> bool {
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return false;
    }
    domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_lists_are_sorted_unique_valid_and_disjoint() {
        let disposable = builtin_disposable_domains();
        assert!(!disposable.is_empty());
        for pair in disposable.windows(2) {
            assert!(
                pair[0] < pair[1],
                "disposable_email_domains.txt must be strictly sorted and deduplicated: `{}` >= `{}`",
                pair[0],
                pair[1]
            );
        }
        for domain in disposable {
            assert!(
                is_valid_domain(domain),
                "invalid domain in disposable_email_domains.txt: `{domain}`"
            );
        }

        for pair in PROTECTED_ALLOWED_DOMAINS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "PROTECTED_ALLOWED_DOMAINS must be strictly sorted and deduplicated: `{}` >= `{}`",
                pair[0],
                pair[1]
            );
        }
        for domain in PROTECTED_ALLOWED_DOMAINS {
            assert!(
                is_valid_domain(domain),
                "invalid domain in PROTECTED_ALLOWED_DOMAINS: `{domain}`"
            );
            assert!(
                !matches_any_suffix(domain, is_builtin_disposable_domain),
                "protected domain `{domain}` overlaps with built-in disposable blocklist"
            );
        }
    }

    #[test]
    fn default_policy_blocks_observed_and_classic_disposable_domains() {
        let policy = SignupEmailDomainPolicy::default();
        for blocked in [
            "AAEF50160E34@deadsimpleemail.com",
            "user@DEADSIMPLEEMAIL.COM",
            "user@deadsimpleemail.com.",
            "user@sub.deadsimpleemail.com",
            "user@a.b.deadsimpleemail.com.",
            "burner@mailinator.com",
            "burner@sub.mailinator.com",
            "burner@guerrillamail.com",
            "burner@sharklasers.com",
            "burner@10minutemail.com",
            "burner@temp-mail.org",
            "burner@yopmail.com",
            "burner@throwaway.email",
            "burner@trashmail.com",
            "burner@maildrop.cc",
            "burner@getnada.com",
            "burner@1secmail.com",
            "burner@mail.tm",
        ] {
            assert!(
                !policy.is_email_allowed(blocked),
                "expected `{blocked}` to be blocked"
            );
            let error = policy.check_email(blocked).unwrap_err();
            assert!(
                matches!(
                    error,
                    AppError::Coded {
                        status: StatusCode::BAD_REQUEST,
                        code: DISPOSABLE_EMAIL_ERROR_CODE,
                        ..
                    }
                ),
                "unexpected error for `{blocked}`: {error:?}"
            );
        }
    }

    #[test]
    fn default_policy_allows_agentmail_privacy_relays_and_standard_domains() {
        let policy = SignupEmailDomainPolicy::default();
        for allowed in [
            // AI-agent inbox providers
            "agent@agentmail.to",
            "worker@custom.agentmail.to",
            // Apple Hide My Email
            "random123@privaterelay.appleid.com",
            "person@icloud.com",
            // Fastmail & Fastmail Masked Email
            "masked.1234@fastmail.com",
            "alias@fastmail.fm",
            "alias@fastmail.net",
            "alias@messagingengine.com",
            // Proton Pass / SimpleLogin
            "alias.xyz@simplelogin.com",
            "alias.xyz@simplelogin.co",
            "alias.xyz@aleeas.com",
            "alias.xyz@slmail.me",
            "alias.xyz@passmail.net",
            "alias.xyz@passinbox.com",
            "alias.xyz@passfwd.com",
            "user@proton.me",
            "user@pm.me",
            // Other privacy relays
            "relay@mozmail.com",
            "relay@duck.com",
            "relay@addy.io",
            // Standard domains
            "ada@example.com",
            "ada@gmail.com",
            "ada@company.dev",
            // Substring lookalike must not match
            "user@notdeadsimpleemail.com",
        ] {
            assert!(
                policy.is_email_allowed(allowed),
                "expected `{allowed}` to be allowed"
            );
            assert!(policy.check_email(allowed).is_ok());
        }
    }

    #[test]
    fn operator_overrides_and_policy_switch_work_with_documented_precedence() {
        // Explicit allowlist overrides built-in blocklist.
        let allow_override = SignupEmailDomainPolicy::from_values(|key| match key {
            EMAIL_DOMAIN_ALLOWLIST_ENV => Some("deadsimpleemail.com".into()),
            _ => None,
        })
        .unwrap();
        assert!(allow_override.is_email_allowed("user@deadsimpleemail.com"));
        assert!(allow_override.is_email_allowed("user@sub.deadsimpleemail.com"));
        assert!(!allow_override.is_email_allowed("user@mailinator.com"));

        // Explicit blocklist adds custom domains, and subdomain allowlist can carve out a subdomain.
        let custom = SignupEmailDomainPolicy::from_values(|key| match key {
            EMAIL_DOMAIN_BLOCKLIST_ENV => Some("burner.example, corp.example".into()),
            EMAIL_DOMAIN_ALLOWLIST_ENV => Some("trusted.corp.example".into()),
            _ => None,
        })
        .unwrap();
        assert!(!custom.is_email_allowed("x@burner.example"));
        assert!(!custom.is_email_allowed("x@sub.burner.example"));
        assert!(!custom.is_email_allowed("x@corp.example"));
        assert!(custom.is_email_allowed("x@trusted.corp.example"));

        // `allow` disables built-in blocklist while still enforcing explicit blocklist.
        let disabled = SignupEmailDomainPolicy::from_values(|key| match key {
            DISPOSABLE_EMAIL_POLICY_ENV => Some("allow".into()),
            EMAIL_DOMAIN_BLOCKLIST_ENV => Some("custom-burner.example".into()),
            _ => None,
        })
        .unwrap();
        assert!(disabled.is_email_allowed("user@deadsimpleemail.com"));
        assert!(disabled.is_email_allowed("user@mailinator.com"));
        assert!(!disabled.is_email_allowed("user@custom-burner.example"));
    }

    #[test]
    fn invalid_or_conflicting_configuration_fails_closed() {
        for bad_policy in ["disabled", "off", "BLOCK", "true"] {
            let error = SignupEmailDomainPolicy::from_values(|key| match key {
                DISPOSABLE_EMAIL_POLICY_ENV => Some(bad_policy.into()),
                _ => None,
            })
            .unwrap_err();
            assert!(error.to_string().contains(DISPOSABLE_EMAIL_POLICY_ENV));
        }

        for bad_list in [
            "example.com,",
            ",example.com",
            "localhost",
            "user@example.com",
            "https://example.com",
            "-bad.example",
            "bad-.example",
            "a..b.example",
        ] {
            let error = SignupEmailDomainPolicy::from_values(|key| match key {
                EMAIL_DOMAIN_ALLOWLIST_ENV => Some(bad_list.into()),
                _ => None,
            })
            .unwrap_err();
            assert!(
                error.to_string().contains(EMAIL_DOMAIN_ALLOWLIST_ENV),
                "for `{bad_list}`: {error}"
            );
        }

        let conflict = SignupEmailDomainPolicy::from_values(|key| match key {
            EMAIL_DOMAIN_ALLOWLIST_ENV => Some("example.com".into()),
            EMAIL_DOMAIN_BLOCKLIST_ENV => Some("EXAMPLE.COM.".into()),
            _ => None,
        })
        .unwrap_err();
        assert!(conflict.to_string().contains("example.com"));

        let restricted_conflict = SignupEmailDomainPolicy::from_values(|key| match key {
            ALLOWED_EMAIL_DOMAINS_ENV => Some("corp.example".into()),
            EMAIL_DOMAIN_BLOCKLIST_ENV => Some("CORP.EXAMPLE.".into()),
            _ => None,
        })
        .unwrap_err();
        assert!(restricted_conflict.to_string().contains("corp.example"));

        for bad_restricted in [
            "corp.example,",
            ",corp.example",
            "localhost",
            "a@corp.example",
        ] {
            let error = SignupEmailDomainPolicy::from_values(|key| match key {
                ALLOWED_EMAIL_DOMAINS_ENV => Some(bad_restricted.into()),
                _ => None,
            })
            .unwrap_err();
            assert!(
                error.to_string().contains(ALLOWED_EMAIL_DOMAINS_ENV),
                "for `{bad_restricted}`: {error}"
            );
        }
    }

    #[test]
    fn restricted_allowed_domains_fail_closed_for_everything_else() {
        let policy = SignupEmailDomainPolicy::from_values(|key| match key {
            ALLOWED_EMAIL_DOMAINS_ENV => Some("corp.example, Team.Example.".into()),
            _ => None,
        })
        .unwrap();

        for allowed in [
            "alice@corp.example",
            "ALICE@CORP.EXAMPLE",
            "alice@corp.example.",
            "  bob@team.example  ",
        ] {
            assert!(
                policy.is_email_allowed(allowed),
                "expected `{allowed}` to be allowed"
            );
            assert!(policy.check_email(allowed).is_ok());
        }

        for refused in [
            "alice@other.example",
            "alice@sub.corp.example",
            "alice@notcorp.example",
            "agent@agentmail.to",
            "user@proton.me",
            "user@gmail.com",
            "burner@mailinator.com",
            "",
            "no-at-sign",
            "@corp.example",
            "a@b@corp.example",
            "alice bob@corp.example",
            "alice@corp.example extra",
        ] {
            assert!(
                !policy.is_email_allowed(refused),
                "expected `{refused}` to be refused"
            );
            assert_eq!(
                policy.check_email_refusal(refused),
                Err(EmailDomainRefusal::DomainNotAllowed),
                "unexpected refusal for `{refused}`"
            );
            let error = policy.check_email(refused).unwrap_err();
            assert!(
                matches!(
                    error,
                    AppError::Coded {
                        status: StatusCode::FORBIDDEN,
                        code: EMAIL_DOMAIN_NOT_ALLOWED_ERROR_CODE,
                        ..
                    }
                ),
                "unexpected error for `{refused}`: {error:?}"
            );
        }
    }
}
