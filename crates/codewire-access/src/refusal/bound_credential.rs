//! Refusals for host-bound `bound` credentials (#5043;
//! docs/dev/SECRETS-AND-CREDENTIALS.md, "Refusals an agent or a person can read
//! (#5057)").
//!
//! Bodies name only the canonical bound host and refusal reason — never a
//! credential label, credential ID, secret value, placeholder, or caller-supplied
//! `Host`/SNI.

use super::{REFUSAL_HEADER, RefusalCode};

/// One HTTP 403 refusal rendered for a host-bound `bound` credential request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BoundCredentialRefusal {
    /// `placeholder_outside_binding`: the placeholder appeared in another
    /// header, with a mismatched scheme or presentation, in the query string,
    /// or in the body on a bound host.
    OutsideBinding { host: String },
    /// `credential_not_bound_to_host`: the placeholder appeared on an
    /// intercepted host that this credential's binding does not name.
    NotBoundToHost { host: String },
    /// `credential_revoked`: the credential was revoked or deleted.
    Revoked,
    /// `credential_expired`: the credential passed its hard expiry.
    Expired,
    /// `no_credential_selected`: the profile no longer selects the credential.
    NotSelected,
    /// `credential_owner_departed`: the Sandbox's creator left the organization.
    OwnerDeparted,
    /// `credential_owner_disabled`: the Sandbox's creator's account is disabled.
    OwnerDisabled,
}

impl BoundCredentialRefusal {
    pub const fn code(&self) -> RefusalCode {
        match self {
            Self::OutsideBinding { .. } => RefusalCode::PlaceholderOutsideBinding,
            Self::NotBoundToHost { .. } => RefusalCode::CredentialNotBoundToHost,
            Self::Revoked => RefusalCode::CredentialRevoked,
            Self::Expired => RefusalCode::CredentialExpired,
            Self::NotSelected => RefusalCode::NoCredentialSelected,
            Self::OwnerDeparted => RefusalCode::CredentialOwnerDeparted,
            Self::OwnerDisabled => RefusalCode::CredentialOwnerDisabled,
        }
    }

    /// Every one is final: never 401 so clients do not retry with placeholders.
    pub const fn status(&self) -> u16 {
        403
    }

    pub const fn headers(&self) -> [(&'static str, &'static str); 3] {
        [
            ("content-type", "text/plain; charset=utf-8"),
            ("cache-control", "no-store"),
            (REFUSAL_HEADER, self.code().as_str()),
        ]
    }

    pub fn body(&self) -> String {
        match self {
            Self::OutsideBinding { host } => format!(
                "Codewire: this credential is bound to a specific presentation on {host}; this request sent it elsewhere, so it was not sent.\n"
            ),
            Self::NotBoundToHost { host } => {
                format!("Codewire: this credential is not bound to {host}.\n")
            }
            Self::Revoked => {
                "Codewire: the credential this environment uses was revoked.\n".to_owned()
            }
            Self::Expired => {
                "Codewire: the credential this environment uses has expired.\n".to_owned()
            }
            Self::NotSelected => {
                "Codewire: this environment's profile no longer has this credential.\n".to_owned()
            }
            Self::OwnerDeparted => {
                "Codewire: this Sandbox's creator is no longer in its organization, so its credentials aren't used.\n"
                    .to_owned()
            }
            Self::OwnerDisabled => {
                "Codewire: this Sandbox's creator's account is disabled, so its credentials aren't used.\n"
                    .to_owned()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_bound_credential_refusal_renders_canonical_403_and_header() {
        let cases = [
            (
                BoundCredentialRefusal::OutsideBinding {
                    host: "forge.example.com".into(),
                },
                "placeholder_outside_binding",
                "Codewire: this credential is bound to a specific presentation on forge.example.com; this request sent it elsewhere, so it was not sent.\n",
            ),
            (
                BoundCredentialRefusal::NotBoundToHost {
                    host: "other.example.com".into(),
                },
                "credential_not_bound_to_host",
                "Codewire: this credential is not bound to other.example.com.\n",
            ),
            (
                BoundCredentialRefusal::Revoked,
                "credential_revoked",
                "Codewire: the credential this environment uses was revoked.\n",
            ),
            (
                BoundCredentialRefusal::Expired,
                "credential_expired",
                "Codewire: the credential this environment uses has expired.\n",
            ),
            (
                BoundCredentialRefusal::NotSelected,
                "no_credential_selected",
                "Codewire: this environment's profile no longer has this credential.\n",
            ),
            (
                BoundCredentialRefusal::OwnerDeparted,
                "credential_owner_departed",
                "Codewire: this Sandbox's creator is no longer in its organization, so its credentials aren't used.\n",
            ),
            (
                BoundCredentialRefusal::OwnerDisabled,
                "credential_owner_disabled",
                "Codewire: this Sandbox's creator's account is disabled, so its credentials aren't used.\n",
            ),
        ];

        for (refusal, expected_code, expected_body) in cases {
            assert_eq!(refusal.status(), 403);
            assert_eq!(refusal.code().as_str(), expected_code);
            assert_eq!(refusal.headers()[2], (REFUSAL_HEADER, expected_code));
            assert_eq!(RefusalCode::from_code(expected_code), Some(refusal.code()));
            assert_eq!(refusal.body(), expected_body);
        }
    }
}
