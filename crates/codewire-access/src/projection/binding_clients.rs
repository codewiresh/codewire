//! Paired active vs. lifetime-intercepted managed credential clients stored on
//! `sandbox_workspace_bindings.managed_credential_clients` (#6339).
//!
//! When a bound personal access profile is live-edited to unset a slot on a
//! running Pod-scoped Sandbox, `active` shrinks so `cw-daemon` stops projecting
//! that slot for new processes, while `intercepted` stays monotonic for the
//! Pod's lifetime so `cw-egress` and `sign_interception_leaves` keep
//! intercepting the slot's hosts and any already-running process holding a
//! stale `cwp1_` placeholder is refused locally with `403 no_credential_selected`
//! instead of leaking the placeholder upstream.

use super::{
    ANTHROPIC_SIGN_IN_BIT, ANTHROPIC_SUBSCRIPTION_TOKEN_BIT, ManagedCredentialClients,
    ProjectionError,
};

const INTERCEPTED_SEPARATOR: &str = ";intercepted=";
const ANTHROPIC_FORM_BITS: u16 = ANTHROPIC_SUBSCRIPTION_TOKEN_BIT | ANTHROPIC_SIGN_IN_BIT;

impl ManagedCredentialClients {
    /// Monotonic union of two selections for TLS interception: retains every
    /// client bit present in either selection and keeps `anthropic_sign_in`
    /// (`platform.claude.com`) whenever either selection carried it.
    pub const fn union_for_interception(self, other: Self) -> Self {
        let clients = (self.0 | other.0) & !ANTHROPIC_FORM_BITS;
        let form = if (self.0 | other.0) & ANTHROPIC_SIGN_IN_BIT != 0 {
            ANTHROPIC_SIGN_IN_BIT
        } else if (self.0 | other.0) & ANTHROPIC_SUBSCRIPTION_TOKEN_BIT != 0 {
            ANTHROPIC_SUBSCRIPTION_TOKEN_BIT
        } else {
            0
        };
        Self(clients | form)
    }

    /// Whether `self` intercepts every front-door host `other` intercepts.
    pub const fn is_interception_superset_of(self, other: Self) -> bool {
        let self_clients = self.0 & !ANTHROPIC_FORM_BITS;
        let other_clients = other.0 & !ANTHROPIC_FORM_BITS;
        if (self_clients & other_clients) != other_clients {
            return false;
        }
        if (other.0 & ANTHROPIC_SIGN_IN_BIT) != 0 && (self.0 & ANTHROPIC_SIGN_IN_BIT) == 0 {
            return false;
        }
        true
    }
}

/// A live workspace binding's current projected clients (`active`) paired with
/// the monotonic union of every client ever projected for that Pod
/// (`intercepted`).
///
/// Encodes as the exact canonical `ManagedCredentialClients::encode()` token
/// when `active == intercepted`, and as `<active>;intercepted=<intercepted>`
/// only after a live edit narrows `active` below `intercepted`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WorkspaceBindingClients {
    /// Currently selected clients projected to `cw-daemon` for new processes.
    pub active: ManagedCredentialClients,
    /// Monotonic union of clients intercepted by `cw-egress` and signed by
    /// `sign_interception_leaves` for this Pod's lifetime.
    pub intercepted: ManagedCredentialClients,
}

impl WorkspaceBindingClients {
    /// A binding whose active and intercepted client sets are identical.
    pub const fn fixed(clients: ManagedCredentialClients) -> Self {
        Self {
            active: clients,
            intercepted: clients,
        }
    }

    /// Advance the binding to `next_active`, keeping `intercepted` monotonic.
    pub const fn advance(self, next_active: ManagedCredentialClients) -> Self {
        Self {
            active: next_active,
            intercepted: self.intercepted.union_for_interception(next_active),
        }
    }

    /// Canonical encoding for `sandbox_workspace_bindings.managed_credential_clients`.
    pub fn encode(self) -> String {
        if self.active == self.intercepted {
            self.active.encode().to_owned()
        } else {
            format!(
                "{}{INTERCEPTED_SEPARATOR}{}",
                self.active.encode(),
                self.intercepted.encode()
            )
        }
    }

    /// Decode a canonical `sandbox_workspace_bindings.managed_credential_clients` value.
    pub fn decode(value: &str) -> Result<Self, ProjectionError> {
        match value.split_once(INTERCEPTED_SEPARATOR) {
            None => Ok(Self::fixed(ManagedCredentialClients::decode(value)?)),
            Some((active, intercepted)) => {
                let active = ManagedCredentialClients::decode(active)?;
                let intercepted = ManagedCredentialClients::decode(intercepted)?;
                if active == intercepted || !intercepted.is_interception_superset_of(active) {
                    return Err(ProjectionError::InvalidManagedClientSelection);
                }
                Ok(Self {
                    active,
                    intercepted,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ManagedCredentialClient;

    fn clients(slots: &[&str]) -> ManagedCredentialClients {
        ManagedCredentialClients::from_profile_slots(slots.iter().copied()).unwrap()
    }

    #[test]
    fn fixed_and_live_add_encode_as_exact_single_token() {
        let initial = WorkspaceBindingClients::fixed(clients(&["anthropic"]));
        assert_eq!(initial.encode(), "v1:anthropic");
        assert_eq!(
            WorkspaceBindingClients::decode("v1:anthropic").unwrap(),
            initial
        );

        let added = initial.advance(clients(&["anthropic", "codex"]));
        assert_eq!(added.active, clients(&["anthropic", "codex"]));
        assert_eq!(added.intercepted, added.active);
        assert_eq!(added.encode(), added.active.encode());
        assert_eq!(
            WorkspaceBindingClients::decode(&added.encode()).unwrap(),
            added
        );
    }

    #[test]
    fn live_unset_keeps_intercepted_monotonic_and_fits_wire_budget() {
        let boot = WorkspaceBindingClients::fixed(clients(&["anthropic"]));
        let unset = boot.advance(clients(&[]));
        assert_eq!(unset.active, clients(&[]));
        assert_eq!(unset.intercepted, clients(&["anthropic"]));
        assert_eq!(unset.encode(), "v1:none;intercepted=v1:anthropic");
        assert_eq!(
            WorkspaceBindingClients::decode("v1:none;intercepted=v1:anthropic").unwrap(),
            unset
        );

        // Re-adding a different slot keeps both previously and newly selected hosts intercepted.
        let swapped = unset.advance(clients(&["codex"]));
        assert_eq!(swapped.active, clients(&["codex"]));
        assert_eq!(swapped.intercepted, clients(&["anthropic", "codex"]));
        assert!(swapped.encode().len() <= 128);
        assert_eq!(
            WorkspaceBindingClients::decode(&swapped.encode()).unwrap(),
            swapped
        );

        // Re-adding the original slot reunifies active and intercepted back to a single token.
        let restored = unset.advance(clients(&["anthropic"]));
        assert_eq!(restored.active, clients(&["anthropic"]));
        assert_eq!(restored.intercepted, clients(&["anthropic"]));
        assert_eq!(restored.encode(), "v1:anthropic");
    }

    #[test]
    fn claude_sign_in_interception_survives_switch_to_api_key_or_subscription_token() {
        let sign_in = clients(&["anthropic"]).with_anthropic_sign_in().unwrap();
        let sub = clients(&["anthropic"])
            .with_anthropic_subscription_token()
            .unwrap();
        let api_key = clients(&["anthropic"]);

        let moved_to_sub = WorkspaceBindingClients::fixed(sign_in).advance(sub);
        assert!(moved_to_sub.active.anthropic_subscription_token());
        assert!(moved_to_sub.intercepted.anthropic_sign_in());
        assert!(
            moved_to_sub
                .intercepted
                .contains(ManagedCredentialClient::Anthropic)
        );
        assert_eq!(
            WorkspaceBindingClients::decode(&moved_to_sub.encode()).unwrap(),
            moved_to_sub
        );

        let moved_to_key = WorkspaceBindingClients::fixed(sign_in).advance(api_key);
        assert!(!moved_to_key.active.anthropic_sign_in());
        assert!(moved_to_key.intercepted.anthropic_sign_in());
        assert_eq!(
            WorkspaceBindingClients::decode(&moved_to_key.encode()).unwrap(),
            moved_to_key
        );
    }

    #[test]
    fn decode_rejects_redundant_or_shrunk_intercepted_pairs() {
        for bad in [
            "v1:anthropic;intercepted=v1:anthropic",
            "v1:anthropic;intercepted=v1:none",
            "v1:codex,anthropic;intercepted=v1:codex",
            "v1:none;intercepted=v1:anthropic;intercepted=v1:codex",
            "v1:none;intercepted=",
            ";intercepted=v1:anthropic",
        ] {
            assert!(
                WorkspaceBindingClients::decode(bad).is_err(),
                "expected invalid encoding to fail: {bad}"
            );
        }
    }
}
