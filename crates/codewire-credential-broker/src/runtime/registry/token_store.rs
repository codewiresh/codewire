//! Epoch-only in-memory store for issued OCI registry bearer tokens (#5967;
//! cw-security condition 1).
//!
//! Owned directly by [`crate::runtime::FrontDoorSession`]: never process-wide,
//! never persistent, zeroized on drop, and purged immediately when an epoch
//! ends or when a credential lease fails.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use codewire_access::{
    CredentialId, EnvironmentId, PLACEHOLDER_KEY_BYTES, RegistryTokenEpochKey,
    RegistryTokenPlaceholder,
};
use rand::RngCore as _;
use tokio::time::Instant;
use zeroize::Zeroizing;

/// Upper bound on concurrently held bearer tokens per front-door epoch.
pub(crate) const MAX_EPOCH_REGISTRY_TOKENS: usize = 256;

/// One held upstream bearer token bound to its issuing epoch, environment,
/// credential, and exact set of registry hosts.
struct HeldRegistryToken {
    placeholder: RegistryTokenPlaceholder,
    token: Zeroizing<Vec<u8>>,
    credential_id: CredentialId,
    environment_id: EnvironmentId,
    allowed_hosts: BTreeSet<String>,
    repository_scope: Option<String>,
    expires_at: Instant,
}

/// Returned when a presented Bearer token placeholder is valid for the
/// requested registry host in this epoch.
pub(crate) struct HeldTokenLease {
    pub(crate) token: Zeroizing<Vec<u8>>,
    pub(crate) credential_id: CredentialId,
    pub(crate) environment_id: EnvironmentId,
    pub(crate) repository_scope: Option<String>,
}

/// Outcome of looking up a presented Bearer token placeholder for `target_host`.
pub(crate) enum TokenLookup {
    /// Valid, unexpired, and bound to `target_host`.
    Valid(HeldTokenLease),
    /// Known in this epoch and unexpired, but NOT valid on `target_host`
    /// (must be refused 403, never forwarded).
    WrongHost {
        credential_id: CredentialId,
        repository_scope: Option<String>,
    },
    /// Known in this epoch, now expired (evicted; answer 401 so Docker
    /// re-requests the token endpoint).
    Expired {
        credential_id: CredentialId,
        repository_scope: Option<String>,
    },
    /// Not known in this epoch (evicted, from a prior epoch, or unknown).
    Unknown,
}

#[derive(Default)]
struct StoreState {
    next_counter: u64,
    entries: Vec<HeldRegistryToken>,
}

/// Per-epoch registry bearer-token store. Drops and zeroizes every held token
/// when its owning [`crate::runtime::FrontDoorSession`] ends.
pub(crate) struct EpochRegistryTokenStore {
    key: RegistryTokenEpochKey,
    state: Mutex<StoreState>,
}

impl Default for EpochRegistryTokenStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EpochRegistryTokenStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len();
        formatter
            .debug_struct("EpochRegistryTokenStore")
            .field("held_tokens", &count)
            .finish_non_exhaustive()
    }
}

impl EpochRegistryTokenStore {
    pub(crate) fn new() -> Self {
        let mut raw = Zeroizing::new([0_u8; PLACEHOLDER_KEY_BYTES]);
        rand::rngs::OsRng.fill_bytes(&mut *raw);
        let key = RegistryTokenEpochKey::from_slice(&*raw)
            .expect("PLACEHOLDER_KEY_BYTES matches key length");
        Self {
            key,
            state: Mutex::new(StoreState::default()),
        }
    }

    /// Mint a per-epoch token placeholder and hold `raw_token` until `now + ttl`
    /// (never longer than `MAX_REGISTRY_TOKEN_TTL_SECONDS`, enforced by caller
    /// and re-clamped here as defense in depth).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn issue(
        &self,
        environment_id: &EnvironmentId,
        credential_id: &CredentialId,
        allowed_hosts: BTreeSet<String>,
        repository_scope: Option<String>,
        raw_token: Zeroizing<Vec<u8>>,
        ttl: Duration,
        now: Instant,
    ) -> RegistryTokenPlaceholder {
        let clamped = ttl.min(Duration::from_secs(
            codewire_access::MAX_REGISTRY_TOKEN_TTL_SECONDS,
        ));
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.next_counter = state.next_counter.wrapping_add(1);
        let counter = state.next_counter;
        let scope_key = repository_scope.as_deref().unwrap_or("");
        let placeholder = RegistryTokenPlaceholder::derive(
            &self.key,
            environment_id,
            credential_id,
            scope_key,
            counter,
        );
        // Zero TTL means already expired: return the placeholder without
        // storing any reusable material.
        if clamped.is_zero() {
            return placeholder;
        }
        state.entries.retain(|entry| now < entry.expires_at);
        if state.entries.len() >= MAX_EPOCH_REGISTRY_TOKENS {
            state.entries.remove(0);
        }
        state.entries.push(HeldRegistryToken {
            placeholder: placeholder.clone(),
            token: raw_token,
            credential_id: credential_id.clone(),
            environment_id: environment_id.clone(),
            allowed_hosts,
            repository_scope,
            expires_at: now + clamped,
        });
        placeholder
    }

    /// Look up `presented_token` in constant time for `target_host` at `now`.
    pub(crate) fn lookup(
        &self,
        presented_token: &[u8],
        target_host: &str,
        now: Instant,
    ) -> TokenLookup {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let mut matched_index = None;
        for (index, entry) in state.entries.iter().enumerate() {
            if entry.placeholder.ct_eq(presented_token) {
                matched_index = Some(index);
            }
        }
        let Some(index) = matched_index else {
            return TokenLookup::Unknown;
        };
        if now >= state.entries[index].expires_at {
            let removed = state.entries.remove(index);
            return TokenLookup::Expired {
                credential_id: removed.credential_id,
                repository_scope: removed.repository_scope,
            };
        }
        let entry = &state.entries[index];
        if !entry.allowed_hosts.contains(target_host) {
            return TokenLookup::WrongHost {
                credential_id: entry.credential_id.clone(),
                repository_scope: entry.repository_scope.clone(),
            };
        }
        TokenLookup::Valid(HeldTokenLease {
            token: entry.token.clone(),
            credential_id: entry.credential_id.clone(),
            environment_id: entry.environment_id.clone(),
            repository_scope: entry.repository_scope.clone(),
        })
    }

    /// Whether `haystack` contains any active (or recently issued) token
    /// placeholder from this epoch — used to catch leaks outside
    /// `Authorization: Bearer`.
    pub(crate) fn find_in_bytes(&self, haystack: &[u8]) -> Option<CredentialId> {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        for entry in &state.entries {
            let needle = entry.placeholder.as_str().as_bytes();
            if !needle.is_empty()
                && haystack
                    .windows(needle.len())
                    .any(|window| window == needle)
            {
                return Some(entry.credential_id.clone());
            }
        }
        None
    }

    /// Immediately purge and zeroize every held token belonging to
    /// `credential_id` (e.g. on revocation, expiry, deletion, or lease denial).
    pub(crate) fn evict_credential(&self, credential_id: &CredentialId) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state
            .entries
            .retain(|entry| entry.credential_id != *credential_id);
    }

    /// Check that a held token still belongs to `environment_id` (sanity helper
    /// for tests).
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .len()
    }

    #[cfg(test)]
    pub(crate) fn environments(&self) -> BTreeSet<EnvironmentId> {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entries
            .iter()
            .map(|entry| entry.environment_id.clone())
            .collect()
    }
}
