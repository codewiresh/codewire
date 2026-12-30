//! A hosted epoch's credential placeholders (#4001): the one each lease
//! carries, and the set an intercepted epoch's Sandbox projects. Both are
//! derived the same way, through the epoch's one cache, kept by the inputs
//! each is derived from. A local VM on a platform profile gets its seed's
//! placeholders here too, derived as its delegation's leases derive theirs.

use codewire_access::{
    ApplicationSecretKey, AvailableGrants, CapabilitySlot, CredentialPlaceholder, DerivedGrant,
    EnvironmentId, OwnerId, PlaceholderKey, ProjectedPlaceholders,
};
use codewire_platform_credentials::{PlatformCredentialError, PlatformCredentialStore};

use super::{PlatformBrokerLeaseProvider, PlatformRuntimeAuthority, RuntimeIdentity};
use crate::BrokerLeaseError;
use crate::timing::{self, PlaceholderUse};

/// One hosted epoch's derived placeholders, each by the inputs it is derived
/// from (#4001). A placeholder is not a secret: it is worthless outside its
/// environment. The key it is derived under is never kept: a lease that finds
/// none here reads and opens the key, derives, and drops it. So the key is
/// read once per epoch and credential, not on every request.
#[derive(Default)]
pub(crate) struct EpochPlaceholders(
    std::sync::Mutex<std::collections::HashMap<PlaceholderInputs, CredentialPlaceholder>>,
);

/// Exactly the derivation's inputs: environment and capability slot (#6736).
/// Neither profile revision nor credential ID enters the derivation, so live
/// swaps in the same slot keep the placeholder unchanged.
type PlaceholderInputs = (String, String);

/// Whose leases carry a placeholder when their epoch has a cache: a hosted
/// epoch's, and a delegation's that declared a front door (#4909). Only their
/// admission gives an epoch the cache.
pub(super) fn leases_carry_placeholders(identity: &RuntimeIdentity) -> bool {
    matches!(
        identity,
        RuntimeIdentity::Hosted { .. }
            | RuntimeIdentity::Host { .. }
            | RuntimeIdentity::OwnerLocal { .. }
    )
}

pub(super) fn placeholder_inputs(grant: &DerivedGrant) -> PlaceholderInputs {
    (
        grant.environment_id.as_str().to_owned(),
        grant.capability_slot.as_str().to_owned(),
    )
}

impl EpochPlaceholders {
    fn get(&self, inputs: &PlaceholderInputs) -> Option<CredentialPlaceholder> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(inputs)
            .cloned()
    }

    fn insert(&self, inputs: PlaceholderInputs, placeholder: CredentialPlaceholder) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(inputs, placeholder);
    }
}

impl<A: PlatformRuntimeAuthority> PlatformBrokerLeaseProvider<A> {
    /// The placeholder for `grant`'s credential in its environment generation:
    /// the one this epoch already derived, or one derived now under the
    /// environment's key (a hosted environment's own, or a local VM's from its
    /// owner's local root, #6191), which is read for this lease alone and
    /// dropped here.
    ///
    /// A key that cannot be read or created gives none, and the lease is
    /// marked failed: a placeholder never decides whether a lease is admitted,
    /// but the front door's swap refuses a request whose lease failed (#4001
    /// step C3). That failure is logged at warn with the environment and one
    /// closed reason, and labels the request's timing line.
    pub(super) async fn placeholder(
        &self,
        placeholders: &EpochPlaceholders,
        grant: &DerivedGrant,
    ) -> Option<CredentialPlaceholder> {
        match self.derived_placeholder(placeholders, grant).await {
            Ok(placeholder) => Some(placeholder),
            Err(reason) => {
                tracing::warn!(
                    environment_id = grant.environment_id.as_str(),
                    owner_local =
                        matches!(self.session.identity, RuntimeIdentity::OwnerLocal { .. }),
                    reason = reason.label(),
                    "lease carries no placeholder: its environment's key could not be read"
                );
                None
            }
        }
    }

    /// `grant`'s placeholder: the one this epoch already derived, or one
    /// derived now under the environment's key, which is read for this call
    /// alone and dropped here. The outcome labels the timing line; a failure
    /// is one closed reason.
    async fn derived_placeholder(
        &self,
        placeholders: &EpochPlaceholders,
        grant: &DerivedGrant,
    ) -> Result<CredentialPlaceholder, PlaceholderUse> {
        let inputs = placeholder_inputs(grant);
        if let Some(placeholder) = placeholders.get(&inputs) {
            timing::placeholder(PlaceholderUse::Reused);
            return Ok(placeholder);
        }
        let key = match &self.session.identity {
            RuntimeIdentity::Hosted { .. } | RuntimeIdentity::Host { .. } => {
                self.credentials
                    .environment_placeholder_key(&grant.environment_id)
                    .await
            }
            // A local VM on a platform profile has no environments row: its
            // key comes from its owner's local root, by the admitted
            // session's user and environment, never a frame (#6191).
            RuntimeIdentity::OwnerLocal { .. } => {
                let context = &self.session.context;
                if grant.environment_id != context.environment_id {
                    timing::placeholder(PlaceholderUse::NotFound);
                    return Err(PlaceholderUse::NotFound);
                }
                self.credentials
                    .owner_local_placeholder_key(&context.user_id, &context.environment_id)
                    .await
            }
        };
        match key {
            Ok(key) => {
                let placeholder = lease_placeholder(&key, grant);
                placeholders.insert(inputs, placeholder.clone());
                timing::placeholder(PlaceholderUse::Derived);
                Ok(placeholder)
            }
            Err(error) => {
                let reason = placeholder_failure(&error);
                timing::placeholder(reason);
                Err(reason)
            }
        }
    }

    /// The environment's application-secret key for one projection (#4003;
    /// docs/dev/SECRETS-AND-CREDENTIALS.md, "The application-secret key"),
    /// when this epoch derives placeholders: its environment's key (hosted,
    /// or a local VM's from its owner's local root, by the admitted
    /// session's user and environment), read for this call alone, expanded
    /// and dropped here. Only the expanded key reaches the projection, which
    /// can't compute a credential's placeholder with it. An epoch without
    /// placeholders, or a key that can't be read, gives none, and the
    /// projection then refuses a bound secret by name; a plain secret
    /// projects as before.
    pub(super) async fn application_secret_key(&self) -> Option<ApplicationSecretKey> {
        self.environment_placeholder_key()
            .await
            .map(|key| ApplicationSecretKey::derive(&key))
    }

    /// The environment's [`PlaceholderKey`], read for one admission or
    /// projection call and dropped by the caller. Used for host-bound secrets
    /// (after domain-expanding to [`ApplicationSecretKey`]) and host-bound
    /// registry credential placeholders (#5967).
    pub(super) async fn environment_placeholder_key(&self) -> Option<PlaceholderKey> {
        self.placeholders.as_ref()?;
        let context = &self.session.context;
        let key = match &self.session.identity {
            RuntimeIdentity::Hosted { .. } | RuntimeIdentity::Host { .. } => {
                self.credentials
                    .environment_placeholder_key(&context.environment_id)
                    .await
            }
            RuntimeIdentity::OwnerLocal { .. } => {
                self.credentials
                    .owner_local_placeholder_key(&context.user_id, &context.environment_id)
                    .await
            }
        };
        match key {
            Ok(key) => Some(key),
            Err(error) => {
                tracing::warn!(
                    environment_id = context.environment_id.as_str(),
                    reason = placeholder_failure(&error).label(),
                    "environment has no placeholder key: its key could not be read"
                );
                None
            }
        }
    }

    /// The placeholders an intercepted hosted epoch's Sandbox projects
    /// (#4001; docs/dev/SECRETS-AND-CREDENTIALS.md, "Hosted interception"):
    /// for each projected slot the binding grants ([`projected_grants`]), its
    /// credential's placeholder, derived and kept exactly as this epoch's
    /// leases derive theirs. A slot the binding doesn't grant has none, and
    /// the `github` slot has one only while GitHub's hosts are bound.
    /// Admission reads it once. A grant evaluation that fails, or a key that
    /// cannot be read or created, refuses the admission, so a Sandbox never
    /// gets part of a set.
    #[cfg(test)]
    pub(crate) async fn projected_placeholders(
        &self,
    ) -> Result<ProjectedPlaceholders, BrokerLeaseError> {
        self.projected_placeholders_with_grants(None).await
    }

    /// Like [`Self::projected_placeholders`], reusing `pre_evaluated` grants
    /// when `admit_authority` already revalidated post-`Ready` runtime
    /// authority and evaluated grants in the same admission step. Reads the
    /// environment's placeholder key at most once for all projected slots and
    /// drops it before returning.
    pub(crate) async fn projected_placeholders_with_grants(
        &self,
        pre_evaluated: Option<&AvailableGrants>,
    ) -> Result<ProjectedPlaceholders, BrokerLeaseError> {
        let Some(placeholders) = &self.placeholders else {
            return Ok(ProjectedPlaceholders::default());
        };
        let evaluated;
        let available = match pre_evaluated {
            Some(available) => {
                if !matches!(
                    self.session.identity,
                    RuntimeIdentity::Hosted { .. } | RuntimeIdentity::Host { .. }
                ) {
                    return Err(BrokerLeaseError::Denied);
                }
                available
            }
            None => {
                let session = self.session().await?;
                if !matches!(
                    session.identity,
                    RuntimeIdentity::Hosted { .. } | RuntimeIdentity::Host { .. }
                ) {
                    return Err(BrokerLeaseError::Denied);
                }
                evaluated = self.available_grants(&session).await?;
                &evaluated
            }
        };
        let github_bound = crate::network::binds_github(available);
        let ProjectedGrants {
            anthropic,
            openai,
            github,
            gemini,
            gmail,
            slack,
            messaging,
            notion,
            amp,
            kimi,
            zai,
        } = projected_grants(available, github_bound);
        let all_slots = [
            anthropic, openai, github, gemini, gmail, slack, messaging, notion, amp, kimi, zai,
        ];
        if all_slots.iter().all(Option::is_none) {
            return Ok(ProjectedPlaceholders::default());
        }
        // Read the environment's placeholder key once for this admission call
        // (only when at least one slot is not yet in `placeholders`) and drop
        // it when this function returns.
        let mut cached_key: Option<(EnvironmentId, PlaceholderKey)> = None;
        let mut projected = ProjectedPlaceholders::default();
        if let Some(grant) = anthropic {
            projected = projected.with_anthropic(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
            if let Some(region) = self.bedrock_region_for_grant(grant).await? {
                projected = projected.with_bedrock_region(region);
            }
        }
        if let Some(grant) = openai {
            projected = projected.with_openai(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
        }
        if let Some(grant) = github {
            projected = projected.with_github(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
        }
        if let Some(grant) = gemini {
            projected = projected.with_gemini(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
        }
        if let Some(grant) = gmail {
            projected = projected.with_gmail(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
        }
        if let Some(grant) = slack {
            projected = projected.with_slack(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
        }
        if let Some(grant) = messaging {
            projected = projected.with_messaging(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
        }
        if let Some(grant) = notion {
            projected = projected.with_notion(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
        }
        if let Some(grant) = amp {
            projected = projected.with_amp(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
        }
        if let Some(grant) = kimi {
            projected = projected.with_kimi(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
        }
        if let Some(grant) = zai {
            projected = projected.with_zai(
                self.derive_projected_slot(placeholders, grant, &mut cached_key)
                    .await?,
            );
        }
        Ok(projected)
    }

    async fn bedrock_region_for_grant(
        &self,
        grant: &DerivedGrant,
    ) -> Result<Option<&'static str>, BrokerLeaseError> {
        let user_owner = codewire_access::Owner::User(self.session.context.user_id.clone());
        match self
            .credentials
            .record(&user_owner, &grant.credential_id)
            .await
        {
            Ok(record) => return Ok(record.metadata.bedrock_region()),
            Err(PlatformCredentialError::NotFound) => {}
            Err(_) => return Err(BrokerLeaseError::Unavailable),
        }
        if let Some(org_id) = &self.session.context.organization_id {
            let org_owner = codewire_access::Owner::Organization(org_id.clone());
            match self
                .credentials
                .record(&org_owner, &grant.credential_id)
                .await
            {
                Ok(record) => return Ok(record.metadata.bedrock_region()),
                Err(PlatformCredentialError::NotFound) => {}
                Err(_) => return Err(BrokerLeaseError::Unavailable),
            }
        }
        Ok(None)
    }

    async fn derive_projected_slot(
        &self,
        placeholders: &EpochPlaceholders,
        grant: &DerivedGrant,
        cached_key: &mut Option<(EnvironmentId, PlaceholderKey)>,
    ) -> Result<CredentialPlaceholder, BrokerLeaseError> {
        let inputs = placeholder_inputs(grant);
        if let Some(existing) = placeholders.get(&inputs) {
            timing::placeholder(PlaceholderUse::Reused);
            return Ok(existing);
        }
        let reuse = cached_key
            .as_ref()
            .is_some_and(|(env_id, _)| env_id == &grant.environment_id);
        if !reuse {
            let loaded = self
                .credentials
                .environment_placeholder_key(&grant.environment_id)
                .await
                .map_err(|error| {
                    let reason = placeholder_failure(&error);
                    timing::placeholder(reason);
                    tracing::warn!(
                        environment_id = grant.environment_id.as_str(),
                        reason = reason.label(),
                        "an intercepted epoch was refused: its environment's placeholder key could not be read"
                    );
                    BrokerLeaseError::Unavailable
                })?;
            *cached_key = Some((grant.environment_id.clone(), loaded));
        }
        let (_, key) = cached_key
            .as_ref()
            .expect("placeholder key populated above");
        let placeholder = lease_placeholder(key, grant);
        placeholders.insert(inputs, placeholder.clone());
        timing::placeholder(PlaceholderUse::Derived);
        Ok(placeholder)
    }
}

/// The grants whose placeholders an intercepted epoch's Sandbox projects.
#[derive(Debug, Default, PartialEq, Eq)]
struct ProjectedGrants<'a> {
    /// The `anthropic` slot's, which its API-key and subscription-token forms
    /// take as a variable.
    anthropic: Option<&'a DerivedGrant>,
    /// The `openai` slot's, projected as `OPENAI_API_KEY` behind the front
    /// door (#4002).
    openai: Option<&'a DerivedGrant>,
    /// The `github` slot's, only while GitHub's hosts are bound: unbound,
    /// Git and `gh` keep their loopback route and take no placeholder.
    github: Option<&'a DerivedGrant>,
    /// The `gemini` slot's, projected as `GEMINI_API_KEY` behind the front
    /// door (#6555).
    gemini: Option<&'a DerivedGrant>,
    /// The `gmail` slot's, projected as `CODEWIRE_GMAIL_TOKEN` (#6875).
    gmail: Option<&'a DerivedGrant>,
    /// The `slack` slot's, projected as `CODEWIRE_SLACK_TOKEN` (#6875).
    slack: Option<&'a DerivedGrant>,
    /// The `messaging` slot's, projected as `CODEWIRE_MESSAGING_TOKEN` (#6875).
    messaging: Option<&'a DerivedGrant>,
    /// The `notion` slot's, projected as `CODEWIRE_NOTION_TOKEN` (#6875).
    notion: Option<&'a DerivedGrant>,
    /// The `amp` slot's, projected as `AMP_API_KEY`.
    amp: Option<&'a DerivedGrant>,
    /// The `kimi` slot's, projected as `MOONSHOT_API_KEY` and `KIMI_API_KEY`.
    kimi: Option<&'a DerivedGrant>,
    /// The `zai` slot's, projected as `ZAI_API_KEY` and `ZHIPU_API_KEY`.
    zai: Option<&'a DerivedGrant>,
}

/// The projected slots' grants among `available`; `github_bound` says
/// whether GitHub's hosts are bound (`network::binds_github`).
fn projected_grants(available: &AvailableGrants, github_bound: bool) -> ProjectedGrants<'_> {
    let granted = |slot: CapabilitySlot| {
        available
            .grants
            .iter()
            .find(|grant| grant.capability_slot == slot)
    };
    ProjectedGrants {
        anthropic: granted(CapabilitySlot::anthropic()),
        openai: granted(CapabilitySlot::openai()),
        github: github_bound
            .then(|| granted(CapabilitySlot::github()))
            .flatten(),
        gemini: granted(CapabilitySlot::gemini()),
        gmail: granted(CapabilitySlot::gmail()),
        slack: granted(CapabilitySlot::slack()),
        messaging: granted(CapabilitySlot::messaging()),
        notion: granted(CapabilitySlot::notion()),
        amp: granted(CapabilitySlot::amp()),
        kimi: granted(CapabilitySlot::kimi()),
        zai: granted(CapabilitySlot::zai()),
    }
}

/// `grant`'s placeholder under its environment's `key`: the same slot-only
/// derivation as a local lease's, independent of profile revision, VM
/// generation, and credential ID (#6736).
pub(super) fn lease_placeholder(
    key: &PlaceholderKey,
    grant: &DerivedGrant,
) -> CredentialPlaceholder {
    CredentialPlaceholder::derive(key, &grant.environment_id, &grant.capability_slot)
}

/// The seed placeholders of a local VM on a platform profile (#4001;
/// docs/dev/SECRETS-AND-CREDENTIALS.md, "Its seed placeholders"): for each of
/// `slots` that `grants` grants, in that order, exactly the placeholder a
/// lease of that grant carries in an owner-local delegation epoch of
/// `user`'s `environment`, derived under `user`'s local root as such a lease
/// derives it. A slot not granted is left out. The key is read only when a
/// slot is granted, and is dropped here; a key that cannot be read or
/// created fails the whole answer. `grants` must come from an admission of
/// `user`'s selection for `environment`, which the caller has made.
pub(super) async fn owner_local_seed_placeholders(
    credentials: &PlatformCredentialStore,
    user: &OwnerId,
    environment: &EnvironmentId,
    grants: &AvailableGrants,
    slots: &[CapabilitySlot],
) -> Result<Vec<(CapabilitySlot, CredentialPlaceholder)>, PlatformCredentialError> {
    let granted: Vec<&DerivedGrant> = slots
        .iter()
        .filter_map(|slot| {
            grants
                .grants
                .iter()
                .find(|grant| &grant.capability_slot == slot)
        })
        .collect();
    if granted.is_empty() {
        return Ok(Vec::new());
    }
    // As a lease's: never a grant of another environment.
    if granted
        .iter()
        .any(|grant| &grant.environment_id != environment)
    {
        return Err(PlatformCredentialError::NotFound);
    }
    let key = credentials
        .owner_local_placeholder_key(user, environment)
        .await?;
    Ok(granted
        .into_iter()
        .map(|grant| {
            (
                grant.capability_slot.clone(),
                lease_placeholder(&key, grant),
            )
        })
        .collect())
}

/// The one closed reason a placeholder key read failed for. The database and
/// the key-encryption provider both count as the provider: either way the key
/// was there to read and could not be.
fn placeholder_failure(error: &PlatformCredentialError) -> PlaceholderUse {
    match error {
        PlatformCredentialError::NotFound => PlaceholderUse::NotFound,
        PlatformCredentialError::CorruptRecord => PlaceholderUse::CorruptRecord,
        _ => PlaceholderUse::ProviderUnavailable,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use codewire_access::{
        BrokerOperationId, BrokerRouteId, CredentialId, EnvironmentId, GrantPermission,
    };

    use super::*;

    fn grant(slot: &str) -> DerivedGrant {
        DerivedGrant {
            environment_id: EnvironmentId::parse("synthetic-environment").unwrap(),
            environment_generation: 3,
            profile: None,
            capability_slot: CapabilitySlot::parse(slot).unwrap(),
            credential_id: CredentialId::parse("11111111-1111-4111-8111-111111111111").unwrap(),
            credential_revocation_generation: 7,
            expires_at_unix: None,
            permissions: BTreeSet::from([GrantPermission {
                operation: BrokerOperationId::parse("responses").unwrap(),
                route: BrokerRouteId::parse("route").unwrap(),
            }]),
        }
    }

    fn available(slots: &[&str]) -> AvailableGrants {
        AvailableGrants {
            grants: slots.iter().map(|slot| grant(slot)).collect(),
            reconnect_required: Default::default(),
            ungranted_github: codewire_access::UngrantedGitHub::None,
        }
    }

    fn slots(projected: &ProjectedGrants<'_>) -> Vec<&'static str> {
        [
            projected.anthropic.map(|_| "anthropic"),
            projected.github.map(|_| "github"),
            projected.openai.map(|_| "openai"),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    /// The set carries the `github` slot's placeholder only when the binding
    /// grants that slot and GitHub's hosts are bound; the `anthropic` and
    /// `openai` slots' whenever they are granted (#4001, #4002).
    #[test]
    fn the_github_slot_is_projected_only_while_its_hosts_are_bound() {
        let both = available(&["codex", "anthropic", "github", "ssh"]);
        assert_eq!(
            slots(&projected_grants(&both, true)),
            ["anthropic", "github"]
        );
        assert_eq!(slots(&projected_grants(&both, false)), ["anthropic"]);
        let github = available(&["github"]);
        assert_eq!(slots(&projected_grants(&github, true)), ["github"]);
        assert!(slots(&projected_grants(&github, false)).is_empty());
        let openai_only = available(&["codex", "openai", "ssh"]);
        assert_eq!(slots(&projected_grants(&openai_only, true)), ["openai"]);
        let neither = available(&["codex", "ssh"]);
        assert!(slots(&projected_grants(&neither, true)).is_empty());
        assert_eq!(
            projected_grants(&both, true).github,
            both.grants
                .iter()
                .find(|grant| grant.capability_slot == CapabilitySlot::github())
        );
    }
}
