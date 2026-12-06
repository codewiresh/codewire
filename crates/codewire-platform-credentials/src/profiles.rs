//! Material-free profile revisions and explicitly pinned environment bindings.
//!
//! Owners and grant contexts must come from an authenticated, authorized caller,
//! not unchecked request fields. This store fences their exact database scope;
//! it does not authenticate a user or establish original OAuth/client authority.
//! Authorized credential identities still come from that trusted caller.
//! Only same-owner entries are supported. Personal profile edits publish a new
//! immutable revision and advance existing environment bindings to it (#6736);
//! organization profiles keep rebind-only semantics (#6354).
//! A rename relabels the profile row and publishes no revision.
//! A user with any personal profile has exactly one default: their first
//! profile becomes it, it moves only to another of their own profiles, and it
//! cannot be deleted. Organization profiles have no default.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_access::{
    AccessError, AccessProfile, AccessProfileId, AccessProfileName, AvailableBoundCredentialGrants,
    AvailableGrants, AvailableRegistryGrants, BoundCredentialSlot, CapabilitySlot, CredentialId,
    CredentialMetadata, DerivedGrant, EnvironmentAccessBinding, EnvironmentId, GrantContext,
    GrantPlacement, Owner, OwnerId, Placement, ProviderCatalog, ProviderId, ReservedHosts,
    derive_account_github_grant, derive_available_grants, derive_bound_credential_grants,
    derive_registry_grants, validate_profile_entries,
};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::model::{
    parse_auth_kind, parse_bound_binding, parse_registry_binding, parse_ssh_public_key,
    parse_status,
};
mod bindings;
mod bound;
mod revisions;
use bound::load_bound_profile;

/// Closed errors: database messages, catalog input and source chains never escape.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PlatformProfileError {
    #[error("invalid profile, binding or environment context")]
    InvalidInput,
    #[error("profile, credential, environment or active owner not found")]
    NotFound,
    #[error("profile or environment binding already exists")]
    AlreadyExists,
    #[error("profile revision changed")]
    StaleRevision,
    #[error("environment binding changed")]
    StaleBinding,
    #[error("environment operation or lifecycle authority changed")]
    StaleEnvironment,
    #[error("profile entry is unsupported or unauthorized")]
    UnsupportedEntry,
    #[error("selected credential is not active")]
    InactiveCredential,
    #[error("selected credential is expired")]
    ExpiredCredential,
    #[error("profile is bound to an environment")]
    ProfileInUse,
    #[error("profile is the default credential profile; make another profile the default first")]
    DefaultProfile,
    #[error("stored profile or credential metadata is corrupt")]
    CorruptRecord,
    #[error("profile database is unavailable")]
    DatabaseUnavailable,
    #[error("profile clock is unavailable")]
    ClockUnavailable,
}

type Error = PlatformProfileError;

const PROFILE_STATEMENT_TIMEOUT: Duration = Duration::from_secs(5);

/// Material-free selection and personal-owner confirmation read from one row.
///
/// This is inspectable even when confirmation is absent. It is not an access
/// grant: runtime must use `evaluate_grants` with current authenticated scope.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlatformBindingMetadata {
    pub binding: EnvironmentAccessBinding,
    pub personal_confirmation: PersonalConfirmation,
}

/// The credential a caller confirmed a personal selection with (#5688). The
/// default is a user token's, which admits no direct delivery, so a caller
/// that never says which credential confirmed gets none.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ConfirmedWith {
    /// A browser session or a `cw login` sign-in.
    SignIn,
    /// A user token from `cw auth token`.
    #[default]
    UserToken,
}

/// A binding's personal confirmation: none for an organization profile, or
/// the personal profile's owner, with the credential they confirmed it with.
/// Only a sign-in's confirmation admits the direct delivery exceptions
/// (docs/dev/SECRETS-AND-CREDENTIALS.md, "Who may bind a personal profile").
/// Stored in two columns, at most one set, so a binary that reads only
/// `personal_owner_confirmed_by` finds no confirmation on a user token's.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PersonalConfirmation {
    None,
    SignIn(OwnerId),
    UserToken(OwnerId),
}

impl PersonalConfirmation {
    pub fn by(credential: ConfirmedWith, owner: OwnerId) -> Self {
        match credential {
            ConfirmedWith::SignIn => Self::SignIn(owner),
            ConfirmedWith::UserToken => Self::UserToken(owner),
        }
    }

    /// The confirming owner, whichever credential confirmed.
    pub fn owner(&self) -> Option<&OwnerId> {
        match self {
            Self::None => None,
            Self::SignIn(owner) | Self::UserToken(owner) => Some(owner),
        }
    }

    /// `personal_owner_confirmed_by` and `personal_owner_confirmed_by_user_token`.
    fn columns(&self) -> (Option<&str>, Option<&str>) {
        match self {
            Self::None => (None, None),
            Self::SignIn(owner) => (Some(owner.as_str()), None),
            Self::UserToken(owner) => (None, Some(owner.as_str())),
        }
    }

    /// The stored columns; both set is a corrupt row, never either one.
    fn from_columns(sign_in: Option<String>, user_token: Option<String>) -> Result<Self, Error> {
        let owner = |id: String| OwnerId::parse(id).map_err(|_| Error::CorruptRecord);
        match (sign_in, user_token) {
            (None, None) => Ok(Self::None),
            (Some(id), None) => Ok(Self::SignIn(owner(id)?)),
            (None, Some(id)) => Ok(Self::UserToken(owner(id)?)),
            (Some(_), Some(_)) => Err(Error::CorruptRecord),
        }
    }
}

/// One committed-to-be profile edit, as [`PlatformAccessProfileStore::update_in`]
/// made it: the revision it replaced and the new one, each with its selected
/// credentials' metadata (never material), plus any personal bindings advanced
/// in the same transaction (#6339, #6736).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProfileEdit {
    pub previous: AccessProfile,
    pub profile: AccessProfile,
    pub before: BTreeMap<CredentialId, CredentialMetadata>,
    pub after: BTreeMap<CredentialId, CredentialMetadata>,
    pub advanced_bindings: Vec<AdvancedEnvironmentBinding>,
}

/// An environment whose binding revision was advanced by
/// [`PlatformAccessProfileStore::update_in`], paired with its revision before
/// the update so callers can revert that single environment inside the same
/// transaction if a live workspace binding cannot capture the new revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvancedEnvironmentBinding {
    pub environment_id: EnvironmentId,
    pub previous_revision: u64,
}

#[derive(Clone)]
pub struct PlatformAccessProfileStore {
    pool: PgPool,
    catalog: ProviderCatalog,
    statement_timeout: Duration,
}

impl PlatformAccessProfileStore {
    pub fn new(pool: PgPool, catalog: ProviderCatalog) -> Self {
        Self {
            pool,
            catalog,
            statement_timeout: PROFILE_STATEMENT_TIMEOUT,
        }
    }

    /// The same store with `bound` in place of the transaction statement and
    /// idle ceiling, five seconds by default. A test whose subject is not that
    /// ceiling lengthens it into a hang guard, so a stalled CI slot cannot
    /// spend it (#3317). An existing shorter session setting still wins.
    pub fn with_statement_timeout(mut self, bound: Duration) -> Self {
        self.statement_timeout = bound;
        self
    }

    /// Begin a short profile transaction, including caller-composed binding
    /// authorization. All profile-owned transactions use this same initializer.
    ///
    /// Statement and idle-in-transaction timeouts are transaction-local and
    /// capped at five seconds without increasing an existing nonzero shorter
    /// setting. Existing lock_timeout is untouched. These bounds prevent a
    /// dropped SQLx future from leaving an indefinitely blocked server query or
    /// idle transaction; callers must still bound overall admission and retain
    /// every authorization/CAS fence through commit or rollback.
    ///
    /// The statement ceiling is not a total transaction-duration promise.
    /// Network loss can prevent observing cleanup or a COMMIT acknowledgement;
    /// an unknown publication outcome must never cause a blind CAS retry.
    pub async fn begin_transaction(&self) -> Result<Transaction<'static, Postgres>, Error> {
        let mut tx = self.pool.begin().await.map_err(database_error)?;
        // A separate command installs the server timeout before any domain row
        // lock. pg_settings exposes these two settings in milliseconds, where
        // zero means unlimited. SET LOCAL cannot leak through a pooled session.
        let settings: Vec<String> = sqlx::query_scalar(
            "SELECT pg_catalog.set_config(name, \
             LEAST($1::bigint, CASE WHEN setting::bigint=0 THEN $1::bigint ELSE setting::bigint END)::text, true) \
             FROM pg_catalog.pg_settings \
             WHERE name IN ('statement_timeout','idle_in_transaction_session_timeout') AND unit='ms'",
        )
        // Zero would disable the PostgreSQL timeout, so a bound floors at 1 ms.
        .bind(i64::try_from(self.statement_timeout.as_millis()).unwrap_or(i64::MAX).max(1))
        .fetch_all(&mut *tx)
        .await
        .map_err(database_error)?;
        if settings.len() != 2 {
            return Err(Error::DatabaseUnavailable);
        }
        Ok(tx)
    }

    pub async fn create(
        &self,
        owner: &Owner,
        name: AccessProfileName,
        entries: BTreeMap<CapabilitySlot, CredentialId>,
    ) -> Result<AccessProfile, Error> {
        self.create_with_bound(owner, name, entries, BTreeMap::new())
            .await
    }

    pub async fn create_with_bound(
        &self,
        owner: &Owner,
        name: AccessProfileName,
        entries: BTreeMap<CapabilitySlot, CredentialId>,
        bound_entries: BTreeMap<BoundCredentialSlot, CredentialId>,
    ) -> Result<AccessProfile, Error> {
        let profile = AccessProfile {
            id: AccessProfileId::parse(Uuid::new_v4().to_string())
                .map_err(|_| Error::InvalidInput)?,
            placement: Placement::Platform,
            owner: owner.clone(),
            name,
            revision: 1,
            entries,
            bound_entries,
        };
        let mut tx = self.begin_transaction().await?;
        lock_owner(&mut tx, owner).await?;
        let credentials = load_credentials(&mut tx, &profile).await?;
        validate_profile_entries(&profile, &credentials, &self.catalog).map_err(access_error)?;
        let (user_id, organization_id) = owner_columns(owner);
        sqlx::query(
            "INSERT INTO platform_access_profiles \
             (id,user_id,organization_id,name,current_revision) VALUES ($1,$2,$3,$4,1)",
        )
        .bind(profile.id.as_str())
        .bind(user_id)
        .bind(organization_id)
        .bind(profile.name.as_str())
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
        insert_revision(&mut tx, &profile).await?;
        if let Owner::User(user) = owner {
            // The first profile becomes the default; a user who has one keeps it.
            sqlx::query(
                "INSERT INTO platform_access_profile_defaults (user_id,profile_id) VALUES ($1,$2) \
                 ON CONFLICT (user_id) DO NOTHING",
            )
            .bind(user.as_str())
            .bind(profile.id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        }
        tx.commit().await.map_err(database_error)?;
        Ok(profile)
    }

    /// The owner's default profile. Every user with a personal profile has
    /// one; a user without profiles and an organization have none.
    pub async fn default_profile(&self, owner: &Owner) -> Result<Option<AccessProfileId>, Error> {
        let mut tx = self.begin_transaction().await?;
        lock_owner(&mut tx, owner).await?;
        let default = load_default(&mut tx, owner, false).await?;
        tx.commit().await.map_err(database_error)?;
        Ok(default)
    }

    /// Make one of the user's own profiles their default, replacing the
    /// previous one. Setting the current default again is a no-op. There is
    /// no clear: a user with profiles always has a default.
    pub async fn set_default(
        &self,
        owner: &Owner,
        id: &AccessProfileId,
    ) -> Result<AccessProfile, Error> {
        let Owner::User(user) = owner else {
            return Err(Error::InvalidInput);
        };
        let mut tx = self.begin_transaction().await?;
        lock_owner(&mut tx, owner).await?;
        let profile = load_profile(&mut tx, owner, id, None, false).await?;
        sqlx::query(
            "INSERT INTO platform_access_profile_defaults (user_id,profile_id) VALUES ($1,$2) \
             ON CONFLICT (user_id) DO UPDATE SET profile_id=EXCLUDED.profile_id,updated_at=now() \
             WHERE platform_access_profile_defaults.profile_id IS DISTINCT FROM EXCLUDED.profile_id",
        )
        .bind(user.as_str())
        .bind(id.as_str())
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
        tx.commit().await.map_err(database_error)?;
        Ok(profile)
    }

    pub async fn get(&self, owner: &Owner, id: &AccessProfileId) -> Result<AccessProfile, Error> {
        self.read_revision(owner, id, None).await
    }

    /// Resolve metadata without a second pooled connection. The caller retains
    /// owner/environment authorization locks through publication. A requested
    /// revision is immutable history, not an assertion that it is still current.
    pub async fn get_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: &Owner,
        id: &AccessProfileId,
        revision: Option<u64>,
    ) -> Result<AccessProfile, Error> {
        lock_owner(tx, owner).await?;
        load_profile(tx, owner, id, revision, false).await
    }

    /// Transaction-composable exact-owner name resolution; there is no fallback
    /// to another owner or placement when the requested name is absent.
    pub async fn resolve_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: &Owner,
        name: &AccessProfileName,
    ) -> Result<AccessProfile, Error> {
        lock_owner(tx, owner).await?;
        let (user_id, organization_id) = owner_columns(owner);
        let id: String = sqlx::query_scalar(
            "SELECT id FROM platform_access_profiles WHERE \
             (user_id=$1 OR organization_id=$2) AND lower(name)=lower($3) FOR SHARE",
        )
        .bind(user_id)
        .bind(organization_id)
        .bind(name.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?
        .ok_or(Error::NotFound)?;
        let id = AccessProfileId::parse(id).map_err(|_| Error::CorruptRecord)?;
        load_profile(tx, owner, &id, None, false).await
    }

    pub(super) async fn read_revision(
        &self,
        owner: &Owner,
        id: &AccessProfileId,
        revision: Option<u64>,
    ) -> Result<AccessProfile, Error> {
        let mut tx = self.begin_transaction().await?;
        lock_owner(&mut tx, owner).await?;
        let profile = load_profile(&mut tx, owner, id, revision, false).await?;
        tx.commit().await.map_err(database_error)?;
        Ok(profile)
    }

    pub async fn resolve(
        &self,
        owner: &Owner,
        name: &AccessProfileName,
    ) -> Result<AccessProfile, Error> {
        let mut tx = self.begin_transaction().await?;
        lock_owner(&mut tx, owner).await?;
        let (user_id, organization_id) = owner_columns(owner);
        let id: String = sqlx::query_scalar(
            "SELECT id FROM platform_access_profiles WHERE \
             (user_id=$1 OR organization_id=$2) AND lower(name)=lower($3) FOR SHARE",
        )
        .bind(user_id)
        .bind(organization_id)
        .bind(name.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(database_error)?
        .ok_or(Error::NotFound)?;
        let id = AccessProfileId::parse(id).map_err(|_| Error::CorruptRecord)?;
        let profile = load_profile(&mut tx, owner, &id, None, false).await?;
        tx.commit().await.map_err(database_error)?;
        Ok(profile)
    }

    /// Bounded, ID-ordered pagination scoped to exactly one authorized owner.
    pub async fn list(
        &self,
        owner: &Owner,
        after: Option<&AccessProfileId>,
        limit: u32,
    ) -> Result<Vec<AccessProfile>, Error> {
        Ok(self.list_with_default(owner, after, limit).await?.0)
    }

    /// [`Self::list`] and the owner's default, read in one transaction. The
    /// owner's default profile comes first, followed by the remaining profiles
    /// in ID order, preserving keyset pagination on `after`.
    pub async fn list_with_default(
        &self,
        owner: &Owner,
        after: Option<&AccessProfileId>,
        limit: u32,
    ) -> Result<(Vec<AccessProfile>, Option<AccessProfileId>), Error> {
        if limit == 0 || limit > 1000 {
            return Err(Error::InvalidInput);
        }
        let mut tx = self.begin_transaction().await?;
        lock_owner(&mut tx, owner).await?;
        let (user_id, organization_id) = owner_columns(owner);
        let default = load_default(&mut tx, owner, false).await?;
        let default_id = default.as_ref().map(AccessProfileId::as_str);
        let ids: Vec<String> = match after {
            None => sqlx::query_scalar(
                "SELECT id FROM platform_access_profiles WHERE \
                 (user_id=$1 OR organization_id=$2) \
                 ORDER BY (CASE WHEN $3::text IS NOT NULL AND id=$3 THEN 0 ELSE 1 END), id \
                 LIMIT $4 FOR SHARE",
            )
            .bind(user_id)
            .bind(organization_id)
            .bind(default_id)
            .bind(i64::from(limit))
            .fetch_all(&mut *tx)
            .await
            .map_err(database_error)?,
            Some(cursor) if default.as_ref() == Some(cursor) => sqlx::query_scalar(
                "SELECT id FROM platform_access_profiles WHERE \
                 (user_id=$1 OR organization_id=$2) AND id<>$3 \
                 ORDER BY id LIMIT $4 FOR SHARE",
            )
            .bind(user_id)
            .bind(organization_id)
            .bind(cursor.as_str())
            .bind(i64::from(limit))
            .fetch_all(&mut *tx)
            .await
            .map_err(database_error)?,
            Some(cursor) => sqlx::query_scalar(
                "SELECT id FROM platform_access_profiles WHERE \
                 (user_id=$1 OR organization_id=$2) AND ($3::text IS NULL OR id<>$3) AND id>$4 \
                 ORDER BY id LIMIT $5 FOR SHARE",
            )
            .bind(user_id)
            .bind(organization_id)
            .bind(default_id)
            .bind(cursor.as_str())
            .bind(i64::from(limit))
            .fetch_all(&mut *tx)
            .await
            .map_err(database_error)?,
        };
        let mut profiles = Vec::with_capacity(ids.len());
        for id in ids {
            let id = AccessProfileId::parse(id).map_err(|_| Error::CorruptRecord)?;
            profiles.push(load_profile(&mut tx, owner, &id, None, false).await?);
        }
        tx.commit().await.map_err(database_error)?;
        Ok((profiles, default))
    }

    /// CAS advances the current pointer without editing any existing revision.
    /// For personal profiles (`Owner::User`), every existing environment binding
    /// for this profile is atomically advanced to the new revision (#6736);
    /// organization profiles keep rebind-only semantics (#6354). Slot removal,
    /// including removal of the final slot, is explicit.
    pub async fn update(
        &self,
        owner: &Owner,
        id: &AccessProfileId,
        expected_revision: u64,
        entries: BTreeMap<CapabilitySlot, CredentialId>,
    ) -> Result<AccessProfile, Error> {
        self.update_with_bound(owner, id, expected_revision, entries, BTreeMap::new())
            .await
    }

    pub async fn update_with_bound(
        &self,
        owner: &Owner,
        id: &AccessProfileId,
        expected_revision: u64,
        entries: BTreeMap<CapabilitySlot, CredentialId>,
        bound_entries: BTreeMap<BoundCredentialSlot, CredentialId>,
    ) -> Result<AccessProfile, Error> {
        let mut tx = self.begin_transaction().await?;
        let edit = self
            .update_in_with_bound(
                &mut tx,
                owner,
                id,
                expected_revision,
                entries,
                bound_entries,
            )
            .await?;
        tx.commit().await.map_err(database_error)?;
        Ok(edit.profile)
    }

    /// Transactional half of [`Self::update`], returning both revisions, their
    /// credential metadata (never material), and the environment bindings whose
    /// revisions were advanced so callers can check confirmation, synchronize
    /// live workspace bindings, and write the audit row in the same transaction
    /// (#6339, #6736).
    ///
    /// For personal profiles, `platform_environment_access_bindings` rows
    /// belonging to `owner`'s profile are locked in `environment_id` order
    /// before `platform_access_profiles` to match
    /// `replace_environment_sources_in`'s lock order without locking another
    /// tenant's bindings. Only those exact locked bindings are advanced.
    pub async fn update_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: &Owner,
        id: &AccessProfileId,
        expected_revision: u64,
        entries: BTreeMap<CapabilitySlot, CredentialId>,
    ) -> Result<ProfileEdit, Error> {
        self.update_in_with_bound(tx, owner, id, expected_revision, entries, BTreeMap::new())
            .await
    }

    pub async fn update_in_with_bound(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        owner: &Owner,
        id: &AccessProfileId,
        expected_revision: u64,
        entries: BTreeMap<CapabilitySlot, CredentialId>,
        bound_entries: BTreeMap<BoundCredentialSlot, CredentialId>,
    ) -> Result<ProfileEdit, Error> {
        let expected = generation(expected_revision)?;
        let next = expected.checked_add(1).ok_or(Error::InvalidInput)?;
        lock_owner(tx, owner).await?;
        let bound_environments = match owner {
            Owner::User(user_id) => {
                let rows: Vec<(String, i64)> = sqlx::query_as(
                    "SELECT b.environment_id, b.profile_revision \
                     FROM platform_environment_access_bindings b \
                     WHERE b.profile_id=$1 \
                       AND EXISTS ( \
                           SELECT 1 FROM platform_access_profiles p \
                           WHERE p.id=b.profile_id AND p.user_id=$2 \
                       ) \
                     ORDER BY b.environment_id FOR UPDATE OF b",
                )
                .bind(id.as_str())
                .bind(user_id.as_str())
                .fetch_all(&mut **tx)
                .await
                .map_err(database_error)?;
                rows.into_iter()
                    .map(|(env_id, previous_revision)| {
                        Ok(AdvancedEnvironmentBinding {
                            environment_id: EnvironmentId::parse(env_id)
                                .map_err(|_| Error::CorruptRecord)?,
                            previous_revision: positive(previous_revision)?,
                        })
                    })
                    .collect::<Result<Vec<_>, Error>>()?
            }
            Owner::Organization(_) => Vec::new(),
        };
        let current = load_profile(tx, owner, id, None, true).await?;
        if current.revision != expected_revision {
            return Err(Error::StaleRevision);
        }
        let profile = AccessProfile {
            revision: next as u64,
            entries,
            bound_entries,
            ..current.clone()
        };
        let credentials = load_credentials(tx, &profile).await?;
        // The replaced revision's own credentials, for the edit's record: each
        // not already locked above, in the same sorted order.
        let mut before = BTreeMap::new();
        for credential_id in current
            .entries
            .values()
            .chain(current.bound_entries.values())
            .collect::<BTreeSet<_>>()
        {
            let metadata = match credentials.get(credential_id) {
                Some(metadata) => metadata.clone(),
                None => lock_credential(tx, &current.owner, credential_id).await?,
            };
            before.insert(credential_id.clone(), metadata);
        }
        validate_profile_entries(&profile, &credentials, &self.catalog).map_err(access_error)?;
        insert_revision(tx, &profile).await?;
        let changed = sqlx::query(
            "UPDATE platform_access_profiles SET current_revision=$3,updated_at=now() \
             WHERE id=$1 AND current_revision=$2",
        )
        .bind(id.as_str())
        .bind(expected)
        .bind(next)
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
        if changed.rows_affected() != 1 {
            return Err(Error::StaleRevision);
        }
        let advanced_bindings: Vec<AdvancedEnvironmentBinding> = bound_environments
            .into_iter()
            .filter(|binding| (binding.previous_revision as i64) < next)
            .collect();
        if matches!(owner, Owner::User(_)) && !advanced_bindings.is_empty() {
            let env_ids: Vec<&str> = advanced_bindings
                .iter()
                .map(|binding| binding.environment_id.as_str())
                .collect();
            sqlx::query(
                "UPDATE platform_environment_access_bindings \
                 SET profile_revision=$2,updated_at=now() \
                 WHERE profile_id=$1 AND environment_id = ANY($3) AND profile_revision<$2",
            )
            .bind(id.as_str())
            .bind(next)
            .bind(&env_ids)
            .execute(&mut **tx)
            .await
            .map_err(database_error)?;
        }
        Ok(ProfileEdit {
            previous: current,
            profile,
            before,
            after: credentials,
            advanced_bindings,
        })
    }

    /// Relabel the profile without publishing a revision. The name lives on
    /// the profile row, not in its immutable revisions, so entries, history
    /// and every environment binding are untouched. The expected revision and
    /// name must both still be current under the row lock, rejecting a rename
    /// prepared from a stale view, including one that raced another rename.
    /// Renaming to the current name is a no-op. A name another profile of the
    /// same owner already uses is `AlreadyExists`, exactly as on create.
    pub async fn rename(
        &self,
        owner: &Owner,
        id: &AccessProfileId,
        expected_revision: u64,
        expected_name: &AccessProfileName,
        name: AccessProfileName,
    ) -> Result<AccessProfile, Error> {
        let expected = generation(expected_revision)?;
        let mut tx = self.begin_transaction().await?;
        lock_owner(&mut tx, owner).await?;
        let current = load_profile(&mut tx, owner, id, None, true).await?;
        if current.revision != expected_revision || current.name != *expected_name {
            return Err(Error::StaleRevision);
        }
        if current.name == name {
            tx.commit().await.map_err(database_error)?;
            return Ok(current);
        }
        let changed = sqlx::query(
            "UPDATE platform_access_profiles SET name=$4,updated_at=now() \
             WHERE id=$1 AND current_revision=$2 AND name=$3",
        )
        .bind(id.as_str())
        .bind(expected)
        .bind(expected_name.as_str())
        .bind(name.as_str())
        .execute(&mut *tx)
        .await
        .map_err(database_error)?;
        if changed.rows_affected() != 1 {
            return Err(Error::StaleRevision);
        }
        tx.commit().await.map_err(database_error)?;
        Ok(AccessProfile { name, ..current })
    }

    pub async fn delete(
        &self,
        owner: &Owner,
        id: &AccessProfileId,
        expected_revision: u64,
    ) -> Result<(), Error> {
        generation(expected_revision)?;
        let mut tx = self.begin_transaction().await?;
        lock_owner(&mut tx, owner).await?;
        let current = load_profile(&mut tx, owner, id, None, true).await?;
        if current.revision != expected_revision {
            return Err(Error::StaleRevision);
        }
        // Locking the default row serializes a delete with a concurrent
        // default change; the default's foreign key refuses it regardless.
        if load_default(&mut tx, owner, true).await?.as_ref() == Some(id) {
            return Err(Error::DefaultProfile);
        }
        let bound: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM platform_environment_access_bindings WHERE profile_id=$1)",
        )
        .bind(id.as_str())
        .fetch_one(&mut *tx)
        .await
        .map_err(database_error)?;
        if bound {
            return Err(Error::ProfileInUse);
        }
        sqlx::query("DELETE FROM platform_access_profiles WHERE id=$1")
            .bind(id.as_str())
            .execute(&mut *tx)
            .await
            .map_err(database_error)?;
        tx.commit().await.map_err(database_error)
    }

    /// One metadata admission point, not an irrevocable lease. The broker must
    /// repeat its operation, runtime identity, expiry and revocation fences when
    /// consuming material. A stopped or superseded runtime cannot derive grants.
    /// Each capability is admitted separately: a selected credential that needs
    /// Reconnect is reported, without a grant, and never withholds the others.
    ///
    /// It runs twice per proxied request, so it uses the merged statements
    /// `ENVIRONMENT_FENCE`, `BOUND_PROFILE` and `LOCK_CREDENTIALS_IN_ORDER`,
    /// whose residual differences from one statement per lock and read are
    /// documented there. Binding writes and owner-local admission keep
    /// `bound_profile` and its one statement per lock.
    pub async fn evaluate_grants(&self, context: &GrantContext) -> Result<AvailableGrants, Error> {
        let mut tx = self.begin_transaction().await?;
        lock_runtime_environment(&mut tx, context, true).await?;
        let grants = match load_bound_profile(&mut tx, context, None).await? {
            // Hosted runtime admission. A selected credential that needs
            // Reconnect withholds only its own capability; every other fence
            // still rejects the whole binding.
            Some(bound) => {
                validate_personal_confirmation(
                    context,
                    &bound.profile,
                    &bound.binding.personal_confirmation,
                )?;
                let credentials = lock_profile_credentials(&mut tx, &bound.profile).await?;
                derive_available_grants(
                    context,
                    &bound.binding.binding,
                    &bound.profile,
                    &credentials,
                    &self.catalog,
                    unix_now()?,
                )
                .map_err(access_error)?
            }
            // Selecting a GitHub repository needs no profile: without a
            // binding, the creator's one GitHub connection is the only grant,
            // and without a current connection there is no profile to fix.
            None => self.admit_account_github(&mut tx, context).await?,
        };
        tx.commit().await.map_err(database_error)?;
        Ok(grants)
    }

    /// Evaluate the host-bound Docker/OCI registry credentials selected by a
    /// hosted environment's bound profile revision (#5967). Mirrors
    /// [`Self::evaluate_grants`]: re-fences the environment, locks the bound
    /// profile and its credentials, and returns active registry grants plus
    /// withheld entries without decrypting any material.
    pub async fn evaluate_registry_grants(
        &self,
        context: &GrantContext,
        reserved: &ReservedHosts,
    ) -> Result<AvailableRegistryGrants, Error> {
        let mut tx = self.begin_transaction().await?;
        lock_runtime_environment(&mut tx, context, true).await?;
        let grants = match load_bound_profile(&mut tx, context, None).await? {
            Some(bound) => {
                validate_personal_confirmation(
                    context,
                    &bound.profile,
                    &bound.binding.personal_confirmation,
                )?;
                let credentials = lock_profile_credentials(&mut tx, &bound.profile).await?;
                derive_registry_grants(
                    context,
                    &bound.binding.binding,
                    &bound.profile,
                    &credentials,
                    &self.catalog,
                    reserved,
                    unix_now()?,
                )
                .map_err(access_error)?
            }
            None => AvailableRegistryGrants::default(),
        };
        tx.commit().await.map_err(database_error)?;
        Ok(grants)
    }

    /// Evaluate host-bound Docker/OCI registry credentials for an explicit
    /// owner-authenticated local selection in the caller's transaction (#5967).
    pub async fn evaluate_owner_registry_selection_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
        binding: &EnvironmentAccessBinding,
        personal_confirmation: &PersonalConfirmation,
        reserved: &ReservedHosts,
    ) -> Result<AvailableRegistryGrants, Error> {
        if context.placement != GrantPlacement::PlatformToLocal {
            return Err(Error::InvalidInput);
        }
        validate_binding(context, binding)?;
        let profile = profile_for_context(tx, context, binding).await?;
        validate_personal_confirmation(context, &profile, personal_confirmation)?;
        let credentials = load_credentials(tx, &profile).await?;
        derive_registry_grants(
            context,
            binding,
            &profile,
            &credentials,
            &self.catalog,
            reserved,
            unix_now()?,
        )
        .map_err(access_error)
    }

    /// Non-secret host-bound registry metadata for an environment's currently
    /// bound profile revision (#5967). Used by orchestration's first-bind and
    /// egress services (which hold no KEK access) to derive front-door
    /// interception hosts for bound registries.
    pub async fn bound_registry_bindings(
        &self,
        environment_id: &EnvironmentId,
    ) -> Result<Vec<(CredentialId, codewire_access::StoredRegistryBinding)>, Error> {
        let now = i64::try_from(unix_now()?).map_err(|_| Error::ClockUnavailable)?;
        let rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "SELECT c.id, c.registry_binding::text \
             FROM platform_environment_access_bindings b \
             JOIN platform_access_profile_entries e \
               ON e.profile_id = b.profile_id AND e.revision = b.profile_revision \
             JOIN platform_credentials c ON c.id = e.credential_id \
             WHERE b.environment_id = $1 \
               AND e.capability_slot LIKE 'bound/%' \
               AND c.provider = 'registry' \
               AND c.status = 'active' \
               AND (c.expires_at_unix IS NULL OR c.expires_at_unix > $2) \
             ORDER BY c.id",
        )
        .bind(environment_id.as_str())
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(database_error)?;
        let mut out = Vec::with_capacity(rows.len());
        for (id, raw) in rows {
            let credential_id = CredentialId::parse(id).map_err(|_| Error::CorruptRecord)?;
            let binding = parse_registry_binding(raw)
                .map_err(|_| Error::CorruptRecord)?
                .ok_or(Error::CorruptRecord)?;
            out.push((credential_id, binding));
        }
        Ok(out)
    }

    /// Evaluate the generic host-bound credentials (`header` and `basic`)
    /// selected by a hosted environment's bound profile revision (#5043).
    pub async fn evaluate_bound_credential_grants(
        &self,
        context: &GrantContext,
        reserved: &ReservedHosts,
    ) -> Result<AvailableBoundCredentialGrants, Error> {
        let mut tx = self.begin_transaction().await?;
        lock_runtime_environment(&mut tx, context, true).await?;
        let grants = match load_bound_profile(&mut tx, context, None).await? {
            Some(bound) => {
                validate_personal_confirmation(
                    context,
                    &bound.profile,
                    &bound.binding.personal_confirmation,
                )?;
                let credentials = lock_profile_credentials(&mut tx, &bound.profile).await?;
                derive_bound_credential_grants(
                    context,
                    &bound.binding.binding,
                    &bound.profile,
                    &credentials,
                    &self.catalog,
                    reserved,
                    unix_now()?,
                )
                .map_err(access_error)?
            }
            None => AvailableBoundCredentialGrants::default(),
        };
        tx.commit().await.map_err(database_error)?;
        Ok(grants)
    }

    /// Evaluate generic host-bound credentials for an explicit
    /// owner-authenticated local selection in the caller's transaction (#5043).
    pub async fn evaluate_owner_bound_selection_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
        binding: &EnvironmentAccessBinding,
        personal_confirmation: &PersonalConfirmation,
        reserved: &ReservedHosts,
    ) -> Result<AvailableBoundCredentialGrants, Error> {
        if context.placement != GrantPlacement::PlatformToLocal {
            return Err(Error::InvalidInput);
        }
        validate_binding(context, binding)?;
        let profile = profile_for_context(tx, context, binding).await?;
        validate_personal_confirmation(context, &profile, personal_confirmation)?;
        let credentials = load_credentials(tx, &profile).await?;
        derive_bound_credential_grants(
            context,
            binding,
            &profile,
            &credentials,
            &self.catalog,
            reserved,
            unix_now()?,
        )
        .map_err(access_error)
    }

    /// Non-secret host-bound generic credential metadata for an environment's
    /// currently bound profile revision (#5043). Used by orchestration's
    /// first-bind and egress services (which hold no KEK access) to derive
    /// front-door interception hosts.
    pub async fn bound_credential_bindings(
        &self,
        environment_id: &EnvironmentId,
    ) -> Result<Vec<(CredentialId, codewire_access::StoredBoundCredentialBinding)>, Error> {
        #[derive(sqlx::FromRow)]
        struct BoundBindingRow {
            id: String,
            bound_binding: Option<String>,
        }
        let now = i64::try_from(unix_now()?).map_err(|_| Error::ClockUnavailable)?;
        let rows: Vec<BoundBindingRow> = sqlx::query_as(
            "SELECT c.id, c.bound_binding::text AS bound_binding \
             FROM platform_environment_access_bindings b \
             JOIN platform_access_profile_entries e \
               ON e.profile_id = b.profile_id AND e.revision = b.profile_revision \
             JOIN platform_credentials c ON c.id = e.credential_id \
             WHERE b.environment_id = $1 \
               AND e.capability_slot LIKE 'bound/%' \
               AND c.provider = 'bound' \
               AND c.status = 'active' \
               AND (c.expires_at_unix IS NULL OR c.expires_at_unix > $2) \
             ORDER BY c.id",
        )
        .bind(environment_id.as_str())
        .bind(now)
        .fetch_all(&self.pool)
        .await
        .map_err(database_error)?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let credential_id = CredentialId::parse(row.id).map_err(|_| Error::CorruptRecord)?;
            let binding = parse_bound_binding(row.bound_binding)
                .map_err(|_| Error::CorruptRecord)?
                .ok_or(Error::CorruptRecord)?;
            out.push((credential_id, binding));
        }
        Ok(out)
    }

    async fn admit_account_github(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
    ) -> Result<AvailableGrants, Error> {
        let mut credentials = BTreeMap::new();
        if let Some((id, metadata)) = lock_github_connection(tx, &context.user_id).await? {
            credentials.insert(id, metadata);
        }
        let grants: Vec<DerivedGrant> =
            derive_account_github_grant(context, &credentials, &self.catalog, unix_now()?)
                .map_err(access_error)?
                .into_iter()
                .collect();
        // Decided from the locked row, as a bound profile's choice is.
        let ungranted_github = if grants.is_empty() {
            codewire_access::ungranted_github(
                &codewire_access::Owner::User(context.user_id.clone()),
                &credentials,
            )
        } else {
            codewire_access::UngrantedGitHub::None
        };
        Ok(AvailableGrants {
            grants,
            reconnect_required: BTreeMap::new(),
            ungranted_github,
        })
    }

    /// Admit an explicit platform credential selection for owner-authenticated
    /// local execution without reading or creating a platform environment row.
    /// This is material-free admission, not an irrevocable lease or VM proof.
    ///
    /// The caller MUST first retain the ORIGINAL `OAuthBearerAuthority` fence
    /// through `lock_for_publication` on this same transaction, and bind its
    /// authenticated user to `context.user_id`. This helper does not authenticate
    /// caller-supplied IDs. The caller separately owns the exact local environment
    /// operation, original cancellation/expiry deadline and authorized selection.
    /// Retain all fences through consumption/publication; recheck current profile,
    /// credential and runtime authority before releasing a result. Never obtain
    /// another pooled connection while this transaction is held, and roll back
    /// on every error. The caller owns commit/rollback and unknown-outcome handling.
    ///
    /// The supplied revision remains immutable even when a newer revision exists.
    /// Personal confirmation is explicit for this selection and must name the
    /// authenticated personal owner; organization selections require `None`.
    /// No environment, stored binding or durable delegation is inserted here.
    pub async fn evaluate_owner_selection_in(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
        binding: &EnvironmentAccessBinding,
        personal_owner_confirmation: Option<&OwnerId>,
    ) -> Result<AvailableGrants, Error> {
        if context.placement != GrantPlacement::PlatformToLocal {
            return Err(Error::InvalidInput);
        }
        generation(context.environment_generation)?;
        validate_binding(context, binding)?;
        let organization = context
            .organization_id
            .as_ref()
            .ok_or(Error::InvalidInput)?;
        let found: bool = sqlx::query_scalar(
            "SELECT public.codewire_platform_lock_owner_source_authority($1::text,$2::text,NULL::text)",
        )
        .bind(context.user_id.as_str())
        .bind(organization.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(database_error)?;
        if !found {
            return Err(Error::NotFound);
        }
        // The owner-OAuth delegation is a sign-in: a user token never reaches it.
        let confirmation = personal_owner_confirmation
            .map_or(PersonalConfirmation::None, |owner| {
                PersonalConfirmation::SignIn(owner.clone())
            });
        let (profile, credentials) = self
            .bound_profile(tx, context, binding, &confirmation)
            .await?;
        // A lifecycle-broken credential withholds only its own capability (#4909).
        derive_available_grants(
            context,
            binding,
            &profile,
            &credentials,
            &self.catalog,
            unix_now()?,
        )
        .map_err(access_error)
    }

    /// Hosted binding writes. A selected credential that needs Reconnect
    /// withholds only its own capability; every other fence still rejects the
    /// whole binding. Runtime admission composes the same checks in
    /// `evaluate_grants`.
    async fn admit_binding(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
        binding: &EnvironmentAccessBinding,
        personal_confirmation: &PersonalConfirmation,
    ) -> Result<AvailableGrants, Error> {
        let (profile, credentials) = self
            .bound_profile(tx, context, binding, personal_confirmation)
            .await?;
        derive_available_grants(
            context,
            binding,
            &profile,
            &credentials,
            &self.catalog,
            unix_now()?,
        )
        .map_err(access_error)
    }

    /// The bound revision and its SHARE-locked credential metadata, after the
    /// personal confirmation fence. Material-free; this grants nothing.
    async fn bound_profile(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        context: &GrantContext,
        binding: &EnvironmentAccessBinding,
        personal_confirmation: &PersonalConfirmation,
    ) -> Result<(AccessProfile, BTreeMap<CredentialId, CredentialMetadata>), Error> {
        let profile = profile_for_context(tx, context, binding).await?;
        validate_personal_confirmation(context, &profile, personal_confirmation)?;
        let credentials = load_credentials(tx, &profile).await?;
        Ok((profile, credentials))
    }
}

/// A personal profile is confirmed by its owner, the context's user, with
/// either credential; an organization profile is never confirmed.
fn validate_personal_confirmation(
    context: &GrantContext,
    profile: &AccessProfile,
    confirmation: &PersonalConfirmation,
) -> Result<(), Error> {
    match &profile.owner {
        Owner::User(owner)
            if context.allow_personal_credentials
                && owner == &context.user_id
                && confirmation.owner() == Some(owner) =>
        {
            Ok(())
        }
        Owner::Organization(owner)
            if context.organization_id.as_ref() == Some(owner)
                && *confirmation == PersonalConfirmation::None =>
        {
            Ok(())
        }
        _ => Err(Error::UnsupportedEntry),
    }
}

async fn load_profile(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
    id: &AccessProfileId,
    revision: Option<u64>,
    write: bool,
) -> Result<AccessProfile, Error> {
    let (user_id, organization_id) = owner_columns(owner);
    // Profile management retains its ordinary DML authority. Runtime exact
    // reads use only the fixed metadata-lock helper, not profile UPDATE rights.
    let sql = if write {
        "SELECT name,current_revision FROM platform_access_profiles \
         WHERE id=$1 AND (user_id=$2 OR organization_id=$3) FOR UPDATE"
    } else {
        "SELECT name,current_revision FROM \
         public.codewire_platform_lock_profile($1::text,$2::text,$3::text)"
    };
    let row = sqlx::query(sql)
        .bind(id.as_str())
        .bind(user_id)
        .bind(organization_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?
        .ok_or(Error::NotFound)?;
    let current: i64 = row.try_get("current_revision").map_err(database_error)?;
    let revision = revision.unwrap_or(positive(current)?);
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM platform_access_profile_revisions \
         WHERE profile_id=$1 AND revision=$2)",
    )
    .bind(id.as_str())
    .bind(generation(revision)?)
    .fetch_one(&mut **tx)
    .await
    .map_err(database_error)?;
    if !exists {
        return Err(Error::NotFound);
    }
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT capability_slot,credential_id FROM platform_access_profile_entries \
         WHERE profile_id=$1 AND revision=$2 ORDER BY capability_slot",
    )
    .bind(id.as_str())
    .bind(generation(revision)?)
    .fetch_all(&mut **tx)
    .await
    .map_err(database_error)?;
    let (entries, bound_entries) = parse_profile_entry_rows(rows)?;
    Ok(AccessProfile {
        id: id.clone(),
        placement: Placement::Platform,
        owner: owner.clone(),
        name: AccessProfileName::parse(row.try_get::<String, _>("name").map_err(database_error)?)
            .map_err(|_| Error::CorruptRecord)?,
        revision,
        entries,
        bound_entries,
    })
}

pub(super) type ParsedProfileEntries = (
    BTreeMap<CapabilitySlot, CredentialId>,
    BTreeMap<BoundCredentialSlot, CredentialId>,
);

pub(super) fn parse_profile_entry_rows(
    rows: Vec<(String, String)>,
) -> Result<ParsedProfileEntries, Error> {
    let mut entries = BTreeMap::new();
    let mut bound_entries = BTreeMap::new();
    for (slot, credential) in rows {
        let cred_id = CredentialId::parse(credential).map_err(|_| Error::CorruptRecord)?;
        if slot.starts_with("bound/") {
            let bound = BoundCredentialSlot::parse(&slot).map_err(|_| Error::CorruptRecord)?;
            bound_entries.insert(bound, cred_id);
        } else {
            let cap = CapabilitySlot::parse(slot).map_err(|_| Error::CorruptRecord)?;
            entries.insert(cap, cred_id);
        }
    }
    Ok((entries, bound_entries))
}

async fn insert_revision(
    tx: &mut Transaction<'_, Postgres>,
    profile: &AccessProfile,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO platform_access_profile_revisions(profile_id,revision) VALUES ($1,$2)",
    )
    .bind(profile.id.as_str())
    .bind(generation(profile.revision)?)
    .execute(&mut **tx)
    .await
    .map_err(database_error)?;
    for (slot, credential) in &profile.entries {
        sqlx::query(
            "INSERT INTO platform_access_profile_entries \
             (profile_id,revision,capability_slot,credential_id) VALUES ($1,$2,$3,$4)",
        )
        .bind(profile.id.as_str())
        .bind(generation(profile.revision)?)
        .bind(slot.as_str())
        .bind(credential.as_str())
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
    }
    for (slot, credential) in &profile.bound_entries {
        sqlx::query(
            "INSERT INTO platform_access_profile_entries \
             (profile_id,revision,capability_slot,credential_id) VALUES ($1,$2,$3,$4)",
        )
        .bind(profile.id.as_str())
        .bind(generation(profile.revision)?)
        .bind(slot.to_string())
        .bind(credential.as_str())
        .execute(&mut **tx)
        .await
        .map_err(database_error)?;
    }
    Ok(())
}

/// One statement per credential: each is locked and fully validated before
/// the next is locked, so the first missing or corrupt credential returns its
/// error with no later credential locked, and every lock wait has its own
/// statement timeout. Profile writes, binding writes and owner-local admission
/// use this. Runtime grant evaluation, which runs twice per proxied request,
/// uses `lock_profile_credentials` instead and accepts the residual
/// differences documented at `LOCK_CREDENTIALS_IN_ORDER`.
async fn load_credentials(
    tx: &mut Transaction<'_, Postgres>,
    profile: &AccessProfile,
) -> Result<BTreeMap<CredentialId, CredentialMetadata>, Error> {
    let mut credentials = BTreeMap::new();
    // A shared lock fences replacement/revocation/deletion through admission.
    // Deterministic order avoids opposite-order locks across multi-slot profiles.
    for id in profile
        .entries
        .values()
        .chain(profile.bound_entries.values())
        .collect::<BTreeSet<_>>()
    {
        let metadata = lock_credential(tx, &profile.owner, id).await?;
        credentials.insert(id.clone(), metadata);
    }
    // Every personal profile includes the owner's one GitHub connection when
    // it can be used now; a missing connection is omitted.
    if profile.includes_github()
        && let Some(id) = crate::store::active_github_connection(&mut **tx, &profile.owner)
            .await
            .map_err(credential_error)?
    {
        let metadata = lock_credential(tx, &profile.owner, &id).await?;
        credentials.insert(id, metadata);
    }
    Ok(credentials)
}

async fn lock_credential(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
    id: &CredentialId,
) -> Result<CredentialMetadata, Error> {
    let (user_id, organization_id) = owner_columns(owner);
    let row: CredentialMetadataRow = sqlx::query_as(
        "SELECT provider,authentication_kind,display_name,account_hint,status, \
             expires_at_unix,revocation_generation FROM \
             public.codewire_platform_lock_credential($1::text,$2::text,$3::text)",
    )
    .bind(id.as_str())
    .bind(user_id)
    .bind(organization_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?
    .ok_or(Error::NotFound)?;
    // Retain the applied helper's exact signature and SHARE fence. Only
    // after it has locked this owner-scoped identity may the existing
    // metadata SELECT authority read the additive public fields.
    #[derive(sqlx::FromRow)]
    struct CredentialPublicColumns {
        ssh_public_key: Option<String>,
        ssh_fingerprint: Option<String>,
        registry_binding: Option<String>,
        bound_binding: Option<String>,
    }
    let public_cols: CredentialPublicColumns = sqlx::query_as(
        "SELECT ssh_public_key, ssh_fingerprint, registry_binding::text AS registry_binding, \
                bound_binding::text AS bound_binding \
                 FROM public.platform_credentials \
                 WHERE id=$1 AND (user_id=$2 OR organization_id=$3)",
    )
    .bind(id.as_str())
    .bind(user_id)
    .bind(organization_id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?
    .ok_or(Error::NotFound)?;
    credential_metadata(
        owner,
        id,
        row,
        public_cols.ssh_public_key,
        public_cols.ssh_fingerprint,
        public_cols.registry_binding,
        public_cols.bound_binding,
    )
}

/// The columns `codewire_platform_lock_credential` returns for a locked row.
#[derive(sqlx::FromRow)]
struct CredentialMetadataRow {
    provider: String,
    authentication_kind: String,
    display_name: String,
    account_hint: Option<String>,
    status: String,
    expires_at_unix: Option<i64>,
    revocation_generation: i64,
}

/// Validated metadata of one locked credential row and its public SSH key or
/// registry binding.
fn credential_metadata(
    owner: &Owner,
    id: &CredentialId,
    row: CredentialMetadataRow,
    ssh_public_key: Option<String>,
    ssh_fingerprint: Option<String>,
    registry_binding: Option<String>,
    bound_binding: Option<String>,
) -> Result<CredentialMetadata, Error> {
    let metadata = CredentialMetadata {
        id: id.clone(),
        placement: Placement::Platform,
        owner: owner.clone(),
        provider: ProviderId::parse(row.provider).map_err(|_| Error::CorruptRecord)?,
        authentication_kind: parse_auth_kind(&row.authentication_kind)
            .map_err(|_| Error::CorruptRecord)?,
        display_name: row.display_name,
        account_hint: row.account_hint,
        ssh_public_key: parse_ssh_public_key(ssh_public_key, ssh_fingerprint)
            .map_err(|_| Error::CorruptRecord)?,
        registry_binding: parse_registry_binding(registry_binding)
            .map_err(|_| Error::CorruptRecord)?,
        bound_binding: parse_bound_binding(bound_binding).map_err(|_| Error::CorruptRecord)?,
        status: parse_status(&row.status).map_err(|_| Error::CorruptRecord)?,
        expires_at_unix: row
            .expires_at_unix
            .map(|value| u64::try_from(value).map_err(|_| Error::CorruptRecord))
            .transpose()?,
        revocation_generation: positive(row.revocation_generation)?,
    };
    metadata.validate().map_err(|_| Error::CorruptRecord)?;
    Ok(metadata)
}

async fn load_default(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
    for_update: bool,
) -> Result<Option<AccessProfileId>, Error> {
    let Owner::User(user) = owner else {
        return Ok(None);
    };
    let sql = if for_update {
        "SELECT profile_id FROM platform_access_profile_defaults WHERE user_id=$1 FOR UPDATE"
    } else {
        "SELECT profile_id FROM platform_access_profile_defaults WHERE user_id=$1"
    };
    sqlx::query_scalar::<_, String>(sql)
        .bind(user.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?
        .map(|id| AccessProfileId::parse(id).map_err(|_| Error::CorruptRecord))
        .transpose()
}

async fn lock_owner(tx: &mut Transaction<'_, Postgres>, owner: &Owner) -> Result<(), Error> {
    let kind = match owner {
        Owner::User(_) => "user",
        Owner::Organization(_) => "organization",
    };
    let found: bool =
        sqlx::query_scalar("SELECT public.codewire_platform_lock_owner($1::text,$2::text)")
            .bind(kind)
            .bind(owner.id().as_str())
            .fetch_one(&mut **tx)
            .await
            .map_err(database_error)?;
    if found { Ok(()) } else { Err(Error::NotFound) }
}

async fn lock_environment(
    tx: &mut Transaction<'_, Postgres>,
    context: &GrantContext,
    runtime: bool,
    write: bool,
) -> Result<(), Error> {
    let org = environment_organization(context)?;
    lock_owner(tx, &Owner::User(context.user_id.clone())).await?;
    lock_owner(tx, &Owner::Organization(org.clone())).await?;
    // Only orchestration's binding writers need the UPDATE branch. The broker
    // cannot mutate an environment and needs only the SHARE helper.
    let sql = if write {
        "SELECT environment_operation_generation,desired_state,state FROM environments \
         WHERE id=$1 AND created_by=$2 AND org_id=$3 FOR UPDATE"
    } else {
        "SELECT environment_operation_generation,desired_state,state FROM \
         public.codewire_platform_lock_environment($1::text,$2::text,$3::text)"
    };
    let row: Option<(i64, String, String)> = sqlx::query_as(sql)
        .bind(context.environment_id.as_str())
        .bind(context.user_id.as_str())
        .bind(org.as_str())
        .fetch_optional(&mut **tx)
        .await
        .map_err(database_error)?;
    current_environment(context, row, runtime)
}

/// `lock_environment(tx, context, runtime, false)` for the two runtime
/// authority paths, with its three locks in the one statement
/// `ENVIRONMENT_FENCE`.
async fn lock_runtime_environment(
    tx: &mut Transaction<'_, Postgres>,
    context: &GrantContext,
    runtime: bool,
) -> Result<(), Error> {
    let org = environment_organization(context)?;
    let fence: EnvironmentFenceRow = sqlx::query_as(ENVIRONMENT_FENCE)
        .bind(context.environment_id.as_str())
        .bind(context.user_id.as_str())
        .bind(org.as_str())
        .fetch_one(&mut **tx)
        .await
        .map_err(database_error)?;
    if !fence.user_found || !fence.organization_found {
        return Err(Error::NotFound);
    }
    let row = if fence.environment_found == Some(true) {
        Some((
            fence
                .environment_operation_generation
                .ok_or(Error::DatabaseUnavailable)?,
            fence.desired_state.ok_or(Error::DatabaseUnavailable)?,
            fence.state.ok_or(Error::DatabaseUnavailable)?,
        ))
    } else {
        None
    };
    current_environment(context, row, runtime)
}

/// The checks `lock_environment` makes before it locks anything.
fn environment_organization(context: &GrantContext) -> Result<&OwnerId, Error> {
    generation(context.environment_generation)?;
    let org = context
        .organization_id
        .as_ref()
        .ok_or(Error::InvalidInput)?;
    if context.placement != GrantPlacement::Platform {
        return Err(Error::InvalidInput);
    }
    Ok(org)
}

/// The checks `lock_environment` makes on the locked environment row.
fn current_environment(
    context: &GrantContext,
    row: Option<(i64, String, String)>,
    runtime: bool,
) -> Result<(), Error> {
    let (current, desired, state) = row.ok_or(Error::NotFound)?;
    if current != generation(context.environment_generation)?
        || desired == "destroyed"
        || state == "destroyed"
        || (runtime && (desired != "started" || state != "running"))
    {
        return Err(Error::StaleEnvironment);
    }
    Ok(())
}

async fn load_binding(
    tx: &mut Transaction<'_, Postgres>,
    context: &GrantContext,
) -> Result<PlatformBindingMetadata, Error> {
    let row: Option<(String, i64, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT profile_id,profile_revision,personal_owner_confirmed_by, \
         personal_owner_confirmed_by_user_token FROM platform_environment_access_bindings \
         WHERE environment_id=$1",
    )
    .bind(context.environment_id.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?;
    let (id, revision, confirmed_by, confirmed_by_user_token) = row.ok_or(Error::NotFound)?;
    binding_metadata(context, id, revision, confirmed_by, confirmed_by_user_token)
}

fn binding_metadata(
    context: &GrantContext,
    id: String,
    revision: i64,
    confirmed_by: Option<String>,
    confirmed_by_user_token: Option<String>,
) -> Result<PlatformBindingMetadata, Error> {
    Ok(PlatformBindingMetadata {
        binding: EnvironmentAccessBinding {
            environment_id: context.environment_id.clone(),
            profile_id: AccessProfileId::parse(id).map_err(|_| Error::CorruptRecord)?,
            profile_revision: positive(revision)?,
        },
        personal_confirmation: PersonalConfirmation::from_columns(
            confirmed_by,
            confirmed_by_user_token,
        )?,
    })
}

async fn profile_for_context(
    tx: &mut Transaction<'_, Postgres>,
    context: &GrantContext,
    binding: &EnvironmentAccessBinding,
) -> Result<AccessProfile, Error> {
    let row: Option<(Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT user_id,organization_id FROM \
         public.codewire_platform_lock_profile($1::text,$2::text,$3::text)",
    )
    .bind(binding.profile_id.as_str())
    .bind(context.user_id.as_str())
    .bind(context.organization_id.as_ref().map(OwnerId::as_str))
    .fetch_optional(&mut **tx)
    .await
    .map_err(database_error)?;
    let owner = match row.ok_or(Error::NotFound)? {
        (Some(user), None) => Owner::User(OwnerId::parse(user).map_err(|_| Error::CorruptRecord)?),
        (None, Some(org)) => {
            Owner::Organization(OwnerId::parse(org).map_err(|_| Error::CorruptRecord)?)
        }
        _ => return Err(Error::CorruptRecord),
    };
    load_profile(
        tx,
        &owner,
        &binding.profile_id,
        Some(binding.profile_revision),
        false,
    )
    .await
}

/// The broker's environment fence in one statement: `lock_owner` for the
/// user, then for the organization, then `codewire_platform_lock_environment`,
/// in the order three statements took them. Each helper is VOLATILE, so each
/// of its queries reads a fresh snapshot, as a separate statement did. A
/// LATERAL argument orders every call after the one before it, and a failed
/// owner lock passes NULL to the next call, which then matches and locks no
/// row. Both owner results are booleans that SQL decides, so no lock here is
/// taken after the point where the separate statements stopped.
///
/// Residual difference, which fails closed: `statement_timeout` (at most 5 s,
/// set by `begin_transaction`) now bounds all three lock waits together, where
/// each statement had its own. Under lock contention this returns
/// DatabaseUnavailable (Unavailable) sooner than before; it never admits more.
///
/// Each table-returning helper is read through `LIMIT 1`, as here and in the
/// statements below. That changes nothing that runs: a function in FROM runs
/// to completion before its first row is returned, and every helper matches
/// at most one row by primary key, which `fetch_optional` read before. It only
/// keeps the planner's estimate at one row instead of the default 1000 per
/// function, so nested calls are not planned as billions of rows, which made
/// PostgreSQL JIT-compile every execution.
const ENVIRONMENT_FENCE: &str = "SELECT u.found AS user_found, o.found AS organization_found, \
    e.found AS environment_found, e.environment_operation_generation, e.desired_state, e.state \
    FROM public.codewire_platform_lock_owner('user', $2::text) AS u(found) \
    CROSS JOIN LATERAL public.codewire_platform_lock_owner( \
        'organization', CASE WHEN u.found THEN $3::text END) AS o(found) \
    LEFT JOIN LATERAL (SELECT true AS found, f.* FROM public.codewire_platform_lock_environment( \
        CASE WHEN o.found THEN $1::text END, $2::text, $3::text) AS f LIMIT 1) AS e ON true";

#[derive(sqlx::FromRow)]
struct EnvironmentFenceRow {
    user_found: bool,
    organization_found: bool,
    environment_found: Option<bool>,
    environment_operation_generation: Option<i64>,
    desired_state: Option<String>,
    state: Option<String>,
}

/// `lock_credential` for each ID of `$1` in array order: each recursion step
/// makes the next call, strictly in sequence, and the recursion stops at the
/// first ID the helper does not find, so no later credential is locked after
/// a missing one, as in `load_credentials`. Each call reads a fresh snapshot
/// and takes the same SHARE lock. The public SSH key of each row is read in the
/// statement's snapshot. That is the same data: the key is written only when a
/// credential is inserted, and every ID here was read by an earlier statement
/// (a profile entry or the GitHub connection), so its row was already
/// committed when this statement began.
///
/// Residual differences from `load_credentials`, which all fail closed:
/// - Each row is validated in Rust (`credential_metadata`: provider,
///   authentication kind, status, expiry, revocation generation, SSH key)
///   after the statement returns. `load_credentials` stopped at the first
///   corrupt credential before locking the next; here the later credentials
///   are already SHARE-locked, and the statement may have waited for a writer
///   holding one, turning that CorruptRecord (Denied) into DatabaseUnavailable
///   (Unavailable). The checked values are constrained by the schema or
///   written only by validated code.
/// - `statement_timeout` (at most 5 s) bounds all the lock waits together (one
///   per entry; a profile has one entry per catalog slot, four today), where
///   each credential's statement had its own. Under contention this returns
///   Unavailable sooner.
///
/// Exact parity is cheap to restore if it is wanted: one statement per
/// credential, each this lock and SSH key read for one ID, validated in Rust
/// before the next. That is one round trip per entry (most profiles have one),
/// where `load_credentials` takes two and this statement takes one in all.
const LOCK_CREDENTIALS_IN_ORDER: &str = "WITH RECURSIVE locked AS ( \
    SELECT 1 AS ordinal, l.provider, l.authentication_kind, l.display_name, l.account_hint, \
        l.status, l.expires_at_unix, l.revocation_generation \
    FROM (SELECT f.* FROM public.codewire_platform_lock_credential( \
        ($1::text[])[1], $2::text, $3::text) AS f LIMIT 1) AS l \
    UNION ALL \
    SELECT previous.ordinal + 1, l.provider, l.authentication_kind, l.display_name, \
        l.account_hint, l.status, l.expires_at_unix, l.revocation_generation \
    FROM locked AS previous \
    CROSS JOIN LATERAL (SELECT f.* FROM public.codewire_platform_lock_credential( \
        ($1::text[])[previous.ordinal + 1], $2::text, $3::text) AS f LIMIT 1) AS l \
    WHERE previous.ordinal < cardinality($1::text[])) \
    SELECT locked.*, k.found AS public_key_found, k.ssh_public_key, k.ssh_fingerprint, \
        k.registry_binding, k.bound_binding \
    FROM locked \
    LEFT JOIN LATERAL (SELECT true AS found, c.ssh_public_key, c.ssh_fingerprint, \
        c.registry_binding::text AS registry_binding, \
        c.bound_binding::text AS bound_binding \
        FROM public.platform_credentials AS c \
        WHERE c.id=($1::text[])[locked.ordinal] \
        AND (c.user_id=$2::text OR c.organization_id=$3::text)) AS k ON true \
    ORDER BY locked.ordinal";

/// One `lock_credential` outcome: no locked row, no public key row, or both.
#[derive(sqlx::FromRow)]
struct LockedCredentialRow {
    provider: Option<String>,
    authentication_kind: Option<String>,
    display_name: Option<String>,
    account_hint: Option<String>,
    status: Option<String>,
    expires_at_unix: Option<i64>,
    revocation_generation: Option<i64>,
    public_key_found: Option<bool>,
    ssh_public_key: Option<String>,
    ssh_fingerprint: Option<String>,
    registry_binding: Option<String>,
    bound_binding: Option<String>,
}

impl LockedCredentialRow {
    /// `lock_credential`'s result for `id`, with its checks in its order.
    fn metadata(self, owner: &Owner, id: &CredentialId) -> Result<CredentialMetadata, Error> {
        let Some(provider) = self.provider else {
            return Err(Error::NotFound);
        };
        if self.public_key_found != Some(true) {
            return Err(Error::NotFound);
        }
        let row = CredentialMetadataRow {
            provider,
            authentication_kind: self.authentication_kind.ok_or(Error::DatabaseUnavailable)?,
            display_name: self.display_name.ok_or(Error::DatabaseUnavailable)?,
            account_hint: self.account_hint,
            status: self.status.ok_or(Error::DatabaseUnavailable)?,
            expires_at_unix: self.expires_at_unix,
            revocation_generation: self
                .revocation_generation
                .ok_or(Error::DatabaseUnavailable)?,
        };
        credential_metadata(
            owner,
            id,
            row,
            self.ssh_public_key,
            self.ssh_fingerprint,
            self.registry_binding,
            self.bound_binding,
        )
    }
}

#[derive(sqlx::FromRow)]
struct OrderedCredentialRow {
    ordinal: i32,
    #[sqlx(flatten)]
    credential: LockedCredentialRow,
}

/// `load_credentials` for an admitted profile: its credentials locked in one
/// statement, then its owner's GitHub connection read and, when there is one,
/// locked in another.
async fn lock_profile_credentials(
    tx: &mut Transaction<'_, Postgres>,
    profile: &AccessProfile,
) -> Result<BTreeMap<CredentialId, CredentialMetadata>, Error> {
    // A shared lock fences replacement/revocation/deletion through admission.
    // Deterministic order avoids opposite-order locks across multi-slot profiles.
    let ids: Vec<&CredentialId> = profile
        .entries
        .values()
        .chain(profile.bound_entries.values())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut credentials: BTreeMap<_, _> = lock_credentials_in_order(tx, &profile.owner, &ids)
        .await?
        .into_iter()
        .collect();
    // Every personal profile includes the owner's one GitHub connection when
    // it can be used now; a missing connection is omitted.
    if profile.includes_github()
        && let Owner::User(user) = &profile.owner
        && let Some((id, metadata)) = lock_github_connection(tx, user).await?
    {
        credentials.insert(id, metadata);
    }
    Ok(credentials)
}

/// `active_github_connection` for `user`, then, when there is a connection,
/// `lock_credential` of it. Two statements, as before, so a role reads only
/// what it read before when the account has no connection.
async fn lock_github_connection(
    tx: &mut Transaction<'_, Postgres>,
    user: &OwnerId,
) -> Result<Option<(CredentialId, CredentialMetadata)>, Error> {
    let owner = Owner::User(user.clone());
    let Some(id) = crate::store::active_github_connection(&mut **tx, &owner)
        .await
        .map_err(credential_error)?
    else {
        return Ok(None);
    };
    Ok(lock_credentials_in_order(tx, &owner, &[&id]).await?.pop())
}

/// `lock_credential` of each of `ids` in order, in one statement. An empty
/// list runs no statement.
async fn lock_credentials_in_order(
    tx: &mut Transaction<'_, Postgres>,
    owner: &Owner,
    ids: &[&CredentialId],
) -> Result<Vec<(CredentialId, CredentialMetadata)>, Error> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let (user_id, organization_id) = owner_columns(owner);
    let rows: Vec<OrderedCredentialRow> = sqlx::query_as(LOCK_CREDENTIALS_IN_ORDER)
        .bind(ids.iter().map(|id| id.as_str()).collect::<Vec<_>>())
        .bind(user_id)
        .bind(organization_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(database_error)?;
    let mut rows = rows.into_iter();
    let mut locked = Vec::with_capacity(ids.len());
    for (index, id) in ids.iter().enumerate() {
        // The recursion stops at the first ID it does not find.
        let Some(row) = rows.next() else {
            return Err(Error::NotFound);
        };
        if usize::try_from(row.ordinal).ok() != Some(index + 1) {
            return Err(Error::DatabaseUnavailable);
        }
        locked.push(((*id).clone(), row.credential.metadata(owner, id)?));
    }
    Ok(locked)
}

fn validate_binding(
    context: &GrantContext,
    binding: &EnvironmentAccessBinding,
) -> Result<(), Error> {
    generation(binding.profile_revision)?;
    if binding.environment_id != context.environment_id {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn owner_columns(owner: &Owner) -> (Option<&str>, Option<&str>) {
    match owner {
        Owner::User(id) => (Some(id.as_str()), None),
        Owner::Organization(id) => (None, Some(id.as_str())),
    }
}

fn generation(value: u64) -> Result<i64, Error> {
    if value == 0 {
        return Err(Error::InvalidInput);
    }
    i64::try_from(value).map_err(|_| Error::InvalidInput)
}

fn positive(value: i64) -> Result<u64, Error> {
    if value <= 0 {
        return Err(Error::CorruptRecord);
    }
    Ok(value as u64)
}

fn unix_now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| Error::ClockUnavailable)
}

fn database_error(error: sqlx::Error) -> Error {
    if error
        .as_database_error()
        .and_then(|error| error.code())
        .as_deref()
        == Some("23505")
    {
        Error::AlreadyExists
    } else {
        Error::DatabaseUnavailable
    }
}

fn credential_error(error: crate::PlatformCredentialError) -> Error {
    match error {
        crate::PlatformCredentialError::CorruptRecord => Error::CorruptRecord,
        _ => Error::DatabaseUnavailable,
    }
}

fn access_error(error: AccessError) -> Error {
    match error {
        AccessError::CredentialInactive { .. } => Error::InactiveCredential,
        AccessError::CredentialExpired { .. } => Error::ExpiredCredential,
        AccessError::CredentialMissing { .. } => Error::NotFound,
        AccessError::BindingMismatch => Error::StaleBinding,
        _ => Error::UnsupportedEntry,
    }
}

#[cfg(test)]
mod bound_tests {
    use super::*;

    #[tokio::test]
    async fn production_statement_ceiling_is_five_seconds_unless_replaced() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://synthetic@localhost/synthetic")
            .unwrap();
        let store =
            PlatformAccessProfileStore::new(pool, codewire_access::builtin_provider_catalog());
        assert_eq!(PROFILE_STATEMENT_TIMEOUT, Duration::from_secs(5));
        assert_eq!(store.statement_timeout, PROFILE_STATEMENT_TIMEOUT);
        let replaced = store.with_statement_timeout(Duration::from_secs(60));
        assert_eq!(replaced.statement_timeout, Duration::from_secs(60));
    }
}
