//! Host-placed environment admission for `KubernetesPlatformBridgeAuthenticator`
//! (#3609, slice 3b).
//!
//! A host-placed environment (`environments.runtime_backend = 'host'`) has no
//! Kubernetes workspace Pod or `CredentialWorkspace` projected token. Instead,
//! orchestration's credential relay presents its own `CredentialRelay`
//! projected token alongside the host-placed environment's coordinates
//! (`x-codewire-host-environment-id`, `x-codewire-host-id`,
//! `x-codewire-host-generation`).
//!
//! This module verifies the relay identity identically to hosted Sandboxes,
//! validates the host-placed environment and its enrolled host through
//! `public.codewire_platform_lock_owner('host_environment:admit', ...)`, and
//! resolves the creator, organization, profile, credentials and projection
//! metadata using only the columns already granted to the restricted
//! `codewire_credential_broker` role.

use std::collections::BTreeSet;
use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_access::{
    AccessProfile, EnvironmentId, GrantContext, GrantPlacement, Owner, OwnerId, Placement,
};
use codewire_credential_broker::platform::bridge::PlatformBridgeAuthenticationError;
use codewire_credential_broker::platform::{
    PlatformHostIdentity, PlatformRuntimeError as Error, PlatformRuntimeSession,
};
use codewire_daemon_proto::{
    CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER, CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER,
    CREDENTIAL_BRIDGE_HOST_ID_HEADER, CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER,
    CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER,
};
use codewire_platform_credentials::{PersonalConfirmation, PlatformBindingMetadata};
use codewire_project::PlatformProjectionSelection;
use codewire_server_core::pod_identity::{PodIdentityPurpose, VerifiedPodIdentity};
use http::HeaderMap;
use tokio::time::Instant;
use tonic::metadata::MetadataMap;
use uuid::Uuid;

use super::{
    AUTHORITY_TIMEOUT, AuthoritySource, canonical_headers, platform_pod, profile_error, unix_now,
};
use crate::objects::{valid_name, verified_shape};
use crate::projection::ProjectionMetadata;

/// Parsed host-placed environment coordinates from relay metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HostTarget {
    pub(crate) environment_id: Uuid,
    pub(crate) host_id: Uuid,
    pub(crate) generation: u64,
    pub(crate) vm_environment_id: Uuid,
    pub(crate) vm_generation: u64,
}

impl HostTarget {
    /// Pipe-delimited argument for
    /// `public.codewire_platform_lock_owner('host_environment:admit', ...)`.
    pub(crate) fn admit_arg(&self) -> String {
        format!(
            "{}|{}|{}",
            self.environment_id, self.host_id, self.generation
        )
    }
}

/// Verified relay identity bound to one host-placed environment target and the
/// relay token's exact finite deadline.
pub(crate) struct HostIdentity {
    relay: VerifiedPodIdentity,
    pub(crate) target: HostTarget,
    expires_at_unix: u64,
    deadline: Instant,
}

impl crate::bound_lease::LeaseBounds for HostIdentity {
    fn ensure_live(&self) -> Result<(), Error> {
        HostIdentity::ensure_live(self)
    }

    fn read_deadline(&self) -> Result<Instant, Error> {
        Ok(self.deadline.min(Instant::now() + AUTHORITY_TIMEOUT))
    }
}

impl HostIdentity {
    pub(crate) fn new(
        relay: VerifiedPodIdentity,
        target: HostTarget,
        relay_namespace: &str,
    ) -> Result<Self, Error> {
        verified_shape(&relay)?;
        if relay.purpose() != PodIdentityPurpose::CredentialRelay
            || !valid_name(relay_namespace, true)
            || relay.namespace() != relay_namespace
        {
            return Err(Error::Denied);
        }
        let expires_at_unix = relay.expires_at_unix();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Unavailable)?;
        let remaining = Duration::from_secs(expires_at_unix)
            .checked_sub(now)
            .filter(|remaining| !remaining.is_zero())
            .ok_or(Error::Denied)?;
        let deadline = Instant::now().checked_add(remaining).ok_or(Error::Denied)?;
        Ok(Self {
            relay,
            target,
            expires_at_unix,
            deadline,
        })
    }

    pub(crate) fn ensure_live(&self) -> Result<(), Error> {
        if Instant::now() >= self.deadline || unix_now()? >= self.expires_at_unix {
            return Err(Error::Denied);
        }
        Ok(())
    }

    pub(crate) async fn bounded<T>(
        &self,
        work: impl Future<Output = Result<T, Error>>,
    ) -> Result<T, Error> {
        self.ensure_live()?;
        let deadline = self.deadline.min(Instant::now() + AUTHORITY_TIMEOUT);
        let result = tokio::time::timeout_at(deadline, work).await;
        self.ensure_live()?;
        result.map_err(|_| Error::Unavailable)?
    }
}

/// Whether `metadata` carries any of the host-target headers.
pub(crate) fn has_any_host_header(metadata: &MetadataMap) -> bool {
    metadata.contains_key(CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER)
        || metadata.contains_key(CREDENTIAL_BRIDGE_HOST_ID_HEADER)
        || metadata.contains_key(CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER)
        || metadata.contains_key(CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER)
        || metadata.contains_key(CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER)
}

/// Extract and strictly validate the relay bearer and the five host-target
/// headers. Callers must already have refused workspace authorization headers.
pub(crate) fn host_authentication_headers(
    metadata: &MetadataMap,
) -> Result<(HeaderMap, HostTarget), PlatformBridgeAuthenticationError> {
    let denied = PlatformBridgeAuthenticationError::Unauthenticated;
    let mut relay = metadata.get_all("authorization").iter();
    let relay = match (relay.next(), relay.next()) {
        (Some(value), None) => canonical_headers(value.as_encoded_bytes())?,
        _ => return Err(denied),
    };
    let environment_id = parse_canonical_uuid(single_ascii(
        metadata,
        CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER,
    )?)?;
    let host_id = parse_canonical_uuid(single_ascii(metadata, CREDENTIAL_BRIDGE_HOST_ID_HEADER)?)?;
    let generation = parse_positive_generation(single_ascii(
        metadata,
        CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER,
    )?)?;
    let vm_environment_id = parse_canonical_uuid(single_ascii(
        metadata,
        CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER,
    )?)?;
    let vm_generation = parse_positive_generation(single_ascii(
        metadata,
        CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER,
    )?)?;
    Ok((
        relay,
        HostTarget {
            environment_id,
            host_id,
            generation,
            vm_environment_id,
            vm_generation,
        },
    ))
}

fn single_ascii<'a>(
    metadata: &'a MetadataMap,
    name: &'static str,
) -> Result<&'a str, PlatformBridgeAuthenticationError> {
    let denied = PlatformBridgeAuthenticationError::Unauthenticated;
    let mut values = metadata.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().map_err(|_| denied),
        _ => Err(denied),
    }
}

fn parse_canonical_uuid(raw: &str) -> Result<Uuid, PlatformBridgeAuthenticationError> {
    let denied = PlatformBridgeAuthenticationError::Unauthenticated;
    let id = Uuid::parse_str(raw).map_err(|_| denied)?;
    if id.is_nil() || id.to_string() != raw {
        return Err(denied);
    }
    Ok(id)
}

fn parse_positive_generation(raw: &str) -> Result<u64, PlatformBridgeAuthenticationError> {
    let denied = PlatformBridgeAuthenticationError::Unauthenticated;
    if raw.is_empty()
        || raw.len() > 18
        || raw.starts_with('0')
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(denied);
    }
    let generation: u64 = raw.parse().map_err(|_| denied)?;
    if generation == 0 || generation > i64::MAX as u64 {
        return Err(denied);
    }
    Ok(generation)
}

#[derive(Clone, PartialEq, Eq, sqlx::FromRow)]
pub(crate) struct HostScope {
    pub(crate) environment_id: String,
    pub(crate) creator: String,
    pub(crate) organization: String,
    pub(crate) generation: i64,
    pub(crate) member_id: String,
    pub(crate) member_role: String,
    pub(crate) creator_enabled: bool,
    pub(crate) profile_id: Option<String>,
    pub(crate) profile_revision: Option<i64>,
    pub(crate) confirmed_by: Option<String>,
    pub(crate) confirmed_by_user_token: Option<String>,
    pub(crate) profile_user: Option<String>,
    pub(crate) profile_organization: Option<String>,
}

impl HostScope {
    fn context(&self) -> Result<GrantContext, Error> {
        if !self.creator_enabled {
            return Err(Error::CreatorDisabled);
        }
        if self.member_id.is_empty() || self.member_role.is_empty() {
            return Err(Error::CreatorDeparted);
        }
        let generation = u64::try_from(self.generation)
            .ok()
            .filter(|generation| *generation > 0)
            .ok_or(Error::Denied)?;
        Ok(GrantContext {
            environment_id: EnvironmentId::parse(&self.environment_id)
                .map_err(|_| Error::Denied)?,
            environment_generation: generation,
            placement: GrantPlacement::Platform,
            user_id: OwnerId::parse(&self.creator).map_err(|_| Error::Denied)?,
            organization_id: Some(OwnerId::parse(&self.organization).map_err(|_| Error::Denied)?),
            allow_personal_credentials: self.creator_confirmed(),
            authorized_credentials: BTreeSet::new(),
        })
    }

    fn confirmation(&self) -> Result<PersonalConfirmation, Error> {
        let owner = |id: &str| OwnerId::parse(id).map_err(|_| Error::Denied);
        match (&self.confirmed_by, &self.confirmed_by_user_token) {
            (None, None) => Ok(PersonalConfirmation::None),
            (Some(id), None) => Ok(PersonalConfirmation::SignIn(owner(id)?)),
            (None, Some(id)) => Ok(PersonalConfirmation::UserToken(owner(id)?)),
            (Some(_), Some(_)) => Err(Error::Denied),
        }
    }

    fn creator_confirmed(&self) -> bool {
        self.profile_user.as_deref() == Some(&self.creator)
            && self.confirmation().is_ok_and(|confirmation| {
                confirmation.owner().map(OwnerId::as_str) == Some(self.creator.as_str())
            })
    }

    fn direct_delivery(&self) -> bool {
        self.profile_user.as_deref() == Some(&self.creator)
            && self.confirmed_by.as_deref() == Some(&self.creator)
            && self.confirmed_by_user_token.is_none()
    }

    fn owner(&self) -> Result<Owner, Error> {
        let unconfirmed = self.confirmed_by.is_none() && self.confirmed_by_user_token.is_none();
        match (
            &self.profile_id,
            self.profile_revision,
            &self.profile_user,
            &self.profile_organization,
        ) {
            (None, None, None, None) if unconfirmed => Ok(Owner::User(
                OwnerId::parse(&self.creator).map_err(|_| Error::Denied)?,
            )),
            (Some(_), Some(revision), Some(user), None)
                if revision > 0 && user == &self.creator && self.creator_confirmed() =>
            {
                Ok(Owner::User(
                    OwnerId::parse(user).map_err(|_| Error::Denied)?,
                ))
            }
            (Some(_), Some(revision), None, Some(org))
                if revision > 0 && org == &self.organization && unconfirmed =>
            {
                Ok(Owner::Organization(
                    OwnerId::parse(org).map_err(|_| Error::Denied)?,
                ))
            }
            _ => Err(Error::Denied),
        }
    }
}

#[derive(PartialEq, Eq)]
pub(crate) struct HostResolved {
    pub(crate) session: PlatformRuntimeSession,
    pub(crate) scope: HostScope,
    pub(crate) metadata: ProjectionMetadata,
    pub(crate) selection: PlatformProjectionSelection,
    pub(crate) binding: Option<PlatformBindingMetadata>,
    pub(crate) profile: Option<AccessProfile>,
}

impl HostResolved {
    pub(crate) fn same_authority(&self, current: &Self) -> bool {
        self.session.same_authority(&current.session)
            && self.scope == current.scope
            && self.metadata == current.metadata
            && self.selection == current.selection
            && self.binding == current.binding
            && self.profile == current.profile
    }
}

macro_rules! host_scope_query {
    () => {
        "SELECT e.id AS environment_id, e.created_by AS creator, e.org_id AS organization, \
         e.environment_operation_generation AS generation, \
         COALESCE(m.id, '') AS member_id, COALESCE(m.role, '') AS member_role, \
         u.enabled AS creator_enabled, \
         b.profile_id, b.profile_revision, b.personal_owner_confirmed_by AS confirmed_by, \
         b.personal_owner_confirmed_by_user_token AS confirmed_by_user_token, \
         p.user_id AS profile_user, p.organization_id AS profile_organization \
         FROM public.environments e \
         JOIN public.users u ON u.id = e.created_by \
         JOIN public.organizations o ON o.id = e.org_id AND o.deletion_state = 'active' \
         LEFT JOIN public.org_members m ON m.org_id = e.org_id AND m.user_id = e.created_by \
         LEFT JOIN public.platform_environment_access_bindings b ON b.environment_id = e.id \
         LEFT JOIN public.platform_access_profiles p ON p.id = b.profile_id \
         WHERE e.id = $1 AND e.type = 'sandbox' \
         AND e.state IN ('creating', 'starting', 'running') \
         AND e.desired_state = 'started' AND e.deletion_requested_at IS NULL \
         AND e.environment_operation_generation = $2"
    };
}

pub(crate) const HOST_SCOPE_QUERY: &str = host_scope_query!();

const HOST_SCOPE_AND_METADATA_QUERY: &str = concat!(
    "SELECT scope.environment_id, scope.creator, scope.organization, scope.generation, \
     scope.member_id, scope.member_role, scope.creator_enabled, scope.profile_id, \
     scope.profile_revision, scope.confirmed_by, scope.confirmed_by_user_token, \
     scope.profile_user, scope.profile_organization, \
     metadata.organization_selected, metadata.user_placement, metadata.project_reference, \
     metadata.credential_reference, metadata.ordinary_keys, metadata.selection_valid \
     FROM (",
    host_scope_query!(),
    " OFFSET 0) AS scope CROSS JOIN LATERAL \
     public.codewire_platform_projection_metadata(scope.environment_id) AS metadata"
);

#[derive(sqlx::FromRow)]
struct HostScopeAndMetadata {
    #[sqlx(flatten)]
    scope: HostScope,
    #[sqlx(flatten)]
    metadata: ProjectionMetadata,
}

pub(crate) async fn check_host_admit(
    pool: &sqlx::PgPool,
    target: &HostTarget,
) -> Result<(), Error> {
    let admitted: bool = sqlx::query_scalar(
        "SELECT public.codewire_platform_lock_owner('host_environment:admit', $1)",
    )
    .bind(target.admit_arg())
    .fetch_one(pool)
    .await
    .map_err(|_| Error::Unavailable)?;
    if admitted { Ok(()) } else { Err(Error::Denied) }
}

async fn host_managed_github(pool: &sqlx::PgPool, environment_id: &str) -> Result<bool, Error> {
    sqlx::query_scalar(
        "SELECT public.codewire_platform_lock_owner('host_environment:managed_github', $1)",
    )
    .bind(environment_id)
    .fetch_one(pool)
    .await
    .map_err(|_| Error::Unavailable)
}

async fn scope_and_metadata(
    pool: &sqlx::PgPool,
    target: &HostTarget,
) -> Result<HostScopeAndMetadata, Error> {
    let generation = i64::try_from(target.generation).map_err(|_| Error::Denied)?;
    sqlx::query_as(HOST_SCOPE_AND_METADATA_QUERY)
        .bind(target.environment_id.to_string())
        .bind(generation)
        .fetch_optional(pool)
        .await
        .map_err(|_| Error::Unavailable)?
        .ok_or(Error::Denied)
}

pub(crate) async fn resolve(
    authority: &AuthoritySource,
    identity: &HostIdentity,
) -> Result<HostResolved, Error> {
    identity.ensure_live()?;
    check_host_admit(&authority.pool, &identity.target).await?;
    let HostScopeAndMetadata { scope, metadata } =
        scope_and_metadata(&authority.pool, &identity.target).await?;
    let mut context = scope.context()?;
    let owner = scope.owner()?;
    let (binding, profile) = if scope.profile_id.is_some() {
        let (binding, profile) = authority
            .profiles
            .get_binding_metadata_and_revision(&context, &owner)
            .await
            .map_err(profile_error)?;
        if Some(binding.binding.profile_id.as_str()) != scope.profile_id.as_deref()
            || Some(binding.binding.profile_revision as i64) != scope.profile_revision
            || binding.personal_confirmation != scope.confirmation()?
        {
            return Err(Error::Denied);
        }
        let profile = profile.map_err(profile_error)?;
        if profile.owner != owner
            || profile.placement != Placement::Platform
            || profile.entries.is_empty() && !profile.includes_github()
            || profile.entries.len() > 64
        {
            return Err(Error::Denied);
        }
        let mut authorized: BTreeSet<codewire_access::CredentialId> =
            profile.all_credential_ids().cloned().collect();
        let entries: Vec<String> = authorized.iter().map(ToString::to_string).collect();
        let found = codewire_platform_credentials::owned_credentials_and_github_connection(
            &authority.pool,
            &owner,
            &entries,
            profile.includes_github(),
        )
        .await
        .map_err(|_| Error::Unavailable)?;
        let github = found.github.map_err(|_| Error::Unavailable)?;
        if let Some(ref github_id) = github {
            if !found.owned.contains(github_id.as_str()) {
                return Err(Error::Denied);
            }
            authorized.insert(github_id.clone());
        }
        if found.has_other_owner {
            return Err(Error::Denied);
        }
        authorized.retain(|id| found.owned.contains(id.as_str()));
        context.authorized_credentials = authorized;
        (Some(binding), Some(profile))
    } else {
        (None, None)
    };
    let reserved_keys = codewire_project::platform_projection_reserved_keys(
        profile.iter().flat_map(|profile| profile.reserved_slots()),
    )
    .map_err(|_| Error::Denied)?;
    let selection = metadata.selection_for(
        &scope.creator,
        &scope.organization,
        scope.profile_id.as_deref(),
        scope.profile_revision,
        reserved_keys,
    )?;
    if profile.is_none()
        && host_managed_github(&authority.pool, &scope.environment_id).await?
        && let Some(github) =
            codewire_platform_credentials::active_github_connection(&authority.pool, &owner)
                .await
                .map_err(|_| Error::Unavailable)?
    {
        context.authorized_credentials.insert(github);
    }
    // Re-check host admission and scope after all profile/credential awaits.
    check_host_admit(&authority.pool, &identity.target).await?;
    let current = scope_and_metadata(&authority.pool, &identity.target).await?;
    if current.scope != scope || current.metadata != metadata {
        return Err(Error::Denied);
    }
    identity.ensure_live()?;
    let session = PlatformRuntimeSession::host(
        platform_pod(&identity.relay)?,
        PlatformHostIdentity {
            host_id: identity.target.host_id,
            vm_environment_id: identity.target.vm_environment_id,
            vm_generation: identity.target.vm_generation,
        },
        context,
        owner,
        scope.direct_delivery(),
        identity.expires_at_unix,
    )?;
    Ok(HostResolved {
        session,
        scope,
        metadata,
        selection,
        binding,
        profile,
    })
}

#[cfg(test)]
mod tests {
    use tonic::metadata::MetadataValue;

    use super::*;

    const RELAY: &str = "Bearer aaaa.bbbb.cccc";
    const ENV_ID: &str = "11111111-1111-4111-8111-111111111111";
    const HOST_ID: &str = "22222222-2222-4222-8222-222222222222";
    const VM_ENV_ID: &str = "33333333-3333-4333-8333-333333333333";

    fn valid_host_metadata() -> MetadataMap {
        let mut metadata = MetadataMap::new();
        metadata.insert("authorization", MetadataValue::from_static(RELAY));
        metadata.insert(
            CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER,
            MetadataValue::from_static(ENV_ID),
        );
        metadata.insert(
            CREDENTIAL_BRIDGE_HOST_ID_HEADER,
            MetadataValue::from_static(HOST_ID),
        );
        metadata.insert(
            CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER,
            MetadataValue::from_static("3"),
        );
        metadata.insert(
            CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER,
            MetadataValue::from_static(VM_ENV_ID),
        );
        metadata.insert(
            CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER,
            MetadataValue::from_static("2"),
        );
        metadata
    }

    #[test]
    fn valid_host_headers_parse_into_host_target() {
        let (_, target) = host_authentication_headers(&valid_host_metadata()).unwrap();
        assert_eq!(target.environment_id, Uuid::parse_str(ENV_ID).unwrap());
        assert_eq!(target.host_id, Uuid::parse_str(HOST_ID).unwrap());
        assert_eq!(target.generation, 3);
        assert_eq!(
            target.vm_environment_id,
            Uuid::parse_str(VM_ENV_ID).unwrap()
        );
        assert_eq!(target.vm_generation, 2);
        assert_eq!(target.admit_arg(), format!("{ENV_ID}|{HOST_ID}|3"));
    }

    #[test]
    fn malformed_or_partial_host_headers_are_refused() {
        let mut missing_gen = valid_host_metadata();
        missing_gen.remove(CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER);

        let mut missing_vm_id = valid_host_metadata();
        missing_vm_id.remove(CREDENTIAL_BRIDGE_HOST_VM_ENVIRONMENT_ID_HEADER);

        let mut missing_vm_gen = valid_host_metadata();
        missing_vm_gen.remove(CREDENTIAL_BRIDGE_HOST_VM_GENERATION_HEADER);

        let mut zero_gen = valid_host_metadata();
        zero_gen.insert(
            CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER,
            MetadataValue::from_static("0"),
        );

        let mut leading_zero = valid_host_metadata();
        leading_zero.insert(
            CREDENTIAL_BRIDGE_HOST_GENERATION_HEADER,
            MetadataValue::from_static("01"),
        );

        let mut nil_host = valid_host_metadata();
        nil_host.insert(
            CREDENTIAL_BRIDGE_HOST_ID_HEADER,
            MetadataValue::from_static("00000000-0000-0000-0000-000000000000"),
        );

        let mut upper_env = valid_host_metadata();
        upper_env.insert(
            CREDENTIAL_BRIDGE_HOST_ENVIRONMENT_ID_HEADER,
            MetadataValue::from_static("11111111-1111-4111-8111-11111111111A"),
        );

        let mut duplicate_host = valid_host_metadata();
        duplicate_host.append(
            CREDENTIAL_BRIDGE_HOST_ID_HEADER,
            MetadataValue::from_static(HOST_ID),
        );

        for (case, metadata) in [
            ("missing generation", missing_gen),
            ("missing vm environment id", missing_vm_id),
            ("missing vm generation", missing_vm_gen),
            ("zero generation", zero_gen),
            ("leading zero generation", leading_zero),
            ("nil host id", nil_host),
            ("uppercase environment uuid", upper_env),
            ("duplicate host id", duplicate_host),
        ] {
            assert!(
                matches!(
                    host_authentication_headers(&metadata),
                    Err(PlatformBridgeAuthenticationError::Unauthenticated)
                ),
                "{case}"
            );
        }
    }
}
