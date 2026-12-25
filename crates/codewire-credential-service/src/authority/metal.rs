//! `metal-v2` VM admission for `KubernetesPlatformBridgeAuthenticator`.
//!
//! A `metal-v2` VM (`sandbox_environment_backend.namespace = 'metal-v2'`) has
//! no Kubernetes workspace Pod or `CredentialWorkspace` projected token.
//! Instead, orchestration's credential relay presents its own `CredentialRelay`
//! projected token alongside the bound VM's coordinates
//! (`x-codewire-metal-environment-id`, `x-codewire-metal-pod-uid`,
//! `x-codewire-metal-generation`).
//!
//! This module verifies the relay identity identically to hosted Sandboxes,
//! validates the live `metal-v2` workspace binding, generation, organization,
//! creator membership, profile, credentials, and projection metadata in
//! Postgres using only the columns already granted to the restricted
//! `codewire_credential_broker` role, and fails closed on any mismatch or
//! non-`metal-v2` namespace.

use std::collections::BTreeSet;
use std::future::Future;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use codewire_access::{AccessProfile, ManagedCredentialClient, Placement, WorkspaceBindingClients};
use codewire_credential_broker::platform::bridge::PlatformBridgeAuthenticationError;
use codewire_credential_broker::platform::{
    PlatformPodIdentity, PlatformRuntimeError as Error, PlatformRuntimeSession,
};
use codewire_daemon_proto::{
    CREDENTIAL_BRIDGE_METAL_ENVIRONMENT_ID_HEADER, CREDENTIAL_BRIDGE_METAL_GENERATION_HEADER,
    CREDENTIAL_BRIDGE_METAL_POD_UID_HEADER,
};
use codewire_platform_credentials::PlatformBindingMetadata;
use codewire_project::PlatformProjectionSelection;
use codewire_server_core::pod_identity::{PodIdentityPurpose, VerifiedPodIdentity};
use http::HeaderMap;
use tokio::time::Instant;
use tonic::metadata::MetadataMap;
use uuid::Uuid;

use super::{
    AUTHORITY_TIMEOUT, AuthoritySource, Scope, ScopeAndMetadata, canonical_headers, platform_pod,
    profile_error, unix_now,
};
use crate::objects::{valid_name, verified_shape};
use crate::projection::ProjectionMetadata;

/// Synthetic namespace recorded on `sandbox_environment_backend.namespace` for
/// `metal-v2` VMs. Any other namespace is refused in `MetalV2` mode so a
/// Kubernetes Pod can never bypass `CredentialWorkspace` TokenReview.
pub(crate) const METAL_V2_NAMESPACE: &str = "metal-v2";

/// Parsed `metal-v2` VM binding coordinates from relay metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct MetalTarget {
    pub(crate) environment_id: Uuid,
    pub(crate) pod_uid: Uuid,
    pub(crate) generation: u64,
}

/// Verified relay identity bound to one `metal-v2` VM target and the relay
/// token's exact finite deadline.
pub(crate) struct MetalIdentity {
    relay: VerifiedPodIdentity,
    pub(crate) target: MetalTarget,
    expires_at_unix: u64,
    deadline: Instant,
}

impl crate::bound_lease::LeaseBounds for MetalIdentity {
    fn ensure_live(&self) -> Result<(), Error> {
        MetalIdentity::ensure_live(self)
    }

    fn read_deadline(&self) -> Result<Instant, Error> {
        Ok(self.deadline.min(Instant::now() + AUTHORITY_TIMEOUT))
    }
}

impl MetalIdentity {
    pub(crate) fn new(
        relay: VerifiedPodIdentity,
        target: MetalTarget,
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

/// Whether `metadata` carries any of the `metal-v2` target headers.
pub(crate) fn has_any_metal_header(metadata: &MetadataMap) -> bool {
    metadata.contains_key(CREDENTIAL_BRIDGE_METAL_ENVIRONMENT_ID_HEADER)
        || metadata.contains_key(CREDENTIAL_BRIDGE_METAL_POD_UID_HEADER)
        || metadata.contains_key(CREDENTIAL_BRIDGE_METAL_GENERATION_HEADER)
}

/// Extract and strictly validate the relay bearer and the three `metal-v2`
/// target headers. Callers must already have refused workspace and host
/// authorization headers.
pub(crate) fn metal_authentication_headers(
    metadata: &MetadataMap,
) -> Result<(HeaderMap, MetalTarget), PlatformBridgeAuthenticationError> {
    let denied = PlatformBridgeAuthenticationError::Unauthenticated;
    let mut relay = metadata.get_all("authorization").iter();
    let relay = match (relay.next(), relay.next()) {
        (Some(value), None) => canonical_headers(value.as_encoded_bytes())?,
        _ => return Err(denied),
    };
    let environment_id = parse_canonical_uuid(single_ascii(
        metadata,
        CREDENTIAL_BRIDGE_METAL_ENVIRONMENT_ID_HEADER,
    )?)?;
    let pod_uid = parse_canonical_uuid(single_ascii(
        metadata,
        CREDENTIAL_BRIDGE_METAL_POD_UID_HEADER,
    )?)?;
    let generation = parse_positive_generation(single_ascii(
        metadata,
        CREDENTIAL_BRIDGE_METAL_GENERATION_HEADER,
    )?)?;
    Ok((
        relay,
        MetalTarget {
            environment_id,
            pod_uid,
            generation,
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

#[derive(PartialEq, Eq)]
pub(crate) struct MetalResolved {
    pub(crate) session: PlatformRuntimeSession,
    pub(crate) scope: Scope,
    pub(crate) metadata: ProjectionMetadata,
    pub(crate) selection: PlatformProjectionSelection,
    pub(crate) binding: Option<PlatformBindingMetadata>,
    pub(crate) profile: Option<AccessProfile>,
}

impl MetalResolved {
    pub(crate) fn same_authority(&self, current: &Self) -> bool {
        self.session.same_authority(&current.session)
            && self.scope == current.scope
            && self.metadata == current.metadata
            && self.selection == current.selection
            && self.binding == current.binding
            && self.profile == current.profile
    }
}

fn validate_metal_scope(scope: &Scope, target: &MetalTarget) -> Result<(), Error> {
    let expected_generation = i64::try_from(target.generation).map_err(|_| Error::Denied)?;
    if scope.namespace != METAL_V2_NAMESPACE
        || scope.environment_id != target.environment_id.to_string()
        || scope.pod_uid != target.pod_uid.to_string()
        || scope.generation != expected_generation
        || scope.claim_uid != scope.binding_claim_uid
        || scope.claim_name.is_empty()
        || scope.pod_name.is_empty()
    {
        return Err(Error::Denied);
    }
    Ok(())
}

pub(crate) async fn resolve(
    authority: &AuthoritySource,
    identity: &MetalIdentity,
) -> Result<MetalResolved, Error> {
    let started = std::time::Instant::now();
    let resolved = resolve_inner(authority, identity).await;
    codewire_credential_broker::timing::record_resolve(Duration::ZERO, started.elapsed());
    resolved
}

async fn resolve_inner(
    authority: &AuthoritySource,
    identity: &MetalIdentity,
) -> Result<MetalResolved, Error> {
    identity.ensure_live()?;
    let target_pod_uid = identity.target.pod_uid.to_string();
    let target_environment_id = identity.target.environment_id.to_string();
    let (bound_environment, ScopeAndMetadata { scope, metadata }) = tokio::try_join!(
        authority.bound_environment(&target_pod_uid),
        authority.metal_scope_and_metadata(&target_environment_id),
    )?;
    if bound_environment != target_environment_id {
        return Err(Error::Denied);
    }
    validate_metal_scope(&scope, &identity.target)?;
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
    let selection = scope.bound_selection(&metadata.selection(&scope, reserved_keys)?)?;
    let managed_github = WorkspaceBindingClients::decode(&scope.managed_credential_clients)
        .map_err(|_| Error::Denied)?
        .active
        .contains(ManagedCredentialClient::GitHub);
    if profile.is_none()
        && managed_github
        && let Some(github) =
            codewire_platform_credentials::active_github_connection(&authority.pool, &owner)
                .await
                .map_err(|_| Error::Unavailable)?
    {
        context.authorized_credentials.insert(github);
    }
    // Re-read scope and metadata after all profile/credential awaits.
    let current = authority
        .metal_scope_and_metadata(&target_environment_id)
        .await?;
    if current.scope != scope || current.metadata != metadata {
        return Err(Error::Denied);
    }
    identity.ensure_live()?;
    let workspace = PlatformPodIdentity {
        namespace: METAL_V2_NAMESPACE.into(),
        name: scope.pod_name.clone(),
        uid: identity.target.pod_uid,
    };
    let session = PlatformRuntimeSession::new(
        platform_pod(&identity.relay)?,
        workspace,
        context,
        owner,
        scope.direct_delivery(),
        identity.expires_at_unix,
    )?;
    Ok(MetalResolved {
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
    const POD_UID: &str = "22222222-2222-4222-8222-222222222222";

    fn valid_metal_metadata() -> MetadataMap {
        let mut metadata = MetadataMap::new();
        metadata.insert("authorization", MetadataValue::from_static(RELAY));
        metadata.insert(
            CREDENTIAL_BRIDGE_METAL_ENVIRONMENT_ID_HEADER,
            MetadataValue::from_static(ENV_ID),
        );
        metadata.insert(
            CREDENTIAL_BRIDGE_METAL_POD_UID_HEADER,
            MetadataValue::from_static(POD_UID),
        );
        metadata.insert(
            CREDENTIAL_BRIDGE_METAL_GENERATION_HEADER,
            MetadataValue::from_static("3"),
        );
        metadata
    }

    #[test]
    fn valid_metal_headers_parse_into_metal_target() {
        let (_, target) = metal_authentication_headers(&valid_metal_metadata()).unwrap();
        assert_eq!(target.environment_id, Uuid::parse_str(ENV_ID).unwrap());
        assert_eq!(target.pod_uid, Uuid::parse_str(POD_UID).unwrap());
        assert_eq!(target.generation, 3);
    }

    #[test]
    fn malformed_or_partial_metal_headers_are_refused() {
        let mut missing_pod = valid_metal_metadata();
        missing_pod.remove(CREDENTIAL_BRIDGE_METAL_POD_UID_HEADER);

        let mut missing_gen = valid_metal_metadata();
        missing_gen.remove(CREDENTIAL_BRIDGE_METAL_GENERATION_HEADER);

        let mut zero_gen = valid_metal_metadata();
        zero_gen.insert(
            CREDENTIAL_BRIDGE_METAL_GENERATION_HEADER,
            MetadataValue::from_static("0"),
        );

        let mut leading_zero = valid_metal_metadata();
        leading_zero.insert(
            CREDENTIAL_BRIDGE_METAL_GENERATION_HEADER,
            MetadataValue::from_static("01"),
        );

        let mut nil_pod = valid_metal_metadata();
        nil_pod.insert(
            CREDENTIAL_BRIDGE_METAL_POD_UID_HEADER,
            MetadataValue::from_static("00000000-0000-0000-0000-000000000000"),
        );

        let mut upper_env = valid_metal_metadata();
        upper_env.insert(
            CREDENTIAL_BRIDGE_METAL_ENVIRONMENT_ID_HEADER,
            MetadataValue::from_static("11111111-1111-4111-8111-11111111111A"),
        );

        let mut duplicate_pod = valid_metal_metadata();
        duplicate_pod.append(
            CREDENTIAL_BRIDGE_METAL_POD_UID_HEADER,
            MetadataValue::from_static(POD_UID),
        );

        for (case, metadata) in [
            ("missing pod uid", missing_pod),
            ("missing generation", missing_gen),
            ("zero generation", zero_gen),
            ("leading zero generation", leading_zero),
            ("nil pod uid", nil_pod),
            ("uppercase environment uuid", upper_env),
            ("duplicate pod uid", duplicate_pod),
        ] {
            assert!(
                matches!(
                    metal_authentication_headers(&metadata),
                    Err(PlatformBridgeAuthenticationError::Unauthenticated)
                ),
                "{case}"
            );
        }
    }

    #[test]
    fn validate_metal_scope_rejects_non_metal_namespace_and_mismatches() {
        let target = MetalTarget {
            environment_id: Uuid::parse_str(ENV_ID).unwrap(),
            pod_uid: Uuid::parse_str(POD_UID).unwrap(),
            generation: 3,
        };
        let base = Scope {
            environment_id: ENV_ID.into(),
            creator: "user-1".into(),
            organization: "org-1".into(),
            generation: 3,
            namespace: METAL_V2_NAMESPACE.into(),
            claim_name: "vm-1".into(),
            claim_uid: POD_UID.into(),
            pod_name: "vm-1".into(),
            pod_uid: POD_UID.into(),
            binding_claim_uid: POD_UID.into(),
            binding_sandbox_uid: POD_UID.into(),
            managed_credential_clients: "v1:none".into(),
            projection_selection_sha256: Some("a".repeat(64)),
            credential_scope: "pod".into(),
            member_id: "mem-1".into(),
            member_role: "owner".into(),
            creator_enabled: true,
            profile_id: None,
            profile_revision: None,
            confirmed_by: None,
            confirmed_by_user_token: None,
            profile_user: None,
            profile_organization: None,
        };
        assert!(validate_metal_scope(&base, &target).is_ok());

        let mut k8s_namespace = base.clone();
        k8s_namespace.namespace = "prod-sandboxes".into();
        assert!(matches!(
            validate_metal_scope(&k8s_namespace, &target),
            Err(Error::Denied)
        ));

        let mut wrong_gen = base.clone();
        wrong_gen.generation = 4;
        assert!(matches!(
            validate_metal_scope(&wrong_gen, &target),
            Err(Error::Denied)
        ));

        let mut wrong_pod = base.clone();
        wrong_pod.pod_uid = "33333333-3333-4333-8333-333333333333".into();
        assert!(matches!(
            validate_metal_scope(&wrong_pod, &target),
            Err(Error::Denied)
        ));

        let mut claim_mismatch = base.clone();
        claim_mismatch.binding_claim_uid = "33333333-3333-4333-8333-333333333333".into();
        assert!(matches!(
            validate_metal_scope(&claim_mismatch, &target),
            Err(Error::Denied)
        ));
    }

    #[test]
    fn metal_scope_query_allows_creating_only_for_metal_v2_while_k8s_requires_running() {
        assert!(super::super::SCOPE_QUERY.contains("e.state='running'"));
        assert!(!super::super::SCOPE_QUERY.contains("'creating'"));
        assert!(super::super::SCOPE_AND_METADATA_QUERY.contains("e.state='running'"));
        assert!(!super::super::SCOPE_AND_METADATA_QUERY.contains("'creating'"));
        assert!(
            super::super::METAL_SCOPE_AND_METADATA_QUERY
                .contains("s.namespace='metal-v2' AND e.state IN ('creating', 'running')")
        );
    }
}
