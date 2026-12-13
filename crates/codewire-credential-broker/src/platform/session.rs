//! Material-free authenticated runtime session bindings (#3609).

use codewire_access::{EnvironmentAccessBinding, GrantContext, GrantPlacement, Owner};
use uuid::Uuid;

use super::{PlatformRuntimeError, unix_now};

/// Exact Pod identity established by a trusted runtime authenticator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformPodIdentity {
    pub namespace: String,
    pub name: String,
    pub uid: Uuid,
}

/// Enrolled host and local VM runtime coordinates established by a trusted
/// runtime authenticator for a host-placed environment (#3609 slice 3b).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlatformHostIdentity {
    pub host_id: Uuid,
    pub vm_environment_id: Uuid,
    pub vm_generation: u64,
}

/// Material-free authenticated session. Construction validates shape, not
/// authentication. Only a trusted [`super::PlatformRuntimeAuthority`] may
/// supply it. This deliberately has no wire deserializer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlatformRuntimeSession {
    pub(super) identity: RuntimeIdentity,
    pub(super) context: GrantContext,
    pub(super) credential_owner: Owner,
    /// Whether the binding admits the direct delivery exceptions: only when
    /// its creator confirmed it with a sign-in, never a user token (#5688).
    pub(super) direct_delivery: bool,
    pub(super) identity_expires_at_unix: u64,
}

/// Closed process-local authentication bindings. Local coordinates are an
/// authenticated owner's assertion, never a purported Kubernetes identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum RuntimeIdentity {
    /// The credential relay (orchestration) Pod that carries the bound
    /// workspace's bridge, and that workspace Pod.
    Hosted {
        relay: PlatformPodIdentity,
        workspace: PlatformPodIdentity,
    },
    /// The credential relay (orchestration) Pod that carries a host-placed
    /// environment's bridge over the enrolled host's authenticated session
    /// (#3609 slice 3b). No Kubernetes workspace Pod exists; `host_id` is the
    /// enrolled `hosts.id` that owns the VM, and `(vm_environment_id,
    /// vm_generation)` are the host supervisor's local VM identity and boot
    /// generation spoken by the guest daemon and local TLS front door.
    Host {
        relay: PlatformPodIdentity,
        host_id: Uuid,
        vm_environment_id: Uuid,
        vm_generation: u64,
    },
    OwnerLocal {
        profile: Option<EnvironmentAccessBinding>,
        selection_sha256: [u8; 32],
    },
}

impl PlatformRuntimeSession {
    /// Bind current server-authorized scope to already-authenticated identities.
    /// The finite deadline must come from the exact successfully authenticated
    /// identity, not `now + projected_token_lifetime`. Token rotation may create
    /// a new session; it cannot extend an already connected broker's authority.
    pub fn new(
        relay: PlatformPodIdentity,
        workspace: PlatformPodIdentity,
        context: GrantContext,
        credential_owner: Owner,
        direct_delivery: bool,
        identity_expires_at_unix: u64,
    ) -> Result<Self, PlatformRuntimeError> {
        let session = Self {
            identity: RuntimeIdentity::Hosted { relay, workspace },
            context,
            credential_owner,
            direct_delivery,
            identity_expires_at_unix,
        };
        session.validate()?;
        Ok(session)
    }

    /// Bind current server-authorized scope to an authenticated orchestration
    /// relay Pod and an enrolled host running a host-placed environment (#3609
    /// slice 3b). The finite deadline comes from the verified relay token; no
    /// workspace Pod exists.
    pub fn host(
        relay: PlatformPodIdentity,
        host: PlatformHostIdentity,
        context: GrantContext,
        credential_owner: Owner,
        direct_delivery: bool,
        identity_expires_at_unix: u64,
    ) -> Result<Self, PlatformRuntimeError> {
        let session = Self {
            identity: RuntimeIdentity::Host {
                relay,
                host_id: host.host_id,
                vm_environment_id: host.vm_environment_id,
                vm_generation: host.vm_generation,
            },
            context,
            credential_owner,
            direct_delivery,
            identity_expires_at_unix,
        };
        session.validate()?;
        Ok(session)
    }

    /// Bind a trusted owner's explicit platform selection to one local runtime
    /// operation. Only the owner-OAuth authority may establish this session; the
    /// constructor checks shape, not authentication, consent or live membership.
    /// No platform environment row, synthetic Pod, stored grant or second
    /// lifecycle generation is created. Absence of a profile permits projection
    /// only, not provider credential access.
    pub fn owner_local(
        context: GrantContext,
        credential_owner: Owner,
        profile: Option<EnvironmentAccessBinding>,
        selection_sha256: [u8; 32],
        identity_expires_at_unix: u64,
    ) -> Result<Self, PlatformRuntimeError> {
        let session = Self {
            identity: RuntimeIdentity::OwnerLocal {
                profile,
                selection_sha256,
            },
            context,
            credential_owner,
            // The owner's own OAuth sign-in: a user token never reaches it.
            direct_delivery: true,
            identity_expires_at_unix,
        };
        session.validate()?;
        Ok(session)
    }

    /// Runtime `(environment_id, generation)` coordinates spoken on
    /// `CredentialBridgeReady` / `CredentialBridgeOpen` and bound as AEAD AAD
    /// for login envelopes.
    pub fn wire_coordinates(&self) -> Result<(Uuid, u64), PlatformRuntimeError> {
        match &self.identity {
            RuntimeIdentity::Host {
                vm_environment_id,
                vm_generation,
                ..
            } => Ok((*vm_environment_id, *vm_generation)),
            RuntimeIdentity::Hosted { .. } | RuntimeIdentity::OwnerLocal { .. } => {
                let id = Uuid::parse_str(self.context.environment_id.as_str())
                    .map_err(|_| PlatformRuntimeError::Denied)?;
                Ok((id, self.context.environment_generation))
            }
        }
    }

    pub(super) fn validate(&self) -> Result<(), PlatformRuntimeError> {
        match &self.identity {
            RuntimeIdentity::Hosted { relay, workspace } => {
                if relay == workspace || self.context.placement != GrantPlacement::Platform {
                    return Err(PlatformRuntimeError::Denied);
                }
                for pod in [relay, workspace] {
                    validate_pod_identity(pod)?;
                }
            }
            RuntimeIdentity::Host {
                relay,
                host_id,
                vm_environment_id,
                vm_generation,
            } => {
                if host_id.is_nil()
                    || vm_environment_id.is_nil()
                    || *vm_generation == 0
                    || *vm_generation > i64::MAX as u64
                    || self.context.placement != GrantPlacement::Platform
                {
                    return Err(PlatformRuntimeError::Denied);
                }
                validate_pod_identity(relay)?;
            }
            RuntimeIdentity::OwnerLocal {
                profile,
                selection_sha256,
            } => {
                let canonical_uuid = |value: &str| {
                    Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
                };
                if self.context.placement != GrantPlacement::PlatformToLocal
                    || !canonical_uuid(self.context.environment_id.as_str())
                    || self.context.environment_generation > i64::MAX as u64
                    || *selection_sha256 == [0; 32]
                {
                    return Err(PlatformRuntimeError::Denied);
                }
                match profile {
                    Some(profile)
                        if profile.environment_id == self.context.environment_id
                            && canonical_uuid(profile.profile_id.as_str())
                            && profile.profile_revision > 0
                            && profile.profile_revision <= i64::MAX as u64 => {}
                    None if self.context.authorized_credentials.is_empty() => {}
                    _ => return Err(PlatformRuntimeError::Denied),
                }
            }
        }
        let owner_matches = match &self.credential_owner {
            Owner::User(id) => id == &self.context.user_id,
            Owner::Organization(id) => self.context.organization_id.as_ref() == Some(id),
        };
        if self.context.environment_generation == 0
            || self.context.organization_id.is_none()
            || !owner_matches
            || self.identity_expires_at_unix <= unix_now()?
        {
            return Err(PlatformRuntimeError::Denied);
        }
        Ok(())
    }

    /// Every coordinate of the admitted binding is fixed. For a hosted
    /// environment the authorized credentials are not: launch authority
    /// recomputes them from current state on every admission, so deleting or
    /// reconnecting the account's GitHub connection applies to a running
    /// sandbox without a new bridge, and a removed credential is never granted.
    /// An owner-local selection keeps its exact authorized set.
    pub(super) fn same_binding(&self, other: &Self) -> bool {
        let GrantContext {
            environment_id,
            environment_generation,
            placement,
            user_id,
            organization_id,
            allow_personal_credentials,
            authorized_credentials,
        } = &self.context;
        let hosted = matches!(
            self.identity,
            RuntimeIdentity::Hosted { .. } | RuntimeIdentity::Host { .. }
        );
        self.identity == other.identity
            && *environment_id == other.context.environment_id
            && *environment_generation == other.context.environment_generation
            && *placement == other.context.placement
            && *user_id == other.context.user_id
            && *organization_id == other.context.organization_id
            && *allow_personal_credentials == other.context.allow_personal_credentials
            && (hosted || *authorized_credentials == other.context.authorized_credentials)
            && self.credential_owner == other.credential_owner
            && self.direct_delivery == other.direct_delivery
    }

    /// Whether `current` is still this admitted session's exact binding, as
    /// [`Self::same_binding`] defines it, for a runtime authority to recheck.
    pub fn same_authority(&self, current: &Self) -> bool {
        self.same_binding(current)
    }

    /// Whether `other` is this exact response apart from its expiry: the same
    /// authenticated identity, credential owner and whole grant context,
    /// including the authorized credentials that [`Self::same_binding`]
    /// deliberately lets a hosted session follow. A lease evaluates both of its
    /// grant reads against one response, so the response read after them must
    /// still authorize exactly that context. Expiry is attenuated separately.
    pub(super) fn same_except_expiry(&self, other: &Self) -> bool {
        let Self {
            identity,
            context,
            credential_owner,
            direct_delivery,
            identity_expires_at_unix: _,
        } = self;
        *identity == other.identity
            && *context == other.context
            && *credential_owner == other.credential_owner
            && *direct_delivery == other.direct_delivery
    }

    #[cfg(test)]
    pub(super) fn relay_mut(&mut self) -> &mut PlatformPodIdentity {
        let RuntimeIdentity::Hosted { relay, .. } = &mut self.identity else {
            panic!("test requires a hosted session");
        };
        relay
    }

    #[cfg(test)]
    pub(super) fn workspace_mut(&mut self) -> &mut PlatformPodIdentity {
        let RuntimeIdentity::Hosted { workspace, .. } = &mut self.identity else {
            panic!("test requires a hosted session");
        };
        workspace
    }
}

fn validate_pod_identity(pod: &PlatformPodIdentity) -> Result<(), PlatformRuntimeError> {
    for value in [&pod.namespace, &pod.name] {
        if value.is_empty()
            || value.len() > 253
            || !value
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-".contains(&c))
        {
            return Err(PlatformRuntimeError::Denied);
        }
    }
    if pod.uid.is_nil() {
        return Err(PlatformRuntimeError::Denied);
    }
    Ok(())
}
