//! Canonical parsing and AEAD context binding for sealed login requests.

use codewire_access::DerivedGrant;
use codewire_workload_secrets::{
    CodexLoginBinding, CodexLoginContext, MAX_CODEX_LOGIN_LIFETIME_MS,
    validate_projection_recipient,
};
use uuid::Uuid;

use super::{BrokerRequestError, RefreshCredentialGeneration, current_unix_time_ms};

/// One sealed login request's canonical identity, recipient and deadline.
pub(super) struct LoginRequest {
    pub(super) request_id: Uuid,
    pub(super) recipient: [u8; 32],
    pub(super) deadline_unix_ms: u64,
}

impl LoginRequest {
    /// A canonical, non-nil request ID, a valid recipient key and a deadline
    /// inside this broker's window. A deadline outside it is a clock or
    /// timing fault, not a decision about the login: answer UNAVAILABLE, and
    /// name the cause through `refused`, a secret-free line, so daemon clock
    /// skew is diagnosable.
    pub(super) fn parse(
        request_id: &str,
        recipient_public_key: &[u8],
        deadline_unix_ms: u64,
        refused: fn(&'static str),
    ) -> Result<Self, BrokerRequestError> {
        let parsed = Uuid::parse_str(request_id)
            .ok()
            .filter(|id| !id.is_nil() && id.to_string() == request_id)
            .ok_or(BrokerRequestError::InvalidRequest)?;
        let recipient: [u8; 32] = recipient_public_key
            .try_into()
            .map_err(|_| BrokerRequestError::InvalidRequest)?;
        validate_projection_recipient(recipient).map_err(|_| BrokerRequestError::InvalidRequest)?;
        let now_ms = current_unix_time_ms()?;
        if !deadline_unix_ms
            .checked_sub(now_ms)
            .is_some_and(|remaining| (1..=MAX_CODEX_LOGIN_LIFETIME_MS).contains(&remaining))
        {
            refused(if deadline_unix_ms <= now_ms {
                "deadline_passed"
            } else {
                "deadline_too_far"
            });
            return Err(BrokerRequestError::AuthorityUnavailable);
        }
        Ok(Self {
            request_id: parsed,
            recipient,
            deadline_unix_ms,
        })
    }

    /// The exact credential version and the request context the login is
    /// sealed to. When `wire_coordinates` is present (host-placed VMs whose
    /// guest daemon unseals against `(local_environment_id,
    /// host_boot_generation)`), bind the AEAD envelope to those runtime
    /// coordinates.
    pub(super) fn bind(
        &self,
        grant: &DerivedGrant,
        generation: &RefreshCredentialGeneration,
        wire_coordinates: Option<(Uuid, u64)>,
    ) -> Result<(CodexLoginBinding, CodexLoginContext), BrokerRequestError> {
        let (environment_id, environment_generation) = match wire_coordinates {
            Some((id, generation)) => (id, generation),
            None => (
                Uuid::parse_str(grant.environment_id.as_str())
                    .map_err(|_| BrokerRequestError::Denied)?,
                grant.environment_generation,
            ),
        };
        Ok((
            CodexLoginBinding {
                credential_id: generation.credential_id.as_str().to_owned(),
                revocation_generation: generation.revocation_generation,
                material_generation: generation.material_generation,
            },
            CodexLoginContext {
                environment_id: *environment_id.as_bytes(),
                environment_generation,
                request_id: *self.request_id.as_bytes(),
                deadline_unix_ms: self.deadline_unix_ms,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use codewire_access::{CapabilitySlot, CredentialId, EnvironmentId};
    use codewire_workload_secrets::{
        CodexLogin, EnvironmentProjection, ProjectionContext, ProjectionRecipient,
        seal_codex_login, seal_environment_projection,
    };
    use zeroize::Zeroizing;

    use super::*;

    #[test]
    fn host_wire_coordinates_bind_login_and_projection_envelopes_to_local_vm_identity() {
        let cloud_env_id = Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap();
        let cloud_gen = 3_u64;
        let vm_env_id = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();
        let vm_gen = 2_u64;
        let now_ms = current_unix_time_ms().unwrap();
        let deadline_ms = now_ms + 15_000;
        let req_id = Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap();

        let login_recipient = ProjectionRecipient::new();
        let login_pubkey = login_recipient.public_key();
        let parsed = LoginRequest::parse(&req_id.to_string(), &login_pubkey, deadline_ms, |_| {})
            .expect("parse login request");
        let cred_id = CredentialId::parse("44444444-4444-4444-8444-444444444444").unwrap();
        let grant = DerivedGrant {
            environment_id: EnvironmentId::parse(cloud_env_id.to_string()).unwrap(),
            environment_generation: cloud_gen,
            profile: None,
            capability_slot: CapabilitySlot::codex(),
            credential_id: cred_id.clone(),
            credential_revocation_generation: 1,
            expires_at_unix: Some((now_ms / 1000) + 60),
            permissions: BTreeSet::new(),
        };
        let generation = RefreshCredentialGeneration {
            credential_id: cred_id,
            revocation_generation: 1,
            material_generation: 4,
        };
        let (binding, vm_context) = parsed
            .bind(&grant, &generation, Some((vm_env_id, vm_gen)))
            .expect("bind login to VM coordinates");
        let login = CodexLogin::new(
            Zeroizing::new("cwp1_synthetic_access".to_owned()),
            Zeroizing::new("cwp1_synthetic_id".to_owned()),
            "acct-synthetic".to_owned(),
            now_ms / 1000,
        )
        .expect("build synthetic codex login");
        let sealed = seal_codex_login(&login, &binding, &vm_context, login_pubkey, now_ms)
            .expect("seal codex login");

        // Guest VM recipient opens with its own `(vm_env_id, vm_gen)` coordinates.
        let opened = login_recipient
            .open_codex_login(&sealed, &vm_context, now_ms)
            .expect("guest recipient unseals with VM coordinates");
        assert_eq!(opened.login.access_token(), "cwp1_synthetic_access");
        assert_eq!(opened.login.account_id(), "acct-synthetic");

        // Attempting to open with cloud coordinates fails closed.
        let wrong_recipient = ProjectionRecipient::new();
        let sealed_for_wrong_check = seal_codex_login(
            &login,
            &binding,
            &vm_context,
            wrong_recipient.public_key(),
            now_ms,
        )
        .expect("seal codex login for cloud coordinate check");
        let cloud_context = CodexLoginContext {
            environment_id: *cloud_env_id.as_bytes(),
            environment_generation: cloud_gen,
            ..vm_context
        };
        assert!(
            wrong_recipient
                .open_codex_login(&sealed_for_wrong_check, &cloud_context, now_ms)
                .is_err()
        );

        // EnvironmentProjection seals to `(vm_env_id, vm_gen)` and rejects cloud coordinates.
        let proj_recipient = ProjectionRecipient::new();
        let selection_sha256 = [0xab; 32];
        let vm_proj_ctx = ProjectionContext {
            environment_id: *vm_env_id.as_bytes(),
            operation_generation: vm_gen,
            selection_sha256,
            deadline_unix_ms: deadline_ms,
        };
        let proj_payload = EnvironmentProjection::from_entries([(
            "APP_SECRET".to_owned(),
            Zeroizing::new(b"synthetic-value".to_vec()),
        )])
        .expect("build projection");
        let sealed_proj = seal_environment_projection(
            proj_payload,
            &vm_proj_ctx,
            proj_recipient.public_key(),
            now_ms,
        )
        .expect("seal projection");
        let opened_proj = proj_recipient
            .open(&sealed_proj, &vm_proj_ctx, now_ms)
            .expect("guest recipient unseals projection with VM coordinates");
        let entries: Vec<(&str, &str)> = opened_proj.entries().collect();
        assert_eq!(entries, vec![("APP_SECRET", "synthetic-value")]);

        let wrong_proj_recipient = ProjectionRecipient::new();
        let wrong_proj_payload = EnvironmentProjection::from_entries([(
            "APP_SECRET".to_owned(),
            Zeroizing::new(b"synthetic-value".to_vec()),
        )])
        .expect("build projection");
        let sealed_proj_cloud_check = seal_environment_projection(
            wrong_proj_payload,
            &vm_proj_ctx,
            wrong_proj_recipient.public_key(),
            now_ms,
        )
        .expect("seal projection for cloud coordinate check");
        let cloud_proj_ctx = ProjectionContext {
            environment_id: *cloud_env_id.as_bytes(),
            operation_generation: cloud_gen,
            ..vm_proj_ctx
        };
        assert!(
            wrong_proj_recipient
                .open(&sealed_proj_cloud_check, &cloud_proj_ctx, now_ms)
                .is_err()
        );
    }
}
