//! The authority's credential revoke and delete handlers, and the RPC
//! service's `Clone`, kept out of service.rs, which is past its size limit.

use std::sync::Arc;

use codewire_protected_store::ProtectedStore;
use tonic::{Response, Status};

use super::{
    AuthorityRpc, auth_kind_to_proto, credential_id, persistence_to_proto, run_blocking,
    status_to_proto,
};
use crate::control::v1;
use crate::{CredentialRecord, LocalCredentialAuthority};

pub(crate) fn credential_to_proto(record: CredentialRecord) -> v1::Credential {
    v1::Credential {
        id: record.metadata.id.to_string(),
        provider: record.metadata.provider.to_string(),
        authentication_kind: auth_kind_to_proto(record.metadata.authentication_kind) as i32,
        display_name: record.metadata.display_name,
        account_hint: record.metadata.account_hint,
        status: status_to_proto(record.metadata.status) as i32,
        expires_at_unix: record.metadata.expires_at_unix,
        revocation_generation: record.metadata.revocation_generation,
        protected_store_persistence: persistence_to_proto(record.persistence) as i32,
        protected_store_cleanup_pending: record.protected_store_cleanup_pending,
        created_at_unix_ms: record.created_at_unix_ms,
        updated_at_unix_ms: record.updated_at_unix_ms,
        ssh_public_key: record.metadata.ssh_public_key.map(|key| v1::SshPublicKey {
            openssh: key.openssh,
            fingerprint: key.fingerprint,
        }),
        bound_binding: record
            .metadata
            .bound_binding
            .map(crate::bound_credential::bound_binding_to_proto),
    }
}

pub(super) async fn revoke<S: ProtectedStore + 'static>(
    authority: &Arc<LocalCredentialAuthority<S>>,
    selector: v1::CredentialSelector,
) -> Result<Response<v1::Credential>, Status> {
    let id = credential_id(selector.credential_id)?;
    let authority = Arc::clone(authority);
    let record = run_blocking(move || authority.revoke_credential(&id)).await?;
    Ok(Response::new(credential_to_proto(record)))
}

pub(super) async fn revoke_at_provider<S: ProtectedStore + 'static>(
    revocations: &super::provider_revocation::ProviderRevocations<S>,
    selector: v1::CredentialSelector,
) -> Result<Response<v1::RevokeCredentialAtProviderResponse>, Status> {
    let id = credential_id(selector.credential_id)?;
    let (record, provider_revocation) = revocations
        .revoke_at_provider(id)
        .await
        .map_err(super::status_for_error)?;
    Ok(Response::new(v1::RevokeCredentialAtProviderResponse {
        credential: Some(credential_to_proto(record)),
        provider_revocation,
    }))
}

/// With `revoke_first`, the store's revoke for a delete runs first and
/// refuses before any change while the credential is in use; its provider is
/// asked; then the delete finishes (#6128). A failure after the revoke
/// leaves the credential revoked and pending delete, and a plain delete
/// finishes it.
pub(super) async fn delete<S: ProtectedStore + 'static>(
    authority: &Arc<LocalCredentialAuthority<S>>,
    revocations: &super::provider_revocation::ProviderRevocations<S>,
    request: v1::DeleteCredentialRequest,
) -> Result<Response<v1::DeleteCredentialResponse>, Status> {
    let id = credential_id(request.credential_id)?;
    let provider_revocation = if request.revoke_first {
        let (_, reported) = revocations
            .revoke_for_delete(id.clone())
            .await
            .map_err(super::status_for_error)?;
        reported
    } else {
        None
    };
    let authority = Arc::clone(authority);
    run_blocking(move || authority.delete_credential(&id)).await?;
    Ok(Response::new(v1::DeleteCredentialResponse {
        provider_revocation,
    }))
}

impl<S: ProtectedStore> Clone for AuthorityRpc<S> {
    fn clone(&self) -> Self {
        Self {
            authority: Arc::clone(&self.authority),
            brokers: Arc::clone(&self.brokers),
            repositories: Arc::clone(&self.repositories),
            revocations: Arc::clone(&self.revocations),
            broker_audit: Arc::clone(&self.broker_audit),
            shutdown: self.shutdown.clone(),
            ssh_enrollment_workers: self.ssh_enrollment_workers.clone(),
        }
    }
}
