//! One caller-owned connection from authorization through publication.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use codewire_access::{
    CredentialAuthKind, CredentialId, CredentialMetadata, CredentialStatus, ProviderId,
};
use codewire_platform_credentials::{
    CredentialRegistration, CredentialVersion, PreparedCredentialCreation,
    PreparedCredentialReplacement,
};
use codewire_protected_store::ProtectedValue;
use sqlx::{Acquire, PgConnection, Postgres, Transaction};
use tokio::time::Instant;
use uuid::Uuid;

use super::enrollment::{Completed, Outcome};
use super::{EnrollmentTarget, Error, Scope, Shared, authority_error, store_error};

/// The refresh fence a provider revocation relies on (#4717): `held` says
/// whether the revoke's own transaction still found it.
pub(super) struct RevokeFence {
    pub(super) attempt_id: Uuid,
    pub(super) held: Arc<AtomicBool>,
}

pub(super) struct Publication<T> {
    pub outcome: Outcome,
    pub result: Result<T, Error>,
}

enum Mutation {
    Create(Box<PreparedCredentialCreation>),
    Replace(Box<PreparedCredentialReplacement>),
    Rename {
        id: CredentialId,
        revision: u64,
        expected_name: String,
        name: String,
    },
    UpdateBoundMetadata {
        id: CredentialId,
        revision: u64,
        name: String,
        binding: codewire_access::StoredBoundCredentialBinding,
        expires_at_unix: Option<Option<u64>>,
    },
    Revoke {
        id: CredentialId,
        revision: u64,
        fence: Option<RevokeFence>,
    },
    Delete {
        id: CredentialId,
        revision: u64,
        /// Revoke an active credential in the same transaction, once the
        /// in-use check has passed (#6211).
        revoke_first: bool,
        fence: Option<RevokeFence>,
    },
}

pub(super) async fn enroll(
    shared: &Shared,
    scope: &Scope,
    completed: &mut Completed,
    target: EnrollmentTarget,
) -> Publication<CredentialMetadata> {
    let (material, account_hint) = match completed.take_material() {
        Ok(taken) => taken,
        Err(error) => {
            return Publication {
                outcome: Outcome::NotPublished,
                result: Err(error),
            };
        }
    };
    let publication =
        enroll_material(shared, scope, completed, target, &material, account_hint).await;
    // The provider approved a sign-in Codewire did not store: ask it to
    // revoke it (#4904). An unknown outcome may have stored it.
    if revokes_unstored(publication.outcome) {
        super::provider_revocation::revoke_unstored(shared, completed.provider(), material);
    }
    publication
}

/// Only a publication that definitely did not happen leaves the sign-in
/// unstored; an unknown one may have stored it.
pub(super) fn revokes_unstored(outcome: Outcome) -> bool {
    matches!(outcome, Outcome::NotPublished)
}

async fn enroll_material(
    shared: &Shared,
    scope: &Scope,
    completed: &Completed,
    target: EnrollmentTarget,
    material: &ProtectedValue,
    account_hint: Option<String>,
) -> Publication<CredentialMetadata> {
    let prepared = async {
        scope.check()?;
        let target = match target {
            EnrollmentTarget::CreateGithubAccount => {
                if completed.provider() != "github" {
                    return Err(Error::EnrollmentFailed);
                }
                let name = account_hint.as_deref().ok_or(Error::EnrollmentFailed)?;
                super::validate_new_name(name)?;
                EnrollmentTarget::Create(name.to_owned())
            }
            target => target,
        };
        // All provider/envelope work precedes the identity/publication locks.
        match target {
            EnrollmentTarget::Create(name) => {
                let registration = CredentialRegistration {
                    provider: ProviderId::parse(completed.provider()).expect("built-in provider"),
                    authentication_kind: completed.authentication_kind(),
                    display_name: name,
                    account_hint,
                    expires_at_unix: None,
                };
                let prepared = scope
                    .wait(
                        shared
                            .store
                            .prepare_creation(&scope.owner, registration, material),
                    )
                    .await?
                    .map_err(store_error)?;
                Ok(Mutation::Create(Box::new(prepared)))
            }
            EnrollmentTarget::Reconnect(expected) => {
                let prepared = scope
                    .wait(shared.store.prepare_replacement(
                        &scope.owner,
                        &expected,
                        material,
                        account_hint,
                    ))
                    .await?
                    .map_err(store_error)?;
                Ok(Mutation::Replace(Box::new(prepared)))
            }
            EnrollmentTarget::CreateGithubAccount => unreachable!("resolved above"),
        }
    }
    .await;
    let prepared = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            return Publication {
                outcome: Outcome::NotPublished,
                result: Err(error),
            };
        }
    };
    let github_create = completed.provider() == "github" && matches!(prepared, Mutation::Create(_));
    let result = publish(shared, scope, prepared).await;
    Publication {
        outcome: result.outcome,
        result: result
            .result
            .and_then(|metadata| metadata.ok_or(Error::PublicationUnknown))
            .map_err(|error| match error {
                // The singleton index rejected a concurrent second connection.
                Error::AlreadyExists if github_create => Error::GitHubAlreadyConnected,
                error => error,
            }),
    }
}

pub(super) async fn add_api_key(
    shared: &Shared,
    scope: &Scope,
    registration: CredentialRegistration,
    material: ProtectedValue,
) -> Result<CredentialMetadata, Error> {
    let prepared = scope
        .wait(
            shared
                .store
                .prepare_creation(&scope.owner, registration, &material),
        )
        .await?
        .map_err(store_error)?;
    drop(material);
    publish(shared, scope, Mutation::Create(Box::new(prepared)))
        .await
        .result?
        .ok_or(Error::PublicationUnknown)
}

pub(super) async fn add_registry(
    shared: &Shared,
    scope: &Scope,
    name: String,
    binding: codewire_access::StoredRegistryBinding,
    expires_at_unix: Option<u64>,
    material: ProtectedValue,
) -> Result<CredentialMetadata, Error> {
    let prepared = scope
        .wait(shared.store.prepare_registry_creation(
            &scope.owner,
            name,
            binding,
            expires_at_unix,
            &material,
        ))
        .await?
        .map_err(store_error)?;
    drop(material);
    publish(shared, scope, Mutation::Create(Box::new(prepared)))
        .await
        .result?
        .ok_or(Error::PublicationUnknown)
}

pub(super) async fn add_bound(
    shared: &Shared,
    scope: &Scope,
    name: String,
    binding: codewire_access::StoredBoundCredentialBinding,
    expires_at_unix: Option<u64>,
    material: ProtectedValue,
) -> Result<CredentialMetadata, Error> {
    let prepared = scope
        .wait(shared.store.prepare_bound_creation(
            &scope.owner,
            name,
            binding,
            expires_at_unix,
            &material,
        ))
        .await?
        .map_err(store_error)?;
    drop(material);
    publish(shared, scope, Mutation::Create(Box::new(prepared)))
        .await
        .result?
        .ok_or(Error::PublicationUnknown)
}

pub(super) async fn update_bound_metadata(
    shared: &Shared,
    scope: &Scope,
    id: CredentialId,
    revision: u64,
    name: String,
    binding: codewire_access::StoredBoundCredentialBinding,
    expires_at_unix: Option<Option<u64>>,
) -> Result<CredentialMetadata, Error> {
    publish(
        shared,
        scope,
        Mutation::UpdateBoundMetadata {
            id,
            revision,
            name,
            binding,
            expires_at_unix,
        },
    )
    .await
    .result?
    .ok_or(Error::PublicationUnknown)
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn update_bound_with_material(
    shared: &Shared,
    scope: &Scope,
    id: CredentialId,
    revision: u64,
    name: String,
    binding: codewire_access::StoredBoundCredentialBinding,
    expires_at_unix: Option<Option<u64>>,
    material: ProtectedValue,
) -> Result<CredentialMetadata, Error> {
    let expected = scope
        .wait(shared.store.record(&scope.owner, &id))
        .await?
        .map_err(store_error)?;
    if expected.metadata.revocation_generation != revision {
        return Err(Error::StaleRevision);
    }
    let prepared = scope
        .wait(shared.store.prepare_bound_update(
            &scope.owner,
            &expected,
            name,
            binding,
            expires_at_unix,
            &material,
        ))
        .await?
        .map_err(store_error)?;
    drop(material);
    publish(shared, scope, Mutation::Replace(Box::new(prepared)))
        .await
        .result?
        .ok_or(Error::PublicationUnknown)
}

pub(super) async fn rename(
    shared: &Shared,
    scope: &Scope,
    id: CredentialId,
    revision: u64,
    expected_name: String,
    name: String,
) -> Result<CredentialMetadata, Error> {
    publish(
        shared,
        scope,
        Mutation::Rename {
            id,
            revision,
            expected_name,
            name,
        },
    )
    .await
    .result?
    .ok_or(Error::PublicationUnknown)
}

pub(super) async fn rotate_api_key(
    shared: &Shared,
    scope: &Scope,
    id: CredentialId,
    revision: u64,
    material: ProtectedValue,
    expires_at_unix: Option<u64>,
) -> Result<CredentialMetadata, Error> {
    let expected = scope
        .wait(shared.store.record(&scope.owner, &id))
        .await?
        .map_err(store_error)?;
    if expected.metadata.revocation_generation != revision {
        return Err(Error::StaleRevision);
    }
    if expected.metadata.provider.as_str() == "bound"
        && expected.metadata.authentication_kind == CredentialAuthKind::AccessToken
    {
        if let Some(expiry) = expires_at_unix
            && expiry <= super::unix_now()?
        {
            return Err(Error::InvalidInput);
        }
        let parsed = expected
            .metadata
            .bound_binding
            .as_ref()
            .ok_or(Error::InvalidInput)?
            .parse(&codewire_access::ReservedHosts::default())
            .map_err(|_| Error::InvalidInput)?;
        parsed
            .validate_value(material.expose_secret())
            .map_err(|_| Error::InvalidInput)?;
    } else if expected.metadata.authentication_kind == CredentialAuthKind::ApiKey {
        super::validate_api_key(
            expected.metadata.provider.as_str(),
            &expected.metadata.display_name,
            material.expose_secret(),
            expires_at_unix,
        )?;
    } else {
        return Err(Error::InvalidInput);
    }
    let prepared = scope
        .wait(shared.store.prepare_api_key_replacement(
            &scope.owner,
            &expected,
            &material,
            expires_at_unix,
        ))
        .await?
        .map_err(store_error)?;
    drop(material);
    publish(shared, scope, Mutation::Replace(Box::new(prepared)))
        .await
        .result?
        .ok_or(Error::PublicationUnknown)
}

/// Create, or replace the exact named existing, Claude subscription token.
/// All protected-material work precedes the publication locks; replacement
/// is fenced on the observed generation again at publication.
pub(super) async fn add_claude_subscription_token(
    shared: &Shared,
    scope: &Scope,
    name: String,
    material: ProtectedValue,
    replacement: Option<(CredentialId, u64)>,
    expires_at_unix: u64,
) -> Result<CredentialMetadata, Error> {
    let mutation = match replacement {
        None => {
            let registration = CredentialRegistration {
                provider: ProviderId::parse("anthropic").expect("built-in provider"),
                authentication_kind: CredentialAuthKind::OAuth,
                display_name: name,
                account_hint: None,
                expires_at_unix: Some(expires_at_unix),
            };
            let prepared = scope
                .wait(
                    shared
                        .store
                        .prepare_creation(&scope.owner, registration, &material),
                )
                .await?
                .map_err(store_error)?;
            Mutation::Create(Box::new(prepared))
        }
        Some((id, revision)) => {
            let expected = scope
                .wait(shared.store.record(&scope.owner, &id))
                .await?
                .map_err(store_error)?;
            if expected.metadata.display_name != name
                || expected.metadata.provider.as_str() != "anthropic"
                || expected.metadata.authentication_kind != CredentialAuthKind::OAuth
            {
                return Err(Error::InvalidInput);
            }
            if expected.metadata.revocation_generation != revision {
                return Err(Error::StaleRevision);
            }
            let prepared = scope
                .wait(shared.store.prepare_subscription_token_replacement(
                    &scope.owner,
                    &expected,
                    &material,
                    expires_at_unix,
                ))
                .await?
                .map_err(store_error)?;
            Mutation::Replace(Box::new(prepared))
        }
    };
    drop(material);
    publish(shared, scope, mutation)
        .await
        .result?
        .ok_or(Error::PublicationUnknown)
}

pub(super) async fn add_ssh(
    shared: &Shared,
    scope: &Scope,
    name: String,
    expires_at_unix: Option<u64>,
    prepared: codewire_protected_store::ssh_material::PreparedSshCredential,
) -> Result<CredentialMetadata, Error> {
    let prepared = scope
        .wait(
            shared
                .store
                .prepare_ssh_creation(&scope.owner, name, expires_at_unix, prepared),
        )
        .await?
        .map_err(store_error)?;
    publish(shared, scope, Mutation::Create(Box::new(prepared)))
        .await
        .result?
        .ok_or(Error::PublicationUnknown)
}

pub(super) async fn lifecycle(
    shared: &Shared,
    scope: &Scope,
    id: CredentialId,
    revision: u64,
    delete: bool,
) -> Result<Option<CredentialMetadata>, Error> {
    let mutation = if delete {
        Mutation::Delete {
            id,
            revision,
            revoke_first: false,
            fence: None,
        }
    } else {
        Mutation::Revoke {
            id,
            revision,
            fence: None,
        }
    };
    publish(shared, scope, mutation).await.result
}

/// A revoke whose provider ask relies on `fence`; with `delete`, the same
/// transaction also deletes the credential (detaching unbound profiles), or
/// changes nothing when a bound Sandbox still selects it (#6211, #7263).
pub(super) async fn fenced_revoke(
    shared: &Shared,
    scope: &Scope,
    id: CredentialId,
    revision: u64,
    fence: Option<RevokeFence>,
    delete: bool,
) -> Result<Option<CredentialMetadata>, Error> {
    let mutation = if delete {
        Mutation::Delete {
            id,
            revision,
            revoke_first: true,
            fence,
        }
    } else {
        Mutation::Revoke {
            id,
            revision,
            fence,
        }
    };
    publish(shared, scope, mutation).await.result
}

async fn publish(
    shared: &Shared,
    scope: &Scope,
    mutation: Mutation,
) -> Publication<Option<CredentialMetadata>> {
    let replaced = match &mutation {
        Mutation::Replace(prepared) => {
            let (id, before, after) = prepared.replaces();
            Some((id.clone(), before, after))
        }
        _ => None,
    };
    let deadline = scope.deadline.min(Instant::now() + shared.mutation_timeout);
    let acquired = tokio::time::timeout_at(deadline, scope.wait(shared.pool.acquire())).await;
    let mut connection = match acquired {
        Ok(Ok(Ok(connection))) => connection,
        _ => {
            return Publication {
                outcome: Outcome::NotPublished,
                result: Err(Error::Unavailable),
            };
        }
    };
    let metadata;
    let transaction = {
        let prepared = tokio::time::timeout_at(
            deadline,
            prepare_publication(&mut connection, shared, scope, mutation, deadline),
        )
        .await;
        match prepared {
            Ok(Ok((transaction, committed_metadata))) => {
                metadata = committed_metadata;
                transaction
            }
            result => {
                let error = Err(match result {
                    Ok(Err(error)) => error,
                    _ => Error::Unavailable,
                });
                // SQLx 0.8.6 close_hard() flushes its buffered stream. Do not
                // use it here: a cancelled transaction may have queued
                // ROLLBACK before COMMIT was issued. Detach and drop the raw
                // connection/socket without returning it to the pool or
                // flushing more SQL.
                drop(result);
                drop(connection.detach());
                return Publication {
                    outcome: Outcome::NotPublished,
                    result: error,
                };
            }
        }
    };

    // COMMIT is irrevocable. Everything above remains bounded by the mutation
    // deadline, but dropping this future after issuing COMMIT cannot turn an
    // in-flight server result into a safe rollback. Keep the owned worker and
    // connection alive until PostgreSQL returns a terminal commit result.
    let result = transaction.commit().await;
    if let Some(replaced) = &replaced {
        log_replaced(
            replaced,
            if result.is_ok() {
                "committed"
            } else {
                "unknown"
            },
        );
    }
    match result {
        Ok(()) => Publication {
            outcome: Outcome::Published,
            result: Ok(metadata),
        },
        Err(_) => {
            // SQLx 0.8.6 close_hard() flushes its buffered stream. Do not use
            // it here: a cancelled transaction may have queued COMMIT/ROLLBACK.
            // Detach and drop the raw connection/socket without returning it
            // to the pool or flushing more SQL. This relinquishes local
            // ownership, not an already-issued server COMMIT: PostgreSQL
            // disables statement_timeout before commit processing, and its
            // idle timeout does not apply to an active deferred trigger.
            // The server may still commit after this socket has been dropped.
            drop(connection.detach());
            Publication {
                outcome: Outcome::Unknown,
                result: Err(Error::PublicationUnknown),
            }
        }
    }
}

/// An owner's reconnect or rotation moves the generations outside the refresh
/// journal: one line names the credential and its generations before and
/// after, and never a value (#4909). An unknown COMMIT may have replaced it.
fn log_replaced(
    (id, before, after): &(CredentialId, CredentialVersion, CredentialVersion),
    outcome: &'static str,
) {
    tracing::info!(
        credential_id = id.as_str(),
        outcome,
        material_generation = before.material_generation,
        revocation_generation = before.revocation_generation,
        material_generation_after = after.material_generation,
        revocation_generation_after = after.revocation_generation,
        "credential material replaced"
    );
}

async fn prepare_publication<'connection>(
    connection: &'connection mut PgConnection,
    shared: &Shared,
    scope: &Scope,
    mutation: Mutation,
    deadline: Instant,
) -> Result<
    (
        Transaction<'connection, Postgres>,
        Option<CredentialMetadata>,
    ),
    Error,
> {
    // Borrow from our connection, not pool.begin(): the driver retains the
    // exact connection after a cancelled query/COMMIT future is dropped.
    let mut tx = connection.begin().await.map_err(|_| Error::Unavailable)?;
    let applied = async {
        scope.check()?;
        scope
            .authority
            .lock_for_publication(&mut tx)
            .await
            .map_err(authority_error)?;
        apply(shared, scope, &mut tx, mutation).await
    }
    .await;
    let metadata = match applied {
        Ok(metadata) => metadata,
        Err(error) => {
            let _ = tx.rollback().await;
            return Err(error);
        }
    };
    // There is no await between these final original-authority checks and
    // issuing COMMIT. A cancellation after issuance cannot uncommit it.
    let admitted = scope.check().and_then(|()| {
        if Instant::now() >= deadline {
            return Err(Error::Expired);
        }
        Ok(())
    });
    if let Err(error) = admitted {
        let _ = tx.rollback().await;
        return Err(error);
    }
    Ok((tx, metadata))
}

async fn apply(
    shared: &Shared,
    scope: &Scope,
    tx: &mut Transaction<'_, Postgres>,
    mutation: Mutation,
) -> Result<Option<CredentialMetadata>, Error> {
    match mutation {
        Mutation::Create(prepared) => shared
            .store
            .create_prepared_in(tx, &scope.owner, *prepared)
            .await
            .map(|record| Some(record.metadata))
            .map_err(store_error),
        Mutation::Replace(prepared) => shared
            .store
            .replace_prepared_in(tx, &scope.owner, *prepared)
            .await
            .map(|record| Some(record.metadata))
            .map_err(store_error),
        Mutation::Rename {
            id,
            revision,
            expected_name,
            name,
        } => shared
            .store
            .rename_in(tx, &scope.owner, &id, revision, &expected_name, name)
            .await
            .map(|record| Some(record.metadata))
            .map_err(store_error),
        Mutation::UpdateBoundMetadata {
            id,
            revision,
            name,
            binding,
            expires_at_unix,
        } => shared
            .store
            .update_bound_metadata_in(
                tx,
                &scope.owner,
                &id,
                revision,
                name,
                binding,
                expires_at_unix,
            )
            .await
            .map(|record| Some(record.metadata))
            .map_err(store_error),
        Mutation::Revoke {
            id,
            revision,
            fence,
        } => {
            let record = shared
                .store
                .record_for_update_in(tx, &scope.owner, &id)
                .await
                .map_err(store_error)?;
            if record.metadata.revocation_generation != revision {
                return Err(Error::StaleRevision);
            }
            check_fence(shared, tx, &id, fence.as_ref()).await?;
            shared
                .store
                .revoke_in(tx, &scope.owner, &id, record.version)
                .await
                .map(|record| Some(record.metadata))
                .map_err(store_error)
        }
        Mutation::Delete {
            id,
            revision,
            revoke_first,
            fence,
        } => {
            shared
                .store
                .lock_owner_profiles_for_delete_in(tx, &scope.owner)
                .await
                .map_err(store_error)?;
            let record = shared
                .store
                .record_for_update_in(tx, &scope.owner, &id)
                .await
                .map_err(store_error)?;
            if record.metadata.revocation_generation != revision {
                return Err(Error::StaleRevision);
            }
            let github = record.metadata.provider.as_str() == "github"
                && record.metadata.authentication_kind == CredentialAuthKind::OAuth;
            let version = if record.metadata.status == CredentialStatus::Revoked {
                record.version
            } else if github || revoke_first {
                // GitHub is one account-level connection with no user-visible
                // revoke step. Revoke and forget it in this same fenced
                // transaction; profiles are unchanged and include it again on reconnect.
                // Any other credential is revoked here only when asked to
                // (#6211). Deleting detaches it from current profile revisions
                // atomically, even when Sandboxes still reference an earlier
                // revision (#7263, #7819).
                check_fence(shared, tx, &id, fence.as_ref()).await?;
                shared
                    .store
                    .revoke_in(tx, &scope.owner, &id, record.version)
                    .await
                    .map_err(store_error)?
                    .version
            } else {
                return Err(Error::MustBeRevoked);
            };
            shared
                .store
                .delete_revoked_after_profile_lock_in(tx, &scope.owner, &id, version)
                .await
                .map_err(store_error)?;
            Ok(None)
        }
    }
}

/// Under the row lock every refresh transition also takes, so the answer
/// holds until this transaction commits.
async fn check_fence(
    shared: &Shared,
    tx: &mut Transaction<'_, Postgres>,
    id: &CredentialId,
    fence: Option<&RevokeFence>,
) -> Result<(), Error> {
    if let Some(fence) = fence {
        let held = shared
            .store
            .holds_revocation_fence_in(tx, id, fence.attempt_id)
            .await
            .map_err(store_error)?;
        fence.held.store(held, Ordering::SeqCst);
    }
    Ok(())
}
