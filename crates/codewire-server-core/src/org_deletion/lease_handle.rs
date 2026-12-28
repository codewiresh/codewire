use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::FutureExt;
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    OrganizationMutationClass, OrganizationRuntimeMutationError, RuntimeMutationOutcome,
    acquire_organization_mutation_lease, mark_organization_mutation_resolution_required,
    release_organization_mutation_lease, run_owned_runtime_mutation,
};
use crate::error::AppError;

/// Shared handle to an active [`OrganizationMutationLease`] allowing an
/// operation to fold lease admission into its initial create transaction and/or
/// lease release into its final-state database commit (for example TX1 and TX3
/// on inline direct warm create) while keeping the owner task responsible for
/// releasing or marking `resolution_required` on every error, timeout, drop,
/// or panic.
pub struct OrganizationMutationLeaseHandle {
    lease_id: String,
    admitted: AtomicBool,
    released_atomically: AtomicBool,
}

impl OrganizationMutationLeaseHandle {
    pub(super) fn new(lease_id: String) -> Self {
        Self {
            lease_id,
            admitted: AtomicBool::new(true),
            released_atomically: AtomicBool::new(false),
        }
    }

    pub(super) fn new_deferred() -> Self {
        Self {
            lease_id: format!("organization-mutation/{}", Uuid::new_v4()),
            admitted: AtomicBool::new(false),
            released_atomically: AtomicBool::new(false),
        }
    }

    /// Returns the durable `organization_mutation_leases.id` owned by this
    /// runtime mutation.
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Deadline window in seconds for an `environment_runtime_dispatch` lease
    /// folded directly into the caller's create transaction.
    pub fn deadline_seconds(&self) -> i64 {
        OrganizationMutationClass::EnvironmentRuntimeDispatch.deadline_seconds()
    }

    /// Owner incarnation recorded on an `environment_runtime_dispatch` lease
    /// folded directly into the caller's create transaction (#4523).
    pub fn owner_incarnation(&self) -> Option<i64> {
        crate::lease_owner::incarnation()
    }

    /// Records that the caller is committing (or has committed) an
    /// `INSERT INTO organization_mutation_leases` for [`Self::lease_id`].
    /// Must be called immediately before committing the admitting transaction
    /// so an ambiguous commit error still triggers best-effort settlement.
    pub fn mark_admitted(&self) {
        self.admitted.store(true, Ordering::Release);
    }

    /// Whether an `organization_mutation_leases` row may have been committed
    /// for [`Self::lease_id`].
    pub fn is_admitted(&self) -> bool {
        self.admitted.load(Ordering::Acquire)
    }

    /// Records that the caller's transaction committed
    /// `UPDATE organization_mutation_leases SET state = 'released' ... WHERE id = $1 AND state = 'active'`.
    /// Must only be called after the committing transaction has succeeded.
    pub fn mark_released_atomically(&self) {
        self.released_atomically.store(true, Ordering::Release);
    }

    /// Whether the lease was already transitioned `'active' -> 'released'`
    /// inside a committed operation transaction.
    pub fn is_released_atomically(&self) -> bool {
        self.released_atomically.load(Ordering::Acquire)
    }
}

/// Like [`super::run_organization_runtime_mutation`], passing a handle to the
/// acquired [`OrganizationMutationLease`] so the operation may atomically fold
/// the `'active' -> 'released'` update into its own final-state transaction.
///
/// If the operation returns without marking the handle released (including on
/// any error, timeout, rollback, or dropped caller), the owner task still
/// releases the lease or records `resolution_required` exactly as
/// [`super::run_organization_runtime_mutation`] does.
pub fn run_organization_runtime_mutation_with_lease<T, F, Fut>(
    pool: &PgPool,
    organization_id: &str,
    operation: F,
) -> impl Future<Output = Result<T, AppError>> + Send + 'static + use<T, F, Fut>
where
    F: FnOnce(Arc<OrganizationMutationLeaseHandle>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, OrganizationRuntimeMutationError>> + Send + 'static,
    T: Send + 'static,
{
    let pool = pool.clone();
    let organization_id = organization_id.to_owned();
    async move {
        let owner = Box::pin(async move {
            let lease = acquire_organization_mutation_lease(
                &pool,
                &organization_id,
                OrganizationMutationClass::EnvironmentRuntimeDispatch,
            )
            .await?;
            let handle = Arc::new(OrganizationMutationLeaseHandle::new(lease.id.clone()));
            let op = Box::pin(operation(Arc::clone(&handle)));
            finish_organization_runtime_mutation_with_handle(&pool, lease.id, handle, op).await
        });
        run_owned_runtime_mutation(owner).await
    }
}

/// Like [`run_organization_runtime_mutation_with_lease`], but lets the
/// operation fold the `INSERT INTO organization_mutation_leases` (with its
/// newly created `environment_id`) directly into its initial transaction
/// instead of taking an extra pre-create `organizations FOR SHARE` transaction
/// with `environment_id = NULL` (#7140).
///
/// The owner task is spawned before the operation starts, so a dropped caller
/// still completes and settles any lease once [`OrganizationMutationLeaseHandle::mark_admitted`]
/// has been called. If the operation fails before admitting a lease, settlement
/// is a zero-query no-op.
pub fn run_deferred_organization_runtime_mutation_with_lease<T, F, Fut>(
    pool: &PgPool,
    operation: F,
) -> impl Future<Output = Result<T, AppError>> + Send + 'static + use<T, F, Fut>
where
    F: FnOnce(Arc<OrganizationMutationLeaseHandle>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, OrganizationRuntimeMutationError>> + Send + 'static,
    T: Send + 'static,
{
    let pool = pool.clone();
    async move {
        let owner = Box::pin(async move {
            let handle = Arc::new(OrganizationMutationLeaseHandle::new_deferred());
            let lease_id = handle.lease_id().to_owned();
            let op = Box::pin(operation(Arc::clone(&handle)));
            finish_organization_runtime_mutation_with_handle(&pool, lease_id, handle, op).await
        });
        run_owned_runtime_mutation(owner).await
    }
}

async fn finish_organization_runtime_mutation_with_handle<T, F>(
    pool: &PgPool,
    lease_id: String,
    handle: Arc<OrganizationMutationLeaseHandle>,
    operation: F,
) -> Result<T, AppError>
where
    F: Future<Output = Result<T, OrganizationRuntimeMutationError>>,
{
    settle_runtime_mutation_with_handle(pool, &lease_id, handle, async move {
        match tokio::time::timeout(Duration::from_secs(60), operation).await {
            Ok(Ok(value)) => RuntimeMutationOutcome::release(Ok(value)),
            Ok(Err(OrganizationRuntimeMutationError::Known(error))) => {
                RuntimeMutationOutcome::release(Err(error))
            }
            Ok(Err(OrganizationRuntimeMutationError::Ambiguous(error))) => {
                RuntimeMutationOutcome::resolution_required(
                    "environment_runtime_dispatch_ambiguous",
                    Err(error),
                )
            }
            Err(_) => RuntimeMutationOutcome::resolution_required(
                "environment_runtime_dispatch_timeout",
                Err(AppError::InternalMsg(
                    "environment runtime dispatch timed out".into(),
                )),
            ),
        }
    })
    .await?
}

async fn settle_runtime_mutation_with_handle<T, F>(
    pool: &PgPool,
    lease_id: &str,
    handle: Arc<OrganizationMutationLeaseHandle>,
    operation: F,
) -> Result<T, AppError>
where
    F: Future<Output = RuntimeMutationOutcome<T>>,
{
    match AssertUnwindSafe(operation).catch_unwind().await {
        Ok(RuntimeMutationOutcome {
            value,
            resolution_code: None,
        }) => {
            if handle.is_admitted() && !handle.is_released_atomically() {
                release_organization_mutation_lease(pool, lease_id).await?;
            }
            Ok(value)
        }
        Ok(RuntimeMutationOutcome {
            value,
            resolution_code: Some(code),
        }) => {
            if handle.is_admitted() && !handle.is_released_atomically() {
                mark_organization_mutation_resolution_required(pool, lease_id, code).await?;
            }
            Ok(value)
        }
        Err(_panic) => {
            if !handle.is_admitted() {
                tracing::error!(
                    lease_id = %lease_id,
                    "environment runtime dispatch panicked before admitting lease"
                );
            } else if handle.is_released_atomically() {
                tracing::error!(
                    lease_id = %lease_id,
                    "environment runtime dispatch panicked after atomic lease release"
                );
            } else {
                tracing::error!(
                    lease_id = %lease_id,
                    "environment runtime dispatch panicked; lease requires resolution"
                );
                mark_organization_mutation_resolution_required(
                    pool,
                    lease_id,
                    "environment_runtime_dispatch_panicked",
                )
                .await?;
            }
            Err(AppError::InternalMsg(
                "environment runtime dispatch failed".into(),
            ))
        }
    }
}
