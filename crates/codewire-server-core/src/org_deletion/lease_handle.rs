use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use futures::FutureExt;
use sqlx::PgPool;

use super::{
    OrganizationMutationClass, OrganizationMutationLease, OrganizationRuntimeMutationError,
    RuntimeMutationOutcome, acquire_organization_mutation_lease,
    mark_organization_mutation_resolution_required, release_organization_mutation_lease,
    run_owned_runtime_mutation,
};
use crate::error::AppError;

/// Shared handle to an active [`OrganizationMutationLease`] allowing an
/// operation to fold lease release into its own final-state database commit
/// (for example TX3 on inline direct warm create) while keeping
/// [`run_organization_runtime_mutation_with_lease`] responsible for releasing
/// or marking `resolution_required` on every error, timeout, drop, or panic.
pub struct OrganizationMutationLeaseHandle {
    lease_id: String,
    released_atomically: AtomicBool,
}

impl OrganizationMutationLeaseHandle {
    pub(super) fn new(lease_id: String) -> Self {
        Self {
            lease_id,
            released_atomically: AtomicBool::new(false),
        }
    }

    /// Returns the durable `organization_mutation_leases.id` owned by this
    /// runtime mutation.
    pub fn lease_id(&self) -> &str {
        &self.lease_id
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
pub async fn run_organization_runtime_mutation_with_lease<T, F, Fut>(
    pool: &PgPool,
    organization_id: &str,
    operation: F,
) -> Result<T, AppError>
where
    F: FnOnce(Arc<OrganizationMutationLeaseHandle>) -> Fut + Send + 'static,
    Fut: Future<Output = Result<T, OrganizationRuntimeMutationError>> + Send + 'static,
    T: Send + 'static,
{
    let pool = pool.clone();
    let organization_id = organization_id.to_owned();
    run_owned_runtime_mutation(async move {
        let lease = acquire_organization_mutation_lease(
            &pool,
            &organization_id,
            OrganizationMutationClass::EnvironmentRuntimeDispatch,
        )
        .await?;
        let handle = Arc::new(OrganizationMutationLeaseHandle::new(lease.id.clone()));
        finish_organization_runtime_mutation_with_handle(
            &pool,
            lease,
            Arc::clone(&handle),
            operation(handle),
        )
        .await
    })
    .await
}

async fn finish_organization_runtime_mutation_with_handle<T, F>(
    pool: &PgPool,
    lease: OrganizationMutationLease,
    handle: Arc<OrganizationMutationLeaseHandle>,
    operation: F,
) -> Result<T, AppError>
where
    F: Future<Output = Result<T, OrganizationRuntimeMutationError>>,
{
    settle_runtime_mutation_with_handle(pool, lease, handle, async move {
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
    lease: OrganizationMutationLease,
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
            if !handle.is_released_atomically() {
                release_organization_mutation_lease(pool, &lease.id).await?;
            }
            Ok(value)
        }
        Ok(RuntimeMutationOutcome {
            value,
            resolution_code: Some(code),
        }) => {
            if !handle.is_released_atomically() {
                mark_organization_mutation_resolution_required(pool, &lease.id, code).await?;
            }
            Ok(value)
        }
        Err(_panic) => {
            if handle.is_released_atomically() {
                tracing::error!(
                    lease_id = %lease.id,
                    "environment runtime dispatch panicked after atomic lease release"
                );
            } else {
                tracing::error!(
                    lease_id = %lease.id,
                    "environment runtime dispatch panicked; lease requires resolution"
                );
                mark_organization_mutation_resolution_required(
                    pool,
                    &lease.id,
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
