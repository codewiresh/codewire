//! Admitting one organization mutation lease: the organization must be active,
//! and a runtime dispatch records this process as its owner (#4523).

use sqlx::{Executor, FromRow, Postgres, Transaction};
use time::PrimitiveDateTime;
use uuid::Uuid;

use super::{OrganizationMutationClass, OrganizationMutationLease, state_conflict};
use crate::error::AppError;

#[derive(Debug, FromRow)]
struct AdmittedLeaseRow {
    deletion_state: String,
    id: Option<String>,
    organization_id: Option<String>,
    mutation_class: Option<String>,
    state: Option<String>,
    admitted_at: Option<PrimitiveDateTime>,
    deadline_at: Option<PrimitiveDateTime>,
    released_at: Option<PrimitiveDateTime>,
    resolution_required_at: Option<PrimitiveDateTime>,
    resolved_at: Option<PrimitiveDateTime>,
    recovery_code: Option<String>,
    updated_at: Option<PrimitiveDateTime>,
    environment_id: Option<String>,
}

pub(super) async fn admit_mutation_lease_in(
    tx: &mut Transaction<'_, Postgres>,
    organization_id: &str,
    mutation_class: OrganizationMutationClass,
    environment_id: Option<&str>,
) -> Result<OrganizationMutationLease, AppError> {
    admit_mutation_lease_on(&mut **tx, organization_id, mutation_class, environment_id).await
}

/// Admits one organization mutation lease in a single Postgres statement.
///
/// `FOR SHARE` on `organizations` is mutually exclusive with organization
/// deletion's `FOR UPDATE` fence while letting concurrent runtime dispatches
/// in the same organization proceed in parallel (#7140). Under `READ COMMITTED`
/// EvalPlanQual, if a concurrent organization deletion updates `deletion_state`
/// and commits while `locked_org` is waiting on `FOR SHARE`, `locked_org`
/// re-reads the committed `'deleting'` row so `inserted` writes zero rows and
/// the caller receives `409 Conflict`.
pub(super) async fn admit_mutation_lease_on<'e, E>(
    executor: E,
    organization_id: &str,
    mutation_class: OrganizationMutationClass,
    environment_id: Option<&str>,
) -> Result<OrganizationMutationLease, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let lease_id = format!("organization-mutation/{}", Uuid::new_v4());
    let row: Option<AdmittedLeaseRow> = sqlx::query_as(
        r#"WITH locked_org AS (
               SELECT id, deletion_state
                 FROM organizations
                WHERE id = $1
                  FOR SHARE
           ),
           inserted AS (
               INSERT INTO organization_mutation_leases
                   (id, organization_id, mutation_class, deadline_at, environment_id, owner_incarnation)
               SELECT $2, lo.id, $3, NOW() + ($4 * INTERVAL '1 second'), $5, $6
                 FROM locked_org lo
                WHERE lo.deletion_state = 'active'
               RETURNING id, organization_id, mutation_class, state, admitted_at, deadline_at,
                         released_at, resolution_required_at, resolved_at, recovery_code,
                         updated_at, environment_id
           )
           SELECT lo.deletion_state,
                  i.id,
                  i.organization_id,
                  i.mutation_class,
                  i.state,
                  i.admitted_at,
                  i.deadline_at,
                  i.released_at,
                  i.resolution_required_at,
                  i.resolved_at,
                  i.recovery_code,
                  i.updated_at,
                  i.environment_id
             FROM locked_org lo
             LEFT JOIN inserted i ON true"#,
    )
    .bind(organization_id)
    .bind(&lease_id)
    .bind(mutation_class.as_str())
    .bind(mutation_class.deadline_seconds())
    .bind(environment_id)
    // Only runtime dispatches are acted for by this process alone (#4523).
    .bind(
        (mutation_class == OrganizationMutationClass::EnvironmentRuntimeDispatch)
            .then(crate::lease_owner::incarnation)
            .flatten(),
    )
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)?;

    let Some(row) = row else {
        return Err(AppError::NotFound("organization not found".into()));
    };

    match row.deletion_state.as_str() {
        "active" => Ok(OrganizationMutationLease {
            id: row.id.ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "organization mutation lease insert returned no id for {organization_id}"
                ))
            })?,
            organization_id: row.organization_id.ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "organization mutation lease insert returned no organization_id for {organization_id}"
                ))
            })?,
            mutation_class: row.mutation_class.ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "organization mutation lease insert returned no mutation_class for {organization_id}"
                ))
            })?,
            state: row.state.ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "organization mutation lease insert returned no state for {organization_id}"
                ))
            })?,
            admitted_at: row.admitted_at.ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "organization mutation lease insert returned no admitted_at for {organization_id}"
                ))
            })?,
            deadline_at: row.deadline_at.ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "organization mutation lease insert returned no deadline_at for {organization_id}"
                ))
            })?,
            released_at: row.released_at,
            resolution_required_at: row.resolution_required_at,
            resolved_at: row.resolved_at,
            recovery_code: row.recovery_code,
            updated_at: row.updated_at.ok_or_else(|| {
                AppError::Internal(anyhow::anyhow!(
                    "organization mutation lease insert returned no updated_at for {organization_id}"
                ))
            })?,
            environment_id: row.environment_id,
        }),
        "deleting" | "delete_failed" => Err(state_conflict("organization deletion is in progress")),
        _ => Err(AppError::Internal(anyhow::anyhow!(
            "organization {organization_id} has an unknown deletion state"
        ))),
    }
}

#[derive(Debug, FromRow)]
struct AdmittedEnvLeaseRow {
    deletion_state: String,
    env_found: bool,
    env_mutable: Option<bool>,
    id: Option<String>,
    organization_id: Option<String>,
    mutation_class: Option<String>,
    state: Option<String>,
    admitted_at: Option<PrimitiveDateTime>,
    deadline_at: Option<PrimitiveDateTime>,
    released_at: Option<PrimitiveDateTime>,
    resolution_required_at: Option<PrimitiveDateTime>,
    resolved_at: Option<PrimitiveDateTime>,
    recovery_code: Option<String>,
    updated_at: Option<PrimitiveDateTime>,
    environment_id: Option<String>,
}

/// Admits one environment-scoped runtime dispatch lease in a single Postgres
/// statement.
///
/// Locks `organizations` (`FOR SHARE`) and the target `environments` row
/// (`FOR SHARE`) in the same `organizations -> environments` order as external
/// cleanup completion (`organizations FOR SHARE` + `environments FOR UPDATE`).
/// That orders admission and cleanup strictly per environment without forcing
/// external cleanup to take `organizations FOR UPDATE` and block unrelated
/// same-organization creates or audit/session inserts (#7140).
pub(super) async fn admit_environment_runtime_mutation_lease_on<'e, E>(
    executor: E,
    organization_id: &str,
    environment_id: &str,
) -> Result<OrganizationMutationLease, AppError>
where
    E: Executor<'e, Database = Postgres>,
{
    let lease_id = format!("organization-mutation/{}", Uuid::new_v4());
    let mutation_class = OrganizationMutationClass::EnvironmentRuntimeDispatch;
    let row: Option<AdmittedEnvLeaseRow> = sqlx::query_as(
        r#"WITH locked_org AS MATERIALIZED (
               SELECT id, deletion_state
                 FROM organizations
                WHERE id = $1
                  FOR SHARE
           ),
           locked_env AS MATERIALIZED (
               SELECT id,
                      (state NOT IN ('destroying', 'destroyed')
                       AND desired_state <> 'destroyed'
                       AND external_cleanup_completed_at IS NULL) AS mutable
                 FROM environments
                WHERE id = $5
                  AND org_id = $1
                  AND EXISTS (SELECT 1 FROM locked_org WHERE deletion_state = 'active')
                  FOR SHARE
           ),
           inserted AS (
               INSERT INTO organization_mutation_leases
                   (id, organization_id, mutation_class, deadline_at, environment_id, owner_incarnation)
               SELECT $2, lo.id, $3, NOW() + ($4 * INTERVAL '1 second'), le.id, $6
                 FROM locked_org lo
                 JOIN locked_env le ON true
                WHERE lo.deletion_state = 'active'
                  AND le.mutable
               RETURNING id, organization_id, mutation_class, state, admitted_at, deadline_at,
                         released_at, resolution_required_at, resolved_at, recovery_code,
                         updated_at, environment_id
           )
           SELECT lo.deletion_state,
                  (le.id IS NOT NULL) AS env_found,
                  le.mutable AS env_mutable,
                  i.id,
                  i.organization_id,
                  i.mutation_class,
                  i.state,
                  i.admitted_at,
                  i.deadline_at,
                  i.released_at,
                  i.resolution_required_at,
                  i.resolved_at,
                  i.recovery_code,
                  i.updated_at,
                  i.environment_id
             FROM locked_org lo
             LEFT JOIN locked_env le ON true
             LEFT JOIN inserted i ON true"#,
    )
    .bind(organization_id)
    .bind(&lease_id)
    .bind(mutation_class.as_str())
    .bind(mutation_class.deadline_seconds())
    .bind(environment_id)
    .bind(crate::lease_owner::incarnation())
    .fetch_optional(executor)
    .await
    .map_err(AppError::from)?;

    let Some(row) = row else {
        return Err(AppError::NotFound("organization not found".into()));
    };

    match row.deletion_state.as_str() {
        "active" => {}
        "deleting" | "delete_failed" => {
            return Err(state_conflict("organization deletion is in progress"));
        }
        _ => {
            return Err(AppError::Internal(anyhow::anyhow!(
                "organization {organization_id} has an unknown deletion state"
            )));
        }
    }

    if !row.env_found {
        return Err(AppError::NotFound("environment not found".into()));
    }
    if row.env_mutable != Some(true) {
        return Err(AppError::Conflict(
            "environment destruction is in progress".into(),
        ));
    }

    Ok(OrganizationMutationLease {
        id: row.id.ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
                "environment runtime lease insert returned no id for {organization_id}/{environment_id}"
            ))
        })?,
        organization_id: row.organization_id.ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
                "environment runtime lease insert returned no organization_id for {organization_id}/{environment_id}"
            ))
        })?,
        mutation_class: row.mutation_class.ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
                "environment runtime lease insert returned no mutation_class for {organization_id}/{environment_id}"
            ))
        })?,
        state: row.state.ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
                "environment runtime lease insert returned no state for {organization_id}/{environment_id}"
            ))
        })?,
        admitted_at: row.admitted_at.ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
                "environment runtime lease insert returned no admitted_at for {organization_id}/{environment_id}"
            ))
        })?,
        deadline_at: row.deadline_at.ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
                "environment runtime lease insert returned no deadline_at for {organization_id}/{environment_id}"
            ))
        })?,
        released_at: row.released_at,
        resolution_required_at: row.resolution_required_at,
        resolved_at: row.resolved_at,
        recovery_code: row.recovery_code,
        updated_at: row.updated_at.ok_or_else(|| {
            AppError::Internal(anyhow::anyhow!(
                "environment runtime lease insert returned no updated_at for {organization_id}/{environment_id}"
            ))
        })?,
        environment_id: row.environment_id,
    })
}
