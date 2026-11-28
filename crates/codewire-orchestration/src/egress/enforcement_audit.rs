//! What cw-egress reports it enforces, in a Sandbox's audit log (#6189;
//! SPEC.md "Sandbox audit log", `policy`): the revision it now enforces, or
//! that it failed closed, each when it changed, by the platform. A report
//! that repeats the last state, as every few minutes' refresh does, records
//! nothing.

use sqlx::{Connection as _, PgConnection};

use crate::audit::{self, Actor, Event, Policy, What};

/// The prior enforcement row read under `FOR UPDATE`.
#[derive(Debug, PartialEq, Eq, sqlx::FromRow)]
pub(super) struct PreviousState {
    pub(super) state: String,
    pub(super) revision: Option<i32>,
    pub(super) digest: Option<Vec<u8>>,
    pub(super) detail: String,
}

/// The state a report leaves, as `sandbox_egress_enforcement` stores it.
pub(super) struct Reported<'a> {
    pub(super) state: &'a str,
    pub(super) revision: Option<i32>,
    pub(super) digest: Option<&'a [u8]>,
    pub(super) detail: &'a str,
}

/// Records a change from `previous` to `now` for the environment `pod_uid`
/// is bound to, in a savepoint of the caller's transaction, so a write that
/// fails is logged and never costs the report.
pub(super) async fn record_change(
    connection: &mut PgConnection,
    pod_uid: &str,
    previous: Option<PreviousState>,
    now: &Reported<'_>,
) {
    if previous.as_ref().is_some_and(|prev| {
        prev.state == now.state
            && prev.revision == now.revision
            && prev.digest.as_deref() == now.digest
            && prev.detail == now.detail
    }) {
        return;
    }
    let what = match now.state {
        "enforced" => None,
        "failed_closed" => Some(What::Policy(Policy::FailedClosed {
            failure_code: now.detail.to_owned(),
        })),
        _ => return,
    };
    let result = async {
        let mut savepoint = connection.begin().await?;
        let binding: Option<(String, String)> = sqlx::query_as(
            "SELECT w.environment_id, e.org_id FROM sandbox_workspace_bindings w \
             JOIN environments e ON e.id = w.environment_id \
             WHERE w.pod_uid = $1 AND w.released_at IS NULL",
        )
        .bind(pod_uid)
        .fetch_optional(&mut *savepoint)
        .await?;
        let Some((environment_id, org_id)) = binding else {
            return Ok::<_, audit::AuditError>(());
        };
        let what = match what {
            Some(what) => what,
            None => {
                let view = crate::api::network_policies::environment_policy_in(
                    &mut savepoint,
                    &environment_id,
                )
                .await
                .map_err(|error| sqlx::Error::Protocol(error.to_string()))?;
                What::Policy(Policy::Enforcing {
                    policy: view.name,
                    revision: now
                        .revision
                        .and_then(|revision| u32::try_from(revision).ok())
                        .unwrap_or(0),
                })
            }
        };
        let event = Event::once(
            org_id,
            environment_id,
            Actor::Platform,
            chrono::Utc::now(),
            what,
        );
        audit::record(&mut savepoint, &event).await?;
        savepoint.commit().await?;
        Ok(())
    }
    .await;
    if let Err(error) = result {
        tracing::warn!(%error, pod_uid, "audit log: recording an enforcement change failed");
    }
}

#[cfg(test)]
mod database_tests;
