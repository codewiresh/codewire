//! The Sandbox audit log (#6189; SPEC.md "Sandbox audit log"): what happened
//! to each hosted Sandbox and through it, kept 90 days. This module is its
//! only writer; the recorders across orchestration call [`record`] and
//! [`open_session`], and the leader's `audit-log` loop keeps the partitions,
//! moves what is finished and expires what is old.

mod actor;
pub mod allowed_since;
pub mod batch;
mod bound;
mod event;
pub mod store;

pub use actor::{actor, api_key_actor};
pub use batch::{
    AuditBatchWriter, enqueue_or_record, global_batch_writer, install_global_batch_writer,
};
pub use bound::SUBJECT_BOUND;
pub use event::{
    Actor, Credentials, Kind, Lifecycle, PlatformReason, Policy, Protocol, Refusal,
    RefusalOverflow, RefusalSource, Role, Size, Surface, What,
};
pub use store::{
    AuditError, Event, OpenSession, close_session, close_session_by_key, open_session,
    open_session_with_key, record,
};

#[cfg(test)]
mod bound_database_tests;
#[cfg(test)]
mod event_tests;
#[cfg(test)]
mod store_database_tests;

use std::time::Duration;

/// Records what the platform did to environment `environment_id`, under its
/// organization: an action of the platform's own, such as an idle stop. A
/// write that fails is logged; the action stands.
pub async fn record_platform(pool: &sqlx::PgPool, environment_id: &str, what: What) {
    let result = async {
        let mut connection = pool.acquire().await?;
        let org_id: Option<String> =
            sqlx::query_scalar("SELECT org_id FROM environments WHERE id = $1")
                .bind(environment_id)
                .fetch_optional(&mut *connection)
                .await?;
        let Some(org_id) = org_id else {
            return Ok::<_, AuditError>(());
        };
        let event = Event::once(
            org_id,
            environment_id,
            Actor::Platform,
            time::OffsetDateTime::now_utc(),
            what,
        );
        record(&mut connection, &event).await
    }
    .await;
    if let Err(error) = result {
        tracing::warn!(%error, environment_id, "audit log: recording a platform action failed");
    }
}

/// How long events are kept.
pub const RETENTION: Duration = Duration::from_secs(90 * 24 * 60 * 60);
