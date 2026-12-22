//! Structured `sandbox.migrated` audit event recording (#8021).

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::PgPool;
use time::OffsetDateTime;
use uuid::Uuid;

/// Action name recorded in `audit_logs` for every cross-node Sandbox migration
/// attempt (succeeded, rolled back, or aborted).
pub const SANDBOX_MIGRATED_AUDIT_ACTION: &str = "sandbox.migrated";

/// Final outcome of a Phase 1 cross-node Sandbox migration attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MigrationOutcome {
    Succeeded,
    RolledBack,
    Aborted,
}

impl MigrationOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::RolledBack => "rolled_back",
            Self::Aborted => "aborted",
        }
    }

    pub const fn audit_severity(self) -> &'static str {
        match self {
            Self::Succeeded => "info",
            Self::RolledBack | Self::Aborted => "warning",
        }
    }
}

/// Payload persisted to `audit_logs` as `action = 'sandbox.migrated'`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxMigratedAuditEvent {
    pub environment_id: String,
    pub source_node: String,
    pub target_node: String,
    pub pause_duration_ms: u64,
    pub outcome: MigrationOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_user_id: Option<String>,
}

impl SandboxMigratedAuditEvent {
    /// Structured JSON metadata stored in `audit_logs.metadata`.
    pub fn metadata_json(&self) -> Value {
        let mut obj = serde_json::Map::new();
        obj.insert("environment_id".to_owned(), json!(self.environment_id));
        obj.insert("source_node".to_owned(), json!(self.source_node));
        obj.insert("target_node".to_owned(), json!(self.target_node));
        obj.insert(
            "pause_duration_ms".to_owned(),
            json!(self.pause_duration_ms),
        );
        obj.insert("outcome".to_owned(), json!(self.outcome.as_str()));
        if let Some(reason) = self.fallback_reason.as_deref().filter(|r| !r.is_empty()) {
            obj.insert("fallback_reason".to_owned(), json!(reason));
        }
        Value::Object(obj)
    }

    pub const fn severity(&self) -> &'static str {
        self.outcome.audit_severity()
    }
}

/// Insert a `sandbox.migrated` row into `audit_logs`.
pub async fn record_sandbox_migrated_audit(
    pool: &PgPool,
    event: &SandboxMigratedAuditEvent,
) -> Result<(), sqlx::Error> {
    let id = Uuid::new_v4().to_string();
    let metadata = event.metadata_json();
    let severity = event.severity();
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES ($1, $2, $3, $4, $5, $6)"#,
    )
    .bind(id)
    .bind(OffsetDateTime::now_utc())
    .bind(SANDBOX_MIGRATED_AUDIT_ACTION)
    .bind(event.actor_user_id.as_deref())
    .bind(metadata)
    .bind(severity)
    .execute(pool)
    .await?;
    Ok(())
}
