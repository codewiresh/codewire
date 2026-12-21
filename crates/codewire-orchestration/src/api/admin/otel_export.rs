//! Admin toggle for per-organization OpenTelemetry export (`#8418`).

use codewire_server_core::{AppError, AppResult};

/// Updates the organization OpenTelemetry export switch and its audit entry in one transaction.
pub(crate) async fn set_organization_otel_export_core(
    pool: &sqlx::PgPool,
    actor_user_id: &str,
    organization_id: &str,
    otel_export: bool,
) -> AppResult<bool> {
    let failure = |action: &'static str| {
        move |error| {
            tracing::error!(error = %error, action, "admin: organization otel_export");
            AppError::InternalMsg(
                "failed to update the organization's OpenTelemetry export setting".into(),
            )
        }
    };
    let mut transaction = pool.begin().await.map_err(failure("start the update"))?;
    let previous: Option<bool> = sqlx::query_scalar(
        "SELECT otel_export_enabled FROM organizations WHERE id = $1 FOR UPDATE",
    )
    .bind(organization_id)
    .fetch_optional(&mut *transaction)
    .await
    .map_err(failure("read the organization"))?;
    let previous = previous.ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    if previous == otel_export {
        return Ok(previous);
    }
    sqlx::query(
        "UPDATE organizations SET otel_export_enabled = $2, updated_at = NOW() WHERE id = $1",
    )
    .bind(organization_id)
    .bind(otel_export)
    .execute(&mut *transaction)
    .await
    .map_err(failure("update the organization"))?;
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), 'admin.organization.otel_export_set', $1, $2, 'warn')"#,
    )
    .bind(actor_user_id)
    .bind(serde_json::json!({
        "organization_id": organization_id,
        "previous": previous,
        "otel_export": otel_export,
    }))
    .execute(&mut *transaction)
    .await
    .map_err(failure("record the audit entry"))?;
    transaction
        .commit()
        .await
        .map_err(failure("commit the update"))?;
    Ok(previous)
}
