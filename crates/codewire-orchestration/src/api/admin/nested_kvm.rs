//! Admin toggle for per-organization hosted Metal V2 nested KVM opt-in.

use codewire_server_core::{AppError, AppResult};

/// Updates the organization nested KVM opt-in switch and its audit entry in one
/// transaction. Strictly defaults to `false`; enabling it grants nested KVM
/// only on non-confidential `metal-v2` sandboxes.
pub async fn set_organization_nested_kvm_core(
    pool: &sqlx::PgPool,
    actor_user_id: &str,
    organization_id: &str,
    nested_kvm: bool,
) -> AppResult<bool> {
    let failure = |action: &'static str| {
        move |error| {
            tracing::error!(error = %error, action, "admin: organization nested_kvm");
            AppError::InternalMsg("failed to update the organization's nested KVM setting".into())
        }
    };
    let mut transaction = pool.begin().await.map_err(failure("start the update"))?;
    let previous: Option<bool> =
        sqlx::query_scalar("SELECT nested_kvm_enabled FROM organizations WHERE id = $1 FOR UPDATE")
            .bind(organization_id)
            .fetch_optional(&mut *transaction)
            .await
            .map_err(failure("read the organization"))?;
    let previous = previous.ok_or_else(|| AppError::NotFound("organization not found".into()))?;
    if previous == nested_kvm {
        return Ok(previous);
    }
    sqlx::query(
        "UPDATE organizations SET nested_kvm_enabled = $2, updated_at = NOW() WHERE id = $1",
    )
    .bind(organization_id)
    .bind(nested_kvm)
    .execute(&mut *transaction)
    .await
    .map_err(failure("update the organization"))?;
    sqlx::query(
        r#"INSERT INTO audit_logs (id, timestamp, action, user_id, metadata, severity)
           VALUES (gen_random_uuid()::text, NOW(), 'admin.organization.nested_kvm_set', $1, $2, 'warn')"#,
    )
    .bind(actor_user_id)
    .bind(serde_json::json!({
        "organization_id": organization_id,
        "previous": previous,
        "nested_kvm": nested_kvm,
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
