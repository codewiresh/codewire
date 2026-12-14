//! Worker-side bookkeeping helpers for warm-pool creates (#6790).

/// Records the warm `SandboxClaim` name/UID and emits the `create_claim`
/// completed + `access_ready` started log rows and `pg_notify` in one SQL CTE
/// inside the caller's fenced transaction (#6790).
pub(super) async fn record_warm_claim_bookkeeping(
    tx: &mut sqlx::PgConnection,
    env_id: &str,
    claim_name: &str,
    claim_uid: &str,
    claim_meta: Option<serde_json::Value>,
    access_ready_message: &str,
) -> anyhow::Result<()> {
    let updated: i64 = sqlx::query_scalar(
        r#"WITH backend_upd AS (
               UPDATE sandbox_environment_backend
                  SET sandbox_claim_name = $1, sandbox_claim_uid = $2
                WHERE environment_id = $3
               RETURNING environment_id
           ),
           log_ins AS (
               INSERT INTO environment_logs
                   (id, environment_id, phase, status, message, metadata)
               SELECT l.id, b.environment_id, l.phase, l.status, l.message, l.metadata
                 FROM backend_upd b
                 CROSS JOIN (VALUES
                     ($4, 'create_claim', 'completed', '', $5::jsonb),
                     ($6, 'access_ready', 'started', $7, NULL::jsonb)
                 ) AS l(id, phase, status, message, metadata)
           ),
           notified AS (
               SELECT pg_notify('environment_logs', environment_id)
                 FROM backend_upd
           )
           SELECT COUNT(*)::bigint FROM notified"#,
    )
    .bind(claim_name)
    .bind(claim_uid)
    .bind(env_id)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(claim_meta)
    .bind(uuid::Uuid::new_v4().simple().to_string())
    .bind(access_ready_message)
    .fetch_one(tx)
    .await?;
    if updated != 1 {
        anyhow::bail!("sandbox backend row missing during claim bookkeeping");
    }
    Ok(())
}
