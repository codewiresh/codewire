//! Creating an organization: its row and its owner.
//! Split out of `organizations.rs` (#3297).

use super::*;

/// Counts one organization create by `user_id` (#3297): each organization
/// brings its own quota, so how many one account makes is bounded too, five a
/// day unless an admin sets another count.
async fn admit_organization_create(pool: &sqlx::PgPool, user_id: &str) -> AppResult<()> {
    super::super::environments::take_user_rate_limit(
        pool,
        &codewire_server_core::rate_limit::ORG_CREATE,
        user_id,
        "organization creates",
    )
    .await
}

pub(crate) async fn create_organization_core(
    state: ApiState,
    user: AuthUser,
    body: CreateOrgBody,
) -> AppResult<Organization> {
    // An API key acts only inside its own organization (#5863, docs/dev/AUTH-POLICY.md).
    if user.via_api_key {
        return Err(AppError::Coded {
            status: axum::http::StatusCode::FORBIDDEN,
            code: "api_key_scope_violation",
            detail: "organizations are made from a sign-in, not with an API key".into(),
        });
    }
    let name = body.name.trim();
    let slug = body.slug.trim().to_lowercase();
    let slug = slug.as_str();
    if name.is_empty() {
        return Err(AppError::BadRequest("name is required".into()));
    }
    if slug.is_empty() {
        return Err(AppError::BadRequest("slug is required".into()));
    }
    if !codewire_server_core::organization_slug::valid_organization_slug(slug) {
        return Err(AppError::BadRequest(
            "slug is reserved or does not match the canonical route-safe format".into(),
        ));
    }

    let (organization, signup_credit_nano_eur) =
        create_organization_with_credit(&state.pool, &user.user_id, name, slug).await?;

    log_audit(
        &state,
        "org.created",
        &user.user_id,
        serde_json::json!({
            "org_id": organization.id,
            "name": name,
            "slug": slug,
            "signup_credit_nano_eur": signup_credit_nano_eur.unwrap_or(0),
        }),
        "info",
    )
    .await;

    Ok(organization)
}

/// Test helper wrapping [`create_organization_with_credit`] when callers only
/// need the created [`Organization`].
#[cfg(test)]
pub(crate) async fn create_organization(
    pool: &sqlx::PgPool,
    user_id: &str,
    name: &str,
    slug: &str,
) -> AppResult<Organization> {
    let (organization, _) = create_organization_with_credit(pool, user_id, name, slug).await?;
    Ok(organization)
}

async fn create_organization_with_credit(
    pool: &sqlx::PgPool,
    user_id: &str,
    name: &str,
    slug: &str,
) -> AppResult<(Organization, Option<i64>)> {
    let taken: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM organizations WHERE slug = $1)")
            .bind(slug)
            .fetch_one(pool)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "organizations: slug lookup failed");
                AppError::InternalMsg("failed to create organization".into())
            })?;
    if taken {
        return Err(AppError::Conflict(
            "organization slug already exists".into(),
        ));
    }
    admit_organization_create(pool, user_id).await?;

    let org_id = uuid::Uuid::new_v4().simple().to_string();
    let member_id = uuid::Uuid::new_v4().simple().to_string();
    let now = codewire_orchestration_core::time_util::utc_naive_now();

    let mut tx = pool.begin().await.map_err(|e| {
        tracing::error!(error = %e, "organizations: create begin tx failed");
        AppError::InternalMsg("failed to begin transaction".into())
    })?;
    #[derive(sqlx::FromRow)]
    struct CreatedOrganizationFlags {
        cloud_activation_pending: bool,
        agent_chat: bool,
    }

    // Inherit cloud activation from the creating account (or activate
    // immediately for global admins) so waiting accounts create waiting
    // organizations while already-activated accounts skip all waiting gates.
    // New organizations default to active Pay as you go without requiring a
    // payment card up front (#8386).
    let flags: CreatedOrganizationFlags = sqlx::query_as(
        r#"INSERT INTO organizations (
               id, name, slug, created_by, created_at, updated_at, cloud_activated_at,
               billing_plan, billing_status
           )
           VALUES (
               $1, $2, $3, $4, $5, $5,
               (SELECT COALESCE(cloud_activated_at, CASE WHEN COALESCE(is_admin, false) THEN NOW() ELSE NULL END)
                  FROM users
                 WHERE id = $4),
               'payg', 'active'
           )
           RETURNING cloud_activated_at IS NULL AS cloud_activation_pending, agent_chat"#,
    )
    .bind(&org_id)
    .bind(name)
    .bind(slug)
    .bind(user_id)
    .bind(now)
    .fetch_one(&mut *tx)
    .await
    .map_err(|e| {
        let msg = e.to_string();
        if msg.contains("duplicate key") || msg.contains("unique constraint") {
            return AppError::Conflict("organization slug already exists".into());
        }
        tracing::error!(error = %e, "organizations: create failed");
        AppError::InternalMsg("failed to create organization".into())
    })?;
    sqlx::query(
        r#"INSERT INTO org_members (id, org_id, user_id, role, created_at, updated_at)
           VALUES ($1, $2, $3, 'owner', $4, $4)"#,
    )
    .bind(&member_id)
    .bind(&org_id)
    .bind(user_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "organizations: add owner failed");
        AppError::InternalMsg("failed to add owner membership".into())
    })?;
    sqlx::query(
        r#"INSERT INTO org_subscriptions (
               org_id, plan, status, stripe_subscription_id, cancel_at_period_end, updated_at
           )
           VALUES ($1, 'payg', 'active', NULL, false, $2)
           ON CONFLICT (org_id) DO NOTHING"#,
    )
    .bind(&org_id)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| {
        tracing::error!(error = %e, "organizations: default payg subscription failed");
        AppError::InternalMsg("failed to initialize organization billing plan".into())
    })?;
    let signup_credit_nano_eur = grant_signup_credit(&mut tx, &org_id, user_id)
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "organizations: sign-up credit failed");
            AppError::InternalMsg("failed to grant the sign-up credit".into())
        })?;
    tx.commit().await.map_err(|e| {
        tracing::error!(error = %e, "organizations: create commit failed");
        AppError::InternalMsg("failed to commit transaction".into())
    })?;

    Ok((
        Organization {
            id: org_id,
            name: name.to_string(),
            slug: slug.to_string(),
            created_by: user_id.to_owned(),
            created_at: format_time(now),
            updated_at: format_time(now),
            agent_chat: flags.agent_chat,
            cloud_activation_pending: flags.cloud_activation_pending,
        },
        signup_credit_nano_eur,
    ))
}

/// Grants a user account the sign-up credit current now (`signup_credit_cents`,
/// default $3), at most once across all organizations they ever create (#3381,
/// #7411, #8386), and returns it in nano-units. Claims
/// `users.signup_credit_granted_at` atomically in one statement (row-locking
/// `users` against concurrent multi-org races and surviving organization
/// deletion) while leaving eligibility untouched when `signup_credit_cents` is
/// 0. `UNIQUE (organization_id, idempotency_key)` on `billing_credit_ledger`
/// stays as defense-in-depth.
async fn grant_signup_credit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    organization_id: &str,
    user_id: &str,
) -> Result<Option<i64>, sqlx::Error> {
    sqlx::query_scalar(
        r#"WITH setting AS (
               SELECT int_value::int8 * 10000000 AS amount_nano_eur
                 FROM billing_catalog_settings
                WHERE setting_key = 'signup_credit_cents'
                  AND int_value > 0
           ),
           claimed AS (
               UPDATE users
                  SET signup_credit_granted_at = NOW()
                WHERE id = $2
                  AND signup_credit_granted_at IS NULL
                  AND EXISTS (SELECT 1 FROM setting)
               RETURNING id
           )
           INSERT INTO billing_credit_ledger
               (organization_id, entry_kind, amount_nano_eur, idempotency_key, reason)
           SELECT $1, 'grant', s.amount_nano_eur, 'signup_credit', 'Sign-up credit'
             FROM setting s
             JOIN claimed ON TRUE
           ON CONFLICT (organization_id, idempotency_key) DO NOTHING
           RETURNING amount_nano_eur"#,
    )
    .bind(organization_id)
    .bind(user_id)
    .fetch_optional(&mut **tx)
    .await
}
