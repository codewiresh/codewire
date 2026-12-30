//! Pending plan reservation during capacity-gated waiting onboarding ($0
//! charged until admin activation) and off-session activation when an
//! administrator enables the account (docs/journeys/onboarding.md).

use codewire_server_core::auth::AuthUser;
use codewire_server_core::org_deletion::{
    OrganizationBillingMutationError, run_organization_billing_mutation,
};
use codewire_server_core::{AppError, AppResult};

use super::{
    activate_payg_plan_db, ensure_stripe_price_id, grant_cycle_allowance, lookup_plan_definition,
    subscription_period, sync_subscription_state,
};
use crate::checkout_sessions::{billing_idempotency_key, require_org_billing_admin};
use crate::routes::BillingState;

/// Outcome of [`activate_pending_plan`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActivatedPendingPlan {
    pub plan: String,
    pub status: String,
    pub payment_action_required: bool,
}

#[derive(Debug, sqlx::FromRow)]
struct PendingPlanOrgRow {
    pending_plan: Option<String>,
    stripe_customer_id: Option<String>,
    cloud_activated: bool,
}

/// Reserves (`payg`, `pro`, `max`) or clears (`""`) an organization's pending
/// plan without charging the card.
pub async fn reserve_plan(
    state: &BillingState,
    user: &AuthUser,
    org_id: &str,
    plan_key: &str,
) -> AppResult<String> {
    require_org_billing_admin(&state.pool, user, org_id).await?;
    let plan = plan_key.trim();
    if !matches!(plan, "" | "payg" | "pro" | "max" | "ultra") {
        return Err(AppError::BadRequest(
            "plan must be \"\", \"payg\", \"pro\", \"max\", or \"ultra\"".into(),
        ));
    }
    if !plan.is_empty()
        && state.stripe.is_configured()
        && !state
            .stripe
            .org_has_payment_method(&state.pool, org_id)
            .await
    {
        return Err(AppError::Precondition(
            "a saved payment method is required to reserve a plan".into(),
        ));
    }
    let previous = sqlx::query_as::<_, PendingPlanOrgRow>(
        r#"SELECT pending_plan,
                  stripe_customer_id,
                  cloud_activated_at IS NOT NULL AS cloud_activated
             FROM organizations
            WHERE id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?;
    let db_plan = (!plan.is_empty()).then_some(plan);
    if let Some(plan_to_set) = db_plan {
        let updated: Option<String> = sqlx::query_scalar(
            r#"UPDATE organizations
                  SET pending_plan = $2,
                      updated_at = NOW()
                WHERE id = $1
                  AND cloud_activated_at IS NULL
            RETURNING id"#,
        )
        .bind(org_id)
        .bind(plan_to_set)
        .fetch_optional(&state.pool)
        .await?;
        if updated.is_none() {
            return Err(AppError::Precondition(
                "organization is already activated".into(),
            ));
        }
    } else {
        sqlx::query(
            r#"UPDATE organizations
                  SET pending_plan = NULL,
                      updated_at = NOW()
                WHERE id = $1"#,
        )
        .bind(org_id)
        .execute(&state.pool)
        .await?;
    }
    if matches!(plan, "pro" | "max" | "ultra")
        && let Some(prev) = previous
        && !prev.cloud_activated
        && prev.pending_plan.as_deref() != Some(plan)
    {
        crate::operator_notice::notify_pending_plan_reserved(
            &state.pool,
            &state.email,
            &state.frontend_origin,
            state.operator_email.as_deref(),
            crate::operator_notice::PendingPlanReservation {
                organization_id: org_id.to_owned(),
                plan_key: plan.to_owned(),
                at: time::OffsetDateTime::now_utc(),
            },
        );
    }
    Ok(plan.to_owned())
}

/// Global-admin activation of an organization's reserved `pending_plan`.
///
/// - `None`: no-op, returns empty plan/status.
/// - `"payg"`: activates Pay as you go and clears `pending_plan`.
/// - `"pro" | "max" | "ultra"`: starts the monthly subscription off-session on the saved
///   default card (or activates locally when Stripe is unconfigured). If the
///   card requires 3DS/confirmation or declines, `pending_plan` is cleared and
///   `payment_action_required = true` is returned so the organization still
///   leaves the waitlist and can finish payment on its Billing page.
pub async fn activate_pending_plan(
    state: &BillingState,
    user: &AuthUser,
    org_id: &str,
) -> AppResult<ActivatedPendingPlan> {
    if !user.is_admin {
        return Err(AppError::Forbidden);
    }

    let Some(org_row) = sqlx::query_as::<_, PendingPlanOrgRow>(
        r#"SELECT pending_plan,
                  stripe_customer_id,
                  cloud_activated_at IS NOT NULL AS cloud_activated
             FROM organizations
            WHERE id = $1"#,
    )
    .bind(org_id)
    .fetch_optional(&state.pool)
    .await?
    else {
        return Err(AppError::NotFound("organization not found".into()));
    };

    let Some(plan_key) = org_row
        .pending_plan
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
    else {
        return Ok(ActivatedPendingPlan::default());
    };

    if plan_key == "payg" {
        run_organization_billing_mutation(&state.pool, org_id, async {
            activate_payg_plan_db(&state.pool, org_id)
                .await
                .map_err(OrganizationBillingMutationError::ambiguous)?;
            clear_pending_plan(&state.pool, org_id)
                .await
                .map_err(OrganizationBillingMutationError::ambiguous)
        })
        .await?;
        return Ok(ActivatedPendingPlan {
            plan: "payg".to_owned(),
            status: "active".to_owned(),
            payment_action_required: false,
        });
    }

    if !matches!(plan_key.as_str(), "pro" | "max" | "ultra") {
        clear_pending_plan(&state.pool, org_id).await?;
        return Ok(ActivatedPendingPlan::default());
    }

    let plan_def = lookup_plan_definition(&state.pool, &plan_key)
        .await?
        .ok_or_else(|| AppError::NotFound("plan not found".into()))?;

    if !state.stripe.is_configured() {
        activate_local_plan_without_stripe(&state.pool, org_id, &plan_key).await?;
        return Ok(ActivatedPendingPlan {
            plan: plan_key,
            status: "active".to_owned(),
            payment_action_required: false,
        });
    }

    let Some(customer_id) = org_row
        .stripe_customer_id
        .as_deref()
        .filter(|id| !id.is_empty())
    else {
        clear_pending_plan(&state.pool, org_id).await?;
        return Ok(ActivatedPendingPlan {
            plan: plan_key,
            status: "payment_action_required".to_owned(),
            payment_action_required: true,
        });
    };

    if !state
        .stripe
        .org_has_payment_method(&state.pool, org_id)
        .await
    {
        clear_pending_plan(&state.pool, org_id).await?;
        return Ok(ActivatedPendingPlan {
            plan: plan_key,
            status: "payment_action_required".to_owned(),
            payment_action_required: true,
        });
    }

    let price_id = ensure_stripe_price_id(&state.pool, &state.stripe, &plan_def).await?;
    let key = billing_idempotency_key("activate-pending-plan", &[org_id, &plan_key]);
    let created = run_organization_billing_mutation(&state.pool, org_id, async {
        state
            .stripe
            .create_off_session_plan_subscription(customer_id, org_id, &plan_key, &price_id, &key)
            .await
            .map_err(OrganizationBillingMutationError::ambiguous)
    })
    .await;

    let subscription = match created {
        Ok(sub) => sub,
        Err(error) => {
            tracing::warn!(
                org_id,
                plan = %plan_key,
                ?error,
                "billing: off-session subscription activation failed; leaving org active with payment action required"
            );
            clear_pending_plan(&state.pool, org_id).await?;
            return Ok(ActivatedPendingPlan {
                plan: plan_key,
                status: "payment_action_required".to_owned(),
                payment_action_required: true,
            });
        }
    };

    let synced = sync_subscription_state(&state.pool, org_id, &subscription, None, None).await?;

    let active = subscription.status == stripe_shared::SubscriptionStatus::Active;
    if active
        && plan_def.included_compute_nano_usd > 0
        && let Some((period_start, period_end)) = subscription_period(&subscription)
        && let Some(invoice_id) = latest_invoice_id(&subscription)
        && let Err(error) = grant_cycle_allowance(
            &state.pool,
            org_id,
            &plan_def.plan_key,
            period_start,
            period_end,
            plan_def.included_compute_nano_usd,
            &invoice_id,
        )
        .await
    {
        tracing::warn!(
            org_id,
            plan = %plan_key,
            ?error,
            "billing: allowance grant after pending-plan activation failed; invoice webhook will reconcile"
        );
    }

    // Clear pending_plan only after syncing subscription state and granting the
    // initial cycle allowance, because clearing pending_plan notifies
    // `credit_changes` and wakes credit settlement.
    clear_pending_plan(&state.pool, org_id).await?;

    let (plan, status) = match synced {
        Some(row) => (row.plan, row.status),
        None => (plan_key, subscription.status.as_str().to_owned()),
    };
    Ok(ActivatedPendingPlan {
        plan,
        status,
        payment_action_required: !active,
    })
}

async fn clear_pending_plan(pool: &sqlx::PgPool, org_id: &str) -> AppResult<()> {
    sqlx::query(
        r#"UPDATE organizations
              SET pending_plan = NULL,
                  updated_at = NOW()
            WHERE id = $1 AND pending_plan IS NOT NULL"#,
    )
    .bind(org_id)
    .execute(pool)
    .await?;
    Ok(())
}

async fn activate_local_plan_without_stripe(
    pool: &sqlx::PgPool,
    org_id: &str,
    plan_key: &str,
) -> AppResult<()> {
    let mut tx = pool.begin().await?;
    sqlx::query(
        r#"INSERT INTO org_subscriptions (org_id, plan, status, cancel_at_period_end, updated_at)
           VALUES ($1, $2, 'active', false, NOW())
           ON CONFLICT (org_id) DO UPDATE SET
               plan = EXCLUDED.plan,
               status = 'active',
               cancel_at_period_end = false,
               updated_at = NOW()"#,
    )
    .bind(org_id)
    .bind(plan_key)
    .execute(&mut *tx)
    .await?;
    sqlx::query(
        r#"UPDATE organizations
              SET billing_plan = $2,
                  billing_status = 'active',
                  pending_plan = NULL,
                  updated_at = NOW()
            WHERE id = $1"#,
    )
    .bind(org_id)
    .bind(plan_key)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(())
}

fn latest_invoice_id(sub: &stripe_shared::Subscription) -> Option<String> {
    sub.latest_invoice.as_ref().and_then(|inv| match inv {
        stripe_types::Expandable::Id(id) => id.as_ref().map(ToString::to_string),
        stripe_types::Expandable::Object(obj) => obj.id.as_ref().map(ToString::to_string),
    })
}

#[cfg(test)]
mod tests {
    use codewire_server_core::credit_enforcement::CreditEnforcement;
    use sqlx::postgres::PgPoolOptions;

    use super::*;
    use crate::stripe_client::StripeHandle;

    async fn test_pool() -> Option<sqlx::PgPool> {
        let url = std::env::var("DATABASE_URL")
            .or_else(|_| std::env::var("TEST_DATABASE_URL"))
            .ok()?;
        let pool = PgPoolOptions::new()
            .max_connections(4)
            .connect(&url)
            .await
            .ok()?;
        codewire_server_core::migrate::ensure_schema(&url)
            .await
            .ok()?;
        Some(pool)
    }

    #[tokio::test]
    async fn reserve_and_activate_pending_plan_lifecycle() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let short = &nonce[..10];
        let owner_id = format!("pp-owner-{short}");
        let org_id = format!("pp-org-{short}");
        let slug = format!("pp-org-{short}");

        sqlx::query(
            "INSERT INTO users (id, email, name, email_verified, enabled, cloud_activated_at) \
             VALUES ($1, $2, 'Owner', true, true, NULL)",
        )
        .bind(&owner_id)
        .bind(format!("{owner_id}@example.test"))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, cloud_activated_at) \
             VALUES ($1, 'Pending Org', $2, $3, NULL)",
        )
        .bind(&org_id)
        .bind(&slug)
        .bind(&owner_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')",
        )
        .bind(format!("pp-mem-{short}"))
        .bind(&org_id)
        .bind(&owner_id)
        .execute(&pool)
        .await
        .unwrap();

        let state = BillingState {
            pool: pool.clone(),
            stripe: StripeHandle::from_env(),
            email: crate::email::EmailClient::disabled(),
            credit_enforcement: CreditEnforcement::On,
            receipts: Default::default(),
            frontend_origin: crate::checkout_sessions::FrontendOrigin::parse(
                "https://app.codewire.test",
            )
            .unwrap(),
            operator_email: None,
            card_setup_address_key: crate::cards::CardSetupAddressKey::for_test("pending-plan"),
            google_ads: None,
            umami: None,
        };
        let owner = AuthUser {
            user_id: owner_id.clone(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };
        let admin = AuthUser {
            user_id: "global-admin".to_owned(),
            org_id: None,
            is_admin: true,
            via_api_key: false,
        };

        // Invalid plan is rejected.
        assert!(matches!(
            reserve_plan(&state, &owner, &org_id, "enterprise").await,
            Err(AppError::BadRequest(_))
        ));

        // Reserve Pro without charging.
        let saved = reserve_plan(&state, &owner, &org_id, "pro")
            .await
            .expect("owner must reserve pending plan");
        assert_eq!(saved, "pro");

        // Overview exposes pending_plan and cloud_activation_pending.
        let overview = crate::overview::billing_overview(&state, &owner, &org_id)
            .await
            .expect("overview must load");
        assert_eq!(overview.pending_plan.as_deref(), Some("pro"));
        assert!(overview.cloud_activation_pending);

        // Non-admin cannot call activate_pending_plan.
        assert!(matches!(
            activate_pending_plan(&state, &owner, &org_id).await,
            Err(AppError::Forbidden)
        ));

        // Global admin activates the reserved Pro plan and clears pending_plan.
        let activated = activate_pending_plan(&state, &admin, &org_id)
            .await
            .expect("admin must activate reserved plan");
        assert_eq!(activated.plan, "pro");
        assert_eq!(activated.status, "active");
        assert!(!activated.payment_action_required);

        let cleared: Option<String> =
            sqlx::query_scalar("SELECT pending_plan FROM organizations WHERE id = $1")
                .bind(&org_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(cleared, None);

        // Reserve PAYG and activate PAYG.
        reserve_plan(&state, &owner, &org_id, "payg").await.unwrap();
        let payg = activate_pending_plan(&state, &admin, &org_id)
            .await
            .expect("admin must activate reserved payg");
        assert_eq!(payg.plan, "payg");
        assert_eq!(payg.status, "active");

        // Clean up.
        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&owner_id)
            .execute(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn db_reserve_plan_rejects_already_activated_organization() {
        let Some(pool) = test_pool().await else {
            return;
        };
        let nonce = uuid::Uuid::new_v4().simple().to_string();
        let short = &nonce[..10];
        let owner_id = format!("pp-act-owner-{short}");
        let org_id = format!("pp-act-org-{short}");
        let slug = format!("pp-act-org-{short}");

        sqlx::query(
            "INSERT INTO users (id, email, name, email_verified, enabled, cloud_activated_at) \
             VALUES ($1, $2, 'Activated Owner', true, true, NOW())",
        )
        .bind(&owner_id)
        .bind(format!("{owner_id}@example.test"))
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO organizations (id, name, slug, created_by, cloud_activated_at, \
             billing_plan, billing_status) \
             VALUES ($1, 'Activated Org', $2, $3, NOW(), 'payg', 'active')",
        )
        .bind(&org_id)
        .bind(&slug)
        .bind(&owner_id)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO org_members (id, org_id, user_id, role) VALUES ($1, $2, $3, 'owner')",
        )
        .bind(format!("pp-act-mem-{short}"))
        .bind(&org_id)
        .bind(&owner_id)
        .execute(&pool)
        .await
        .unwrap();

        let state = BillingState {
            pool: pool.clone(),
            stripe: StripeHandle::from_env(),
            email: crate::email::EmailClient::disabled(),
            credit_enforcement: CreditEnforcement::On,
            receipts: Default::default(),
            frontend_origin: crate::checkout_sessions::FrontendOrigin::parse(
                "https://app.codewire.test",
            )
            .unwrap(),
            operator_email: None,
            card_setup_address_key: crate::cards::CardSetupAddressKey::for_test(
                "pending-plan-activated",
            ),
            google_ads: None,
            umami: None,
        };
        let owner = AuthUser {
            user_id: owner_id.clone(),
            org_id: None,
            is_admin: false,
            via_api_key: false,
        };

        for plan in ["payg", "pro", "max", "ultra"] {
            let err = reserve_plan(&state, &owner, &org_id, plan)
                .await
                .expect_err(&format!(
                    "already-activated org must not be allowed to reserve {plan}"
                ));
            assert!(
                matches!(err, AppError::Precondition(_)),
                "expected Precondition for {plan}, got {err:?}"
            );
            let stored: Option<String> =
                sqlx::query_scalar("SELECT pending_plan FROM organizations WHERE id = $1")
                    .bind(&org_id)
                    .fetch_one(&pool)
                    .await
                    .unwrap();
            assert_eq!(
                stored, None,
                "pending_plan must remain NULL after rejected {plan} reservation"
            );
        }

        // Clearing pending_plan on an activated org remains a safe no-op.
        let cleared = reserve_plan(&state, &owner, &org_id, "")
            .await
            .expect("clearing pending_plan should succeed");
        assert_eq!(cleared, "");

        sqlx::query("DELETE FROM organizations WHERE id = $1")
            .bind(&org_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("DELETE FROM users WHERE id = $1")
            .bind(&owner_id)
            .execute(&pool)
            .await
            .unwrap();
    }
}
