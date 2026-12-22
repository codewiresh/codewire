//! Global-administrator account access review endpoints.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware;
use axum::routing::{get, post};
use axum::{Json, Router};
use codewire_email::EmailClient;
use codewire_server_core::account_deletion::DELETED_USER_ID;
use codewire_server_core::auth::{AuthState, AuthUser, require_session_auth};
use codewire_server_core::{AppError, ValidatedJson};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use time::{Duration, PrimitiveDateTime};

use crate::auth_session::{hex_id, request_info};
use crate::email_password::{
    VerificationPurpose, create_verification_in_transaction, send_access_enabled_email,
    send_cloud_activated_email, send_verification_email,
};
use crate::oauth::LINKED_ACCOUNT_SQL;

#[derive(Clone)]
struct AccessAdminState {
    pool: PgPool,
    frontend_url: String,
    email: EmailClient,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct AccountAccessRow {
    id: String,
    email: String,
    name: Option<String>,
    email_verified: bool,
    enabled: bool,
    /// Whether cloud sandboxes are activated (`users.cloud_activated_at IS NOT NULL`).
    cloud_activated: bool,
    /// Whether this account has signed in from the CLI at least once (`users.cli_signed_in_at IS NOT NULL`).
    cli_signed_in: bool,
    /// An admin's account is not deleted until they are demoted (#4541).
    is_admin: bool,
    /// Suspended by an administrator (#3297): only unsuspending enables it.
    suspended: bool,
    /// Its deletion is running (#5769), so the list offers no Delete.
    deleting: bool,
    access_reason: Option<String>,
    #[serde(serialize_with = "crate::time_util::serialize_primitive_iso")]
    created_at: PrimitiveDateTime,
    /// Who vouched for the address on a server with no mail (#4121):
    /// `invitation`, `bootstrap` or `admin`.
    vouched_by: Option<String>,
    /// The GitHub and Google identities that sign in to this account.
    #[sqlx(skip)]
    linked_identities: Vec<LinkedIdentityRow>,
    /// The invitation whose link let this account in, so an admin who gave a
    /// link to the wrong person sees it here and can disable the account.
    #[sqlx(skip)]
    joined_via: Option<JoinedViaRow>,
    /// `bounce` or `complaint` when SES suppressed the address (#4548);
    /// absent when it didn't, or when the list's lookups didn't reach it.
    #[sqlx(skip)]
    #[serde(skip_serializing_if = "Option::is_none")]
    mail_suppressed: Option<&'static str>,
    /// Organizations owned by this account, so Admin → Accounts shows org slug
    /// and reserved billing right next to the 1-click Enable button.
    #[sqlx(skip)]
    organizations: Vec<AccountOrganizationRow>,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct AccountOrganizationRow {
    #[serde(skip)]
    user_id: String,
    id: String,
    name: String,
    slug: String,
    cloud_activated: bool,
    pending_plan: Option<String>,
    billing_plan: String,
    billing_status: String,
    has_stripe_customer: bool,
    has_payment_method: bool,
    credit_balance_nano_eur: i64,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct JoinedViaRow {
    #[serde(skip)]
    user_id: String,
    invitation_id: String,
    organization: Option<String>,
    inviter_name: Option<String>,
    inviter_email: Option<String>,
    #[serde(serialize_with = "crate::time_util::serialize_primitive_iso")]
    joined_at: PrimitiveDateTime,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct LinkedIdentityRow {
    #[serde(skip)]
    user_id: String,
    provider: String,
    /// The provider's stable subject: GitHub's numeric id, Google's `sub`.
    subject: String,
    /// The provider account it was linked as, when the audit log names it.
    account: Option<String>,
    #[serde(serialize_with = "crate::time_util::serialize_primitive_iso")]
    linked_at: PrimitiveDateTime,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountAccessList {
    accounts: Vec<AccountAccessRow>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SetAccountEnabledRequest {
    enabled: bool,
}

#[derive(Debug, Serialize)]
struct SetAccountEnabledResponse {
    enabled: bool,
}

#[derive(Debug, Serialize)]
struct ResendVerificationResponse {
    sent: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SetCloudActivationRequest {
    active: bool,
    #[serde(default)]
    send_email: bool,
}

#[derive(Debug, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
struct ActivatedOrganizationRow {
    id: String,
    name: String,
    slug: String,
    pending_plan: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SetCloudActivationResponse {
    activated: bool,
    email: String,
    organizations: Vec<ActivatedOrganizationRow>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
struct SendActivationEmailRequest {
    #[serde(default)]
    org_name: Option<String>,
    #[serde(default)]
    org_slug: Option<String>,
    #[serde(default)]
    plan_summary: Option<String>,
    #[serde(default)]
    billing_note: Option<String>,
    #[serde(default)]
    payment_action_required: bool,
}

#[derive(Debug, Serialize)]
struct SendActivationEmailResponse {
    sent: bool,
}

#[derive(sqlx::FromRow)]
struct LockedAccount {
    email: String,
    email_verified: bool,
    enabled: bool,
    access_reason: Option<String>,
}

/// `account` narrows the list to that one account, for an admin page that
/// links to it, such as a feedback row's sender (#4061).
#[derive(Debug, Default, Deserialize)]
struct AccountListQuery {
    account: Option<String>,
}

async fn list_accounts(
    State(state): State<AccessAdminState>,
    Query(query): Query<AccountListQuery>,
    actor: AuthUser,
) -> Result<Json<AccountAccessList>, AppError> {
    actor.require_global_admin()?;
    let mut accounts = sqlx::query_as::<_, AccountAccessRow>(
        r#"SELECT id,
                  email,
                  name,
                  COALESCE(email_verified, false) AS email_verified,
                  enabled,
                  cloud_activated_at IS NOT NULL AS cloud_activated,
                  cli_signed_in_at IS NOT NULL AS cli_signed_in,
                  COALESCE(is_admin, false) AS is_admin,
                  suspended_at IS NOT NULL AS suspended,
                  EXISTS (SELECT 1 FROM account_deletion_operations d
                           WHERE d.user_id = users.id) AS deleting,
                  access_reason,
                  COALESCE(created_at, NOW()::timestamp) AS created_at,
                  email_vouched_by AS vouched_by
           FROM users
           WHERE id <> $1 AND ($2::text IS NULL OR id = $2)
           ORDER BY (enabled AND cloud_activated_at IS NULL) DESC,
                    enabled ASC,
                    (access_reason IS NOT NULL) DESC,
                    created_at DESC NULLS LAST
           LIMIT 500"#,
    )
    .bind(DELETED_USER_ID)
    .bind(query.account)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to list account access state");
        AppError::InternalMsg("Failed to list accounts".into())
    })?;
    let ids: Vec<&str> = accounts.iter().map(|account| account.id.as_str()).collect();
    let identities = sqlx::query_as::<_, LinkedIdentityRow>(sqlx::AssertSqlSafe(format!(
        "SELECT a.user_id, a.provider_id AS provider, a.account_id AS subject, \
                {LINKED_ACCOUNT_SQL} AS account, \
                COALESCE(a.created_at, NOW()::timestamp) AS linked_at \
           FROM accounts a \
          WHERE a.user_id = ANY($1) AND a.provider_id IN ('github', 'google') \
          ORDER BY a.provider_id, a.created_at"
    )))
    .bind(&ids)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to list linked identities");
        AppError::InternalMsg("Failed to list accounts".into())
    })?;
    // An invited sign-up's audit row names its invitation, never the token.
    let joined = sqlx::query_as::<_, JoinedViaRow>(
        "SELECT a.user_id, i.id AS invitation_id, o.name AS organization, \
                inviter.name AS inviter_name, inviter.email AS inviter_email, \
                a.timestamp AS joined_at \
           FROM audit_logs a \
           JOIN org_invitations i ON i.id = a.metadata ->> 'invitation_id' \
           LEFT JOIN organizations o ON o.id = i.org_id \
           LEFT JOIN users inviter ON inviter.id = i.invited_by \
          WHERE a.user_id = ANY($1) AND a.action = 'user.signup'",
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to list how accounts joined");
        AppError::InternalMsg("Failed to list accounts".into())
    })?;
    let owned_orgs = sqlx::query_as::<_, AccountOrganizationRow>(
        "SELECT m.user_id, o.id, o.name, o.slug, \
                o.cloud_activated_at IS NOT NULL AS cloud_activated, \
                o.pending_plan, o.billing_plan, o.billing_status, \
                o.stripe_customer_id IS NOT NULL AS has_stripe_customer, \
                o.has_payment_method, \
                COALESCE(b.balance_nano_eur, 0)::bigint AS credit_balance_nano_eur \
           FROM org_members m \
           JOIN organizations o ON o.id = m.org_id \
           LEFT JOIN billing_credit_balances b ON b.organization_id = o.id \
          WHERE m.user_id = ANY($1) AND m.role = 'owner' \
            AND o.deletion_state = 'active' \
          ORDER BY o.created_at ASC",
    )
    .bind(&ids)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to list account organizations");
        AppError::InternalMsg("Failed to list accounts".into())
    })?;
    for identity in identities {
        if let Some(account) = accounts
            .iter_mut()
            .find(|account| account.id == identity.user_id)
        {
            account.linked_identities.push(identity);
        }
    }
    for joined_via in joined {
        if let Some(account) = accounts
            .iter_mut()
            .find(|account| account.id == joined_via.user_id)
        {
            account.joined_via = Some(joined_via);
        }
    }
    for org in owned_orgs {
        if let Some(account) = accounts
            .iter_mut()
            .find(|account| account.id == org.user_id)
        {
            account.organizations.push(org);
        }
    }
    mark_suppressed(&state.email, &mut accounts).await;
    Ok(Json(AccountAccessList { accounts }))
}

/// Lookups the account list runs at once, and the time it gives them all.
const SUPPRESSION_LOOKUPS: usize = 4;
const SUPPRESSION_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

/// Asks SES about the listed accounts' addresses (#4548), four at a time in
/// list order (accounts waiting for access first), until the page's 3-second
/// budget runs out. An account it didn't reach, or an unknown answer, shows
/// no mark.
async fn mark_suppressed(email: &EmailClient, accounts: &mut [AccountAccessRow]) {
    if !email.is_configured() {
        return;
    }
    let deadline = tokio::time::Instant::now() + SUPPRESSION_BUDGET;
    let mut next = 0;
    let mut running = tokio::task::JoinSet::new();
    loop {
        while running.len() < SUPPRESSION_LOOKUPS && next < accounts.len() {
            let (client, address, index) = (email.clone(), accounts[next].email.clone(), next);
            running.spawn(
                async move { (index, crate::undeliverable::lookup(&client, &address).await) },
            );
            next += 1;
        }
        match tokio::time::timeout_at(deadline, running.join_next()).await {
            Ok(Some(Ok((index, suppression)))) => {
                accounts[index].mail_suppressed = suppression.reason();
            }
            Ok(Some(Err(_))) => {}
            Ok(None) | Err(_) => break,
        }
    }
    // Dropping the set aborts the lookups still running.
}

/// Why an account may not be enabled now. An account being deleted stays
/// disabled until its deletion completes (#3679), and a suspended account
/// comes back only through unsuspension, which also clears its organizations'
/// suspension (#3297). The caller's user row lock orders this after the
/// request.
async fn refuse_enabling(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: &str,
) -> Result<(), AppError> {
    let deleting: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM account_deletion_operations WHERE user_id = $1)",
    )
    .bind(user_id)
    .fetch_one(&mut **tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to check account deletion state");
        AppError::InternalMsg("Failed to update account".into())
    })?;
    if deleting {
        return Err(AppError::Conflict("This account is being deleted".into()));
    }
    let suspended: bool =
        sqlx::query_scalar("SELECT suspended_at IS NOT NULL FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&mut **tx)
            .await
            .map_err(|error| {
                tracing::error!(%error, "failed to check account suspension");
                AppError::InternalMsg("Failed to update account".into())
            })?;
    if suspended {
        return Err(AppError::Conflict(
            "This account is suspended; unsuspend it instead".into(),
        ));
    }
    Ok(())
}

async fn set_account_enabled(
    State(state): State<AccessAdminState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    actor: AuthUser,
    ValidatedJson(request): ValidatedJson<SetAccountEnabledRequest>,
) -> Result<Json<SetAccountEnabledResponse>, AppError> {
    actor.require_global_admin()?;
    if user_id == DELETED_USER_ID {
        return Err(AppError::Coded {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            detail: "Account not found".into(),
        });
    }
    if !request.enabled && actor.user_id == user_id {
        return Err(AppError::BadRequest(
            "You cannot disable your own account".into(),
        ));
    }

    let (ip, user_agent) = request_info(&headers);
    let mut tx = state.pool.begin().await.map_err(|error| {
        tracing::error!(%error, "failed to begin account access update");
        AppError::InternalMsg("Failed to update account".into())
    })?;
    let account = sqlx::query_as::<_, LockedAccount>(
        r#"SELECT email,
                  COALESCE(email_verified, false) AS email_verified,
                  enabled,
                  access_reason
           FROM users
           WHERE id = $1
           FOR UPDATE"#,
    )
    .bind(&user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to load account access state");
        AppError::InternalMsg("Failed to update account".into())
    })?
    .ok_or(AppError::Coded {
        status: StatusCode::NOT_FOUND,
        code: "not_found",
        detail: "Account not found".into(),
    })?;

    if request.enabled {
        refuse_enabling(&mut tx, &user_id).await?;
    }
    // With mail an access request is verified first, and enabling sends the
    // ready email. A server with no mail cannot verify anyone, so enabling is
    // the admin vouching for the address (#4121), and nothing is sent.
    let mail = state.email.is_configured();
    if request.enabled && mail && account.access_reason.is_some() && !account.email_verified {
        return Err(AppError::BadRequest(
            "Verify the account email before enabling access".into(),
        ));
    }
    let vouches = request.enabled && !mail && !account.email_verified;

    if account.enabled != request.enabled {
        sqlx::query(
            "UPDATE users SET enabled = $1, updated_at = NOW(), \
             cloud_activated_at = CASE WHEN $1 THEN COALESCE(cloud_activated_at, NOW()) \
                                       ELSE cloud_activated_at END, \
             email_vouched_by = CASE WHEN $3 THEN COALESCE(email_vouched_by, 'admin') \
                                     ELSE email_vouched_by END \
             WHERE id = $2",
        )
        .bind(request.enabled)
        .bind(&user_id)
        .bind(vouches)
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to update account access state");
            AppError::InternalMsg("Failed to update account".into())
        })?;

        sqlx::query(
            r#"INSERT INTO audit_logs
                   (id, timestamp, action, user_id, target_user_id, ip_address,
                    user_agent, metadata, severity)
               VALUES ($1, NOW(), $2, $3, $4, $5, $6, $7, 'info')"#,
        )
        .bind(hex_id())
        .bind(if request.enabled {
            "admin.account.enabled"
        } else {
            "admin.account.disabled"
        })
        .bind(&actor.user_id)
        .bind(&user_id)
        .bind(&ip)
        .bind(&user_agent)
        .bind(json!({ "enabled": request.enabled, "email": &account.email, "vouched": vouches }))
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to audit account access update");
            AppError::InternalMsg("Failed to update account".into())
        })?;
    }

    tx.commit().await.map_err(|error| {
        tracing::error!(%error, "failed to commit account access update");
        AppError::InternalMsg("Failed to update account".into())
    })?;

    if request.enabled && mail {
        let login_url = format!("{}/login", state.frontend_url.trim_end_matches('/'));
        if let Err(error) =
            send_access_enabled_email(&state.email, &account.email, &login_url).await
        {
            tracing::error!(%error, target_user_id = %user_id, "failed to send account enabled email");
            return Err(AppError::ServiceUnavailable(
                "Account access was updated, but the ready email could not be sent. Try again shortly."
                    .into(),
            ));
        }
    }

    Ok(Json(SetAccountEnabledResponse {
        enabled: request.enabled,
    }))
}

/// At most one verification link per address in this window, however often an
/// administrator asks; the same window as a sign-in's resend.
const RESEND_VERIFICATION_INTERVAL_SECS: i64 = 5 * 60;

fn account_not_found() -> AppError {
    AppError::Coded {
        status: StatusCode::NOT_FOUND,
        code: "not_found",
        detail: "Account not found".into(),
    }
}

/// Sends a fresh 24-hour verification link to an account that hasn't
/// verified its email, for an administrator helping someone whose link was
/// lost. Audited with the administrator as the actor.
async fn resend_account_verification(
    State(state): State<AccessAdminState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    actor: AuthUser,
) -> Result<(StatusCode, Json<ResendVerificationResponse>), AppError> {
    actor.require_global_admin()?;
    if user_id == DELETED_USER_ID {
        return Err(account_not_found());
    }
    let failed = |error: sqlx::Error| {
        tracing::error!(%error, "failed to resend account verification");
        AppError::InternalMsg("Failed to resend verification".into())
    };
    let (ip, user_agent) = request_info(&headers);
    // An address SES suppressed would get nothing: say why, send nothing
    // (#4548). SES is asked before the transaction, never under the row
    // lock; an account that is gone or verified is refused below as before.
    let unverified: Option<String> = sqlx::query_scalar(
        "SELECT email FROM users WHERE id = $1 AND NOT COALESCE(email_verified, false)",
    )
    .bind(&user_id)
    .fetch_optional(&state.pool)
    .await
    .map_err(failed)?;
    if let Some(address) = unverified
        && let Some(refusal) = crate::undeliverable::refusal(
            &state.email,
            &address,
            crate::undeliverable::Asker::Admin,
        )
        .await
    {
        return Err(refusal);
    }
    let mut tx = state.pool.begin().await.map_err(failed)?;
    let (email, email_verified) = sqlx::query_as::<_, (String, bool)>(
        "SELECT email, COALESCE(email_verified, false) FROM users WHERE id = $1 FOR UPDATE",
    )
    .bind(&user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(failed)?
    .ok_or_else(account_not_found)?;
    if email_verified {
        return Err(AppError::Conflict(
            "This account's email is already verified".into(),
        ));
    }
    // A link sent in the last few minutes counts as this one, so repeated
    // clicks don't flood the inbox or pile up rows. `created_at` is a
    // timestamp without time zone that create_verification writes from
    // Utc::now(), so it compares exactly with this UTC value; a row written
    // with the column's DEFAULT now() would match only in a UTC session.
    let since =
        crate::time_util::utc_naive_now() - Duration::seconds(RESEND_VERIFICATION_INTERVAL_SECS);
    let recent: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM verifications WHERE identifier = $1 AND purpose = $2 AND created_at > $3)",
    )
    .bind(&email)
    .bind(VerificationPurpose::EmailVerification.as_str())
    .bind(since)
    .fetch_one(&mut *tx)
    .await
    .map_err(failed)?;
    if recent {
        tx.commit().await.map_err(failed)?;
        return Ok((
            StatusCode::ACCEPTED,
            Json(ResendVerificationResponse { sent: true }),
        ));
    }
    if !state.email.is_configured() {
        return Err(AppError::ServiceUnavailable(
            "Account email is temporarily unavailable".into(),
        ));
    }
    let token = create_verification_in_transaction(
        &mut tx,
        &email,
        VerificationPurpose::EmailVerification,
        Duration::hours(24),
    )
    .await?;
    tx.commit().await.map_err(failed)?;

    let verify_url = format!(
        "{}/verify-email?token={token}",
        state.frontend_url.trim_end_matches('/')
    );
    let delivered = match send_verification_email(&state.email, &email, &verify_url).await {
        Ok(()) => true,
        Err(error) => {
            tracing::error!(%error, target_user_id = %user_id, "failed to send account verification email");
            false
        }
    };
    // Audited after the send, so the entry says whether the email went out.
    sqlx::query(
        r#"INSERT INTO audit_logs
               (id, timestamp, action, user_id, target_user_id, ip_address,
                user_agent, metadata, severity)
           VALUES ($1, NOW(), 'admin.account.verification_resent', $2, $3, $4, $5, $6, 'info')"#,
    )
    .bind(hex_id())
    .bind(&actor.user_id)
    .bind(&user_id)
    .bind(&ip)
    .bind(&user_agent)
    .bind(json!({ "email": &email, "delivered": delivered }))
    .execute(&state.pool)
    .await
    .map_err(failed)?;
    if !delivered {
        return Err(AppError::ServiceUnavailable(
            "The verification email could not be sent. Try again shortly.".into(),
        ));
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(ResendVerificationResponse { sent: true }),
    ))
}

async fn set_account_cloud_activation(
    State(state): State<AccessAdminState>,
    Path(user_id): Path<String>,
    headers: HeaderMap,
    actor: AuthUser,
    ValidatedJson(request): ValidatedJson<SetCloudActivationRequest>,
) -> Result<Json<SetCloudActivationResponse>, AppError> {
    actor.require_global_admin()?;
    if user_id == DELETED_USER_ID {
        return Err(account_not_found());
    }
    if !request.active && actor.user_id == user_id {
        return Err(AppError::BadRequest(
            "You cannot pause cloud activation on your own account".into(),
        ));
    }

    let (ip, user_agent) = request_info(&headers);
    let mut tx = state.pool.begin().await.map_err(|error| {
        tracing::error!(%error, "failed to begin cloud activation update");
        AppError::InternalMsg("Failed to update cloud activation".into())
    })?;
    let account = sqlx::query_as::<_, LockedAccount>(
        r#"SELECT email,
                  COALESCE(email_verified, false) AS email_verified,
                  enabled,
                  access_reason
           FROM users
           WHERE id = $1
           FOR UPDATE"#,
    )
    .bind(&user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to load account for cloud activation");
        AppError::InternalMsg("Failed to update cloud activation".into())
    })?
    .ok_or_else(account_not_found)?;

    if request.active {
        refuse_enabling(&mut tx, &user_id).await?;
    }
    let mail = state.email.is_configured();
    if request.active && mail && !account.email_verified {
        return Err(AppError::BadRequest(
            "Verify the account email before activating cloud access".into(),
        ));
    }

    let organizations = if request.active {
        sqlx::query(
            "UPDATE users \
                SET cloud_activated_at = COALESCE(cloud_activated_at, NOW()), \
                    enabled = true, \
                    updated_at = NOW() \
              WHERE id = $1",
        )
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to activate account cloud access");
            AppError::InternalMsg("Failed to update cloud activation".into())
        })?;

        sqlx::query_as::<_, ActivatedOrganizationRow>(
            "UPDATE organizations \
                SET cloud_activated_at = COALESCE(cloud_activated_at, NOW()), \
                    updated_at = NOW() \
              WHERE id IN (SELECT org_id FROM org_members WHERE user_id = $1 AND role = 'owner') \
                AND deletion_state = 'active' \
             RETURNING id, name, slug, pending_plan",
        )
        .bind(&user_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to activate account organizations");
            AppError::InternalMsg("Failed to update cloud activation".into())
        })?
    } else {
        sqlx::query(
            "UPDATE users \
                SET cloud_activated_at = NULL, \
                    updated_at = NOW() \
              WHERE id = $1",
        )
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to pause account cloud access");
            AppError::InternalMsg("Failed to update cloud activation".into())
        })?;

        sqlx::query(
            "UPDATE organizations \
                SET cloud_activated_at = NULL, \
                    updated_at = NOW() \
              WHERE id IN ( \
                  SELECT m.org_id FROM org_members m \
                   WHERE m.user_id = $1 AND m.role = 'owner' \
                     AND NOT EXISTS ( \
                         SELECT 1 FROM org_members other \
                          WHERE other.org_id = m.org_id \
                            AND other.role = 'owner' \
                            AND other.user_id <> $1 \
                     ) \
              )",
        )
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to pause owned organizations");
            AppError::InternalMsg("Failed to update cloud activation".into())
        })?;
        Vec::new()
    };

    sqlx::query(
        r#"INSERT INTO audit_logs
               (id, timestamp, action, user_id, target_user_id, ip_address,
                user_agent, metadata, severity)
           VALUES ($1, NOW(), $2, $3, $4, $5, $6, $7, 'info')"#,
    )
    .bind(hex_id())
    .bind(if request.active {
        "admin.account.cloud_activated"
    } else {
        "admin.account.cloud_paused"
    })
    .bind(&actor.user_id)
    .bind(&user_id)
    .bind(&ip)
    .bind(&user_agent)
    .bind(json!({
        "active": request.active,
        "email": &account.email,
        "org_ids": organizations.iter().map(|org| org.id.as_str()).collect::<Vec<_>>(),
    }))
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to audit cloud activation update");
        AppError::InternalMsg("Failed to update cloud activation".into())
    })?;

    tx.commit().await.map_err(|error| {
        tracing::error!(%error, "failed to commit cloud activation update");
        AppError::InternalMsg("Failed to update cloud activation".into())
    })?;

    if request.active && request.send_email && mail {
        let primary = organizations.first();
        let (action_label, action_url) = activation_email_cta(
            &state.frontend_url,
            primary.map(|org| org.slug.as_str()),
            false,
        );
        if let Err(error) = send_cloud_activated_email(
            &state.email,
            &account.email,
            primary.map(|org| org.name.as_str()),
            primary.map(|org| org.slug.as_str()),
            None,
            None,
            action_label,
            &action_url,
        )
        .await
        {
            tracing::error!(%error, target_user_id = %user_id, "failed to send cloud activation email");
            return Err(AppError::ServiceUnavailable(
                "Account cloud access was activated, but the activation email could not be sent."
                    .into(),
            ));
        }
    }

    Ok(Json(SetCloudActivationResponse {
        activated: request.active,
        email: account.email,
        organizations,
    }))
}

fn activation_email_cta(
    frontend_url: &str,
    org_slug: Option<&str>,
    payment_action_required: bool,
) -> (&'static str, String) {
    let base = frontend_url.trim_end_matches('/');
    match org_slug.map(str::trim).filter(|slug| !slug.is_empty()) {
        Some(slug) if payment_action_required => {
            ("Complete billing setup", format!("{base}/{slug}/billing"))
        }
        Some(slug) => ("Create your first sandbox", format!("{base}/{slug}/new/")),
        None => ("Open Codewire Dashboard", format!("{base}/dashboard/")),
    }
}

async fn send_account_activation_email(
    State(state): State<AccessAdminState>,
    Path(user_id): Path<String>,
    actor: AuthUser,
    ValidatedJson(request): ValidatedJson<SendActivationEmailRequest>,
) -> Result<Json<SendActivationEmailResponse>, AppError> {
    actor.require_global_admin()?;
    if user_id == DELETED_USER_ID {
        return Err(account_not_found());
    }
    let email: String = sqlx::query_scalar("SELECT email FROM users WHERE id = $1")
        .bind(&user_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to load user for activation email");
            AppError::InternalMsg("Failed to send activation email".into())
        })?
        .ok_or_else(account_not_found)?;
    if !state.email.is_configured() {
        return Ok(Json(SendActivationEmailResponse { sent: false }));
    }
    let (action_label, action_url) = activation_email_cta(
        &state.frontend_url,
        request.org_slug.as_deref(),
        request.payment_action_required,
    );
    send_cloud_activated_email(
        &state.email,
        &email,
        request.org_name.as_deref(),
        request.org_slug.as_deref(),
        request.plan_summary.as_deref(),
        request.billing_note.as_deref(),
        action_label,
        &action_url,
    )
    .await
    .map_err(|error| {
        tracing::error!(%error, target_user_id = %user_id, "failed to send activation email");
        AppError::ServiceUnavailable(
            "Cloud access was activated, but the activation email could not be sent.".into(),
        )
    })?;
    Ok(Json(SendActivationEmailResponse { sent: true }))
}

pub fn router(pool: PgPool, frontend_url: String, email: EmailClient, auth: AuthState) -> Router {
    Router::new()
        .route("/api/admin/accounts", get(list_accounts))
        .route(
            "/api/admin/accounts/{user_id}/enabled",
            post(set_account_enabled),
        )
        .route(
            "/api/admin/accounts/{user_id}/activation",
            post(set_account_cloud_activation),
        )
        .route(
            "/api/admin/accounts/{user_id}/activation-email",
            post(send_account_activation_email),
        )
        .route(
            "/api/admin/accounts/{user_id}/resend-verification",
            post(resend_account_verification),
        )
        .route_layer(middleware::from_fn_with_state(auth, require_session_auth))
        .with_state(AccessAdminState {
            pool,
            frontend_url,
            email,
        })
}

#[cfg(test)]
mod activation_email_tests {
    use super::activation_email_cta;

    #[test]
    fn activation_email_cta_deep_links_create_or_billing() {
        assert_eq!(
            activation_email_cta("https://codewire.sh/", Some("acme"), false),
            (
                "Create your first sandbox",
                "https://codewire.sh/acme/new/".to_owned(),
            )
        );
        assert_eq!(
            activation_email_cta("https://codewire.sh", Some("acme"), true),
            (
                "Complete billing setup",
                "https://codewire.sh/acme/billing".to_owned(),
            )
        );
        assert_eq!(
            activation_email_cta("https://codewire.sh", None, false),
            (
                "Open Codewire Dashboard",
                "https://codewire.sh/dashboard/".to_owned(),
            )
        );
    }
}
