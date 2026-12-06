//! A global administrator deletes an organization (#4541, journey
//! `org-admin-delete`).
//!
//! `POST /api/admin/organizations/{org_id}/delete` takes the organization's
//! slug, the admin's password and a fresh second factor: an authenticator code
//! in a later time step than any accepted, or an unused recovery code, which
//! it consumes. A failure counts against the admin's sign-in lockout. The
//! proof locks the admin's row; the deletion then locks the organization's,
//! checks again that the actor is still an enabled global admin, and starts
//! the same durable organization deletion pipeline that owners use. Each admin
//! may ask for a fixed number of organization deletions an hour, a count no
//! setting can raise.
//!
//! `GET /api/admin/organizations/{org_id}/deletion-plan` shows the admin what
//! deleting the organization affects before they confirm it: its name, slug,
//! member count, live Sandbox count and current deletion state. It names no
//! money (owner, 2026-11-15, on #3013).

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::middleware;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use codewire_server_core::AppError;
use codewire_server_core::auth::{AuthState, AuthUser, require_session_auth};
use codewire_server_core::org_deletion::{
    begin_admin_organization_deletion_in, organization_deletion_plan,
};
use codewire_server_core::rate_limit::{ADMIN_ORGANIZATION_DELETE, take_fixed_for_user};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;

use crate::auth_session::{
    cookie_digest, exact_origin, hex_id, private, request_info, unavailable, valid_id,
};
use crate::two_factor::{
    Proof, ProofKeys, ProofRequest, TwoFactorReplacementBounds, account_locked, fresh_proof,
    malformed, proof_rejected, validate_proof_request,
};

const BODY_LIMIT_BYTES: usize = 2_048;

#[derive(Clone)]
struct AdminOrganizationDeleteState {
    pool: PgPool,
    session_secret: String,
    frontend_url: String,
}

/// The organization's slug, and the admin's password and second factor.
/// Deliberately not `Debug`: the password and the code are secrets.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeleteOrganizationRequest {
    confirm_slug: String,
    password: String,
    proof: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DeleteOrganizationResponse {
    operation_id: String,
    organization_id: String,
    state: &'static str,
}

/// What deleting the organization affects, for a global administrator's
/// confirmation view.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OrganizationDeletionPlanResponse {
    id: String,
    name: String,
    slug: String,
    members: i64,
    sandboxes: i64,
    deletion_state: &'static str,
    deletion_running: bool,
}

pub fn router(
    pool: PgPool,
    session_secret: String,
    frontend_url: String,
    auth: AuthState,
) -> Router {
    Router::new()
        .route(
            "/api/admin/organizations/{org_id}/delete",
            post(delete_organization),
        )
        .route(
            "/api/admin/organizations/{org_id}/deletion-plan",
            get(deletion_plan),
        )
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .route_layer(middleware::from_fn_with_state(auth, require_session_auth))
        .with_state(AdminOrganizationDeleteState {
            pool,
            session_secret,
            frontend_url,
        })
}

async fn deletion_plan(
    State(state): State<AdminOrganizationDeleteState>,
    Path(org_id): Path<String>,
    actor: AuthUser,
) -> Response {
    private(
        read_deletion_plan(&state.pool, &org_id, &actor)
            .await
            .map(Json),
    )
}

async fn read_deletion_plan(
    pool: &PgPool,
    org_id: &str,
    actor: &AuthUser,
) -> Result<OrganizationDeletionPlanResponse, AppError> {
    actor.require_global_admin()?;
    if !valid_id(org_id) {
        return Err(AppError::NotFound("Organization not found".into()));
    }
    let plan = organization_deletion_plan(pool, org_id).await?;
    Ok(OrganizationDeletionPlanResponse {
        id: plan.id,
        name: plan.name,
        slug: plan.slug,
        members: plan.member_count,
        sandboxes: plan.sandbox_count,
        deletion_state: plan.deletion_state.as_str(),
        deletion_running: plan.deletion_state.is_deleting(),
    })
}

async fn delete_organization(
    State(state): State<AdminOrganizationDeleteState>,
    bounds: Option<Extension<TwoFactorReplacementBounds>>,
    Path(org_id): Path<String>,
    headers: HeaderMap,
    actor: AuthUser,
    request: Result<Json<DeleteOrganizationRequest>, JsonRejection>,
) -> Response {
    let bounds = bounds.map(|Extension(bounds)| bounds).unwrap_or_default();
    let result = tokio::time::timeout(
        bounds.request,
        request_deletion(&state, bounds, &org_id, &headers, &actor, request),
    )
    .await;
    match result {
        Ok(Ok(response)) => private(Json(response)),
        Ok(Err(error)) => private(error),
        Err(_) => private(unavailable()),
    }
}

async fn request_deletion(
    state: &AdminOrganizationDeleteState,
    bounds: TwoFactorReplacementBounds,
    org_id: &str,
    headers: &HeaderMap,
    actor: &AuthUser,
    request: Result<Json<DeleteOrganizationRequest>, JsonRejection>,
) -> Result<DeleteOrganizationResponse, AppError> {
    actor.require_global_admin()?;
    exact_origin(headers, &state.frontend_url)?;
    let digest = cookie_digest(headers)?;
    let Json(request) = request.map_err(|_| malformed())?;
    if !valid_id(org_id) {
        return Err(AppError::NotFound("Organization not found".into()));
    }
    if request.confirm_slug.trim().is_empty() || request.confirm_slug.len() > 128 {
        return Err(malformed());
    }
    let proof_request = ProofRequest {
        account_id: actor.user_id.clone(),
        password: request.password,
        proof: request.proof,
    };
    validate_proof_request(&proof_request)?;

    // The cap counts every attempt, before the password is checked.
    let mut connection = state.pool.acquire().await.map_err(|_| unavailable())?;
    let decision = take_fixed_for_user(&mut connection, &ADMIN_ORGANIZATION_DELETE, &actor.user_id)
        .await
        .map_err(|_| unavailable())?;
    drop(connection);
    if !decision.allowed {
        return Err(AppError::Coded {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            detail: decision
                .refusal("organization deletions", &ADMIN_ORGANIZATION_DELETE)
                .into(),
        });
    }

    let keys = ProofKeys {
        pool: &state.pool,
        session_secret: &state.session_secret,
    };
    let (mut tx, proof) = fresh_proof(keys, bounds.statement, &digest, &proof_request).await?;
    let (ip, user_agent) = request_info(headers);
    let used_recovery_code = match proof {
        Proof::Accepted(account) => account.used_recovery_code,
        Proof::Rejected { now_locked, .. } => {
            audit(
                &mut tx,
                "admin.organization.deletion_refused",
                &actor.user_id,
                (&ip, &user_agent),
                json!({
                    "organization_id": org_id,
                    "reason": "proof_rejected",
                }),
            )
            .await?;
            tx.commit().await.map_err(|_| unavailable())?;
            return Err(if now_locked {
                account_locked()
            } else {
                proof_rejected()
            });
        }
        Proof::Locked { .. } => {
            tx.commit().await.map_err(|_| unavailable())?;
            return Err(account_locked());
        }
    };

    // Any refusal here rolls back the whole transaction, the proof included:
    // nothing was deleted, so the code stays unspent.
    let operation = begin_admin_organization_deletion_in(
        &mut tx,
        org_id,
        &actor.user_id,
        &request.confirm_slug,
    )
    .await?;
    audit(
        &mut tx,
        "admin.organization.deletion_requested",
        &actor.user_id,
        (&ip, &user_agent),
        json!({
            "organization_id": org_id,
            "operation_id": operation.id,
            "generation": operation.generation,
            "proof": if used_recovery_code { "recovery_code" } else { "authenticator" },
        }),
    )
    .await?;
    tx.commit().await.map_err(|_| unavailable())?;
    Ok(DeleteOrganizationResponse {
        operation_id: operation.id,
        organization_id: operation.organization_id,
        state: "deleting",
    })
}

async fn audit(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    action: &str,
    actor: &str,
    (ip, user_agent): (&str, &str),
    metadata: serde_json::Value,
) -> Result<(), AppError> {
    sqlx::query(
        r#"INSERT INTO audit_logs
               (id, timestamp, action, user_id, ip_address,
                user_agent, metadata, severity)
           VALUES ($1, NOW(), $2, $3, $4, $5, $6, 'warn')"#,
    )
    .bind(hex_id())
    .bind(action)
    .bind(actor)
    .bind(ip)
    .bind(user_agent)
    .bind(metadata)
    .execute(&mut **tx)
    .await
    .map_err(|_| unavailable())?;
    Ok(())
}
