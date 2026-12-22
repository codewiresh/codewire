//! Super-admin operational notice sender (`codewire-idp`).
//!
//! Covers mandatory security, billing, breaking-change, and service-disruption
//! notices over `hello@codewire.sh`. Product updates and newsletters live in
//! Liminal CMS (`newsletter.codewire.sh`) and are never sent here.

pub mod worker;

#[cfg(test)]
mod tests;

use std::collections::HashSet;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::middleware;
use axum::routing::{get, post};
use axum::{Json, Router};
use codewire_email::{Email, EmailClient, Suppression};
use codewire_server_core::account_deletion::DELETED_USER_ID;
use codewire_server_core::auth::{AuthState, AuthUser, require_session_auth};
use codewire_server_core::{AppError, ValidatedJson};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::auth_session::{hex_id, request_info};

const MAX_SUBJECT_CHARS: usize = 200;
const MAX_BODY_CHARS: usize = 20_000;
const MAX_ORG_REFS: usize = 100;
const MAX_NOTICES_PER_HOUR: i64 = 10;
const MAX_TEST_SENDS_PER_10_MIN: i64 = 5;
const RECENT_NOTICES_LIMIT: i64 = 50;
const ORGS_LIST_LIMIT: i64 = 200;

#[derive(Clone)]
struct OperationalNoticeState {
    pool: PgPool,
    email: EmailClient,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NoticeCategory {
    Security,
    Billing,
    BreakingChange,
    ServiceDisruption,
}

impl NoticeCategory {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Billing => "billing",
            Self::BreakingChange => "breaking_change",
            Self::ServiceDisruption => "service_disruption",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Security => "Security advisory",
            Self::Billing => "Billing notice",
            Self::BreakingChange => "Breaking change",
            Self::ServiceDisruption => "Service disruption",
        }
    }

    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "security" => Some(Self::Security),
            "billing" => Some(Self::Billing),
            "breaking_change" => Some(Self::BreakingChange),
            "service_disruption" => Some(Self::ServiceDisruption),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AudienceKind {
    AllActiveVerified,
    BillingPlan,
    Organizations,
}

impl AudienceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AllActiveVerified => "all_active_verified",
            Self::BillingPlan => "billing_plan",
            Self::Organizations => "organizations",
        }
    }
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct NoticeDraftRequest {
    pub category: NoticeCategory,
    pub audience_kind: AudienceKind,
    #[serde(default)]
    pub billing_plan: Option<String>,
    #[serde(default)]
    pub organization_refs: Vec<String>,
    pub subject: String,
    pub body: String,
}

#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct SendNoticeRequest {
    #[serde(flatten)]
    pub draft: NoticeDraftRequest,
    pub confirmed: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationalNoticePreviewResponse {
    pub recipient_count: i64,
    pub audience_summary: String,
    pub subject: String,
    pub html: String,
    pub text: String,
    pub mail_configured: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestSendResponse {
    pub sent: bool,
    pub recipient_email: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueueNoticeResponse {
    pub notice_id: String,
    pub recipient_count: i32,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct OperationalNoticeSummary {
    pub id: String,
    pub created_by_email: String,
    pub category: String,
    pub audience_kind: String,
    pub audience_filter: serde_json::Value,
    pub subject: String,
    pub recipient_count: i32,
    pub status: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub completed_at: Option<OffsetDateTime>,
    pub pending_count: i64,
    pub sent_count: i64,
    pub skipped_suppressed_count: i64,
    pub failed_count: i64,
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
#[serde(rename_all = "camelCase")]
pub struct TargetOrganizationOption {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub billing_plan: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OperationalNoticeListResponse {
    pub mail_configured: bool,
    pub actor_email: String,
    pub billing_plans: Vec<String>,
    pub organizations: Vec<TargetOrganizationOption>,
    pub notices: Vec<OperationalNoticeSummary>,
}

#[derive(Debug, Clone, sqlx::FromRow)]
struct EligibleRecipient {
    user_id: String,
    email: String,
}

#[derive(Debug, Clone)]
struct ValidatedDraft {
    category: NoticeCategory,
    audience_kind: AudienceKind,
    billing_plan: Option<String>,
    organization_refs: Vec<String>,
    subject: String,
    body: String,
}

fn sanitize_subject(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control() && *c != '\u{2028}' && *c != '\u{2029}')
        .collect::<String>()
        .trim()
        .to_owned()
}

fn normalize_body(raw: &str) -> String {
    raw.replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim()
        .to_owned()
}

fn validate_draft(input: &NoticeDraftRequest) -> Result<ValidatedDraft, AppError> {
    let subject = sanitize_subject(&input.subject);
    if subject.is_empty() {
        return Err(AppError::BadRequest("Subject is required.".into()));
    }
    if subject.chars().count() > MAX_SUBJECT_CHARS {
        return Err(AppError::BadRequest(
            format!("Subject must be at most {MAX_SUBJECT_CHARS} characters.").into(),
        ));
    }
    let body = normalize_body(&input.body);
    if body.is_empty() {
        return Err(AppError::BadRequest("Message body is required.".into()));
    }
    if body.chars().count() > MAX_BODY_CHARS {
        return Err(AppError::BadRequest(
            format!("Message body must be at most {MAX_BODY_CHARS} characters.").into(),
        ));
    }

    let mut billing_plan = None;
    let mut organization_refs = Vec::new();
    match input.audience_kind {
        AudienceKind::AllActiveVerified => {}
        AudienceKind::BillingPlan => {
            let plan = input
                .billing_plan
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    AppError::BadRequest("Select a billing plan for this audience.".into())
                })?;
            if plan.len() > 64
                || !plan
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(AppError::BadRequest("Invalid billing plan.".into()));
            }
            billing_plan = Some(plan.to_owned());
        }
        AudienceKind::Organizations => {
            let mut seen = HashSet::new();
            for raw in &input.organization_refs {
                for token in raw.split([',', '\n', ';']) {
                    let trimmed = token.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if trimmed.len() > 128
                        || !trimmed
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    {
                        return Err(AppError::BadRequest(
                            format!("Invalid organization identifier or slug: {trimmed}").into(),
                        ));
                    }
                    if seen.insert(trimmed.to_owned()) {
                        organization_refs.push(trimmed.to_owned());
                    }
                }
            }
            if organization_refs.is_empty() {
                return Err(AppError::BadRequest(
                    "Select or enter at least one organization.".into(),
                ));
            }
            if organization_refs.len() > MAX_ORG_REFS {
                return Err(AppError::BadRequest(
                    format!("Target at most {MAX_ORG_REFS} organizations per notice.").into(),
                ));
            }
        }
    }

    Ok(ValidatedDraft {
        category: input.category,
        audience_kind: input.audience_kind,
        billing_plan,
        organization_refs,
        subject,
        body,
    })
}

/// Renders a mandatory operational notice using the shared Codewire plain email
/// layout (no images, no tracking pixels, no marketing unsubscribe link).
pub fn render_operational_email(
    category: NoticeCategory,
    subject: &str,
    body: &str,
    is_test: bool,
) -> Email {
    let rendered_subject = if is_test {
        format!("[TEST] {subject}")
    } else {
        subject.to_owned()
    };
    let mut email = Email::new(rendered_subject, subject);
    for block in body.split("\n\n") {
        let trimmed = block.trim();
        if !trimmed.is_empty() {
            email = email.paragraph(trimmed);
        }
    }
    email.reason(format!(
        "{} · Mandatory operational notice sent to active Codewire accounts.",
        category.label()
    ))
}

fn audience_summary(draft: &ValidatedDraft) -> String {
    match draft.audience_kind {
        AudienceKind::AllActiveVerified => "All active verified users".to_owned(),
        AudienceKind::BillingPlan => format!(
            "Active verified users in organizations on the {} plan",
            draft.billing_plan.as_deref().unwrap_or("selected")
        ),
        AudienceKind::Organizations => {
            let count = draft.organization_refs.len();
            if count == 1 {
                format!(
                    "Active verified members of organization {}",
                    draft.organization_refs[0]
                )
            } else {
                format!("Active verified members of {count} selected organizations")
            }
        }
    }
}

fn audience_filter_json(draft: &ValidatedDraft) -> serde_json::Value {
    match draft.audience_kind {
        AudienceKind::AllActiveVerified => json!({}),
        AudienceKind::BillingPlan => json!({ "billing_plan": draft.billing_plan }),
        AudienceKind::Organizations => json!({ "organizations": draft.organization_refs }),
    }
}

async fn resolve_recipients(
    pool: &PgPool,
    draft: &ValidatedDraft,
) -> Result<Vec<EligibleRecipient>, AppError> {
    let rows = match draft.audience_kind {
        AudienceKind::AllActiveVerified => {
            sqlx::query_as::<_, EligibleRecipient>(
                r#"SELECT DISTINCT ON (LOWER(btrim(u.email)))
                          u.id AS user_id,
                          btrim(u.email) AS email
                     FROM users u
                    WHERE u.email_verified = true
                      AND u.enabled = true
                      AND u.suspended_at IS NULL
                      AND u.id <> $1
                      AND btrim(u.email) <> ''
                    ORDER BY LOWER(btrim(u.email)), u.created_at ASC NULLS LAST, u.id ASC"#,
            )
            .bind(DELETED_USER_ID)
            .fetch_all(pool)
            .await
        }
        AudienceKind::BillingPlan => {
            let plan = draft.billing_plan.as_deref().unwrap_or_default();
            sqlx::query_as::<_, EligibleRecipient>(
                r#"SELECT DISTINCT ON (LOWER(btrim(u.email)))
                          u.id AS user_id,
                          btrim(u.email) AS email
                     FROM users u
                     JOIN org_members m ON m.user_id = u.id
                     JOIN organizations o ON o.id = m.org_id
                    WHERE u.email_verified = true
                      AND u.enabled = true
                      AND u.suspended_at IS NULL
                      AND u.id <> $1
                      AND btrim(u.email) <> ''
                      AND o.deletion_state = 'active'
                      AND o.billing_plan = $2
                    ORDER BY LOWER(btrim(u.email)), u.created_at ASC NULLS LAST, u.id ASC"#,
            )
            .bind(DELETED_USER_ID)
            .bind(plan)
            .fetch_all(pool)
            .await
        }
        AudienceKind::Organizations => {
            sqlx::query_as::<_, EligibleRecipient>(
                r#"SELECT DISTINCT ON (LOWER(btrim(u.email)))
                          u.id AS user_id,
                          btrim(u.email) AS email
                     FROM users u
                     JOIN org_members m ON m.user_id = u.id
                     JOIN organizations o ON o.id = m.org_id
                    WHERE u.email_verified = true
                      AND u.enabled = true
                      AND u.suspended_at IS NULL
                      AND u.id <> $1
                      AND btrim(u.email) <> ''
                      AND o.deletion_state = 'active'
                      AND (o.id = ANY($2) OR o.slug = ANY($2))
                    ORDER BY LOWER(btrim(u.email)), u.created_at ASC NULLS LAST, u.id ASC"#,
            )
            .bind(DELETED_USER_ID)
            .bind(&draft.organization_refs)
            .fetch_all(pool)
            .await
        }
    };
    rows.map_err(|error| {
        tracing::error!(%error, "failed to resolve operational notice recipients");
        AppError::InternalMsg("Failed to resolve operational notice recipients".into())
    })
}

async fn load_actor_email(pool: &PgPool, user_id: &str) -> Result<String, AppError> {
    sqlx::query_scalar::<_, String>("SELECT btrim(email) FROM users WHERE id = $1")
        .bind(user_id)
        .fetch_optional(pool)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to load admin email");
            AppError::InternalMsg("Failed to load admin account".into())
        })?
        .filter(|email| !email.is_empty())
        .ok_or_else(|| AppError::NotFound("Admin account email not found".into()))
}

async fn list_notices(
    State(state): State<OperationalNoticeState>,
    actor: AuthUser,
) -> Result<Json<OperationalNoticeListResponse>, AppError> {
    actor.require_global_admin()?;
    let actor_email = load_actor_email(&state.pool, &actor.user_id).await?;

    let notices = sqlx::query_as::<_, OperationalNoticeSummary>(
        r#"SELECT n.id::text AS id,
                  n.created_by_email,
                  n.category,
                  n.audience_kind,
                  n.audience_filter,
                  n.subject,
                  n.recipient_count,
                  n.status,
                  n.created_at,
                  n.completed_at,
                  COALESCE(COUNT(d.id) FILTER (WHERE d.status IN ('pending', 'sending')), 0) AS pending_count,
                  COALESCE(COUNT(d.id) FILTER (WHERE d.status = 'sent'), 0) AS sent_count,
                  COALESCE(COUNT(d.id) FILTER (WHERE d.status = 'skipped_suppressed'), 0) AS skipped_suppressed_count,
                  COALESCE(COUNT(d.id) FILTER (WHERE d.status = 'failed'), 0) AS failed_count
             FROM admin_operational_notices n
             LEFT JOIN admin_operational_notice_deliveries d ON d.notice_id = n.id
            GROUP BY n.id
            ORDER BY n.created_at DESC
            LIMIT $1"#,
    )
    .bind(RECENT_NOTICES_LIMIT)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to list operational notices");
        AppError::InternalMsg("Failed to list operational notices".into())
    })?;

    let billing_plans = sqlx::query_scalar::<_, String>(
        r#"SELECT DISTINCT billing_plan
             FROM organizations
            WHERE deletion_state = 'active'
              AND btrim(billing_plan) <> ''
            ORDER BY billing_plan ASC"#,
    )
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to list billing plans");
        AppError::InternalMsg("Failed to list billing plans".into())
    })?;

    let organizations = sqlx::query_as::<_, TargetOrganizationOption>(
        r#"SELECT id, name, slug, billing_plan
             FROM organizations
            WHERE deletion_state = 'active'
            ORDER BY name ASC, slug ASC
            LIMIT $1"#,
    )
    .bind(ORGS_LIST_LIMIT)
    .fetch_all(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to list target organizations");
        AppError::InternalMsg("Failed to list organizations".into())
    })?;

    Ok(Json(OperationalNoticeListResponse {
        mail_configured: state.email.is_configured(),
        actor_email,
        billing_plans,
        organizations,
        notices,
    }))
}

async fn preview_notice(
    State(state): State<OperationalNoticeState>,
    actor: AuthUser,
    ValidatedJson(request): ValidatedJson<NoticeDraftRequest>,
) -> Result<Json<OperationalNoticePreviewResponse>, AppError> {
    actor.require_global_admin()?;
    let draft = validate_draft(&request)?;
    let recipients = resolve_recipients(&state.pool, &draft).await?;
    let rendered = render_operational_email(draft.category, &draft.subject, &draft.body, false);
    let recipient_count = i64::try_from(recipients.len()).unwrap_or(i64::MAX);

    Ok(Json(OperationalNoticePreviewResponse {
        recipient_count,
        audience_summary: audience_summary(&draft),
        subject: rendered.subject.clone(),
        html: rendered.html(),
        text: rendered.text(),
        mail_configured: state.email.is_configured(),
    }))
}

async fn test_send_notice(
    State(state): State<OperationalNoticeState>,
    headers: HeaderMap,
    actor: AuthUser,
    ValidatedJson(request): ValidatedJson<NoticeDraftRequest>,
) -> Result<Json<TestSendResponse>, AppError> {
    actor.require_global_admin()?;
    let draft = validate_draft(&request)?;
    if !state.email.is_configured() {
        return Err(AppError::ServiceUnavailable(
            "Transactional email is not configured on this server.".into(),
        ));
    }

    let recent_tests: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*)
             FROM audit_logs
            WHERE user_id = $1
              AND action = 'admin.operational_notice.test_sent'
              AND timestamp >= NOW() - INTERVAL '10 minutes'"#,
    )
    .bind(&actor.user_id)
    .fetch_one(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to check test-send rate limit");
        AppError::InternalMsg("Failed to check test-send rate limit".into())
    })?;
    if recent_tests >= MAX_TEST_SENDS_PER_10_MIN {
        return Err(AppError::Coded {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            detail: "Test-send limit reached (5 per 10 minutes). Wait a few minutes before sending another test."
                .into(),
        });
    }

    let recipient_email = load_actor_email(&state.pool, &actor.user_id).await?;
    match state.email.suppression(&recipient_email).await {
        Suppression::Bounced => {
            return Err(AppError::BadRequest(
                "Your admin email address is on the SES bounce suppression list.".into(),
            ));
        }
        Suppression::Complained => {
            return Err(AppError::BadRequest(
                "Your admin email address is on the SES complaint suppression list.".into(),
            ));
        }
        Suppression::NotSuppressed | Suppression::Unknown => {}
    }

    let rendered = render_operational_email(draft.category, &draft.subject, &draft.body, true);
    state
        .email
        .send(&recipient_email, &rendered)
        .await
        .map_err(|error| {
            tracing::error!(%error, "failed to send operational notice test email");
            AppError::ServiceUnavailable("Failed to deliver test operational notice email.".into())
        })?;

    let (ip, user_agent) = request_info(&headers);
    if let Err(error) = sqlx::query(
        r#"INSERT INTO audit_logs
               (id, timestamp, action, user_id, target_user_id, ip_address,
                user_agent, metadata, severity)
           VALUES ($1, NOW(), 'admin.operational_notice.test_sent', $2, $2, $3, $4, $5, 'info')"#,
    )
    .bind(hex_id())
    .bind(&actor.user_id)
    .bind(&ip)
    .bind(&user_agent)
    .bind(json!({
        "category": draft.category.as_str(),
        "subject": draft.subject,
        "recipient_email": recipient_email,
    }))
    .execute(&state.pool)
    .await
    {
        tracing::warn!(%error, "failed to record operational notice test-send audit log");
    }

    Ok(Json(TestSendResponse {
        sent: true,
        recipient_email,
    }))
}

async fn queue_notice(
    State(state): State<OperationalNoticeState>,
    headers: HeaderMap,
    actor: AuthUser,
    ValidatedJson(request): ValidatedJson<SendNoticeRequest>,
) -> Result<Json<QueueNoticeResponse>, AppError> {
    actor.require_global_admin()?;
    if !request.confirmed {
        return Err(AppError::BadRequest(
            "Explicit confirmation is required before queuing an operational notice.".into(),
        ));
    }
    let draft = validate_draft(&request.draft)?;
    if !state.email.is_configured() {
        return Err(AppError::ServiceUnavailable(
            "Transactional email is not configured on this server.".into(),
        ));
    }

    let recent_notices: i64 = sqlx::query_scalar(
        r#"SELECT COUNT(*)
             FROM admin_operational_notices
            WHERE created_at >= NOW() - INTERVAL '1 hour'"#,
    )
    .fetch_one(&state.pool)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to check operational notice rate limit");
        AppError::InternalMsg("Failed to check operational notice rate limit".into())
    })?;
    if recent_notices >= MAX_NOTICES_PER_HOUR {
        return Err(AppError::Coded {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            detail: "Operational notice rate limit reached (10 notices per hour).".into(),
        });
    }

    let actor_email = load_actor_email(&state.pool, &actor.user_id).await?;
    let recipients = resolve_recipients(&state.pool, &draft).await?;
    if recipients.is_empty() {
        return Err(AppError::BadRequest(
            "No eligible active verified users match this audience.".into(),
        ));
    }

    let recipient_count = i32::try_from(recipients.len()).map_err(|_| {
        AppError::BadRequest("Recipient count exceeds supported batch size.".into())
    })?;
    let filter_json = audience_filter_json(&draft);
    let (ip, user_agent) = request_info(&headers);

    let mut tx = state.pool.begin().await.map_err(|error| {
        tracing::error!(%error, "failed to start operational notice transaction");
        AppError::InternalMsg("Failed to queue operational notice".into())
    })?;

    let notice_id: String = sqlx::query_scalar(
        r#"INSERT INTO admin_operational_notices
               (id, created_by, created_by_email, category, audience_kind,
                audience_filter, subject, body, recipient_count, status)
           VALUES (gen_random_uuid(), $1, $2, $3, $4, $5, $6, $7, $8, 'queued')
        RETURNING id::text"#,
    )
    .bind(&actor.user_id)
    .bind(&actor_email)
    .bind(draft.category.as_str())
    .bind(draft.audience_kind.as_str())
    .bind(&filter_json)
    .bind(&draft.subject)
    .bind(&draft.body)
    .bind(recipient_count)
    .fetch_one(&mut *tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to insert operational notice");
        AppError::InternalMsg("Failed to queue operational notice".into())
    })?;

    let user_ids: Vec<&str> = recipients.iter().map(|r| r.user_id.as_str()).collect();
    let emails: Vec<&str> = recipients.iter().map(|r| r.email.as_str()).collect();

    sqlx::query(
        r#"INSERT INTO admin_operational_notice_deliveries
               (id, notice_id, user_id, recipient_email)
           SELECT gen_random_uuid(), $1::uuid, u_id, r_email
             FROM UNNEST($2::text[], $3::text[])
               AS t(u_id, r_email)
           ON CONFLICT (notice_id, recipient_email) DO NOTHING"#,
    )
    .bind(&notice_id)
    .bind(&user_ids)
    .bind(&emails)
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to insert operational notice deliveries");
        AppError::InternalMsg("Failed to queue operational notice deliveries".into())
    })?;

    sqlx::query(
        r#"INSERT INTO audit_logs
               (id, timestamp, action, user_id, target_user_id, ip_address,
                user_agent, metadata, severity)
           VALUES ($1, NOW(), 'admin.operational_notice.queued', $2, NULL, $3, $4, $5, 'warning')"#,
    )
    .bind(hex_id())
    .bind(&actor.user_id)
    .bind(&ip)
    .bind(&user_agent)
    .bind(json!({
        "notice_id": &notice_id,
        "category": draft.category.as_str(),
        "audience_kind": draft.audience_kind.as_str(),
        "audience_filter": filter_json,
        "subject": draft.subject,
        "recipient_count": recipient_count,
    }))
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "failed to record operational notice audit log");
        AppError::InternalMsg("Failed to queue operational notice".into())
    })?;

    tx.commit().await.map_err(|error| {
        tracing::error!(%error, "failed to commit operational notice transaction");
        AppError::InternalMsg("Failed to queue operational notice".into())
    })?;

    Ok(Json(QueueNoticeResponse {
        notice_id,
        recipient_count,
        status: "queued".to_owned(),
    }))
}

pub fn router(pool: PgPool, email: EmailClient, auth: AuthState) -> Router {
    Router::new()
        .route(
            "/api/admin/operational-notices",
            get(list_notices).post(queue_notice),
        )
        .route(
            "/api/admin/operational-notices/preview",
            post(preview_notice),
        )
        .route(
            "/api/admin/operational-notices/test-send",
            post(test_send_notice),
        )
        .route_layer(middleware::from_fn_with_state(auth, require_session_auth))
        .with_state(OperationalNoticeState { pool, email })
}
