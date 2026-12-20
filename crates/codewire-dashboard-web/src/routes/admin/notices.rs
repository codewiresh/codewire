//! `/admin/notices/`: super-admin compose, preview, test-send, and confirm UI
//! for mandatory operational notices sent by `codewire-idp` over
//! `hello@codewire.sh`.

use axum::{
    Form,
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use serde::{Deserialize, Serialize};

use super::{admin_action_page_context_for, admin_context};
use crate::{
    raw_auth::{get_json, post_json},
    response::{login_redirect, redirect, render_template},
    security::{csrf_cookie, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::AdminNoticesTemplate,
    view::DashboardView,
};

const NOTICES_PATH: &str = "/admin/notices/";
const CONFIRMED_VALUE: &str = "yes";

#[derive(Debug, Default, Deserialize)]
pub(in crate::routes) struct NoticesQuery {
    #[serde(default)]
    org: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    count: String,
    #[serde(default)]
    error: String,
}

#[derive(Debug, Default, Clone, Deserialize)]
pub(in crate::routes) struct NoticeDraftSubmission {
    #[serde(rename = "_csrf")]
    csrf: String,
    #[serde(default)]
    category: String,
    #[serde(default)]
    audience_kind: String,
    #[serde(default)]
    billing_plan: String,
    #[serde(default)]
    organization_refs: String,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    body: String,
    #[serde(default)]
    confirm_send: String,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct NoticeDraftView {
    pub(crate) category: String,
    pub(crate) audience_kind: String,
    pub(crate) billing_plan: String,
    pub(crate) organization_refs: String,
    pub(crate) subject: String,
    pub(crate) body: String,
}

impl NoticeDraftView {
    fn from_submission(s: &NoticeDraftSubmission) -> Self {
        Self {
            category: normalize_category(&s.category).to_owned(),
            audience_kind: normalize_audience(&s.audience_kind).to_owned(),
            billing_plan: s.billing_plan.trim().to_owned(),
            organization_refs: s.organization_refs.trim().to_owned(),
            subject: s.subject.trim().to_owned(),
            body: s.body.trim().to_owned(),
        }
    }

    fn default_compose() -> Self {
        Self {
            category: "security".to_owned(),
            audience_kind: "all_active_verified".to_owned(),
            billing_plan: String::new(),
            organization_refs: String::new(),
            subject: String::new(),
            body: String::new(),
        }
    }

    fn to_idp_draft(&self) -> IdpNoticeDraftRequest<'_> {
        let billing_plan = if self.audience_kind == "billing_plan" && !self.billing_plan.is_empty()
        {
            Some(self.billing_plan.as_str())
        } else {
            None
        };
        let organization_refs =
            if self.audience_kind == "organizations" && !self.organization_refs.is_empty() {
                vec![self.organization_refs.as_str()]
            } else {
                Vec::new()
            };
        IdpNoticeDraftRequest {
            category: &self.category,
            audience_kind: &self.audience_kind,
            billing_plan,
            organization_refs,
            subject: &self.subject,
            body: &self.body,
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct NoticePreviewView {
    pub(crate) recipient_count: i64,
    pub(crate) audience_summary: String,
    pub(crate) subject: String,
    pub(crate) text: String,
}

#[derive(Debug, Clone)]
pub(crate) struct NoticeRowView {
    pub(crate) created_by_email: String,
    pub(crate) category_label: String,
    pub(crate) audience_label: String,
    pub(crate) subject: String,
    pub(crate) recipient_count: i32,
    pub(crate) status_label: String,
    pub(crate) status_tone: &'static str,
    pub(crate) pending_count: i64,
    pub(crate) sent_count: i64,
    pub(crate) skipped_suppressed_count: i64,
    pub(crate) failed_count: i64,
    pub(crate) created_at: String,
    pub(crate) created_display: String,
}

#[derive(Debug, Clone)]
pub(crate) struct TargetOrganizationView {
    pub(crate) name: String,
    pub(crate) slug: String,
    pub(crate) billing_plan: String,
}

#[derive(Debug, Default, Clone)]
pub(crate) struct AdminNoticesPageView {
    pub(crate) csrf_token: String,
    pub(crate) message: String,
    pub(crate) error: String,
    pub(crate) unavailable: bool,
    pub(crate) mail_configured: bool,
    pub(crate) actor_email: String,
    pub(crate) billing_plans: Vec<String>,
    pub(crate) organizations: Vec<TargetOrganizationView>,
    pub(crate) draft: NoticeDraftView,
    pub(crate) preview: Option<NoticePreviewView>,
    pub(crate) notices: Vec<NoticeRowView>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IdpNoticeDraftRequest<'a> {
    category: &'a str,
    audience_kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    billing_plan: Option<&'a str>,
    organization_refs: Vec<&'a str>,
    subject: &'a str,
    body: &'a str,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct IdpQueueNoticeRequest<'a> {
    #[serde(flatten)]
    draft: IdpNoticeDraftRequest<'a>,
    confirmed: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdpNoticeSummary {
    created_by_email: String,
    category: String,
    audience_kind: String,
    #[serde(default)]
    audience_filter: serde_json::Value,
    subject: String,
    recipient_count: i32,
    status: String,
    created_at: String,
    #[serde(default)]
    pending_count: i64,
    #[serde(default)]
    sent_count: i64,
    #[serde(default)]
    skipped_suppressed_count: i64,
    #[serde(default)]
    failed_count: i64,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdpTargetOrganization {
    name: String,
    slug: String,
    billing_plan: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdpListResponse {
    mail_configured: bool,
    actor_email: String,
    #[serde(default)]
    billing_plans: Vec<String>,
    #[serde(default)]
    organizations: Vec<IdpTargetOrganization>,
    #[serde(default)]
    notices: Vec<IdpNoticeSummary>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdpPreviewResponse {
    recipient_count: i64,
    audience_summary: String,
    subject: String,
    text: String,
    mail_configured: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdpTestSendResponse {
    sent: bool,
    recipient_email: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct IdpQueueNoticeResponse {
    recipient_count: i32,
}

fn normalize_category(value: &str) -> &'static str {
    match value {
        "billing" => "billing",
        "breaking_change" => "breaking_change",
        "service_disruption" => "service_disruption",
        _ => "security",
    }
}

fn normalize_audience(value: &str) -> &'static str {
    match value {
        "billing_plan" => "billing_plan",
        "organizations" => "organizations",
        _ => "all_active_verified",
    }
}

fn category_label(category: &str) -> &'static str {
    match category {
        "security" => "Security advisory",
        "billing" => "Billing notice",
        "breaking_change" => "Breaking change",
        "service_disruption" => "Service disruption",
        _ => "Operational notice",
    }
}

fn status_display(status: &str) -> (&'static str, &'static str) {
    match status {
        "queued" => ("Queued", "info"),
        "sending" => ("Sending", "warning"),
        "completed" => ("Completed", "success"),
        "completed_with_failures" => ("Completed with failures", "danger"),
        _ => ("Unknown", "neutral"),
    }
}

fn audience_display(kind: &str, filter: &serde_json::Value) -> String {
    match kind {
        "all_active_verified" => "All active verified users".to_owned(),
        "billing_plan" => {
            let plan = filter
                .get("billing_plan")
                .and_then(|v| v.as_str())
                .unwrap_or("plan");
            format!("Plan: {plan}")
        }
        "organizations" => {
            let count = filter
                .get("organizations")
                .and_then(|v| v.as_array())
                .map_or(0, Vec::len);
            if count == 1 {
                let single = filter
                    .get("organizations")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_str())
                    .unwrap_or("organization");
                format!("Org: {single}")
            } else {
                format!("{count} organizations")
            }
        }
        _ => kind.to_owned(),
    }
}

fn short_timestamp(iso: &str) -> String {
    iso.split('T')
        .next()
        .map(str::to_owned)
        .unwrap_or_else(|| iso.to_owned())
}

fn populate_list_into_page(page: &mut AdminNoticesPageView, list: IdpListResponse) {
    page.mail_configured = list.mail_configured;
    page.actor_email = list.actor_email;
    page.billing_plans = list.billing_plans;
    page.organizations = list
        .organizations
        .into_iter()
        .map(|org| TargetOrganizationView {
            name: org.name,
            slug: org.slug,
            billing_plan: org.billing_plan,
        })
        .collect();
    page.notices = list
        .notices
        .into_iter()
        .map(|row| {
            let (status_label, status_tone) = status_display(&row.status);
            let created_display = short_timestamp(&row.created_at);
            NoticeRowView {
                created_by_email: row.created_by_email,
                category_label: category_label(&row.category).to_owned(),
                audience_label: audience_display(&row.audience_kind, &row.audience_filter),
                subject: row.subject,
                recipient_count: row.recipient_count,
                status_label: status_label.to_owned(),
                status_tone,
                pending_count: row.pending_count,
                sent_count: row.sent_count,
                skipped_suppressed_count: row.skipped_suppressed_count,
                failed_count: row.failed_count,
                created_at: row.created_at,
                created_display,
            }
        })
        .collect();
}

async fn load_base_page(
    state: &AppState,
    cookie: axum::http::HeaderValue,
    csrf_token: String,
    draft: NoticeDraftView,
) -> Result<AdminNoticesPageView, StatusCode> {
    let mut page = AdminNoticesPageView {
        csrf_token,
        draft,
        ..Default::default()
    };
    match get_json::<IdpListResponse>(state, "/api/admin/operational-notices", cookie).await {
        Ok(response) if response.status == StatusCode::UNAUTHORIZED => {
            return Err(StatusCode::UNAUTHORIZED);
        }
        Ok(response) if response.status.is_success() => {
            if let Some(body) = response.body {
                populate_list_into_page(&mut page, body);
            } else {
                page.unavailable = true;
            }
        }
        _ => {
            page.unavailable = true;
        }
    }
    Ok(page)
}

fn render_notices_page(
    state: &AppState,
    dashboard: &DashboardView,
    page: &AdminNoticesPageView,
) -> Response {
    let response = render_template(
        StatusCode::OK,
        AdminNoticesTemplate {
            view: dashboard,
            page,
        },
    );
    with_csrf_cookie(
        response,
        csrf_cookie(&state.public_origin, &page.csrf_token),
    )
}

pub(in crate::routes) async fn page(
    State(state): State<AppState>,
    Query(query): Query<NoticesQuery>,
    headers: HeaderMap,
) -> Response {
    let (dashboard, cookie) = match admin_context(&state, &headers, NOTICES_PATH, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let token = page_csrf_token(&headers);
    let mut page =
        match load_base_page(&state, cookie, token, NoticeDraftView::default_compose()).await {
            Ok(page) => page,
            Err(StatusCode::UNAUTHORIZED) => return login_redirect(NOTICES_PATH, &headers),
            Err(_) => AdminNoticesPageView {
                unavailable: true,
                ..Default::default()
            },
        };
    if query.message == "queued" {
        let count = query.count.parse::<i32>().ok().filter(|&n| n > 0);
        page.message = match count {
            Some(1) => "Operational notice queued for 1 active verified recipient.".to_owned(),
            Some(n) => format!("Operational notice queued for {n} active verified recipients."),
            None => "Operational notice queued for delivery.".to_owned(),
        };
    }
    if !query.error.is_empty() {
        page.error = "Unable to complete that operational notice action.".to_owned();
    }
    render_notices_page(&state, &dashboard, &page)
}

pub(in crate::routes) async fn preview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(submission): Form<NoticeDraftSubmission>,
) -> Response {
    let (dashboard, cookie) =
        match admin_action_page_context_for(&state, &headers, &submission.csrf, "", NOTICES_PATH)
            .await
        {
            Ok(context) => context,
            Err(response) => return response,
        };
    let draft = NoticeDraftView::from_submission(&submission);
    let token = page_csrf_token(&headers);
    let mut page = match load_base_page(&state, cookie.clone(), token, draft.clone()).await {
        Ok(page) => page,
        Err(StatusCode::UNAUTHORIZED) => return login_redirect(NOTICES_PATH, &headers),
        Err(_) => AdminNoticesPageView {
            unavailable: true,
            draft: draft.clone(),
            ..Default::default()
        },
    };
    let payload = draft.to_idp_draft();
    match post_json::<_, IdpPreviewResponse>(
        &state,
        "/api/admin/operational-notices/preview",
        Some(cookie),
        &payload,
    )
    .await
    {
        Ok(response) if response.status == StatusCode::UNAUTHORIZED => {
            return login_redirect(NOTICES_PATH, &headers);
        }
        Ok(response) if response.status.is_success() => {
            if let Some(body) = response.body {
                page.mail_configured = body.mail_configured;
                page.preview = Some(NoticePreviewView {
                    recipient_count: body.recipient_count,
                    audience_summary: body.audience_summary,
                    subject: body.subject,
                    text: body.text,
                });
            } else {
                page.error = "Unable to build operational notice preview.".to_owned();
            }
        }
        Ok(response) if response.status == StatusCode::BAD_REQUEST => {
            page.error =
                "Check the subject, message body, and audience filter, then try again.".to_owned();
        }
        _ => {
            page.error = "Operational notice preview is temporarily unavailable.".to_owned();
        }
    }
    render_notices_page(&state, &dashboard, &page)
}

pub(in crate::routes) async fn test_send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(submission): Form<NoticeDraftSubmission>,
) -> Response {
    let (dashboard, cookie) =
        match admin_action_page_context_for(&state, &headers, &submission.csrf, "", NOTICES_PATH)
            .await
        {
            Ok(context) => context,
            Err(response) => return response,
        };
    let draft = NoticeDraftView::from_submission(&submission);
    let token = page_csrf_token(&headers);
    let mut page = match load_base_page(&state, cookie.clone(), token, draft.clone()).await {
        Ok(page) => page,
        Err(StatusCode::UNAUTHORIZED) => return login_redirect(NOTICES_PATH, &headers),
        Err(_) => AdminNoticesPageView {
            unavailable: true,
            draft: draft.clone(),
            ..Default::default()
        },
    };
    let payload = draft.to_idp_draft();

    // Refresh preview so the admin stays on the review screen after test-send.
    if let Ok(preview_resp) = post_json::<_, IdpPreviewResponse>(
        &state,
        "/api/admin/operational-notices/preview",
        Some(cookie.clone()),
        &payload,
    )
    .await
        && preview_resp.status.is_success()
        && let Some(body) = preview_resp.body
    {
        page.mail_configured = body.mail_configured;
        page.preview = Some(NoticePreviewView {
            recipient_count: body.recipient_count,
            audience_summary: body.audience_summary,
            subject: body.subject,
            text: body.text,
        });
    }

    match post_json::<_, IdpTestSendResponse>(
        &state,
        "/api/admin/operational-notices/test-send",
        Some(cookie),
        &payload,
    )
    .await
    {
        Ok(response) if response.status == StatusCode::UNAUTHORIZED => {
            return login_redirect(NOTICES_PATH, &headers);
        }
        Ok(response) if response.status.is_success() => {
            if let Some(body) = response.body
                && body.sent
            {
                page.message = format!(
                    "Sent a [TEST] operational notice email to {}.",
                    body.recipient_email
                );
            } else {
                page.error = "Test operational notice could not be sent.".to_owned();
            }
        }
        Ok(response) if response.status == StatusCode::TOO_MANY_REQUESTS => {
            page.error =
                "Test-send limit reached (5 per 10 minutes). Wait a few minutes before retrying."
                    .to_owned();
        }
        Ok(response) if response.status == StatusCode::SERVICE_UNAVAILABLE => {
            page.error =
                "Transactional email is not configured or temporarily unavailable.".to_owned();
        }
        Ok(response) if response.status == StatusCode::BAD_REQUEST => {
            page.error =
                "Test-send refused: check the draft fields and verify your admin email is not suppressed."
                    .to_owned();
        }
        _ => {
            page.error = "Unable to send test operational notice right now.".to_owned();
        }
    }
    render_notices_page(&state, &dashboard, &page)
}

pub(in crate::routes) async fn send(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(submission): Form<NoticeDraftSubmission>,
) -> Response {
    let (dashboard, cookie) =
        match admin_action_page_context_for(&state, &headers, &submission.csrf, "", NOTICES_PATH)
            .await
        {
            Ok(context) => context,
            Err(response) => return response,
        };
    let draft = NoticeDraftView::from_submission(&submission);
    let token = page_csrf_token(&headers);
    if submission.confirm_send != CONFIRMED_VALUE {
        let mut page = load_base_page(&state, cookie, token, draft)
            .await
            .unwrap_or_default();
        page.error = "Confirm the operational notice checkbox before queuing delivery.".to_owned();
        return render_notices_page(&state, &dashboard, &page);
    }

    let request = IdpQueueNoticeRequest {
        draft: draft.to_idp_draft(),
        confirmed: true,
    };
    match post_json::<_, IdpQueueNoticeResponse>(
        &state,
        "/api/admin/operational-notices",
        Some(cookie.clone()),
        &request,
    )
    .await
    {
        Ok(response) if response.status == StatusCode::UNAUTHORIZED => {
            login_redirect(NOTICES_PATH, &headers)
        }
        Ok(response) if response.status.is_success() => {
            let count = response.body.map_or(0, |b| b.recipient_count);
            redirect(
                format!("{NOTICES_PATH}?message=queued&count={count}"),
                &headers,
            )
        }
        Ok(response) if response.status == StatusCode::TOO_MANY_REQUESTS => {
            let mut page = load_base_page(&state, cookie, token, draft)
                .await
                .unwrap_or_default();
            page.error = "Operational notice rate limit reached (10 per hour).".to_owned();
            render_notices_page(&state, &dashboard, &page)
        }
        Ok(response) if response.status == StatusCode::SERVICE_UNAVAILABLE => {
            let mut page = load_base_page(&state, cookie, token, draft)
                .await
                .unwrap_or_default();
            page.error =
                "Transactional email is not configured on this server; notice was not queued."
                    .to_owned();
            render_notices_page(&state, &dashboard, &page)
        }
        _ => {
            let mut page = load_base_page(&state, cookie, token, draft)
                .await
                .unwrap_or_default();
            page.error = "Unable to queue operational notice. Confirm at least one active verified recipient matches.".to_owned();
            render_notices_page(&state, &dashboard, &page)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_helpers_restrict_values_to_known_variants() {
        assert_eq!(normalize_category("billing"), "billing");
        assert_eq!(normalize_category("marketing"), "security");
        assert_eq!(normalize_audience("organizations"), "organizations");
        assert_eq!(normalize_audience("unknown"), "all_active_verified");
    }

    #[test]
    fn audience_display_formats_each_kind() {
        assert_eq!(
            audience_display("all_active_verified", &serde_json::json!({})),
            "All active verified users"
        );
        assert_eq!(
            audience_display("billing_plan", &serde_json::json!({"billing_plan": "pro"})),
            "Plan: pro"
        );
        assert_eq!(
            audience_display(
                "organizations",
                &serde_json::json!({"organizations": ["acme"]})
            ),
            "Org: acme"
        );
        assert_eq!(
            audience_display(
                "organizations",
                &serde_json::json!({"organizations": ["acme", "beta"]})
            ),
            "2 organizations"
        );
    }

    #[test]
    fn admin_notices_template_renders_preview_confirm_and_escapes_content() {
        use askama::Template as _;

        let view = DashboardView {
            is_admin: true,
            ..Default::default()
        };
        let page = AdminNoticesPageView {
            csrf_token: "test-csrf".into(),
            mail_configured: true,
            actor_email: "admin@example.test".into(),
            billing_plans: vec!["pro".into()],
            draft: NoticeDraftView {
                category: "security".into(),
                audience_kind: "all_active_verified".into(),
                billing_plan: String::new(),
                organization_refs: String::new(),
                subject: "Alert <script>".into(),
                body: "Body line".into(),
            },
            preview: Some(NoticePreviewView {
                recipient_count: 12,
                audience_summary: "All active verified users".into(),
                subject: "Alert <script>".into(),
                text: "Body line".into(),
            }),
            notices: vec![NoticeRowView {
                created_by_email: "admin@example.test".into(),
                category_label: "Security advisory".into(),
                audience_label: "All active verified users".into(),
                subject: "Past notice".into(),
                recipient_count: 10,
                status_label: "Completed".into(),
                status_tone: "success",
                pending_count: 0,
                sent_count: 9,
                skipped_suppressed_count: 1,
                failed_count: 0,
                created_at: "2026-12-18T12:00:00Z".into(),
                created_display: "2026-12-18".into(),
            }],
            ..Default::default()
        };
        let html = AdminNoticesTemplate {
            view: &view,
            page: &page,
        }
        .render()
        .expect("render admin notices template");

        assert!(!html.contains("<script>"));
        assert!(html.contains("Send test to admin@example.test"));
        assert!(html.contains(r#"name="confirm_send" value="yes" required"#));
        assert!(html.contains("Queue operational notice"));
        assert!(html.contains("9 / 10 sent"));
        assert!(html.contains("1 suppressed"));
    }
}
