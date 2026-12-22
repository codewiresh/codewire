//! `/admin/accounts/`: who may sign in, and with `?account=<id>` the one
//! account an admin page links to, such as a feedback row's sender (#4061).

use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};

use super::{
    ACCOUNTS_PATH, AccountAccessListResponse, AccountAccessResponse, AccountOrganizationResponse,
    AdminQuery, account_error, account_message, admin_context,
    table_query::{ListUrlBuilder, SortDir, contains_icase, normalize_per_page, normalize_search},
};
use crate::{
    admin_connect::rate_limits as admin_rate_limits,
    error::WebError,
    raw_auth::{append_session_cookies, get_json},
    response::{error_page, login_redirect, render_page},
    security::{csrf_cookie, new_csrf_token, page_csrf_token, with_csrf_cookie},
    state::AppState,
    templates::AdminAccountsTemplate,
    view::{
        AccountAccessView, AccountDeletionOffer, AccountOrganizationView,
        AccountRateLimitOverrideView, LinkedIdentityView,
    },
};

pub(in crate::routes) async fn list(
    State(state): State<AppState>,
    Query(query): Query<AdminQuery>,
    headers: HeaderMap,
) -> Response {
    let continuation = ACCOUNTS_PATH.to_owned();
    let (dashboard, cookie) = match admin_context(&state, &headers, &continuation, &query.org).await
    {
        Ok(context) => context,
        Err(response) => return response,
    };
    let account = valid_account_id(&query.account).then_some(query.account.as_str());
    let path = match account {
        Some(account) => format!(
            "/api/admin/accounts?{}",
            url::form_urlencoded::Serializer::new(String::new())
                .append_pair("account", account)
                .finish()
        ),
        None => "/api/admin/accounts".to_owned(),
    };
    let identity = match get_json::<AccountAccessListResponse>(&state, &path, cookie.clone()).await
    {
        Ok(identity) => identity,
        Err(()) => return error_page(WebError::IdentityUnavailable),
    };
    if identity.status == StatusCode::UNAUTHORIZED {
        return login_redirect(&continuation, &headers);
    }
    if identity.status == StatusCode::FORBIDDEN {
        return error_page(WebError::Forbidden);
    }
    if !identity.status.is_success() {
        return error_page(WebError::IdentityUnavailable);
    }
    let Some(body) = identity.body.as_ref() else {
        return error_page(WebError::IdentityUnavailable);
    };
    // An IdP that predates the account filter lists everyone; keep only the
    // one asked for.
    let mut all_accounts = body
        .accounts
        .iter()
        .filter(|row| account.is_none_or(|account| row.id == account))
        .map(|row| account_access_view(row, &dashboard.account_id))
        .collect::<Vec<_>>();
    // Among waiting accounts, surface high-intent accounts (reserved plan /
    // card on file or active CLI sign-in) first for capacity prioritization.
    prioritize_waiting_accounts(&mut all_accounts);
    let total_count = all_accounts.len();
    let waiting_count = all_accounts
        .iter()
        .filter(|row| is_waiting_activation(row))
        .count();
    let ready_count = all_accounts
        .iter()
        .filter(|row| row.ready_for_activation)
        .count();
    let filter = if account.is_some() {
        "all"
    } else {
        normalize_filter(&query.filter)
    };
    let q = if account.is_some() {
        String::new()
    } else {
        normalize_search(&query.q)
    };
    let q_lower = q.to_ascii_lowercase();
    let sort = normalize_sort(&query.sort);
    let default_dir = match sort {
        "created" => SortDir::Desc,
        _ => SortDir::Asc,
    };
    let dir = SortDir::parse(&query.dir, default_dir);
    let per_page = normalize_per_page(query.per_page);

    let message = deletion_started(&query, &all_accounts)
        .unwrap_or_else(|| account_message(&query.message).to_owned());

    let mut accounts = all_accounts
        .into_iter()
        .filter(|row| {
            let matches_filter = match filter {
                "waiting" => is_waiting_activation(row),
                "ready" => row.ready_for_activation,
                _ => true,
            };
            if !matches_filter {
                return false;
            }
            if q_lower.is_empty() {
                return true;
            }
            contains_icase(&row.name, &q_lower)
                || contains_icase(&row.email, &q_lower)
                || contains_icase(&row.reason, &q_lower)
                || row.organizations.iter().any(|org| {
                    contains_icase(&org.name, &q_lower) || contains_icase(&org.slug, &q_lower)
                })
        })
        .collect::<Vec<_>>();

    if sort != "priority" || dir != SortDir::Asc {
        sort_accounts(&mut accounts, sort, dir);
    }

    let builder = ListUrlBuilder {
        base_path: ACCOUNTS_PATH,
        q: &q,
        filter,
        sort,
        dir,
        per_page,
        default_sort: "priority",
        default_dir: SortDir::Asc,
    };
    let pagination = if account.is_some() {
        let len = accounts.len();
        super::table_query::TablePaginationView {
            page: 1,
            per_page,
            total_items: len,
            total_all: total_count,
            total_pages: 1,
            start_index: if len == 0 { 0 } else { 1 },
            end_index: len,
            has_previous: false,
            has_next: false,
            previous_url: String::new(),
            next_url: String::new(),
        }
    } else {
        builder.paginate(&mut accounts, query.page, total_count)
    };
    let table = crate::templates::AdminAccountsTableView {
        q: q.clone(),
        filter,
        sort,
        dir: dir.as_str(),
        has_active_filters: !q.is_empty() || filter != "all",
        clear_search_url: builder.clear_search_url(),
        clear_all_url: builder.clear_all_url(),
        filters: vec![
            builder.filter_tab("all", "All", total_count),
            builder.filter_tab("waiting", "Waiting", waiting_count),
            builder.filter_tab("ready", "Card / CLI ready", ready_count),
        ],
        sort_name: builder.sort_header("name", SortDir::Asc),
        sort_status: builder.sort_header("status", SortDir::Asc),
        sort_created: builder.sort_header("created", SortDir::Desc),
        pagination,
    };
    let (rate_limit_overrides, rate_limit_overrides_unavailable) =
        match admin_rate_limits::get_rate_limits(
            &state,
            cookie,
            account.unwrap_or_default().to_owned(),
            1,
        )
        .await
        {
            Ok(overview) => {
                let visible_ids: std::collections::HashSet<&str> =
                    accounts.iter().map(|row| row.id.as_str()).collect();
                let mut by_user: std::collections::HashMap<
                    String,
                    Vec<AccountRateLimitOverrideView>,
                > = std::collections::HashMap::new();
                let mut visible_overrides = Vec::new();
                for item in overview.user_overrides {
                    if !visible_ids.contains(item.user_id.as_str()) {
                        continue;
                    }
                    let view = AccountRateLimitOverrideView {
                        user_id: item.user_id.clone(),
                        user_email: item.user_email,
                        display_name: item.display_name,
                        name: item.name,
                        max_requests: item.max_requests,
                        updated_by: item.updated_by,
                        updated_at_iso: item.updated_at_iso,
                        updated_display: item.updated_display,
                    };
                    by_user.entry(item.user_id).or_default().push(view.clone());
                    visible_overrides.push(view);
                }
                for row in &mut accounts {
                    if let Some(list) = by_user.remove(&row.id) {
                        row.rate_limit_overrides = list;
                    }
                }
                (visible_overrides, false)
            }
            Err(_) => (Vec::new(), true),
        };
    // A session the IdP changed gets a new token, and the forms render with
    // the token the browser keeps.
    let token = if identity.changes_session() {
        new_csrf_token()
    } else {
        page_csrf_token(&headers)
    };
    let response = with_csrf_cookie(
        render_page(AdminAccountsTemplate {
            view: &dashboard,
            accounts: &accounts,
            table: &table,
            one_account: account.is_some(),
            account_filter_id: account.unwrap_or_default(),
            rate_limit_overrides: &rate_limit_overrides,
            rate_limit_overrides_unavailable,
            filter,
            total_count,
            csrf_token: &token,
            message: &message,
            error: account_error(&query.error),
        }),
        csrf_cookie(&state.public_origin, &token),
    );
    append_session_cookies(response, &identity)
}

fn normalize_filter(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "waiting" => "waiting",
        "ready" => "ready",
        _ => "all",
    }
}

fn normalize_sort(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "name" => "name",
        "status" => "status",
        "created" => "created",
        "priority" => "priority",
        _ => "priority",
    }
}

fn account_status_rank(account: &AccountAccessView) -> u8 {
    if account.suspended {
        3
    } else if account.deletion.is_deleting() {
        4
    } else if account.enabled && !account.cloud_activated {
        0
    } else if account.enabled {
        1
    } else {
        2
    }
}

fn sort_accounts(accounts: &mut [AccountAccessView], sort: &str, dir: SortDir) {
    if sort == "priority" {
        prioritize_waiting_accounts(accounts);
        if dir == SortDir::Desc {
            accounts.reverse();
        }
        return;
    }
    accounts.sort_by(|a, b| {
        let ord = match sort {
            "name" => a
                .name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
                .then_with(|| {
                    a.email
                        .to_ascii_lowercase()
                        .cmp(&b.email.to_ascii_lowercase())
                }),
            "status" => account_status_rank(a)
                .cmp(&account_status_rank(b))
                .then_with(|| a.email_verified.cmp(&b.email_verified).reverse())
                .then_with(|| {
                    a.name
                        .to_ascii_lowercase()
                        .cmp(&b.name.to_ascii_lowercase())
                }),
            "created" => a.created_at.cmp(&b.created_at).then_with(|| {
                a.email
                    .to_ascii_lowercase()
                    .cmp(&b.email.to_ascii_lowercase())
            }),
            _ => std::cmp::Ordering::Equal,
        };
        match dir {
            SortDir::Asc => ord,
            SortDir::Desc => ord.reverse(),
        }
    });
}

fn is_waiting_activation(account: &AccountAccessView) -> bool {
    account.enabled && !account.cloud_activated && !account.suspended
}

fn prioritize_waiting_accounts(accounts: &mut [AccountAccessView]) {
    accounts.sort_by_key(|account| {
        let waiting = is_waiting_activation(account);
        if waiting {
            (0u8, !account.ready_for_activation, !account.cli_signed_in)
        } else {
            (1u8, false, false)
        }
    });
}

fn account_access_view(account: &AccountAccessResponse, own_id: &str) -> AccountAccessView {
    let name = account
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("No name supplied")
        .to_owned();
    let reason = account
        .access_reason
        .as_deref()
        .map(str::trim)
        .filter(|reason| !reason.is_empty())
        .unwrap_or("No access request supplied")
        .to_owned();
    let has_reserved_or_card = account.organizations.iter().any(|org| {
        org.pending_plan
            .as_deref()
            .is_some_and(|plan| !plan.trim().is_empty())
            || org.has_payment_method
            || (org.credit_balance_nano_eur > 0
                && !crate::admin_connect::is_inactive_billing_status(&org.billing_status))
    });
    let waiting = account.enabled && !account.cloud_activated && !account.suspended;
    AccountAccessView {
        id: account.id.clone(),
        email: account.email.clone(),
        name,
        email_verified: account.email_verified,
        enabled: account.enabled,
        cloud_activated: account.cloud_activated,
        cli_signed_in: account.cli_signed_in,
        ready_for_activation: waiting && (has_reserved_or_card || account.cli_signed_in),
        suspended: account.suspended,
        mail_suppressed: match account.mail_suppressed.as_deref() {
            Some("bounce") => "Bounced",
            Some("complaint") => "Marked as spam",
            _ => "",
        },
        own: account.id == own_id,
        reason,
        has_reason: account.access_reason.is_some(),
        created_at: account.created_at.clone(),
        identities: account
            .linked_identities
            .iter()
            .filter_map(|identity| {
                Some(LinkedIdentityView {
                    provider: crate::routes::authentication::provider_label(&identity.provider)?,
                    subject: identity.subject.clone(),
                    account: identity.account.clone().unwrap_or_default(),
                    linked_at: identity.linked_at.clone(),
                })
            })
            .collect(),
        organizations: account
            .organizations
            .iter()
            .map(|org| AccountOrganizationView {
                url: if crate::routes::organization_governance::valid_identifier(&org.id) {
                    format!("/admin/organizations/{}/", org.id)
                } else {
                    String::new()
                },
                name: org.name.clone(),
                slug: org.slug.clone(),
                billing_summary: account_org_billing_summary(org),
            })
            .collect(),
        rate_limit_overrides: Vec::new(),
        deletion: if account.id == own_id {
            AccountDeletionOffer::OwnAccount
        } else if account.deleting {
            AccountDeletionOffer::Deleting
        } else if account.is_admin {
            AccountDeletionOffer::Admin
        } else {
            AccountDeletionOffer::Offered
        },
    }
}

fn account_org_billing_summary(org: &AccountOrganizationResponse) -> String {
    if let Some(pending) = org
        .pending_plan
        .as_deref()
        .and_then(crate::billing_connect::pending_plan_display)
    {
        return format!("{pending} reserved ($0 charged)");
    }
    let plan = org.billing_plan.trim().to_ascii_lowercase();
    let status = org.billing_status.trim().to_ascii_lowercase();
    let active_status = matches!(status.as_str(), "active" | "trialing");
    let inactive_status = crate::admin_connect::is_inactive_billing_status(&status);
    let card_label = if org.has_payment_method {
        "Card on file"
    } else {
        "No card"
    };

    if matches!(plan.as_str(), "pro" | "max" | "ultra") && active_status {
        let label =
            crate::billing_connect::pending_plan_display(&plan).unwrap_or(&org.billing_plan);
        return format!("{label} active · {card_label}");
    }

    let has_credit = org.credit_balance_nano_eur > 0;
    if (plan == "payg" && active_status) || (!inactive_status && has_credit) {
        if org.has_payment_method {
            if has_credit {
                let credit = crate::admin_connect::euro_text(org.credit_balance_nano_eur);
                return format!("Pay as you go · {credit} credit · Card on file");
            }
            return "Pay as you go · Card on file".to_owned();
        }
        if has_credit {
            let credit = crate::admin_connect::euro_text(org.credit_balance_nano_eur);
            return format!("Pay as you go · {credit} credit (no card)");
        }
        return "Pay as you go · No card".to_owned();
    }

    if org.has_payment_method {
        "No plan · Card on file".to_owned()
    } else {
        "No plan · No card".to_owned()
    }
}

/// "Deletion started for <email>" after "Delete account". The URL names the
/// account by id; its address comes from the list, which keeps it while the
/// deletion runs.
fn deletion_started(
    query: &AdminQuery,
    accounts: &[crate::view::AccountAccessView],
) -> Option<String> {
    if query.message != "deletion-started" {
        return None;
    }
    Some(
        match accounts.iter().find(|account| account.id == query.deleted) {
            Some(account) => format!("Deletion started for {}.", account.email),
            None => "Deletion started.".to_owned(),
        },
    )
}

/// Account IDs are short opaque strings of letters, digits, `-` and `_`.
fn valid_account_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_account_ids_shaped_like_the_idps_narrow_the_accounts_list() {
        assert!(valid_account_id("3f9a0c1e5b7d4e2f8a6c0b1d3e5f7a9c"));
        assert!(valid_account_id("user_01-AB"));
        for other in ["", "a b", "a&account=b", "<script>", &"a".repeat(65)] {
            assert!(!valid_account_id(other), "{other}");
        }
    }

    #[test]
    fn prioritize_waiting_accounts_puts_ready_and_cli_active_first() {
        let mk =
            |id: &str, cloud_activated: bool, cli_signed_in: bool, ready: bool| AccountAccessView {
                id: id.into(),
                email: format!("{id}@example.test"),
                name: id.into(),
                email_verified: true,
                enabled: true,
                cloud_activated,
                cli_signed_in,
                ready_for_activation: ready,
                suspended: false,
                mail_suppressed: "",
                own: false,
                reason: String::new(),
                has_reason: false,
                created_at: String::new(),
                identities: Vec::new(),
                organizations: Vec::new(),
                rate_limit_overrides: Vec::new(),
                deletion: AccountDeletionOffer::Offered,
            };
        let mut rows = vec![
            mk("active", true, true, false),
            mk("waiting-idle", false, false, false),
            mk("waiting-card", false, false, true),
            mk("waiting-card-and-cli", false, true, true),
        ];
        prioritize_waiting_accounts(&mut rows);
        let order: Vec<&str> = rows.iter().map(|row| row.id.as_str()).collect();
        assert_eq!(
            order,
            vec![
                "waiting-card-and-cli",
                "waiting-card",
                "waiting-idle",
                "active"
            ]
        );
    }

    #[test]
    fn account_org_billing_summary_uses_payment_method_not_stripe_customer() {
        let base_org = || AccountOrganizationResponse {
            id: "org_synthetic_1".into(),
            name: "Synthetic Org".into(),
            slug: "synthetic-org".into(),
            pending_plan: None,
            billing_plan: "none".into(),
            billing_status: "none".into(),
            has_stripe_customer: false,
            has_payment_method: false,
            credit_balance_nano_eur: 0,
        };

        // Stripe customer exists, but no card is attached -> must NOT say "Card on file".
        let stripe_customer_without_card = AccountOrganizationResponse {
            has_stripe_customer: true,
            has_payment_method: false,
            ..base_org()
        };
        let summary = account_org_billing_summary(&stripe_customer_without_card);
        assert_eq!(summary, "No plan · No card");
        assert!(!summary.contains("Card on file"));

        // Actual card on file.
        let with_card = AccountOrganizationResponse {
            has_stripe_customer: true,
            has_payment_method: true,
            ..base_org()
        };
        assert_eq!(
            account_org_billing_summary(&with_card),
            "No plan · Card on file"
        );

        // No paid plan, no card, positive credit -> Pay as you go with credit (no card).
        let credit_no_card = AccountOrganizationResponse {
            has_stripe_customer: true,
            has_payment_method: false,
            credit_balance_nano_eur: 25_000_000_000,
            ..base_org()
        };
        let credit_summary = account_org_billing_summary(&credit_no_card);
        assert_eq!(credit_summary, "Pay as you go · $25.00 credit (no card)");
        assert!(!credit_summary.contains("Card on file"));

        // Active payg without card + positive credit matches the same summary.
        let payg_credit_no_card = AccountOrganizationResponse {
            billing_plan: "payg".into(),
            billing_status: "active".into(),
            has_payment_method: false,
            credit_balance_nano_eur: 25_000_000_000,
            ..base_org()
        };
        assert_eq!(
            account_org_billing_summary(&payg_credit_no_card),
            "Pay as you go · $25.00 credit (no card)"
        );

        // Inactive status with credit does not advertise Pay as you go.
        let canceled_with_credit = AccountOrganizationResponse {
            billing_plan: "pro".into(),
            billing_status: "canceled".into(),
            has_payment_method: false,
            credit_balance_nano_eur: 25_000_000_000,
            ..base_org()
        };
        assert_eq!(
            account_org_billing_summary(&canceled_with_credit),
            "No plan · No card"
        );

        // Active paid plan shows plan and card status accurately.
        let pro_with_card = AccountOrganizationResponse {
            billing_plan: "pro".into(),
            billing_status: "active".into(),
            has_payment_method: true,
            ..base_org()
        };
        assert_eq!(
            account_org_billing_summary(&pro_with_card),
            "Pro active · Card on file"
        );

        // Waiting account with only has_stripe_customer is NOT marked ready_for_activation.
        let waiting = AccountAccessResponse {
            id: "u_synthetic_1".into(),
            email: "synthetic@example.test".into(),
            name: Some("Synthetic User".into()),
            email_verified: true,
            enabled: true,
            cloud_activated: false,
            cli_signed_in: false,
            is_admin: false,
            suspended: false,
            deleting: false,
            mail_suppressed: None,
            access_reason: None,
            created_at: "2026-11-01T00:00:00Z".into(),
            linked_identities: Vec::new(),
            organizations: vec![stripe_customer_without_card],
        };
        let view = account_access_view(&waiting, "admin_1");
        assert!(!view.ready_for_activation);
        assert_eq!(
            view.organizations[0].url,
            "/admin/organizations/org_synthetic_1/"
        );
        assert_eq!(view.organizations[0].billing_summary, "No plan · No card");

        // Waiting account with positive credit IS ready_for_activation.
        let waiting_credit = AccountAccessResponse {
            organizations: vec![credit_no_card],
            ..waiting
        };
        let view_credit = account_access_view(&waiting_credit, "admin_1");
        assert!(view_credit.ready_for_activation);
    }
}
