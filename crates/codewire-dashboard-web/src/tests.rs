use askama::Template as _;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use codewire_proto::google::rpc::BadRequest;
use connectrpc::ConnectError;

use crate::{
    admin_connect::{
        AdminApiKeyRow, AdminMemberRow, AdminOrganizationRow, AdminOrganizationView,
        AdminOrganizations, AdminSubscriptionRow, AuditLogRow, FeedbackFilter, FeedbackRow,
        FeedbackSenderView, QuotaLimitView, QuotaView,
    },
    admin_sandbox_counts::{OrganizationSandboxes, SandboxCountsView},
    response::{HTMX_REQUEST, login_redirect, safe_auth_continuation, two_factor_redirect},
    templates::{
        AdminAccountsTemplate, AdminAuditTemplate, AdminFeedbackTemplate,
        AdminOrganizationTemplate, AdminOrganizationsTemplate, OnboardingChrome,
        OnboardingTwoFactorTemplate, OrganizationFormTemplate, OrganizationListTemplate,
        SandboxRailTemplate, TwoFactorRecoveryTemplate,
    },
    transport::browser_headers,
    view::{
        AccountAccessView, DashboardView, OrganizationFormView, OrganizationRow,
        TwoFactorRecoveryView, apply_organization_error, valid_organization_slug,
        validate_organization_form,
    },
};

#[test]
fn two_factor_template_exposes_an_escaped_manual_setup_key() {
    let chrome = OnboardingChrome {
        step: 3,
        email: "user@example.test".into(),
        org_slug: "example-org".into(),
        csrf_token: "csrf-token".into(),
        step_done: [true, true, false, false, false, false],
        org_only: false,
        i18n: Default::default(),
    };
    let body = OnboardingTwoFactorTemplate {
        chrome: &chrome,
        two_factor_enabled: false,
        return_to: "/dashboard",
        qr_svg: "<svg aria-hidden=\"true\"></svg>",
        secret: "<unsafe-secret>",
        grouped_secret: "<unsafe-secret>",
        masked_secret: "<unsafe-secret>",
        error: "",
    }
    .render()
    .expect("render two-factor setup page");

    assert!(body.contains("data-testid=\"totp-secret\""));
    assert!(!body.contains("<unsafe-secret>"));
    assert!(body.contains("&lt;unsafe-secret&gt;") || body.contains("&#60;unsafe-secret&#62;"));
    assert!(!body.contains("recovery-code"));
}

#[test]
fn two_factor_recovery_template_reveals_codes_only_after_verification() {
    let view = TwoFactorRecoveryView {
        return_to: "/dashboard".into(),
        backup_codes: vec!["<unsafe-recovery>".into()],
    };
    let body = TwoFactorRecoveryTemplate {
        view: &view,
        i18n: Default::default(),
    }
    .render()
    .expect("render two-factor recovery page");

    assert!(body.contains("Two-factor authentication enabled"));
    assert!(body.contains("data-testid=\"recovery-code\""));
    assert!(!body.contains("<unsafe-recovery>"));
    assert!(body.contains("&lt;unsafe-recovery&gt;") || body.contains("&#60;unsafe-recovery&#62;"));
}

#[test]
fn admin_audit_template_escapes_sensitive_upstream_fields() {
    let view = DashboardView {
        account_id: "synthetic-account".to_owned(),
        user_name: "<unsafe admin>".into(),
        csrf_token: Default::default(),
        is_admin: true,
        organizations: Vec::new(),
        has_organizations: false,
        organization_navigation_unavailable: false,
        new_organization_url: "/organizations/new/".into(),
        settings_url: "/settings/".into(),
        has_selected_organization: false,
        selected_organization_name: String::new(),
        selected_organization_slug: String::new(),
        selected_organization_url: String::new(),
        selected_organization_can_admin: false,
        selected_organization_automations: false,
        selected_organization_assistant_channels: false,
        selected_organization_tailscale: false,
        selected_organization_artifacts: false,
        selected_organization_mesh_inbox: false,
        selected_organization_otel_export: false,
        sandboxes: Vec::new(),
        recent_sandboxes: Vec::new(),
        sandbox_rail_available: false,
        sandbox_rail_loading: false,
        sandbox_total: 0,
        sandbox_running: 0,
        sandbox_stopped: 0,
        sandbox_attention: 0,
        provisioned_cpu_millicores: 0,
        provisioned_memory_mb: 0,
        provisioned_disk_gb: 0,
        sidebar_collapsed: false,
        support_mailto: String::new(),
        updates_enabled: false,
        updates_active: false,
        i18n: Default::default(),
    };
    let logs = vec![AuditLogRow {
        occurred: "Just now".into(),
        action: "<script>alert('action')</script>".into(),
        user: "<unsafe@example.test>".into(),
        ip_address: "127.0.0.1".into(),
        severity: "error".into(),
        severity_tone: "danger",
        metadata: "</pre><script>alert('metadata')</script>".into(),
        has_metadata: true,
    }];
    let body = AdminAuditTemplate {
        view: &view,
        logs: &logs,
        action: "<unsafe filter>",
        info_selected: false,
        warn_selected: false,
        error_selected: true,
        has_previous: false,
        has_next: false,
        previous_url: "/admin/audit",
        next_url: "/admin/audit?offset=50",
    }
    .render()
    .expect("render admin audit page");

    assert!(!body.contains("<script>"));
    assert!(!body.contains("<unsafe admin>"));
    assert!(!body.contains("</pre><script>"));
    assert!(body.contains("&lt;script&gt;") || body.contains("&#60;script&#62;"));
}

#[test]
fn admin_feedback_shows_each_sender_and_escapes_what_they_sent() {
    let view = DashboardView::default();
    let rows = vec![
        FeedbackRow {
            received: "November 14, 2026, 17:02 UTC".into(),
            received_at: "2026-11-14T17:02:09Z".into(),
            sender: FeedbackSenderView::SignedIn {
                label: "<owner@example.test>".into(),
                mailto: Some(
                    "mailto:%3Cowner@example.test%3E?subject=Re%3A%20your%20Codewire%20feedback"
                        .into(),
                ),
                account_url: "/admin/accounts/?account=user-1".into(),
                organization: Some("Acme <Labs>".into()),
            },
            message: "first line\n</p><script>alert('feedback')</script>".into(),
            cli_version: "0.9.1".into(),
            platform: "linux x86_64".into(),
            placement: "Cloud",
            environment_id: Some("env-123".into()),
        },
        FeedbackRow {
            received: "November 14, 2026, 16:40 UTC".into(),
            received_at: "2026-11-14T16:40:00Z".into(),
            sender: FeedbackSenderView::Anonymous,
            message: "anonymous note".into(),
            cli_version: "0.9.0".into(),
            platform: "macos aarch64".into(),
            placement: "",
            environment_id: None,
        },
    ];
    let body = AdminFeedbackTemplate {
        view: &view,
        rows: &rows,
        filter: FeedbackFilter::Anonymous,
        later_page: true,
        first_page_url: "/admin/feedback/?sender=anonymous",
        next_page_url: "/admin/feedback/?sender=anonymous&page=1.a",
    }
    .render()
    .expect("render admin feedback page");

    assert!(!body.contains("<script>alert"));
    assert!(!body.contains("<owner@example.test>"));
    assert!(!body.contains("Acme <Labs>"));
    assert_eq!(body.matches("<article class=\"cw-feedback\"").count(), 2);
    assert!(body.contains(">Anonymous</h3>"));
    assert!(body.contains(
        "<a href=\"mailto:%3Cowner@example.test%3E?subject=Re%3A%20your%20Codewire%20feedback\">&#60;owner@example.test&#62;</a></h3>"
    ) || body.contains(
        "<a href=\"mailto:%3Cowner@example.test%3E?subject=Re%3A%20your%20Codewire%20feedback\">&lt;owner@example.test&gt;</a></h3>"
    ));
    assert_eq!(body.matches("View account").count(), 1);
    assert!(body.contains("href=\"/admin/accounts/?account=user-1\">View account"));
    assert_eq!(body.matches("mailto:").count(), 1);
    assert!(
        body.contains(
            "<time datetime=\"2026-11-14T17:02:09Z\">November 14, 2026, 17:02 UTC</time>"
        )
    );
    assert!(body.contains("<dt>Placement</dt><dd>Cloud</dd>"));
    assert_eq!(body.matches("<dt>Placement</dt>").count(), 1);
    assert_eq!(body.matches("<dt>Sandbox</dt>").count(), 1);
    assert!(body.contains("<option value=\"anonymous\" selected>"));
    assert!(body.contains(">Newest</a>"));
    assert!(
        body.contains("href=\"/admin/feedback/?sender=anonymous&amp;page=1.a\">Older</a>")
            || body.contains("href=\"/admin/feedback/?sender=anonymous&#38;page=1.a\">Older</a>")
    );

    for (filter, later_page, empty) in [
        (FeedbackFilter::All, false, "No feedback yet."),
        (
            FeedbackFilter::SignedIn,
            false,
            "No signed-in feedback yet.",
        ),
        (
            FeedbackFilter::Anonymous,
            false,
            "No anonymous feedback yet.",
        ),
        (FeedbackFilter::All, true, "No older feedback."),
    ] {
        let body = AdminFeedbackTemplate {
            view: &view,
            rows: &[],
            filter,
            later_page,
            first_page_url: "",
            next_page_url: "",
        }
        .render()
        .expect("render empty admin feedback page");
        assert!(body.contains(empty), "{empty}");
        assert!(!body.contains("cw-pagination"));
    }
}

/// The header's Support button writes to the configured support address
/// with a "[Support]" subject, in this tab; without an address it is gone.
#[test]
fn the_support_button_follows_the_configured_address() {
    for (support_mailto, shown) in [
        ("mailto:support@codewire.sh?subject=%5BSupport%5D", true),
        ("", false),
    ] {
        let view = DashboardView {
            support_mailto: support_mailto.to_owned(),
            ..Default::default()
        };
        let body = AdminFeedbackTemplate {
            view: &view,
            rows: &[],
            filter: FeedbackFilter::All,
            later_page: false,
            first_page_url: "",
            next_page_url: "",
        }
        .render()
        .expect("render a page with the console header");
        assert_eq!(
            body.contains(
                "<a class=\"cw-button cw-button--outline cw-button--small\" href=\"mailto:support@codewire.sh?subject=%5BSupport%5D\">Support</a>"
            ),
            shown
        );
        assert_eq!(body.contains(">Support</a>"), shown);
        assert!(!body.contains("target=\"_blank\" rel=\"noopener\"><span>Support"));
    }
}

/// The sidebar links Updates, above Documentation, only where the deployment
/// serves the page.
#[test]
fn the_sidebar_links_updates_only_where_the_page_is_served() {
    for updates_enabled in [true, false] {
        let view = DashboardView {
            updates_enabled,
            ..Default::default()
        };
        let body = AdminFeedbackTemplate {
            view: &view,
            rows: &[],
            filter: FeedbackFilter::All,
            later_page: false,
            first_page_url: "",
            next_page_url: "",
        }
        .render()
        .unwrap();
        let updates = body.find(r#"href="/updates""#);
        assert_eq!(updates.is_some(), updates_enabled);
        if let Some(updates) = updates {
            assert!(updates < body.find(r#"href="/docs">"#).unwrap());
        }
    }
}

/// Both copies of the Sandbox rail (desktop sidebar and mobile drawer) wait
/// for dashboard.js to refresh the one on screen; htmx itself never loads or
/// polls either, so a page makes one rail request, not two (#3395).
#[test]
fn both_rail_copies_refresh_only_when_the_dashboard_script_asks() {
    for loading in [false, true] {
        let view = DashboardView {
            has_selected_organization: true,
            selected_organization_slug: "acme".to_owned(),
            selected_organization_url: "/acme/".to_owned(),
            sandbox_rail_loading: loading,
            ..Default::default()
        };
        let body = AdminAuditTemplate {
            view: &view,
            logs: &Vec::new(),
            action: "",
            info_selected: false,
            warn_selected: false,
            error_selected: false,
            has_previous: false,
            has_next: false,
            previous_url: "/admin/audit",
            next_url: "/admin/audit",
        }
        .render()
        .expect("render admin audit page");
        let rail = format!(
            "hx-get=\"/acme/_fragments/sandbox-rail\" hx-trigger=\"sandbox-rail-refresh\" hx-ext=\"cw-morph\" hx-swap=\"morph:innerHTML\" data-sandbox-rail data-rail-loading=\"{loading}\""
        );
        assert_eq!(body.matches(&rail).count(), 2, "{loading}");
        assert_eq!(body.matches("_fragments/sandbox-rail").count(), 2);
        assert_eq!(body.matches("data-rail-slug=\"acme\"").count(), 2);
        assert!(!body.contains("every 10s"));
    }
}

#[test]
fn sandbox_rail_renders_state_aware_more_menu_metadata_for_each_lifecycle_state() {
    use codewire_proto::codewire::v1::{Environment, EnvironmentState, IsolationTier};

    let mut suspended_box = crate::environment_connect::environment_row(Environment {
        id: "00000000-0000-4000-8000-000000000002".into(),
        name: "suspended-box".into(),
        state: EnvironmentState::Running.into(),
        ..Default::default()
    });
    suspended_box.suspended = true;

    let mut hibernated_box = crate::environment_connect::environment_row(Environment {
        id: "00000000-0000-4000-8000-000000000003".into(),
        name: "hibernated-box".into(),
        state: EnvironmentState::Stopped.into(),
        ..Default::default()
    });
    hibernated_box.hibernated = true;

    let mut confidential_running = crate::environment_connect::environment_row(Environment {
        id: "00000000-0000-4000-8000-000000000005".into(),
        name: "vault-runner".into(),
        state: EnvironmentState::Running.into(),
        isolation_tier: IsolationTier::Confidential.into(),
        ..Default::default()
    });
    confidential_running.confidential_actions_allowed = false;

    let view = DashboardView {
        has_selected_organization: true,
        selected_organization_slug: "acme".to_owned(),
        sandbox_rail_available: true,
        sandboxes: vec![
            crate::environment_connect::environment_row(Environment {
                id: "00000000-0000-4000-8000-000000000001".into(),
                name: "running-box".into(),
                state: EnvironmentState::Running.into(),
                ..Default::default()
            }),
            suspended_box,
            hibernated_box,
            crate::environment_connect::environment_row(Environment {
                id: "00000000-0000-4000-8000-000000000004".into(),
                name: "deleting-box".into(),
                state: EnvironmentState::Destroying.into(),
                ..Default::default()
            }),
            confidential_running,
        ],
        ..Default::default()
    };

    let body = SandboxRailTemplate { view: &view }
        .render()
        .expect("render sandbox rail");
    assert_eq!(body.matches("class=\"cw-rail-item\"").count(), 5);
    assert_eq!(body.matches("class=\"cw-rail-more\"").count(), 5);
    assert!(!body.contains("data-sandbox-state"));
    assert!(!body.contains("data-sandbox-name"));
    assert!(body.contains(
        "data-rail-sandbox-name=\"running-box\" data-rail-sandbox-state=\"running\" data-rail-sandbox-state-label=\"running\" data-rail-sandbox-hibernated=\"false\" data-rail-sandbox-suspended=\"false\" data-rail-sandbox-can-start=\"false\" data-rail-sandbox-can-stop=\"true\" data-rail-sandbox-can-suspend=\"true\" data-rail-sandbox-can-resume=\"false\" data-rail-sandbox-can-hibernate=\"true\" data-rail-sandbox-can-destroy=\"true\" data-rail-sandbox-deleting=\"false\" data-rail-sandbox-confidential=\"false\""
    ));
    assert!(body.contains(
        "data-rail-sandbox-name=\"suspended-box\" data-rail-sandbox-state=\"running\" data-rail-sandbox-state-label=\"suspended\" data-rail-sandbox-hibernated=\"false\" data-rail-sandbox-suspended=\"true\" data-rail-sandbox-can-start=\"false\" data-rail-sandbox-can-stop=\"true\" data-rail-sandbox-can-suspend=\"false\" data-rail-sandbox-can-resume=\"true\" data-rail-sandbox-can-hibernate=\"true\" data-rail-sandbox-can-destroy=\"true\" data-rail-sandbox-deleting=\"false\""
    ));
    assert!(body.contains(
        "data-rail-sandbox-name=\"hibernated-box\" data-rail-sandbox-state=\"stopped\" data-rail-sandbox-state-label=\"hibernated\" data-rail-sandbox-hibernated=\"true\" data-rail-sandbox-suspended=\"false\" data-rail-sandbox-can-start=\"true\" data-rail-sandbox-can-stop=\"false\" data-rail-sandbox-can-suspend=\"false\" data-rail-sandbox-can-resume=\"false\" data-rail-sandbox-can-hibernate=\"false\" data-rail-sandbox-can-destroy=\"true\" data-rail-sandbox-deleting=\"false\""
    ));
    assert!(body.contains(
        "data-rail-sandbox-name=\"deleting-box\" data-rail-sandbox-state=\"destroying\" data-rail-sandbox-state-label=\"deleting…\" data-rail-sandbox-hibernated=\"false\" data-rail-sandbox-suspended=\"false\" data-rail-sandbox-can-start=\"false\" data-rail-sandbox-can-stop=\"false\" data-rail-sandbox-can-suspend=\"false\" data-rail-sandbox-can-resume=\"false\" data-rail-sandbox-can-hibernate=\"false\" data-rail-sandbox-can-destroy=\"false\" data-rail-sandbox-deleting=\"true\""
    ));
    assert!(body.contains(
        "data-rail-sandbox-name=\"vault-runner\" data-rail-sandbox-state=\"running\" data-rail-sandbox-state-label=\"running\" data-rail-sandbox-hibernated=\"false\" data-rail-sandbox-suspended=\"false\" data-rail-sandbox-can-start=\"false\" data-rail-sandbox-can-stop=\"true\" data-rail-sandbox-can-suspend=\"false\" data-rail-sandbox-can-resume=\"false\" data-rail-sandbox-can-hibernate=\"false\" data-rail-sandbox-can-destroy=\"true\" data-rail-sandbox-deleting=\"false\" data-rail-sandbox-confidential=\"true\""
    ));
    assert!(body.contains(
        "aria-label=\"More actions for running-box\" aria-haspopup=\"menu\" aria-expanded=\"false\""
    ));
}

#[test]
fn credit_stopped_sandbox_renders_stopped_credit_label() {
    use codewire_proto::codewire::v1::{DesiredState, Environment, EnvironmentState};

    let view = DashboardView {
        has_selected_organization: true,
        selected_organization_slug: "acme".to_owned(),
        sandbox_rail_available: true,
        sandboxes: vec![crate::environment_connect::environment_row(Environment {
            id: "00000000-0000-4000-8000-000000000006".into(),
            name: "credit-stopped-box".into(),
            state: EnvironmentState::Stopped.into(),
            desired_state: DesiredState::Stopped.into(),
            stop_reason: "credit".into(),
            ..Default::default()
        })],
        ..Default::default()
    };

    let body = SandboxRailTemplate { view: &view }
        .render()
        .expect("render sandbox rail");
    assert!(
        body.contains(
            "data-rail-sandbox-name=\"credit-stopped-box\" data-rail-sandbox-state=\"stopped\" data-rail-sandbox-state-label=\"stopped (credit)\""
        ),
        "{body}"
    );
}

#[test]
fn the_shell_renders_the_collapsed_sidebar_and_both_sidebar_buttons() {
    for collapsed in [false, true] {
        let view = DashboardView {
            sidebar_collapsed: collapsed,
            support_mailto: String::new(),
            updates_enabled: false,
            updates_active: false,
            ..Default::default()
        };
        let body = AdminAuditTemplate {
            view: &view,
            logs: &Vec::new(),
            action: "",
            info_selected: false,
            warn_selected: false,
            error_selected: false,
            has_previous: false,
            has_next: false,
            previous_url: "/admin/audit",
            next_url: "/admin/audit",
        }
        .render()
        .expect("render admin audit page");
        assert!(body.contains(&format!("data-sidebar-collapsed=\"{collapsed}\">")));
        assert!(body.contains("data-sidebar-close aria-label=\"Collapse navigation\""));
        assert!(body.contains("data-sidebar-expand aria-label=\"Expand navigation\""));
    }
}

#[test]
fn admin_accounts_template_escapes_access_request_fields() {
    let view = DashboardView {
        account_id: "synthetic-account".to_owned(),
        user_name: "Admin".into(),
        csrf_token: Default::default(),
        is_admin: true,
        organizations: Vec::new(),
        has_organizations: false,
        organization_navigation_unavailable: false,
        new_organization_url: "/organizations/new/".into(),
        settings_url: "/settings/".into(),
        has_selected_organization: false,
        selected_organization_name: String::new(),
        selected_organization_slug: String::new(),
        selected_organization_url: String::new(),
        selected_organization_can_admin: false,
        selected_organization_automations: false,
        selected_organization_assistant_channels: false,
        selected_organization_tailscale: false,
        selected_organization_artifacts: false,
        selected_organization_mesh_inbox: false,
        selected_organization_otel_export: false,
        sandboxes: Vec::new(),
        recent_sandboxes: Vec::new(),
        sandbox_rail_available: false,
        sandbox_rail_loading: false,
        sandbox_total: 0,
        sandbox_running: 0,
        sandbox_stopped: 0,
        sandbox_attention: 0,
        provisioned_cpu_millicores: 0,
        provisioned_memory_mb: 0,
        provisioned_disk_gb: 0,
        sidebar_collapsed: false,
        support_mailto: String::new(),
        updates_enabled: false,
        updates_active: false,
        i18n: Default::default(),
    };
    let accounts = vec![AccountAccessView {
        id: "user-safe".into(),
        email: "<unsafe@example.test>".into(),
        name: "<script>alert('name')</script>".into(),
        email_verified: true,
        enabled: false,
        cloud_activated: true,
        cli_signed_in: false,
        ready_for_activation: false,
        suspended: false,
        mail_suppressed: "",
        own: false,
        reason: "</td><script>alert('reason')</script>".into(),
        has_reason: true,
        created_at: "2026-09-08T12:00:00".into(),
        identities: vec![crate::view::LinkedIdentityView {
            provider: "GitHub",
            subject: "583231".into(),
            account: "<script>alert('login')</script>".into(),
            linked_at: "2026-11-12T09:30:00".into(),
        }],
        organizations: Vec::new(),
        rate_limit_overrides: Vec::new(),
        deletion: crate::view::AccountDeletionOffer::Offered,
    }];
    let table = crate::templates::AdminAccountsTableView::default();
    let body = AdminAccountsTemplate {
        view: &view,
        accounts: &accounts,
        table: &table,
        one_account: false,
        account_filter_id: "",
        rate_limit_overrides: &[],
        rate_limit_overrides_unavailable: false,
        filter: "all",
        total_count: accounts.len(),
        csrf_token: "csrf-safe",
        message: "",
        error: "",
    }
    .render()
    .expect("render admin account access page");

    assert!(!body.contains("<script>"));
    assert!(!body.contains("<unsafe@example.test>"));
    assert!(!body.contains("</td><script>"));
    assert!(body.contains("&lt;script&gt;") || body.contains("&#60;script&#62;"));
    // Admins see each linked identity: provider, login, subject tooltip and when.
    assert!(body.contains("<span>Status</span>"));
    assert!(body.contains("title=\"583231\">GitHub"));
    assert!(body.contains("linked <time datetime=\"2026-11-12T09:30:00\">Nov 12, 2026</time>"));
    assert!(body.contains("<time datetime=\"2026-09-08T12:00:00\">Sep 8, 2026</time>"));
}

#[test]
fn admin_account_access_formats_microsecond_timestamps_as_dates() {
    let view = DashboardView {
        account_id: "synthetic-admin".to_owned(),
        user_name: "Admin".into(),
        csrf_token: Default::default(),
        is_admin: true,
        organizations: Vec::new(),
        has_organizations: false,
        organization_navigation_unavailable: false,
        new_organization_url: "/organizations/new/".into(),
        settings_url: "/settings/".into(),
        has_selected_organization: false,
        selected_organization_name: String::new(),
        selected_organization_slug: String::new(),
        selected_organization_url: String::new(),
        selected_organization_can_admin: false,
        selected_organization_automations: false,
        selected_organization_assistant_channels: false,
        selected_organization_tailscale: false,
        selected_organization_artifacts: false,
        selected_organization_mesh_inbox: false,
        selected_organization_otel_export: false,
        sandboxes: Vec::new(),
        recent_sandboxes: Vec::new(),
        sandbox_rail_available: false,
        sandbox_rail_loading: false,
        sandbox_total: 0,
        sandbox_running: 0,
        sandbox_stopped: 0,
        sandbox_attention: 0,
        provisioned_cpu_millicores: 0,
        provisioned_memory_mb: 0,
        provisioned_disk_gb: 0,
        sidebar_collapsed: false,
        support_mailto: String::new(),
        updates_enabled: false,
        updates_active: false,
        i18n: Default::default(),
    };
    let accounts = vec![AccountAccessView {
        id: "user-micro".into(),
        email: "micro@example.test".into(),
        name: "Micro User".into(),
        email_verified: true,
        enabled: true,
        cloud_activated: true,
        cli_signed_in: false,
        ready_for_activation: false,
        suspended: false,
        mail_suppressed: "",
        own: false,
        reason: "No access request supplied".into(),
        has_reason: false,
        created_at: "2026-11-14T17:55:20.718732".into(),
        identities: vec![crate::view::LinkedIdentityView {
            provider: "GitHub",
            subject: "991".into(),
            account: "micro-gh".into(),
            linked_at: "2026-11-14T17:55:21.123456".into(),
        }],
        organizations: Vec::new(),
        rate_limit_overrides: Vec::new(),
        deletion: crate::view::AccountDeletionOffer::Offered,
    }];
    let table = crate::templates::AdminAccountsTableView::default();
    let body = AdminAccountsTemplate {
        view: &view,
        accounts: &accounts,
        table: &table,
        one_account: false,
        account_filter_id: "",
        rate_limit_overrides: &[],
        rate_limit_overrides_unavailable: false,
        filter: "all",
        total_count: accounts.len(),
        csrf_token: "csrf-date",
        message: "",
        error: "",
    }
    .render()
    .expect("render admin account access page");

    assert!(
        body.contains("<td class=\"cw-table-date\"><time datetime=\"2026-11-14T17:55:20.718732\">Nov 14, 2026</time></td>")
    );
    assert!(
        body.contains("linked <time datetime=\"2026-11-14T17:55:21.123456\">Nov 14, 2026</time>")
    );
    assert!(!body.contains(">2026-11-14T17:55:20.718732<"));
    assert!(!body.contains(">2026-11-14T17:55:21.123456<"));
}

#[test]
fn only_an_unverified_account_offers_to_resend_its_verification_email() {
    let view = DashboardView {
        account_id: "synthetic-account".to_owned(),
        user_name: "Admin".into(),
        csrf_token: Default::default(),
        is_admin: true,
        organizations: Vec::new(),
        has_organizations: false,
        organization_navigation_unavailable: false,
        new_organization_url: "/organizations/new/".into(),
        settings_url: "/settings/".into(),
        has_selected_organization: false,
        selected_organization_name: String::new(),
        selected_organization_slug: String::new(),
        selected_organization_url: String::new(),
        selected_organization_can_admin: false,
        selected_organization_automations: false,
        selected_organization_assistant_channels: false,
        selected_organization_tailscale: false,
        selected_organization_artifacts: false,
        selected_organization_mesh_inbox: false,
        selected_organization_otel_export: false,
        sandboxes: Vec::new(),
        recent_sandboxes: Vec::new(),
        sandbox_rail_available: false,
        sandbox_rail_loading: false,
        sandbox_total: 0,
        sandbox_running: 0,
        sandbox_stopped: 0,
        sandbox_attention: 0,
        provisioned_cpu_millicores: 0,
        provisioned_memory_mb: 0,
        provisioned_disk_gb: 0,
        sidebar_collapsed: false,
        support_mailto: String::new(),
        updates_enabled: false,
        updates_active: false,
        i18n: Default::default(),
    };
    let account = |id: &str, email_verified: bool| AccountAccessView {
        id: id.into(),
        email: format!("{id}@example.test"),
        name: id.into(),
        email_verified,
        enabled: false,
        cloud_activated: true,
        cli_signed_in: false,
        ready_for_activation: false,
        suspended: false,
        mail_suppressed: "",
        own: false,
        reason: "Build agents".into(),
        has_reason: true,
        created_at: "2026-11-12T12:00:00".into(),
        identities: Vec::new(),
        organizations: Vec::new(),
        rate_limit_overrides: Vec::new(),
        deletion: crate::view::AccountDeletionOffer::Offered,
    };
    // An address SES suppressed is marked beside its verification (#4548).
    let bounced = AccountAccessView {
        mail_suppressed: "Bounced",
        ..account("user-bounced", false)
    };
    let accounts = vec![
        account("user-waiting", false),
        account("user-verified", true),
        bounced,
    ];
    let table = crate::templates::AdminAccountsTableView::default();
    let body = AdminAccountsTemplate {
        view: &view,
        accounts: &accounts,
        table: &table,
        one_account: false,
        account_filter_id: "",
        rate_limit_overrides: &[],
        rate_limit_overrides_unavailable: false,
        filter: "all",
        total_count: accounts.len(),
        csrf_token: "csrf-marker",
        message: "",
        error: "",
    }
    .render()
    .expect("render admin account access page");
    assert_eq!(
        body.matches("action=\"/admin/accounts/_actions/resend-verification\"")
            .count(),
        2
    );
    assert_eq!(
        body.matches("data-tone=\"danger\">Bounced</span>").count(),
        1
    );
    assert!(body.contains(
        "<span class=\"cw-status cw-status--quiet\" data-tone=\"warning\">Unverified</span>"
    ));
    assert!(body.contains(
        "<span class=\"cw-status cw-status--quiet\" data-tone=\"danger\">Bounced</span>"
    ));
    assert!(body.contains(
        "<form method=\"post\" action=\"/admin/accounts/_actions/resend-verification\"><input type=\"hidden\" name=\"_csrf\" value=\"csrf-marker\"><input type=\"hidden\" name=\"user_id\" value=\"user-waiting\"><button class=\"cw-menu-item\" type=\"submit\">Resend verification email</button></form>"
    ));
}

/// Suspend is offered on every account but the administrator's own, behind a
/// confirmation that asks why; a suspended account offers only Unsuspend,
/// never Enable (#3297, #4579).
#[test]
fn account_access_offers_suspend_and_unsuspend_behind_a_confirmation() {
    let view = DashboardView {
        account_id: "user-admin".to_owned(),
        user_name: "Admin".into(),
        csrf_token: Default::default(),
        is_admin: true,
        organizations: Vec::new(),
        has_organizations: false,
        organization_navigation_unavailable: false,
        new_organization_url: "/organizations/new/".into(),
        settings_url: "/settings/".into(),
        has_selected_organization: false,
        selected_organization_name: String::new(),
        selected_organization_slug: String::new(),
        selected_organization_url: String::new(),
        selected_organization_can_admin: false,
        selected_organization_automations: false,
        selected_organization_assistant_channels: false,
        selected_organization_tailscale: false,
        selected_organization_artifacts: false,
        selected_organization_mesh_inbox: false,
        selected_organization_otel_export: false,
        sandboxes: Vec::new(),
        recent_sandboxes: Vec::new(),
        sandbox_rail_available: false,
        sandbox_rail_loading: false,
        sandbox_total: 0,
        sandbox_running: 0,
        sandbox_stopped: 0,
        sandbox_attention: 0,
        provisioned_cpu_millicores: 0,
        provisioned_memory_mb: 0,
        provisioned_disk_gb: 0,
        sidebar_collapsed: false,
        support_mailto: String::new(),
        updates_enabled: false,
        updates_active: false,
        i18n: Default::default(),
    };
    let account = |id: &str, suspended: bool, own: bool| AccountAccessView {
        id: id.into(),
        email: format!("{id}@example.test"),
        name: id.into(),
        email_verified: true,
        enabled: !suspended,
        cloud_activated: true,
        cli_signed_in: false,
        ready_for_activation: false,
        suspended,
        mail_suppressed: "",
        own,
        reason: "Build agents".into(),
        has_reason: true,
        created_at: "2026-11-12T12:00:00".into(),
        identities: Vec::new(),
        organizations: Vec::new(),
        rate_limit_overrides: Vec::new(),
        deletion: crate::view::AccountDeletionOffer::Offered,
    };
    let accounts = vec![
        account("user-active", false, false),
        account("user-suspended", true, false),
        account("user-admin", false, true),
    ];
    let table = crate::templates::AdminAccountsTableView::default();
    let body = AdminAccountsTemplate {
        view: &view,
        accounts: &accounts,
        table: &table,
        one_account: false,
        account_filter_id: "",
        rate_limit_overrides: &[],
        rate_limit_overrides_unavailable: false,
        filter: "all",
        total_count: accounts.len(),
        csrf_token: "csrf-marker",
        message: "",
        error: "",
    }
    .render()
    .expect("render admin account access page");

    // Only the active account that isn't the administrator's can be suspended.
    assert_eq!(
        body.matches("data-dialog-open=\"account-1-suspend\"")
            .count(),
        1
    );
    assert!(!body.contains("account-3-suspend"));
    assert_eq!(
        body.matches("action=\"/admin/accounts/_actions/suspend\"")
            .count(),
        1
    );
    assert!(body.contains(
        "<p>Suspending signs this account out everywhere and disables its API keys. Unsuspending does not bring them back.</p>"
    ));
    assert!(body.contains(
        "<input type=\"hidden\" name=\"user_id\" value=\"user-active\"><div class=\"cw-field\"><label class=\"cw-label\" for=\"account-1-suspend-reason\">Reason</label><textarea class=\"cw-textarea\" id=\"account-1-suspend-reason\" name=\"reason\" rows=\"3\" maxlength=\"2000\" required"
    ));
    assert!(body.contains(
        "<button class=\"cw-button cw-danger-button\" type=\"submit\" form=\"account-1-suspend-form\">Suspend account</button>"
    ));

    // The suspended account says so and offers Unsuspend inside its trailing actions menu, not Enable.
    assert!(body.contains(
        "<span class=\"cw-status cw-status--quiet\" data-tone=\"danger\">Suspended</span>"
    ));
    assert!(body.contains(
        "<button class=\"cw-menu-item\" type=\"button\" data-dialog-open=\"account-2-unsuspend\""
    ));
    assert_eq!(
        body.matches("action=\"/admin/accounts/_actions/unsuspend\"")
            .count(),
        1
    );
    assert!(
        body.contains("<input type=\"hidden\" name=\"user_id\" value=\"user-suspended\"></form>")
    );
    assert_eq!(
        body.matches("action=\"/admin/accounts/_actions/enabled\"")
            .count(),
        2
    );
    assert!(body.contains(
        "Nothing the suspension stopped comes back: its Sandboxes stay stopped, its API keys stay disabled and its ports stay creator-only."
    ));
}

#[test]
fn organization_template_escapes_upstream_data() {
    let organizations = vec![OrganizationRow {
        id: "org-safe".into(),
        name: "<unsafe>".into(),
        slug: "safe".into(),
        role: "Owner",
        can_admin: true,
        billing_plan: "trial".into(),
        url: "/safe/".into(),
        joined: String::new(),
        only_owner: false,
        agent_chat: false,
        automations: false,
        gvisor_environments: false,
        tailscale: false,
        cloud_activation_pending: false,
        assistant_channels: false,
        artifacts: false,
        mesh_inbox: false,
        otel_export: false,
    }];
    let body = OrganizationListTemplate {
        organizations: &organizations,
        has_organizations: true,
        i18n: Default::default(),
    }
    .render()
    .expect("render organization fragment");
    assert!(body.contains("&lt;unsafe&gt;") || body.contains("&#60;unsafe&#62;"));
    assert!(!body.contains("<unsafe>"));
}

#[test]
fn organization_form_escapes_preserved_values_and_csrf_token() {
    let form = OrganizationFormView {
        name: "<script>alert('name')</script>".into(),
        slug: "safe-slug".into(),
        slug_error: "<unsafe error>".into(),
        ..Default::default()
    };
    let body = OrganizationFormTemplate {
        form: &form,
        csrf_token: "csrf-token",
        i18n: Default::default(),
    }
    .render()
    .expect("render organization form");

    assert!(body.contains("name=\"_csrf\" value=\"csrf-token\""));
    assert!(body.contains("safe-slug"));
    assert!(!body.contains("<script>"));
    assert!(!body.contains("<unsafe error>"));
}

#[test]
fn organization_form_validation_matches_the_public_contract() {
    for slug in ["acme", "acme-2", "a2b", "123"] {
        assert!(valid_organization_slug(slug), "expected {slug} to be valid");
    }
    for slug in [
        "Acme",
        "-acme",
        "acme-",
        "acme--corp",
        "acme_corp",
        "admin",
        "settings",
        "",
    ] {
        assert!(
            !valid_organization_slug(slug),
            "expected {slug:?} to be invalid"
        );
    }

    let mut form = OrganizationFormView {
        name: String::new(),
        slug: "ab".into(),
        ..Default::default()
    };
    validate_organization_form(&mut form);
    assert_eq!(form.name_error, "Name is required");
    assert_eq!(form.slug_error, "Slug must be between 3 and 48 characters");
}

#[test]
fn typed_bad_request_details_are_mapped_to_form_fields() {
    let detail = BadRequest {
        field_violations: vec![
            codewire_proto::google::rpc::bad_request::FieldViolation {
                field: "/name".into(),
                description: "Choose a name".into(),
                ..Default::default()
            },
            codewire_proto::google::rpc::bad_request::FieldViolation {
                field: "/slug".into(),
                description: "Choose another slug".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let error = ConnectError::invalid_argument("validation failed").with_detail(
        connectrpc::ErrorDetail::from_message("google.rpc.BadRequest", &detail),
    );
    let mut form = OrganizationFormView::default();
    apply_organization_error(&mut form, &error);
    assert_eq!(form.name_error, "Choose a name");
    assert_eq!(form.slug_error, "Choose another slug");
    assert!(form.form_error.is_empty());
}

#[test]
fn organization_conflicts_are_attached_to_the_slug() {
    let error = ConnectError::aborted("organization slug already exists");
    let mut form = OrganizationFormView::default();
    apply_organization_error(&mut form, &error);
    assert_eq!(
        form.slug_error,
        "An organization with this slug already exists"
    );
    assert!(form.form_error.is_empty());
}

#[test]
fn transport_forwards_only_the_canonical_session_cookie() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer never-forward"),
    );
    headers.insert(
        header::COOKIE,
        HeaderValue::from_static("unrelated=discard"),
    );
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://attacker.test"),
    );
    let headers = browser_headers(
        headers,
        Some(HeaderValue::from_static("codewire.session_token=expected")),
        None,
    );
    assert!(!headers.contains_key(header::AUTHORIZATION));
    assert!(!headers.contains_key(header::ORIGIN));
    assert_eq!(
        headers.get(header::COOKIE).unwrap(),
        "codewire.session_token=expected"
    );
}

#[test]
fn mutation_transport_replaces_origin_and_forwards_only_the_canonical_cookie() {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::ORIGIN,
        HeaderValue::from_static("https://attacker.test"),
    );
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_static("Bearer never-forward"),
    );
    let headers = browser_headers(
        headers,
        Some(HeaderValue::from_static("codewire.session_token=expected")),
        Some(HeaderValue::from_static("https://codewire.test")),
    );
    assert!(!headers.contains_key(header::AUTHORIZATION));
    assert_eq!(
        headers.get(header::ORIGIN).unwrap(),
        "https://codewire.test"
    );
    assert_eq!(
        headers.get(header::COOKIE).unwrap(),
        "codewire.session_token=expected"
    );
}

#[test]
fn auth_continuations_remain_application_relative() {
    for safe in [
        "/dashboard",
        "/organizations/new/",
        "/device?user_code=ABCD-1234#approval",
    ] {
        assert_eq!(safe_auth_continuation(safe), Some(safe));
    }
    for unsafe_target in [
        "https://evil.example/device",
        "//evil.example/device",
        "/\\evil.example/device",
        "/dashboard\nLocation: https://evil.example",
        "device",
    ] {
        assert_eq!(safe_auth_continuation(unsafe_target), None);
    }
}

#[test]
fn auth_redirects_preserve_the_originating_rust_route() {
    let mut headers = HeaderMap::new();
    headers.insert(HTMX_REQUEST, HeaderValue::from_static("true"));
    let response = login_redirect("/organizations/new/", &headers);
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get("hx-redirect").unwrap(),
        "/login?return_to=%2Forganizations%2Fnew%2F"
    );

    let response = two_factor_redirect("/organizations/new/", &HeaderMap::new());
    assert_eq!(response.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        response.headers().get(header::LOCATION).unwrap(),
        "/setup-2fa?return_to=%2Forganizations%2Fnew%2F"
    );
}

fn admin_view() -> DashboardView {
    DashboardView {
        user_name: "<unsafe admin>".into(),
        is_admin: true,
        ..Default::default()
    }
}

fn unsafe_organization(has_explicit_quota: bool) -> AdminOrganizationView {
    let limit = |value: i32, display: &str| QuotaLimitView {
        value,
        display: display.into(),
    };
    AdminOrganizationView {
        id: "org_safe-1".into(),
        name: "<script>alert('org')</script>".into(),
        slug: "safe-org".into(),
        created: "2026-10-28".into(),
        suspended: false,
        suspended_at: String::new(),
        suspended_reason: String::new(),
        suspended_by: String::new(),
        abuse_signals: crate::admin_connect::AdminAbuseSignalsView::default(),
        members: vec![AdminMemberRow {
            email: "<unsafe@example.test>".into(),
            role: "owner".into(),
            joined: "2026-10-28".into(),
        }],
        billing_plan: "<plan>".into(),
        billing_status: "active".into(),
        billing_exempt: true,
        has_payment_method: false,
        has_active_stripe_subscription: false,
        effective_plan: "unlimited".into(),
        billing_plans: crate::admin_connect::billing_plan_options("unlimited", "<plan>"),
        subscriptions: vec![AdminSubscriptionRow {
            kind: "environment".into(),
            plan: "unlimited".into(),
            status: "active".into(),
            updated: "2026-10-28".into(),
        }],
        agent_chat: false,
        automations: false,
        gvisor_environments: false,
        assistant_channels: false,
        artifacts: false,
        rex_hub: false,
        mesh_inbox: false,
        otel_export: false,
        rate_card: "Regular".into(),
        rate_cards: crate::admin_connect::RATE_CARDS
            .iter()
            .map(|(value, label)| crate::admin_connect::RateCardOption {
                value,
                label,
                selected: *value == "regular",
            })
            .collect(),
        usage_discount_display: "30% off".into(),
        usage_discount_input: "30".into(),
        credit_balance: "-$0.003385".into(),
        credit_negative: true,
        credit_balance_nano_eur: -3_385_000,
        auto_top_up_enabled: true,
        auto_top_up_cents: 2000,
        credit_entries: vec![crate::admin_connect::AdminCreditRow {
            kind: "Adjustment".into(),
            amount: "$25.00".into(),
            when: "2026-10-28".into(),
            note: "<script>alert('reason')</script>".into(),
        }],
        has_explicit_quota,
        quota_source: if has_explicit_quota {
            "Custom organization override".into()
        } else {
            "Derived from Pro plan".into()
        },
        confidential_environments: Some(false),
        effective_quota: QuotaView {
            sandboxes: limit(200, "200"),
            cpu_millicores: limit(400_000, "400 vCPU"),
            memory_mb: limit(1_600_000, "1562.5 GiB"),
        },
        active_sandboxes: 3,
        used_cpu: "6 vCPU".into(),
        used_memory: "24 GiB".into(),
        api_keys: vec![AdminApiKeyRow {
            name: "</td><script>alert('key')</script>".into(),
            created: "2026-10-28".into(),
            last_used: "Never".into(),
            expires: "Never".into(),
            disabled: false,
        }],
        ..Default::default()
    }
}

#[test]
fn admin_organizations_template_links_each_row_and_escapes_names() {
    let view = admin_view();
    let organizations = AdminOrganizations {
        rows: vec![AdminOrganizationRow {
            name: "<script>alert('org')</script>".into(),
            slug: "safe-org".into(),
            billing_plan: "unlimited".into(),
            billing_status: "active".into(),
            has_payment_method: true,
            credit_balance_nano_eur: 23_000_000_000,
            usage_discount_bps: 3_000,
            created: "2026-10-28".into(),
            created_timestamp: 1_793_145_600,
            url: "/admin/organizations/org_safe-1/".into(),
            confidential_environments: Some(true),
            sandboxes: Some(OrganizationSandboxes {
                counts: SandboxCountsView {
                    created: 18,
                    running: 9,
                    stopped: 4,
                    failed: 3,
                    deleted: 2,
                },
                last_created: "Nov 20, 2026, 09:30 UTC".into(),
                last_created_timestamp: 1_795_167_000,
            }),
            suspended: false,
            suspended_at: None,
            suspended_reason: None,
            abuse_score: 0,
            abuse_level: "low".into(),
        }],
        sandbox_totals: Some(SandboxCountsView {
            created: 19,
            running: 9,
            stopped: 4,
            failed: 3,
            deleted: 3,
        }),
    };
    let defaults = unsafe_organization(false).effective_quota;
    let table = crate::templates::AdminOrganizationsTableView::default();
    let body = AdminOrganizationsTemplate {
        view: &view,
        organizations: &organizations,
        table: &table,
        defaults: &defaults,
        csrf_token: "csrf-safe",
        message: "",
        error: "",
    }
    .render()
    .expect("render admin organizations page");
    assert!(!body.contains("<script>"));
    // Each organization is a scannable single row with a stretched row link.
    assert!(body.contains(r#"<table class="cw-table cw-table--row-links">"#));
    assert!(body.contains(r#"<a class="cw-row-link" href="/admin/organizations/org_safe-1/">"#));
    assert_eq!(body.matches(r#"class="cw-row-link""#).count(), 1);
    // Confidential opt-in is a badge in the row, not an inline control.
    assert!(body.contains(r#"<span class="cw-badge" data-tone="success">Confidential</span>"#));
    assert!(!body.contains("_actions/confidential"));
    // The defaults form: labelled, starting at the stored defaults, and
    // explaining that active plans derive their own defaults and Unlimited has no limits.
    assert!(body.contains(r#"action="/admin/organizations/_actions/defaults/set""#));
    assert!(body.contains(r#"<input type="hidden" name="_csrf" value="csrf-safe">"#));
    assert!(body.contains(
        "Fallback quota defaults (organizations without an active plan or custom override)"
    ));
    assert!(body.contains("Total concurrent (across all active sandboxes)."));
    assert!(body.contains("an organization on the Unlimited rate card has no limits"));
    for (label, name, value) in [
        ("Total concurrent sandboxes", "sandboxes", "200"),
        (
            "Total concurrent CPU (millicores)",
            "cpu_millicores",
            "400000",
        ),
        ("Total concurrent memory (MiB)", "memory_mb", "1600000"),
    ] {
        assert!(
            body.contains(&format!(
                r#"<label class="cw-field"><span>{label}</span><input class="cw-input" type="number" name="{name}" min="-1" step="1" value="{value}" required></label>"#
            )),
            "{name}"
        );
    }
    assert!(!body.contains("Concurrent environments"));
    assert!(!body.contains(r#"name="environments""#));
    assert!(body.contains("Now 200 sandboxes, 400 vCPU and 1562.5 GiB."));
    assert!(body.contains("<span>Plan &amp; billing</span>"));
    assert!(body.contains("<span>Card on file</span>"));
    assert!(body.contains("<span>Credit</span>"));
    assert!(body.contains("<span>Abuse risk</span>"));
    assert!(
        body.contains(r#"<span class="cw-status cw-status--quiet" data-tone="success">Yes</span>"#)
    );
    assert!(body.contains(r#"<td class="cw-table-num">$23.00</td>"#));
    assert!(body.contains(r#"<span class="cw-admin-org-slug">safe-org</span>"#));
    assert_eq!(body.matches("<th scope=\"col\"").count(), 10);
    assert!(body.contains(r#"href="/admin/organizations/" aria-current="page">Organizations</a>"#));
    // The Sandbox totals across every organization, then each one's (#6086).
    for (label, value) in [
        ("Sandboxes created", 19),
        ("Running", 9),
        ("Stopped", 4),
        ("Failed", 3),
        ("Deleted", 3),
    ] {
        assert!(
            body.contains(&format!(
                r#"<div class="cw-summary-metric"><span class="cw-summary-metric-label">{label}</span><strong class="cw-summary-metric-value">{value}</strong></div>"#
            )),
            "{label}"
        );
    }
    assert!(body.contains(r#"<span class="cw-admin-running-active">9</span>"#));
    assert!(body.contains(r#"<td class="cw-table-num">18<span class="cw-admin-sandbox-sub">4 stopped · 3 failed</span></td>"#));
    assert!(body.contains(r#"<td class="cw-table-date">Nov 20, 2026, 09:30 UTC</td>"#));
}

#[test]
fn admin_organizations_template_says_when_the_sandbox_counts_are_unavailable() {
    let view = admin_view();
    let organizations = AdminOrganizations {
        rows: vec![AdminOrganizationRow {
            name: "Example".into(),
            slug: "example".into(),
            billing_plan: "none".into(),
            billing_status: "none".into(),
            has_payment_method: false,
            credit_balance_nano_eur: 0,
            usage_discount_bps: 0,
            created: "2026-10-28".into(),
            created_timestamp: 1_793_145_600,
            url: "/admin/organizations/org_example/".into(),
            confidential_environments: None,
            sandboxes: None,
            suspended: false,
            suspended_at: None,
            suspended_reason: None,
            abuse_score: 0,
            abuse_level: "low".into(),
        }],
        sandbox_totals: None,
    };
    let defaults = unsafe_organization(false).effective_quota;
    let table = crate::templates::AdminOrganizationsTableView::default();
    let body = AdminOrganizationsTemplate {
        view: &view,
        organizations: &organizations,
        table: &table,
        defaults: &defaults,
        csrf_token: "csrf-safe",
        message: "",
        error: "",
    }
    .render()
    .expect("render admin organizations page");
    assert!(body.contains(
        r#"<div class="cw-summary-metric"><span class="cw-summary-metric-label">Sandboxes</span><strong class="cw-summary-metric-value">Unavailable</strong></div>"#
    ));
    assert!(!body.contains("Sandboxes created"));
    assert!(body.contains(
        r#"<td class="cw-table-num" colspan="3"><span class="cw-muted">Unavailable</span></td>"#
    ));
}

#[test]
fn admin_organization_template_shows_billing_quota_usage_and_escapes_upstream_data() {
    let view = admin_view();
    for has_explicit_quota in [false, true] {
        let organization = unsafe_organization(has_explicit_quota);
        let body = AdminOrganizationTemplate {
            view: &view,
            organization: &organization,
            csrf_token: "csrf-safe",
            credit_key: "credit-key-1",
            credit_confirmation: None,
            message: "",
            error: "",
        }
        .render()
        .expect("render admin organization page");
        assert!(!body.contains("<script>"));
        assert!(!body.contains("<unsafe@example.test>"));
        assert!(!body.contains("<plan>"));
        // Usage against the effective limits, as a description list.
        assert!(body.contains("Total concurrent (across all active sandboxes)."));
        assert!(
            body.contains("<dt>Total concurrent sandboxes</dt><dd>3 <small>of 200</small></dd>")
        );
        assert!(
            body.contains(
                "<dt>Total concurrent CPU</dt><dd>6 vCPU <small>of 400 vCPU</small></dd>"
            )
        );
        assert!(body.contains(
            "<dt>Total concurrent memory</dt><dd>24 GiB <small>of 1562.5 GiB</small></dd>"
        ));
        assert!(!body.contains("<dt>Environments</dt>"));
        assert!(body.contains("<dt>Effective plan</dt><dd>unlimited</dd>"));
        assert!(body.contains("<dt>Billing exempt</dt><dd>Yes</dd>"));
        // Every quota control is labelled and starts at the effective value.
        for (label, name, value) in [
            ("Total concurrent sandboxes", "sandboxes", "200"),
            (
                "Total concurrent CPU (millicores)",
                "cpu_millicores",
                "400000",
            ),
            ("Total concurrent memory (MiB)", "memory_mb", "1600000"),
        ] {
            assert!(
                body.contains(&format!(
                    r#"<label class="cw-field"><span>{label}</span><input class="cw-input" type="number" name="{name}" min="-1" step="1" value="{value}" required></label>"#
                )),
                "{name}"
            );
        }
        assert!(!body.contains("Concurrent environments"));
        assert!(!body.contains(r#"name="environments""#));
        assert!(body.contains(r#"action="/admin/organizations/_actions/quota/set""#));
        assert!(
            body.contains(r#"<input type="hidden" name="organization_id" value="org_safe-1">"#)
        );
        // The rate card, usage discount, and balance.
        assert!(body.contains("<dt>Rate card</dt><dd>Regular</dd>"));
        assert!(body.contains("<dt>Usage discount</dt><dd>30% off</dd>"));
        assert!(body.contains(
            r#"<dt>Credit balance</dt><dd><span class="cw-badge" data-tone="warning">-$0.003385</span></dd>"#
        ));
        assert!(body.contains(r#"action="/admin/organizations/_actions/rate-card/set""#));
        assert!(body.contains(r#"action="/admin/organizations/_actions/usage-discount/set""#));
        assert!(body.contains(r#"name="discount_percent" value="30""#));
        assert!(body.contains(r#"action="/admin/organizations/_actions/features/set""#));
        assert!(body.contains(
            r#"<select class="cw-select" name="rate_card"><option value="regular" selected>Regular</option><option value="unlimited">Unlimited</option></select>"#
        ));
        // The credit form carries its one-time key; the ledger is a table.
        assert!(body.contains(r#"action="/admin/organizations/_actions/credit/adjust""#));
        assert!(
            body.contains(r#"<input type="hidden" name="idempotency_key" value="credit-key-1">"#)
        );
        assert!(body.contains(r#"<label class="cw-field cw-field--wide"><span>Reason</span><input class="cw-input" type="text" name="reason" maxlength="500" required></label>"#));
        assert!(body.contains("<tr><th scope=\"row\">Adjustment</th><td>$25.00</td>"));
        assert!(body.contains(r#"<input type="hidden" name="_csrf" value="csrf-safe">"#));
        assert_eq!(
            body.contains(r#"action="/admin/organizations/_actions/quota/clear""#),
            has_explicit_quota
        );
        assert_eq!(
            body.contains("Effective cap: Derived from Pro plan."),
            !has_explicit_quota
        );
        assert_eq!(
            body.contains("Effective cap: Custom organization override."),
            has_explicit_quota
        );
    }
}

#[test]
fn admin_organization_shows_active_billing_plan_and_plan_derived_quota_note() {
    let view = admin_view();
    let limit = |value: i32, display: &str| QuotaLimitView {
        value,
        display: display.into(),
    };
    let max_org = AdminOrganizationView {
        effective_plan: "max".into(),
        billing_plan: "max".into(),
        billing_status: "active".into(),
        billing_plans: crate::admin_connect::billing_plan_options("max", "max"),
        rate_card: "Regular".into(),
        has_explicit_quota: false,
        quota_source: crate::admin_connect::quota_source_label("regular", false, "max"),
        effective_quota: QuotaView {
            sandboxes: limit(-1, "Unlimited"),
            cpu_millicores: limit(-1, "Unlimited"),
            memory_mb: limit(-1, "Unlimited"),
        },
        ..unsafe_organization(false)
    };
    let max_html = AdminOrganizationTemplate {
        view: &view,
        organization: &max_org,
        csrf_token: "csrf-safe",
        credit_key: "credit-key-1",
        credit_confirmation: None,
        message: "",
        error: "",
    }
    .render()
    .unwrap();
    assert!(max_html.contains("data-admin-org-plan"));
    assert!(max_html.contains("Plan: <strong>Max ($100/month)</strong>"));
    assert!(max_html.contains(r#"action="/admin/organizations/_actions/billing-plan/set""#));
    assert!(max_html.contains(r#"<option value="max" selected>Max</option>"#));
    assert!(!max_html.contains("data-active-stripe-subscription-note"));

    let stripe_org = AdminOrganizationView {
        has_active_stripe_subscription: true,
        ..max_org
    };
    let stripe_html = AdminOrganizationTemplate {
        view: &view,
        organization: &stripe_org,
        csrf_token: "csrf-safe",
        credit_key: "credit-key-1",
        credit_confirmation: None,
        message: "",
        error: "",
    }
    .render()
    .unwrap();
    assert!(stripe_html.contains("data-active-stripe-subscription-note"));
    assert!(stripe_html.contains(r#"<select class="cw-select" name="plan" disabled>"#));
    assert!(
        stripe_html
            .contains(r#"<button class="cw-button" type="submit" disabled>Save plan</button>"#)
    );
    assert!(
        max_html.contains(
            r#"<span class="cw-status cw-status--quiet" data-tone="success">Active</span>"#
        )
    );
    assert!(max_html.contains(
        "Effective cap: Derived from the Max plan (unlimited concurrent sandboxes; per-sandbox shape limits and Max plan rate limits still apply)."
    ));

    let payg_org = AdminOrganizationView {
        effective_plan: "payg".into(),
        billing_plan: "payg".into(),
        billing_status: "active".into(),
        rate_card: "Regular".into(),
        has_explicit_quota: false,
        quota_source: crate::admin_connect::quota_source_label("regular", false, "payg"),
        ..unsafe_organization(false)
    };
    let payg_html = AdminOrganizationTemplate {
        view: &view,
        organization: &payg_org,
        csrf_token: "csrf-safe",
        credit_key: "credit-key-1",
        credit_confirmation: None,
        message: "",
        error: "",
    }
    .render()
    .unwrap();
    assert!(payg_html.contains("Plan: <strong>Pay as you go</strong>"));
    assert!(payg_html.contains(
        "Effective cap: Derived from the Pay as you go plan (per-sandbox shape limits and Pay as you go plan rate limits still apply)."
    ));
    assert!(payg_html.contains("<dt>Card on file</dt><dd>No</dd>"));

    let credit_only_org = AdminOrganizationView {
        effective_plan: "None".into(),
        billing_plan: "none".into(),
        billing_status: "none".into(),
        has_payment_method: false,
        credit_balance: "$25.00".into(),
        credit_negative: false,
        credit_balance_nano_eur: 25_000_000_000,
        rate_card: "Regular".into(),
        has_explicit_quota: false,
        quota_source: crate::admin_connect::quota_source_label("regular", false, ""),
        ..unsafe_organization(false)
    };
    let credit_only_html = AdminOrganizationTemplate {
        view: &view,
        organization: &credit_only_org,
        csrf_token: "csrf-safe",
        credit_key: "credit-key-1",
        credit_confirmation: None,
        message: "",
        error: "",
    }
    .render()
    .unwrap();
    assert!(credit_only_html.contains("Plan: <strong>Pay as you go (credit)</strong>"));
    assert!(credit_only_html.contains("<dt>Card on file</dt><dd>No</dd>"));
    assert!(!credit_only_html.contains("No active plan"));

    let card_org = AdminOrganizationView {
        has_payment_method: true,
        ..credit_only_org
    };
    let card_html = AdminOrganizationTemplate {
        view: &view,
        organization: &card_org,
        csrf_token: "csrf-safe",
        credit_key: "credit-key-1",
        credit_confirmation: None,
        message: "",
        error: "",
    }
    .render()
    .unwrap();
    assert!(card_html.contains("Plan: <strong>Pay as you go</strong>"));
    assert!(card_html.contains("<dt>Card on file</dt><dd>Yes</dd>"));
}

#[test]
fn admin_accounts_and_organizations_templates_agree_on_card_and_credit_status() {
    let view = admin_view();

    // 1. Admin Accounts SSR: org billing clearly belongs to each org,
    //    never claims Card on file without a payment method, and shows credit.
    let accounts = vec![
        crate::view::AccountAccessView {
            id: "u_synthetic_1".into(),
            email: "user-one@example.test".into(),
            name: "User One".into(),
            email_verified: true,
            enabled: true,
            cloud_activated: true,
            cli_signed_in: false,
            ready_for_activation: false,
            suspended: false,
            mail_suppressed: "",
            own: false,
            reason: String::new(),
            has_reason: false,
            created_at: "2026-11-01T00:00:00Z".into(),
            identities: Vec::new(),
            organizations: vec![crate::view::AccountOrganizationView {
                url: "/admin/organizations/org_credit_only/".into(),
                name: "Credit Org".into(),
                slug: "credit-org".into(),
                billing_summary: "Pay as you go · $25.00 credit (no card)".into(),
            }],
            rate_limit_overrides: Vec::new(),
            deletion: crate::view::AccountDeletionOffer::Offered,
        },
        crate::view::AccountAccessView {
            id: "u_synthetic_2".into(),
            email: "user-two@example.test".into(),
            name: "User Two".into(),
            email_verified: true,
            enabled: true,
            cloud_activated: true,
            cli_signed_in: false,
            ready_for_activation: false,
            suspended: false,
            mail_suppressed: "",
            own: false,
            reason: String::new(),
            has_reason: false,
            created_at: "2026-11-01T00:00:00Z".into(),
            identities: Vec::new(),
            organizations: vec![crate::view::AccountOrganizationView {
                url: "/admin/organizations/org_no_card/".into(),
                name: "No Card Org".into(),
                slug: "no-card-org".into(),
                billing_summary: "No plan · No card".into(),
            }],
            rate_limit_overrides: Vec::new(),
            deletion: crate::view::AccountDeletionOffer::Offered,
        },
    ];
    let accounts_table = crate::templates::AdminAccountsTableView::default();
    let accounts_html = crate::templates::AdminAccountsTemplate {
        view: &view,
        accounts: &accounts,
        table: &accounts_table,
        one_account: false,
        account_filter_id: "",
        rate_limit_overrides: &[],
        rate_limit_overrides_unavailable: false,
        filter: "all",
        total_count: 2,
        csrf_token: "csrf-safe",
        message: "",
        error: "",
    }
    .render()
    .expect("render admin accounts");
    assert!(accounts_html.contains("Owned organizations &amp; request"));
    assert!(accounts_html.contains(
        r#"href="/admin/organizations/org_credit_only/"><strong>Credit Org</strong></a>"#
    ));
    assert!(accounts_html.contains("Org billing: Pay as you go · $25.00 credit (no card)"));
    assert!(accounts_html.contains("Org billing: No plan · No card"));
    assert!(!accounts_html.contains("Card on file"));

    // 2. Admin Organizations list SSR agrees: Pay as you go (credit), Card on file: No.
    let organizations = AdminOrganizations {
        rows: vec![AdminOrganizationRow {
            name: "Credit Org".into(),
            slug: "credit-org".into(),
            billing_plan: "none".into(),
            billing_status: "none".into(),
            has_payment_method: false,
            credit_balance_nano_eur: 25_000_000_000,
            usage_discount_bps: 0,
            created: "2026-11-01".into(),
            created_timestamp: 1_793_145_600,
            url: "/admin/organizations/org_credit_only/".into(),
            confidential_environments: Some(false),
            sandboxes: None,
            suspended: false,
            suspended_at: None,
            suspended_reason: None,
            abuse_score: 0,
            abuse_level: "low".into(),
        }],
        sandbox_totals: None,
    };
    let defaults = unsafe_organization(false).effective_quota;
    let orgs_table = crate::templates::AdminOrganizationsTableView::default();
    let orgs_html = AdminOrganizationsTemplate {
        view: &view,
        organizations: &organizations,
        table: &orgs_table,
        defaults: &defaults,
        csrf_token: "csrf-safe",
        message: "",
        error: "",
    }
    .render()
    .expect("render admin organizations");
    assert!(
        orgs_html.contains(r#"<span class="cw-admin-plan-name">Pay as you go (credit)</span>"#)
    );
    assert!(
        orgs_html.contains(
            r#"<span class="cw-status cw-status--quiet" data-tone="success">Active</span>"#
        )
    );
    assert!(orgs_html.contains(r#"<td><span class="cw-muted">No</span></td>"#));
    assert!(orgs_html.contains(r#"<td class="cw-table-num">$25.00</td>"#));
}

/// The organization's switches are one list of checkboxes saved together
/// (#5602, #6817): each box starts at its setting and carries the value the
/// page showed, standard runtime has no per-organization checkbox, and a
/// switch whose state can't be read shows that and posts nothing.
#[test]
fn admin_organization_switches_are_one_checkbox_list_that_follows_each_setting() {
    let view = admin_view();
    let render = |organization: AdminOrganizationView| {
        AdminOrganizationTemplate {
            view: &view,
            organization: &organization,
            csrf_token: "csrf-safe",
            credit_key: "credit-key-1",
            credit_confirmation: None,
            message: "",
            error: "",
        }
        .render()
        .expect("render admin organization page")
    };
    let action = r#"action="/admin/organizations/_actions/features/set""#;
    let form = |html: &str| -> String {
        let start = html.find(action).expect("the settings form");
        html[start..start + html[start..].find("</form>").unwrap()].to_owned()
    };
    let checkbox = |name: &str, label: &str, checked: bool| {
        format!(
            r#"<label class="cw-choice"><input class="cw-checkbox" type="checkbox" name="{name}" value="on"{}> {label}</label>"#,
            if checked { " checked" } else { "" }
        )
    };
    let was = |name: &str, value: bool| {
        format!(r#"<input type="hidden" name="{name}_was" value="{value}">"#)
    };

    for on in [false, true] {
        let html = form(&render(AdminOrganizationView {
            confidential_environments: Some(on),
            agent_chat: on,
            ..unsafe_organization(false)
        }));
        assert!(
            html.contains(r#"<input type="hidden" name="organization_id" value="org_safe-1">"#)
        );
        assert!(
            html.contains(r#"<input type="hidden" name="organization_slug" value="safe-org">"#)
        );
        assert!(html.contains(r#"<input type="hidden" name="_csrf" value="csrf-safe">"#));
        for (name, label, value) in [
            ("confidential", "Confidential environments", on),
            ("agent_chat", "Agent chat", on),
        ] {
            assert!(
                html.contains(&checkbox(name, label, value)),
                "{name} {value}"
            );
            assert!(html.contains(&was(name, value)), "{name} was {value}");
        }
        assert!(!html.contains("Dedicated CPU"));
        assert!(!html.contains(r#"name="dedicated_cpu""#));
        assert!(!html.contains(r#"name="dedicated_cpu_was""#));
        assert!(!html.contains("Systemd workspaces"));
        assert!(!html.contains(r#"name="systemd""#));
        assert!(!html.contains(r#"name="systemd_was""#));
        assert!(!html.contains("Standard runtime"));
        assert!(!html.contains(r#"name="standard""#));
        assert!(!html.contains(r#"name="standard_was""#));
        assert!(html.contains(r#"<button class="cw-button" type="submit">Save settings</button>"#));
    }

    // A switch whose service can't be read says so, with no box and no
    // value to post; the others are still offered.
    let html = form(&render(AdminOrganizationView {
        confidential_environments: None,
        ..unsafe_organization(false)
    }));
    assert!(html.contains(
        r#"<p>Confidential environments <span class="cw-muted">cannot be read right now</span></p>"#
    ));
    assert!(!html.contains(r#"name="confidential""#));
    assert!(!html.contains(r#"name="confidential_was""#));
    assert!(!html.contains("Systemd workspaces"));
    assert!(!html.contains(r#"name="dedicated_cpu_was""#));
    assert!(html.contains(r#"name="agent_chat_was""#));
}

/// An adjustment below zero asks first (#4754): the page shows what it sets
/// off and a Confirm that sends the same adjustment with the balance it
/// showed, and no second Adjust form.
#[test]
fn admin_organization_asks_before_a_negative_balance() {
    let view = admin_view();
    let organization = unsafe_organization(false);
    let confirmation = crate::admin_connect::CreditConfirmationView {
        amount: "-6".into(),
        reason: "billing test".into(),
        idempotency_key: "credit-key-1".into(),
        confirmed_balance_nano_eur: -1_140_000_000,
        question: crate::admin_connect::negative_balance_question(
            -1_140_000_000,
            false,
            true,
            2000,
            Some(Some("Visa •••• 4242")),
        ),
    };
    let body = AdminOrganizationTemplate {
        view: &view,
        organization: &organization,
        csrf_token: "csrf-safe",
        credit_key: "credit-key-1",
        credit_confirmation: Some(&confirmation),
        message: "",
        error: "",
    }
    .render()
    .expect("render admin organization page");
    assert!(body.contains(r#"<p class="cw-alert cw-alert--warning" role="alert">This leaves the balance at -$1.14. Automatic top-up is on, so Visa •••• 4242 is charged $20.00 within seconds.</p>"#), "{body}");
    for field in [
        r#"<input type="hidden" name="amount" value="-6">"#,
        r#"<input type="hidden" name="reason" value="billing test">"#,
        r#"<input type="hidden" name="idempotency_key" value="credit-key-1">"#,
        r#"<input type="hidden" name="confirmed_balance" value="-1140000000">"#,
    ] {
        assert!(body.contains(field), "{field}");
    }
    assert!(body.contains(r#"<button class="cw-button" type="submit">Confirm</button>"#));
    assert!(body.contains(&format!(
        r#"href="/admin/organizations/{}/">Go back</a>"#,
        organization.id
    )));
    assert!(!body.contains(">Adjust credit</button>"));
}

/// The question names the card top-up charges, refused work when nothing
/// will be charged, and both outcomes when billing can't say (#5094).
#[test]
fn a_negative_balance_question_says_what_top_up_sets_off() {
    use crate::admin_connect::negative_balance_question;
    let refused = "This leaves the balance at -$1.14. New Sandboxes and starts are refused, and running Sandboxes stop after 24 hours; their storage is kept.";
    assert_eq!(
        negative_balance_question(
            -1_140_000_000,
            false,
            true,
            2000,
            Some(Some("Visa •••• 4242"))
        ),
        "This leaves the balance at -$1.14. Automatic top-up is on, so Visa •••• 4242 is charged $20.00 within seconds."
    );
    // No card, or top-up off: nothing is charged, so work is refused.
    assert_eq!(
        negative_balance_question(-1_140_000_000, false, true, 2000, Some(None)),
        refused
    );
    for card in [Some(Some("Visa •••• 4242")), Some(None), None] {
        assert_eq!(
            negative_balance_question(-1_140_000_000, false, false, 2000, card),
            refused
        );
    }
    // Billing can't say: both outcomes.
    assert!(negative_balance_question(-1, false, true, 5000, None).ends_with(
        "Automatic top-up is on at $50.00, so a saved card is charged within seconds; without one, new Sandboxes and starts are refused."
    ));
    // Unlimited is never charged or refused, whatever top-up and the card say (#6503).
    for (top_up, card) in [
        (true, Some(Some("Visa •••• 0341"))),
        (true, None),
        (false, Some(None)),
    ] {
        assert_eq!(
            negative_balance_question(-11_000_000_000, true, top_up, 2000, card),
            "This leaves the balance at -$11.00. The organization is on Unlimited, so nothing is charged or refused."
        );
    }
}

#[test]
fn admin_overview_shows_the_month_s_cost_in_dollars_from_compute_credit() {
    // #5318, #6659: the legacy monthly_cost_cents field is ignored, whatever it holds.
    let stats = crate::admin_connect::stats_view(
        &codewire_admin_proto::codewire::admin::v1::GetStatsResponse {
            active_environments: 2,
            monthly_cpu_hours: 4.0,
            monthly_memory_gb_hours: 8.0,
            monthly_cost_cents: 1_234,
            monthly_usage_nano_eur: 40_000_000,
            ..Default::default()
        },
    );
    let body = crate::templates::AdminOverviewTemplate {
        view: &admin_view(),
        stats: &stats,
    }
    .render()
    .expect("render admin overview page");
    assert!(body.contains("<span>Monthly Cost</span><strong>$0.04</strong>"));
    assert!(body.contains("<span>CPU Hours</span><strong>4.0</strong>"));
    assert!(body.contains("<span>Memory GB-Hours</span><strong>8.0</strong>"));
    assert!(!body.contains('€'), "a euro sign on Admin → Overview");
}

#[test]
fn sandbox_workspace_and_rail_share_environment_id_hooks_for_tab_persistence() {
    use codewire_proto::codewire::v1::{Environment, EnvironmentState};

    let env_id = "00000000-0000-4000-8000-000000000042";
    let sandbox = crate::environment_connect::environment_row(Environment {
        id: env_id.into(),
        name: "still-creek".into(),
        state: EnvironmentState::Running.into(),
        ..Default::default()
    });
    let dashboard = DashboardView {
        has_selected_organization: true,
        selected_organization_slug: "acme".to_owned(),
        sandbox_rail_available: true,
        sandboxes: vec![sandbox.clone()],
        ..DashboardView::default()
    };
    let organization = crate::view::OrganizationContext {
        id: "org_000000000000000000000000000001".to_owned(),
        slug: "acme".to_owned(),
        name: "Acme".to_owned(),
        can_admin: true,
        agent_chat: true,
        automations: false,
        gvisor_environments: false,
        tailscale: false,
        cloud_activation_pending: false,
        assistant_channels: false,
        artifacts: false,
        mesh_inbox: false,
        otel_export: false,
        environments_url: "/acme/".to_owned(),
        presets_url: "/acme/presets/".to_owned(),
        secrets_url: "/acme/secrets/".to_owned(),
        api_keys_url: "/acme/api-keys/".to_owned(),
        members_url: "/acme/members/".to_owned(),
        billing_url: "/acme/billing/".to_owned(),
        i18n: Default::default(),
    };
    let page = crate::view::TerminalPageView {
        account_id: "acct_1".to_owned(),
        organization_id: organization.id.clone(),
        environment: sandbox,
        skills: Vec::new(),
        websocket_origin: "wss://codewire.test".to_owned(),
        list_url: "/acme/".to_owned(),
        list_context: crate::view::SandboxListContext::default(),
        message: String::new(),
        error: String::new(),
    };
    let html = crate::templates::TerminalTemplate::new(
        &dashboard,
        &organization,
        &page,
        "csrf-token",
        "nonce-test",
    )
    .render()
    .expect("render sandbox workspace");

    // Sidebar title links and workspace root expose matching environment IDs so
    // clicking the active Sandbox title preserves open tabs without a hard reload (#7073).
    assert!(html.contains(&format!(r#"data-rail-sandbox-id="{env_id}""#)));
    assert!(html.contains(&format!(r#"class="cw-rail-row" href="/acme/{env_id}/""#)));
    assert!(html.contains(&format!(
        r#"data-durable-terminal data-terminal-readiness data-metrics-stream="true" data-terminal-org-id="{}" data-terminal-environment-id="{env_id}" data-terminal-org-slug="acme" data-agent-chat-enabled="true""#,
        organization.id
    )));
    assert!(html.contains(r#"data-terminal-tabs"#));
    assert!(html.contains(r#"data-agent-tab-template"#));
}
