//! Sandbox list TTL column and 2-line Last event cell rendering (#7016).

use super::*;

#[test]
fn sandbox_list_replaces_automatic_deletion_subline_with_ttl_column_and_two_line_last_event() {
    let organization = test_organization();
    let scheduled = crate::view::EnvironmentRow {
        name: "quiet-mesa".into(),
        state: "running",
        last_event: "2m ago".into(),
        deletion_state: "scheduled",
        shutdown_at: Some("2026-09-17T00:26:00.123456789Z".into()),
        shutdown_at_label: "17 Sep 2026, 00:26 UTC".into(),
        ttl_label: "4h".into(),
        ..resize_test_row("00000000-0000-4000-8000-000000000001", 2_000, 4_096)
    };
    let unscheduled = crate::view::EnvironmentRow {
        name: "bright-cove".into(),
        state: "running",
        suspended: true,
        suspended_at: "5m ago".into(),
        last_event: "2h ago".into(),
        deletion_state: "unscheduled",
        shutdown_at: None,
        shutdown_at_label: "Not currently scheduled".into(),
        ttl_label: "—".into(),
        ..resize_test_row("00000000-0000-4000-8000-000000000002", 2_000, 4_096)
    };
    let protected = crate::view::EnvironmentRow {
        name: "dry-harbor".into(),
        state: "stopped",
        hibernated: true,
        hibernated_at: "1h ago".into(),
        last_event: "3h ago".into(),
        deletion_state: "protected",
        shutdown_at: None,
        shutdown_at_label: "Protected from automatic deletion".into(),
        ttl_label: "Protected".into(),
        ..resize_test_row("00000000-0000-4000-8000-000000000003", 1_000, 2_048)
    };
    let no_event_time = crate::view::EnvironmentRow {
        name: "empty-event".into(),
        state: "stopped",
        last_event: "—".into(),
        ..resize_test_row("00000000-0000-4000-8000-000000000004", 1_000, 2_048)
    };
    let page = EnvironmentsPageView {
        environments: vec![scheduled, unscheduled, protected, no_event_time],
        environments_loading: false,
        create_form: default_create_form("csrf".into(), false),
        source_editor: None,
        port_panel: None,
        trust_summary: None,
        resize_confirmation: None,
        resize_operation: None,
        search: String::new(),
        state: "all".into(),
        message: String::new(),
        error: String::new(),
        start: None,
    };

    let html = EnvironmentListTemplate {
        organization: &organization,
        page: &page,
    }
    .render()
    .expect("render environment list");

    assert!(html.contains(
        "<thead><tr><th scope=\"col\">Name</th><th scope=\"col\" class=\"cw-col-privacy\"><span class=\"cw-sr-only\">Privacy</span></th><th scope=\"col\">State</th><th scope=\"col\">Resources</th><th scope=\"col\">TTL</th><th scope=\"col\">Last event</th><th scope=\"col\">Created</th><th scope=\"col\"><span class=\"cw-sr-only\">Actions</span></th></tr></thead>"
    ));
    assert!(!html.contains("Automatic deletion: Not currently scheduled"));
    assert!(!html.contains("Automatic deletion: <time"));
    assert!(html.contains(
        "<td class=\"cw-sandbox-lifetime\"><time datetime=\"2026-09-17T00:26:00.123456789Z\" title=\"Automatic deletion: 17 Sep 2026, 00:26 UTC\">4h</time></td>"
    ));
    assert!(html.contains(
        "<td class=\"cw-sandbox-lifetime\"><span title=\"Not currently scheduled\">—</span></td>"
    ));
    assert!(html.contains(
        "<td class=\"cw-sandbox-lifetime\"><span title=\"Protected from automatic deletion\">Protected</span></td>"
    ));
    assert!(html.contains(
        "<td><span class=\"cw-sandbox-event-action\">Started</span><small class=\"cw-sandbox-event-time\">2m ago</small></td>"
    ));
    assert!(html.contains(
        "<td><span class=\"cw-sandbox-event-action\">Suspended</span><small class=\"cw-sandbox-event-time\">5m ago</small></td>"
    ));
    assert!(html.contains(
        "<td><span class=\"cw-sandbox-event-action\">Hibernated</span><small class=\"cw-sandbox-event-time\">1h ago</small></td>"
    ));
    assert!(html.contains("<td>—</td>"));
}

#[test]
fn sandbox_row_fragment_matches_list_columns_for_live_sse_updates() {
    let organization = test_organization();
    let row = crate::view::EnvironmentRow {
        name: "quiet-mesa".into(),
        state: "running",
        status_code: "sandbox_restarted".into(),
        last_event: "6m ago".into(),
        deletion_state: "scheduled",
        shutdown_at: Some("2026-09-17T00:26:00.123456789Z".into()),
        shutdown_at_label: "17 Sep 2026, 00:26 UTC".into(),
        ttl_label: "17 Sep".into(),
        ..resize_test_row("00000000-0000-4000-8000-000000000001", 2_000, 4_096)
    };
    let page = EnvironmentsPageView {
        environments: vec![row],
        environments_loading: false,
        create_form: default_create_form("csrf".into(), false),
        source_editor: None,
        port_panel: None,
        trust_summary: None,
        resize_confirmation: None,
        resize_operation: None,
        search: String::new(),
        state: "all".into(),
        message: String::new(),
        error: String::new(),
        start: None,
    };

    let html = crate::templates::EnvironmentRowTemplate {
        organization: &organization,
        page: &page,
        sandbox: &page.environments[0],
    }
    .render()
    .expect("render row fragment");

    assert!(html.contains(
        "<td class=\"cw-sandbox-lifetime\"><time datetime=\"2026-09-17T00:26:00.123456789Z\" title=\"Automatic deletion: 17 Sep 2026, 00:26 UTC\">17 Sep</time></td>"
    ));
    assert!(html.contains(
        "<td><span class=\"cw-sandbox-event-action\">Restarted</span><small class=\"cw-sandbox-event-time\">6m ago</small></td>"
    ));
}
