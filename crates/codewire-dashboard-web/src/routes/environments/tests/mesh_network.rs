//! Sandbox details Mesh Network line and Ports dialog Mesh reachability (#5115,
//! docs/journeys/mesh.md `mesh-sandbox-network`).

use codewire_proto::codewire::v1::{
    Environment, EnvironmentState, NetworkAttachmentFailure, NetworkAttachmentState,
};

use super::*;

const ENV_ID: &str = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";

fn mesh_env(
    network: &str,
    network_state: NetworkAttachmentState,
    network_failure: NetworkAttachmentFailure,
) -> crate::view::EnvironmentRow {
    environment_connect::environment_row(Environment {
        id: ENV_ID.into(),
        name: "api-server".into(),
        state: EnvironmentState::Running.into(),
        cpu_millicores: 2000,
        memory_mb: 4096,
        disk_gb: 20,
        network: network.into(),
        network_state: network_state.into(),
        network_failure: network_failure.into(),
        ..Default::default()
    })
}

#[test]
fn sandbox_details_renders_mesh_network_attached_pending_revoked_detached_and_every_failure() {
    let organization = test_organization();

    // No Mesh Network: says so with a link to Mesh Networks documentation in both
    // the title details popover and the More actions menu.
    let detached = mesh_env(
        "",
        NetworkAttachmentState::Unspecified,
        NetworkAttachmentFailure::Unspecified,
    );
    assert!(!detached.has_mesh_network());
    assert_eq!(detached.mesh_network_label(), "Not on a Mesh Network");
    assert_eq!(detached.mesh_network_readiness(), None);
    let detached_html = render_terminal(&organization, detached);
    let detached_line = format!(
        "<dt>Mesh Network</dt><dd data-sandbox-mesh-network>Not on a Mesh Network · <a class=\"cw-link-button\" href=\"/{}/networks/\">Mesh Networks</a></dd>",
        organization.slug
    );
    assert_eq!(detached_html.matches(&detached_line).count(), 1);

    // Attached, joining, revoked, unspecified state, and every failure reason
    // match `cw info` wording verbatim.
    let cases = [
        (
            NetworkAttachmentState::Pending,
            NetworkAttachmentFailure::Unspecified,
            "team · joining",
        ),
        (
            NetworkAttachmentState::Attached,
            NetworkAttachmentFailure::Unspecified,
            "team · attached",
        ),
        (
            NetworkAttachmentState::Revoked,
            NetworkAttachmentFailure::Unspecified,
            "team · revoked by a network owner",
        ),
        (
            NetworkAttachmentState::Failed,
            NetworkAttachmentFailure::MeshUnreachable,
            "team · not joined: Mesh is unreachable; it retries",
        ),
        (
            NetworkAttachmentState::Failed,
            NetworkAttachmentFailure::NetworkNotFound,
            "team · not joined: the network does not exist",
        ),
        (
            NetworkAttachmentState::Failed,
            NetworkAttachmentFailure::NotAMember,
            "team · not joined: its creator is not a member of the network",
        ),
        (
            NetworkAttachmentState::Failed,
            NetworkAttachmentFailure::NodeNameTaken,
            "team · not joined: another node in the network has its name",
        ),
        (
            NetworkAttachmentState::Failed,
            NetworkAttachmentFailure::Refused,
            "team · not joined: Mesh refused it",
        ),
        (
            NetworkAttachmentState::Failed,
            NetworkAttachmentFailure::Unspecified,
            "team · not joined: Mesh refused it",
        ),
        (
            NetworkAttachmentState::Unspecified,
            NetworkAttachmentFailure::Unspecified,
            "team",
        ),
    ];

    for (state, failure, expected) in cases {
        let row = mesh_env("team", state, failure);
        assert!(row.has_mesh_network());
        assert_eq!(row.mesh_network_label(), expected);
        assert_eq!(row.mesh_network_readiness().as_deref(), Some(expected));
        let html = render_terminal(&organization, row);
        let line = format!(
            "<dt>Mesh Network</dt><dd data-sandbox-mesh-network><a href=\"/{}/networks/team/\">{expected}</a></dd>",
            organization.slug
        );
        assert_eq!(
            html.matches(&line).count(),
            1,
            "expected {line} in the unified Info panel"
        );
    }

    // Per-sandbox network_access cap is surfaced alongside attachment state.
    let capped = environment_connect::environment_row(Environment {
        id: ENV_ID.into(),
        name: "api-server".into(),
        state: EnvironmentState::Running.into(),
        cpu_millicores: 2000,
        memory_mb: 4096,
        disk_gb: 20,
        network: "team".into(),
        network_state: NetworkAttachmentState::Attached.into(),
        network_access: codewire_proto::codewire::v1::MeshNetworkAccess::Ports.into(),
        ..Default::default()
    });
    assert_eq!(capped.mesh_network_label(), "team · attached · cap: ports");
}

#[tokio::test]
async fn ports_dialog_names_mesh_network_for_published_ports_and_explains_unpublished() {
    let organization = test_organization();
    let attached = mesh_env(
        "team",
        NetworkAttachmentState::Attached,
        NetworkAttachmentFailure::Unspecified,
    );
    let panel = EnvironmentPortPanelView {
        environment_id: ENV_ID.into(),
        environment_name: "api-server".into(),
        mesh_network: attached.mesh_network.clone(),
        ports: vec![
            crate::view::EnvironmentPortRow {
                id: "port-3000".into(),
                port: 3000,
                label: "web".into(),
                access: "Organization members",
                preview_url: "https://web-bbbbbbbb-test.preview.example".into(),
                has_preview: true,
            },
            crate::view::EnvironmentPortRow {
                id: "port-8080".into(),
                port: 8080,
                label: "api".into(),
                access: "Sandbox creator",
                preview_url: String::new(),
                has_preview: false,
            },
        ],
        port: String::new(),
        label: String::new(),
        access: "creator".into(),
        form_error: String::new(),
        port_error: String::new(),
        label_error: String::new(),
        access_error: String::new(),
    };
    let response = render_port_panel(&organization, &panel, "csrf-token", "");
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let html = String::from_utf8(body.to_vec()).unwrap();
    assert_eq!(
        html.matches("<small>Members of team reach this port</small>")
            .count(),
        2
    );
    assert!(html.contains(
        "members of team reach it over Mesh with <code>cw network connect api-server 3000</code>"
    ));
    assert!(html.contains("Unpublished ports are reached by no one."));

    // On a Mesh Network with no published ports yet: still names the Mesh Network
    // and states unpublished ports are reached by no one, without a bogus port example.
    let empty_mesh_panel = EnvironmentPortPanelView {
        ports: Vec::new(),
        ..panel.clone()
    };
    let response = render_port_panel(&organization, &empty_mesh_panel, "csrf-token", "");
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let empty_html = String::from_utf8(body.to_vec()).unwrap();
    assert!(empty_html.contains("No preview ports configured"));
    assert!(empty_html.contains("members of team reach it over Mesh."));
    assert!(empty_html.contains("Unpublished ports are reached by no one."));
    assert!(!empty_html.contains("cw network connect"));

    // Not on a Mesh Network: omits Mesh member lines while still stating unpublished
    // ports are reached by no one.
    let no_mesh_panel = EnvironmentPortPanelView {
        mesh_network: None,
        ..panel
    };
    let response = render_port_panel(&organization, &no_mesh_panel, "csrf-token", "");
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let no_mesh_html = String::from_utf8(body.to_vec()).unwrap();
    assert!(!no_mesh_html.contains("Members of"));
    assert!(no_mesh_html.contains("Unpublished ports are reached by no one."));
}

#[test]
fn create_sandbox_mesh_custom_name_field_only_shows_for_custom_selection_without_indent() {
    let organization = test_organization();
    let render = |form: &EnvironmentCreateFormView| {
        EnvironmentCreateFormTemplate {
            organization: &organization,
            form,
        }
        .render()
        .unwrap()
    };

    let mut form = default_create_form("synthetic-csrf".into(), true);
    let default_html = render(&form);
    assert!(
        default_html
            .contains(r#"<div class="cw-mesh-custom-fields" data-mesh-custom-fields hidden>"#)
    );
    assert!(!default_html.contains(r#"cw-ts-interactive-fields" data-mesh-custom-fields"#));

    form.mesh_network_selection = "net:team-mesh".into();
    let existing_html = render(&form);
    assert!(
        existing_html
            .contains(r#"<div class="cw-mesh-custom-fields" data-mesh-custom-fields hidden>"#)
    );

    form.mesh_network_selection = "custom".into();
    form.mesh_network_custom = "team-net".into();
    let custom_html = render(&form);
    assert!(custom_html.contains(r#"<div class="cw-mesh-custom-fields" data-mesh-custom-fields>"#));
    assert!(
        !custom_html
            .contains(r#"<div class="cw-mesh-custom-fields" data-mesh-custom-fields hidden>"#)
    );
}
