use axum::body::Body;
use axum::extract::FromRequest;
use axum::http::{Request, header};

use super::*;

/// A settings form: each switch as (the value the page showed, if it could
/// read it; the box checked now).
fn submission(
    confidential: (Option<bool>, bool),
    dedicated_cpu: (Option<bool>, bool),
    agent_chat: (Option<bool>, bool),
) -> FeaturesSubmission {
    let checked = |on: bool| on.then(|| "on".to_owned());
    FeaturesSubmission {
        csrf: "c".into(),
        organization_id: "org_a".into(),
        organization_slug: "a".into(),
        confidential_was: confidential.0,
        confidential: checked(confidential.1),
        dedicated_cpu_was: dedicated_cpu.0,
        dedicated_cpu: checked(dedicated_cpu.1),
        agent_chat_was: agent_chat.0,
        agent_chat: checked(agent_chat.1),
        automations_was: None,
        automations: None,
        gvisor_environments_was: None,
        gvisor_environments: None,
        assistant_channels_was: None,
        assistant_channels: None,
        artifacts_was: None,
        artifacts: None,
        rex_hub_was: None,
        rex_hub: None,
        mesh_inbox_was: None,
        mesh_inbox: None,
        otel_export_was: None,
        otel_export: None,
        nested_kvm_was: None,
        nested_kvm: None,
    }
}

#[test]
fn nested_kvm_has_its_own_switch() {
    let mut form = submission((None, false), (None, false), (Some(true), true));
    form.nested_kvm_was = Some(false);
    form.nested_kvm = Some("on".into());
    assert_eq!(changes(&form), [(Feature::NestedKvm, true)]);

    form.nested_kvm_was = Some(true);
    form.nested_kvm = None;
    assert_eq!(changes(&form), [(Feature::NestedKvm, false)]);
}

#[test]
fn gvisor_environments_has_its_own_switch() {
    let mut form = submission((None, false), (None, false), (Some(true), true));
    form.gvisor_environments_was = Some(false);
    form.gvisor_environments = Some("on".into());
    assert_eq!(changes(&form), [(Feature::GvisorEnvironments, true)]);

    form.gvisor_environments_was = Some(true);
    form.gvisor_environments = None;
    assert_eq!(changes(&form), [(Feature::GvisorEnvironments, false)]);
}

#[test]
fn automations_has_its_own_switch() {
    let mut form = submission((None, false), (None, false), (Some(true), true));
    form.automations_was = Some(false);
    form.automations = Some("on".into());
    assert_eq!(changes(&form), [(Feature::Automations, true)]);

    form.automations_was = Some(true);
    form.automations = None;
    assert_eq!(changes(&form), [(Feature::Automations, false)]);
}

#[test]
fn assistant_channels_has_its_own_switch() {
    let mut form = submission((None, false), (None, false), (Some(true), true));
    form.assistant_channels_was = Some(false);
    form.assistant_channels = Some("on".into());
    assert_eq!(changes(&form), [(Feature::AssistantChannels, true)]);

    form.assistant_channels_was = Some(true);
    form.assistant_channels = None;
    assert_eq!(changes(&form), [(Feature::AssistantChannels, false)]);
}

#[test]
fn artifacts_has_its_own_switch() {
    let mut form = submission((None, false), (None, false), (Some(true), true));
    form.artifacts_was = Some(false);
    form.artifacts = Some("on".into());
    assert_eq!(changes(&form), [(Feature::Artifacts, true)]);

    form.artifacts_was = Some(true);
    form.artifacts = None;
    assert_eq!(changes(&form), [(Feature::Artifacts, false)]);
}

#[test]
fn rex_hub_has_its_own_switch() {
    let mut form = submission((None, false), (None, false), (Some(true), true));
    form.rex_hub_was = Some(false);
    form.rex_hub = Some("on".into());
    assert_eq!(changes(&form), [(Feature::RexHub, true)]);

    form.rex_hub_was = Some(true);
    form.rex_hub = None;
    assert_eq!(changes(&form), [(Feature::RexHub, false)]);
}

#[test]
fn mesh_inbox_has_its_own_switch() {
    let mut form = submission((None, false), (None, false), (Some(true), true));
    form.mesh_inbox_was = Some(false);
    form.mesh_inbox = Some("on".into());
    assert_eq!(changes(&form), [(Feature::MeshInbox, true)]);

    form.mesh_inbox_was = Some(true);
    form.mesh_inbox = None;
    assert_eq!(changes(&form), [(Feature::MeshInbox, false)]);
}

#[test]
fn otel_export_has_its_own_switch() {
    let mut form = submission((None, false), (None, false), (Some(true), true));
    form.otel_export_was = Some(false);
    form.otel_export = Some("on".into());
    assert_eq!(changes(&form), [(Feature::OtelExport, true)]);

    form.otel_export_was = Some(true);
    form.otel_export = None;
    assert_eq!(changes(&form), [(Feature::OtelExport, false)]);
}

#[test]
fn only_the_switches_whose_box_differs_from_the_page_are_changed() {
    // Nothing changed: every box as the page showed it.
    let unchanged = submission((Some(true), true), (Some(true), true), (Some(false), false));
    assert_eq!(changes(&unchanged), []);

    // Two boxes changed, in the list's order.
    let moved = submission((Some(true), true), (Some(true), false), (Some(false), true));
    assert_eq!(
        changes(&moved),
        [(Feature::DedicatedCpu, false), (Feature::AgentChat, true)]
    );
}

#[test]
fn a_switch_the_page_could_not_read_is_never_changed() {
    // No value shown for confidential: its box is ignored.
    let partial = submission((None, true), (Some(true), false), (Some(false), false));
    assert_eq!(changes(&partial), [(Feature::DedicatedCpu, false)]);
}

#[tokio::test]
async fn legacy_systemd_form_fields_are_ignored_on_submit() {
    let body = "_csrf=c&organization_id=org_a&organization_slug=a\
        &confidential_was=true&confidential=on\
        &systemd_was=true&systemd=on\
        &tailscale_was=false&tailscale=on\
        &dedicated_cpu_was=false&dedicated_cpu=on\
        &agent_chat_was=false\
        &automations_was=false";
    let request = Request::builder()
        .method("POST")
        .uri("/admin/organizations/_actions/features/set")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .expect("build form request");

    let Form(form) = Form::<FeaturesSubmission>::from_request(request, &())
        .await
        .expect("legacy systemd fields should not break form submission");
    assert_eq!(changes(&form), [(Feature::DedicatedCpu, true)]);
}
