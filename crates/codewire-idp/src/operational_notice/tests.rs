use super::{
    AudienceKind, NoticeCategory, NoticeDraftRequest, render_operational_email, validate_draft,
};

#[test]
fn validate_draft_rejects_empty_and_invalid_inputs() {
    let empty_subject = NoticeDraftRequest {
        category: NoticeCategory::Security,
        audience_kind: AudienceKind::AllActiveVerified,
        billing_plan: None,
        organization_refs: vec![],
        subject: "   \n\t ".into(),
        body: "Rotate keys.".into(),
    };
    assert!(validate_draft(&empty_subject).is_err());

    let missing_plan = NoticeDraftRequest {
        category: NoticeCategory::Billing,
        audience_kind: AudienceKind::BillingPlan,
        billing_plan: None,
        organization_refs: vec![],
        subject: "Billing update".into(),
        body: "Details.".into(),
    };
    assert!(validate_draft(&missing_plan).is_err());

    let bad_org = NoticeDraftRequest {
        category: NoticeCategory::ServiceDisruption,
        audience_kind: AudienceKind::Organizations,
        billing_plan: None,
        organization_refs: vec!["bad org!".into()],
        subject: "Incident".into(),
        body: "Details.".into(),
    };
    assert!(validate_draft(&bad_org).is_err());

    let valid_orgs = NoticeDraftRequest {
        category: NoticeCategory::BreakingChange,
        audience_kind: AudienceKind::Organizations,
        billing_plan: None,
        organization_refs: vec!["acme, beta\nacme".into()],
        subject: "API v2 migration".into(),
        body: "First paragraph.\n\nSecond paragraph.".into(),
    };
    let parsed = validate_draft(&valid_orgs).expect("valid org draft");
    assert_eq!(parsed.organization_refs, vec!["acme", "beta"]);
}

#[test]
fn render_operational_email_uses_plain_layout_and_test_prefix() {
    let prod = render_operational_email(
        NoticeCategory::Security,
        "Action required: rotate SSH keys",
        "Paragraph one.\n\nParagraph two.",
        false,
    );
    assert_eq!(prod.subject, "Action required: rotate SSH keys");
    assert!(prod.text().contains("Paragraph one."));
    assert!(prod.text().contains("Paragraph two."));
    assert!(prod.text().contains("Security advisory"));
    assert!(!prod.html().contains("Unsubscribe"));

    let test = render_operational_email(
        NoticeCategory::Billing,
        "Billing schedule update",
        "Details here.",
        true,
    );
    assert_eq!(test.subject, "[TEST] Billing schedule update");
    assert!(test.text().contains("Billing notice"));
}
