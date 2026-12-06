use super::{OrganizationDeletionState, require_safe_deletion_phase, valid_failure_code};

#[test]
fn failure_codes_are_safe_value_blind_identifiers() {
    assert!(valid_failure_code("temporal_start_failed"));
    assert!(valid_failure_code("provider_503"));
    assert!(!valid_failure_code(""));
    assert!(!valid_failure_code("Stripe response: secret"));
    assert!(!valid_failure_code(&"a".repeat(129)));
}

#[test]
fn deletion_phases_are_safe_value_blind_identifiers() {
    assert_eq!(
        require_safe_deletion_phase("write_fenced").unwrap(),
        "write_fenced"
    );
    assert!(require_safe_deletion_phase("provider body: credential=secret").is_err());
}

#[test]
fn organization_deletion_state_parses_closed_set() {
    assert_eq!(
        OrganizationDeletionState::parse("active").unwrap(),
        OrganizationDeletionState::Active
    );
    assert!(!OrganizationDeletionState::Active.is_deleting());
    assert_eq!(
        OrganizationDeletionState::parse("deleting").unwrap(),
        OrganizationDeletionState::Deleting
    );
    assert!(OrganizationDeletionState::Deleting.is_deleting());
    assert_eq!(
        OrganizationDeletionState::parse("delete_failed").unwrap(),
        OrganizationDeletionState::DeleteFailed
    );
    assert!(!OrganizationDeletionState::DeleteFailed.is_deleting());
    assert!(OrganizationDeletionState::parse("unknown").is_err());
}
