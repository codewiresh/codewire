use super::*;

#[test]
fn repository_urls_reject_credentials_and_unsafe_schemes() {
    assert!(valid_repository_url("https://github.com/codewire/codewire"));
    assert!(valid_repository_url(
        "https://github.com/noeljackson/stocks"
    ));
    assert!(!valid_repository_url("https://token@example.test/private"));
    assert!(!valid_repository_url("file:///etc/passwd"));
}

#[test]
fn ttl_without_a_suffix_matches_the_react_minutes_default() {
    assert_eq!(parse_ttl("30"), Ok(Some(1_800)));
    assert_eq!(parse_ttl("infinity"), Ok(None));
    assert_eq!(parse_ttl("∞"), Ok(None));
    assert_eq!(parse_ttl("0"), Ok(None));
}

#[test]
fn preset_lifetimes_use_the_largest_exact_unit_and_parse_back() {
    for (seconds, expected) in [
        (60, "1m"),
        (90, "90s"),
        (3_600, "1h"),
        (5_400, "90m"),
        (86_400, "1d"),
        (90_000, "25h"),
        (604_800, "7d"),
        (31_536_000, "365d"),
    ] {
        assert_eq!(lifetime_field_value(seconds), expected);
        assert_eq!(parse_ttl(expected), Ok(Some(seconds)));
    }
}

#[test]
fn repository_mount_inputs_are_scoped_under_workspace() {
    assert_eq!(workspace_mount_path("codewire"), "/workspace/codewire");
    assert_eq!(
        workspace_mount_path("services/api"),
        "/workspace/services/api"
    );
    assert_eq!(
        workspace_mount_path("/workspace/legacy"),
        "/workspace/legacy"
    );
    assert_eq!(workspace_mount_path(""), "");
}

#[test]
fn ttl_and_port_validation_match_form_contract() {
    assert_eq!(parse_ttl("8h"), Ok(Some(28_800)));
    assert!(valid_port_label("web-ui"));
    assert!(!valid_port_label("Web UI"));
}

#[test]
fn idle_lifecycle_fields_parse_and_validate_runtime_and_ordering() {
    let base = || {
        CreateInput {
        image: "ghcr.io/codewiresh/workspace@sha256:0000000000000000000000000000000000000000000000000000000000000000".into(),
        isolation_tier: "standard".into(),
        ..CreateInput::default()
    }
    };

    // Empty leaves all three unset.
    let empty = base().draft_with_tiers(true, true).unwrap();
    assert_eq!(empty.idle_stop_seconds, None);
    assert_eq!(empty.idle_suspend_seconds, None);
    assert_eq!(empty.idle_hibernate_seconds, None);

    // Valid durations and switches on standard isolation.
    let mut valid = base();
    valid.idle_stop = "30m".into();
    valid.idle_suspend = "on".into();
    valid.idle_hibernate = "6h".into();
    let draft = valid.draft_with_tiers(true, true).unwrap();
    assert_eq!(draft.idle_stop_seconds, Some(1_800));
    assert_eq!(draft.idle_suspend_seconds, Some(900));
    assert_eq!(draft.idle_hibernate_seconds, Some(21_600));

    // Explicit off is accepted on non-standard isolation tiers too.
    let mut gvisor_off = base();
    gvisor_off.isolation_tier = "gvisor".into();
    gvisor_off.idle_stop = "on".into();
    gvisor_off.idle_suspend = "off".into();
    gvisor_off.idle_hibernate = "0".into();
    let draft = gvisor_off.draft_with_tiers(true, true).unwrap();
    assert_eq!(draft.idle_stop_seconds, Some(21_600));
    assert_eq!(draft.idle_suspend_seconds, Some(0));
    assert_eq!(draft.idle_hibernate_seconds, Some(0));

    // Non-standard isolation refuses non-zero suspend and hibernate.
    for tier in ["gvisor", "confidential"] {
        let mut non_standard = base();
        non_standard.isolation_tier = tier.into();
        non_standard.idle_suspend = "15m".into();
        non_standard.idle_hibernate = "6h".into();
        let errors = non_standard.draft_with_tiers(true, true).unwrap_err();
        assert!(errors.contains(&CreateError {
            field: CreateField::IdleSuspend,
            reason: CreateReason::IdleStandardRuntimeRequired,
        }));
        assert!(errors.contains(&CreateError {
            field: CreateField::IdleHibernate,
            reason: CreateReason::IdleStandardRuntimeRequired,
        }));
    }

    // idle_hibernate must be strictly greater than idle_suspend when both are on.
    for (suspend, hibernate) in [("30m", "30m"), ("1h", "30m")] {
        let mut inverted = base();
        inverted.idle_suspend = suspend.into();
        inverted.idle_hibernate = hibernate.into();
        let errors = inverted.draft_with_tiers(true, true).unwrap_err();
        assert_eq!(
            errors,
            vec![CreateError {
                field: CreateField::IdleHibernate,
                reason: CreateReason::IdleHibernateAfterSuspend,
            }]
        );
    }

    // Out-of-range and unparseable values map to their own fields.
    let mut bad = base();
    bad.idle_stop = "soon".into();
    bad.idle_suspend = "4m".into();
    bad.idle_hibernate = "8d".into();
    let errors = bad.draft_with_tiers(true, true).unwrap_err();
    assert!(errors.contains(&CreateError {
        field: CreateField::IdleStop,
        reason: CreateReason::IdleDuration,
    }));
    assert!(errors.contains(&CreateError {
        field: CreateField::IdleSuspend,
        reason: CreateReason::IdleDurationRange,
    }));
    assert!(errors.contains(&CreateError {
        field: CreateField::IdleHibernate,
        reason: CreateReason::IdleDurationRange,
    }));
}
