fn test_billing_overview() -> BillingOverview {
    BillingOverview {
        billing_enabled: true,
        has_payment_method: true,
        credit_balance_nano_eur: 42_500_000_000,
        month_usage_nano_eur: 3_100_000_000,
        rates: crate::console_client::CreditRates {
            cpu_per_vcpu_hour: 43_800_000,
            memory_per_gib_hour: 14_100_000,
            disk_per_gib_hour: 87_000,
            parked_storage_per_gib_hour: 0,
            snapshot_storage_per_gib_hour: 109_589,
        },
        auto_top_up_enabled: true,
        auto_top_up_cents: 2000,
        current_month_usage: crate::console_client::UsageSummary {
            cpu_hours: 12.5,
            memory_gb_hours: 32.0,
            storage_gb_hours: 90.25,
        },
        running_disk_gb_hours: 90.25,
        running_disk_cost_nano_usd: 7_851_750,
        parked_disk_gb_hours: 240.0,
        parked_disk_cost_nano_usd: 0,
        snapshot_storage_gb_hours: 36.0,
        snapshot_free_tier_gib: 10,
        snapshot_storage_cost_nano_usd: 1_095_890,
        snapshot_storage_rate_nano_usd_per_gib_hour: 109_589,
        ..BillingOverview::default()
    }
}

#[test]
fn euros_show_cents_or_the_fraction_a_rate_needs() {
    assert_eq!(format_euros(42_500_000_000), "$42.50");
    assert_eq!(format_euros(-1_000_000), "-$0.001");
    assert_eq!(format_euros(87_000), "$0.000087");
    assert_eq!(format_euros(0), "$0.00");
}

#[test]
fn cost_org_matches_slug_or_id() {
    let org = OrgWithRole {
        id: "org_123".to_string(),
        slug: "codewire".to_string(),
        ..OrgWithRole::default()
    };

    assert!(cost_org_matches(&org, None));
    assert!(cost_org_matches(&org, Some("codewire")));
    assert!(cost_org_matches(&org, Some("org_123")));
    assert!(!cost_org_matches(&org, Some("other")));
}

/// docs/dev/CLI-PARITY.md, B1: `cw cost --org` of an organization that isn't
/// yours says so and names `cw org list`, rather than printing nothing.
#[test]
fn cost_of_an_organization_that_isnt_yours_is_not_found() {
    let orgs = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Codewire", "codewire", "admin"),
    ];
    let all = cost_orgs(&orgs, None).unwrap();
    assert_eq!(all.len(), 2);
    let one = cost_orgs(&orgs, Some("codewire")).unwrap();
    assert_eq!(one.iter().map(|org| org.id.as_str()).collect::<Vec<_>>(), ["org_2"]);
    for missing in ["other", " other "] {
        let error = cost_orgs(&orgs, Some(missing)).unwrap_err();
        assert_eq!(error.root_cause().to_string(), "organization \"other\" not found");
        assert_eq!(
            crate::error_report::next_step(&error).as_deref(),
            Some("cw org list")
        );
    }
    let error = cost_orgs(&[], Some("other")).unwrap_err();
    assert_eq!(error.root_cause().to_string(), "organization \"other\" not found");
}

#[test]
fn format_cost_text_shows_no_organization_state_when_empty() {
    assert_eq!(
        format_cost_text(&[]),
        "You're not in an organization yet.\n\n→ cw org create NAME, or `cw org invitations` to accept an invitation\n"
    );
}

#[test]
fn format_cost_text_shows_credit_rates_and_top_up() {
    let reports = vec![
        OrgCostReport {
            org: OrgWithRole {
                id: "org_123".to_string(),
                slug: "codewire".to_string(),
                ..OrgWithRole::default()
            },
            billing: Some(test_billing_overview()),
        },
        OrgCostReport {
            org: OrgWithRole {
                id: "org_456".to_string(),
                slug: "missing".to_string(),
                ..OrgWithRole::default()
            },
            billing: None,
        },
    ];

    assert_eq!(
        format_cost_text(&reports),
        concat!(
            "# codewire\n",
            "\n",
            "  Balance      This month   CPU hrs Mem GB·hrs\n",
            "  $42.50       $3.10        12.5    32.0\n",
            "\n",
            "  Storage (this month):\n",
            "    Running disk:           90.2 GB·hrs  ($0.007851)\n",
            "    Stopped/paused disk:   240.0 GB·hrs  ($0.00 — free)\n",
            "    Snapshot storage:       36.0 GB·hrs  ($0.001095; first 10 GiB free, $0.000109/GiB-hr)\n",
            "\n",
            "  Rates: $0.0438 per vCPU-hour, $0.0141 per GiB-hour of memory, $0.000087 per GiB-hour of disk, $0.000109 per GiB-hour of snapshot storage\n",
            "  Automatic top-up: $20.00\n",
            "\n",
            "# missing (billing unavailable)\n",
            "\n",
        )
    );
}

#[test]
fn cost_json_includes_separate_running_parked_and_snapshot_storage_breakdown() {
    let reports = vec![OrgCostReport {
        org: OrgWithRole {
            id: "org_123".to_string(),
            slug: "codewire".to_string(),
            ..OrgWithRole::default()
        },
        billing: Some(test_billing_overview()),
    }];

    let value = serde_json::to_value(reports).unwrap();
    let billing = &value[0]["billing"];

    assert_eq!(billing["current_month_usage"]["storage_gb_hours"], 90.25);
    assert_eq!(billing["running_disk_gb_hours"], 90.25);
    assert_eq!(billing["running_disk_cost_nano_usd"], 7_851_750);
    assert_eq!(billing["parked_disk_gb_hours"], 240.0);
    assert_eq!(billing["parked_disk_cost_nano_usd"], 0);
    assert_eq!(billing["snapshot_storage_gb_hours"], 36.0);
    assert_eq!(billing["snapshot_free_tier_gib"], 10);
    assert_eq!(billing["snapshot_storage_cost_nano_usd"], 1_095_890);
    assert_eq!(
        billing["snapshot_storage_rate_nano_usd_per_gib_hour"],
        109_589
    );
}

#[test]
fn format_cost_text_shows_plan_monthly_allowance_when_active() {
    let mut overview = test_billing_overview();
    overview.plan = "max".to_string();
    overview.plan_display_name = "Max".to_string();
    overview.allowance_granted_nano_usd = 250_000_000_000;
    overview.allowance_drawn_nano_usd = 107_600_000_000;
    let reports = vec![OrgCostReport {
        org: OrgWithRole {
            id: "org_123".to_string(),
            slug: "acme".to_string(),
            ..OrgWithRole::default()
        },
        billing: Some(overview),
    }];
    let text = format_cost_text(&reports);
    assert!(
        text.contains("  Plan: Max — Monthly allowance: $142.40 remaining of $250.00\n"),
        "{text}"
    );
}

#[test]
fn cost_json_omits_unavailable_billing() {
    let reports = vec![OrgCostReport {
        org: OrgWithRole {
            id: "org_123".to_string(),
            slug: "codewire".to_string(),
            ..OrgWithRole::default()
        },
        billing: None,
    }];

    let value = serde_json::to_value(reports).unwrap();

    assert_eq!(value[0]["org"]["slug"], "codewire");
    assert!(value[0].get("billing").is_none());
}

fn test_org(id: &str, name: &str, slug: &str, role: &str) -> OrgWithRole {
    OrgWithRole {
        id: id.to_string(),
        name: name.to_string(),
        slug: slug.to_string(),
        role: role.to_string(),
        ..OrgWithRole::default()
    }
}

#[test]
fn format_org_list_text_marks_current_org() {
    let orgs = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Codewire", "codewire", "admin"),
    ];

    assert_eq!(
        format_org_list_text(&orgs, Some("org_2")),
        concat!(
            "NAME                     SLUG                     ROLE     ID\n",
            "Noel Labs                noel-labs                owner    org_1\n",
            "Codewire *               codewire                 admin    org_2\n",
        )
    );
}

#[test]
fn format_org_list_text_widens_columns_and_shows_full_uuid_id() {
    let orgs = vec![test_org(
        "d1573a66-b8cb-40b8-b00e-48ab97aa7c48",
        "Personal Walk",
        "codewire-dev-personal-walk",
        "owner",
    )];

    let rendered = format_org_list_text(&orgs, Some("d1573a66-b8cb-40b8-b00e-48ab97aa7c48"));
    assert_eq!(
        rendered,
        concat!(
            "NAME                     SLUG                       ROLE     ID\n",
            "Personal Walk *          codewire-dev-personal-walk owner    d1573a66-b8cb-40b8-b00e-48ab97aa7c48\n",
        )
    );
    assert!(!rendered.contains('\x1b'));
}

#[test]
fn format_org_current_text_matches_go_layout() {
    let org = test_org("org_123", "Codewire", "codewire", "owner");

    assert_eq!(
        format_org_current_text(&org),
        concat!(
            "Name:      Codewire\n",
            "Slug:      codewire\n",
            "ID:        org_123\n",
            "Role:      owner\n",
        )
    );
}

#[test]
fn select_org_accepts_id_or_slug() {
    let orgs = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Codewire", "codewire", "admin"),
    ];

    assert_eq!(select_org(&orgs, Some("org_1")).unwrap().slug, "noel-labs");
    assert_eq!(select_org(&orgs, Some("codewire")).unwrap().id, "org_2");
}

#[test]
fn select_org_without_arg_requires_single_org() {
    let one = vec![test_org("org_1", "Noel Labs", "noel-labs", "owner")];
    assert_eq!(select_org(&one, None).unwrap().id, "org_1");

    let many = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Codewire", "codewire", "admin"),
    ];
    assert!(
        select_org(&many, None)
            .unwrap_err()
            .to_string()
            .contains("multiple organizations found")
    );
}

#[test]
fn current_org_id_validates_saved_default_for_config_auth() {
    let orgs = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Codewire", "codewire", "admin"),
    ];
    let platform = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "session-token",
        true,
        Some("org_2".to_string()),
    );
    assert_eq!(current_org_id(&platform, &orgs).unwrap(), "org_2");

    let stale = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "session-token",
        true,
        Some("org_stale".to_string()),
    );
    let error = current_org_id(&stale, &orgs).unwrap_err().to_string();
    assert!(error.contains("org_stale"));
    assert!(error.contains("cw org set"));

    let platform = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "session-token",
        false,
        Some("org_2".to_string()),
    );
    assert!(
        current_org_id(&platform, &orgs)
            .unwrap_err()
            .to_string()
            .contains("no org selected")
    );
}

#[test]
fn login_org_resolution_preserves_valid_and_replaces_stale_defaults() {
    let orgs = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Codewire", "codewire", "admin"),
    ];

    let LoginOrgResolution::Selected(selected) =
        resolve_login_org(&orgs, Some("org_2"), None).unwrap()
    else {
        panic!("expected configured organization");
    };
    assert_eq!(selected.id, "org_2");

    assert!(matches!(
        resolve_login_org(&orgs, Some("org_stale"), None).unwrap(),
        LoginOrgResolution::SelectionRequired
    ));

    let LoginOrgResolution::Selected(selected) =
        resolve_login_org(&orgs[..1], Some("org_stale"), None).unwrap()
    else {
        panic!("expected sole organization");
    };
    assert_eq!(selected.id, "org_1");
}

#[test]
fn login_org_resolution_honors_explicit_selection_and_empty_membership() {
    let orgs = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Codewire", "codewire", "admin"),
    ];

    let LoginOrgResolution::Selected(selected) =
        resolve_login_org(&orgs, Some("org_1"), Some("codewire")).unwrap()
    else {
        panic!("expected requested organization");
    };
    assert_eq!(selected.id, "org_2");
    assert!(matches!(
        resolve_login_org(&[], Some("org_stale"), None).unwrap(),
        LoginOrgResolution::NoOrganizations
    ));
}

#[test]
fn login_succeeds_without_an_organization_and_names_where_to_go_next() {
    let plain = crate::output::Style::new(false, crate::output::Charset::Unicode);
    let orgs = vec![
        test_org("org_1", "Noel Labs", "noel-labs", "owner"),
        test_org("org_2", "Side Project", "side-project", "owner"),
    ];
    assert_eq!(
        super::login::login_outcome(&LoginOrgResolution::Selected(orgs[0].clone()), &orgs, plain),
        "Default org: Noel Labs (noel-labs)."
    );

    // The same words as `cw ls`, `cw org list` and a cloud create (#4592).
    assert_eq!(
        super::login::login_outcome(&LoginOrgResolution::NoOrganizations, &[], plain),
        "You're not in an organization yet; create one with `cw org create NAME`, or accept an \
         invitation with `cw org invitations`."
    );

    // Several, with no terminal to ask at: the sign-in stands, and the next
    // step names the command that picks one (#5873).
    assert_eq!(
        super::login::login_outcome(&LoginOrgResolution::SelectionRequired, &orgs, plain),
        "You're in 2 organizations and none is your default yet.\n→ cw org set noel-labs"
    );
}

#[test]
fn doctor_warns_for_stale_org_and_is_ok_only_for_live_org() {
    let orgs = vec![test_org("org_1", "Noel Labs", "noel-labs", "owner")];
    let stale = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "session-token",
        true,
        Some("org_stale".to_string()),
    );
    let warning = doctor_org_selection_check(&stale, &orgs);
    assert_eq!(warning.status, DoctorStatus::Warn);
    assert!(warning.detail.contains("cw org set"));

    let valid = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "session-token",
        true,
        Some("org_1".to_string()),
    );
    assert_eq!(
        doctor_org_selection_check(&valid, &orgs),
        doctor_check("org", DoctorStatus::Ok, "Noel Labs")
    );
}

#[test]
fn doctor_reports_the_build_revision_and_target() {
    let record = |revision: Option<&str>| codewire_cw_release::build_record::BuildRecord {
        package_version: "0.3.386".into(),
        rustc: "rustc 1.93.0".into(),
        source_revision: revision.map(Into::into),
        source_tree_sha256: None,
        target: "x86_64-unknown-linux-gnu".into(),
    };
    assert_eq!(
        doctor_build_check(Ok(record(Some("086c8b8ca32aaaff26ce317d3a2a7cb612a9ba95")))),
        doctor_check(
            "cw",
            DoctorStatus::Ok,
            "0.3.386 086c8b8ca32a x86_64-unknown-linux-gnu"
        )
    );
    assert_eq!(
        doctor_build_check(Ok(record(None))).status,
        DoctorStatus::Warn
    );
    assert_eq!(
        doctor_build_check(Err(anyhow::anyhow!("no record"))).detail,
        "build record unreadable: no record"
    );
}

#[test]
fn resolve_org_id_accepts_go_org_id_forms_and_slugs() {
    let orgs = vec![test_org("org_1", "Noel Labs", "noel-labs", "owner")];
    let platform = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "session-token",
        true,
        Some("org_1".to_string()),
    );

    assert_eq!(
        resolve_org_id(&platform, &orgs, Some("org_abc-123")).unwrap(),
        "org_abc-123"
    );
    assert_eq!(
        resolve_org_id(&platform, &orgs, Some("ORG_ABC-123")).unwrap(),
        "ORG_ABC-123"
    );
    assert_eq!(
        resolve_org_id(&platform, &orgs, Some("d1573a66b8cb40b8b00e48ab97aa7c48")).unwrap(),
        "d1573a66b8cb40b8b00e48ab97aa7c48"
    );
    assert_eq!(
        resolve_org_id(
            &platform,
            &orgs,
            Some("d1573a66-b8cb-40b8-b00e-48ab97aa7c48")
        )
        .unwrap(),
        "d1573a66-b8cb-40b8-b00e-48ab97aa7c48"
    );
    assert_eq!(
        resolve_org_id(&platform, &orgs, Some("noel-labs")).unwrap(),
        "org_1"
    );
    assert_eq!(resolve_org_id(&platform, &orgs, None).unwrap(), "org_1");
}

#[test]
fn direct_org_id_accepts_concrete_ids_without_slugs_or_api_key_defaults() {
    let config_auth = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "session-token",
        true,
        Some("d1573a66b8cb40b8b00e48ab97aa7c48".to_string()),
    );
    assert_eq!(
        direct_org_id(&config_auth, None).as_deref(),
        Some("d1573a66b8cb40b8b00e48ab97aa7c48")
    );
    assert_eq!(
        direct_org_id(&config_auth, Some("org_abc-123")).as_deref(),
        Some("org_abc-123")
    );
    assert_eq!(
        direct_org_id(&config_auth, Some("d1573a66-b8cb-40b8-b00e-48ab97aa7c48")).as_deref(),
        Some("d1573a66-b8cb-40b8-b00e-48ab97aa7c48")
    );
    assert_eq!(direct_org_id(&config_auth, Some("noel-labs")), None);

    let saved_slug = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "session-token",
        true,
        Some("noel-labs".to_string()),
    );
    assert_eq!(direct_org_id(&saved_slug, None), None);

    let api_key_auth = config::ResolvedPlatformConfig::static_token(
        "https://codewire.sh",
        "api-key",
        false,
        Some("d1573a66b8cb40b8b00e48ab97aa7c48".to_string()),
    );
    assert_eq!(
        direct_org_id(&api_key_auth, None),
        None,
        "API-key auth ignores saved config default_org"
    );
    assert_eq!(
        direct_org_id(&api_key_auth, Some("org_explicit")).as_deref(),
        Some("org_explicit")
    );
}

#[test]
fn slugify_matches_go_cases() {
    for (input, expected) in [
        ("Acme Corp", "acme-corp"),
        ("My Cool Project", "my-cool-project"),
        ("  hello  world  ", "hello-world"),
        ("foo--bar", "foo-bar"),
        ("UPPER CASE", "upper-case"),
        ("special!@#chars", "special-chars"),
        ("-leading-trailing-", "leading-trailing"),
        ("a", "a"),
        ("", ""),
    ] {
        assert_eq!(slugify(input), expected);
    }
}

#[test]
fn slugify_truncates_to_go_limit_without_trailing_dash() {
    assert_eq!(
        slugify("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa bbbbb"),
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    );
}

fn test_api_key(prefix: &str, name: &str, id: &str, permissions: &[&str]) -> ApiKey {
    ApiKey {
        key_prefix: prefix.to_string(),
        name: name.to_string(),
        id: id.to_string(),
        permissions: permissions.iter().map(|name| (*name).to_owned()).collect(),
        ..ApiKey::default()
    }
}

fn at(seconds: i64) -> buffa::MessageField<buffa_types::Timestamp, buffa::Inline<buffa_types::Timestamp>> {
    Some(buffa_types::Timestamp::from_unix(seconds, 123_456_000)).into()
}

#[test]
fn api_key_list_shows_permissions_expiry_and_last_use() {
    let now = time::OffsetDateTime::from_unix_timestamp(1_783_209_600).unwrap();
    let mut automation = test_api_key(
        "abcd1234",
        "automation",
        "key_123",
        &["write:environments", "delete:environments"],
    );
    automation.expires_at = at(1_783_209_600 + 30 * 86_400);
    automation.last_used_at = at(1_783_209_600 - 3 * 3_600);
    let never_used = test_api_key("wxyz5678", "deploy", "key_456", &[]);
    let mut expired = test_api_key("ffff0000", "old", "key_789", &["manage:mesh"]);
    expired.expires_at = at(1_783_209_600 - 1);
    let mut disabled = test_api_key("eeee0000", "off", "key_000", &["manage:hosts"]);
    disabled.disabled_at = at(1_783_209_600 - 60);

    assert_eq!(
        format_api_key_list_text(&[automation, never_used, expired, disabled], now),
        concat!(
            "ID       NAME        PREFIX    EXPIRES   LAST USED  PERMISSIONS\n",
            "key_123  automation  abcd1234  in 30d    3h ago     write:environments, delete:environments\n",
            "key_456  deploy      wxyz5678  never     never      none\n",
            "key_789  old         ffff0000  expired   never      manage:mesh\n",
            "key_000  off         eeee0000  disabled  never      manage:hosts\n",
        )
    );
}

#[test]
fn an_empty_api_key_list_says_how_to_make_one() {
    assert_eq!(
        format_api_key_list_text(&[], time::OffsetDateTime::now_utc()),
        "No API keys yet. Make one with `cw api-keys create NAME`.\n",
    );
}

#[test]
fn api_key_list_json_names_every_permission_and_time() {
    let mut key = test_api_key("abcd1234", "automation", "key_123", &["manage:members"]);
    key.created_at = at(1_783_123_200);
    key.last_used_at = at(1_783_209_600);
    let json = serde_json::to_value(api_key_list_json(&[key])).unwrap();
    assert_eq!(
        json,
        serde_json::json!([{
            "id": "key_123",
            "name": "automation",
            "key_prefix": "abcd1234",
            "permissions": ["manage:members"],
            "expires_at": null,
            "last_used_at": "2026-07-05T00:00:00Z",
            "created_at": "2026-07-04T00:00:00Z",
            "disabled": false,
        }])
    );
}

#[test]
fn api_key_create_says_what_every_key_can_reach() {
    assert_eq!(
        format_created_api_key("write:environments", KeyExpiry::Days(30)),
        "Permissions: write:environments\nExpires: in 30 days\n\
         Every key can run commands, use files and run agents in the environments you can reach.\n"
    );
    assert!(format_created_api_key("", KeyExpiry::Never).starts_with("Permissions: none\nExpires: never\n"));
}

#[test]
fn api_key_create_takes_permissions_and_an_expiry_of_days_or_never() {
    let parse = |args: &[&str]| {
        let Command::ApiKeys {
            command: ApiKeyCommand::Create(create),
        } = Cli::try_parse_from(args).unwrap().command
        else {
            panic!("api-keys create");
        };
        create
    };
    let create = parse(&[
        "cw",
        "api-keys",
        "create",
        "ci",
        "--permission",
        "write:environments",
        "--permission",
        "delete:environments",
        "--expires",
        "never",
    ]);
    assert_eq!(create.permissions, ["write:environments", "delete:environments"]);
    assert_eq!(create.expires, Some(KeyExpiry::Never));
    assert_eq!(parse(&["cw", "api-keys", "create", "ci", "--expires", "0"]).expires, Some(KeyExpiry::Never));
    assert_eq!(parse(&["cw", "api-keys", "create", "ci", "--expires", "30"]).expires, Some(KeyExpiry::Days(30)));
    assert_eq!(
        create.permission_list().map(|list| list.names),
        Some(vec!["write:environments".to_owned(), "delete:environments".to_owned()])
    );
    // No flag asks for the role's default; --no-permissions asks for none.
    assert_eq!(parse(&["cw", "api-keys", "create", "ci"]).permission_list(), None);
    assert_eq!(
        parse(&["cw", "api-keys", "create", "ci", "--no-permissions"])
            .permission_list()
            .map(|list| list.names),
        Some(Vec::new())
    );
    assert!(
        Cli::try_parse_from([
            "cw",
            "api-keys",
            "create",
            "ci",
            "--no-permissions",
            "--permission",
            "manage:mesh"
        ])
        .is_err()
    );
    for bad in ["-1", "soon", ""] {
        assert!(
            Cli::try_parse_from(["cw", "api-keys", "create", "ci", "--expires", bad]).is_err(),
            "{bad:?}"
        );
    }
}

#[test]
fn api_key_client_errors_keep_cli_display_semantics() {
    let unauthenticated = display_client_error(codewire_client::ClientError::new(
        codewire_client::ErrorCode::Unauthenticated,
        "unauthorized",
    ));
    assert!(
        unauthenticated
            .downcast_ref::<crate::error_report::CredentialRefused>()
            .is_some(),
        "{unauthenticated:#}"
    );

    let not_found = display_client_error(codewire_client::ClientError::new(
        codewire_client::ErrorCode::NotFound,
        "api key not found",
    ));
    assert_eq!(not_found.to_string(), "api key not found");
}

fn test_secret_project(name: &str, secret_count: i64) -> SecretProject {
    SecretProject {
        id: format!("sp_{name}"),
        org_id: "org_123".to_string(),
        name: name.to_string(),
        secret_count,
        environment_count: 0,
        created_at: "2026-07-04T00:00:00Z".to_string(),
    }
}

#[test]
fn format_secret_project_list_text_matches_go_columns() {
    let projects = vec![
        test_secret_project("prod", 2),
        test_secret_project("dev", 0),
    ];

    assert_eq!(
        format_secret_project_list_text(&projects),
        concat!(
            "NAME                     SECRETS  CREATED\n",
            "prod                     2        2026-07-04T00:00:00Z\n",
            "dev                      0        2026-07-04T00:00:00Z\n",
        )
    );
}

#[test]
fn format_secret_project_list_text_reports_empty() {
    assert_eq!(
        format_secret_project_list_text(&[]),
        "No secret projects found.\n"
    );
}

fn test_preset(id: &str, name: &str, slug: &str, image: &str) -> Preset {
    Preset {
        id: id.to_string(),
        name: name.to_string(),
        slug: Some(slug.to_string()),
        language: Some("rust".to_string()),
        build_status: "ready".to_string(),
        project_spec: codewire_project::ProjectSpec {
            image: image.to_string(),
            resources: codewire_project::ResourceSpec {
                cpu_millicores: Some(2000),
                memory_mib: Some(4096),
                disk_gib: Some(20),
            },
            ..Default::default()
        },
        created_at: "2026-07-04T00:00:00Z".to_string(),
        ..Preset::default()
    }
}

#[test]
fn format_preset_list_text_reads_canonical_project_resources() {
    let workspace_image = CANONICAL_WORKSPACE_IMAGE;
    let mut private = test_preset("preset_2", "Private", "private", "unused");
    private.language = None;
    private.project_spec.image.clear();
    private.project_spec.resources.disk_gib = Some(10);
    let presets = vec![
        Preset {
            official: true,
            ..test_preset("preset_1", "Workspace", "workspace", workspace_image)
        },
        private,
    ];

    let image_width = workspace_image.len();
    let expected = format!(
        "{:<24} {:<12} {:<image_width$} {:<8} CPU/MEM/DISK\n\
                 {:<24} {:<12} {:<image_width$} {:<8} 2000m/4096MB/20GB\n\
                 {:<24} {:<12} {:<image_width$} {:<8} 2000m/4096MB/10GB\n",
        "NAME",
        "LANGUAGE",
        "IMAGE",
        "OFFICIAL",
        "workspace",
        "rust",
        workspace_image,
        "yes",
        "private",
        "--",
        "--",
        "",
    );
    assert_eq!(format_preset_list_text(&presets), expected);
}

#[test]
fn format_preset_list_text_reports_empty() {
    assert_eq!(format_preset_list_text(&[]), "No presets found.\n");
}

#[test]
fn format_preset_info_text_reads_canonical_project_resources() {
    let preset = test_preset(
        "preset_1",
        "Workspace",
        "workspace",
        CANONICAL_WORKSPACE_IMAGE,
    );

    assert_eq!(
        format_preset_info_text(&preset),
        format!(
            concat!(
                "ID:        preset_1\n",
                "Name:      Workspace\n",
                "Slug:      workspace\n",
                "Language:  rust\n",
                "Image:     {}\n",
                "Official:  false\n",
                "Build:     ready\n",
                "CPU:      2000m\n",
                "Memory:   4096MB\n",
                "Disk:     20GB\n",
            ),
            CANONICAL_WORKSPACE_IMAGE
        )
    );
}

#[test]
fn find_preset_uses_explicit_id_and_server_slug_precedence() {
    let mut official = test_preset("collision", "Official", "workspace", "official:1");
    official.official = true;
    let mut organization = test_preset("organization-id", "Organization", "workspace", "org:1");
    organization.org_id = Some("org-test".to_owned());
    let mut id_slug_collision = test_preset("another-id", "Slug wins", "collision", "collision:1");
    id_slug_collision.org_id = Some("org-test".to_owned());
    let presets = vec![official, organization, id_slug_collision];

    assert_eq!(
        find_preset(&presets, "org-test", "workspace")
            .unwrap()
            .unwrap()
            .name,
        "Organization"
    );
    assert_eq!(
        find_preset(&presets, "org-test", "slug:workspace")
            .unwrap()
            .unwrap()
            .name,
        "Organization"
    );
    assert_eq!(
        find_preset(&presets, "org-test", "collision")
            .unwrap()
            .unwrap()
            .name,
        "Slug wins"
    );
    assert_eq!(
        find_preset(&presets, "org-test", "id:collision")
            .unwrap()
            .unwrap()
            .name,
        "Official"
    );
    assert!(
        find_preset(&presets, "org-test", "id:missing")
            .unwrap()
            .is_none()
    );
    assert!(find_preset(&presets, "org-test", "kind:value").is_err());
}

#[test]
fn find_preset_rejects_same_precedence_slug_ambiguity() {
    let mut first = test_preset("first", "First", "duplicate", "first:1");
    first.official = true;
    let mut second = test_preset("second", "Second", "duplicate", "second:1");
    second.official = true;

    assert!(find_preset(&[first, second], "org-test", "duplicate").is_err());
}

#[test]
fn expand_image_ref_matches_go_direct_preset_shorthand() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let registry_digest = format!("registry.example/a/b@{digest}");
    let port_digest = format!("localhost:5000/a/b@{digest}");
    let port_tag_digest = format!("registry.example:5000/a/b:tag@{digest}");
    let ubuntu_digest = format!("ubuntu@{digest}");
    let ubuntu_digest_expected = format!("docker.io/library/ubuntu@{digest}");
    let user_digest = format!("user/img@{digest}");
    let user_digest_expected = format!("docker.io/user/img@{digest}");
    let workspace_digest = format!("workspace@{digest}");
    let workspace_digest_expected = format!("ghcr.io/codewiresh/workspace@{digest}");

    for (input, expected) in [
        ("workspace", CANONICAL_WORKSPACE_IMAGE),
        ("workspace:v2", "ghcr.io/codewiresh/workspace:v2"),
        (&workspace_digest, &workspace_digest_expected),
        ("base", "ghcr.io/codewiresh/base:latest"),
        ("go", "docker.io/library/go:latest"),
        ("node:20", "docker.io/library/node:20"),
        ("ubuntu", "docker.io/library/ubuntu:latest"),
        ("ubuntu:24.04", "docker.io/library/ubuntu:24.04"),
        (&ubuntu_digest, &ubuntu_digest_expected),
        ("user/img:1", "docker.io/user/img:1"),
        ("user/img", "docker.io/user/img:latest"),
        (&user_digest, &user_digest_expected),
        ("noel/app:v1", "docker.io/noel/app:v1"),
        (
            "ghcr.io/codewiresh/base:latest",
            "ghcr.io/codewiresh/base:latest",
        ),
        ("localhost:5000/x:1", "localhost:5000/x:1"),
        ("127.0.0.1:5000/x", "127.0.0.1:5000/x:latest"),
        (
            "registry.example:5000/a/b:tag",
            "registry.example:5000/a/b:tag",
        ),
        ("localhost/x", "localhost/x:latest"),
        ("localhost/x:1", "localhost/x:1"),
        (&registry_digest, &registry_digest),
        (&port_digest, &port_digest),
        (&port_tag_digest, &port_tag_digest),
    ] {
        assert_eq!(expand_image_ref(input), expected, "input={input}");
    }
}

#[test]
fn parse_go_duration_seconds_accepts_common_ttls() {
    assert_eq!(parse_go_duration_seconds("30m").unwrap(), 1800);
    assert_eq!(parse_go_duration_seconds("1h30m").unwrap(), 5400);
    assert_eq!(parse_go_duration_seconds("1500ms").unwrap(), 1);
    assert_eq!(parse_go_duration_seconds("-1h").unwrap(), -3600);
    assert!(parse_go_duration_seconds("soon").is_err());
    assert!(parse_go_duration_seconds("1d").is_err());
}
