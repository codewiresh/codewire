use super::*;

#[test]
fn machine_run_never_asks_even_when_a_terminal_is_available() {
    let facts = crate::output::TerminalFacts {
        stdin_tty: true,
        stdout_tty: true,
        stderr_tty: true,
        columns: Some(100),
        rows: Some(24),
    };
    let caps = crate::output::Capabilities::detect(
        crate::output::OutputMode::Text,
        &facts,
        &config::MapEnv::new([("TERM", "xterm")]),
    );
    let Command::Run(args) = Cli::try_parse_from(["cw", "run", "--output", "json"])
        .unwrap()
        .command
    else {
        panic!("run");
    };
    assert!(!sessions::run_can_ask(&args, &caps));
    assert!(sessions::check_run_request(&args, sessions::run_can_ask(&args, &caps)).is_err());
    let Command::Run(args) = Cli::try_parse_from(["cw", "run"]).unwrap().command else {
        panic!("run");
    };
    assert!(sessions::run_can_ask(&args, &caps));
    // --yes never asks, even on a terminal: a bare run names what to pass.
    for argv in [vec!["cw", "run", "-y"], vec!["cw", "run", "--yes"]] {
        let Command::Run(args) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("run");
        };
        assert!(!sessions::run_can_ask(&args, &caps));
        let error = sessions::check_run_request(&args, sessions::run_can_ask(&args, &caps))
            .unwrap_err()
            .to_string();
        assert!(error.contains("needs a command or an agent"), "{error}");
    }
    for argv in [
        vec!["cw", "run", "--in", "pr-42", "-y", "--", "npm", "test"],
        vec!["cw", "run", "-y", "--in", "pr-42", "--", "npm", "test"],
        vec!["cw", "run", "claude", "--in", "pr-42", "--yes"],
    ] {
        let Command::Run(args) = Cli::try_parse_from(argv.clone()).unwrap().command else {
            panic!("run");
        };
        assert!(args.yes, "{argv:?}");
        assert!(
            sessions::check_run_request(&args, false).is_ok(),
            "{argv:?}"
        );
    }
}

#[tokio::test]
async fn explicit_init_inputs_and_yes_skip_the_interview() {
    for argv in [
        vec!["cw", "init", "--image", "workspace"],
        vec!["cw", "init", "--yes"],
        vec!["cw", "init", "--preset", "rust"],
    ] {
        let Command::Init(mut args) = Cli::try_parse_from(argv).unwrap().command else {
            panic!("init");
        };
        assert!(
            !prepare_init(
                &Globals {
                    server: None,
                    placement: None,
                    org: None
                },
                &mut args
            )
            .await
            .unwrap()
        );
    }
}

#[test]
fn init_preserves_explicit_source_references_in_the_written_model() {
    let Command::Init(args) = Cli::try_parse_from([
        "cw",
        "init",
        "--image",
        "workspace",
        "--profile",
        "local:work",
        "--secrets",
        "platform:app-dev",
    ])
    .unwrap()
    .command
    else {
        panic!("init");
    };
    let request = env_create_request_from_init_args(&args).unwrap();
    assert_eq!(
        request.project_spec.credentials.unwrap().profile,
        "local:work"
    );
    assert_eq!(request.project_spec.secrets.project, "platform:app-dev");
    assert!(!init_needs_platform_resolution(&args));
}

#[test]
fn review_exposes_references_and_resources_without_environment_values() {
    let mut request = CreateEnvironmentRequest {
        name: Some("demo".into()),
        ..Default::default()
    };
    request
        .project_spec
        .environment
        .insert("TOKEN".into(), "synthetic-private-value".into());
    request.project_spec.credentials = Some(codewire_project::CredentialBinding {
        profile: "platform:work".into(),
    });
    request.project_spec.secrets.project = "platform:app-dev".into();
    request.project_spec.resources.cpu_millicores = Some(2000);
    let text = configuration_summary("Review", &request);
    assert!(text.contains("platform:work"), "{text}");
    assert!(text.contains("platform:app-dev"), "{text}");
    assert!(text.contains("2 vCPU · 8 GiB RAM · 120 GiB disk"), "{text}");
    assert!(!text.contains("default CPU"), "{text}");
    assert!(!text.contains("default memory"), "{text}");
    assert!(!text.contains("default disk"), "{text}");
    assert!(!text.contains("synthetic-private-value"), "{text}");
}

#[test]
fn cloud_create_review_card_shows_concrete_defaults_and_human_names() {
    let mut request = CreateEnvironmentRequest {
        name: Some("test".into()),
        ..Default::default()
    };
    request.project_spec.image = CANONICAL_WORKSPACE_IMAGE.to_owned();
    request.project_spec.credentials = Some(codewire_project::CredentialBinding {
        profile: "platform:id:a75b7834-9211-444c-a8b0-6fe03112f4fd".into(),
    });
    let names = super::environment::lifecycle::SourceNames {
        profile: Some("default".into()),
        ..Default::default()
    };
    let card = format_cloud_create_review(&request, &names, "Acme Corp (acme)", None);
    assert_eq!(
        card,
        concat!(
            "Create a cloud environment\n",
            "  Name          test\n",
            "  Image         Codewire workspace (default)\n",
            "  Resources     2 vCPU · 8 GiB RAM · 120 GiB disk\n",
            "  Credentials   default\n",
            "  App secrets   none\n",
            "  Organization  Acme Corp (acme)\n",
            "  Workspace     Empty workspace; no local files are uploaded\n",
            "  Network       none",
        )
    );
    assert!(!card.contains("default CPU"));
    assert!(!card.contains("default memory"));
    assert!(!card.contains("default disk"));
    assert!(!card.contains("platform:id:"));
    assert!(!card.contains("a75b7834"));
    assert!(!card.contains("@sha256:"));
    assert!(!card.contains('\x1b'));
}

#[test]
fn cloud_create_review_card_uses_preset_and_confidential_defaults_and_resolved_secret_names() {
    let mut confidential = CreateEnvironmentRequest {
        name: Some("vault".into()),
        isolation_tier: "confidential".into(),
        ..Default::default()
    };
    confidential.project_spec.image =
        "ghcr.io/acme/custom-dev@sha256:11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
            .into();
    confidential.project_spec.secrets.project =
        "platform:id:11111111-2222-3333-4444-555555555555".into();
    confidential.project_spec.secrets.environment =
        "platform:id:66666666-7777-8888-9999-aaaaaaaaaaaa".into();
    let names = super::environment::lifecycle::SourceNames {
        project: Some("payments".into()),
        project_environment: Some("staging".into()),
        profile: None,
    };
    let card = format_cloud_create_review(&confidential, &names, "acme", None);
    assert!(
        card.contains("Image         ghcr.io/acme/custom-dev@sha256:112233445566…"),
        "{card}"
    );
    assert!(
        card.contains("Resources     2 vCPU · 16 GiB RAM · 50 GiB disk"),
        "{card}"
    );
    assert!(card.contains("App secrets   payments/staging"), "{card}");
    assert!(!card.contains("platform:id:"), "{card}");

    // Preset resources fill omitted fields, while explicit request values win.
    let mut with_preset = CreateEnvironmentRequest {
        name: Some("gpu-dev".into()),
        ..Default::default()
    };
    with_preset.project_spec.resources.cpu_millicores = Some(8_000);
    let preset = codewire_project::ResourceSpec {
        cpu_millicores: Some(4_000),
        memory_mib: Some(16_384),
        disk_gib: Some(200),
    };
    assert_eq!(
        format_review_resources(&with_preset, Some(&preset)),
        "8 vCPU · 16 GiB RAM · 200 GiB disk"
    );
}

#[test]
fn review_image_labels_cover_empty_canonical_tagged_and_digest_refs() {
    assert_eq!(format_review_image(""), "Resolved by Codewire");
    assert_eq!(
        format_review_image(CANONICAL_WORKSPACE_IMAGE),
        "Codewire workspace (default)"
    );
    assert_eq!(
        format_review_image("ghcr.io/acme/custom-dev:v2.1"),
        "ghcr.io/acme/custom-dev:v2.1"
    );
    assert_eq!(
        format_review_image(
            "ghcr.io/acme/custom-dev@sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        ),
        "ghcr.io/acme/custom-dev@sha256:abcdef012345…"
    );
}

#[test]
fn organization_display_label_prefers_human_name_and_slug_over_raw_id() {
    let named = OrgWithRole {
        id: "d4d1e543b21249ad9fdf7453b8796932".into(),
        name: "Acme Corp".into(),
        slug: "acme".into(),
        role: "owner".into(),
        ..OrgWithRole::default()
    };
    assert_eq!(
        environment::organization_display_label(&named).as_deref(),
        Some("Acme Corp (acme)")
    );

    let matching = OrgWithRole {
        id: "d4d1e543b21249ad9fdf7453b8796932".into(),
        name: "Noel".into(),
        slug: "noel".into(),
        role: "owner".into(),
        ..OrgWithRole::default()
    };
    assert_eq!(
        environment::organization_display_label(&matching).as_deref(),
        Some("Noel")
    );

    let slug_only = OrgWithRole {
        id: "d4d1e543b21249ad9fdf7453b8796932".into(),
        name: String::new(),
        slug: "personal".into(),
        role: "owner".into(),
        ..OrgWithRole::default()
    };
    assert_eq!(
        environment::organization_display_label(&slug_only).as_deref(),
        Some("personal")
    );
}

#[test]
fn environment_names_reject_empty_paths_control_characters_and_oversize() {
    for name in ["", "../app", "a\n", "-app", &"a".repeat(64)] {
        assert!(environment_name(name).is_err(), "{name:?}");
    }
    for name in ["app", "my-app_2.0"] {
        assert!(environment_name(name).is_ok());
    }
}

#[test]
fn init_idle_flags_populate_request_and_codewire_yaml() {
    let Command::Init(args) = Cli::try_parse_from([
        "cw",
        "init",
        "--image",
        "workspace",
        "--idle-stop",
        "30m",
        "--idle-suspend",
        "15m",
        "--idle-hibernate",
        "6h",
    ])
    .unwrap()
    .command
    else {
        panic!("init");
    };
    assert!(init_has_direct_yaml_inputs(&args));
    let request = env_create_request_from_init_args(&args).unwrap();
    assert_eq!(request.idle_stop_seconds, Some(1_800));
    assert_eq!(request.idle_suspend_seconds, Some(900));
    assert_eq!(request.idle_hibernate_seconds, Some(21_600));

    let yaml = environment::codewire_yaml_from_request(&request).unwrap();
    assert!(yaml.contains("idle_stop: 30m"), "{yaml}");
    assert!(yaml.contains("idle_suspend: 15m"), "{yaml}");
    assert!(yaml.contains("idle_hibernate: 6h"), "{yaml}");

    // Ordering check: idle_hibernate <= idle_suspend is refused.
    let Command::Init(bad_args) = Cli::try_parse_from([
        "cw",
        "init",
        "--image",
        "workspace",
        "--idle-suspend",
        "1h",
        "--idle-hibernate",
        "30m",
    ])
    .unwrap()
    .command
    else {
        panic!("init");
    };
    let err = env_create_request_from_init_args(&bad_args)
        .unwrap_err()
        .to_string();
    assert!(err.contains("idle_hibernate"), "{err}");
    assert!(err.contains("idle_suspend"), "{err}");
}

#[test]
fn guided_idle_validators_and_review_summary_handle_skip_and_configured_values() {
    // Empty skips cleanly without friction.
    assert!(validate_guided_idle_stop("").is_ok());
    assert!(validate_guided_idle_suspend("  ").is_ok());
    assert!(validate_guided_idle_hibernate("", 900).is_ok());

    // Valid values pass; invalid durations and inverted hibernate fail.
    assert!(validate_guided_idle_stop("30m").is_ok());
    assert!(validate_guided_idle_stop("on").is_ok());
    assert!(validate_guided_idle_stop("off").is_ok());
    assert!(validate_guided_idle_stop("2m").is_err());
    assert!(validate_guided_idle_suspend("15m").is_ok());
    assert!(validate_guided_idle_suspend("bad").is_err());
    assert!(validate_guided_idle_hibernate("6h", 900).is_ok());
    assert!(validate_guided_idle_hibernate("15m", 900).is_err());
    assert!(validate_guided_idle_hibernate("10m", 900).is_err());

    assert_eq!(
        guided_idle_default(None, Some(900), codewire_project::format_idle_suspend),
        Some("15m".into())
    );
    assert_eq!(
        guided_idle_default(Some("1h"), Some(900), codewire_project::format_idle_suspend),
        Some("1h".into())
    );
    assert_eq!(
        guided_idle_default(None, None, codewire_project::format_idle_suspend),
        None
    );

    let mut request = CreateEnvironmentRequest {
        name: Some("demo".into()),
        idle_stop_seconds: Some(1_800),
        idle_suspend_seconds: Some(900),
        idle_hibernate_seconds: Some(21_600),
        ..Default::default()
    };
    request.project_spec.image = CANONICAL_WORKSPACE_IMAGE.to_owned();
    let card = format_cloud_create_review(
        &request,
        &super::environment::lifecycle::SourceNames::default(),
        "acme",
        None,
    );
    assert!(
        card.contains("  Idle          stop 30m · suspend 15m · hibernate 6h"),
        "{card}"
    );
}
