use super::*;

#[test]
fn part_error_from_client_recognizes_structured_and_message_offset_mismatches() {
    let structured = codewire_client::ClientError::from(
        connectrpc::ConnectError::new(connectrpc::ErrorCode::FailedPrecondition, "offset mismatch")
            .with_detail(connectrpc::ErrorDetail::from_message(
                "google.rpc.ErrorInfo",
                &codewire_proto::google::rpc::ErrorInfo {
                    reason: "UPLOAD_PART_OFFSET_MISMATCH".into(),
                    domain: "codewire.sh".into(),
                    metadata: [("held_bytes".into(), "131072".into())]
                        .into_iter()
                        .collect(),
                    ..Default::default()
                },
            )),
    );
    assert!(matches!(
        part_error_from_client(structured),
        transfer::PartError::OffsetMismatch {
            held: Some(131_072)
        }
    ));

    let legacy = codewire_client::ClientError::new(
        ErrorCode::FailedPrecondition,
        "the upload holds 65536 bytes; send the part that starts there",
    );
    assert!(matches!(
        part_error_from_client(legacy),
        transfer::PartError::OffsetMismatch { held: Some(65_536) }
    ));

    let unrelated = codewire_client::ClientError::new(
        ErrorCode::FailedPrecondition,
        "environment daemon upgrade is required",
    );
    assert!(matches!(
        part_error_from_client(unrelated),
        transfer::PartError::Failed(_)
    ));

    let unimplemented = codewire_client::ClientError::new(ErrorCode::Unimplemented, "unsupported");
    assert!(matches!(
        part_error_from_client(unimplemented),
        transfer::PartError::Unsupported
    ));
}

#[tokio::test]
async fn resolve_platform_match_skips_list_orgs_when_direct_org_id_is_configured() {
    use buffa::Message as _;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let env_id = "11111111-2222-3333-4444-555555555555";
    let org_id = "org_direct123";

    // Must never call ListOrganizations when org_id is already a concrete ID.
    Mock::given(method("POST"))
        .and(path("/codewire.v1.OrganizationService/ListOrganizations"))
        .respond_with(ResponseTemplate::new(500))
        .expect(0)
        .mount(&server)
        .await;

    let env_response = codewire_proto::codewire::v1::GetEnvironmentResponse {
        environment: buffa::MessageField::some(codewire_proto::codewire::v1::Environment {
            id: env_id.into(),
            name: "fast-box".into(),
            org_id: org_id.into(),
            state: codewire_proto::codewire::v1::EnvironmentState::ENVIRONMENT_STATE_RUNNING.into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    Mock::given(method("POST"))
        .and(path("/codewire.v1.EnvironmentService/GetEnvironment"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/proto")
                .set_body_bytes(env_response.encode_to_vec()),
        )
        .expect(1)
        .mount(&server)
        .await;

    let platform = config::ResolvedPlatformConfig::static_token(
        server.uri(),
        "synthetic-cp-dedup-token",
        true,
        Some(org_id.to_owned()),
    );
    let globals = Globals {
        server: None,
        placement: None,
        org: None,
    };
    let resolved = resolve_platform_match(
        &globals,
        &platform,
        Some(EnvironmentPlacement::Platform),
        env_id,
        "cp",
    )
    .await
    .expect("resolve_platform_match should succeed via direct GetEnvironment");
    assert_eq!(resolved.org_id, org_id);
    assert_eq!(
        resolved.platform_match,
        Some((env_id.to_owned(), EnvironmentMatchKind::ExactId))
    );
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[tokio::test]
async fn resolve_cp_target_hits_name_cache_and_cloud_uuid_without_https_rpcs() {
    use std::os::unix::fs::DirBuilderExt as _;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    // Neither name_cache hits nor explicit `--cloud <uuid>` may call discovery RPCs.
    for rpc_path in [
        "/codewire.v1.OrganizationService/ListOrganizations",
        "/codewire.v1.EnvironmentService/ListEnvironments",
        "/codewire.v1.EnvironmentService/GetEnvironment",
    ] {
        Mock::given(method("POST"))
            .and(path(rpc_path))
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
    }

    let dir = tempfile::tempdir().unwrap();
    let mesh_dir = dir.path().join("mesh");
    let cfg_dir = dir.path().join("config");
    let sock_dir = codewire_local_vmm::socket_dir::predicted(&cfg_dir);
    for d in [&mesh_dir, &cfg_dir, &sock_dir] {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(d)
            .unwrap();
    }

    let env_id = "33333333-4444-5555-6666-777777777777";
    let org_id = "org_cp_cache123";
    config::save_platform_config(
        &cfg_dir,
        &config::PlatformConfig {
            server_url: server.uri(),
            default_org: org_id.into(),
            deployment_ca: None,
        },
    )
    .unwrap();
    crate::commands::sessions::exec::name_cache::store(
        &cfg_dir,
        &server.uri(),
        Some(org_id),
        "fast-cp-box",
        org_id,
        env_id,
    );

    let paths = ResolvePaths {
        mesh_data_dir: mesh_dir,
        platform_config_dir: cfg_dir,
    };
    let env = crate::config::MapEnv::new([("CODEWIRE_API_KEY", "cw_synthetic_cp_cache_key")]);
    let globals = Globals {
        server: None,
        placement: Some(EnvironmentPlacement::Platform),
        org: Some(org_id.into()),
    };

    let cached_target = resolve_cp_target_with(
        &globals,
        &paths,
        &env,
        Some(EnvironmentPlacement::Platform),
        "fast-cp-box",
        true,
    )
    .await
    .expect("cached cp name should resolve without HTTPS");
    match cached_target {
        ResolvedCpTarget::Platform {
            environment_id,
            org_id: resolved_org,
            cached,
            ..
        } => {
            assert_eq!(environment_id, env_id);
            assert_eq!(resolved_org.as_deref(), Some(org_id));
            assert!(cached.is_some());
        }
        ResolvedCpTarget::NativeLocal(_) => panic!("expected cloud target"),
    }

    let uuid_target = resolve_cp_target_with(
        &globals,
        &paths,
        &env,
        Some(EnvironmentPlacement::Platform),
        env_id,
        true,
    )
    .await
    .expect("explicit --cloud UUID should skip GetEnvironment");
    match uuid_target {
        ResolvedCpTarget::Platform {
            environment_id,
            org_id: resolved_org,
            cached,
            ..
        } => {
            assert_eq!(environment_id, env_id);
            assert_eq!(resolved_org.as_deref(), Some(org_id));
            assert!(cached.is_none());
        }
        ResolvedCpTarget::NativeLocal(_) => panic!("expected cloud target"),
    }
}
