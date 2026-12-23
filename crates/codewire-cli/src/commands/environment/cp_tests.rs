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
