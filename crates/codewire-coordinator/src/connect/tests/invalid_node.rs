//! A node frame that fails to decode ends its coordinator session with a
//! named reason rather than leaving the stream silently open with no node.

use super::*;

fn assert_invalid_node_detail(error: &ConnectError, protocol: Protocol) {
    let expected = codewire_proto::google::rpc::ErrorInfo {
        reason: INVALID_NODE_REASON.into(),
        domain: codewire_server_core::connect_error::ERROR_INFO_DOMAIN.into(),
        ..Default::default()
    };
    let expected_detail = connectrpc::ErrorDetail::from_message("google.rpc.ErrorInfo", &expected);
    let detail = error
        .details
        .iter()
        .find(|detail| {
            detail.type_url == "google.rpc.ErrorInfo"
                || detail.type_url.ends_with("/google.rpc.ErrorInfo")
        })
        .unwrap_or_else(|| {
            panic!("{protocol:?}: expected google.rpc.ErrorInfo detail, got {error:?}")
        });
    assert_eq!(detail.value, expected_detail.value, "{protocol:?}");
}

fn node_with_zero_preferred_derp(id: Uuid) -> ProtoNode {
    let valid = codewire_tailnet::node::Node {
        id,
        as_of: time::OffsetDateTime::parse(
            "2026-11-18T15:00:00Z",
            &time::format_description::well_known::Rfc3339,
        )
        .unwrap(),
        key: NodePublic::from_raw([0x11; 32]),
        disco_key: DiscoPublic::from_raw([0x22; 32]),
        preferred_derp: 1,
        derp_latency: None,
        endpoints: vec![],
        addresses: vec![prefix_from_uuid(&id)],
    };
    let mut proto = tailnet_node_to_proto(valid).unwrap();
    proto.preferred_derp = 0;
    proto
}

#[test]
fn zero_preferred_derp_is_rejected_without_inventing_a_default() {
    let error = proto_node_to_tailnet(node_with_zero_preferred_derp(Uuid::new_v4())).unwrap_err();
    assert_eq!(error.code, connectrpc::ErrorCode::InvalidArgument);
}

#[tokio::test]
async fn undecodable_node_ends_session_with_named_reason() {
    for protocol in [Protocol::Connect, Protocol::Grpc] {
        let (addr, server) = start_hermetic_app().await;
        let client = h2c_client_with_protocol(addr, protocol);
        let environment_id = Uuid::new_v4();
        let mut stream = client.coordinate().await.unwrap();

        stream
            .send(request(Hello {
                org_id: "org-1".into(),
                environment_id: environment_id.to_string(),
                ..Default::default()
            }))
            .await
            .unwrap();
        assert!(
            matches!(
                next_response(&mut stream).await.msg,
                Some(coordinate_response::Msg::DerpMap(_))
            ),
            "{protocol:?}"
        );

        // Keep the client's send side open: the coordinator must end the
        // session itself rather than dropping the frame as a quiet noop.
        stream
            .send(request(node_with_zero_preferred_derp(Uuid::new_v4())))
            .await
            .unwrap();

        let end = stream_end_before(&mut stream, std::time::Duration::from_secs(5)).await;
        server.abort();
        let Some(Err(error)) = end else {
            panic!("{protocol:?}: session stayed open after undecodable node: {end:?}");
        };
        assert_eq!(
            error.code,
            connectrpc::ErrorCode::InvalidArgument,
            "{protocol:?}"
        );
        assert_eq!(
            error.message.as_deref(),
            Some(INVALID_NODE_MESSAGE),
            "{protocol:?}"
        );
        assert_invalid_node_detail(&error, protocol);
    }
}
