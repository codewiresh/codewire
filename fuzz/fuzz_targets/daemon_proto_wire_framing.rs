//! Daemon, credential-bridge, SSH-agent, projection-inventory, and mesh/token
//! wire frames cross between guest workloads and host/platform services.
//! Decoding and validation never panic, and accepted SSH-agent, mesh-connect,
//! and attested-binding-token frames round-trip cleanly.
#![no_main]

use codewire_daemon_proto::codewire::bridge::v1 as bridge_v1;
use codewire_daemon_proto::daemon::v1 as daemon_v1;
use codewire_daemon_proto::{
    extract_cdp_browser_ws_path, format_confidential_attested_binding_token, mesh_connect_request,
    parse_confidential_attested_binding_token, parse_mesh_connect_request, platform_managed,
    projection, sandbox_server_origin, ssh, validate_browser_proxy_server,
};
use libfuzzer_sys::fuzz_target;
use prost::Message as _;

fuzz_target!(|input: &[u8]| {
    let Some((&selector, payload)) = input.split_first() else {
        return;
    };

    match selector % 12 {
        0 => {
            let _ = bridge_v1::CredentialBridgeGuestMessage::decode(payload);
        }
        1 => {
            let _ = bridge_v1::CredentialBridgeHostMessage::decode(payload);
        }
        2 => {
            let _ = daemon_v1::SessionAttachMessage::decode(payload);
            let _ = daemon_v1::ExecMessage::decode(payload);
            let _ = daemon_v1::PtyMessage::decode(payload);
            let _ = daemon_v1::ForwardTcpMessage::decode(payload);
        }
        3 => {
            let _ = daemon_v1::WriteRequest::decode(payload);
            let _ = daemon_v1::ReadResponse::decode(payload);
            let _ = daemon_v1::OpenFileRequest::decode(payload);
            let _ = daemon_v1::ListResponse::decode(payload);
        }
        4 => {
            let _ = daemon_v1::IdentityBridgeGuestMessage::decode(payload);
            let _ = daemon_v1::IdentityBridgeHostMessage::decode(payload);
        }
        5 => {
            if let Ok(req) = daemon_v1::PlatformManagedMutationRequest::decode(payload) {
                let _ = platform_managed::validate_mutation(&req);
            }
            if let Ok(req) = daemon_v1::PlatformManagedReadRequest::decode(payload) {
                let _ = platform_managed::validate_read(&req);
            }
            if let Ok(receipt) = daemon_v1::PlatformManagedReceipt::decode(payload) {
                let _ = platform_managed::validate_receipt(&receipt);
            }
        }
        6 => {
            if let Ok(op) = ssh::agent::decode_request(payload) {
                let encoded = ssh::agent::encode_request(&op).expect("decoded SSH request encodes");
                let reparsed =
                    ssh::agent::decode_request(&encoded).expect("encoded SSH request decodes");
                assert_eq!(reparsed, op);
            }
        }
        7 => {
            for op in [ssh::SshOperation::Identities, ssh::SshOperation::Sign] {
                if let Ok(resp) = ssh::agent::decode_response(payload, op) {
                    let encoded = ssh::agent::encode_response(&resp, op)
                        .expect("decoded SSH response encodes");
                    let reparsed = ssh::agent::decode_response(&encoded, op)
                        .expect("encoded SSH response decodes");
                    assert_eq!(reparsed, resp);
                }
            }
        }
        8 => {
            if let Ok(req) = bridge_v1::CredentialSshRequest::decode(payload) {
                let _ = ssh::validate_request_shape(&req);
            }
            if let Ok(resp) = bridge_v1::CredentialSshResponse::decode(payload) {
                let _ = ssh::validate_response(&resp, ssh::SshOperation::Identities);
                let _ = ssh::validate_response(&resp, ssh::SshOperation::Sign);
            }
        }
        9 => {
            if let Ok(inv) = bridge_v1::EnvironmentProjectionInventory::decode(payload) {
                let slice = std::slice::from_ref(&inv);
                if let Ok(decoded) = projection::decode_local_inventories(slice) {
                    let encoded = projection::encode_local_inventories(&decoded)
                        .expect("decoded local inventory encodes");
                    assert_eq!(encoded, slice);
                }
                if let Ok(decoded) = projection::decode_platform_inventories(slice) {
                    let encoded = projection::encode_platform_inventories(&decoded)
                        .expect("decoded platform inventory encodes");
                    assert_eq!(encoded, slice);
                }
            }
        }
        10 => {
            if let Ok(text) = std::str::from_utf8(payload) {
                if let Some((node, port)) = parse_mesh_connect_request(text) {
                    let formatted = mesh_connect_request(node, port)
                        .expect("parsed mesh connect request formats");
                    let reparsed = parse_mesh_connect_request(formatted.trim_end_matches('\n'))
                        .expect("formatted mesh connect request parses");
                    assert_eq!(reparsed, (node, port));
                }
                if let Some((env_id, secret)) = parse_confidential_attested_binding_token(text) {
                    let formatted = format_confidential_attested_binding_token(env_id, &secret);
                    assert_eq!(formatted, text);
                }
            }
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(payload) {
                let _ = sandbox_server_origin(text);
                let _ = validate_browser_proxy_server(text);
                let _ = extract_cdp_browser_ws_path(text, 9222);
            }
        }
    }
});
