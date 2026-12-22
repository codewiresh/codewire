use prost::Message;

use super::*;

/// Each unpublished port has a refusal that names it and the way in, its
/// neighbours have none, and forwarding still reaches both: neither is a
/// platform listener.
#[test]
fn the_unpublished_ports_are_refused_by_name_and_stay_reachable_by_a_forward() {
    for port in super::UNPUBLISHED_WORKLOAD_PORTS {
        let refusal = super::unpublished_port_refusal(port).expect("refused");
        assert!(refusal.contains(&port.to_string()), "{refusal}");
        assert!(refusal.contains("SSH local forward"), "{refusal}");
        if !super::UNPUBLISHED_WORKLOAD_PORTS.contains(&(port - 1)) {
            assert!(super::unpublished_port_refusal(port - 1).is_none());
        }
        if !super::UNPUBLISHED_WORKLOAD_PORTS.contains(&(port + 1)) {
            assert!(super::unpublished_port_refusal(port + 1).is_none());
        }
        assert!(!super::platform_listeners(Some(7777)).contains_key(&port));
    }
    assert!(super::DESKTOP_VNC_PORT_REFUSAL.contains("`cw desktop`"));
    assert_eq!(
        super::UNPUBLISHED_WORKLOAD_PORTS,
        [
            super::TAILSCALE_SOCKS5_PROXY_PORT,
            super::TAILSCALE_HTTP_PROXY_PORT,
            super::DESKTOP_VNC_PORT,
            super::BROWSER_DEBUG_PORT,
        ]
    );
}

#[test]
fn a_sandbox_server_is_an_https_origin_and_nothing_else() {
    for (value, origin) in [
        ("https://codewire.sh", "https://codewire.sh"),
        ("https://codewire.sh/", "https://codewire.sh"),
        (
            "https://codewire-dev.sh:8443",
            "https://codewire-dev.sh:8443",
        ),
    ] {
        assert_eq!(sandbox_server_origin(value), Some(origin), "{value}");
    }
    for value in [
        "",
        "codewire.sh",
        "http://codewire.sh",
        "https://",
        "https://user@codewire.sh",
        "https://user:secret@codewire.sh",
        "https://codewire.sh/api",
        "https://codewire.sh//",
        "https://codewire.sh?next=1",
        "https://codewire.sh#top",
        "https://Codewire.sh",
        "https://codewire.sh:0",
        "https://codewire.sh:+443",
        "https://codewire.sh:65536",
        "https://.codewire.sh",
        " https://codewire.sh",
        "https://codewire.sh\n",
    ] {
        assert_eq!(sandbox_server_origin(value), None, "{value:?}");
    }
}

#[test]
fn mesh_connect_requests_name_one_valid_node_and_port() {
    let request = mesh_connect_request("app-2", 8080).unwrap();
    assert_eq!(request, "CWMESHCONNECT1 app-2 8080\n");
    assert_eq!(
        parse_mesh_connect_request(request.trim_end()),
        Some(("app-2", 8080))
    );
    assert!(request.len() <= MESH_CONNECT_MAX_LINE);
    assert!(mesh_connect_request(&"n".repeat(63), 65535).unwrap().len() <= MESH_CONNECT_MAX_LINE);
    for (node, port) in [("", 1), ("-app", 1), ("a b", 1), ("app", 0)] {
        assert!(mesh_connect_request(node, port).is_none(), "{node} {port}");
    }
    for line in [
        "",
        "CWMESHCONNECT1 app-2",
        "CWMESHCONNECT1 app-2 0",
        "CWMESHCONNECT1 app-2 65536",
        "CWMESHCONNECT1 app/2 80",
        "CWMESHCONNECT1 app-2 80 extra",
        "OTHER app-2 80",
    ] {
        assert!(parse_mesh_connect_request(line).is_none(), "{line}");
    }
}

#[test]
fn platform_listeners_name_the_bridge_ssh_and_daemon_ports() {
    let listeners = platform_listeners(Some(WORKSPACE_DAEMON_PORT));
    assert_eq!(
        listeners.into_iter().collect::<Vec<_>>(),
        [
            (WORKSPACE_SSH_PORT, "the workspace SSH server"),
            (WORKSPACE_DAEMON_PORT, "the workspace daemon"),
            (CREDENTIAL_BRIDGE_LOOPBACK_PORT, "the credential bridge"),
        ]
    );
    assert_eq!(
        platform_listeners(None).into_keys().collect::<Vec<_>>(),
        [WORKSPACE_SSH_PORT, CREDENTIAL_BRIDGE_LOOPBACK_PORT]
    );
    assert_eq!(
        hosted_platform_listener_refusal(CREDENTIAL_BRIDGE_LOOPBACK_PORT).as_deref(),
        Some("port 38081 is the credential bridge, which belongs to the platform")
    );
    assert_eq!(
        hosted_platform_listener_refusal(WORKSPACE_SSH_PORT).as_deref(),
        Some("port 2222 is the workspace SSH server, which belongs to the platform")
    );
    assert_eq!(
        hosted_platform_listener_refusal(WORKSPACE_DAEMON_PORT).as_deref(),
        Some("port 7777 is the workspace daemon, which belongs to the platform")
    );
    for ordinary in [2221, 2223, 7776, 7778, 38_080, 38_082, 3000] {
        assert!(hosted_platform_listener_refusal(ordinary).is_none());
    }
}

#[test]
fn projected_token_audiences_are_pairwise_distinct_and_mounts_do_not_overlap() {
    let audiences = [
        CREDENTIAL_WORKSPACE_TOKEN_AUDIENCE,
        CREDENTIAL_RELAY_TOKEN_AUDIENCE,
        WORKSPACE_BINDING_TOKEN_AUDIENCE,
        EGRESS_TOKEN_AUDIENCE,
        EGRESS_NODE_TOKEN_AUDIENCE,
        CREDENTIAL_SERVICE_TOKEN_AUDIENCE,
    ];
    for (index, audience) in audiences.iter().enumerate() {
        assert!(audience.starts_with("codewire.internal.") && audience.ends_with(".v1"));
        for other in &audiences[index + 1..] {
            assert_ne!(audience, other);
        }
    }
    assert_eq!(
        WORKSPACE_BINDING_TOKEN_PATH,
        format!("{WORKSPACE_BINDING_TOKEN_MOUNT_PATH}/token")
    );
    assert_eq!(
        CREDENTIAL_RELAY_TOKEN_PATH,
        format!("{CREDENTIAL_RELAY_TOKEN_MOUNT_PATH}/token")
    );
    assert_ne!(CREDENTIAL_RELAY_SERVICE_ACCOUNT, SANDBOX_SERVICE_ACCOUNT);
    assert_eq!(
        EGRESS_TOKEN_PATH,
        format!("{EGRESS_TOKEN_MOUNT_PATH}/token")
    );
    for account in [CREDENTIAL_RELAY_SERVICE_ACCOUNT, SANDBOX_SERVICE_ACCOUNT] {
        assert_ne!(EGRESS_NODE_SERVICE_ACCOUNT, account);
        assert_ne!(CREDENTIAL_SERVICE_SERVICE_ACCOUNT, account);
    }
    assert_ne!(
        CREDENTIAL_SERVICE_SERVICE_ACCOUNT,
        EGRESS_NODE_SERVICE_ACCOUNT
    );
    assert_eq!(
        CREDENTIAL_RELAY_TOKEN_EXPIRATION_SECONDS,
        WORKSPACE_BINDING_TOKEN_EXPIRATION_SECONDS
    );
    assert_eq!(WORKSPACE_BINDING_PORT, 8087);
    assert_eq!(ORCHESTRATION_INTERNAL_TLS_PORT, 8088);
}

#[test]
fn hosted_daemon_binding_state_lives_in_one_owner_directory() {
    assert_eq!(WORKSPACE_BINDING_URL_ENV, "CODEWIRE_WORKSPACE_BINDING_URL");
    assert_eq!(
        WORKSPACE_BINDING_TLS_ROOTS_FILE,
        format!("{WORKSPACE_BINDING_TLS_ROOTS_MOUNT_PATH}/ca.crt")
    );
    assert_eq!(
        COORDINATOR_EXTRA_ROOTS_FILE,
        format!("{COORDINATOR_EXTRA_ROOTS_MOUNT_PATH}/ca.crt")
    );
    assert_eq!(WORKSPACE_POD_UID_ENV, "CODEWIRE_POD_UID");
    assert_eq!(EGRESS_STREAM_ADDR_ENV, "CODEWIRE_EGRESS_STREAM_ADDR");
    assert_eq!(CLUSTER_DNS_IP_ENV, "CODEWIRE_CLUSTER_DNS_IP");
    assert_eq!(
        WORKSPACE_BINDING_ADDR_ENV,
        "CODEWIRE_WORKSPACE_BINDING_ADDR"
    );
    assert_eq!(API_ADDR_ENV, "CODEWIRE_API_ADDR");
    assert_eq!(COORDINATOR_ADDR_ENV, "CODEWIRE_COORDINATOR_ADDR");
    assert_eq!(MESH_ADDR_ENV, "CODEWIRE_MESH_ADDR");
    assert_eq!(DERP_ADDR_ENV, "CODEWIRE_DERP_ADDR");
    assert_eq!(
        HOSTED_EGRESS_TRUST_CA_PATH,
        "/codewire/run/egress-trust/ca.pem"
    );
    assert_eq!(
        HOSTED_EGRESS_TRUST_BUNDLE_PATH,
        "/codewire/run/egress-trust/ca-certificates.crt"
    );
    assert_eq!(
        HOSTED_EGRESS_TRUST_JAVA_CACERTS_PATH,
        "/codewire/run/egress-trust/cacerts.jks"
    );
    assert_eq!(
        LOCAL_EGRESS_TRUST_JAVA_CACERTS_PATH,
        "/run/codewire-host/cacerts.jks"
    );
    assert_eq!(
        HOSTED_EGRESS_TRUST_CA_DIR,
        "/codewire/run/egress-trust/ca.d"
    );
    assert_eq!(HOSTED_DAEMON_STATE_DIRECTORY, "/codewire/run/daemon");
    assert_eq!(
        HOSTED_DAEMON_MESH_SOCKET,
        format!("{HOSTED_DAEMON_STATE_DIRECTORY}/mesh.sock")
    );
    for file in [HOSTED_DAEMON_READY_FILE, HOSTED_DAEMON_CREDENTIAL_FILE] {
        let (directory, name) = file.rsplit_once('/').unwrap();
        assert_eq!(directory, HOSTED_DAEMON_STATE_DIRECTORY);
        assert!(!name.is_empty());
    }
    assert_ne!(HOSTED_DAEMON_READY_FILE, HOSTED_DAEMON_CREDENTIAL_FILE);
    // The measured anchors never reuse a name the binding mode refuses.
    assert_eq!(
        WORKSPACE_MEASURED_BINDING_ROOTS_ENV,
        "CODEWIRE_MEASURED_BINDING_ROOTS"
    );
    assert_eq!(
        WORKSPACE_MEASURED_ENVIRONMENT_ID_ENV,
        "CODEWIRE_MEASURED_ENVIRONMENT_ID"
    );
    // The wait stays well inside the listener's 35s connection deadline.
    assert!((1..=20).contains(&WORKSPACE_BINDING_WAIT_SECONDS));
}

#[test]
fn confidential_attested_binding_token_round_trips_and_rejects_malformed() {
    let env_id = "be31063a-8ec8-46d5-aa17-75cda1729370";
    let secret = [0x5au8; CONFIDENTIAL_ATTESTED_BINDING_SECRET_BYTES];
    let token = format_confidential_attested_binding_token(env_id, &secret);
    assert!(token.starts_with(CONFIDENTIAL_ATTESTED_BINDING_TOKEN_PREFIX));
    let (parsed_env, parsed_secret) = parse_confidential_attested_binding_token(&token).unwrap();
    assert_eq!(parsed_env, env_id);
    assert_eq!(parsed_secret, secret);
    let sha = confidential_attested_binding_secret_sha256_hex(&secret);
    assert_eq!(sha.len(), 64);
    assert!(sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));

    // Reject wrong prefix, uppercase UUID, uppercase hex, truncated secret, or JWT.
    for bad in [
        "",
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig",
        &token.to_uppercase(),
        &format!("{CONFIDENTIAL_ATTESTED_BINDING_TOKEN_PREFIX}{env_id}.deadbeef"),
        &format!(
            "{CONFIDENTIAL_ATTESTED_BINDING_TOKEN_PREFIX}not-a-uuid.{}",
            "aa".repeat(32)
        ),
    ] {
        assert!(
            parse_confidential_attested_binding_token(bad).is_none(),
            "unexpectedly accepted {bad:?}"
        );
    }
}

#[test]
fn credential_bridge_capabilities_are_bounded_canonical_names() {
    for capability in [
        CREDENTIAL_BRIDGE_CAPABILITY_CODEX_LOGIN,
        CREDENTIAL_BRIDGE_CAPABILITY_CLAUDE_LOGIN,
        CREDENTIAL_BRIDGE_CAPABILITY_ANTIGRAVITY_LOGIN,
        CREDENTIAL_BRIDGE_CAPABILITY_REQUEST_BODY_STREAM,
    ] {
        assert!(valid_credential_bridge_capability(capability));
        assert!(CREDENTIAL_BRIDGE_KNOWN_CAPABILITIES.contains(&capability));
    }
    for known in CREDENTIAL_BRIDGE_KNOWN_CAPABILITIES {
        assert!(valid_credential_bridge_capability(known));
    }
    assert!(CREDENTIAL_BRIDGE_KNOWN_CAPABILITIES.len() <= CREDENTIAL_BRIDGE_MAX_CAPABILITIES);
    // A full window of the largest chunks is the 1 MiB in-flight bound.
    assert_eq!(
        CREDENTIAL_BRIDGE_REQUEST_BODY_WINDOW_FRAMES as usize
            * CREDENTIAL_BRIDGE_MAX_BODY_CHUNK_BYTES,
        1024 * 1024
    );
    let too_long = "a".repeat(CREDENTIAL_BRIDGE_MAX_CAPABILITY_BYTES + 1);
    for invalid in [
        "",
        "Codex-Login",
        "codex login",
        "codex_login",
        "cödex",
        &too_long,
    ] {
        assert!(!valid_credential_bridge_capability(invalid), "{invalid:?}");
    }
    assert_eq!(
        CREDENTIAL_BRIDGE_CAPABILITIES_HEADER,
        CREDENTIAL_BRIDGE_CAPABILITIES_HEADER.to_ascii_lowercase()
    );
}

#[test]
fn front_door_capabilities_are_canonical_and_never_known_to_daemon_sessions() {
    for capability in [
        CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR,
        CREDENTIAL_BRIDGE_CAPABILITY_WEBSOCKET,
        CREDENTIAL_BRIDGE_CAPABILITY_ROUTED_ORIGIN,
    ] {
        assert!(valid_credential_bridge_capability(capability));
        assert!(CREDENTIAL_BRIDGE_FRONT_DOOR_CAPABILITIES.contains(&capability));
    }
    assert!(CREDENTIAL_BRIDGE_FRONT_DOOR_CAPABILITIES.len() <= CREDENTIAL_BRIDGE_MAX_CAPABILITIES);
    for front_door in CREDENTIAL_BRIDGE_FRONT_DOOR_CAPABILITIES {
        assert!(valid_credential_bridge_capability(front_door));
        assert!(
            !CREDENTIAL_BRIDGE_KNOWN_CAPABILITIES.contains(front_door),
            "{front_door} must not reach a daemon session"
        );
    }
}

fn front_door_guest_payloads() -> Vec<codewire::bridge::v1::credential_bridge_guest_message::Payload>
{
    use bridge_v1::credential_bridge_guest_message::Payload;
    use codewire::bridge::v1 as bridge_v1;
    vec![
        Payload::Upgrade(bridge_v1::CredentialBridgeUpgrade {
            request_id: "r".to_owned(),
            method: "GET".to_owned(),
            path: "/v1/responses".to_owned(),
            query: "a=1".to_owned(),
            headers: vec![bridge_v1::CredentialHttpHeader {
                name: "upgrade".to_owned(),
                value: b"websocket".to_vec(),
            }],
            capability_slot: "codex".to_owned(),
            route: "openai-api".to_owned(),
            intercepted_host: "chatgpt.com".to_owned(),
            initial_credit_bytes: 65_536,
            destination_ip: String::new(),
            intercept_decision: Vec::new(),
        }),
        Payload::StreamData(bridge_v1::CredentialBridgeStreamData {
            request_id: "r".to_owned(),
            data: vec![0x81, 0x00],
        }),
        Payload::StreamCredit(bridge_v1::CredentialBridgeStreamCredit {
            request_id: "r".to_owned(),
            credit_bytes: 4096,
        }),
        Payload::StreamClose(bridge_v1::CredentialBridgeStreamClose {
            request_id: "r".to_owned(),
            kind: bridge_v1::CredentialBridgeStreamCloseKind::Reset as i32,
        }),
    ]
}

fn front_door_host_payloads() -> Vec<codewire::bridge::v1::credential_bridge_host_message::Payload>
{
    use bridge_v1::credential_bridge_host_message::Payload;
    use codewire::bridge::v1 as bridge_v1;
    vec![
        Payload::UpgradeAccepted(bridge_v1::CredentialBridgeUpgradeAccepted {
            request_id: "r".to_owned(),
            headers: vec![bridge_v1::CredentialHttpHeader {
                name: "sec-websocket-accept".to_owned(),
                value: b"synthetic".to_vec(),
            }],
        }),
        Payload::StreamData(bridge_v1::CredentialBridgeStreamData {
            request_id: "r".to_owned(),
            data: vec![0x81, 0x00],
        }),
        Payload::StreamCredit(bridge_v1::CredentialBridgeStreamCredit {
            request_id: "r".to_owned(),
            credit_bytes: 4096,
        }),
        Payload::StreamClose(bridge_v1::CredentialBridgeStreamClose {
            request_id: "r".to_owned(),
            kind: bridge_v1::CredentialBridgeStreamCloseKind::HalfClose as i32,
        }),
        Payload::InterceptionHint(bridge_v1::CredentialBridgeInterceptionHint {
            request_id: "r".to_owned(),
            origin: "https://chatgpt.com".to_owned(),
        }),
    ]
}

/// The bridge frames as they were before the front-door variants: what
/// an older peer decodes with.
mod previous {
    use super::codewire::bridge::v1 as bridge_v1;

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct GuestMessage {
        #[prost(oneof = "Guest", tags = "1, 2, 3, 4, 5, 6, 7")]
        pub payload: Option<Guest>,
    }

    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Guest {
        #[prost(message, tag = "1")]
        Ready(bridge_v1::CredentialBridgeReady),
        #[prost(message, tag = "2")]
        Request(Request),
        #[prost(message, tag = "3")]
        Cancel(bridge_v1::CredentialBridgeCancel),
        #[prost(message, tag = "4")]
        EnvironmentProjection(bridge_v1::EnvironmentProjectionRequest),
        #[prost(message, tag = "5")]
        Ssh(bridge_v1::CredentialSshRequest),
        #[prost(message, tag = "6")]
        CodexLogin(bridge_v1::CodexLoginRequest),
        #[prost(message, tag = "7")]
        ClaudeLogin(bridge_v1::ClaudeLoginRequest),
    }

    /// CredentialBridgeRequest without `intercepted_host`.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Request {
        #[prost(string, tag = "1")]
        pub request_id: String,
        #[prost(string, tag = "2")]
        pub method: String,
        #[prost(string, tag = "3")]
        pub path: String,
        #[prost(string, tag = "4")]
        pub query: String,
        #[prost(message, repeated, tag = "5")]
        pub headers: Vec<bridge_v1::CredentialHttpHeader>,
        #[prost(bytes = "vec", tag = "6")]
        pub body: Vec<u8>,
        #[prost(string, tag = "7")]
        pub capability_slot: String,
        #[prost(string, tag = "8")]
        pub route: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct HostMessage {
        #[prost(oneof = "Host", tags = "1, 2, 3, 4, 5, 6, 7, 8, 9")]
        pub payload: Option<Host>,
    }

    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Host {
        #[prost(message, tag = "1")]
        Open(bridge_v1::CredentialBridgeOpen),
        #[prost(message, tag = "2")]
        ResponseStart(bridge_v1::CredentialBridgeResponseStart),
        #[prost(message, tag = "3")]
        ResponseBody(bridge_v1::CredentialBridgeResponseBody),
        #[prost(message, tag = "4")]
        ResponseEnd(bridge_v1::CredentialBridgeResponseEnd),
        #[prost(message, tag = "5")]
        ResponseFailure(bridge_v1::CredentialBridgeResponseFailure),
        #[prost(message, tag = "6")]
        EnvironmentProjection(bridge_v1::EnvironmentProjectionResponse),
        #[prost(message, tag = "7")]
        Ssh(bridge_v1::CredentialSshResponse),
        #[prost(message, tag = "8")]
        CodexLogin(bridge_v1::CodexLoginResponse),
        #[prost(message, tag = "9")]
        ClaudeLogin(bridge_v1::ClaudeLoginResponse),
    }
}

#[test]
fn front_door_frames_round_trip_and_an_older_peer_decodes_them_as_unknown() {
    use codewire::bridge::v1 as bridge_v1;

    let guest = front_door_guest_payloads();
    let host = front_door_host_payloads();
    assert_eq!((guest.len(), host.len()), (4, 5));
    for payload in guest {
        assert!(payload.is_front_door());
        let frame = bridge_v1::CredentialBridgeGuestMessage {
            payload: Some(payload),
        };
        let bytes = frame.encode_to_vec();
        assert_eq!(
            bridge_v1::CredentialBridgeGuestMessage::decode(bytes.as_slice()).unwrap(),
            frame
        );
        // An older peer decodes the frame without error and finds no
        // payload: its unknown-frame path.
        let previous = previous::GuestMessage::decode(bytes.as_slice()).unwrap();
        assert_eq!(previous.payload, None);
    }
    for payload in host {
        assert!(payload.is_front_door());
        let frame = bridge_v1::CredentialBridgeHostMessage {
            payload: Some(payload),
        };
        let bytes = frame.encode_to_vec();
        assert_eq!(
            bridge_v1::CredentialBridgeHostMessage::decode(bytes.as_slice()).unwrap(),
            frame
        );
        let previous = previous::HostMessage::decode(bytes.as_slice()).unwrap();
        assert_eq!(previous.payload, None);
    }
}

#[test]
fn existing_frames_are_not_front_door_frames_and_keep_their_bytes() {
    use bridge_v1::credential_bridge_guest_message::Payload as Guest;
    use bridge_v1::credential_bridge_host_message::Payload as Host;
    use codewire::bridge::v1 as bridge_v1;

    for payload in [
        Guest::Ready(Default::default()),
        Guest::Request(Default::default()),
        Guest::Cancel(Default::default()),
        Guest::EnvironmentProjection(Default::default()),
        Guest::Ssh(Default::default()),
        Guest::CodexLogin(Default::default()),
        Guest::ClaudeLogin(Default::default()),
    ] {
        assert!(!payload.is_front_door(), "{payload:?}");
    }
    for payload in [
        Host::Open(Default::default()),
        Host::ResponseStart(Default::default()),
        Host::ResponseBody(Default::default()),
        Host::ResponseEnd(Default::default()),
        Host::ResponseFailure(Default::default()),
        Host::EnvironmentProjection(Default::default()),
        Host::Ssh(Default::default()),
        Host::CodexLogin(Default::default()),
        Host::ClaudeLogin(Default::default()),
    ] {
        assert!(!payload.is_front_door(), "{payload:?}");
    }

    // A request that leaves `intercepted_host` empty encodes exactly as
    // before, and an older peer reads one that sets it as the same
    // request without it.
    let request = bridge_v1::CredentialBridgeRequest {
        request_id: "r".to_owned(),
        method: "POST".to_owned(),
        path: "/v1/responses".to_owned(),
        query: String::new(),
        headers: Vec::new(),
        body: b"{}".to_vec(),
        capability_slot: "codex".to_owned(),
        route: "openai-api".to_owned(),
        intercepted_host: String::new(),
        destination_ip: String::new(),
        streamed_body: false,
        intercept_decision: Vec::new(),
    };
    let previous_request = previous::Request {
        request_id: request.request_id.clone(),
        method: request.method.clone(),
        path: request.path.clone(),
        query: String::new(),
        headers: Vec::new(),
        body: request.body.clone(),
        capability_slot: request.capability_slot.clone(),
        route: request.route.clone(),
    };
    assert_eq!(request.encode_to_vec(), previous_request.encode_to_vec());
    let intercepted = bridge_v1::CredentialBridgeGuestMessage {
        payload: Some(Guest::Request(bridge_v1::CredentialBridgeRequest {
            intercepted_host: "api.openai.com".to_owned(),
            // An older peer skips the admitted address too (#3999).
            destination_ip: "192.0.2.7".to_owned(),
            ..request
        })),
    };
    assert_eq!(
        previous::GuestMessage::decode(intercepted.encode_to_vec().as_slice())
            .unwrap()
            .payload,
        Some(previous::Guest::Request(previous_request))
    );
}

#[test]
fn daemon_auth_token_is_mandatory_canonical_and_redacted() {
    for invalid in ["", " ", " token", "token ", "line\nbreak", "tökén"] {
        assert_eq!(
            DaemonAuthToken::new(invalid),
            Err(InvalidDaemonAuthToken),
            "accepted {invalid:?}"
        );
    }

    let marker = "daemon-auth-token-marker";
    let token = DaemonAuthToken::new(marker).expect("valid token");
    assert_eq!(token.expose_secret(), marker);
    let debug = format!("{token:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(marker));
}

#[test]
fn neutral_bridge_frames_preserve_pre_extraction_wire_bytes() {
    use codewire::bridge::v1 as bridge_v1;

    // Captured from the former daemon.v1 messages before their package-only
    // extraction. Protobuf package names do not participate in these bytes.
    let previous_open = [0x0a, 0x07, 0x08, 0x03, 0x12, 0x01, b'e', 0x18, 0x07];
    let open = bridge_v1::CredentialBridgeHostMessage {
        payload: Some(bridge_v1::credential_bridge_host_message::Payload::Open(
            bridge_v1::CredentialBridgeOpen {
                protocol_version: 3,
                environment_id: "e".to_owned(),
                environment_generation: 7,
                capabilities: Vec::new(),
                placeholders: Vec::new(),
                ..Default::default()
            },
        )),
    };
    assert_eq!(open.encode_to_vec(), previous_open);
    assert_eq!(
        bridge_v1::CredentialBridgeHostMessage::decode(previous_open.as_slice()).unwrap(),
        open
    );

    let previous_ssh = [
        0x2a, 0x0d, 0x0a, 0x01, b'r', 0x10, 0x01, 0x22, 0x06, 0x0a, 0x01, 0x01, 0x12, 0x01, 0x02,
    ];
    let ssh = bridge_v1::CredentialBridgeGuestMessage {
        payload: Some(bridge_v1::credential_bridge_guest_message::Payload::Ssh(
            bridge_v1::CredentialSshRequest {
                request_id: "r".to_owned(),
                deadline_unix_ms: 1,
                operation: Some(bridge_v1::credential_ssh_request::Operation::Sign(
                    bridge_v1::CredentialSshSignRequest {
                        public_key_blob: vec![1],
                        data: vec![2],
                        flags: 0,
                    },
                )),
            },
        )),
    };
    assert_eq!(ssh.encode_to_vec(), previous_ssh);
    assert_eq!(
        bridge_v1::CredentialBridgeGuestMessage::decode(previous_ssh.as_slice()).unwrap(),
        ssh
    );

    let previous_projection_failure = [0x32, 0x05, 0x0a, 0x01, b'r', 0x18, 0x01];
    let projection_failure = bridge_v1::CredentialBridgeHostMessage {
        payload: Some(
            bridge_v1::credential_bridge_host_message::Payload::EnvironmentProjection(
                bridge_v1::EnvironmentProjectionResponse {
                    request_id: "r".to_owned(),
                    result: Some(bridge_v1::environment_projection_response::Result::Failure(
                        bridge_v1::CredentialBridgeFailureReason::Denied as i32,
                    )),
                },
            ),
        ),
    };
    assert_eq!(
        projection_failure.encode_to_vec(),
        previous_projection_failure
    );
    assert_eq!(
        bridge_v1::CredentialBridgeHostMessage::decode(previous_projection_failure.as_slice())
            .unwrap(),
        projection_failure
    );
}
