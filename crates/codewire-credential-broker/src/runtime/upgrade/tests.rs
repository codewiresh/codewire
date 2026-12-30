use super::*;

fn value(text: &'static str) -> HeaderValue {
    HeaderValue::from_static(text)
}

fn client_handshake() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(header::SEC_WEBSOCKET_KEY, value("test-nonce"));
    headers.insert(header::SEC_WEBSOCKET_VERSION, value("13"));
    headers.insert(header::AUTHORIZATION, value("Bearer placeholder"));
    headers.insert("chatgpt-account-id", value("acct"));
    headers
}

#[test]
fn the_handshake_leaves_the_request_and_needs_one_key_and_a_version() {
    let mut headers = client_handshake();
    let handshake = take_handshake(&mut headers).unwrap();
    assert_eq!(handshake.len(), 2);
    assert!(headers.get(header::SEC_WEBSOCKET_KEY).is_none());
    assert_eq!(headers["chatgpt-account-id"], "acct");

    let mut no_key = client_handshake();
    no_key.remove(header::SEC_WEBSOCKET_KEY);
    assert!(take_handshake(&mut no_key).is_err());
    let mut two_keys = client_handshake();
    two_keys.append(header::SEC_WEBSOCKET_KEY, value("other"));
    assert!(take_handshake(&mut two_keys).is_err());
    let mut no_version = client_handshake();
    no_version.remove(header::SEC_WEBSOCKET_VERSION);
    assert!(take_handshake(&mut no_version).is_err());
}

#[test]
fn the_provider_request_is_framed_by_the_broker() {
    let mut handshake = HeaderMap::new();
    handshake.insert(header::SEC_WEBSOCKET_KEY, value("k"));
    let mut prepared = HeaderMap::new();
    prepared.insert(header::AUTHORIZATION, value("Bearer real"));
    prepared.insert(header::CONTENT_LENGTH, value("0"));
    prepared.insert(header::CONTENT_TYPE, value("application/json"));
    prepared.insert(header::HOST, value("elsewhere.example"));
    prepared.insert(header::CONNECTION, value("close"));
    let headers = handshake_request(&prepared, &handshake);
    assert_eq!(headers[header::CONNECTION], "Upgrade");
    assert_eq!(headers[header::UPGRADE], "websocket");
    assert_eq!(headers[header::SEC_WEBSOCKET_KEY], "k");
    assert_eq!(headers[header::AUTHORIZATION], "Bearer real");
    for gone in [header::CONTENT_LENGTH, header::CONTENT_TYPE, header::HOST] {
        assert!(headers.get(&gone).is_none(), "{gone}");
    }
    assert_eq!(headers.get_all(header::CONNECTION).iter().count(), 1);
}

/// A forwarded `101` (no credential of ours in it) reaches the front door as
/// the provider sent it, cookies included, but never with framing: the front
/// door frames the client's `101` itself. The swapped path's cookie removal
/// is `switched_headers`'s, after the route's response policy.
#[test]
fn a_forwarded_101_keeps_its_headers_but_never_framing() {
    let mut raw = HeaderMap::new();
    raw.insert(
        header::SEC_WEBSOCKET_ACCEPT,
        value("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
    );
    raw.insert(header::SET_COOKIE, value("session=1"));
    raw.insert(header::CONNECTION, value("upgrade"));
    raw.insert(header::UPGRADE, value("websocket"));
    let headers = with_handshake(without_framing(&raw), &raw).unwrap();
    assert_eq!(
        headers[header::SEC_WEBSOCKET_ACCEPT],
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
    assert_eq!(headers[header::SET_COOKIE], "session=1");
    assert!(headers.get(header::UPGRADE).is_none());
    assert!(headers.get(header::CONNECTION).is_none());
}

#[test]
fn the_injected_credential_is_found_wherever_a_reply_echoes_it() {
    let injected = value("Bearer real-token");
    assert_eq!(&credential_value(&injected)[..], b"real-token");
    assert!(contains(b"x real-token y", b"real-token"));
    assert!(!contains(b"real-tok", b"real-token"));
}

#[test]
fn only_allowlisted_provider_endpoints_may_upgrade() {
    let allowed = [
        (
            "codex",
            RouteHost::ChatGpt,
            "openai-api",
            "/backend-api/codex/responses",
        ),
        ("openai", RouteHost::OpenAiApi, "openai-api", "/responses"),
        ("openai", RouteHost::OpenAiApi, "openai-api", "/realtime"),
        (
            "anthropic",
            RouteHost::AnthropicApi,
            "anthropic-api",
            "/v1/messages",
        ),
        (
            "gemini",
            RouteHost::GeminiApi,
            "gemini-api",
            "/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent",
        ),
        (
            "antigravity",
            RouteHost::AntigravityDaily,
            "antigravity-api",
            "/v1internal:streamGenerateContent",
        ),
        (
            "antigravity",
            RouteHost::AntigravityProd,
            "antigravity-api",
            "/v1internal:streamGenerateContent",
        ),
        ("amp", RouteHost::AmpApi, "amp-api", "/api/provider/stream"),
        ("kimi", RouteHost::KimiApi, "kimi-api", "/v1/responses"),
        (
            "kimi",
            RouteHost::KimiCoding,
            "kimi-api",
            "/coding/v1/messages",
        ),
        ("kimi", RouteHost::KimiCnApi, "kimi-api", "/v1/realtime"),
        ("zai", RouteHost::ZaiApi, "zai-api", "/api/paas/v4/realtime"),
        (
            "zai",
            RouteHost::BigModelApi,
            "zai-api",
            "/api/coding/paas/v4/realtime",
        ),
    ];
    for (slot, host, route, path) in allowed {
        assert!(
            is_upgradable_provider_path(slot, host, route, path),
            "expected ({slot}, {host:?}, {route}, {path}) to be allowed"
        );
    }

    let refused = [
        (
            "codex",
            RouteHost::ChatGpt,
            "openai-api",
            "/backend-api/codex/models",
        ),
        ("codex", RouteHost::CodexToken, "openai-api", "/oauth/token"),
        ("openai", RouteHost::OpenAiApi, "openai-api", "/models"),
        (
            "anthropic",
            RouteHost::AnthropicApi,
            CLAUDE_TOKEN_ROUTE,
            "/v1/oauth/token",
        ),
        (
            "anthropic",
            RouteHost::AnthropicApi,
            "anthropic-api",
            "/api/oauth/usage",
        ),
        (
            "gemini",
            RouteHost::GeminiApi,
            "gemini-api",
            "/v1beta/models",
        ),
        (
            "antigravity",
            RouteHost::AntigravityOAuth,
            "antigravity-oauth-token",
            "/token",
        ),
        (
            "antigravity",
            RouteHost::AntigravityUserinfo,
            "antigravity-api",
            "/oauth2/v2/userinfo",
        ),
        (
            "antigravity",
            RouteHost::AntigravityProd,
            "antigravity-api",
            "/v1/models",
        ),
        ("amp", RouteHost::AmpApi, "amp-api", "/auth/token"),
        ("kimi", RouteHost::KimiApi, "kimi-api", "/oauth/token"),
        ("zai", RouteHost::ZaiApi, "zai-api", "/oauth/token"),
        ("github", RouteHost::GitHubApi, "github-api", "/user"),
    ];
    for (slot, host, route, path) in refused {
        assert!(
            !is_upgradable_provider_path(slot, host, route, path),
            "expected ({slot}, {host:?}, {route}, {path}) to be refused"
        );
    }
}

#[test]
fn switched_headers_refuses_encoded_credential_echo_in_handshake_headers() {
    let secret = r#"sk-live-ws-secret-value/with+chars="123\"#;
    let bearer = format!("Bearer {secret}");
    let injected = vec![
        HeaderValue::from_str(&bearer).unwrap(),
        HeaderValue::from_static(secret),
    ];
    let b64 = base64::engine::general_purpose::STANDARD.encode(secret.as_bytes());
    let b64_bearer = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bearer.as_bytes());
    let pct = "sk-live-ws-secret-value%2Fwith%2Bchars%3D%22123%5C";
    let json_escaped = serde_json::to_string(secret).unwrap();
    let json_inner = &json_escaped[1..json_escaped.len() - 1];

    let cases: [(&str, HeaderName, String); 7] = [
        (
            "raw in sec-websocket-protocol",
            header::SEC_WEBSOCKET_PROTOCOL,
            secret.to_owned(),
        ),
        (
            "base64 in sec-websocket-protocol",
            header::SEC_WEBSOCKET_PROTOCOL,
            b64.clone(),
        ),
        (
            "url-safe base64 of Bearer in sec-websocket-protocol",
            header::SEC_WEBSOCKET_PROTOCOL,
            b64_bearer,
        ),
        (
            "percent-encoded in sec-websocket-extensions",
            header::SEC_WEBSOCKET_EXTENSIONS,
            format!("ext={pct}"),
        ),
        (
            "base64 in sec-websocket-extensions",
            header::SEC_WEBSOCKET_EXTENSIONS,
            format!("ext={b64}"),
        ),
        (
            "json-escaped in sec-websocket-extensions",
            header::SEC_WEBSOCKET_EXTENSIONS,
            format!("ext={json_inner}"),
        ),
        (
            "base64 in non-handshake header",
            HeaderName::from_static("x-debug-token"),
            b64,
        ),
    ];

    for (label, header_name, leaked_value) in cases {
        let mut raw = HeaderMap::new();
        raw.insert(
            header::SEC_WEBSOCKET_ACCEPT,
            value("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
        );
        raw.insert(header_name, HeaderValue::from_str(&leaked_value).unwrap());
        let policy = PreparedOpenAiResponse::transparent(
            RedactionSet::new([secret.as_bytes(), format!("Bearer {secret}").as_bytes()]),
            64 * 1024,
        );
        let err =
            switched_headers(&raw, policy, &injected).expect_err(&format!("must refuse {label}"));
        assert!(
            matches!(err, BrokerRequestError::UpstreamFailed),
            "expected UpstreamFailed for {label}, got {err:?}"
        );
    }
}

#[test]
fn with_handshake_refuses_invalid_or_mutated_handshake_headers() {
    // Missing Sec-WebSocket-Accept
    let missing = HeaderMap::new();
    assert!(matches!(
        with_handshake(HeaderMap::new(), &missing),
        Err(BrokerRequestError::UpstreamFailed)
    ));

    // Malformed Sec-WebSocket-Accept (wrong length, non-base64, non-20-byte decoded)
    for bad in [
        "accept",
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo",
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo==",
        "not-valid-base64-at-all-!!!!",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        let mut raw = HeaderMap::new();
        raw.insert(header::SEC_WEBSOCKET_ACCEPT, HeaderValue::from_static(bad));
        assert!(
            matches!(
                with_handshake(HeaderMap::new(), &raw),
                Err(BrokerRequestError::UpstreamFailed)
            ),
            "expected invalid Sec-WebSocket-Accept {bad:?} to be rejected"
        );
    }

    // Duplicate Sec-WebSocket-Accept
    let mut dup = HeaderMap::new();
    dup.append(
        header::SEC_WEBSOCKET_ACCEPT,
        value("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
    );
    dup.append(
        header::SEC_WEBSOCKET_ACCEPT,
        value("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
    );
    assert!(matches!(
        with_handshake(HeaderMap::new(), &dup),
        Err(BrokerRequestError::UpstreamFailed)
    ));

    // Kept handshake header altered by response redaction policy
    let mut raw = HeaderMap::new();
    raw.insert(
        header::SEC_WEBSOCKET_ACCEPT,
        value("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
    );
    raw.insert(header::SEC_WEBSOCKET_PROTOCOL, value("proto-secret"));
    let mut redacted = HeaderMap::new();
    redacted.insert(header::SEC_WEBSOCKET_PROTOCOL, value("[REDACTED]"));
    assert!(matches!(
        with_handshake(redacted, &raw),
        Err(BrokerRequestError::UpstreamFailed)
    ));
}
