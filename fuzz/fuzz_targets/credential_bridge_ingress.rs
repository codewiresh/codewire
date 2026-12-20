//! The credential bridge sits between a guest environment and the credential
//! broker (`codewire-credential-bridge/src/lib.rs`). Every guest HTTP request
//! passes through `classify_http_request` or `classify_intercepted_request`
//! before reaching the broker, and every raw protobuf frame on a front-door
//! session passes through `FrontDoorRouter::guest` and `FrontDoorRouter::host`
//! without decoding full payloads.
//!
//! This target asserts the bridge's security invariants as non-panicking total
//! functions:
//!
//! - `classify_http_request` and `classify_intercepted_request`:
//!   - never panic on any method, URI, header map, or intercepted host;
//!   - only origin-form URIs (no scheme, no authority) and plain HTTP methods
//!     (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`) are admitted;
//!   - no upgrade smuggling: requests with `Upgrade`, any `sec-websocket-*`
//!     header, or a `Connection` header containing `upgrade` (or non-UTF-8
//!     bytes) are never admitted;
//!   - at most one `Host` header is admitted; if present it is ASCII, `<= 259`
//!     bytes, free of whitespace/control/`@`/`/`/`\`/`%`/`?`/`#`, and any
//!     `api.github.com` host (case-insensitive) must be exact `"api.github.com"`;
//!   - every admitted provider-relative path starts with `/`, is `<= 2048`
//!     bytes, contains no `//`, `\`, control characters, or `.`/`..` segments;
//!   - every admitted query is `<= 4096` bytes;
//!   - `classify_http_request` only routes to `github-api` when `Host` is exact
//!     `"api.github.com"`.
//! - `FrontDoorRouter`:
//!   - never panics on any sequence of raw guest/host protobuf bytes, upstream
//!     rotations, or disconnects;
//!   - before `Ready` is accepted once, `guest()` only returns `Ready` or `End`;
//!   - `Ready` is never accepted twice;
//!   - after `HostRoute::EndUpstream` or `upstream_ended(u)`, `router.holds(u)`
//!     is always false.
//!
//! The first byte selects the sub-parser (`& 1 == 0` for HTTP classification,
//! `& 1 == 1` for `FrontDoorRouter`).
#![no_main]

use std::time::Duration;

use axum::http::header::{CONNECTION, HOST, HeaderName, HeaderValue, UPGRADE};
use axum::http::{HeaderMap, Method, Uri};
use codewire_credential_bridge::front_door_router::{FrontDoorRouter, GuestRoute, HostRoute};
use codewire_credential_bridge::{
    ClassifiedHttpRequest, classify_http_request, classify_intercepted_request,
};
use codewire_daemon_proto::{
    CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR, CREDENTIAL_BRIDGE_CAPABILITY_REQUEST_BODY_STREAM,
    CREDENTIAL_BRIDGE_CAPABILITY_WEBSOCKET,
};
use libfuzzer_sys::fuzz_target;
use tokio::time::Instant;

const KNOWN_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "generativelanguage.googleapis.com",
    "api.openai.com",
    "api.anthropic.com",
    "slack.com",
    "api.notion.com",
    "example.com",
];

fn pick_method(selector: u8, extra: &[u8]) -> Method {
    match selector % 10 {
        0 => Method::GET,
        1 => Method::HEAD,
        2 => Method::POST,
        3 => Method::PUT,
        4 => Method::PATCH,
        5 => Method::DELETE,
        6 => Method::OPTIONS,
        7 => Method::CONNECT,
        8 => Method::TRACE,
        _ => Method::from_bytes(extra).unwrap_or(Method::GET),
    }
}

fn pick_header_name(selector: u8, raw: &[u8]) -> Option<HeaderName> {
    match selector % 7 {
        0 => Some(HOST),
        1 => Some(UPGRADE),
        2 => Some(CONNECTION),
        3 => Some(HeaderName::from_static("sec-websocket-key")),
        4 => Some(HeaderName::from_static("sec-websocket-protocol")),
        5 => Some(HeaderName::from_static("authorization")),
        _ => HeaderName::from_bytes(raw).ok(),
    }
}

fn assert_classified_invariants(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    classified: &ClassifiedHttpRequest<'_>,
) {
    assert!(
        uri.scheme().is_none() && uri.authority().is_none(),
        "admitted non-origin-form URI: {uri}"
    );
    assert!(
        matches!(
            *method,
            Method::GET
                | Method::HEAD
                | Method::POST
                | Method::PUT
                | Method::PATCH
                | Method::DELETE
        ),
        "admitted disallowed method: {method}"
    );
    assert!(
        !headers.contains_key(UPGRADE),
        "admitted request carrying Upgrade header"
    );
    assert!(
        !headers
            .keys()
            .any(|name| name.as_str().starts_with("sec-websocket-")),
        "admitted request carrying sec-websocket-* header"
    );
    for value in headers.get_all(CONNECTION) {
        let text = value
            .to_str()
            .expect("admitted request with non-UTF-8 Connection header");
        assert!(
            !text
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade")),
            "admitted request with Connection: upgrade"
        );
    }

    let hosts: Vec<_> = headers.get_all(HOST).iter().collect();
    assert!(
        hosts.len() <= 1,
        "admitted request with {} Host headers",
        hosts.len()
    );
    if let Some(host_value) = hosts.first() {
        let text = host_value
            .to_str()
            .expect("admitted request with non-UTF-8 Host header");
        assert!(!text.is_empty() && text.len() <= 259 && text.is_ascii());
        assert!(
            !text.bytes().any(|b| {
                b.is_ascii_whitespace()
                    || b.is_ascii_control()
                    || matches!(b, b'@' | b',' | b'/' | b'\\' | b'%' | b'?' | b'#')
            }),
            "admitted Host header with forbidden character: {text:?}"
        );
        if text.eq_ignore_ascii_case("api.github.com")
            || text
                .split_once(':')
                .is_some_and(|(h, _)| h.eq_ignore_ascii_case("api.github.com"))
        {
            assert_eq!(
                text, "api.github.com",
                "admitted non-canonical api.github.com Host header: {text:?}"
            );
        }
    }

    assert!(
        classified.path.starts_with('/'),
        "admitted path without leading '/': {:?}",
        classified.path
    );
    assert!(
        classified.path.len() <= 2048,
        "admitted oversized path ({} bytes)",
        classified.path.len()
    );
    assert!(
        !classified.path.contains("//")
            && !classified.path.contains('\\')
            && !classified.path.chars().any(char::is_control)
            && !classified
                .path
                .split('/')
                .any(|seg| matches!(seg, "." | "..")),
        "admitted unsafe path: {:?}",
        classified.path
    );
    if let Some(query) = classified.query {
        assert!(
            query.len() <= 4096,
            "admitted oversized query ({} bytes)",
            query.len()
        );
    }
}

fn fuzz_http_ingress(rest: &[u8]) {
    if rest.len() < 3 {
        return;
    }
    let method_sel = rest[0];
    let host_sel = rest[1];
    let mut parts = rest[2..].split(|&b| b == 0);

    let uri_bytes = parts.next().unwrap_or(b"/");
    let Ok(uri) = Uri::try_from(uri_bytes) else {
        return;
    };
    let method_extra = parts.next().unwrap_or(b"");
    let method = pick_method(method_sel, method_extra);
    let custom_host = parts
        .next()
        .and_then(|b| std::str::from_utf8(b).ok())
        .unwrap_or("");
    let intercepted_host = if (host_sel as usize) < KNOWN_HOSTS.len() {
        KNOWN_HOSTS[host_sel as usize]
    } else {
        custom_host
    };

    let mut headers = HeaderMap::new();
    for _ in 0..16 {
        let Some(name_bytes) = parts.next() else {
            break;
        };
        let Some(val_bytes) = parts.next() else {
            break;
        };
        let Some((&sel, raw_name)) = name_bytes.split_first() else {
            continue;
        };
        if let (Some(name), Ok(value)) = (
            pick_header_name(sel, raw_name),
            HeaderValue::from_bytes(val_bytes),
        ) {
            headers.append(name, value);
        }
    }

    if let Ok(classified) = classify_http_request(&method, &uri, &headers) {
        assert_classified_invariants(&method, &uri, &headers, &classified);
        if classified.capability_slot == "github" && classified.route == "github-api" {
            let host = headers
                .get(HOST)
                .and_then(|v| v.to_str().ok())
                .expect("github-api route admitted without Host header");
            assert_eq!(
                host, "api.github.com",
                "github-api route admitted for non-exact host {host:?}"
            );
            if let Some(query) = classified.query {
                assert!(
                    !query.is_empty(),
                    "github-api route admitted empty query string"
                );
            }
        }
    }

    if let Ok(classified) = classify_intercepted_request(intercepted_host, &method, &uri, &headers)
    {
        assert_classified_invariants(&method, &uri, &headers, &classified);
    }
}

fn fuzz_front_door_router(rest: &[u8]) {
    let Some((&pin_bits, mut data)) = rest.split_first() else {
        return;
    };
    let mut pinned = Vec::new();
    if pin_bits & 1 != 0 {
        pinned.push(CREDENTIAL_BRIDGE_CAPABILITY_FRONT_DOOR.to_owned());
    }
    if pin_bits & 2 != 0 {
        pinned.push(CREDENTIAL_BRIDGE_CAPABILITY_REQUEST_BODY_STREAM.to_owned());
    }
    if pin_bits & 4 != 0 {
        pinned.push(CREDENTIAL_BRIDGE_CAPABILITY_WEBSOCKET.to_owned());
    }

    let mut router = FrontDoorRouter::<u8>::new(pinned);
    let mut now = Instant::now();
    let mut ready_seen = false;

    for _ in 0..64 {
        let Some((&op, after_op)) = data.split_first() else {
            break;
        };
        data = after_op;
        match op % 5 {
            // Guest frame.
            0 => {
                let Some((&len_byte, after_len)) = data.split_first() else {
                    break;
                };
                let len = usize::from(len_byte).min(after_len.len());
                let frame = &after_len[..len];
                data = &after_len[len..];

                let route = router.guest(frame, now);
                if !ready_seen {
                    match route {
                        GuestRoute::Ready => ready_seen = true,
                        GuestRoute::End => {}
                        other => panic!("guest frame before Ready was not Ready or End: {other:?}"),
                    }
                } else {
                    assert!(
                        !matches!(route, GuestRoute::Ready),
                        "Ready was accepted a second time"
                    );
                }
            }
            // Host frame from an upstream.
            1 => {
                if data.len() < 2 {
                    break;
                }
                let upstream = data[0] % 4;
                let len = usize::from(data[1]).min(data.len() - 2);
                let frame = &data[2..2 + len];
                data = &data[2 + len..];

                if matches!(
                    router.host(upstream, frame, now),
                    HostRoute::EndUpstream(_, _)
                ) {
                    assert!(
                        !router.holds(upstream),
                        "router still held upstream {upstream} after EndUpstream"
                    );
                }
            }
            // Rotate current upstream.
            2 => {
                let Some((&sel, after_sel)) = data.split_first() else {
                    break;
                };
                data = after_sel;
                if sel & 4 == 0 {
                    router.set_current(Some(sel % 4));
                } else {
                    router.set_current(None);
                }
            }
            // Upstream disconnect.
            3 => {
                let Some((&sel, after_sel)) = data.split_first() else {
                    break;
                };
                data = after_sel;
                let upstream = sel % 4;
                let _ = router.upstream_ended(upstream, now);
                assert!(
                    !router.holds(upstream),
                    "router still held upstream {upstream} after upstream_ended"
                );
            }
            // Advance logical clock to exercise FINISHED_ID_WINDOW expiry.
            _ => {
                let Some((&secs, after_secs)) = data.split_first() else {
                    break;
                };
                data = after_secs;
                now += Duration::from_secs(u64::from(secs));
            }
        }
    }
}

fuzz_target!(|input: &[u8]| {
    let Some((&selector, rest)) = input.split_first() else {
        return;
    };
    if selector & 1 == 0 {
        fuzz_http_ingress(rest);
    } else {
        fuzz_front_door_router(rest);
    }
});
