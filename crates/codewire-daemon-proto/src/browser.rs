//! Managed sandbox browser (`browser.cdp.v1`) option validation, CDP target
//! path verification, and untrusted-daemon answer vetting
//! (`docs/dev/SANDBOX-BROWSER.md`).

use std::fmt;
use std::net::Ipv6Addr;

use crate::daemon::v1;

/// Default browser viewport width in pixels when a launch leaves it unset (`0`).
pub const BROWSER_DEFAULT_VIEWPORT_WIDTH: u32 = 1280;
/// Default browser viewport height in pixels when a launch leaves it unset (`0`).
pub const BROWSER_DEFAULT_VIEWPORT_HEIGHT: u32 = 720;
pub const BROWSER_MIN_VIEWPORT_WIDTH: u32 = 320;
pub const BROWSER_MAX_VIEWPORT_WIDTH: u32 = 3840;
pub const BROWSER_MIN_VIEWPORT_HEIGHT: u32 = 240;
pub const BROWSER_MAX_VIEWPORT_HEIGHT: u32 = 2160;
/// Maximum byte length of a `proxy_server` URI accepted by `StartBrowser`.
pub const BROWSER_MAX_PROXY_SERVER_LEN: usize = 256;
/// Maximum byte length of the browser UUID segment in `/devtools/browser/<id>`.
const CDP_BROWSER_ID_MAX_LEN: usize = 128;
/// The latest second a start time may name: the last of the year 9999.
const LATEST_START_SECONDS: i64 = 253_402_300_799;

/// Why a `StartBrowser` option was refused before launching Chromium.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserOptionError {
    ViewportWidthOutOfRange(u32),
    ViewportHeightOutOfRange(u32),
    InvalidProxyServer(&'static str),
}

impl fmt::Display for BrowserOptionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ViewportWidthOutOfRange(width) => write!(
                formatter,
                "viewport_width {width} is out of range ({BROWSER_MIN_VIEWPORT_WIDTH}..={BROWSER_MAX_VIEWPORT_WIDTH})"
            ),
            Self::ViewportHeightOutOfRange(height) => write!(
                formatter,
                "viewport_height {height} is out of range ({BROWSER_MIN_VIEWPORT_HEIGHT}..={BROWSER_MAX_VIEWPORT_HEIGHT})"
            ),
            Self::InvalidProxyServer(reason) => {
                write!(formatter, "proxy_server is invalid: {reason}")
            }
        }
    }
}

impl std::error::Error for BrowserOptionError {}

/// Resolves requested viewport dimensions (`0` selects defaults) and validates
/// bounds (`320..=3840` x `240..=2160`).
pub fn validate_browser_viewport(
    width: u32,
    height: u32,
) -> Result<(u32, u32), BrowserOptionError> {
    let width = if width == 0 {
        BROWSER_DEFAULT_VIEWPORT_WIDTH
    } else {
        width
    };
    let height = if height == 0 {
        BROWSER_DEFAULT_VIEWPORT_HEIGHT
    } else {
        height
    };
    if !(BROWSER_MIN_VIEWPORT_WIDTH..=BROWSER_MAX_VIEWPORT_WIDTH).contains(&width) {
        return Err(BrowserOptionError::ViewportWidthOutOfRange(width));
    }
    if !(BROWSER_MIN_VIEWPORT_HEIGHT..=BROWSER_MAX_VIEWPORT_HEIGHT).contains(&height) {
        return Err(BrowserOptionError::ViewportHeightOutOfRange(height));
    }
    Ok((width, height))
}

/// Validates an optional `proxy_server` URI for Chromium `--proxy-server`.
///
/// Accepts empty (`Ok(None)`) or an unauthenticated `http://`, `https://`, or
/// `socks5://` URI containing only scheme, host, and optional non-zero port —
/// no userinfo/credentials, no path/query/fragment, no whitespace or control
/// characters, and never starting with `-`.
pub fn validate_browser_proxy_server(value: &str) -> Result<Option<String>, BrowserOptionError> {
    if value.is_empty() {
        return Ok(None);
    }
    if value.len() > BROWSER_MAX_PROXY_SERVER_LEN {
        return Err(BrowserOptionError::InvalidProxyServer(
            "must be at most 256 bytes",
        ));
    }
    if value.starts_with('-') {
        return Err(BrowserOptionError::InvalidProxyServer(
            "must not start with '-'",
        ));
    }
    if !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(BrowserOptionError::InvalidProxyServer(
            "must contain only printable ASCII with no whitespace",
        ));
    }
    let authority = value
        .strip_prefix("http://")
        .or_else(|| value.strip_prefix("https://"))
        .or_else(|| value.strip_prefix("socks5://"))
        .ok_or(BrowserOptionError::InvalidProxyServer(
            "scheme must be http://, https://, or socks5://",
        ))?;
    if authority.is_empty() {
        return Err(BrowserOptionError::InvalidProxyServer("host is required"));
    }
    if authority.contains('@') {
        return Err(BrowserOptionError::InvalidProxyServer(
            "embedded credentials are not supported by --proxy-server",
        ));
    }
    if authority.contains(['/', '?', '#']) {
        return Err(BrowserOptionError::InvalidProxyServer(
            "path, query, and fragment are not allowed",
        ));
    }
    let (host, port) = split_authority(authority)?;
    if let Some(port) = port {
        let parsed = port
            .parse::<u16>()
            .map_err(|_| BrowserOptionError::InvalidProxyServer("port must be 1..=65535"))?;
        if parsed == 0 {
            return Err(BrowserOptionError::InvalidProxyServer(
                "port must be 1..=65535",
            ));
        }
    }
    validate_proxy_host(host)?;
    Ok(Some(value.to_owned()))
}

fn split_authority(authority: &str) -> Result<(&str, Option<&str>), BrowserOptionError> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (addr, tail) = rest
            .split_once(']')
            .ok_or(BrowserOptionError::InvalidProxyServer(
                "unclosed IPv6 bracket",
            ))?;
        if tail.is_empty() {
            return Ok((addr, None));
        }
        let port = tail
            .strip_prefix(':')
            .ok_or(BrowserOptionError::InvalidProxyServer(
                "unexpected characters after IPv6 host",
            ))?;
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BrowserOptionError::InvalidProxyServer(
                "port must be 1..=65535",
            ));
        }
        return Ok((addr, Some(port)));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => {
            if host.contains(':') {
                return Err(BrowserOptionError::InvalidProxyServer(
                    "IPv6 hosts must be bracketed",
                ));
            }
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BrowserOptionError::InvalidProxyServer(
                    "port must be 1..=65535",
                ));
            }
            Ok((host, Some(port)))
        }
        None => Ok((authority, None)),
    }
}

fn validate_proxy_host(host: &str) -> Result<(), BrowserOptionError> {
    if host.is_empty() || host.len() > 253 {
        return Err(BrowserOptionError::InvalidProxyServer("host is invalid"));
    }
    if host.contains(':') {
        host.parse::<Ipv6Addr>()
            .map_err(|_| BrowserOptionError::InvalidProxyServer("IPv6 host is invalid"))?;
        return Ok(());
    }
    if host.starts_with(['.', '-']) || host.ends_with('-') {
        return Err(BrowserOptionError::InvalidProxyServer("host is invalid"));
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
    {
        return Err(BrowserOptionError::InvalidProxyServer("host is invalid"));
    }
    Ok(())
}

/// Whether `path` matches Chromium's browser-level CDP WebSocket path shape:
/// `^/devtools/browser/[A-Za-z0-9_-]{1,128}$`.
pub fn is_cdp_browser_ws_path(path: &str) -> bool {
    let Some(id) = path.strip_prefix("/devtools/browser/") else {
        return false;
    };
    !id.is_empty()
        && id.len() <= CDP_BROWSER_ID_MAX_LEN
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Extracts a strictly validated `/devtools/browser/<id>` path from Chromium's
/// `/json/version` `webSocketDebuggerUrl` field, ensuring it targets only
/// loopback on `expected_port` with no query or fragment.
pub fn extract_cdp_browser_ws_path(url: &str, expected_port: u16) -> Option<&str> {
    let rest = url.strip_prefix("ws://")?;
    let (authority, _) = rest.split_once('/')?;
    let host = authority.strip_suffix(&format!(":{expected_port}"))?;
    if !matches!(host, "127.0.0.1" | "localhost" | "[::1]") {
        return None;
    }
    let path_start = "ws://".len() + authority.len();
    let full_path = &url[path_start..];
    is_cdp_browser_ws_path(full_path).then_some(full_path)
}

/// A daemon's browser answer with nothing in it but what the real daemon
/// answers, or `None`. A Sandbox's daemon can be replaced from inside the
/// Sandbox, so callers vet every answer before forwarding it.
pub fn vetted_browser(answer: Option<v1::Browser>, no_browser: &str) -> Option<v1::Browser> {
    let browser = answer?;
    let state = v1::BrowserState::try_from(browser.state).ok()?;
    let (unavailable_reason, running) = match (state, browser.running) {
        (v1::BrowserState::Unavailable, None) => (no_browser.to_owned(), None),
        (v1::BrowserState::Stopped | v1::BrowserState::Starting, None) => (String::new(), None),
        (v1::BrowserState::Running, Some(running))
            if running.port == u32::from(crate::BROWSER_DEBUG_PORT)
                && (BROWSER_MIN_VIEWPORT_WIDTH..=BROWSER_MAX_VIEWPORT_WIDTH)
                    .contains(&running.viewport_width)
                && (BROWSER_MIN_VIEWPORT_HEIGHT..=BROWSER_MAX_VIEWPORT_HEIGHT)
                    .contains(&running.viewport_height) =>
        {
            let started_at = running.started_at.filter(|at| {
                (0..=LATEST_START_SECONDS).contains(&at.seconds)
                    && (0..1_000_000_000).contains(&at.nanos)
            });
            (
                String::new(),
                Some(v1::BrowserRunning {
                    started_at,
                    ..running
                }),
            )
        }
        _ => return None,
    };
    Some(v1::Browser {
        state: state as i32,
        unavailable_reason,
        running,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_BROWSER: &str = "this environment's image has no Chromium";
    const WORKLOAD_TEXT: &str = "workload-chosen-\u{1b}[31m-not-for-callers";

    fn running_answer(port: u32, width: u32, height: u32) -> v1::Browser {
        v1::Browser {
            state: v1::BrowserState::Running as i32,
            unavailable_reason: WORKLOAD_TEXT.into(),
            running: Some(v1::BrowserRunning {
                port,
                headless: true,
                viewport_width: width,
                viewport_height: height,
                started_at: Some(prost_types::Timestamp {
                    seconds: 1_796_930_000,
                    nanos: 0,
                }),
            }),
        }
    }

    #[test]
    fn viewport_defaults_and_bounds_are_enforced() {
        assert_eq!(
            validate_browser_viewport(0, 0).unwrap(),
            (
                BROWSER_DEFAULT_VIEWPORT_WIDTH,
                BROWSER_DEFAULT_VIEWPORT_HEIGHT
            )
        );
        assert_eq!(validate_browser_viewport(1920, 1080).unwrap(), (1920, 1080));
        assert_eq!(validate_browser_viewport(320, 240).unwrap(), (320, 240));
        assert_eq!(validate_browser_viewport(3840, 2160).unwrap(), (3840, 2160));
        assert!(validate_browser_viewport(319, 720).is_err());
        assert!(validate_browser_viewport(3841, 720).is_err());
        assert!(validate_browser_viewport(1280, 239).is_err());
        assert!(validate_browser_viewport(1280, 2161).is_err());
    }

    #[test]
    fn proxy_server_accepts_clean_uris_and_refuses_credentials_or_injection() {
        assert_eq!(validate_browser_proxy_server("").unwrap(), None);
        for valid in [
            "http://proxy.example.com:8080",
            "https://proxy.example.com",
            "socks5://10.0.0.5:1080",
            "http://[::1]:8888",
        ] {
            assert_eq!(
                validate_browser_proxy_server(valid).unwrap().as_deref(),
                Some(valid),
                "{valid}"
            );
        }
        for invalid in [
            "--no-sandbox",
            "ftp://proxy.example.com:21",
            "http://user:pass@proxy.example.com:8080",
            "http://proxy.example.com:8080/path",
            "http://proxy.example.com:8080?x=1",
            "http://proxy.example.com:0",
            "http://proxy.example.com:99999",
            "http://proxy.example.com\n--no-sandbox",
            "http://proxy.example.com --no-sandbox",
            "http://",
            "http://::1:8080",
        ] {
            assert!(
                validate_browser_proxy_server(invalid).is_err(),
                "expected refusal for {invalid:?}"
            );
        }
    }

    #[test]
    fn cdp_ws_path_extraction_allows_only_loopback_browser_uuid_paths() {
        assert_eq!(
            extract_cdp_browser_ws_path(
                "ws://127.0.0.1:9222/devtools/browser/2c1f3a9e-4b7d-4e92-9f1a-8a0b1c2d3e4f",
                9222
            ),
            Some("/devtools/browser/2c1f3a9e-4b7d-4e92-9f1a-8a0b1c2d3e4f")
        );
        assert_eq!(
            extract_cdp_browser_ws_path("ws://localhost:9222/devtools/browser/abc_123", 9222),
            Some("/devtools/browser/abc_123")
        );
        for bad in [
            "ws://169.254.169.254:9222/devtools/browser/abc",
            "ws://127.0.0.1:9223/devtools/browser/abc",
            "wss://127.0.0.1:9222/devtools/browser/abc",
            "ws://127.0.0.1:9222/devtools/browser/../page/abc",
            "ws://127.0.0.1:9222/devtools/browser/abc?token=x",
            "ws://127.0.0.1:9222/devtools/browser/",
            "ws://127.0.0.1:9222/devtools/page/abc",
        ] {
            assert!(
                extract_cdp_browser_ws_path(bad, 9222).is_none(),
                "expected refusal for {bad:?}"
            );
        }
    }

    #[test]
    fn vetted_browser_replaces_workload_text_and_rejects_bad_shapes() {
        let unavailable = vetted_browser(
            Some(v1::Browser {
                state: v1::BrowserState::Unavailable as i32,
                unavailable_reason: WORKLOAD_TEXT.into(),
                running: None,
            }),
            NO_BROWSER,
        )
        .unwrap();
        assert_eq!(unavailable.unavailable_reason, NO_BROWSER);

        let running = vetted_browser(Some(running_answer(9222, 1280, 720)), NO_BROWSER).unwrap();
        assert!(running.unavailable_reason.is_empty());
        assert_eq!(running.running.as_ref().unwrap().port, 9222);

        // Wrong port, bad viewport, or details on non-running state are rejected.
        assert!(vetted_browser(Some(running_answer(9223, 1280, 720)), NO_BROWSER).is_none());
        assert!(vetted_browser(Some(running_answer(9222, 100, 720)), NO_BROWSER).is_none());
        assert!(vetted_browser(Some(running_answer(9222, 1280, 9999)), NO_BROWSER).is_none());
        assert!(
            vetted_browser(
                Some(v1::Browser {
                    state: v1::BrowserState::Stopped as i32,
                    unavailable_reason: String::new(),
                    running: running.running,
                }),
                NO_BROWSER,
            )
            .is_none()
        );
        assert!(
            vetted_browser(
                Some(v1::Browser {
                    state: v1::BrowserState::Unspecified as i32,
                    unavailable_reason: String::new(),
                    running: None,
                }),
                NO_BROWSER,
            )
            .is_none()
        );
        assert!(vetted_browser(None, NO_BROWSER).is_none());
    }
}
