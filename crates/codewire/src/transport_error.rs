//! The user-facing text of a request that failed before any response.
//!
//! reqwest's own display is only "error sending request for url (...)": the
//! cause that tells a DNS failure from a refused connection, a TLS failure or a
//! timeout sits in its source chain. The message keeps that stable first part
//! and appends the chain on the same line after `; caused by: `, so scripts
//! can still match the first part and read the cause. rustls names a TLS
//! failure only by its own text, so its cause is labelled `tls error:` the way
//! the connector already labels `dns error:` and `tcp connect error:`.

use std::fmt::Write as _;

use connectrpc::ConnectError;

/// Separates the stable first part of a send failure from its cause chain.
pub(crate) const CAUSE_SEPARATOR: &str = "; caused by: ";
const SEND_REQUEST_PREFIX: &str = "send request: ";
const URL_MARKER: &str = " for url (";

/// The canonical `unavailable` error for a request that got no response.
pub(crate) fn send_failure(error: reqwest::Error) -> ConnectError {
    ConnectError::unavailable(send_failure_message(error))
}

/// Whether `error` failed immediately during DNS lookup or TCP connect (for
/// example an egress policy refusal), rather than timing out or failing TLS.
pub fn is_connect_refusal_request(error: &reqwest::Error) -> bool {
    if !error.is_connect() || error.is_timeout() {
        return false;
    }
    let causes = cause_chain(error);
    causes_indicate_connect_refusal(&causes)
}

/// The target host of a request that failed immediately during DNS lookup or
/// TCP connect, or `None` for timeouts, TLS failures, or requests without a
/// URL host.
pub fn connect_refusal_host_from_request(error: &reqwest::Error) -> Option<String> {
    if !is_connect_refusal_request(error) {
        return None;
    }
    error.url()?.host_str().map(str::to_owned)
}

/// Extracts the target host from a [`send_failure_message`] when its causes
/// show an immediate DNS lookup failure or TCP connection refusal (never a
/// timeout or TLS error).
pub(crate) fn connect_refusal_host_from_message(message: &str) -> Option<&str> {
    let (prefix, causes) = message.split_once(CAUSE_SEPARATOR)?;
    if !prefix.starts_with(SEND_REQUEST_PREFIX) {
        return None;
    }
    if !cause_text_indicates_connect_refusal(causes) {
        return None;
    }
    let (_, after_marker) = prefix.rsplit_once(URL_MARKER)?;
    let url = after_marker.strip_suffix(')')?;
    url_host(url)
}

fn causes_indicate_connect_refusal(causes: &[String]) -> bool {
    let joined = causes.join(": ");
    cause_text_indicates_connect_refusal(&joined)
}

fn cause_text_indicates_connect_refusal(causes: &str) -> bool {
    let lower = causes.to_ascii_lowercase();
    if lower.contains("tls error:")
        || lower.contains("timed out")
        || lower.contains("no answer within")
    {
        return false;
    }
    lower.contains("dns error:") || lower.contains("connection refused")
}

/// The host portion of a redacted `http://` or `https://` URL without
/// allocating.
fn url_host(url: &str) -> Option<&str> {
    let (_, rest) = url.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let (host, _) = bracketed.split_once(']')?;
        return (!host.is_empty()).then_some(host);
    }
    let host = host_port.split(':').next()?;
    (!host.is_empty()).then_some(host)
}

fn send_failure_message(error: reqwest::Error) -> String {
    let url = error.url().map(redacted_url);
    let error = error.without_url();
    let mut message = format!("send request: {error}");
    if let Some(url) = url {
        let _ = write!(message, " for url ({url})");
    }
    let causes = cause_chain(&error);
    if !causes.is_empty() {
        message.push_str(CAUSE_SEPARATOR);
        message.push_str(&causes.join(": "));
    }
    message
}

/// Each source's own text, outermost first. A source whose text an outer one
/// already shows is skipped, so wrappers that repeat their inner error do not
/// print it twice. Control characters become spaces to keep one line.
fn cause_chain(error: &(dyn std::error::Error + 'static)) -> Vec<String> {
    let mut causes: Vec<String> = Vec::new();
    let mut source = error.source();
    while let Some(cause) = source {
        let text = if is_tls_failure(cause) {
            format!("tls error: {cause}")
        } else {
            cause.to_string()
        };
        let text: String = text
            .chars()
            .map(|character| {
                if character.is_control() {
                    ' '
                } else {
                    character
                }
            })
            .collect();
        let text = text.trim();
        if !text.is_empty() && !causes.iter().any(|outer| outer.contains(text)) {
            causes.push(text.to_owned());
        }
        source = cause.source();
    }
    causes
}

/// rustls reaches the connector inside nested `io::Error`s, whose `source`
/// skips the wrapped error itself, so each wrapper is opened in turn.
fn is_tls_failure(cause: &(dyn std::error::Error + 'static)) -> bool {
    let mut current = cause;
    loop {
        if current.is::<rustls::Error>() {
            return true;
        }
        match current
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
        {
            Some(inner) => current = inner,
            None => return false,
        }
    }
}

/// The request URL without user information, query or fragment, which can
/// carry credentials or request contents.
fn redacted_url(url: &reqwest::Url) -> String {
    let mut url = url.clone();
    let _ = url.set_username("");
    let _ = url.set_password(None);
    url.set_query(None);
    url.set_fragment(None);
    url.to_string()
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use connectrpc::ErrorCode;
    use tokio::io::AsyncWriteExt as _;
    use tokio::net::TcpListener;

    use super::*;
    use crate::{ClientConfig, CodewireClient, ListApiKeysRequest, StaticTokenProvider};

    const PATH: &str = "codewire.v1.ApiKeyService/ListApiKeys";

    /// The rendered message of one failed `ListApiKeys` call through the
    /// client's own transport, with the canonical code checked.
    async fn failed_call(server_url: &str, http: reqwest::Client) -> String {
        let config = ClientConfig::new(server_url)
            .expect("server URL")
            .with_unary_timeout(Duration::from_secs(20));
        let client = CodewireClient::with_http(
            config,
            StaticTokenProvider::new("synthetic-token").expect("token"),
            http,
        )
        .expect("client");
        let error = client
            .list_api_keys(ListApiKeysRequest::default())
            .await
            .expect_err("the request has no server to answer it");
        assert_eq!(error.code(), ErrorCode::Unavailable, "{error}");
        assert!(error.is_retryable_transport_interruption(), "{error}");
        let message = error.to_string();
        assert!(
            !message.contains("synthetic-token"),
            "the message carries the token: {message}"
        );
        assert!(
            !message.contains('\n'),
            "the message spans lines: {message}"
        );
        message
    }

    fn cause(message: &str) -> &str {
        message
            .split_once(CAUSE_SEPARATOR)
            .unwrap_or_else(|| panic!("no cause in {message}"))
            .1
    }

    fn assert_stable_first_part(message: &str, url: &str) {
        let expected = format!("send request: error sending request for url ({url}/{PATH})");
        assert!(
            message.starts_with(&format!("{expected}{CAUSE_SEPARATOR}")),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_name_that_does_not_resolve_names_the_dns_failure() {
        let url = "https://codewire-transport-test.invalid";
        let lookup = crate::transport::Lookup::system(crate::transport::DNS_TIMEOUT);
        let message = failed_call(url, bounded(lookup)).await;
        assert_stable_first_part(&message, url);
        assert!(
            cause(&message).contains("dns error: failed to lookup address"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_closed_local_port_names_the_refused_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        drop(listener);
        let url = format!("http://{address}");
        let message = failed_call(&url, reqwest::Client::new()).await;
        assert_stable_first_part(&message, &url);
        assert!(
            cause(&message)
                .to_ascii_lowercase()
                .contains("connection refused"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_server_that_does_not_speak_tls_names_the_tls_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _ = stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n")
                .await;
            let _ = stream.shutdown().await;
        });
        let url = format!("https://{address}");
        let message = failed_call(&url, reqwest::Client::new()).await;
        server.abort();
        assert_stable_first_part(&message, &url);
        assert!(
            cause(&message).contains("tls error: received corrupt message"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_server_that_never_answers_names_the_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            std::future::pending::<()>().await;
        });
        let url = format!("http://{address}");
        let http = reqwest::Client::builder()
            .http2_prior_knowledge()
            .timeout(Duration::from_millis(200))
            .build()
            .expect("client");
        let message = failed_call(&url, http).await;
        server.abort();
        assert_stable_first_part(&message, &url);
        assert!(cause(&message).contains("timed out"), "{message}");
    }

    /// A client with the SDK's connection bounds, shortened: 300 ms for the
    /// connection and `lookup` for its DNS (D7).
    fn bounded(lookup: crate::transport::Lookup) -> reqwest::Client {
        crate::transport::bounded_connections(
            reqwest::Client::builder(),
            Duration::from_millis(300),
            lookup,
        )
        .build()
        .expect("client")
    }

    #[tokio::test]
    async fn a_lookup_that_never_answers_is_a_dns_error_within_its_bound() {
        let lookup = crate::transport::Lookup::with(Duration::from_millis(100), |_| {
            Box::pin(std::future::pending())
        });
        let url = "https://codewire-transport-test.invalid";
        let started = std::time::Instant::now();
        let message = failed_call(url, bounded(lookup)).await;
        assert!(started.elapsed() < Duration::from_secs(5), "{message}");
        assert_stable_first_part(&message, url);
        assert!(
            cause(&message).contains("dns error: no answer within 100ms"),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_handshake_that_never_finishes_ends_at_the_connect_bound() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            std::future::pending::<()>().await;
        });
        let url = format!("https://{address}");
        let started = std::time::Instant::now();
        let lookup = crate::transport::Lookup::system(Duration::from_millis(100));
        let message = failed_call(&url, bounded(lookup)).await;
        server.abort();
        assert!(started.elapsed() < Duration::from_secs(5), "{message}");
        assert_stable_first_part(&message, &url);
        assert_eq!(
            cause(&message),
            "client error (Connect): operation timed out",
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_call_that_connected_ends_at_its_deadline_not_the_connect_bound() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            std::future::pending::<()>().await;
        });
        let config = ClientConfig::new(format!("http://{address}"))
            .expect("server URL")
            .with_unary_timeout(Duration::from_millis(900));
        let http = crate::transport::bounded_connections(
            reqwest::Client::builder().http2_prior_knowledge(),
            Duration::from_millis(100),
            crate::transport::Lookup::system(Duration::from_millis(100)),
        )
        .build()
        .expect("client");
        let client = CodewireClient::with_http(
            config,
            StaticTokenProvider::new("synthetic-token").expect("token"),
            http,
        )
        .expect("client");
        let started = std::time::Instant::now();
        let error = client
            .list_api_keys(ListApiKeysRequest::default())
            .await
            .expect_err("the server never answers");
        server.abort();
        assert_eq!(error.code(), ErrorCode::DeadlineExceeded, "{error}");
        assert!(started.elapsed() >= Duration::from_millis(900), "{error}");
    }

    #[tokio::test]
    async fn the_whole_call_deadline_is_its_own_canonical_code() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            std::future::pending::<()>().await;
        });
        let config = ClientConfig::new(format!("http://{address}"))
            .expect("server URL")
            .with_unary_timeout(Duration::from_millis(200));
        let client = CodewireClient::with_http(
            config,
            StaticTokenProvider::new("synthetic-token").expect("token"),
            reqwest::Client::builder()
                .http2_prior_knowledge()
                .build()
                .expect("client"),
        )
        .expect("client");
        let error = client
            .list_api_keys(ListApiKeysRequest::default())
            .await
            .expect_err("the server never answers");
        server.abort();
        assert_eq!(error.code(), ErrorCode::DeadlineExceeded, "{error}");
        assert_eq!(error.to_string(), "client-side deadline exceeded");
    }

    /// The classifier matches connectrpc's wording, so this takes the error
    /// from connectrpc itself: a rewording on an upgrade must fail here rather
    /// than end every attachment whose connection drops (#3895).
    #[tokio::test]
    async fn a_response_cut_off_part_way_is_a_retryable_interruption() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listen");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut request = Vec::new();
            while !request.windows(4).any(|end| end == b"\r\n\r\n") {
                let mut chunk = [0; 1024];
                let read = tokio::io::AsyncReadExt::read(&mut stream, &mut chunk)
                    .await
                    .expect("read the request");
                assert_ne!(read, 0, "the request ended early");
                request.extend_from_slice(&chunk[..read]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: application/connect+proto\r\ncontent-length: 1000\r\n\r\n\0\0\0\0\x10partial",
                )
                .await
                .expect("write the start of a response");
            // Dropping the stream ends the response short of its length.
        });
        let client = CodewireClient::with_http(
            ClientConfig::new(format!("http://{address}")).expect("server URL"),
            StaticTokenProvider::new("synthetic-token").expect("token"),
            reqwest::Client::new(),
        )
        .expect("client");
        let mut attachment = client
            .attach_session(crate::AttachSessionOpen::default())
            .await
            .expect("the stream opens");
        let error = attachment
            .next_output()
            .await
            .expect_err("the response is cut off");
        server.await.expect("server");
        assert!(error.is_retryable_transport_interruption(), "{error:?}");
    }

    #[tokio::test]
    async fn an_attachment_nobody_answers_opens_but_is_not_answered() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listen");
        let address = listener.local_addr().expect("address");
        let server = tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.expect("accept");
            std::future::pending::<()>().await;
        });
        let client = CodewireClient::with_http(
            ClientConfig::new(format!("http://{address}")).expect("server URL"),
            StaticTokenProvider::new("synthetic-token").expect("token"),
            reqwest::Client::builder()
                .http2_prior_knowledge()
                .build()
                .expect("client"),
        )
        .expect("client");
        let mut attachment = client
            .attach_session(crate::AttachSessionOpen::default())
            .await
            .expect("a stream opens with nobody there");
        let error = attachment
            .wait_for_answer(Duration::from_millis(200))
            .await
            .expect_err("nobody answers");
        server.abort();
        assert_eq!(error.code(), ErrorCode::DeadlineExceeded, "{error}");
    }

    #[test]
    fn the_url_drops_credentials_query_and_fragment() {
        let url = reqwest::Url::parse("https://user:secret@example.test:8443/a/b?token=t#f")
            .expect("url");
        assert_eq!(redacted_url(&url), "https://example.test:8443/a/b");
    }

    #[test]
    fn the_cause_chain_skips_repeated_text_and_stays_on_one_line() {
        #[derive(Debug)]
        struct Layer(&'static str, Option<Box<Layer>>);
        impl std::fmt::Display for Layer {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(self.0)
            }
        }
        impl std::error::Error for Layer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.1.as_deref().map(|layer| layer as _)
            }
        }
        let error = Layer(
            "top",
            Some(Box::new(Layer(
                "dns error: no such\nname",
                Some(Box::new(Layer("no such\nname", None))),
            ))),
        );
        assert_eq!(cause_chain(&error), vec!["dns error: no such name"]);
    }

    #[tokio::test]
    async fn connect_refusal_classifies_dns_and_tcp_refusals_and_excludes_timeouts_and_tls() {
        // Fast DNS refusal -> classified as connect refusal with host.
        let dns_url = "https://codewire-transport-test.invalid";
        let dns_http = bounded(crate::transport::Lookup::system(
            crate::transport::DNS_TIMEOUT,
        ));
        let dns_err = CodewireClient::with_http(
            ClientConfig::new(dns_url).unwrap(),
            StaticTokenProvider::new("synthetic-token").unwrap(),
            dns_http.clone(),
        )
        .unwrap()
        .list_api_keys(ListApiKeysRequest::default())
        .await
        .unwrap_err();
        assert!(dns_err.is_connect_refusal(), "{dns_err}");
        assert_eq!(
            dns_err.connect_refusal_host(),
            Some("codewire-transport-test.invalid")
        );
        let raw_dns = dns_http.get(dns_url).send().await.unwrap_err();
        assert_eq!(
            connect_refusal_host_from_request(&raw_dns).as_deref(),
            Some("codewire-transport-test.invalid")
        );

        // Fast TCP connection refused -> classified as connect refusal with host.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = listener.local_addr().unwrap();
        drop(listener);
        let tcp_url = format!("http://{closed_addr}");
        let tcp_err = CodewireClient::with_http(
            ClientConfig::new(&tcp_url).unwrap(),
            StaticTokenProvider::new("synthetic-token").unwrap(),
            reqwest::Client::new(),
        )
        .unwrap()
        .list_api_keys(ListApiKeysRequest::default())
        .await
        .unwrap_err();
        assert!(tcp_err.is_connect_refusal(), "{tcp_err}");
        assert_eq!(tcp_err.connect_refusal_host(), Some("127.0.0.1"));
        let raw_tcp = reqwest::Client::new()
            .get(&tcp_url)
            .send()
            .await
            .unwrap_err();
        assert_eq!(
            connect_refusal_host_from_request(&raw_tcp).as_deref(),
            Some("127.0.0.1")
        );

        // DNS timeout -> NOT a connect refusal.
        let slow_dns = bounded(crate::transport::Lookup::with(
            Duration::from_millis(100),
            |_| Box::pin(std::future::pending()),
        ));
        let slow_err = CodewireClient::with_http(
            ClientConfig::new(dns_url).unwrap(),
            StaticTokenProvider::new("synthetic-token").unwrap(),
            slow_dns.clone(),
        )
        .unwrap()
        .list_api_keys(ListApiKeysRequest::default())
        .await
        .unwrap_err();
        assert!(!slow_err.is_connect_refusal(), "{slow_err}");
        assert_eq!(slow_err.connect_refusal_host(), None);
        let raw_slow = slow_dns.get(dns_url).send().await.unwrap_err();
        assert!(!is_connect_refusal_request(&raw_slow));

        // TLS failure -> NOT a connect refusal.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tls_addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.unwrap();
                let _ = stream
                    .write_all(b"HTTP/1.1 400 Bad Request\r\ncontent-length: 0\r\n\r\n")
                    .await;
                let _ = stream.shutdown().await;
            }
        });
        let tls_url = format!("https://{tls_addr}");
        let tls_err = CodewireClient::with_http(
            ClientConfig::new(&tls_url).unwrap(),
            StaticTokenProvider::new("synthetic-token").unwrap(),
            reqwest::Client::new(),
        )
        .unwrap()
        .list_api_keys(ListApiKeysRequest::default())
        .await
        .unwrap_err();
        assert!(!tls_err.is_connect_refusal(), "{tls_err}");
        let raw_tls = reqwest::Client::new()
            .get(&tls_url)
            .send()
            .await
            .unwrap_err();
        assert!(!is_connect_refusal_request(&raw_tls));
        server.abort();

        // Server-returned Unavailable -> NOT a connect refusal.
        let server_err = crate::ClientError::from(ConnectError::unavailable("service restarting"));
        assert!(!server_err.is_connect_refusal());
        assert_eq!(server_err.connect_refusal_host(), None);
    }
}
