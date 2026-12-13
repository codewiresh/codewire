//! Connection tasks that never hold a request's span (#3581).
//!
//! With hyper-util's `tracing` feature, which kube-client 3 turned on for the
//! whole workspace, `hyper_util::rt::TokioExecutor` spawns every future as
//! `tokio::spawn(fut.in_current_span())`, and hyper and tonic spawn each new
//! connection's driver through it. A request that opens a connection then
//! keeps its span, and every parent of that span, open for the connection's
//! whole life: for an HTTP/2 connection to the Kubernetes API that is until
//! the process exits, so the trace is never exported and the span chain stays
//! in memory. kube 4 no longer turns the feature on (#6488), but any
//! dependency can again, so [`DetachedExecutor`] still spawns without the span
//! and the kube client is still built on it.

#[cfg(feature = "kubernetes-identity")]
use crate::kube_api_dial::{PreferredApiServers, PreferredDialer};

/// A hyper and tonic executor whose tasks start with no current span.
#[derive(Clone, Copy, Debug, Default)]
pub struct DetachedExecutor;

impl<F> hyper::rt::Executor<F> for DetachedExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

/// A Kubernetes client built like `kube::Client::try_from(config)`, with the
/// same connector, timeouts, base URI, auth, extra headers and request span,
/// except that its connections run on [`DetachedExecutor`]. Proxies are
/// refused, as this build of kube refuses them (no `http-proxy` or `socks5`).
/// Exec-plugin client certificates' expiry is not tracked; in-cluster and
/// token kubeconfigs have none.
#[cfg(feature = "kubernetes-identity")]
pub fn kube_client(config: kube::Config) -> kube::Result<kube::Client> {
    kube_client_dialing(config, PreferredDialer::new(PreferredApiServers::default()))
}

/// [`kube_client`] for the ambient configuration whose new connections prefer
/// the near API servers (`crate::kube_api_dial`). With none named it is
/// [`kube_client_default`].
#[cfg(feature = "kubernetes-identity")]
pub async fn kube_client_default_preferring(
    preferred: PreferredApiServers,
) -> kube::Result<kube::Client> {
    let config = kube::Config::infer()
        .await
        .map_err(kube::Error::InferConfig)?;
    if preferred.is_empty() {
        return kube_client(config);
    }
    let dialer = PreferredDialer::new(preferred);
    let client = kube_client_dialing(config, dialer.clone())?;
    tokio::spawn(dialer.keep_ready(client.clone()));
    Ok(client)
}

#[cfg(feature = "kubernetes-identity")]
#[derive(Clone, Copy, Debug)]
struct KubeTransportKeepAlive {
    connect_timeout: std::time::Duration,
    pool_idle_timeout: std::time::Duration,
    http2_interval: Option<std::time::Duration>,
    http2_timeout: std::time::Duration,
    tcp_idle: std::time::Duration,
    tcp_interval: std::time::Duration,
    tcp_retries: u32,
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    tcp_user_timeout: std::time::Duration,
}

#[cfg(feature = "kubernetes-identity")]
impl Default for KubeTransportKeepAlive {
    fn default() -> Self {
        use std::time::Duration;
        Self {
            // Bound each individual TCP connect attempt so a powered-off
            // control-plane node still listed in `default/endpoints/kubernetes`
            // fails over within `TokenRequest` and readiness budgets (#7481).
            connect_timeout: Duration::from_secs(2),
            pool_idle_timeout: Duration::from_secs(30),
            // Detect a blackholed HTTP/2 peer within 15 s (interval + timeout),
            // under the 20 s readiness deadline (#7481).
            http2_interval: Some(Duration::from_secs(10)),
            http2_timeout: Duration::from_secs(5),
            tcp_idle: Duration::from_secs(15),
            tcp_interval: Duration::from_secs(5),
            tcp_retries: 3,
            // kube-client negotiates HTTP/1.1 (`enable_http1`) with no read
            // timeout so `exec` and `portforward` upgrades stay open while idle;
            // `TCP_USER_TIMEOUT` aborts sockets whose transmitted bytes or
            // keepalive probes go unacknowledged by a blackholed peer (#7481).
            #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
            tcp_user_timeout: Duration::from_secs(15),
        }
    }
}

#[cfg(feature = "kubernetes-identity")]
pub(crate) fn kube_client_dialing(
    config: kube::Config,
    dialer: PreferredDialer,
) -> kube::Result<kube::Client> {
    kube_client_dialing_with(config, dialer, KubeTransportKeepAlive::default(), false)
}

#[cfg(feature = "kubernetes-identity")]
fn kube_client_dialing_with(
    mut config: kube::Config,
    dialer: PreferredDialer,
    keep_alive: KubeTransportKeepAlive,
    http2_only: bool,
) -> kube::Result<kube::Client> {
    use std::time::Duration;

    use http::{Request, Response, header::HeaderMap};
    use hyper::body::Incoming;
    use hyper_util::client::legacy::connect::HttpConnector;
    use hyper_util::rt::TokioTimer;
    use kube::client::{Body, ClientBuilder, ConfigExt as _, DynBody};
    use tower::{BoxError, ServiceBuilder, ServiceExt as _};
    use tower_http::{ServiceExt as _, classify::ServerErrorsFailureClass, trace::TraceLayer};
    use tracing::Span;

    if let Some(proxy_url) = config.proxy_url.clone() {
        return Err(kube::Error::ProxyProtocolDisabled {
            proxy_url,
            protocol_feature: "kube/http-proxy",
        });
    }

    // A preferred server is connected to by its address, so TLS must verify
    // the Service's name, not that address (#2238).
    if !dialer.is_empty() && config.tls_server_name.is_none() {
        config.tls_server_name = config.cluster_url.host().map(str::to_owned);
    }
    let default_ns = config.default_namespace.clone();
    let auth_layer = config.auth_layer()?;

    let per_dial_timeout = config
        .connect_timeout
        .map_or(keep_alive.connect_timeout, |timeout| {
            timeout.min(keep_alive.connect_timeout)
        });
    let mut http = HttpConnector::new();
    http.enforce_http(false);
    http.set_nodelay(true);
    http.set_connect_timeout(Some(per_dial_timeout));
    http.set_keepalive(Some(keep_alive.tcp_idle));
    http.set_keepalive_interval(Some(keep_alive.tcp_interval));
    http.set_keepalive_retries(Some(keep_alive.tcp_retries));
    #[cfg(any(target_os = "android", target_os = "fuchsia", target_os = "linux"))]
    http.set_tcp_user_timeout(Some(keep_alive.tcp_user_timeout));
    let https = config.rustls_https_connector_with_connector(http)?;
    let mut connector = hyper_timeout::TimeoutConnector::new(dialer.wrap(https));
    // `PreferredDialer` bounds every individual TCP+TLS dial (preferred and
    // Service retries); honor an explicit caller `config.connect_timeout` only
    // when one was configured on `kube::Config`.
    connector.set_connect_timeout(config.connect_timeout);
    connector.set_read_timeout(config.read_timeout);
    connector.set_write_timeout(config.write_timeout);
    let mut builder = hyper_util::client::legacy::Builder::new(DetachedExecutor);
    builder
        .timer(TokioTimer::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(keep_alive.pool_idle_timeout)
        .http2_only(http2_only);
    if let Some(interval) = keep_alive.http2_interval {
        builder
            .http2_keep_alive_interval(Some(interval))
            .http2_keep_alive_timeout(keep_alive.http2_timeout)
            .http2_keep_alive_while_idle(true);
    }
    let client: hyper_util::client::legacy::Client<_, Body> = builder.build(connector);

    let service = ServiceBuilder::new()
        .layer(config.base_uri_layer())
        .option_layer(auth_layer)
        .layer(config.extra_headers_layer()?)
        .layer(
            // The same request span as kube's own stack, so the exported
            // `HTTP` child spans are unchanged.
            TraceLayer::new_for_http()
                .make_span_with(|req: &Request<Body>| {
                    tracing::debug_span!(
                        target: "kube_client::client::builder",
                        "HTTP",
                        http.method = %req.method(),
                        http.url = %req.uri(),
                        http.status_code = tracing::field::Empty,
                        otel.name = req.extensions().get::<&'static str>().unwrap_or(&"HTTP"),
                        otel.kind = "client",
                        otel.status_code = tracing::field::Empty,
                    )
                })
                .on_request(|_req: &Request<Body>, _span: &Span| {})
                .on_response(
                    |res: &Response<Incoming>, _latency: Duration, span: &Span| {
                        let status = res.status();
                        span.record("http.status_code", status.as_u16());
                        if status.is_client_error() || status.is_server_error() {
                            span.record("otel.status_code", "ERROR");
                        }
                    },
                )
                .on_body_chunk(())
                .on_eos(|_: Option<&HeaderMap>, _duration: Duration, _span: &Span| {})
                .on_failure(
                    |class: ServerErrorsFailureClass, _latency: Duration, span: &Span| {
                        span.record("otel.status_code", "ERROR");
                        if let ServerErrorsFailureClass::StatusCode(status) = class {
                            span.record("http.status_code", status.as_u16());
                        }
                    },
                ),
        )
        .map_err(BoxError::from)
        .service(client);

    Ok(ClientBuilder::new(
        service
            .map_response_body(|body| {
                Box::new(http_body_util::BodyExt::map_err(body, BoxError::from)) as Box<DynBody>
            })
            .boxed(),
        default_ns,
    )
    .build())
}

/// [`kube_client`] for the ambient configuration (in-cluster, then
/// `KUBECONFIG`), as `kube::Client::try_default()` infers it.
#[cfg(feature = "kubernetes-identity")]
pub async fn kube_client_default() -> kube::Result<kube::Client> {
    kube_client(
        kube::Config::infer()
            .await
            .map_err(kube::Error::InferConfig)?,
    )
}

/// Run `fut` in a task with no current span and await it. For a client
/// with no executor hook (the Temporal SDK's tonic channel): a connection it
/// opens or reopens inside `fut` then holds no caller span. The caller keeps
/// its own span around the await, and anything that must join its trace
/// carries the context explicitly ([`crate::obs::TraceContext`]).
pub async fn detached<F>(fut: F) -> F::Output
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    match tokio::spawn(fut).await {
        Ok(output) => output,
        Err(error) if error.is_panic() => std::panic::resume_unwind(error.into_panic()),
        Err(error) => panic!("detached task cancelled: {error}"),
    }
}

#[cfg(test)]
mod tests;
