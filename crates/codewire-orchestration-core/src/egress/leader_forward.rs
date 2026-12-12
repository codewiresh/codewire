//! Standby-to-leader forwarding for leader-only credential-relay RPCs
//! (`EgressService.SignInterceptionLeaves` and `EgressService.FrontDoorSession`).
//!
//! `credential_relay_loop` runs only on the leader orchestration Pod that holds
//! the Postgres advisory lock, so `FrontDoorEpochs` lives in memory only on the
//! leader. When `codewire-orchestration` runs with `replicas >= 2`, `cw-egress`
//! requests hitting a standby Pod are verified locally first (TokenReview +
//! node ownership + live binding) and then transparently forwarded over the
//! internal TLS listener (`:8088`, verified against orchestration's internal
//! issuing CA and Service SAN) to the active leader Pod IP recorded in
//! `orchestration_leader`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, HeaderValue};
use codewire_proto::codewire::internal::v1::__buffa::oneof::front_door_session_request::Frame as RequestFrame;
use codewire_proto::codewire::internal::v1::{
    EgressServiceClient, FrontDoorSessionOpen, FrontDoorSessionRequest, FrontDoorSessionResponse,
    SignInterceptionLeavesRequest, SignInterceptionLeavesResponse,
};
use codewire_tls::ConnectOriginTransport;
use connectrpc::client::{CallOptions, ClientConfig};
use connectrpc::{
    ConnectError, ErrorCode, InboundStream, RequestContext, ServiceResult, ServiceStream,
};
use futures::StreamExt as _;
use sqlx::PgPool;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;

/// Internal hop-guard header preventing a forwarded call from ever being
/// forwarded a second time (even during a split-second leader handoff).
pub(super) const LEADER_FORWARDED_HEADER: &str = "x-codewire-leader-forwarded";

const SIGN_FORWARD_TIMEOUT: Duration = Duration::from_secs(20);
const SESSION_FORWARD_TIMEOUT: Duration = Duration::from_secs(3600);
const POD_IP_ENV: &str = "POD_IP";
const INTERNAL_TLS_CERT_FILE_ENV: &str = "ORCHESTRATION_INTERNAL_TLS_CERT_FILE";
const INTERNAL_TLS_ROOTS_FILE_ENV: &str = "ORCHESTRATION_INTERNAL_TLS_ROOTS_FILE";

/// Standby-to-leader forwarder for leader-only `EgressService` methods.
#[derive(Clone, Debug)]
pub struct LeaderForwarder {
    pool: PgPool,
    self_pod_ip: IpAddr,
    server_namespace: String,
    internal_ca_path: PathBuf,
}

impl LeaderForwarder {
    /// Construct from process environment (`POD_IP` and internal CA roots from
    /// `ORCHESTRATION_INTERNAL_TLS_ROOTS_FILE`, falling back to `ca.crt` beside
    /// `ORCHESTRATION_INTERNAL_TLS_CERT_FILE`). Returns `None` outside a
    /// cluster (or when either value is absent/invalid), leaving single-replica
    /// and local runs completely unchanged.
    pub fn from_env(pool: PgPool, server_namespace: String) -> Option<Self> {
        let pod_ip = parse_pod_ip(std::env::var(POD_IP_ENV).ok().as_deref())?;
        let roots_file = std::env::var(INTERNAL_TLS_ROOTS_FILE_ENV).ok();
        let cert_file = std::env::var(INTERNAL_TLS_CERT_FILE_ENV).ok();
        let ca_path = resolve_internal_ca_path(roots_file.as_deref(), cert_file.as_deref())?;
        if server_namespace.trim().is_empty() {
            return None;
        }
        Some(Self {
            pool,
            self_pod_ip: pod_ip,
            server_namespace,
            internal_ca_path: ca_path,
        })
    }

    /// Look up the active leader Pod's `(ip, internal_port)` when this call has
    /// not already been forwarded and the active leader is a distinct Pod.
    pub(super) async fn resolve_remote_leader_for(
        &self,
        ctx: &RequestContext,
    ) -> Option<(IpAddr, u16)> {
        if is_forwarded(ctx) {
            return None;
        }
        let row: Option<(String, i32)> = sqlx::query_as(
            "SELECT pod_ip, internal_port FROM orchestration_leader WHERE singleton = TRUE",
        )
        .fetch_optional(&self.pool)
        .await
        .ok()?;
        let (ip_raw, port_raw) = row?;
        remote_leader_endpoint(self.self_pod_ip, &ip_raw, port_raw)
    }

    fn client_for(
        &self,
        leader_ip: IpAddr,
        leader_port: u16,
        timeout: Duration,
    ) -> Result<EgressServiceClient<ConnectOriginTransport>, ConnectError> {
        let origin = internal_origin(&self.server_namespace, leader_port);
        let uri = origin
            .parse()
            .map_err(|_| ConnectError::unavailable("invalid leader internal origin"))?;
        let transport = ConnectOriginTransport::for_origin(&origin, &self.internal_ca_path)
            .map_err(|_| ConnectError::unavailable("leader internal TLS roots unavailable"))?
            .dialing(leader_ip);
        let config = ClientConfig::new(uri).with_default_timeout(timeout);
        Ok(EgressServiceClient::new(transport, config))
    }

    fn forwarded_options(
        &self,
        ctx: &RequestContext,
        timeout: Duration,
    ) -> Result<CallOptions, ConnectError> {
        let auth = ctx
            .headers()
            .get(AUTHORIZATION)
            .cloned()
            .ok_or_else(|| ConnectError::unauthenticated("missing authorization header"))?;
        let mut options = CallOptions::default()
            .with_timeout(timeout)
            .try_with_header(AUTHORIZATION, auth)
            .map_err(|_| ConnectError::unavailable("cannot forward authorization header"))?
            .try_with_header(LEADER_FORWARDED_HEADER, HeaderValue::from_static("1"))
            .map_err(|_| ConnectError::unavailable("cannot set leader forward hop header"))?;
        let mut trace_headers = HeaderMap::new();
        codewire_server_core::obs::inject_http_headers(&mut trace_headers);
        for (name, value) in &trace_headers {
            if let Ok(updated) = options.clone().try_with_header(name.clone(), value.clone()) {
                options = updated;
            }
        }
        Ok(options)
    }

    /// Forward `SignInterceptionLeaves` to the remote leader if one exists.
    /// Returns `None` when this Pod is the leader, the call was already
    /// forwarded, or no distinct leader is registered.
    pub(super) async fn try_forward_sign_leaves(
        &self,
        ctx: &RequestContext,
        pod_uid: &str,
        pod_name: &str,
        leaf_public_key: &[u8],
    ) -> Option<Result<SignInterceptionLeavesResponse, ConnectError>> {
        let (leader_ip, leader_port) = self.resolve_remote_leader_for(ctx).await?;
        let client = match self.client_for(leader_ip, leader_port, SIGN_FORWARD_TIMEOUT) {
            Ok(client) => client,
            Err(err) => return Some(Err(err)),
        };
        let options = match self.forwarded_options(ctx, SIGN_FORWARD_TIMEOUT) {
            Ok(options) => options,
            Err(err) => return Some(Err(err)),
        };
        let res = client
            .sign_interception_leaves_with_options(
                SignInterceptionLeavesRequest {
                    pod_uid: pod_uid.to_owned(),
                    pod_name: pod_name.to_owned(),
                    leaf_public_key: leaf_public_key.to_vec(),
                    ..Default::default()
                },
                options,
            )
            .await
            .map(|resp| resp.into_owned())
            .map_err(sanitize_forwarded_error);
        Some(res)
    }

    /// Forward `FrontDoorSession` to the already-resolved remote leader.
    /// Replays the already-consumed `Open` frame and bridges subsequent frames
    /// bidirectionally until the caller token expires, drain begins, or either
    /// side closes.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn forward_front_door_session(
        &self,
        ctx: &RequestContext,
        leader_ip: IpAddr,
        leader_port: u16,
        open: FrontDoorSessionOpen,
        mut requests: InboundStream<FrontDoorSessionRequest>,
        draining: CancellationToken,
        expires_at: tokio::time::Instant,
    ) -> ServiceResult<ServiceStream<FrontDoorSessionResponse>> {
        let client = self.client_for(leader_ip, leader_port, SESSION_FORWARD_TIMEOUT)?;
        let options = self.forwarded_options(ctx, SESSION_FORWARD_TIMEOUT)?;
        let upstream = client
            .front_door_session_with_options(options)
            .await
            .map_err(sanitize_forwarded_error)?;
        let (mut up_send, mut up_recv) = upstream.into_split();
        let open_req = FrontDoorSessionRequest {
            frame: Some(RequestFrame::Open(Box::new(open))),
            ..Default::default()
        };
        up_send
            .send(open_req)
            .await
            .map_err(sanitize_forwarded_error)?;

        let stop = draining.child_token();
        let stop_tx = stop.clone();
        tokio::spawn(async move {
            loop {
                let next = tokio::select! {
                    _ = stop_tx.cancelled() => break,
                    next = requests.next() => next,
                };
                match next {
                    Some(Ok(msg)) => {
                        if up_send.send(msg.to_owned_message()).await.is_err() {
                            break;
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
            up_send.close_send();
        });

        let (out_tx, out_rx) = mpsc::channel::<Result<FrontDoorSessionResponse, ConnectError>>(4);
        let stop_rx = stop.clone();
        tokio::spawn(async move {
            loop {
                let next = tokio::select! {
                    _ = stop_rx.cancelled() => break,
                    next = up_recv.message::<FrontDoorSessionResponse>() => next,
                };
                match next {
                    Ok(Some(msg)) => {
                        if out_tx.send(Ok(msg.to_owned_message())).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(err) => {
                        let _ = out_tx.send(Err(sanitize_forwarded_error(err))).await;
                        break;
                    }
                }
            }
            stop_rx.cancel();
        });

        let ends = stop.drop_guard();
        let stream = ReceiverStream::new(out_rx)
            .map(move |item| {
                let _ = &ends;
                item
            })
            .take_until(tokio::time::sleep_until(expires_at));
        connectrpc::Response::stream_ok(stream)
    }
}

pub(super) fn is_forwarded(ctx: &RequestContext) -> bool {
    is_forwarded_headers(ctx.headers())
}

fn is_forwarded_headers(headers: &HeaderMap) -> bool {
    headers.contains_key(LEADER_FORWARDED_HEADER)
}

fn parse_pod_ip(raw: Option<&str>) -> Option<IpAddr> {
    let ip: IpAddr = raw?.trim().parse().ok()?;
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return None;
    }
    Some(ip)
}

fn resolve_internal_ca_path(roots_file: Option<&str>, cert_file: Option<&str>) -> Option<PathBuf> {
    if let Some(trimmed) = roots_file.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(trimmed));
    }
    internal_ca_path_from_cert_file(cert_file?)
}

fn internal_ca_path_from_cert_file(cert_file: &str) -> Option<PathBuf> {
    let trimmed = cert_file.trim();
    if trimmed.is_empty() {
        return None;
    }
    Path::new(trimmed).parent().map(|dir| dir.join("ca.crt"))
}

fn remote_leader_endpoint(
    self_pod_ip: IpAddr,
    leader_ip_raw: &str,
    leader_port_raw: i32,
) -> Option<(IpAddr, u16)> {
    let leader_ip = parse_pod_ip(Some(leader_ip_raw))?;
    if leader_ip == self_pod_ip {
        return None;
    }
    let port = u16::try_from(leader_port_raw).ok().filter(|&p| p > 0)?;
    Some((leader_ip, port))
}

fn internal_origin(server_namespace: &str, port: u16) -> String {
    format!(
        "https://codewire-orchestration.{}.svc.cluster.local:{port}",
        server_namespace.trim()
    )
}

fn sanitize_forwarded_error(err: ConnectError) -> ConnectError {
    match err.code {
        ErrorCode::PermissionDenied => ConnectError::permission_denied("denied by leader"),
        ErrorCode::Unauthenticated => ConnectError::unauthenticated("unauthenticated at leader"),
        ErrorCode::InvalidArgument => ConnectError::invalid_argument("invalid request"),
        ErrorCode::FailedPrecondition => ConnectError::failed_precondition("failed precondition"),
        ErrorCode::Unimplemented => ConnectError::unimplemented("hosted interception is off"),
        _ => ConnectError::unavailable("credential relay leader is unavailable"),
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use super::*;

    #[test]
    fn remote_leader_endpoint_skips_self_and_invalid_values() {
        let self_ip = IpAddr::V4(Ipv4Addr::new(10, 42, 0, 10));
        assert_eq!(remote_leader_endpoint(self_ip, "10.42.0.10", 8088), None);
        assert_eq!(remote_leader_endpoint(self_ip, "0.0.0.0", 8088), None);
        assert_eq!(remote_leader_endpoint(self_ip, "127.0.0.1", 8088), None);
        assert_eq!(remote_leader_endpoint(self_ip, "::1", 8088), None);
        assert_eq!(remote_leader_endpoint(self_ip, "not-an-ip", 8088), None);
        assert_eq!(remote_leader_endpoint(self_ip, "10.42.0.11", 0), None);
        assert_eq!(remote_leader_endpoint(self_ip, "10.42.0.11", 70000), None);
        assert_eq!(
            remote_leader_endpoint(self_ip, "10.42.0.11", 8088),
            Some((IpAddr::V4(Ipv4Addr::new(10, 42, 0, 11)), 8088))
        );
    }

    #[test]
    fn internal_origin_and_ca_path_match_orchestration_tls_layout() {
        assert_eq!(
            internal_origin("prod", 8088),
            "https://codewire-orchestration.prod.svc.cluster.local:8088"
        );
        assert_eq!(
            internal_ca_path_from_cert_file("/run/codewire-orchestration-internal-tls/tls.crt"),
            Some(PathBuf::from(
                "/run/codewire-orchestration-internal-tls/ca.crt"
            ))
        );
        assert_eq!(
            resolve_internal_ca_path(
                Some("/run/codewire-orchestration-internal-roots/ca.crt"),
                Some("/run/codewire-orchestration-internal-tls/tls.crt"),
            ),
            Some(PathBuf::from(
                "/run/codewire-orchestration-internal-roots/ca.crt"
            ))
        );
        assert_eq!(
            resolve_internal_ca_path(
                Some("  "),
                Some("/run/codewire-orchestration-internal-tls/tls.crt"),
            ),
            Some(PathBuf::from(
                "/run/codewire-orchestration-internal-tls/ca.crt"
            ))
        );
        assert_eq!(internal_ca_path_from_cert_file("   "), None);
    }

    #[test]
    fn forwarded_header_prevents_recursive_loops() {
        let mut headers = HeaderMap::new();
        assert!(!is_forwarded_headers(&headers));
        headers.insert(LEADER_FORWARDED_HEADER, HeaderValue::from_static("1"));
        assert!(is_forwarded_headers(&headers));
    }
}
