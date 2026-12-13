//! The host agent's tunnels (#3609, slices 2 and 3b, design §5.3).
//!
//! - `HOST_TUNNEL_KIND_DAEMON_GRPC`: reaches the running VM's guest daemon as
//!   `cw --local` does, over its hybrid vsock socket, sending the running
//!   generation's daemon capability in `ready` (held in memory wiped on drop).
//! - `HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE` (capability 4): serves
//!   `HostCredentialTunnelService` in-process over the tunnel byte stream with
//!   an empty `ready.daemon_capability`, bridging orchestration's credential
//!   relay to the guest daemon and local TLS front door without sending any
//!   local capability or pairing secret off the host.

use std::path::Path;

use codewire_client::hosts::{
    HostAgentClient, HostOpenTunnel, HostOperationFailure, HostTunnel, HostTunnelKind,
};
use codewire_local_vmm::control::v1 as local;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tonic::Code;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::credential_bridge::{self, PreparedCredentialBridge};
use super::operations::Placement;
use super::*;

/// The largest data frame sent to the control plane.
const MAX_FRAME_BYTES: usize = 32 * 1024;
const CREDENTIAL_BRIDGE_DUPLEX_BYTES: usize = 64 * 1024;

fn failure(code: &str, message: impl Into<String>) -> HostOperationFailure {
    HostOperationFailure {
        code: code.to_owned(),
        message: message.into(),
        ..Default::default()
    }
}

enum ReachedTunnel {
    Daemon {
        socket: UnixStream,
        capability: Zeroizing<String>,
    },
    CredentialBridge(PreparedCredentialBridge),
}

/// Opens the tunnel `request` asks for and carries it to its end.
pub(super) async fn serve(
    agent: HostAgentClient,
    host_id: String,
    key: Arc<SigningKey>,
    placement: Placement,
    request: HostOpenTunnel,
) {
    let sign = |statement: &[u8]| key.sign(statement).to_bytes().to_vec();
    let mut tunnel = match agent.open_tunnel(&host_id, &request, sign).await {
        Ok(tunnel) => tunnel,
        Err(error) => {
            eprintln!(
                "tunnel {}: could not open: {}",
                request.tunnel_id,
                error.message()
            );
            return;
        }
    };
    let reached = match reach(&request, &placement).await {
        Ok(reached) => reached,
        Err(failure) => {
            // The control plane hears why, if it is still there to hear.
            let _ = tunnel.failed(failure).await;
            return;
        }
    };
    match reached {
        ReachedTunnel::Daemon { socket, capability } => {
            if tunnel.ready(&capability).await.is_err() {
                return;
            }
            drop(capability);
            pump(socket, tunnel).await;
        }
        ReachedTunnel::CredentialBridge(prepared) => {
            if tunnel.ready("").await.is_err() {
                return;
            }
            let (server_io, bridge_io) = tokio::io::duplex(CREDENTIAL_BRIDGE_DUPLEX_BYTES);
            tokio::select! {
                () = credential_bridge::serve_stream(prepared, server_io) => {}
                () = pump(bridge_io, tunnel) => {}
            }
        }
    }
}

async fn reach(
    request: &HostOpenTunnel,
    placement: &Placement,
) -> Result<ReachedTunnel, HostOperationFailure> {
    match request.kind.as_known() {
        Some(HostTunnelKind::HOST_TUNNEL_KIND_DAEMON_GRPC) => {
            reach_daemon(request, placement).await
        }
        Some(HostTunnelKind::HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE) => {
            reach_credential_bridge(request, placement).await
        }
        _ => Err(failure(
            "unsupported_tunnel",
            "this host does not support that tunnel kind",
        )),
    }
}

fn parse_tunnel_environment_id(raw: &str) -> Result<Uuid, HostOperationFailure> {
    Uuid::parse_str(raw)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or_else(|| failure("invalid_tunnel", "the environment ID is not a valid UUID"))
}

fn check_environment_fence(
    request: &HostOpenTunnel,
    environment: &local::Environment,
    allow_starting: bool,
) -> Result<Uuid, HostOperationFailure> {
    let local_id = Uuid::parse_str(&request.local_environment_id)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or_else(|| {
            failure(
                "invalid_tunnel",
                "the local environment ID is not a valid UUID",
            )
        })?;
    if request.generation == 0 {
        return Err(failure(
            "invalid_tunnel",
            "the environment generation must be positive",
        ));
    }
    if environment.id != request.local_environment_id {
        return Err(failure(
            "environment_mismatch",
            "this host's environment of that name is a different one",
        ));
    }
    if environment.generation != request.generation {
        return Err(failure(
            "stale_generation",
            format!(
                "expected generation {}, the host has {}",
                request.generation, environment.generation
            ),
        ));
    }
    let state = local::EnvironmentState::try_from(environment.state).ok();
    let runnable = match state {
        Some(local::EnvironmentState::Running) => true,
        Some(local::EnvironmentState::Starting) => allow_starting,
        _ => false,
    };
    if !runnable {
        return Err(failure("not_running", "the environment is not running"));
    }
    Ok(local_id)
}

/// The daemon of the environment `request` names, when it is the one the
/// control plane last saw: the same VM, at the same generation, running.
async fn reach_daemon(
    request: &HostOpenTunnel,
    placement: &Placement,
) -> Result<ReachedTunnel, HostOperationFailure> {
    let environment_id = parse_tunnel_environment_id(&request.environment_id)?;
    let name = placement.vm_name(environment_id);
    let mut client = super::super::native::native_client()
        .await
        .map_err(|error| failure("supervisor_unavailable", format!("{error:#}")))?;
    let environment = client
        .get(&name)
        .await
        .map_err(|status| failure("environment_absent", status.message()))?;
    check_environment_fence(request, &environment, false)?;
    let access = client
        .daemon_access(&name)
        .await
        .map_err(|status| failure("daemon_unreachable", status.message()))?;
    let capability = Zeroizing::new(access.generation_capability);
    let socket = codewire_local_vmm::hybrid_vsock::connect_hybrid_vsock(
        Path::new(&access.hybrid_socket),
        access.guest_port,
    )
    .await
    .map_err(|error| failure("daemon_unreachable", error.to_string()))?;
    Ok(ReachedTunnel::Daemon { socket, capability })
}

/// The live generation's credential-bridge endpoints (`Starting` or `Running`),
/// verified against `(local_environment_id, generation)`.
async fn reach_credential_bridge(
    request: &HostOpenTunnel,
    placement: &Placement,
) -> Result<ReachedTunnel, HostOperationFailure> {
    let environment_id = parse_tunnel_environment_id(&request.environment_id)?;
    let name = placement.vm_name(environment_id);
    let mut client = super::super::native::native_client()
        .await
        .map_err(|error| failure("supervisor_unavailable", format!("{error:#}")))?;
    let environment = client
        .get(&name)
        .await
        .map_err(|status| failure("environment_absent", status.message()))?;
    let local_id = check_environment_fence(request, &environment, true)?;
    let access = client
        .credential_bridge_access(&name, local_id, request.generation)
        .await
        .map_err(|status| {
            let code = if status.code() == Code::Unimplemented {
                "supervisor_outdated"
            } else {
                "credential_bridge_unreachable"
            };
            failure(code, status.message())
        })?;
    let prepared = PreparedCredentialBridge::from_access(local_id, request.generation, access)
        .map_err(|reason| failure("credential_bridge_unreachable", reason))?;
    Ok(ReachedTunnel::CredentialBridge(prepared))
}

/// Carries bytes between the local stream and the control plane until either
/// ends.
async fn pump<S>(stream: S, mut tunnel: HostTunnel)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut from_stream, mut to_stream) = tokio::io::split(stream);
    let mut buffer = vec![0; MAX_FRAME_BYTES];
    let mut stream_open = true;
    loop {
        tokio::select! {
            read = from_stream.read(&mut buffer), if stream_open => match read {
                Ok(0) | Err(_) => {
                    // The local side ended; the control plane still sends until
                    // it ends its own.
                    stream_open = false;
                    tunnel.close_send();
                }
                Ok(read) => {
                    if tunnel.send(buffer[..read].to_vec()).await.is_err() {
                        return;
                    }
                }
            },
            received = tunnel.receive() => match received {
                Ok(Some(bytes)) => {
                    if to_stream.write_all(&bytes).await.is_err() {
                        return;
                    }
                }
                Ok(None) | Err(_) => {
                    // Signal EOF to any in-process server reading `to_stream`.
                    let _ = to_stream.shutdown().await;
                    return;
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_request(kind: HostTunnelKind) -> HostOpenTunnel {
        HostOpenTunnel {
            tunnel_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            environment_id: "22222222-2222-4222-8222-222222222222".to_owned(),
            local_environment_id: "33333333-3333-4333-8333-333333333333".to_owned(),
            generation: 2,
            nonce: vec![7; 32],
            kind: kind.into(),
            ..Default::default()
        }
    }

    fn sample_environment(state: local::EnvironmentState) -> local::Environment {
        local::Environment {
            id: "33333333-3333-4333-8333-333333333333".to_owned(),
            generation: 2,
            state: state as i32,
            ..Default::default()
        }
    }

    #[test]
    fn tunnel_fence_admits_starting_only_for_credential_bridge() {
        let cred_req = sample_request(HostTunnelKind::HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE);
        let starting = sample_environment(local::EnvironmentState::Starting);
        let running = sample_environment(local::EnvironmentState::Running);
        let stopped = sample_environment(local::EnvironmentState::Stopped);

        assert_eq!(
            check_environment_fence(&cred_req, &starting, true).unwrap(),
            Uuid::parse_str("33333333-3333-4333-8333-333333333333").unwrap()
        );
        assert!(check_environment_fence(&cred_req, &running, true).is_ok());
        assert_eq!(
            check_environment_fence(&cred_req, &stopped, true)
                .unwrap_err()
                .code,
            "not_running"
        );

        let daemon_req = sample_request(HostTunnelKind::HOST_TUNNEL_KIND_DAEMON_GRPC);
        assert_eq!(
            check_environment_fence(&daemon_req, &starting, false)
                .unwrap_err()
                .code,
            "not_running"
        );
        assert!(check_environment_fence(&daemon_req, &running, false).is_ok());
    }

    #[test]
    fn tunnel_fence_rejects_mismatched_identity_or_stale_generation() {
        let req = sample_request(HostTunnelKind::HOST_TUNNEL_KIND_CREDENTIAL_BRIDGE);
        let mut wrong_id = sample_environment(local::EnvironmentState::Running);
        wrong_id.id = "44444444-4444-4444-8444-444444444444".to_owned();
        assert_eq!(
            check_environment_fence(&req, &wrong_id, true)
                .unwrap_err()
                .code,
            "environment_mismatch"
        );

        let mut stale = sample_environment(local::EnvironmentState::Running);
        stale.generation = 3;
        assert_eq!(
            check_environment_fence(&req, &stale, true)
                .unwrap_err()
                .code,
            "stale_generation"
        );

        let mut zero_gen = req.clone();
        zero_gen.generation = 0;
        assert_eq!(
            check_environment_fence(
                &zero_gen,
                &sample_environment(local::EnvironmentState::Running),
                true,
            )
            .unwrap_err()
            .code,
            "invalid_tunnel"
        );
        assert_eq!(
            parse_tunnel_environment_id("00000000-0000-0000-0000-000000000000")
                .unwrap_err()
                .code,
            "invalid_tunnel"
        );
    }
}
