use std::net::{IpAddr, Ipv6Addr, SocketAddrV4};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::SystemTime;

use axum::Router;
use codewire_local_vmm::pod_runtime::{HostedPaths, bind_exclusive_udp_at};
use codewire_proto::codewire::internal::v1::{
    AllocatePeerRelayRequest, AllocatePeerRelayResponse, BindWorkspaceRequest,
    BindWorkspaceResponse, IssueIdentityTokenRequest, IssueIdentityTokenResponse,
    IssueMeshEnrollmentRequest, IssueMeshEnrollmentResponse, RecordHostKeyRequest,
    RecordHostKeyResponse, RefreshAccessRequest, RefreshAccessResponse,
    ReportMeshAttachmentRequest, ReportMeshAttachmentResponse, ReportWakeRequest,
    ReportWakeResponse, WorkspaceAccess, WorkspaceBindingService,
};
use codewire_tailnet::conn::{Conn, Options as ConnOptions, PeerTransport, Transport, WgDatagram};
use codewire_tailnet::derp::NodePublic as DerpPublic;
use codewire_tailnet::direct_udp::{self, Options as DirectUdpOptions};
use codewire_tailnet::disco::DiscoPrivate;
use codewire_tailnet::node::{AddrPort, DiscoPublic, Node, NodePublic, Prefix};
use codewire_tailnet::wg::{PublicKey, StaticSecret};
use codewire_tls::test_support::SyntheticPki;
use connectrpc::{ConnectError, RequestContext, ServiceRequest, ServiceResult};
use rand::rngs::OsRng;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::UnixStream;
use tokio::sync::{Notify, mpsc};

use super::*;

const POD_TAILNET_IP: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 1);
const CLIENT_TAILNET_IP: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 2);
const SYNTHETIC_POD_UID: &str = "7e7b20f6-0bd2-4f11-8b16-9c239851eb52";
const SYNTHETIC_ENV_ID: &str = "550e8400-e29b-41d4-a716-446655440000";
const SYNTHETIC_PROJECTED_TOKEN: &str = "synthetic.projected.workspace-binding";
const SYNTHETIC_PEER_TOKEN: &str = "synthetic.peer.token";
const HANG_GUARD: Duration = Duration::from_secs(30);

struct CountingBindService {
    bind_calls: Arc<AtomicUsize>,
    waits: Arc<Mutex<Vec<u32>>>,
}

#[allow(refining_impl_trait)]
impl WorkspaceBindingService for CountingBindService {
    async fn bind_workspace(
        &self,
        _ctx: RequestContext,
        request: ServiceRequest<'_, BindWorkspaceRequest>,
    ) -> ServiceResult<BindWorkspaceResponse> {
        self.bind_calls.fetch_add(1, Ordering::SeqCst);
        self.waits.lock().unwrap().push(request.wait_seconds);
        let expires = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 600;
        connectrpc::Response::ok(BindWorkspaceResponse {
            environment_id: SYNTHETIC_ENV_ID.into(),
            pod_uid: SYNTHETIC_POD_UID.into(),
            operation_generation: 3,
            daemon_credential: "synthetic-daemon-credential".into(),
            managed_credential_clients: "v1:none".into(),
            access: ::buffa::MessageField::some(WorkspaceAccess {
                peer_token: SYNTHETIC_PEER_TOKEN.into(),
                peer_token_expires_at: i64::try_from(expires).unwrap(),
                operation_generation: 3,
                coordinator_url: "https://codewire.test".into(),
                direct_udp_endpoints: vec!["203.0.113.7:41641".into()],
                peer_relay_endpoints: vec!["relay.codewire.test:41641".into()],
                ..Default::default()
            }),
            working_directory: "/workspace/app".into(),
            ..Default::default()
        })
    }

    async fn refresh_access(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, RefreshAccessRequest>,
    ) -> ServiceResult<RefreshAccessResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn record_host_key(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, RecordHostKeyRequest>,
    ) -> ServiceResult<RecordHostKeyResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn allocate_peer_relay(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, AllocatePeerRelayRequest>,
    ) -> ServiceResult<AllocatePeerRelayResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn issue_mesh_enrollment(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, IssueMeshEnrollmentRequest>,
    ) -> ServiceResult<IssueMeshEnrollmentResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn report_mesh_attachment(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, ReportMeshAttachmentRequest>,
    ) -> ServiceResult<ReportMeshAttachmentResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn report_wake(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, ReportWakeRequest>,
    ) -> ServiceResult<ReportWakeResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn issue_identity_token(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<'_, IssueIdentityTokenRequest>,
    ) -> ServiceResult<IssueIdentityTokenResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn report_tailscale_status(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::ReportTailscaleStatusRequest,
        >,
    ) -> ServiceResult<codewire_proto::codewire::internal::v1::ReportTailscaleStatusResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn issue_sandbox_api_token(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::IssueSandboxApiTokenRequest,
        >,
    ) -> ServiceResult<codewire_proto::codewire::internal::v1::IssueSandboxApiTokenResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn deliver_mesh_reply(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::DeliverMeshReplyRequest,
        >,
    ) -> ServiceResult<codewire_proto::codewire::internal::v1::DeliverMeshReplyResponse> {
        Err(ConnectError::unimplemented("unused in test"))
    }

    async fn record_confidential_attestation(
        &self,
        _ctx: RequestContext,
        _request: ServiceRequest<
            '_,
            codewire_proto::codewire::internal::v1::RecordConfidentialAttestationRequest,
        >,
    ) -> ServiceResult<codewire_proto::codewire::internal::v1::RecordConfidentialAttestationResponse>
    {
        Err(ConnectError::unimplemented("unused in test"))
    }
}

fn temp_hosted_paths(dir: &std::path::Path, pki: &SyntheticPki) -> HostedPaths {
    let roots_dir = dir.join("codewire-orchestration-internal-roots");
    std::fs::create_dir(&roots_dir).unwrap();
    std::fs::create_dir(roots_dir.join("..data")).unwrap();
    std::fs::copy(&pki.roots, roots_dir.join("ca.crt")).unwrap();
    let token_path = dir.join("token");
    std::fs::write(&token_path, SYNTHETIC_PROJECTED_TOKEN).unwrap();
    let api_proxy_token_path = dir.join("sandbox-api-proxy-token");
    std::fs::write(&api_proxy_token_path, SYNTHETIC_PROJECTED_TOKEN).unwrap();
    HostedPaths {
        binding_tls_roots: roots_dir,
        coordinator_extra_roots: dir.join("coordinator-extra-roots"),
        binding_token: token_path,
        sandbox_api_proxy_token: api_proxy_token_path,
        credential_token: dir.join("absent-credential-token"),
        egress_token: dir.join("absent-egress-token"),
    }
}

#[tokio::test]
async fn binding_client_from_hosted_paths_reads_ca_crt_inside_roots_directory() {
    let bind_calls = Arc::new(AtomicUsize::new(0));
    let waits = Arc::new(Mutex::new(Vec::new()));
    let service = Arc::new(CountingBindService {
        bind_calls: Arc::clone(&bind_calls),
        waits: Arc::clone(&waits),
    });
    let app = Router::new().fallback_service(
        connectrpc::Router::new()
            .add_service(service)
            .into_axum_service(),
    );
    let pki = SyntheticPki::new("localhost");
    let address = pki.serve(app).await;
    let url = format!("https://localhost:{}", address.port());

    let dir = tempfile::tempdir().unwrap();
    let hosted_paths = temp_hosted_paths(dir.path(), &pki);
    assert!(hosted_paths.binding_tls_roots.is_dir());
    assert!(hosted_paths.binding_tls_roots.join("ca.crt").is_file());

    let client =
        build_binding_client(&url, &hosted_paths, &hosted_paths.binding_token, None).unwrap();
    let (env_id, grant) = client
        .fetch_bound_access(SYNTHETIC_POD_UID)
        .await
        .expect("fetch_bound_access must load roots_dir/ca.crt rather than EISDIR on roots_dir");
    assert_eq!(env_id.to_string(), SYNTHETIC_ENV_ID);
    assert!(grant.is_some());
    assert_eq!(bind_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn wait_for_bound_access_makes_zero_rpcs_before_notify_and_fetches_immediately_on_notify() {
    let bind_calls = Arc::new(AtomicUsize::new(0));
    let waits = Arc::new(Mutex::new(Vec::new()));
    let service = Arc::new(CountingBindService {
        bind_calls: Arc::clone(&bind_calls),
        waits: Arc::clone(&waits),
    });
    let app = Router::new().fallback_service(
        connectrpc::Router::new()
            .add_service(service)
            .into_axum_service(),
    );
    let pki = SyntheticPki::new("localhost");
    let address = pki.serve(app).await;
    let url = format!("https://localhost:{}", address.port());

    let dir = tempfile::tempdir().unwrap();
    let hosted_paths = temp_hosted_paths(dir.path(), &pki);
    let client = Arc::new(
        build_binding_client(&url, &hosted_paths, &hosted_paths.binding_token, None).unwrap(),
    );

    let bound_notify = Arc::new(Notify::new());
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let wait_task = tokio::spawn({
        let client = Arc::clone(&client);
        let bound_notify = Arc::clone(&bound_notify);
        let shutdown_rx = shutdown_rx.clone();
        async move {
            wait_for_bound_access(&client, SYNTHETIC_POD_UID, &bound_notify, shutdown_rx).await
        }
    });

    // While unbound in a warm pool (before `bound_notify` fires), `pod-runtime`
    // must make zero `BindWorkspace` RPCs.
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert_eq!(bind_calls.load(Ordering::SeqCst), 0);

    // Once notified, `wait_for_bound_access` wakes immediately and fetches the
    // bound access grant with `wait_seconds = 0`.
    bound_notify.notify_one();
    let (env_id, grant) = tokio::time::timeout(HANG_GUARD, wait_task)
        .await
        .expect("wait_for_bound_access hung after notify")
        .unwrap()
        .expect("expected bound access grant");
    assert_eq!(env_id.to_string(), SYNTHETIC_ENV_ID);
    assert_eq!(grant.operation_generation(), 3);
    assert_eq!(bind_calls.load(Ordering::SeqCst), 1);
    assert_eq!(waits.lock().unwrap().as_slice(), &[0]);

    // A notification recorded BEFORE `wait_for_bound_access` polls `notified()`
    // stores a permit in `Notify` and wakes `wait_for_bound_access` immediately.
    let pre_notified = Notify::new();
    pre_notified.notify_one();
    let (env_id_2, grant_2) = tokio::time::timeout(
        HANG_GUARD,
        wait_for_bound_access(&client, SYNTHETIC_POD_UID, &pre_notified, shutdown_rx),
    )
    .await
    .expect("wait_for_bound_access hung on stored permit")
    .expect("expected bound access grant from stored permit");
    assert_eq!(env_id_2.to_string(), SYNTHETIC_ENV_ID);
    assert_eq!(grant_2.operation_generation(), 3);
    assert_eq!(bind_calls.load(Ordering::SeqCst), 2);
}

fn conn_options(
    secret: &StaticSecret,
    disco: DiscoPrivate,
    ip: Ipv6Addr,
    endpoints: Vec<AddrPort>,
) -> ConnOptions {
    ConnOptions {
        id: Uuid::new_v4(),
        addresses: vec![Prefix::new(IpAddr::V6(ip), 128)],
        endpoints,
        private_key: Some(secret.clone()),
        disco_private: Some(disco),
    }
}

fn peer_node(key: NodePublic, disco: DiscoPublic, endpoint: SocketAddr, ip: Ipv6Addr) -> Node {
    Node {
        id: Uuid::new_v4(),
        as_of: time::OffsetDateTime::UNIX_EPOCH,
        key,
        disco_key: disco,
        preferred_derp: 1,
        derp_latency: None,
        endpoints: vec![AddrPort(endpoint)],
        addresses: vec![Prefix::new(IpAddr::V6(ip), 128)],
    }
}

fn fallback_pair(a_key: NodePublic, b_key: NodePublic) -> (Transport, Transport) {
    let (a_out_tx, mut a_out_rx) = mpsc::unbounded_channel::<WgDatagram>();
    let (b_out_tx, mut b_out_rx) = mpsc::unbounded_channel::<WgDatagram>();
    let (a_in_tx, a_in_rx) = mpsc::unbounded_channel::<WgDatagram>();
    let (b_in_tx, b_in_rx) = mpsc::unbounded_channel::<WgDatagram>();
    tokio::spawn(async move {
        while let Some(dg) = a_out_rx.recv().await {
            let _ = b_in_tx.send(WgDatagram {
                peer: DerpPublic::from_raw(*a_key.as_bytes()),
                data: dg.data,
            });
        }
    });
    tokio::spawn(async move {
        while let Some(dg) = b_out_rx.recv().await {
            let _ = a_in_tx.send(WgDatagram {
                peer: DerpPublic::from_raw(*b_key.as_bytes()),
                data: dg.data,
            });
        }
    });
    (
        Transport {
            to_transport: a_out_tx,
            from_transport: a_in_rx,
            peer_updates: None,
            path_probe: None,
            local_endpoint_updates: None,
        },
        Transport {
            to_transport: b_out_tx,
            from_transport: b_in_rx,
            peer_updates: None,
            path_probe: None,
            local_endpoint_updates: None,
        },
    )
}

struct FakeGuestSsh {
    wakes: Arc<AtomicUsize>,
}

#[async_trait]
impl GuestSshDialer for FakeGuestSsh {
    async fn connect(&self) -> io::Result<(UnixStream, u64)> {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        let (host_end, mut guest_end) = UnixStream::pair()?;
        tokio::spawn(async move {
            let mut buf = [0_u8; 256];
            while let Ok(n) = guest_end.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if guest_end.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Ok((host_end, 0))
    }

    async fn wake(&self, _opened_epoch: u64) -> io::Result<()> {
        self.wakes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

#[tokio::test]
async fn authenticated_direct_udp_splices_into_guest_ssh_and_drops_unauthenticated_udp() {
    let pod_secret = StaticSecret::random_from_rng(OsRng);
    let client_secret = StaticSecret::random_from_rng(OsRng);
    let pod_node = NodePublic::from_raw(PublicKey::from(&pod_secret).to_bytes());
    let client_node = NodePublic::from_raw(PublicKey::from(&client_secret).to_bytes());
    let pod_disco = DiscoPrivate::generate(&mut OsRng);
    let client_disco = DiscoPrivate::generate(&mut OsRng);

    // Bind Pod UDP exclusively just as `pod-runtime` does at startup.
    let held_pod_socket = bind_exclusive_udp_at(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let pod_udp_addr = held_pod_socket.local_addr().unwrap();
    let client_socket = bind_exclusive_udp_at(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client_udp_addr = client_socket.local_addr().unwrap();

    let (pod_fallback, client_fallback) = fallback_pair(pod_node, client_node);
    let (pod_transport, pod_handle) = direct_udp::wrap_transport(
        pod_fallback,
        DirectUdpOptions::new(
            pod_udp_addr,
            vec![pod_udp_addr],
            pod_node,
            pod_disco.clone(),
        )
        .with_bound_socket(held_pod_socket.try_clone().unwrap()),
    )
    .await
    .unwrap();
    let (client_transport, client_handle) = direct_udp::wrap_transport(
        client_fallback,
        DirectUdpOptions::new(
            client_udp_addr,
            vec![client_udp_addr],
            client_node,
            client_disco.clone(),
        )
        .with_bound_socket(client_socket.try_clone().unwrap()),
    )
    .await
    .unwrap();

    let pod_conn = Conn::new(
        conn_options(
            &pod_secret,
            pod_disco.clone(),
            POD_TAILNET_IP,
            pod_handle.advertised_endpoints(),
        ),
        pod_transport,
    )
    .unwrap();
    let client_conn = Conn::new(
        conn_options(
            &client_secret,
            client_disco.clone(),
            CLIENT_TAILNET_IP,
            client_handle.advertised_endpoints(),
        ),
        client_transport,
    )
    .unwrap();

    // 1. Unauthenticated UDP drop proof: an unauthorized sender sends
    // random bytes, a WireGuard-initiation-shaped packet, and a forged
    // disco packet to Pod's exclusive UDP socket and receives ZERO replies.
    let attacker = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    attacker
        .send_to(b"arbitrary-exfil-probe", pod_udp_addr)
        .await
        .unwrap();
    let mut fake_wg_init = vec![0_u8; 148];
    fake_wg_init[0] = 1;
    attacker.send_to(&fake_wg_init, pod_udp_addr).await.unwrap();
    let mut fake_disco = Vec::from(&b"TS\xf0\x9f\x92\xac"[..]);
    fake_disco.extend_from_slice(&[0x42_u8; 32 + 24 + 32]);
    attacker.send_to(&fake_disco, pod_udp_addr).await.unwrap();
    let mut reply_buf = [0_u8; 1024];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(250),
            attacker.recv_from(&mut reply_buf)
        )
        .await
        .is_err(),
        "pod-runtime direct UDP socket must never reply to unauthenticated UDP senders"
    );

    // 2. Authenticated direct UDP splice proof: register authorized peer,
    // wait for verified DirectUdp path, dial :22, wake VM, and round-trip.
    let client_peer = peer_node(
        client_node,
        client_disco.public(),
        client_udp_addr,
        CLIENT_TAILNET_IP,
    );
    let pod_peer = peer_node(pod_node, pod_disco.public(), pod_udp_addr, POD_TAILNET_IP);
    pod_conn
        .update_peers(std::slice::from_ref(&client_peer))
        .unwrap();
    client_conn
        .update_peers(std::slice::from_ref(&pod_peer))
        .unwrap();

    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if pod_conn.probe_peer_path(&client_peer).unwrap().transport == PeerTransport::DirectUdp
            && client_conn.probe_peer_path(&pod_peer).unwrap().transport == PeerTransport::DirectUdp
        {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "direct UDP path did not verify in time"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    let wakes = Arc::new(AtomicUsize::new(0));
    let (stop_tx, stop_rx) = watch::channel(false);
    let splice = Arc::new(PodTailnetSshSplice::with_dialer(
        Arc::new(FakeGuestSsh {
            wakes: Arc::clone(&wakes),
        }),
        stop_rx,
    ));
    let mut listener = pod_conn.listen("tcp", ":22").await.unwrap();
    let serve_task = tokio::spawn({
        let splice = Arc::clone(&splice);
        async move {
            if let Some(stream) = listener.accept().await {
                splice.serve(stream).await;
            }
        }
    });

    let mut client_stream = tokio::time::timeout(
        Duration::from_secs(10),
        client_conn.dial_context_tcp(SocketAddr::new(IpAddr::V6(POD_TAILNET_IP), 22)),
    )
    .await
    .unwrap()
    .unwrap();
    let banner = b"SSH-2.0-direct-udp-host-terminated\r\n";
    client_stream.write_all(banner).await.unwrap();
    client_stream.flush().await.unwrap();
    let mut echoed = vec![0_u8; banner.len()];
    tokio::time::timeout(
        Duration::from_secs(10),
        client_stream.read_exact(&mut echoed),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&echoed, banner);
    let wakes_after_banner = wakes.load(Ordering::SeqCst);
    assert!(
        wakes_after_banner >= 2,
        "connect + inbound banner must invoke wake (got {wakes_after_banner})"
    );

    // Subsequent inbound bytes on the same already-open SSH stream must also
    // invoke wake so a VM suspended mid-session resumes on input (#6920).
    let followup = b"keepalive\n";
    client_stream.write_all(followup).await.unwrap();
    client_stream.flush().await.unwrap();
    let mut echoed_followup = vec![0_u8; followup.len()];
    tokio::time::timeout(
        Duration::from_secs(10),
        client_stream.read_exact(&mut echoed_followup),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(&echoed_followup, followup);
    assert!(
        wakes.load(Ordering::SeqCst) > wakes_after_banner,
        "subsequent inbound bytes on an already-open spliced SSH stream must wake a suspended VM"
    );

    stop_tx.send_replace(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), serve_task).await;
}
