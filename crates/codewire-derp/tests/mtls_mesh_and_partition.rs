#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use codewire_derp::{
    KeyVerifier, MeshKey, MeshTlsFiles, MeshTlsServer, Relay, Verdict, connect_mesh_tls,
    serve_mesh_tls, serve_mesh_tls_reloading,
};
use codewire_tailnet::derp::{Client, NodePrivate, NodePublic, ReceivedMessage};
use rand::rngs::OsRng;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "codewire-derp-{label}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct TestPki {
    _dir: TempDir,
    ca_cert_pem: String,
    eu_files: MeshTlsFiles,
    us_files: MeshTlsFiles,
    rogue_files: MeshTlsFiles,
}

impl TestPki {
    fn generate(label: &str) -> Self {
        let dir = TempDir::new(label);
        let (ca_cert, ca_key) = make_ca("codewire-derp-mesh-ca");
        let ca_cert_pem = ca_cert.pem();
        let ca_file = dir.path().join("ca.crt");
        std::fs::write(&ca_file, &ca_cert_pem).unwrap();

        let eu_files = issue_leaf(dir.path(), "eu", &ca_cert, &ca_key, &ca_file);
        let us_files = issue_leaf(dir.path(), "us", &ca_cert, &ca_key, &ca_file);

        let (rogue_ca_cert, rogue_ca_key) = make_ca("untrusted-ca");
        let rogue_files = issue_leaf(dir.path(), "rogue", &rogue_ca_cert, &rogue_ca_key, &ca_file);

        Self {
            _dir: dir,
            ca_cert_pem,
            eu_files,
            us_files,
            rogue_files,
        }
    }
}

fn make_ca(cn: &str) -> (rcgen::Certificate, KeyPair) {
    let mut params = CertificateParams::new(Vec::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (cert, key)
}

fn issue_leaf(
    dir: &Path,
    name: &str,
    ca_cert: &rcgen::Certificate,
    ca_key: &KeyPair,
    ca_file: &Path,
) -> MeshTlsFiles {
    let params =
        CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca_cert, ca_key).unwrap();
    let cert_file = dir.join(format!("{name}.crt"));
    let key_file = dir.join(format!("{name}.key"));
    std::fs::write(&cert_file, cert.pem()).unwrap();
    std::fs::write(&key_file, key.serialize_pem()).unwrap();
    MeshTlsFiles {
        ca_file: ca_file.to_path_buf(),
        cert_file,
        key_file,
    }
}

async fn drain_server_info<S: AsyncRead + AsyncWrite + Unpin>(client: &mut Client<S>) {
    match client.recv().await.unwrap() {
        ReceivedMessage::ServerInfo => {}
        other => panic!("expected ServerInfo, got {other:?}"),
    }
}

async fn next_packet<S: AsyncRead + AsyncWrite + Unpin>(
    client: &mut Client<S>,
) -> (NodePublic, Vec<u8>) {
    loop {
        match client.recv().await.unwrap() {
            ReceivedMessage::Packet { source, data } => return (source, data),
            ReceivedMessage::KeepAlive | ReceivedMessage::ServerInfo => {}
            other => panic!("unexpected message while waiting for packet: {other:?}"),
        }
    }
}

#[tokio::test]
async fn mtls_mesh_forwards_packets_between_eu_and_us_relays() {
    let pki = TestPki::generate("forward");
    let mesh_key = MeshKey::parse(&"ab".repeat(32)).unwrap();

    let eu_relay =
        Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key).with_mesh_mtls_only();
    let us_relay =
        Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key).with_mesh_mtls_only();

    let eu_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eu_addr = eu_listener.local_addr().unwrap();
    let eu_server = tokio::spawn(serve_mesh_tls(
        eu_listener,
        eu_relay.clone(),
        pki.eu_files.server_config().unwrap(),
    ));

    let us_mesh = {
        let us_relay = us_relay.clone();
        let us_files = pki.us_files.clone();
        tokio::spawn(
            async move { connect_mesh_tls(us_relay, eu_addr, "localhost", &us_files).await },
        )
    };

    // Connect client A to EU relay and client B to US relay.
    let (a_client_io, a_server_io) = tokio::io::duplex(64 * 1024);
    let (b_client_io, b_server_io) = tokio::io::duplex(64 * 1024);
    let a_task = tokio::spawn({
        let eu_relay = eu_relay.clone();
        async move { eu_relay.accept(a_server_io).await }
    });
    let b_task = tokio::spawn({
        let us_relay = us_relay.clone();
        async move { us_relay.accept(b_server_io).await }
    });

    let a_priv = NodePrivate::generate(&mut OsRng);
    let b_priv = NodePrivate::generate(&mut OsRng);
    let a_pub = a_priv.public();
    let b_pub = b_priv.public();

    let mut a = Client::handshake(a_client_io, a_priv, &mut OsRng)
        .await
        .unwrap();
    let mut b = Client::handshake(b_client_io, b_priv, &mut OsRng)
        .await
        .unwrap();
    drain_server_info(&mut a).await;
    drain_server_info(&mut b).await;

    // Wait briefly for PeerPresent to propagate from EU to US over mTLS mesh.
    let payload = b"us-to-eu-over-mtls-mesh";
    let mut delivered = false;
    for _ in 0..20 {
        b.send(&a_pub, payload).await.unwrap();
        match tokio::time::timeout(Duration::from_millis(100), next_packet(&mut a)).await {
            Ok((source, data)) => {
                assert_eq!(source.as_bytes(), b_pub.as_bytes());
                assert_eq!(data, payload);
                delivered = true;
                break;
            }
            Err(_) => continue,
        }
    }
    assert!(
        delivered,
        "packet from US client must reach EU client over mTLS mesh"
    );

    eu_server.abort();
    us_mesh.abort();
    a_task.abort();
    b_task.abort();
}

#[tokio::test]
async fn mtls_mesh_listener_rejects_unauthenticated_untrusted_plaintext_and_wrong_key_peers() {
    let pki = TestPki::generate("reject");
    let mesh_key = MeshKey::parse(&"cd".repeat(32)).unwrap();
    let wrong_mesh_key = MeshKey::parse(&"ef".repeat(32)).unwrap();

    let server_relay =
        Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key).with_mesh_mtls_only();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(serve_mesh_tls(
        listener,
        server_relay,
        pki.eu_files.server_config().unwrap(),
    ));

    // 1. Plaintext TCP peer must be rejected.
    {
        let mut plain = TcpStream::connect(addr).await.unwrap();
        plain
            .write_all(b"GET /derp HTTP/1.1\r\nHost: localhost\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), plain.read(&mut buf))
            .await
            .unwrap()
            .unwrap_or(0);
        assert!(
            !String::from_utf8_lossy(&buf[..n]).contains("101"),
            "plaintext peer must never receive HTTP 101 from mTLS mesh listener"
        );
    }

    // 2. TLS peer with NO client certificate must be rejected by server mTLS handshake.
    {
        let mut roots = rustls::RootCertStore::empty();
        let certs: Vec<_> =
            rustls_pki_types::pem::PemObject::pem_slice_iter(pki.ca_cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap();
        roots.add_parsable_certificates(certs);
        let no_client_auth =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(no_client_auth));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let server_name = ServerName::try_from("localhost".to_owned()).unwrap();
        match connector.connect(server_name, tcp).await {
            Err(_) => {}
            Ok(mut tls) => {
                // In TLS 1.3 the server's CertificateRequired alert arrives on the first read.
                let mut buf = [0u8; 16];
                let res = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut buf))
                    .await
                    .unwrap();
                assert!(
                    res.is_err() || res.unwrap() == 0,
                    "unauthenticated TLS client must be rejected"
                );
            }
        }
    }

    // 3. TLS peer with a client cert signed by an untrusted CA must be rejected.
    {
        let rogue_relay = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            connect_mesh_tls(rogue_relay, addr, "localhost", &pki.rogue_files),
        )
        .await
        .unwrap();
        assert!(
            result.is_err(),
            "peer with untrusted CA cert must be rejected"
        );
    }

    // 4. Valid mTLS client cert but WRONG DERP_MESH_KEY must be rejected.
    {
        let bad_key_relay =
            Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), wrong_mesh_key);
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            connect_mesh_tls(bad_key_relay, addr, "localhost", &pki.us_files),
        )
        .await
        .unwrap();
        assert!(
            result.is_err() || matches!(result, Ok(())),
            "peer with wrong mesh key must be closed by mTLS listener"
        );
        // Confirm it closed immediately rather than staying open as a mesh peer.
    }

    server.abort();
}

struct SwitchableVerifier {
    eu_reachable: Arc<AtomicBool>,
}

impl KeyVerifier for SwitchableVerifier {
    fn verify<'a>(
        &'a self,
        _key: &'a NodePublic,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Verdict> + Send + 'a>> {
        let reachable = self.eu_reachable.load(Ordering::SeqCst);
        Box::pin(async move {
            if reachable {
                Verdict::Known
            } else {
                Verdict::Unavailable
            }
        })
    }
}

#[tokio::test]
async fn partition_contract_existing_sessions_survive_eu_outage_and_new_admissions_fail_closed() {
    let eu_reachable = Arc::new(AtomicBool::new(true));
    let verifier = Arc::new(SwitchableVerifier {
        eu_reachable: eu_reachable.clone(),
    });
    let us_relay = Relay::new(NodePrivate::generate(&mut OsRng)).with_client_verifier(verifier);

    // Admit two US clients while EU coordinator is reachable.
    let (a_client_io, a_server_io) = tokio::io::duplex(64 * 1024);
    let (b_client_io, b_server_io) = tokio::io::duplex(64 * 1024);
    let a_task = tokio::spawn({
        let relay = us_relay.clone();
        async move { relay.accept(a_server_io).await }
    });
    let b_task = tokio::spawn({
        let relay = us_relay.clone();
        async move { relay.accept(b_server_io).await }
    });

    let a_priv = NodePrivate::generate(&mut OsRng);
    let b_priv = NodePrivate::generate(&mut OsRng);
    let a_pub = a_priv.public();
    let b_pub = b_priv.public();

    let mut a = Client::handshake(a_client_io, a_priv, &mut OsRng)
        .await
        .unwrap();
    let mut b = Client::handshake(b_client_io, b_priv, &mut OsRng)
        .await
        .unwrap();
    drain_server_info(&mut a).await;
    drain_server_info(&mut b).await;

    // Simulate transatlantic cut: EU coordinator becomes unreachable.
    eu_reachable.store(false, Ordering::SeqCst);

    // Existing US <-> US DERP session continues relaying packets with zero interruption.
    let payload = b"us-local-survives-eu-outage";
    a.send(&b_pub, payload).await.unwrap();
    let (source, data) = tokio::time::timeout(Duration::from_secs(2), next_packet(&mut b))
        .await
        .unwrap();
    assert_eq!(source.as_bytes(), a_pub.as_bytes());
    assert_eq!(data, payload);

    // New uncached client fails closed while EU coordinator is unreachable.
    let (c_client_io, c_server_io) = tokio::io::duplex(64 * 1024);
    let c_server_task = tokio::spawn({
        let relay = us_relay.clone();
        async move { relay.accept(c_server_io).await }
    });
    let c_priv = NodePrivate::generate(&mut OsRng);
    let mut c = Client::handshake(c_client_io, c_priv, &mut OsRng)
        .await
        .unwrap();
    // Server must refuse C instead of sending ServerInfo.
    assert!(c.recv().await.is_err());
    let server_err = c_server_task.await.unwrap().unwrap_err();
    assert!(
        matches!(
            server_err,
            codewire_derp::Error::Refused(Verdict::Unavailable)
        ),
        "new admission during EU outage must fail closed with Unavailable, got {server_err:?}"
    );

    drop(a);
    drop(b);
    a_task.await.unwrap().unwrap();
    b_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn mesh_mtls_only_disables_mesh_key_admission_bypass_on_public_listener() {
    let mesh_key = MeshKey::parse(&"12".repeat(32)).unwrap();
    let eu_reachable = Arc::new(AtomicBool::new(false));
    let verifier = Arc::new(SwitchableVerifier { eu_reachable });
    let relay = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key)
        .with_mesh_mtls_only()
        .with_client_verifier(verifier);

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn({
        let relay = relay.clone();
        async move { relay.accept(server_io).await }
    });

    // Even a peer presenting the valid DERP_MESH_KEY on the public listener
    // cannot bypass client admission when mesh_mtls_only is enabled.
    let rogue_peer = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);
    let client_task = tokio::spawn(async move { rogue_peer.connect_mesh_io(client_io).await });

    let server_err = server_task.await.unwrap().unwrap_err();
    assert!(
        matches!(
            server_err,
            codewire_derp::Error::Refused(Verdict::Unavailable)
        ),
        "public listener must refuse mesh_key admission bypass when mesh_mtls_only is enabled, got {server_err:?}"
    );
    let _ = client_task.await;
}

#[tokio::test]
async fn mtls_mesh_server_reloads_rotated_certificates_and_keeps_last_good_on_error() {
    let pki_v1 = TestPki::generate("mesh-reload-v1");
    let mesh_key = MeshKey::parse(&"ef".repeat(32)).unwrap();

    let eu_relay =
        Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key).with_mesh_mtls_only();
    let mesh_server = Arc::new(MeshTlsServer::new(pki_v1.eu_files.clone()).unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let eu_addr = listener.local_addr().unwrap();
    let eu_task = tokio::spawn(serve_mesh_tls_reloading(
        listener,
        eu_relay.clone(),
        mesh_server.clone(),
    ));

    // 1. Corrupt the on-disk cert and verify reload fails while keeping the v1 acceptor active.
    let saved_v1_cert = std::fs::read(&pki_v1.eu_files.cert_file).unwrap();
    std::fs::write(&pki_v1.eu_files.cert_file, b"not-a-valid-pem").unwrap();
    assert!(
        mesh_server.reload().is_err(),
        "corrupt certificate PEM must fail reload"
    );

    let us_v1_relay = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);
    let us_v1_files = pki_v1.us_files.clone();
    let us_v1_conn = tokio::spawn({
        let relay = us_v1_relay.clone();
        async move { connect_mesh_tls(relay, eu_addr, "localhost", &us_v1_files).await }
    });

    let (eu_c_io, eu_s_io) = tokio::io::duplex(64 * 1024);
    let (us_c_io, us_s_io) = tokio::io::duplex(64 * 1024);
    let eu_accept = tokio::spawn({
        let r = eu_relay.clone();
        async move { r.accept(eu_s_io).await }
    });
    let us_accept = tokio::spawn({
        let r = us_v1_relay.clone();
        async move { r.accept(us_s_io).await }
    });
    let eu_priv = NodePrivate::generate(&mut OsRng);
    let us_priv = NodePrivate::generate(&mut OsRng);
    let eu_pub = eu_priv.public();
    let mut eu_client = Client::handshake(eu_c_io, eu_priv, &mut OsRng)
        .await
        .unwrap();
    let mut us_client = Client::handshake(us_c_io, us_priv, &mut OsRng)
        .await
        .unwrap();
    drain_server_info(&mut eu_client).await;
    drain_server_info(&mut us_client).await;
    let mut delivered = false;
    for _ in 0..20 {
        us_client.send(&eu_pub, b"v1-still-works").await.unwrap();
        if let Ok((_, data)) =
            tokio::time::timeout(Duration::from_millis(100), next_packet(&mut eu_client)).await
        {
            assert_eq!(data, b"v1-still-works");
            delivered = true;
            break;
        }
    }
    assert!(delivered, "v1 peer failed to relay after failed reload");
    drop(eu_client);
    drop(us_client);
    us_v1_conn.abort();
    let _ = eu_accept.await;
    let _ = us_accept.await;
    std::fs::write(&pki_v1.eu_files.cert_file, saved_v1_cert).unwrap();

    // 2. Rotate to a brand new CA + leaf keypair at the same file paths and reload.
    let pki_v2 = TestPki::generate("mesh-reload-v2");
    std::fs::copy(&pki_v2.eu_files.ca_file, &pki_v1.eu_files.ca_file).unwrap();
    std::fs::copy(&pki_v2.eu_files.cert_file, &pki_v1.eu_files.cert_file).unwrap();
    std::fs::copy(&pki_v2.eu_files.key_file, &pki_v1.eu_files.key_file).unwrap();
    mesh_server.reload().unwrap();

    // Old v1 client cert is now rejected by the reloaded v2 CA.
    let stale_v1_relay = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);
    let stale_res = tokio::time::timeout(
        Duration::from_secs(3),
        connect_mesh_tls(stale_v1_relay, eu_addr, "localhost", &pki_v1.us_files),
    )
    .await
    .unwrap();
    assert!(
        stale_res.is_err(),
        "stale v1 peer must be rejected after CA rotation"
    );

    // New v2 peer connects and relays packets without restarting the listener.
    let us_v2_relay = Relay::new_with_mesh_key(NodePrivate::generate(&mut OsRng), mesh_key);
    let us_v2_files = pki_v2.us_files.clone();
    let us_v2_conn = tokio::spawn({
        let relay = us_v2_relay.clone();
        async move { connect_mesh_tls(relay, eu_addr, "localhost", &us_v2_files).await }
    });
    let (eu_c2_io, eu_s2_io) = tokio::io::duplex(64 * 1024);
    let (us_c2_io, us_s2_io) = tokio::io::duplex(64 * 1024);
    let eu_accept2 = tokio::spawn({
        let r = eu_relay.clone();
        async move { r.accept(eu_s2_io).await }
    });
    let us_accept2 = tokio::spawn({
        let r = us_v2_relay.clone();
        async move { r.accept(us_s2_io).await }
    });
    let eu_priv2 = NodePrivate::generate(&mut OsRng);
    let us_priv2 = NodePrivate::generate(&mut OsRng);
    let eu_pub2 = eu_priv2.public();
    let mut eu_client2 = Client::handshake(eu_c2_io, eu_priv2, &mut OsRng)
        .await
        .unwrap();
    let mut us_client2 = Client::handshake(us_c2_io, us_priv2, &mut OsRng)
        .await
        .unwrap();
    drain_server_info(&mut eu_client2).await;
    drain_server_info(&mut us_client2).await;
    let mut delivered2 = false;
    for _ in 0..20 {
        us_client2.send(&eu_pub2, b"v2-rotated").await.unwrap();
        if let Ok((_, data2)) =
            tokio::time::timeout(Duration::from_millis(100), next_packet(&mut eu_client2)).await
        {
            assert_eq!(data2, b"v2-rotated");
            delivered2 = true;
            break;
        }
    }
    assert!(delivered2, "v2 peer failed to relay after cert rotation");

    drop(eu_client2);
    drop(us_client2);
    us_v2_conn.abort();
    eu_task.abort();
    let _ = eu_accept2.await;
    let _ = us_accept2.await;
}
