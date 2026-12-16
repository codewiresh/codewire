#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::net::SocketAddr;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use bytes::Bytes;
use codewire_daemon::java_trust::{
    JAVA_TOOL_OPTIONS_ENV, JAVA_TRUSTSTORE_PASSWORD, java_tool_options_value,
};
use codewire_egress_front_door::{
    Backend, EnvironmentCa, FrontDoor, FrontDoorConfig, Incoming, ResponseBody, UpgradeOutcome,
};
use codewire_vmm_guest_probe::EgressCaCertificate;
use codewire_vmm_guest_probe::guest::egress_trust::publish_hosted;
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt as _, Full};
use sha1::{Digest as _, Sha1};
use tokio::net::TcpListener;

const INTERCEPTED_HOST: &str = "github.com";

struct RedirectBackend {
    port: u16,
}

impl Backend for RedirectBackend {
    async fn respond(&self, _host: &str, request: Request<Incoming>) -> Response<ResponseBody> {
        let body = |text: &'static str| {
            Full::new(Bytes::from_static(text.as_bytes()))
                .map_err(|never| match never {})
                .boxed()
        };
        if request.uri().path() == "/redirect" {
            return Response::builder()
                .status(StatusCode::FOUND)
                .header(
                    header::LOCATION,
                    format!(
                        "https://{INTERCEPTED_HOST}:{}/releases/download/gradle.zip",
                        self.port
                    ),
                )
                .body(body(""))
                .unwrap();
        }
        Response::builder()
            .status(StatusCode::OK)
            .body(body("gradle-dist-ok"))
            .unwrap()
    }

    async fn upgrade(&self, _host: &str, _request: Request<()>) -> UpgradeOutcome {
        Err(Response::builder()
            .status(StatusCode::NOT_IMPLEMENTED)
            .body(
                Full::new(Bytes::new())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap())
    }
}

async fn spawn_front_door_server() -> (SocketAddr, EgressCaCertificate, tokio::task::JoinHandle<()>)
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let ca = EnvironmentCa::generate([INTERCEPTED_HOST]).unwrap();
    let ca_cert = EgressCaCertificate::from_der(ca.certificate_der().to_vec()).unwrap();
    let front_door = Arc::new(FrontDoor::new(
        ca,
        RedirectBackend { port: addr.port() },
        FrontDoorConfig::default(),
    ));
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let door = Arc::clone(&front_door);
            tokio::spawn(async move {
                let _ = door.accept(stream, INTERCEPTED_HOST).await;
            });
        }
    });
    (addr, ca_cert, handle)
}

/// Parse a JKS v2 truststore, verifying magic, version, and SHA-1 integrity
/// digest, and return all stored X.509 DER certificates.
fn parse_and_verify_jks(bytes: &[u8], password: &str) -> Vec<Vec<u8>> {
    assert!(bytes.len() > 32, "JKS too short");
    let (body, digest) = bytes.split_at(bytes.len() - 20);
    let mut hasher = Sha1::new();
    for unit in password.encode_utf16() {
        hasher.update(unit.to_be_bytes());
    }
    hasher.update(b"Mighty Aphrodite");
    hasher.update(body);
    let expected: [u8; 20] = hasher.finalize().into();
    assert_eq!(digest, expected, "JKS SHA-1 integrity digest mismatch");

    let mut offset = 0;
    let read_u32 = |off: &mut usize| -> u32 {
        let val = u32::from_be_bytes(body[*off..*off + 4].try_into().unwrap());
        *off += 4;
        val
    };
    let read_u16 = |off: &mut usize| -> u16 {
        let val = u16::from_be_bytes(body[*off..*off + 2].try_into().unwrap());
        *off += 2;
        val
    };

    assert_eq!(read_u32(&mut offset), 0xFEED_FEED);
    assert_eq!(read_u32(&mut offset), 2);
    let count = read_u32(&mut offset);
    let mut certs = Vec::with_capacity(usize::try_from(count).unwrap());
    for _ in 0..count {
        assert_eq!(read_u32(&mut offset), 2, "expected trustedCertEntry tag");
        let alias_len = usize::from(read_u16(&mut offset));
        offset += alias_len;
        offset += 8; // timestamp
        let cert_type_len = usize::from(read_u16(&mut offset));
        assert_eq!(&body[offset..offset + cert_type_len], b"X.509");
        offset += cert_type_len;
        let cert_len = usize::try_from(read_u32(&mut offset)).unwrap();
        certs.push(body[offset..offset + cert_len].to_vec());
        offset += cert_len;
    }
    assert_eq!(offset, body.len());
    certs
}

fn reqwest_client_from_jks(jks_path: &Path, resolve_addr: SocketAddr) -> reqwest::Client {
    let jks_bytes = std::fs::read(jks_path).unwrap();
    let ders = parse_and_verify_jks(&jks_bytes, JAVA_TRUSTSTORE_PASSWORD);
    assert!(!ders.is_empty());
    let mut default_headers = reqwest::header::HeaderMap::new();
    default_headers.insert(
        reqwest::header::HOST,
        reqwest::header::HeaderValue::from_static(INTERCEPTED_HOST),
    );
    let mut builder = reqwest::Client::builder()
        .http1_only()
        .tls_built_in_root_certs(false)
        .default_headers(default_headers)
        .resolve(INTERCEPTED_HOST, resolve_addr);
    for der in ders {
        if let Ok(cert) = reqwest::Certificate::from_der(&der) {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder.build().unwrap()
}

fn compile_java_tls_probe(dir: &Path) -> bool {
    let javac_ok = Command::new("javac")
        .arg("-version")
        .output()
        .is_ok_and(|out| out.status.success());
    let java_ok = Command::new("java")
        .arg("-version")
        .output()
        .is_ok_and(|out| out.status.success());
    if !javac_ok || !java_ok {
        return false;
    }
    let source = dir.join("TlsProbe.java");
    std::fs::write(
        &source,
        r#"
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;

public class TlsProbe {
    private static String[] fetch(String host, int port, String path) throws Exception {
        try (Socket raw = new Socket("127.0.0.1", port);
             SSLSocket ssl = (SSLSocket) SSLContext.getDefault()
                 .getSocketFactory()
                 .createSocket(raw, host, port, true)) {
            SSLParameters params = ssl.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            params.setServerNames(List.of(new SNIHostName(host)));
            ssl.setSSLParameters(params);
            ssl.setSoTimeout(5000);
            ssl.startHandshake();

            String req = "GET " + path + " HTTP/1.1\r\nHost: " + host
                + "\r\nConnection: close\r\n\r\n";
            OutputStream out = ssl.getOutputStream();
            out.write(req.getBytes(StandardCharsets.US_ASCII));
            out.flush();

            BufferedReader reader = new BufferedReader(
                new InputStreamReader(ssl.getInputStream(), StandardCharsets.UTF_8));
            String statusLine = reader.readLine();
            String location = null;
            String line;
            while ((line = reader.readLine()) != null && !line.isEmpty()) {
                if (line.toLowerCase().startsWith("location:")) {
                    location = line.substring("location:".length()).trim();
                }
            }
            StringBuilder body = new StringBuilder();
            while ((line = reader.readLine()) != null) {
                body.append(line);
            }
            return new String[] { statusLine, location, body.toString() };
        }
    }

    public static void main(String[] args) throws Exception {
        String host = args[0];
        int port = Integer.parseInt(args[1]);
        String[] first = fetch(host, port, "/redirect");
        if (!first[0].contains(" 302 ") || first[1] == null) {
            throw new IllegalStateException("Expected 302 redirect, got: " + first[0]);
        }
        URI next = URI.create(first[1]);
        String[] second = fetch(next.getHost(), next.getPort(), next.getPath());
        if (!second[0].contains(" 200 ")) {
            throw new IllegalStateException("Expected 200 OK, got: " + second[0]);
        }
        System.out.println("200 " + second[2]);
    }
}
"#,
    )
    .unwrap();
    let compiled = Command::new("javac").arg(&source).output().unwrap();
    assert!(
        compiled.status.success(),
        "javac failed: {}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    true
}

fn run_java_tls_probe(
    dir: &Path,
    port: u16,
    java_tool_options: Option<&str>,
) -> std::process::Output {
    let mut cmd = Command::new("java");
    cmd.arg("-cp")
        .arg(dir)
        .arg("TlsProbe")
        .arg(INTERCEPTED_HOST)
        .arg(port.to_string());
    cmd.env_remove(JAVA_TOOL_OPTIONS_ENV);
    if let Some(opts) = java_tool_options {
        cmd.env(JAVA_TOOL_OPTIONS_ENV, opts);
    }
    cmd.output().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn generated_jks_verifies_front_door_tls_redirects_and_rotation() {
    let (addr1, ca1, server1) = spawn_front_door_server().await;
    let (addr2, ca2, server2) = spawn_front_door_server().await;

    let temp = tempfile::tempdir().unwrap();
    let trust_dir = temp.path().join("egress-trust");
    let ca_path = trust_dir.join("ca.pem");
    let bundle_path = trust_dir.join("ca-certificates.crt");
    let ca_dir = trust_dir.join("ca.d");
    let cacerts_path = trust_dir.join("cacerts.jks");

    // 1. Publish CA1 and verify pure-Rust TLS client using certs extracted from cacerts.jks.
    publish_hosted(Some(&ca1), &ca_path, &bundle_path, &ca_dir, &cacerts_path).unwrap();
    let url1 = format!("https://{INTERCEPTED_HOST}:{}/redirect", addr1.port());

    let untrusted = reqwest::Client::builder()
        .tls_built_in_root_certs(false)
        .resolve(INTERCEPTED_HOST, addr1)
        .build()
        .unwrap();
    assert!(
        untrusted.get(&url1).send().await.is_err(),
        "untrusted client must reject front-door leaf cert"
    );

    let trusted1 = reqwest_client_from_jks(&cacerts_path, addr1);
    let resp1 = trusted1.get(&url1).send().await.unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);
    assert_eq!(resp1.text().await.unwrap(), "gradle-dist-ok");

    // 2. If a real JVM is installed, verify end-to-end Java TLS + HTTPS redirect verification.
    let java_dir = temp.path().join("java");
    std::fs::create_dir_all(&java_dir).unwrap();
    let has_jvm = compile_java_tls_probe(&java_dir);
    let java_opts = java_tool_options_value(None, cacerts_path.to_str().unwrap()).unwrap();

    if has_jvm {
        let without_opts = run_java_tls_probe(&java_dir, addr1.port(), None);
        assert!(
            !without_opts.status.success(),
            "JVM without JAVA_TOOL_OPTIONS must reject test egress CA"
        );

        let with_opts = run_java_tls_probe(&java_dir, addr1.port(), Some(&java_opts));
        assert!(
            with_opts.status.success(),
            "JVM with generated cacerts.jks failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&with_opts.stdout),
            String::from_utf8_lossy(&with_opts.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&with_opts.stdout).trim(),
            "200 gradle-dist-ok"
        );
    }

    // 3. Rotate to CA2 at the same stable cacerts.jks path and verify CA2 works while CA1 is rejected.
    publish_hosted(Some(&ca2), &ca_path, &bundle_path, &ca_dir, &cacerts_path).unwrap();
    let url2 = format!("https://{INTERCEPTED_HOST}:{}/redirect", addr2.port());

    let trusted2_old = reqwest_client_from_jks(&cacerts_path, addr1);
    assert!(
        trusted2_old.get(&url1).send().await.is_err(),
        "rotated cacerts.jks must no longer trust CA1"
    );
    let trusted2_new = reqwest_client_from_jks(&cacerts_path, addr2);
    let resp2 = trusted2_new.get(&url2).send().await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    assert_eq!(resp2.text().await.unwrap(), "gradle-dist-ok");

    if has_jvm {
        let rotated_old = run_java_tls_probe(&java_dir, addr1.port(), Some(&java_opts));
        assert!(
            !rotated_old.status.success(),
            "JVM after rotation must reject old CA1"
        );
        let rotated_new = run_java_tls_probe(&java_dir, addr2.port(), Some(&java_opts));
        assert!(
            rotated_new.status.success(),
            "JVM after rotation failed against CA2:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&rotated_new.stdout),
            String::from_utf8_lossy(&rotated_new.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&rotated_new.stdout).trim(),
            "200 gradle-dist-ok"
        );
    }

    server1.abort();
    server2.abort();
}
