use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream, UnixListener};

use super::{DetachedReader, bind_network_forward, network_connect_at, serve_network_forward};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

/// A daemon socket that answers `answer` to one request, then echoes.
async fn daemon(answer: &'static str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mesh.sock");
    let listener = UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tokio::io::BufReader::new(stream);
        let mut request = String::new();
        stream.read_line(&mut request).await.unwrap();
        assert_eq!(request, "CWMESHCONNECT1 app-2 8080\n");
        stream.get_mut().write_all(answer.as_bytes()).await.unwrap();
        if answer == "OK\n" {
            let (mut read, mut write) = tokio::io::split(stream);
            let _ = tokio::io::copy(&mut read, &mut write).await;
        }
    });
    (directory, path)
}

/// A multi-connection mock Mesh daemon socket that bridges every
/// `CWMESHCONNECT1 <expected_node> <expected_port>` connection to `backend_addr`
/// and rejects any other target with `ERR unreachable\n`.
async fn proxy_daemon(
    expected_node: &'static str,
    expected_port: u16,
    backend_addr: std::net::SocketAddr,
) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("mesh.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let expected = format!("CWMESHCONNECT1 {expected_node} {expected_port}\n");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let expected = expected.clone();
            tokio::spawn(async move {
                let mut local = tokio::io::BufReader::new(stream);
                let mut request = String::new();
                if local.read_line(&mut request).await.is_err() {
                    return;
                }
                if request != expected {
                    let _ = local.get_mut().write_all(b"ERR unreachable\n").await;
                    return;
                }
                let Ok(mut backend) = TcpStream::connect(backend_addr).await else {
                    let _ = local.get_mut().write_all(b"ERR unreachable\n").await;
                    return;
                };
                if local.get_mut().write_all(b"OK\n").await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut local, &mut backend).await;
            });
        }
    });
    (directory, path)
}

#[tokio::test]
async fn a_member_stream_carries_standard_input_and_output() {
    let (_directory, socket) = daemon("OK\n").await;
    let mut output = Vec::new();
    network_connect_at(
        &socket,
        "app-2",
        8080,
        &b"synthetic canary\n"[..],
        &mut output,
    )
    .await
    .unwrap();
    assert_eq!(output, b"synthetic canary\n");
}

#[tokio::test]
async fn refusals_name_their_repair() {
    for (answer, expected) in [
        ("ERR not_joined\n", "has not joined its Mesh network"),
        (
            "ERR unreachable\n",
            "member app-2 did not answer on port 8080",
        ),
        (
            "ERR unreachable\n",
            "cw ports app-2 --publish 8080 --access creator",
        ),
        ("ERR invalid\n", "refused the connection"),
    ] {
        let (_directory, socket) = daemon(answer).await;
        let error = format!(
            "{:#}",
            network_connect_at(&socket, "app-2", 8080, &b""[..], Vec::new())
                .await
                .unwrap_err()
        );
        assert!(error.contains(expected), "{error}");
    }
    let missing = tempfile::tempdir().unwrap();
    let error = network_connect_at(
        &missing.path().join("mesh.sock"),
        "app-2",
        8080,
        &b""[..],
        Vec::new(),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("only inside a cloud environment"), "{error}");
    let error = network_connect_at(
        &missing.path().join("x"),
        "../x",
        8080,
        &b""[..],
        Vec::new(),
    )
    .await
    .unwrap_err()
    .to_string();
    assert!(error.contains("is not a Mesh node name"), "{error}");
}

#[tokio::test]
async fn connect_exits_on_remote_fin_even_while_stdin_stays_open() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("mesh.sock");
    let listener = UnixListener::bind(&socket).unwrap();

    // Server reads an HTTP request, responds with Connection: close + FIN,
    // without waiting for client EOF.
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tokio::io::BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "CWMESHCONNECT1 api 8000\n");
        stream.get_mut().write_all(b"OK\n").await.unwrap();

        // Read until end of HTTP headers (\r\n\r\n).
        let mut req_line = String::new();
        loop {
            req_line.clear();
            stream.read_line(&mut req_line).await.unwrap();
            if req_line == "\r\n" || req_line.is_empty() {
                break;
            }
        }
        stream
            .get_mut()
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        stream.get_mut().shutdown().await.unwrap();
    });

    // Keep stdin open by holding onto `_stdin_writer` throughout the call.
    let (mut stdin_writer, stdin_reader) = tokio::io::duplex(1024);
    stdin_writer
        .write_all(b"GET / HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();

    let mut output = Vec::new();
    tokio::time::timeout(
        TEST_TIMEOUT,
        network_connect_at(&socket, "api", 8000, stdin_reader, &mut output),
    )
    .await
    .expect("network_connect_at must not hang waiting for open stdin")
    .unwrap();

    // `_stdin_writer` is still alive here, proving we exited before stdin EOF.
    drop(stdin_writer);
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"
    );
}

#[test]
fn connect_runtime_shutdown_does_not_block_on_open_stdin_pipe() {
    use std::io::Write as _;

    // Real blocking OS pipe; keeping `stdin_writer` open reproduces a pipeline
    // where stdin does not reach EOF after the HTTP request is sent.
    let (stdin_reader, mut stdin_writer) = std::io::pipe().unwrap();
    stdin_writer
        .write_all(b"GET / HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n")
        .unwrap();

    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let output = runtime.block_on(async move {
            let directory = tempfile::tempdir().unwrap();
            let socket = directory.path().join("mesh.sock");
            let listener = UnixListener::bind(&socket).unwrap();

            tokio::spawn(async move {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).await.unwrap();
                assert_eq!(line, "CWMESHCONNECT1 api 8000\n");
                stream.get_mut().write_all(b"OK\n").await.unwrap();

                let mut req_line = String::new();
                loop {
                    req_line.clear();
                    stream.read_line(&mut req_line).await.unwrap();
                    if req_line == "\r\n" || req_line.is_empty() {
                        break;
                    }
                }
                stream
                    .get_mut()
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok",
                    )
                    .await
                    .unwrap();
                stream.get_mut().shutdown().await.unwrap();
            });

            let mut output = Vec::new();
            network_connect_at(
                &socket,
                "api",
                8000,
                DetachedReader::new(stdin_reader),
                &mut output,
            )
            .await
            .unwrap();
            output
        });
        // Dropping `runtime` mirrors process exit in `cw`'s `main()`. With
        // `tokio::io::stdin()` (or any `spawn_blocking` reader), this drop
        // blocks forever while `stdin_writer` remains open.
        drop(runtime);
        done_tx.send(output).unwrap();
    });

    let output = done_rx
        .recv_timeout(Duration::from_secs(30))
        .expect("Tokio runtime shutdown must not block on an open stdin pipe");
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok"
    );

    // Close the pipe write end only after asserting runtime shutdown finished,
    // so the detached reader thread observes EOF and exits cleanly.
    drop(stdin_writer);
    worker.join().unwrap();
}

#[tokio::test]
async fn connect_detached_reader_half_closes_on_pipe_eof_and_drains_response() {
    use std::io::Write as _;

    let (stdin_reader, mut stdin_writer) = std::io::pipe().unwrap();
    stdin_writer.write_all(b"payload-before-eof").unwrap();
    drop(stdin_writer);

    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("mesh.sock");
    let listener = UnixListener::bind(&socket).unwrap();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tokio::io::BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "CWMESHCONNECT1 worker 9000\n");
        stream.get_mut().write_all(b"OK\n").await.unwrap();

        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"payload-before-eof");

        stream
            .get_mut()
            .write_all(b"response-after-pipe-eof")
            .await
            .unwrap();
        stream.get_mut().shutdown().await.unwrap();
    });

    let mut output = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(30),
        network_connect_at(
            &socket,
            "worker",
            9000,
            DetachedReader::new(stdin_reader),
            &mut output,
        ),
    )
    .await
    .expect("half-close drain must not hang")
    .unwrap();
    assert_eq!(output, b"response-after-pipe-eof");
}

#[tokio::test]
async fn connect_half_closes_on_stdin_eof_and_drains_delayed_response() {
    let directory = tempfile::tempdir().unwrap();
    let socket = directory.path().join("mesh.sock");
    let listener = UnixListener::bind(&socket).unwrap();

    // Server reads until client half-closes (EOF), then sends its response.
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = tokio::io::BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await.unwrap();
        assert_eq!(line, "CWMESHCONNECT1 worker 9000\n");
        stream.get_mut().write_all(b"OK\n").await.unwrap();

        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"payload-before-eof");

        tokio::time::sleep(Duration::from_millis(30)).await;
        stream
            .get_mut()
            .write_all(b"response-after-stdin-eof")
            .await
            .unwrap();
        stream.get_mut().shutdown().await.unwrap();
    });

    let mut output = Vec::new();
    tokio::time::timeout(
        TEST_TIMEOUT,
        network_connect_at(
            &socket,
            "worker",
            9000,
            &b"payload-before-eof"[..],
            &mut output,
        ),
    )
    .await
    .expect("half-close drain must not hang")
    .unwrap();
    assert_eq!(output, b"response-after-stdin-eof");
}

#[tokio::test]
async fn forward_fails_fast_on_unpublished_port_and_non_loopback_bind() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let (_dir, socket) = proxy_daemon("app-2", 8080, backend_addr).await;

    // Unpublished port (8081) fails fast with cw ports instructions.
    let err = format!(
        "{:#}",
        bind_network_forward(&socket, "app-2", 8081, IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
            .await
            .unwrap_err()
    );
    assert!(
        err.contains("member app-2 did not answer on port 8081")
            && err.contains("cw ports app-2 --publish 8081 --access creator"),
        "expected unpublished-port error and cw ports hint, got: {err}"
    );

    // Non-loopback bind address is rejected.
    let err = bind_network_forward(&socket, "app-2", 8080, IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        .await
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("loopback"),
        "expected loopback error, got: {err}"
    );
}

#[tokio::test]
async fn forward_handles_concurrent_http_close_after_response() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = backend.accept().await {
            tokio::spawn(async move {
                let mut reader = tokio::io::BufReader::new(stream);
                let mut first_line = String::new();
                if reader.read_line(&mut first_line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut hdr = String::new();
                loop {
                    hdr.clear();
                    if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                        break;
                    }
                }
                let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                let body = format!("hello:{path}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = reader.get_mut().write_all(response.as_bytes()).await;
                let _ = reader.get_mut().shutdown().await;
            });
        }
    });

    let (_dir, socket) = proxy_daemon("web", 8080, backend_addr).await;
    let listener = bind_network_forward(&socket, "web", 8080, IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        .await
        .unwrap();
    let local_addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_network_forward(
        listener,
        socket,
        "web".to_owned(),
        8080,
        async move {
            let _ = stop_rx.await;
        },
    ));

    let mut handles = Vec::new();
    for index in 0..8 {
        handles.push(tokio::spawn(async move {
            let mut client = TcpStream::connect(local_addr).await.unwrap();
            let req = format!(
                "GET /item/{index} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
            );
            client.write_all(req.as_bytes()).await.unwrap();
            let mut resp = String::new();
            tokio::time::timeout(TEST_TIMEOUT, client.read_to_string(&mut resp))
                .await
                .unwrap()
                .unwrap();
            assert!(
                resp.ends_with(&format!("\r\n\r\nhello:/item/{index}")),
                "unexpected response: {resp:?}"
            );
        }));
    }
    for handle in handles {
        handle.await.unwrap();
    }

    let _ = stop_tx.send(());
    server.await.unwrap();
}

#[tokio::test]
async fn forward_handles_http_keep_alive_multiple_requests() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = backend.accept().await {
            tokio::spawn(async move {
                let mut reader = tokio::io::BufReader::new(stream);
                let mut count = 0usize;
                loop {
                    let mut first_line = String::new();
                    if reader.read_line(&mut first_line).await.unwrap_or(0) == 0 {
                        break;
                    }
                    let mut close = false;
                    let mut hdr = String::new();
                    loop {
                        hdr.clear();
                        if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 || hdr == "\r\n" {
                            break;
                        }
                        if hdr.to_ascii_lowercase().starts_with("connection: close") {
                            close = true;
                        }
                    }
                    count += 1;
                    let body = format!("req-{count}");
                    let conn_hdr = if close { "close" } else { "keep-alive" };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nConnection: {conn_hdr}\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if reader.get_mut().write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                    if close {
                        let _ = reader.get_mut().shutdown().await;
                        break;
                    }
                }
            });
        }
    });

    let (_dir, socket) = proxy_daemon("api", 8080, backend_addr).await;
    let listener = bind_network_forward(&socket, "api", 8080, IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
        .await
        .unwrap();
    let local_addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_network_forward(
        listener,
        socket,
        "api".to_owned(),
        8080,
        async move {
            let _ = stop_rx.await;
        },
    ));

    let client = TcpStream::connect(local_addr).await.unwrap();
    let mut reader = tokio::io::BufReader::new(client);
    for (idx, conn_hdr) in [(1, "keep-alive"), (2, "keep-alive"), (3, "close")] {
        let req = format!(
            "GET /step/{idx} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: {conn_hdr}\r\n\r\n"
        );
        reader.get_mut().write_all(req.as_bytes()).await.unwrap();

        let mut content_len = 0usize;
        let mut line = String::new();
        loop {
            line.clear();
            tokio::time::timeout(TEST_TIMEOUT, reader.read_line(&mut line))
                .await
                .unwrap()
                .unwrap();
            if line == "\r\n" {
                break;
            }
            if let Some(val) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                content_len = val.trim().parse().unwrap();
            }
        }
        let mut body = vec![0u8; content_len];
        tokio::time::timeout(TEST_TIMEOUT, reader.read_exact(&mut body))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(body, format!("req-{idx}").as_bytes());
    }

    let _ = stop_tx.send(());
    server.await.unwrap();
}

#[tokio::test]
async fn forward_supports_full_duplex_tcp_half_close() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = backend.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                if stream.read_to_end(&mut req).await.is_ok() && !req.is_empty() {
                    let mut resp = b"ack:".to_vec();
                    resp.extend_from_slice(&req);
                    let _ = stream.write_all(&resp).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });

    let (_dir, socket) = proxy_daemon("worker", 9000, backend_addr).await;
    let listener =
        bind_network_forward(&socket, "worker", 9000, IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
            .await
            .unwrap();
    let local_addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_network_forward(
        listener,
        socket,
        "worker".to_owned(),
        9000,
        async move {
            let _ = stop_rx.await;
        },
    ));

    let mut client = TcpStream::connect(local_addr).await.unwrap();
    client.write_all(b"half-close-payload").await.unwrap();
    client.shutdown().await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(TEST_TIMEOUT, client.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resp, b"ack:half-close-payload");

    let _ = stop_tx.send(());
    server.await.unwrap();
}

#[tokio::test]
async fn forward_handles_websocket_binary_frames_and_clean_close() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend_addr = backend.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = backend.accept().await {
            tokio::spawn(async move {
                let mut reader = tokio::io::BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                if !line.starts_with("GET /ws ") {
                    return;
                }
                loop {
                    line.clear();
                    if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                }
                // Respond with RFC 6455 101 Switching Protocols using a
                // dynamically built synthetic accept value.
                let accept_value = format!("{}=", "A".repeat(27));
                let handshake = format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept_value}\r\n\r\n"
                );
                if reader
                    .get_mut()
                    .write_all(handshake.as_bytes())
                    .await
                    .is_err()
                {
                    return;
                }

                // Read masked client frames (< 126 bytes), echo binary frames unmasked,
                // and reply to a close frame (opcode 0x8) with a clean close frame.
                loop {
                    let mut header = [0u8; 2];
                    if reader.read_exact(&mut header).await.is_err() {
                        break;
                    }
                    let opcode = header[0] & 0x0f;
                    let masked = (header[1] & 0x80) != 0;
                    let len = usize::from(header[1] & 0x7f);
                    let mut mask = [0u8; 4];
                    if masked && reader.read_exact(&mut mask).await.is_err() {
                        break;
                    }
                    let mut payload = vec![0u8; len];
                    if reader.read_exact(&mut payload).await.is_err() {
                        break;
                    }
                    if masked {
                        for (i, byte) in payload.iter_mut().enumerate() {
                            *byte ^= mask[i % 4];
                        }
                    }
                    match opcode {
                        0x2 => {
                            let mut frame = Vec::with_capacity(2 + payload.len());
                            frame.push(0x82); // FIN + binary
                            frame.push(u8::try_from(payload.len()).unwrap());
                            frame.extend_from_slice(&payload);
                            if reader.get_mut().write_all(&frame).await.is_err() {
                                break;
                            }
                        }
                        0x8 => {
                            let mut frame = Vec::with_capacity(2 + payload.len());
                            frame.push(0x88); // FIN + close
                            frame.push(u8::try_from(payload.len()).unwrap());
                            frame.extend_from_slice(&payload);
                            let _ = reader.get_mut().write_all(&frame).await;
                            let _ = reader.get_mut().shutdown().await;
                            break;
                        }
                        _ => break,
                    }
                }
            });
        }
    });

    let (_dir, socket) = proxy_daemon("ws-node", 8080, backend_addr).await;
    let listener =
        bind_network_forward(&socket, "ws-node", 8080, IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
            .await
            .unwrap();
    let local_addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(serve_network_forward(
        listener,
        socket,
        "ws-node".to_owned(),
        8080,
        async move {
            let _ = stop_rx.await;
        },
    ));

    let client = TcpStream::connect(local_addr).await.unwrap();
    let mut reader = tokio::io::BufReader::new(client);
    let client_nonce = format!("{}==", "B".repeat(22));
    let upgrade = format!(
        "GET /ws HTTP/1.1\r\n\
         Host: 127.0.0.1\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {client_nonce}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    reader
        .get_mut()
        .write_all(upgrade.as_bytes())
        .await
        .unwrap();

    let mut status_line = String::new();
    tokio::time::timeout(TEST_TIMEOUT, reader.read_line(&mut status_line))
        .await
        .unwrap()
        .unwrap();
    assert!(status_line.starts_with("HTTP/1.1 101"), "{status_line:?}");
    let mut hdr = String::new();
    loop {
        hdr.clear();
        reader.read_line(&mut hdr).await.unwrap();
        if hdr == "\r\n" {
            break;
        }
    }

    // Send two masked binary frames and verify both echo back intact.
    for payload in [&b"\x00\x01\x02\xfe\xffbinary-1"[..], &b"binary-2-frame"[..]] {
        let mask = [0x37, 0xfa, 0x21, 0x3d];
        let mut frame = Vec::with_capacity(6 + payload.len());
        frame.push(0x82); // FIN + binary
        frame.push(0x80 | u8::try_from(payload.len()).unwrap());
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i % 4]);
        }
        reader.get_mut().write_all(&frame).await.unwrap();

        let mut resp_hdr = [0u8; 2];
        tokio::time::timeout(TEST_TIMEOUT, reader.read_exact(&mut resp_hdr))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp_hdr[0], 0x82);
        let mut resp_body = vec![0u8; usize::from(resp_hdr[1])];
        reader.read_exact(&mut resp_body).await.unwrap();
        assert_eq!(resp_body, payload);
    }

    // Send masked Close frame (code 1000 = normal closure) and verify clean Close echo + EOF.
    let close_code = 1000u16.to_be_bytes();
    let mask = [0x11, 0x22, 0x33, 0x44];
    let close_frame = [
        0x88,
        0x82,
        mask[0],
        mask[1],
        mask[2],
        mask[3],
        close_code[0] ^ mask[0],
        close_code[1] ^ mask[1],
    ];
    reader.get_mut().write_all(&close_frame).await.unwrap();

    let mut close_resp = [0u8; 4];
    tokio::time::timeout(TEST_TIMEOUT, reader.read_exact(&mut close_resp))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(close_resp, [0x88, 0x02, close_code[0], close_code[1]]);

    let mut trailing = Vec::new();
    tokio::time::timeout(TEST_TIMEOUT, reader.read_to_end(&mut trailing))
        .await
        .unwrap()
        .unwrap();
    assert!(trailing.is_empty());

    let _ = stop_tx.send(());
    server.await.unwrap();
}
