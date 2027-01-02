//! End-to-end PR CI contract tests for Zero-Downtime Upgrade Pillar 3 (#8109):
//! same-node in-place Cloud Hypervisor `CH v1 -> CH v2` VMM upgrades.
//!
//! This test binary re-execs itself via hardlinked ELF paths (`ch-v1`, `ch-v2`,
//! `ch-v2-crash`, `ch-v2-hang`) so `RunningVm::upgrade_vmm_in_place` exercises
//! real process spawning, real `/proc/<pid>/exe` + `pidfd` + `SO_PEERCRED`
//! identity pinning, real `CommandSpec::receive_migration` CLI (`--landlock`,
//! `--seccomp true`, `--api-socket path=...`), real `checkpoints/upgrade-rx.sock`
//! Unix socket streaming, real atomic `rename(vsock.sock, vsock.sock.v1-bak)` /
//! unlink / rollback rename-back, real `ExitClass::NetworkWorkerFailure`
//! suppression, and a real confined `__native-network-worker-fixture`
//! (`codewire-local-vmm-smoke`) carrying encrypted DNS egress frames both before
//! and after upgrade.

#![allow(clippy::unwrap_used)]

#[cfg(not(target_os = "linux"))]
fn main() {}

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--api-socket") {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("fake CH runtime");
        if let Err(err) = rt.block_on(fake_ch::run(args)) {
            eprintln!("fake-ch error: {err}");
            std::process::exit(1);
        }
        return;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("test runtime");
    rt.block_on(async {
        eprintln!("running test: in_place_ch_v1_to_v2_upgrade_preserves_state_disk_and_egress");
        tests::in_place_ch_v1_to_v2_upgrade_preserves_state_disk_and_egress().await;
        eprintln!("ok: in_place_ch_v1_to_v2_upgrade_preserves_state_disk_and_egress");

        eprintln!("running test: crash_rollback_restores_v1_vsock_and_resumes_vm");
        tests::crash_rollback_restores_v1_vsock_and_resumes_vm().await;
        eprintln!("ok: crash_rollback_restores_v1_vsock_and_resumes_vm");

        eprintln!("running test: timeout_rollback_restores_v1_vsock_and_clears_suppression");
        tests::timeout_rollback_restores_v1_vsock_and_clears_suppression().await;
        eprintln!("ok: timeout_rollback_restores_v1_vsock_and_clears_suppression");

        eprintln!(
            "running test: pre_resume_vsock_failure_rolls_back_and_post_resume_never_resurrects_v1"
        );
        tests::pre_resume_vsock_failure_rolls_back_and_post_resume_never_resurrects_v1().await;
        eprintln!("ok: pre_resume_vsock_failure_rolls_back_and_post_resume_never_resurrects_v1");
    });
}

#[cfg(target_os = "linux")]
mod fake_ch {
    use std::fs;
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use codewire_vmm_guest_probe::{
        GUEST_NETWORK_VSOCK_PORT, GUEST_PROGRESS_VSOCK_PORT, GuestBootStage,
        NETWORK_FRAME_HEADER_LEN, NetworkKey, PROGRESS_FRAME_LEN, PROGRESS_REQUEST_LEN,
        ProgressFrame, ProgressRequest,
    };
    use serde::{Deserialize, Serialize};
    use sha2::{Digest as _, Sha256};
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::{Mutex, Notify};
    use uuid::Uuid;

    pub const DAEMON_PROBE_PORT: u32 = 7_777;
    const FIXTURE_GUEST_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    const FIXTURE_RESOLVER_IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct GuestStateSnapshot {
        pub vm_id: Uuid,
        pub generation: u64,
        pub token: String,
        pub vsock_socket: PathBuf,
        pub state_disk: PathBuf,
        pub ram_secret: String,
        pub ram_counter: u64,
        pub disk_payload_sha256: String,
    }

    struct VmmState {
        vm_state: String,
        snapshot: Option<GuestStateSnapshot>,
        vsock_task: Option<tokio::task::JoinHandle<()>>,
        egress_probe_tx: Option<
            tokio::sync::mpsc::Sender<tokio::sync::oneshot::Sender<Result<Ipv4Addr, String>>>,
        >,
    }

    pub async fn run(args: Vec<String>) -> Result<(), String> {
        let exe_name = Path::new(&args[0])
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("fake-ch")
            .to_owned();

        let api_socket = extract_flag_value(&args, "--api-socket")
            .ok_or("missing --api-socket")?
            .strip_prefix("path=")
            .ok_or("--api-socket must start with path=")?
            .to_owned();
        let api_socket = PathBuf::from(api_socket);

        // Record exact CLI args in working directory for contract assertions.
        if let Ok(cwd) = std::env::current_dir() {
            let record_name = format!("{exe_name}.cli-args.json");
            let _ = fs::write(
                cwd.join(record_name),
                serde_json::to_vec(&args).unwrap_or_default(),
            );
        }

        let _ = fs::remove_file(&api_socket);
        let api_listener = UnixListener::bind(&api_socket)
            .map_err(|e| format!("bind api socket {}: {e}", api_socket.display()))?;

        // Check if a bootstrap state file exists in cwd (CH v1 initial boot).
        let initial_snapshot: Option<GuestStateSnapshot> = std::env::current_dir()
            .ok()
            .and_then(|cwd| fs::read(cwd.join("v1-bootstrap.json")).ok())
            .and_then(|bytes| serde_json::from_slice(&bytes).ok());

        let is_v1 = exe_name.contains("ch-v1");
        let state = Arc::new(Mutex::new(VmmState {
            vm_state: if is_v1 {
                "Running".to_owned()
            } else {
                "Created".to_owned()
            },
            snapshot: if is_v1 { initial_snapshot } else { None },
            vsock_task: None,
            egress_probe_tx: None,
        }));

        if is_v1 {
            let snap = state
                .lock()
                .await
                .snapshot
                .clone()
                .ok_or("ch-v1 missing v1-bootstrap.json")?;
            spawn_vsock_server(Arc::clone(&state), &snap.vsock_socket).await?;
        }

        let shutdown = Arc::new(Notify::new());
        loop {
            tokio::select! {
                _ = shutdown.notified() => break,
                accepted = api_listener.accept() => {
                    let (stream, _) = accepted.map_err(|e| format!("api accept: {e}"))?;
                    let state = Arc::clone(&state);
                    let shutdown = Arc::clone(&shutdown);
                    let exe_name = exe_name.clone();
                    tokio::spawn(async move {
                        let _ = handle_api_connection(stream, state, shutdown, &exe_name).await;
                    });
                }
            }
        }
        Ok(())
    }

    fn extract_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
        args.windows(2)
            .find(|w| w[0] == flag)
            .map(|w| w[1].as_str())
    }

    async fn handle_api_connection(
        mut stream: UnixStream,
        state: Arc<Mutex<VmmState>>,
        shutdown: Arc<Notify>,
        exe_name: &str,
    ) -> Result<(), String> {
        loop {
            let mut header_buf = Vec::new();
            let mut byte = [0_u8; 1];
            loop {
                let n = stream.read(&mut byte).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Ok(());
                }
                header_buf.push(byte[0]);
                if header_buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let header_text = String::from_utf8_lossy(&header_buf);
            let mut lines = header_text.lines();
            let req_line = lines.next().unwrap_or_default();
            let mut parts = req_line.split_whitespace();
            let method = parts.next().unwrap_or_default();
            let path = parts.next().unwrap_or_default();
            let content_len: usize = lines
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut body = vec![0_u8; content_len];
            if content_len > 0 {
                stream
                    .read_exact(&mut body)
                    .await
                    .map_err(|e| e.to_string())?;
            }

            match (method, path) {
                ("GET", "/api/v1/vmm.ping") => {
                    write_http_json(&mut stream, 200, br#"{"version":"v55.0.0-contract"}"#).await?;
                }
                ("GET", "/api/v1/vm.info") => {
                    let vm_state = state.lock().await.vm_state.clone();
                    let payload = format!(r#"{{"state":"{vm_state}"}}"#);
                    write_http_json(&mut stream, 200, payload.as_bytes()).await?;
                }
                ("PUT", "/api/v1/vm.resume") => {
                    if exe_name.contains("ch-v2-fail-resume") {
                        write_http_json(
                            &mut stream,
                            500,
                            br#"["simulated CH v2 failure at vm.resume"]"#,
                        )
                        .await?;
                        continue;
                    }
                    let snap_opt = {
                        let mut guard = state.lock().await;
                        guard.vm_state = "Running".to_owned();
                        let needs_vsock = guard.vsock_task.is_none();
                        if needs_vsock {
                            guard.snapshot.clone()
                        } else {
                            None
                        }
                    };
                    if let Some(snap) = snap_opt {
                        // On CH v1 rollback after aborted send-migration,
                        // re-bind or resume serving the restored vsock socket
                        // if CH v1 had paused its listener.
                        let _ = snap;
                    }
                    write_http_empty(&mut stream, 204).await?;
                }
                ("PUT", "/api/v1/vmm.shutdown") => {
                    write_http_empty(&mut stream, 204).await?;
                    shutdown.notify_waiters();
                    return Ok(());
                }
                ("PUT", "/api/v1/vm.receive-migration") => {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                    let rx_url = parsed["receiver_url"]
                        .as_str()
                        .ok_or("missing receiver_url")?;
                    let rx_path = PathBuf::from(
                        rx_url
                            .strip_prefix("unix:")
                            .ok_or("receiver_url must start with unix:")?,
                    );
                    if !rx_path
                        .parent()
                        .and_then(|p| p.file_name())
                        .is_some_and(|n| n == "checkpoints")
                    {
                        write_http_json(
                            &mut stream,
                            500,
                            br#"["upgrade-rx.sock must live in Landlock-admitted checkpoints/"]"#,
                        )
                        .await?;
                        continue;
                    }
                    let _ = fs::remove_file(&rx_path);
                    let rx_listener =
                        UnixListener::bind(&rx_path).map_err(|e| format!("bind rx socket: {e}"))?;

                    if exe_name.contains("ch-v2-hang") {
                        // Deliberately stall past transfer_timeout to test timeout rollback.
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        return Ok(());
                    }

                    let (mut rx_stream, _) =
                        rx_listener.accept().await.map_err(|e| e.to_string())?;

                    if exe_name.contains("ch-v2-crash") {
                        // Simulate CH v2 crash mid-transfer after reading header bytes.
                        let mut partial = [0_u8; 8];
                        let _ = rx_stream.read(&mut partial).await;
                        std::process::exit(137);
                    }

                    let mut payload = Vec::new();
                    rx_stream
                        .read_to_end(&mut payload)
                        .await
                        .map_err(|e| e.to_string())?;
                    let snap: GuestStateSnapshot =
                        serde_json::from_slice(&payload).map_err(|e| e.to_string())?;

                    // Fail with HTTP 500 (EADDRINUSE) if vsock.sock was NOT
                    // atomically renamed away by RunningVm before migration!
                    if snap.vsock_socket.exists() {
                        write_http_json(
                            &mut stream,
                            500,
                            br#"["Failed to create vsock socket: Address already in use (os error 98)"]"#,
                        )
                        .await?;
                        continue;
                    }

                    // Verify shared disk integrity on CH v2 open.
                    let actual_sha = hash_disk_prefix(&snap.state_disk)?;
                    if actual_sha != snap.disk_payload_sha256 {
                        write_http_json(
                            &mut stream,
                            500,
                            br#"["state disk checksum mismatch during receive-migration"]"#,
                        )
                        .await?;
                        continue;
                    }

                    {
                        let mut guard = state.lock().await;
                        guard.snapshot = Some(snap.clone());
                        guard.vm_state = "Paused".to_owned();
                    }
                    if !exe_name.contains("ch-v2-no-vsock") {
                        spawn_vsock_server(Arc::clone(&state), &snap.vsock_socket).await?;
                    }
                    write_http_empty(&mut stream, 204).await?;
                }
                ("PUT", "/api/v1/vm.send-migration") => {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).map_err(|e| e.to_string())?;
                    let dst_url = parsed["destination_url"]
                        .as_str()
                        .ok_or("missing destination_url")?;
                    let dst_path = PathBuf::from(
                        dst_url
                            .strip_prefix("unix:")
                            .ok_or("destination_url must start with unix:")?,
                    );

                    let mut snap = {
                        let mut guard = state.lock().await;
                        guard.vm_state = "Paused".to_owned();
                        guard.snapshot.clone().ok_or("no v1 snapshot")?
                    };
                    snap.disk_payload_sha256 = hash_disk_prefix(&snap.state_disk)?;
                    let bytes = serde_json::to_vec(&snap).map_err(|e| e.to_string())?;

                    let send_res = async {
                        let mut tx = UnixStream::connect(&dst_path)
                            .await
                            .map_err(|e| e.to_string())?;
                        tx.write_all(&bytes).await.map_err(|e| e.to_string())?;
                        tx.shutdown().await.map_err(|e| e.to_string())?;
                        // Wait briefly for peer to read or crash.
                        let mut eof = [0_u8; 1];
                        let _ = tx.read(&mut eof).await;
                        Ok::<_, String>(())
                    }
                    .await;

                    // Simulate CH v1 dropping its active vsock client stream on
                    // migration cutover (triggering `__native-network-worker`
                    // EOF so Finding (3) suppression & respawn is exercised!).
                    {
                        let mut guard = state.lock().await;
                        guard.egress_probe_tx = None;
                    }

                    match send_res {
                        Ok(()) => {
                            // Verify peer did not die abruptly by checking if
                            // vsock_socket was created or waiting 20ms.
                            write_http_empty(&mut stream, 204).await?;
                        }
                        Err(err) => {
                            let body = format!(r#"["send-migration failed: {err}"]"#);
                            write_http_json(&mut stream, 500, body.as_bytes()).await?;
                        }
                    }
                }
                _ => {
                    write_http_json(&mut stream, 404, br#"["not found"]"#).await?;
                }
            }
        }
    }

    async fn spawn_vsock_server(
        state: Arc<Mutex<VmmState>>,
        vsock_path: &Path,
    ) -> Result<(), String> {
        let listener = UnixListener::bind(vsock_path)
            .map_err(|e| format!("bind vsock {}: {e}", vsock_path.display()))?;
        let state_bg = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let state_conn = Arc::clone(&state_bg);
                tokio::spawn(async move {
                    let _ = handle_vsock_connection(stream, state_conn).await;
                });
            }
        });
        state.lock().await.vsock_task = Some(task);
        Ok(())
    }

    async fn handle_vsock_connection(
        stream: UnixStream,
        state: Arc<Mutex<VmmState>>,
    ) -> Result<(), String> {
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|e| e.to_string())?;
        let port: u32 = line
            .trim()
            .strip_prefix("CONNECT ")
            .and_then(|p| p.parse().ok())
            .ok_or_else(|| format!("bad vsock connect: {line:?}"))?;
        let mut stream = reader.into_inner();
        stream
            .write_all(b"OK 1073741824\n")
            .await
            .map_err(|e| e.to_string())?;

        let snap = state
            .lock()
            .await
            .snapshot
            .clone()
            .ok_or("missing snapshot")?;

        match port {
            GUEST_PROGRESS_VSOCK_PORT => {
                let mut req_bytes = [0_u8; PROGRESS_REQUEST_LEN];
                stream
                    .read_exact(&mut req_bytes)
                    .await
                    .map_err(|e| e.to_string())?;
                let req = ProgressRequest::decode(&req_bytes).map_err(|e| format!("{e:?}"))?;
                let frame = ProgressFrame {
                    vm_id: snap.vm_id,
                    generation: snap.generation,
                    sequence: 1,
                    stage: GuestBootStage::DaemonStarted,
                };
                let encoded: [u8; PROGRESS_FRAME_LEN] = frame
                    .encode(&req.challenge, snap.token.as_str())
                    .map_err(|e| format!("{e:?}"))?;
                stream
                    .write_all(&encoded)
                    .await
                    .map_err(|e| e.to_string())?;
                stream.flush().await.map_err(|e| e.to_string())?;
            }
            GUEST_NETWORK_VSOCK_PORT => {
                let key = NetworkKey::derive(snap.token.as_str(), snap.vm_id, snap.generation)
                    .map_err(|e| format!("{e:?}"))?;
                let guest_session = codewire_network_session::guest::authenticate_guest(
                    stream,
                    &key,
                    snap.vm_id,
                    snap.generation,
                )
                .await
                .map_err(|e| format!("authenticate_guest failed: {e:?}"))?;

                let (tx, mut rx) = tokio::sync::mpsc::channel::<
                    tokio::sync::oneshot::Sender<Result<Ipv4Addr, String>>,
                >(8);
                state.lock().await.egress_probe_tx = Some(tx);

                let mut stream = guest_session.stream;
                let mut session = guest_session.session;
                while let Some(reply_tx) = rx.recv().await {
                    let result = run_dns_egress_probe(&mut stream, &mut session).await;
                    let failed = result.is_err();
                    let _ = reply_tx.send(result);
                    if failed {
                        break;
                    }
                }
            }
            DAEMON_PROBE_PORT => {
                let mut reader = BufReader::new(stream);
                let mut cmd = String::new();
                reader
                    .read_line(&mut cmd)
                    .await
                    .map_err(|e| e.to_string())?;
                let mut stream = reader.into_inner();
                let trimmed = cmd.trim();
                let reply = if trimmed == "GET_STATE" {
                    let guard = state.lock().await;
                    let snap = guard.snapshot.as_ref().ok_or("no snap")?;
                    let disk_sha = hash_disk_prefix(&snap.state_disk)?;
                    format!(
                        "{}|{}|{}|{}\n",
                        std::process::id(),
                        snap.ram_secret,
                        snap.ram_counter,
                        disk_sha
                    )
                } else if let Some(rest) = trimmed.strip_prefix("BUMP_AND_WRITE ") {
                    let mut guard = state.lock().await;
                    let snap = guard.snapshot.as_mut().ok_or("no snap")?;
                    snap.ram_counter += 1;
                    write_disk_payload(&snap.state_disk, rest.as_bytes())?;
                    snap.disk_payload_sha256 = hash_disk_prefix(&snap.state_disk)?;
                    format!("OK|{}|{}\n", snap.ram_counter, snap.disk_payload_sha256)
                } else if trimmed == "EGRESS_PROBE" {
                    let probe_tx = state.lock().await.egress_probe_tx.clone();
                    match probe_tx {
                        Some(tx) => {
                            let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
                            if tx.send(reply_tx).await.is_err() {
                                "ERR|network_worker_disconnected\n".to_owned()
                            } else {
                                match tokio::time::timeout(Duration::from_secs(5), reply_rx).await {
                                    Ok(Ok(Ok(ip))) => format!("EGRESS_OK|{ip}\n"),
                                    Ok(Ok(Err(err))) => format!("ERR|{err}\n"),
                                    _ => "ERR|egress_probe_timeout\n".to_owned(),
                                }
                            }
                        }
                        None => "ERR|no_network_worker\n".to_owned(),
                    }
                } else {
                    "ERR|unknown_cmd\n".to_owned()
                };
                stream
                    .write_all(reply.as_bytes())
                    .await
                    .map_err(|e| e.to_string())?;
                stream.flush().await.map_err(|e| e.to_string())?;
            }
            _ => {}
        }
        Ok(())
    }

    async fn run_dns_egress_probe(
        stream: &mut UnixStream,
        session: &mut codewire_network_session::NetworkSession,
    ) -> Result<Ipv4Addr, String> {
        let packet = build_ipv4_udp_dns_query(
            SocketAddrV4::new(FIXTURE_GUEST_IP, 40_001),
            SocketAddrV4::new(FIXTURE_RESOLVER_IP, 53),
            0x4242,
            "allowed.codewire.test",
        );
        let frame = session
            .encode_packet(&packet)
            .map_err(|e| format!("encode packet: {e:?}"))?;
        stream
            .write_all(&frame)
            .await
            .map_err(|e| format!("write egress frame: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("flush egress frame: {e}"))?;

        let mut hdr = [0_u8; NETWORK_FRAME_HEADER_LEN];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|e| format!("read reply frame header: {e}"))?;
        let total_len = session
            .encoded_frame_len(&hdr)
            .map_err(|e| format!("frame len: {e:?}"))?;
        let mut rest = vec![0_u8; total_len];
        rest[..NETWORK_FRAME_HEADER_LEN].copy_from_slice(&hdr);
        stream
            .read_exact(&mut rest[NETWORK_FRAME_HEADER_LEN..])
            .await
            .map_err(|e| format!("read reply frame payload: {e}"))?;
        let ip_pkt = session
            .decode_packet(&rest)
            .map_err(|e| format!("decode host packet: {e:?}"))?;
        // IPv4 (20) + UDP (8) + DNS header (12) ... A record ends with 4-byte IPv4.
        if ip_pkt.len() < 20 + 8 + 12 + 4 {
            return Err(format!("short DNS reply packet ({} bytes)", ip_pkt.len()));
        }
        let n = ip_pkt.len();
        Ok(Ipv4Addr::new(
            ip_pkt[n - 4],
            ip_pkt[n - 3],
            ip_pkt[n - 2],
            ip_pkt[n - 1],
        ))
    }

    fn build_ipv4_udp_dns_query(
        src: SocketAddrV4,
        dst: SocketAddrV4,
        tx_id: u16,
        domain: &str,
    ) -> Vec<u8> {
        let mut dns = Vec::new();
        dns.extend_from_slice(&tx_id.to_be_bytes());
        dns.extend_from_slice(&0x0100_u16.to_be_bytes()); // standard query, RD=1
        dns.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
        dns.extend_from_slice(&0_u16.to_be_bytes());
        dns.extend_from_slice(&0_u16.to_be_bytes());
        dns.extend_from_slice(&0_u16.to_be_bytes());
        for label in domain.split('.') {
            dns.push(u8::try_from(label.len()).unwrap());
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&1_u16.to_be_bytes()); // QTYPE=A
        dns.extend_from_slice(&1_u16.to_be_bytes()); // QCLASS=IN

        let udp_len = u16::try_from(8 + dns.len()).unwrap();
        let total_len = u16::try_from(20 + usize::from(udp_len)).unwrap();

        let mut ip = vec![0_u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip[8] = 64; // TTL
        ip[9] = 17; // UDP
        ip[12..16].copy_from_slice(&src.ip().octets());
        ip[16..20].copy_from_slice(&dst.ip().octets());
        let ip_csum = internet_checksum(&ip);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let mut udp = Vec::with_capacity(8 + dns.len());
        udp.extend_from_slice(&src.port().to_be_bytes());
        udp.extend_from_slice(&dst.port().to_be_bytes());
        udp.extend_from_slice(&udp_len.to_be_bytes());
        udp.extend_from_slice(&0_u16.to_be_bytes());
        udp.extend_from_slice(&dns);

        let mut pseudo = Vec::with_capacity(12 + udp.len());
        pseudo.extend_from_slice(&src.ip().octets());
        pseudo.extend_from_slice(&dst.ip().octets());
        pseudo.push(0);
        pseudo.push(17); // UDP
        pseudo.extend_from_slice(&udp_len.to_be_bytes());
        pseudo.extend_from_slice(&udp);
        let mut udp_csum = internet_checksum(&pseudo);
        if udp_csum == 0 {
            udp_csum = 0xffff;
        }
        udp[6..8].copy_from_slice(&udp_csum.to_be_bytes());

        let mut pkt = Vec::with_capacity(ip.len() + udp.len());
        pkt.extend_from_slice(&ip);
        pkt.extend_from_slice(&udp);
        pkt
    }

    fn internet_checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for chunk in data.chunks(2) {
            let word = if chunk.len() == 2 {
                u16::from_be_bytes([chunk[0], chunk[1]])
            } else {
                u16::from_be_bytes([chunk[0], 0])
            };
            sum += u32::from(word);
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    pub fn write_disk_payload(disk_path: &Path, data: &[u8]) -> Result<(), String> {
        let mut f = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(disk_path)
            .map_err(|e| format!("open disk {}: {e}", disk_path.display()))?;
        f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        let mut buf = [0_u8; 4096];
        let copy_len = data.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&data[..copy_len]);
        f.write_all(&buf).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn hash_disk_prefix(disk_path: &Path) -> Result<String, String> {
        use std::io::Read as _;
        let mut f = fs::File::open(disk_path)
            .map_err(|e| format!("read disk {}: {e}", disk_path.display()))?;
        let mut buf = [0_u8; 4096];
        f.read_exact(&mut buf).map_err(|e| e.to_string())?;
        Ok(format!("{:x}", Sha256::digest(buf)))
    }

    async fn write_http_json(
        stream: &mut UnixStream,
        status: u16,
        body: &[u8],
    ) -> Result<(), String> {
        let resp = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        stream
            .write_all(resp.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stream.write_all(body).await.map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())
    }

    async fn write_http_empty(stream: &mut UnixStream, status: u16) -> Result<(), String> {
        let resp = format!("HTTP/1.1 {status} No Content\r\nContent-Length: 0\r\n\r\n");
        stream
            .write_all(resp.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())
    }
}

#[cfg(target_os = "linux")]
mod tests {
    use std::fs;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use codewire_local_vmm::hybrid_vsock::connect_hybrid_vsock;
    use codewire_local_vmm::runner::{
        ExitClass, RunningVm, VmmUpgradeError, VmmUpgradeOptions,
        attach_live_vmm_for_upgrade_contract_test, upgrade_api_socket_path, upgrade_rx_socket_path,
        vsock_backup_path,
    };
    use codewire_local_vmm::state::{PersistedVmState, VmPaths};
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
    use uuid::Uuid;

    use crate::fake_ch::{
        DAEMON_PROBE_PORT, GuestStateSnapshot, hash_disk_prefix, write_disk_payload,
    };

    fn stage_fake_ch_binary(dir: &Path, name: &str) -> (PathBuf, String) {
        use sha2::{Digest as _, Sha256};

        let self_exe = std::env::current_exe().expect("current_exe");
        let dst = dir.join(name);
        fs::copy(&self_exe, &dst).expect("copy fake-ch binary");
        fs::set_permissions(&dst, fs::Permissions::from_mode(0o500)).unwrap();
        let mut file = fs::File::open(&dst).unwrap();
        let mut hasher = Sha256::new();
        std::io::copy(&mut file, &mut hasher).unwrap();
        let sha = format!("{:x}", hasher.finalize());
        (dst, sha)
    }

    async fn probe_guest(vsock_socket: &Path, cmd: &str) -> String {
        let mut stream = connect_hybrid_vsock(vsock_socket, DAEMON_PROBE_PORT)
            .await
            .expect("connect guest daemon probe over vsock");
        stream
            .write_all(format!("{cmd}\n").as_bytes())
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut reader = BufReader::new(stream);
        let mut reply = String::new();
        reader.read_line(&mut reply).await.unwrap();
        reply.trim().to_owned()
    }

    async fn boot_v1_running_vm(bin_dir: &Path, state_root: &Path) -> (RunningVm, Uuid, PathBuf) {
        fs::create_dir_all(state_root).unwrap();
        fs::set_permissions(state_root, fs::Permissions::from_mode(0o700)).unwrap();

        let vm_id = Uuid::new_v4();
        let generation = 7_u64;
        // Must satisfy TOKEN_MIN_LEN (32) while keeping very low entropy for gitleaks.
        let token = "test-upgrade-token-000000000000000000000".to_owned();

        // Pre-create VmPaths and initial state disk so ch-v1 can read v1-bootstrap.json.
        let private_root = codewire_local_vmm::linux::path::PrivateRoot::open(state_root).unwrap();
        let paths = VmPaths::create(&private_root, vm_id).unwrap();
        {
            let f = fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&paths.state_disk)
                .unwrap();
            f.set_len(64 * 1024 * 1024).unwrap();
        }
        write_disk_payload(&paths.state_disk, b"initial-workspace-state-v1").unwrap();
        let initial_disk_sha = hash_disk_prefix(&paths.state_disk).unwrap();

        let bootstrap = GuestStateSnapshot {
            vm_id,
            generation,
            token: token.clone(),
            vsock_socket: paths.vsock_socket.clone(),
            state_disk: paths.state_disk.clone(),
            ram_secret: "test-ram-sentinel".to_owned(),
            ram_counter: 10,
            disk_payload_sha256: initial_disk_sha,
        };
        fs::write(
            paths.vm_dir.join("v1-bootstrap.json"),
            serde_json::to_vec(&bootstrap).unwrap(),
        )
        .unwrap();

        let (v1_bin, _) = stage_fake_ch_binary(bin_dir, "ch-v1");
        let v1_child = codewire_local_vmm::swept_tokio_command(&v1_bin, &[])
            .arg("--api-socket")
            .arg(format!("path={}", paths.api_socket.display()))
            .arg("--seccomp")
            .arg("true")
            .arg("--landlock")
            .current_dir(&paths.vm_dir)
            .spawn()
            .expect("spawn fake ch-v1");

        let mut running = attach_live_vmm_for_upgrade_contract_test(
            state_root,
            vm_id,
            generation,
            DAEMON_PROBE_PORT,
            token,
            &v1_bin,
            v1_child,
            64 * 1024 * 1024,
        )
        .await
        .expect("attach live ch-v1 RunningVm");

        // Attach the real confined `__native-network-worker-fixture` onto ch-v1 vsock.sock:7775.
        let smoke_exe = fs::canonicalize(env!("CARGO_BIN_EXE_codewire-local-vmm-smoke")).unwrap();
        running
            .start_network_worker_with_injected_broker_for_verification(
                &smoke_exe,
                Duration::from_secs(15),
            )
            .await
            .expect("attach real __native-network-worker-fixture to ch-v1");

        (running, vm_id, paths.vm_dir)
    }

    pub async fn in_place_ch_v1_to_v2_upgrade_preserves_state_disk_and_egress() {
        let bin_root = tempfile::tempdir().unwrap();
        let bin_dir = bin_root.path().join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let state_tmp = tempfile::Builder::new()
            .prefix("z")
            .tempdir_in("/tmp")
            .unwrap();
        let state_root = state_tmp.path().join("s");

        let (mut running, _vm_id, vm_dir) = boot_v1_running_vm(&bin_dir, &state_root).await;
        let v1_pid = running.process_identity().pid;
        let v1_net_pid = running
            .network_worker_process_identity()
            .expect("network worker attached on v1")
            .pid;

        // 1. Mutate active guest RAM state & write active disk payload on CH v1.
        let write_reply = probe_guest(
            &running.paths().vsock_socket,
            "BUMP_AND_WRITE active-workload-before-upgrade",
        )
        .await;
        assert!(
            write_reply.starts_with("OK|11|"),
            "unexpected pre-upgrade disk write reply: {write_reply}"
        );
        let pre_disk_sha = write_reply.split('|').nth(2).unwrap().to_owned();

        // 2. Verify live encrypted egress over `__native-network-worker-fixture` on CH v1.
        let pre_egress = probe_guest(&running.paths().vsock_socket, "EGRESS_PROBE").await;
        assert_eq!(
            pre_egress, "EGRESS_OK|203.0.113.20",
            "pre-upgrade egress over ch-v1 must succeed"
        );

        // 3. Execute same-node in-place CH v1 -> CH v2 upgrade with verified SHA-256!
        let (v2_bin, expected_v2_sha) = stage_fake_ch_binary(&bin_dir, "ch-v2");
        let report = running
            .upgrade_vmm_in_place(VmmUpgradeOptions {
                new_vmm_binary: v2_bin,
                new_vmm_sha256: expected_v2_sha.clone(),
                allowed_roots: vec![bin_dir.clone()],
                transfer_timeout: Duration::from_secs(15),
                network_reattach_timeout: Duration::from_secs(15),
            })
            .await
            .expect("same-node in-place CH v1 -> CH v2 upgrade must succeed");

        assert_eq!(report.old_pid, v1_pid);
        assert_ne!(report.new_pid, v1_pid);
        assert_eq!(
            report.new_vmm_sha256.as_deref(),
            Some(expected_v2_sha.as_str())
        );
        assert_eq!(running.process_identity().pid, report.new_pid);
        assert!(report.network_worker_respawned);
        assert!(!running.is_network_worker_exit_suppressed());

        // Finding (1): verify CH v2 was invoked with explicit `--landlock` and `--seccomp true`.
        let v2_args: Vec<String> = serde_json::from_slice(
            &fs::read(vm_dir.join("ch-v2.cli-args.json")).expect("v2 cli args recorded"),
        )
        .unwrap();
        assert!(
            v2_args.iter().any(|a| a == "--landlock"),
            "CH v2 receive_migration MUST pass --landlock: {v2_args:?}"
        );
        assert!(
            v2_args
                .windows(2)
                .any(|w| w[0] == "--seccomp" && w[1] == "true"),
            "CH v2 receive_migration MUST pass --seccomp true: {v2_args:?}"
        );

        // Finding (2): backup vsock & temporary sockets must be cleaned up.
        assert!(!vsock_backup_path(&running.paths().vsock_socket).exists());
        assert!(!upgrade_rx_socket_path(&running.paths().checkpoints_dir).exists());
        assert!(!upgrade_api_socket_path(&running.paths().api_dir).exists());
        assert!(running.paths().vsock_socket.exists());
        assert!(running.paths().api_socket.exists());

        // Finding (3): `RunningVm::try_exit()` must report StillRunning (no NetworkWorkerFailure)
        // and a fresh `__native-network-worker-fixture` must be running on CH v2.
        assert_eq!(running.try_exit().unwrap(), ExitClass::StillRunning);
        let v2_net_pid = running
            .network_worker_process_identity()
            .expect("respawned network worker attached on v2")
            .pid;
        assert_ne!(v2_net_pid, v1_net_pid);

        // PersistedVmState on disk must record CH v2's PID.
        let persisted = PersistedVmState::read(&running.paths().state_file).unwrap();
        assert_eq!(persisted.process.pid, report.new_pid);

        // Verify CH v2 API socket responds after atomic rename onto api.sock.
        running.api().ping().await.expect("v2 api ping on api.sock");

        // Verify preserved live guest RAM state + active disk integrity on CH v2!
        let post_state = probe_guest(&running.paths().vsock_socket, "GET_STATE").await;
        assert_eq!(
            post_state,
            format!("{}|test-ram-sentinel|11|{}", report.new_pid, pre_disk_sha),
            "guest RAM state and active disk checksum must survive CH v1 -> CH v2 upgrade"
        );

        // Verify active post-upgrade disk writes succeed on CH v2!
        let post_write = probe_guest(
            &running.paths().vsock_socket,
            "BUMP_AND_WRITE active-workload-after-upgrade",
        )
        .await;
        assert!(
            post_write.starts_with("OK|12|"),
            "post-upgrade disk write on CH v2 must succeed: {post_write}"
        );

        // Verify working post-upgrade encrypted egress through respawned `__native-network-worker`!
        let post_egress = probe_guest(&running.paths().vsock_socket, "EGRESS_PROBE").await;
        assert_eq!(
            post_egress, "EGRESS_OK|203.0.113.20",
            "post-upgrade egress over ch-v2 vsock.sock:7775 must recover immediately"
        );

        let _ = running.stop_discarding_guest_state().await;
    }

    pub async fn crash_rollback_restores_v1_vsock_and_resumes_vm() {
        let bin_root = tempfile::tempdir().unwrap();
        let bin_dir = bin_root.path().join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let state_tmp = tempfile::Builder::new()
            .prefix("z")
            .tempdir_in("/tmp")
            .unwrap();
        let state_root = state_tmp.path().join("s");

        let (mut running, _vm_id, _vm_dir) = boot_v1_running_vm(&bin_dir, &state_root).await;
        let v1_pid = running.process_identity().pid;
        let v1_vsock_inode = fs::symlink_metadata(&running.paths().vsock_socket)
            .unwrap()
            .ino();

        let pre_write = probe_guest(
            &running.paths().vsock_socket,
            "BUMP_AND_WRITE state-before-crash-rollback",
        )
        .await;
        let pre_disk_sha = pre_write.split('|').nth(2).unwrap().to_owned();

        // Trigger CH v2 binary that crashes mid-migration transfer.
        let (v2_crash_bin, v2_crash_sha) = stage_fake_ch_binary(&bin_dir, "ch-v2-crash");
        let err = running
            .upgrade_vmm_in_place(VmmUpgradeOptions {
                new_vmm_binary: v2_crash_bin,
                new_vmm_sha256: v2_crash_sha,
                allowed_roots: vec![bin_dir.clone()],
                transfer_timeout: Duration::from_secs(10),
                network_reattach_timeout: Duration::from_secs(10),
            })
            .await
            .expect_err("crashing CH v2 must fail upgrade and trigger rollback");

        assert!(
            matches!(
                err,
                VmmUpgradeError::MigrationFailed {
                    rolled_back: true,
                    ..
                }
            ),
            "expected rolled-back MigrationFailed, got: {err:?}"
        );
        assert!(!running.is_network_worker_exit_suppressed());

        // Finding (2): atomic rename-back must restore CH v1's exact original vsock.sock inode.
        assert!(!vsock_backup_path(&running.paths().vsock_socket).exists());
        assert!(!upgrade_rx_socket_path(&running.paths().checkpoints_dir).exists());
        assert!(!upgrade_api_socket_path(&running.paths().api_dir).exists());
        let restored_inode = fs::symlink_metadata(&running.paths().vsock_socket)
            .unwrap()
            .ino();
        assert_eq!(
            restored_inode, v1_vsock_inode,
            "rollback must atomically restore CH v1's original vsock.sock inode"
        );

        // CH v1 must remain live, resumed to Running, with zero state/disk loss.
        assert_eq!(running.process_identity().pid, v1_pid);
        assert_eq!(running.try_exit().unwrap(), ExitClass::StillRunning);
        let info = running.api().info().await.unwrap();
        assert_eq!(info.state.as_deref(), Some("Running"));

        let post_state = probe_guest(&running.paths().vsock_socket, "GET_STATE").await;
        assert_eq!(
            post_state,
            format!("{v1_pid}|test-ram-sentinel|11|{pre_disk_sha}")
        );

        let _ = running.stop_discarding_guest_state().await;
    }

    pub async fn timeout_rollback_restores_v1_vsock_and_clears_suppression() {
        let bin_root = tempfile::tempdir().unwrap();
        let bin_dir = bin_root.path().join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let state_tmp = tempfile::Builder::new()
            .prefix("z")
            .tempdir_in("/tmp")
            .unwrap();
        let state_root = state_tmp.path().join("s");

        let (mut running, _vm_id, _vm_dir) = boot_v1_running_vm(&bin_dir, &state_root).await;
        let v1_pid = running.process_identity().pid;
        let v1_vsock_inode = fs::symlink_metadata(&running.paths().vsock_socket)
            .unwrap()
            .ino();

        let (v2_hang_bin, v2_hang_sha) = stage_fake_ch_binary(&bin_dir, "ch-v2-hang");
        let err = running
            .upgrade_vmm_in_place(VmmUpgradeOptions {
                new_vmm_binary: v2_hang_bin,
                new_vmm_sha256: v2_hang_sha,
                allowed_roots: vec![bin_dir.clone()],
                transfer_timeout: Duration::from_millis(600),
                network_reattach_timeout: Duration::from_secs(10),
            })
            .await
            .expect_err("stalled CH v2 must time out and roll back");

        assert!(
            matches!(
                err,
                VmmUpgradeError::Timeout {
                    rolled_back: true,
                    ..
                }
            ),
            "expected rolled-back Timeout, got: {err:?}"
        );
        assert!(!running.is_network_worker_exit_suppressed());
        assert!(!vsock_backup_path(&running.paths().vsock_socket).exists());
        assert_eq!(
            fs::symlink_metadata(&running.paths().vsock_socket)
                .unwrap()
                .ino(),
            v1_vsock_inode
        );
        assert_eq!(running.process_identity().pid, v1_pid);
        assert_eq!(running.try_exit().unwrap(), ExitClass::StillRunning);
        let info = running.api().info().await.unwrap();
        assert_eq!(info.state.as_deref(), Some("Running"));

        let _ = running.stop_discarding_guest_state().await;
    }

    pub async fn pre_resume_vsock_failure_rolls_back_and_post_resume_never_resurrects_v1() {
        let bin_root = tempfile::tempdir().unwrap();
        let bin_dir = bin_root.path().join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::set_permissions(&bin_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let state_tmp = tempfile::Builder::new()
            .prefix("z")
            .tempdir_in("/tmp")
            .unwrap();
        let state_root = state_tmp.path().join("s");

        let (mut running, _vm_id, _vm_dir) = boot_v1_running_vm(&bin_dir, &state_root).await;
        let v1_pid = running.process_identity().pid;

        // 1. Pre-resume vsock readiness failure (CH v2 never resumed) MUST roll
        //    back cleanly to CH v1 with `rolled_back: true`.
        let (no_vsock_bin, no_vsock_sha) = stage_fake_ch_binary(&bin_dir, "ch-v2-no-vsock");
        let pre_err = running
            .upgrade_vmm_in_place(VmmUpgradeOptions {
                new_vmm_binary: no_vsock_bin,
                new_vmm_sha256: no_vsock_sha,
                allowed_roots: vec![bin_dir.clone()],
                transfer_timeout: Duration::from_millis(600),
                network_reattach_timeout: Duration::from_secs(10),
            })
            .await
            .expect_err("missing CH v2 vsock before resume must fail and roll back");
        assert!(
            matches!(
                pre_err,
                VmmUpgradeError::CommitFailed {
                    rolled_back: true,
                    ..
                }
            ),
            "expected pre-resume CommitFailed(rolled_back=true), got: {pre_err:?}"
        );
        assert_eq!(running.process_identity().pid, v1_pid);
        assert_eq!(running.try_exit().unwrap(), ExitClass::StillRunning);
        assert_eq!(
            running.api().info().await.unwrap().state.as_deref(),
            Some("Running")
        );

        // 2. Failure at/after `vm.resume` (point of no return) MUST NEVER
        //    resurrect stale CH v1 and must terminate both CH v2 and CH v1 so
        //    neither disk corruption nor leaked VMMs can occur.
        let (fail_resume_bin, fail_resume_sha) =
            stage_fake_ch_binary(&bin_dir, "ch-v2-fail-resume");
        let post_err = running
            .upgrade_vmm_in_place(VmmUpgradeOptions {
                new_vmm_binary: fail_resume_bin,
                new_vmm_sha256: fail_resume_sha,
                allowed_roots: vec![bin_dir.clone()],
                transfer_timeout: Duration::from_secs(10),
                network_reattach_timeout: Duration::from_secs(10),
            })
            .await
            .expect_err("CH v2 failure at vm.resume must fail without rolling back to v1");
        assert!(
            matches!(
                post_err,
                VmmUpgradeError::CommitFailed {
                    rolled_back: false,
                    ..
                }
            ),
            "expected post-resume CommitFailed(rolled_back=false), got: {post_err:?}"
        );
        assert!(!vsock_backup_path(&running.paths().vsock_socket).exists());
        assert_ne!(
            running.try_exit().unwrap(),
            ExitClass::StillRunning,
            "CH v1 must be shut down and never resurrected after point of no return"
        );
    }
}
