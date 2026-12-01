use super::*;

struct RemoveDirOnDrop(PathBuf);

impl Drop for RemoveDirOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn auth_digest_changes_across_org_env_server_token_and_oauth_file_contents() {
    let scratch = tempfile::tempdir().unwrap();
    let dir = scratch.path().join("config");
    std::fs::create_dir_all(&dir).unwrap();

    let base = ResolvedPlatformConfig::static_token("https://codewire.sh", "tok-a", true, None);
    let d_base = auth_digest_hex(&dir, &base.server_url, "org_1", "env_1", &base).unwrap();
    let d_org = auth_digest_hex(&dir, &base.server_url, "org_2", "env_1", &base).unwrap();
    let d_env = auth_digest_hex(&dir, &base.server_url, "org_1", "env_2", &base).unwrap();
    let other_tok =
        ResolvedPlatformConfig::static_token("https://codewire.sh", "tok-b", true, None);
    let d_tok = auth_digest_hex(&dir, &other_tok.server_url, "org_1", "env_1", &other_tok).unwrap();
    let other_srv =
        ResolvedPlatformConfig::static_token("https://other.example", "tok-a", true, None);
    let d_srv = auth_digest_hex(&dir, &other_srv.server_url, "org_1", "env_1", &other_srv).unwrap();

    assert_ne!(d_base, d_org);
    assert_ne!(d_base, d_env);
    assert_ne!(d_base, d_tok);
    assert_ne!(d_base, d_srv);
    assert!(socket_name(&d_base).len() <= 34);

    let oauth_file = dir.join("credentials.json");
    let oauth_cfg =
        ResolvedPlatformConfig::oauth_credentials("https://codewire.sh", oauth_file.clone(), None);
    assert!(
        auth_digest_hex(&dir, &oauth_cfg.server_url, "org_1", "env_1", &oauth_cfg).is_none(),
        "missing OAuth credentials file refuses mux digest"
    );

    std::fs::write(&oauth_file, br#"{"access_token":"v1"}"#).unwrap();
    let d_oauth_1 =
        auth_digest_hex(&dir, &oauth_cfg.server_url, "org_1", "env_1", &oauth_cfg).unwrap();
    std::fs::write(&oauth_file, br#"{"access_token":"v2"}"#).unwrap();
    let d_oauth_2 =
        auth_digest_hex(&dir, &oauth_cfg.server_url, "org_1", "env_1", &oauth_cfg).unwrap();
    assert_ne!(
        d_oauth_1, d_oauth_2,
        "rotated OAuth credentials file produces a distinct mux digest"
    );
}

#[test]
fn idle_and_lifetime_bounds_never_exceed_sixty_seconds() {
    assert_eq!(MAX_IDLE_TIMEOUT, Duration::from_secs(60));
    assert_eq!(HARD_MAX_LIFETIME, Duration::from_secs(60));
    assert_eq!(
        parse_duration("300s").map(|d| d.min(MAX_IDLE_TIMEOUT)),
        Some(Duration::from_secs(60))
    );
    assert!(
        !ALLOWED_WORKER_ENV.contains(&"CW_DERP_ONLY")
            && !ALLOWED_WORKER_ENV.contains(&"CW_TAILNET_SUPPRESS_PEER_DIRECT_UDP"),
        "shared mux workers must never inherit direct-UDP suppression"
    );
}

#[tokio::test]
async fn verified_owner_socket_enforces_private_root_and_peer_uid() {
    let scratch = tempfile::tempdir().unwrap();
    let config_dir = scratch.path().join("missing-nested/platform");
    ensure_private_config_dir(&config_dir).unwrap();
    let sock_dir = codewire_local_vmm::socket_dir::prepare(&config_dir).unwrap();
    let _cleanup = RemoveDirOnDrop(sock_dir.clone());

    let sock_file = "xmux-0123456789abcdef01234567.sock";
    let sock_path = sock_dir.join(sock_file);
    let listener = UnixListener::bind(&sock_path).unwrap();
    set_socket_private(&sock_path).unwrap();

    let accept_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(stream_belongs_to_uid(&stream, current_uid()));
        assert!(!stream_belongs_to_uid(
            &stream,
            current_uid().wrapping_add(1)
        ));
    });

    let (_, client_stream) = connect_verified_owner_socket(&sock_dir, sock_file)
        .await
        .expect("owner socket connects");
    assert!(stream_belongs_to_uid(&client_stream, current_uid()));
    accept_task.await.unwrap();

    forget_all(&config_dir);
    assert!(!sock_path.exists(), "forget_all removes private mux socket");
}

#[tokio::test]
async fn frame_round_trip_and_clean_eof() {
    let (mut a, mut b) = UnixStream::pair().unwrap();
    write_frame(&mut a, TAG_STDOUT, b"hello\n").await.unwrap();
    write_frame(&mut a, TAG_CLOSE_STDIN, &[]).await.unwrap();
    drop(a);

    assert_eq!(
        read_frame(&mut b).await.unwrap(),
        Some((TAG_STDOUT, b"hello\n".to_vec()))
    );
    assert_eq!(
        read_frame(&mut b).await.unwrap(),
        Some((TAG_CLOSE_STDIN, Vec::new()))
    );
    assert_eq!(read_frame(&mut b).await.unwrap(), None);
}
