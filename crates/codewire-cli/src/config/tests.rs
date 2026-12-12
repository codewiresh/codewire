use super::*;

#[test]
fn a_config_read_error_says_its_reason_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("config.json")).unwrap();
    let error = anyhow::Error::new(load_platform_config(dir.path()).unwrap_err());
    let shown = crate::error_report::sentence(&error);
    let reason = std::fs::read(dir.path().join("config.json"))
        .unwrap_err()
        .to_string();
    assert_eq!(shown.matches(&reason).count(), 1, "{shown}");
    assert!(shown.starts_with("read config "), "{shown}");
}

fn paths(home: &Path, env: &impl Env) -> ResolvePaths {
    ResolvePaths::from_home_and_env(home.to_path_buf(), env).unwrap()
}

/// A saved OAuth login for an unreachable server, so any network call
/// would fail: the account is read without one.
fn signed_in_home() -> (tempfile::TempDir, ResolvePaths) {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([("HOME", home.path().to_str().unwrap())]);
    let paths = paths(home.path(), &env);
    save_platform_config(
        &paths.platform_config_dir,
        &PlatformConfig {
            server_url: "https://offline.invalid".to_owned(),
            default_org: "org-1".to_owned(),
            deployment_ca: None,
        },
    )
    .unwrap();
    save_account(
        &paths.platform_config_dir,
        &SavedAccount {
            server_url: "https://offline.invalid".to_owned(),
            user_id: "user-1".to_owned(),
        },
    )
    .unwrap();
    fs::write(oauth_credentials_path(&paths.platform_config_dir), b"{}").unwrap();
    (home, paths)
}

#[test]
fn the_local_account_is_read_offline_from_saved_login_state() {
    let (_home, paths) = signed_in_home();
    assert_eq!(
        local_account(None, &paths, &MapEnv::default()),
        Some(LocalAccount {
            server_url: "https://offline.invalid".to_owned(),
            organization_id: "org-1".to_owned(),
            user_id: "user-1".to_owned(),
        })
    );
    // The same server named explicitly is still that login.
    assert!(
        local_account(
            Some("https://offline.invalid/".to_owned()),
            &paths,
            &MapEnv::default()
        )
        .is_some()
    );
}

#[test]
fn no_local_account_when_signed_out_on_an_api_key_or_another_server() {
    let (_home, paths) = signed_in_home();
    // An organization API key.
    let api_key = MapEnv::new([(CODEWIRE_API_KEY_ENV, "cw_synthetic_key")]);
    assert_eq!(local_account(None, &paths, &api_key), None);
    // A server override with no login of its own.
    let other = MapEnv::new([(CODEWIRE_SERVER_URL_ENV, "https://other.invalid")]);
    assert_eq!(local_account(None, &paths, &other), None);
    assert_eq!(
        local_account(
            Some("https://other.invalid".to_owned()),
            &paths,
            &MapEnv::default()
        ),
        None
    );
    // Signed out: the saved login is gone.
    fs::remove_file(oauth_credentials_path(&paths.platform_config_dir)).unwrap();
    assert_eq!(local_account(None, &paths, &MapEnv::default()), None);
    // Never signed in.
    let fresh = tempfile::tempdir().unwrap();
    let env = MapEnv::new([("HOME", fresh.path().to_str().unwrap())]);
    let fresh_paths = self::paths(fresh.path(), &env);
    assert_eq!(local_account(None, &fresh_paths, &env), None);
}

#[test]
fn an_account_value_the_supervisor_would_refuse_records_no_account() {
    let (_home, paths) = signed_in_home();
    let env = MapEnv::default();
    for user_id in [
        " user-1".to_owned(),
        "user-1\n".to_owned(),
        "user\u{7f}1".to_owned(),
        "u".repeat(257),
    ] {
        save_account(
            &paths.platform_config_dir,
            &SavedAccount {
                server_url: "https://offline.invalid".to_owned(),
                user_id,
            },
        )
        .unwrap();
        assert_eq!(local_account(None, &paths, &env), None);
    }
    save_account(
        &paths.platform_config_dir,
        &SavedAccount {
            server_url: "https://offline.invalid".to_owned(),
            user_id: "u".repeat(256),
        },
    )
    .unwrap();
    assert!(local_account(None, &paths, &env).is_some());
    for default_org in ["org-1 ".to_owned(), "o".repeat(257), "org\t1".to_owned()] {
        save_platform_config(
            &paths.platform_config_dir,
            &PlatformConfig {
                server_url: "https://offline.invalid".to_owned(),
                default_org,
                deployment_ca: None,
            },
        )
        .unwrap();
        assert_eq!(local_account(None, &paths, &env), None);
    }
}

#[cfg(unix)]
#[test]
fn the_account_record_is_replaced_atomically_and_private() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_home, paths) = signed_in_home();
    let path = paths.platform_config_dir.join(ACCOUNT_FILE);
    save_account(
        &paths.platform_config_dir,
        &SavedAccount {
            server_url: "https://offline.invalid".to_owned(),
            user_id: "user-2".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let saved: SavedAccount = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(saved.user_id, "user-2");
    assert!(
        fs::read_dir(&paths.platform_config_dir)
            .unwrap()
            .all(|entry| !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".tmp"))
    );
}

#[test]
fn an_account_record_of_another_server_or_without_an_organization_is_ignored() {
    let (_home, paths) = signed_in_home();
    save_account(
        &paths.platform_config_dir,
        &SavedAccount {
            server_url: "https://earlier.invalid".to_owned(),
            user_id: "user-1".to_owned(),
        },
    )
    .unwrap();
    assert_eq!(local_account(None, &paths, &MapEnv::default()), None);
    save_account(
        &paths.platform_config_dir,
        &SavedAccount {
            server_url: "https://offline.invalid".to_owned(),
            user_id: "user-1".to_owned(),
        },
    )
    .unwrap();
    save_platform_config(
        &paths.platform_config_dir,
        &PlatformConfig {
            server_url: "https://offline.invalid".to_owned(),
            default_org: String::new(),
            deployment_ca: None,
        },
    )
    .unwrap();
    assert_eq!(local_account(None, &paths, &MapEnv::default()), None);
    delete_account(&paths.platform_config_dir).unwrap();
    assert!(!paths.platform_config_dir.join(ACCOUNT_FILE).exists());
}

#[test]
fn mesh_data_directory_default_preserves_home_and_platform_resolution() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([("HOME", home.path().to_str().unwrap())]);
    let paths = ResolvePaths::from_env(&env).unwrap();
    assert_eq!(paths.mesh_data_dir, home.path().join(".codewire"));
    assert_eq!(paths.platform_config_dir, home.path().join(".config/cw"));
    assert_eq!(env.var("HOME").unwrap(), home.path().to_str().unwrap());
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn mesh_data_directory_override_is_independent_and_has_no_filesystem_effects() {
    let home = tempfile::tempdir().unwrap();
    let mesh = home.path().join("isolated-mesh");
    let platform = home.path().join("isolated-platform");
    let env = MapEnv::new([
        ("HOME", home.path().to_str().unwrap()),
        (CW_CONFIG_DIR_ENV, platform.to_str().unwrap()),
        (CW_MESH_DATA_DIR_ENV, mesh.to_str().unwrap()),
    ]);
    let paths = ResolvePaths::from_env(&env).unwrap();
    assert_eq!(paths.mesh_data_dir, mesh);
    assert_eq!(paths.platform_config_dir, platform);
    assert_eq!(env.var("HOME").unwrap(), home.path().to_str().unwrap());
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
}

#[test]
fn invalid_present_mesh_data_directory_never_falls_back_or_changes_state() {
    let home = tempfile::tempdir().unwrap();
    fs::write(home.path().join("sentinel"), b"preserve").unwrap();
    for value in [
        "".to_owned(),
        "relative".to_owned(),
        "/".to_owned(),
        "///".to_owned(),
        "/safe/./child".to_owned(),
        "/safe/../child".to_owned(),
        "/safe/child/.".to_owned(),
        "/safe/\0child".to_owned(),
        "/safe/\nchild".to_owned(),
        "/safe/\u{7f}child".to_owned(),
        format!("/{}", "a".repeat(4096)),
    ] {
        let env = MapEnv::new([
            ("HOME", home.path().to_str().unwrap()),
            (CW_MESH_DATA_DIR_ENV, value.as_str()),
        ]);
        assert!(matches!(
            ResolvePaths::from_env(&env),
            Err(ConfigError::InvalidMeshDataDirectory)
        ));
        assert_eq!(fs::read(home.path().join("sentinel")).unwrap(), b"preserve");
        assert_eq!(fs::read_dir(home.path()).unwrap().count(), 1);
    }
}

#[cfg(unix)]
#[test]
fn mesh_data_directory_os_lookup_refuses_present_invalid_unicode() {
    use std::os::unix::ffi::OsStringExt;
    const SENTINEL: &str = "CODEWIRE_TEST_INVALID_MESH_DIRECTORY";
    if std::env::var_os(SENTINEL).is_none() {
        let name = std::thread::current().name().unwrap().to_owned();
        let status = crate::process::command(std::env::current_exe().unwrap(), &[])
            .args(["--exact", &name])
            .env(SENTINEL, "1")
            .env(
                CW_MESH_DATA_DIR_ENV,
                std::ffi::OsString::from_vec(vec![b'/', 0xff]),
            )
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let home = std::env::var_os("HOME");
    assert!(matches!(
        ResolvePaths::from_env(&OsEnv),
        Err(ConfigError::InvalidMeshDataDirectory)
    ));
    assert_eq!(home, std::env::var_os("HOME"));
}

fn write_platform_config(dir: &Path, server_url: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("config.json"),
        serde_json::json!({
            "server_url": server_url,
            "default_org": "org-default",
        })
        .to_string(),
    )
    .unwrap();
}

fn write_mesh_config(dir: &Path, body: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join("config.toml"), body).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(dir.join("config.toml"), fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn platform_uses_api_key_env_with_config_server() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([
        (CODEWIRE_API_KEY_ENV, "cw_env_override"),
        (CODEWIRE_SERVER_URL_ENV, ""),
    ]);
    let paths = paths(home.path(), &env);
    write_platform_config(&paths.platform_config_dir, "https://example.invalid");

    let resolved = resolve_platform(PlatformResolveOptions::default(), &paths, &env).unwrap();

    assert_eq!(resolved.server_url, "https://example.invalid");
    assert_eq!(resolved.session_token, "cw_env_override");
    assert!(!resolved.used_config_token);
}

#[test]
fn platform_uses_env_without_config() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([
        (CODEWIRE_API_KEY_ENV, "cw_env_only"),
        (CODEWIRE_SERVER_URL_ENV, "https://api.codewire.test"),
    ]);
    let paths = paths(home.path(), &env);

    let resolved = resolve_platform(PlatformResolveOptions::default(), &paths, &env).unwrap();

    assert_eq!(resolved.server_url, "https://api.codewire.test");
    assert_eq!(resolved.session_token, "cw_env_only");
    assert!(!format!("{resolved:?}").contains("cw_env_only"));
}

#[test]
fn platform_accepts_codewire_api_url_ahead_of_server_url() {
    let home = tempfile::tempdir().unwrap();
    let api_only = MapEnv::new([
        (CODEWIRE_API_KEY_ENV, "cw_env_api"),
        (CODEWIRE_API_URL_ENV, "https://api-only.codewire.test"),
    ]);
    let paths = paths(home.path(), &api_only);
    write_platform_config(&paths.platform_config_dir, "https://saved.codewire.test");

    let resolved = resolve_platform(PlatformResolveOptions::default(), &paths, &api_only).unwrap();
    assert_eq!(resolved.server_url, "https://api-only.codewire.test");
    assert_eq!(resolved.session_token, "cw_env_api");
    assert!(!resolved.used_config_token);

    let both = MapEnv::new([
        (CODEWIRE_API_KEY_ENV, "cw_env_both"),
        (CODEWIRE_API_URL_ENV, "https://api-first.codewire.test"),
        (
            CODEWIRE_SERVER_URL_ENV,
            "https://server-second.codewire.test",
        ),
    ]);
    let resolved = resolve_platform(PlatformResolveOptions::default(), &paths, &both).unwrap();
    assert_eq!(resolved.server_url, "https://api-first.codewire.test");
}

const SANDBOX_SERVER: &str = codewire_daemon_proto::SANDBOX_SERVER_URL_ENV;

#[test]
fn a_sandboxs_server_comes_after_every_configured_one() {
    let home = tempfile::tempdir().unwrap();
    let sandbox = MapEnv::new([(SANDBOX_SERVER, "https://sandbox.codewire.test/")]);
    let paths = paths(home.path(), &sandbox);
    assert_eq!(
        resolve_platform_server_url(None, &paths, &sandbox).as_deref(),
        Some("https://sandbox.codewire.test")
    );
    // The saved config, the variable and the flag each come first.
    write_platform_config(&paths.platform_config_dir, "https://saved.codewire.test");
    assert_eq!(
        resolve_platform_server_url(None, &paths, &sandbox).as_deref(),
        Some("https://saved.codewire.test")
    );
    let env = MapEnv::new([
        (SANDBOX_SERVER, "https://sandbox.codewire.test"),
        (CODEWIRE_SERVER_URL_ENV, "https://env.codewire.test"),
    ]);
    assert_eq!(
        resolve_platform_server_url(None, &paths, &env).as_deref(),
        Some("https://env.codewire.test")
    );
    assert_eq!(
        resolve_platform_server_url(Some("https://flag.codewire.test".into()), &paths, &env)
            .as_deref(),
        Some("https://flag.codewire.test")
    );
}

#[test]
fn a_sandbox_server_that_is_not_an_https_origin_is_not_used() {
    let home = tempfile::tempdir().unwrap();
    for value in [
        "http://sandbox.codewire.test",
        "https://user@sandbox.codewire.test",
        "https://sandbox.codewire.test/login",
    ] {
        let env = MapEnv::new([(SANDBOX_SERVER, value)]);
        let paths = paths(home.path(), &env);
        assert_eq!(
            resolve_platform_server_url(None, &paths, &env),
            None,
            "{value}"
        );
        let error = resolve_platform(PlatformResolveOptions::default(), &paths, &env).unwrap_err();
        assert!(
            matches!(error, ConfigError::NoPlatformServer { .. }),
            "{value}: {error}"
        );
    }
}

#[test]
fn a_sandboxs_server_never_pairs_with_a_saved_sign_in() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([(SANDBOX_SERVER, "https://sandbox.codewire.test")]);
    let paths = paths(home.path(), &env);
    // A saved config whose server normalizes to nothing, beside a saved
    // sign-in: the sandbox's server is used, never with that sign-in.
    write_platform_config(&paths.platform_config_dir, "/");
    fs::write(oauth_credentials_path(&paths.platform_config_dir), "{}").unwrap();
    let error = resolve_platform(PlatformResolveOptions::default(), &paths, &env).unwrap_err();
    assert!(
        matches!(error, ConfigError::PlatformServerMismatch { .. }),
        "{error}"
    );
}

#[test]
fn signed_out_in_a_sandbox_says_what_works_there_and_what_signing_in_costs() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([(SANDBOX_SERVER, "https://sandbox.codewire.test")]);
    let paths = paths(home.path(), &env);
    let error = resolve_platform(PlatformResolveOptions::default(), &paths, &env).unwrap_err();
    let ConfigError::NoPlatformToken { sandbox, .. } = &error else {
        panic!("{error}");
    };
    assert_eq!(sandbox.as_deref(), Some("https://sandbox.codewire.test"));
    let message = error.to_string();
    for expected in [
        "not signed in: this Codewire sandbox on https://sandbox.codewire.test",
        "`cw network connect` works here",
        "`cw login` here would store a key in this sandbox, which anything running in it could use",
        "Prefer running `cw` from your own computer",
    ] {
        assert!(message.contains(expected), "{message}");
    }
    assert!(!message.contains("no server configured"), "{message}");
    // An API key the person set is theirs to use.
    let keyed = MapEnv::new([
        (SANDBOX_SERVER, "https://sandbox.codewire.test"),
        (CODEWIRE_API_KEY_ENV, "cw_sandbox_key"),
    ]);
    let resolved = resolve_platform(PlatformResolveOptions::default(), &paths, &keyed).unwrap();
    assert_eq!(resolved.server_url, "https://sandbox.codewire.test");
}

#[tokio::test]
async fn platform_uses_saved_oauth_credentials_after_process_restart() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    write_platform_config(&paths.platform_config_dir, "https://api.codewire.test");
    let credentials = codewire_client::OAuthCredentials::new(
        "https://api.codewire.test",
        codewire_client::CODEWIRE_CLI_OAUTH_CLIENT_ID,
        "saved-access",
        "saved-refresh",
        u64::MAX,
        codewire_client::CODEWIRE_CLI_OAUTH_SCOPES,
    )
    .unwrap();
    codewire_client::CredentialStore::save(
        &FileCredentialStore::new(&paths.platform_config_dir),
        &credentials,
    )
    .unwrap();

    let resolved = resolve_platform(PlatformResolveOptions::default(), &paths, &env).unwrap();

    assert!(resolved.used_config_token);
    assert_eq!(
        resolved.oauth_credentials_path.as_deref(),
        Some(oauth_credentials_path(&paths.platform_config_dir).as_path())
    );
    assert_eq!(
        resolved
            .token_provider()
            .unwrap()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "saved-access"
    );
    let first = resolved.token_provider().unwrap();
    let second = resolved.token_provider().unwrap();
    assert!(Arc::ptr_eq(&first, &second), "one config owns one provider");
}

#[test]
fn an_org_for_one_invocation_overrides_the_saved_default() {
    let home = tempfile::tempdir().unwrap();
    for (flag, env_org, expected) in [
        (None, None, "org-default"),
        (None, Some("org-env"), "org-env"),
        (Some("org-flag"), Some("org-env"), "org-flag"),
        (Some("  "), None, "org-default"),
    ] {
        let mut vars = vec![(CODEWIRE_API_KEY_ENV, "cw_synthetic")];
        if let Some(org) = env_org {
            vars.push((CODEWIRE_ORG_ENV, org));
        }
        let env = MapEnv::new(vars);
        let paths = paths(home.path(), &env);
        write_platform_config(&paths.platform_config_dir, "https://codewire.sh");
        let resolved = resolve_platform(
            PlatformResolveOptions {
                server_url: None,
                org: flag.map(str::to_owned),
            },
            &paths,
            &env,
        )
        .unwrap();
        assert_eq!(
            resolved.default_org.as_deref(),
            Some(expected),
            "flag {flag:?}, env {env_org:?}"
        );
    }
}

#[test]
fn platform_rejects_mismatched_saved_config() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    write_platform_config(&paths.platform_config_dir, "https://codewire.sh");

    let err = resolve_platform(
        PlatformResolveOptions {
            server_url: Some("https://codewire-dev.sh".to_string()),
            org: None,
        },
        &paths,
        &env,
    )
    .unwrap_err();

    let message = err.to_string();
    assert!(
        message.contains("not signed in for https://codewire-dev.sh"),
        "{message}"
    );
    assert!(
        message.contains("cw login --server https://codewire-dev.sh"),
        "{message}"
    );
}

/// `ssh` and the editor show this error as it is, through
/// `cw shell --stdio` (#4643), so it says "not signed in" with the one
/// command, like every other signed-out command (#4626).
#[test]
fn signed_out_is_one_wording_with_the_command_that_signs_in() {
    assert_eq!(
        ConfigError::NoPlatformToken {
            cause: None,
            sandbox: None
        }
        .to_string(),
        "not signed in"
    );
}

#[test]
fn delete_platform_config_removes_config_and_allows_missing_file() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    write_platform_config(&paths.platform_config_dir, "https://codewire.sh");

    delete_platform_config(&paths.platform_config_dir).unwrap();
    assert!(!paths.platform_config_dir.join("config.json").exists());

    delete_platform_config(&paths.platform_config_dir).unwrap();
}

#[test]
fn save_platform_config_writes_go_compatible_secure_json() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);

    save_platform_config(
        &paths.platform_config_dir,
        &PlatformConfig {
            server_url: "https://codewire.sh".to_string(),
            default_org: "org_123".to_string(),
            deployment_ca: None,
        },
    )
    .unwrap();

    let data = fs::read_to_string(paths.platform_config_dir.join("config.json")).unwrap();
    assert!(data.ends_with('\n'));
    assert!(data.contains("\"server_url\": \"https://codewire.sh\""));
    assert!(!data.contains("session_token"));
    assert!(data.contains("\"default_org\": \"org_123\""));

    let config = load_platform_config(&paths.platform_config_dir).unwrap();
    assert_eq!(config.default_org, "org_123");
}

#[test]
fn derives_hosted_mesh_url_for_platform_server() {
    assert_eq!(
        derive_hosted_mesh_url_for_server("https://api.codewire.sh/").as_deref(),
        Some("https://mesh.codewire.sh")
    );
    assert_eq!(
        derive_hosted_mesh_url_for_server("https://app.codewire-dev.sh/").as_deref(),
        Some("https://mesh.codewire-dev.sh")
    );
    assert_eq!(
        derive_hosted_mesh_url_for_server(" http://localhost:8090/ ").as_deref(),
        Some("http://localhost:8090")
    );
    assert_eq!(
        derive_hosted_mesh_url_for_server("https://example.com/base/").as_deref(),
        Some("https://example.com/base")
    );
    assert_eq!(derive_hosted_mesh_url_for_server("file:///tmp/mesh"), None);
    assert_eq!(derive_hosted_mesh_url_for_server(""), None);
}

#[test]
fn standalone_local_identity_persists_only_the_api_key_identity() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);

    let first = ensure_local_mesh_identity(&paths.mesh_data_dir).unwrap();
    assert!(first.organization_id.starts_with("local-org-"));
    assert!(first.api_key.starts_with("cw_"));
    assert_eq!(
        ensure_local_mesh_identity(&paths.mesh_data_dir).unwrap(),
        first
    );

    let data = fs::read_to_string(paths.mesh_data_dir.join("config.toml")).unwrap();
    assert!(data.contains("[local_identity]"));
    assert!(data.contains("organization_id = \"local-org-"));
    assert!(data.contains("api_key = \"cw_"));
    assert!(!data.contains("environment_id"));
    assert!(!data.contains("environment_token"));
}

#[test]
fn retired_local_environment_identity_fields_fail_closed() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    write_mesh_config(
        &paths.mesh_data_dir,
        r#"
[local_identity]
organization_id = "local-org"
api_key = "cw_local"
environment_id = "retired-environment"
environment_token = "retired-bearer"
"#,
    );

    assert!(matches!(
        load_mesh_config(&paths.mesh_data_dir),
        Err(ConfigError::ParseMesh { .. })
    ));
}

#[tokio::test]
async fn the_saved_local_mesh_endpoint_authenticates_only_its_own_url() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    write_mesh_config(
        &paths.mesh_data_dir,
        r#"
mesh_url = "http://127.0.0.1:18090"
mesh_auth_token = "mesh-token"
"#,
    );

    // The local service's saved endpoint is never a default Mesh.
    assert!(matches!(
        resolve_mesh(MeshResolveOptions::default(), &paths, &env),
        Err(ConfigError::NoMeshUrl)
    ));
    let resolved = resolve_mesh(
        MeshResolveOptions {
            mesh_url: Some("http://127.0.0.1:18090/".to_owned()),
            ..MeshResolveOptions::default()
        },
        &paths,
        &env,
    )
    .unwrap();

    assert_eq!(resolved.mesh_url, "http://127.0.0.1:18090/");
    assert_eq!(
        resolved
            .token_provider()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "mesh-token"
    );
    assert_eq!(resolved.auth_source, MeshAuthSource::MeshConfig);
}

#[tokio::test]
async fn mesh_env_url_and_token_override_saved_mesh_config() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([
        (CODEWIRE_MESH_URL_ENV, "http://127.0.0.1:19090"),
        (CODEWIRE_MESH_AUTH_TOKEN_ENV, "env-token"),
        (CODEWIRE_MESH_NETWORK_ENV, "env-network"),
    ]);
    let paths = paths(home.path(), &env);
    write_mesh_config(
        &paths.mesh_data_dir,
        r#"
mesh_url = "https://mesh.example.com"
mesh_auth_token = "saved-token"
mesh_selected_network = "saved-network"
"#,
    );

    let resolved = resolve_mesh(MeshResolveOptions::default(), &paths, &env).unwrap();

    assert_eq!(resolved.mesh_url, "http://127.0.0.1:19090");
    assert_eq!(
        resolved
            .token_provider()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "env-token"
    );
    assert_eq!(resolved.selected_network.as_deref(), Some("env-network"));
    assert_eq!(resolved.auth_source, MeshAuthSource::MeshEnv);
}

#[test]
fn mesh_env_url_does_not_reuse_different_saved_mesh_token_or_network() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([(CODEWIRE_MESH_URL_ENV, "http://127.0.0.1:19090")]);
    let paths = paths(home.path(), &env);
    write_mesh_config(
        &paths.mesh_data_dir,
        r#"
mesh_url = "https://mesh.example.com"
mesh_auth_token = "saved-token"
mesh_selected_network = "saved-network"
"#,
    );

    let err = resolve_mesh(MeshResolveOptions::default(), &paths, &env).unwrap_err();

    assert!(matches!(err, ConfigError::NoMeshAuth));
}

#[test]
fn mesh_env_url_does_not_reuse_unpaired_saved_mesh_token() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([(CODEWIRE_MESH_URL_ENV, "http://127.0.0.1:19090")]);
    let paths = paths(home.path(), &env);
    write_mesh_config(&paths.mesh_data_dir, r#"mesh_auth_token = "saved-token""#);

    let err = resolve_mesh(MeshResolveOptions::default(), &paths, &env).unwrap_err();

    assert!(matches!(err, ConfigError::NoMeshAuth));
}

#[tokio::test]
async fn mesh_env_url_can_reuse_matching_saved_mesh_token() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([
        (CODEWIRE_MESH_URL_ENV, "https://mesh.example.com/base/"),
        (CODEWIRE_MESH_NETWORK_ENV, "env-network"),
    ]);
    let paths = paths(home.path(), &env);
    write_mesh_config(
        &paths.mesh_data_dir,
        r#"
mesh_url = "https://mesh.example.com/base"
mesh_auth_token = "saved-token"
mesh_selected_network = "saved-network"
"#,
    );

    let resolved = resolve_mesh(MeshResolveOptions::default(), &paths, &env).unwrap();

    assert_eq!(resolved.mesh_url, "https://mesh.example.com/base/");
    assert_eq!(
        resolved
            .token_provider()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "saved-token"
    );
    assert_eq!(resolved.selected_network.as_deref(), Some("env-network"));
    assert_eq!(resolved.auth_source, MeshAuthSource::MeshConfig);
}

#[test]
fn explicit_mesh_url_does_not_reuse_different_saved_mesh_token() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    write_mesh_config(
        &paths.mesh_data_dir,
        r#"
mesh_url = "https://mesh.example.com"
mesh_auth_token = "saved-token"
"#,
    );

    let err = resolve_mesh(
        MeshResolveOptions {
            mesh_url: Some("http://127.0.0.1:19090".to_string()),
            ..MeshResolveOptions::default()
        },
        &paths,
        &env,
    )
    .unwrap_err();

    assert!(matches!(err, ConfigError::NoMeshAuth));
}

#[test]
fn save_mesh_connection_writes_mesh_keys_and_drops_the_legacy_selection() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    write_mesh_config(
        &paths.mesh_data_dir,
        r#"
mesh_selected_network = "project-alpha"
"#,
    );

    save_mesh_connection(&paths.mesh_data_dir, " http://127.0.0.1:18090 ", " token ").unwrap();

    let data = fs::read_to_string(paths.mesh_data_dir.join("config.toml")).unwrap();
    assert!(data.contains("mesh_url = \"http://127.0.0.1:18090\""));
    assert!(data.contains("mesh_auth_token = \"token\""));
    assert!(!data.contains("mesh_selected_network"));
}

#[test]
fn clearing_the_local_connection_keeps_identity_and_unrelated_endpoints() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    write_mesh_config(
        &paths.mesh_data_dir,
        r#"
mesh_url = "http://127.0.0.1:18090"
mesh_auth_token = "cw_local"

[local_identity]
organization_id = "local-org-1"
api_key = "cw_local"
"#,
    );

    clear_local_mesh_connection(&paths.mesh_data_dir, "http://127.0.0.1:19090").unwrap();
    let kept = load_mesh_config(&paths.mesh_data_dir).unwrap();
    assert_eq!(kept.mesh_url.as_deref(), Some("http://127.0.0.1:18090"));

    clear_local_mesh_connection(&paths.mesh_data_dir, "http://127.0.0.1:18090/").unwrap();
    let cleared = load_mesh_config(&paths.mesh_data_dir).unwrap();
    assert_eq!(cleared.mesh_url, None);
    assert_eq!(cleared.mesh_auth_token, None);
    assert_eq!(
        cleared.local_identity.unwrap().organization_id,
        "local-org-1"
    );
}

#[test]
fn retired_saved_platform_token_field_fails_closed_without_exposing_its_value() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    const MARKER: &str = "synthetic-retired-platform-bearer-canary";
    fs::create_dir_all(&paths.platform_config_dir).unwrap();
    fs::write(
        paths.platform_config_dir.join("config.json"),
        serde_json::json!({
            "server_url": "https://codewire.sh",
            "session_token": MARKER,
            "default_org": "org-default",
        })
        .to_string(),
    )
    .unwrap();

    let error = load_platform_config(&paths.platform_config_dir).unwrap_err();
    assert!(matches!(error, ConfigError::ParsePlatform { .. }));
    assert!(error.to_string().contains("session_token"));
    assert!(!error.to_string().contains(MARKER));
}

#[tokio::test]
async fn hosted_mesh_uses_the_saved_oauth_token_provider() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    write_platform_config(&paths.platform_config_dir, "https://codewire.sh");
    let credentials = codewire_client::OAuthCredentials::new(
        "https://codewire.sh",
        codewire_client::CODEWIRE_CLI_OAUTH_CLIENT_ID,
        "saved-oauth-access",
        "saved-oauth-refresh",
        u64::MAX,
        codewire_client::CODEWIRE_CLI_OAUTH_SCOPES,
    )
    .unwrap();
    codewire_client::CredentialStore::save(
        &FileCredentialStore::new(&paths.platform_config_dir),
        &credentials,
    )
    .unwrap();

    let resolved = resolve_mesh(MeshResolveOptions::default(), &paths, &env).unwrap();
    assert_eq!(resolved.mesh_url, "https://mesh.codewire.sh");
    assert_eq!(resolved.auth_source, MeshAuthSource::PlatformConfig);
    assert_eq!(
        resolved
            .token_provider()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "saved-oauth-access"
    );
}

#[tokio::test]
async fn mesh_auth_uses_explicit_platform_server_for_hosted_dev_mesh() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([(CODEWIRE_API_KEY_ENV, "cw_dev_exact_org")]);
    let paths = paths(home.path(), &env);
    write_platform_config(&paths.platform_config_dir, "https://codewire.sh");
    write_mesh_config(&paths.mesh_data_dir, r#"mesh_selected_network = "default""#);

    let resolved = resolve_mesh(
        MeshResolveOptions {
            platform_server_url: Some("https://codewire-dev.sh".to_string()),
            ..MeshResolveOptions::default()
        },
        &paths,
        &env,
    )
    .unwrap();

    assert_eq!(resolved.mesh_url, "https://mesh.codewire-dev.sh");
    assert_eq!(
        resolved
            .token_provider()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "cw_dev_exact_org"
    );
    // An older cw's unscoped selection is never applied.
    assert_eq!(resolved.selected_network, None);
    assert_eq!(resolved.auth_source, MeshAuthSource::ApiKeyEnv);
}

#[test]
fn mesh_auth_does_not_use_api_key_for_standalone_mesh() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([
        (CODEWIRE_MESH_URL_ENV, "http://127.0.0.1:8080"),
        (CODEWIRE_API_KEY_ENV, "hosted-api-key"),
    ]);
    let paths = paths(home.path(), &env);

    let err = resolve_mesh(MeshResolveOptions::default(), &paths, &env).unwrap_err();

    assert!(matches!(err, ConfigError::NoMeshAuth));
}

#[test]
fn same_mesh_url_ignores_trailing_path_slash_query_and_fragment() {
    assert!(same_mesh_url(
        "https://mesh.codewire.sh/api/?x=1#frag",
        "https://mesh.codewire.sh/api"
    ));
}

#[test]
fn mesh_network_env_is_used_when_no_mesh_network_is_saved() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([(CODEWIRE_MESH_NETWORK_ENV, "mesh-env-network")]);
    let paths = paths(home.path(), &env);

    assert_eq!(
        selected_mesh_network(&paths, &env).as_deref(),
        Some("mesh-env-network")
    );
}

#[test]
fn selected_mesh_network_prefers_mesh_env_over_saved_mesh_config() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::new([(CODEWIRE_MESH_NETWORK_ENV, "env-network")]);
    let paths = paths(home.path(), &env);
    write_mesh_config(
        &paths.mesh_data_dir,
        r#"mesh_selected_network = "saved-network""#,
    );

    assert_eq!(
        selected_mesh_network(&paths, &env).as_deref(),
        Some("env-network")
    );
    // Without the environment, the legacy key is not a selection.
    assert_eq!(selected_mesh_network(&paths, &MapEnv::default()), None);
}

#[test]
fn retired_mesh_node_token_fails_closed_for_load_and_mutations() {
    let home = tempfile::tempdir().unwrap();
    let env = MapEnv::default();
    let paths = paths(home.path(), &env);
    write_mesh_config(
        &paths.mesh_data_dir,
        r#"
mesh_node_token = "legacy-node-token"
"#,
    );

    assert!(matches!(
        load_mesh_config(&paths.mesh_data_dir),
        Err(ConfigError::ParseMesh { .. })
    ));
    assert!(save_node_registration(&paths.mesh_data_dir, "project-alpha", "builder").is_err());
    assert!(clear_local_mesh_connection(&paths.mesh_data_dir, "http://127.0.0.1:18090").is_err());
    assert!(
        fs::read_to_string(paths.mesh_data_dir.join("config.toml"))
            .unwrap()
            .contains("legacy-node-token")
    );
}

#[test]
fn mesh_bearer_debug_output_is_redacted() {
    const MARKER: &str = "synthetic-mesh-bearer-debug-canary";
    let config = MeshConfig {
        mesh_auth_token: Some(MARKER.to_owned()),
        local_identity: Some(LocalMeshIdentity {
            organization_id: "local-org".to_owned(),
            api_key: MARKER.to_owned(),
        }),
        ..MeshConfig::default()
    };
    let options = MeshResolveOptions {
        auth_token: Some(MARKER.to_owned()),
        ..MeshResolveOptions::default()
    };

    assert!(!format!("{config:?}").contains(MARKER));
    assert!(!format!("{options:?}").contains(MARKER));
}
