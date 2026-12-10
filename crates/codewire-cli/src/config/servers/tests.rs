use super::*;
use crate::config::{
    CODEWIRE_API_KEY_ENV, CODEWIRE_ORG_ENV, MapEnv, PlatformResolveOptions, resolve_mesh,
    resolve_platform, resolve_platform_server_url, save_account, save_platform_config,
};
use codewire_client::{CredentialStore as _, FileCredentialStore, OAuthCredentials};

fn paths(home: &Path) -> ResolvePaths {
    let env = MapEnv::new([("HOME", home.to_str().unwrap())]);
    ResolvePaths::from_home_and_env(home.to_path_buf(), &env).unwrap()
}

fn write_login(dir: &Path, server_url: &str, org: &str, access: &str, user_id: &str) {
    save_platform_config(
        dir,
        &PlatformConfig {
            server_url: server_url.to_owned(),
            default_org: org.to_owned(),
            deployment_ca: None,
        },
    )
    .unwrap();
    let creds = OAuthCredentials::new(
        server_url,
        codewire_client::CODEWIRE_CLI_OAUTH_CLIENT_ID,
        access,
        format!("{access}-refresh"),
        u64::MAX,
        codewire_client::CODEWIRE_CLI_OAUTH_SCOPES,
    )
    .unwrap();
    FileCredentialStore::new(dir).save(&creds).unwrap();
    save_account(
        dir,
        &SavedAccount {
            server_url: normalize_server_url(server_url),
            user_id: user_id.to_owned(),
        },
    )
    .unwrap();
}

#[test]
fn server_alias_accepts_safe_identifiers_and_refuses_traversal_or_urls() {
    for valid in [
        "prod",
        "dev",
        "codewire-dev.sh",
        "127.0.0.1-8443",
        "a",
        "team_1",
    ] {
        assert_eq!(ServerAlias::parse(valid).unwrap().as_str(), valid);
    }
    for invalid in [
        "",
        " dev",
        "Dev",
        "-dev",
        "dev.",
        "a..b",
        "..",
        ".",
        "a/b",
        "https://codewire.sh",
        &"a".repeat(64),
    ] {
        let err = ServerAlias::parse(invalid).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidServerAlias { .. }),
            "{invalid:?}: {err}"
        );
    }
}

#[test]
fn default_alias_for_url_uses_host_and_non_default_port() {
    assert_eq!(
        default_alias_for_url("https://codewire.sh/")
            .unwrap()
            .as_str(),
        "codewire.sh"
    );
    assert_eq!(
        default_alias_for_url("https://codewire-dev.sh:443")
            .unwrap()
            .as_str(),
        "codewire-dev.sh"
    );
    assert_eq!(
        default_alias_for_url("http://127.0.0.1:18443")
            .unwrap()
            .as_str(),
        "127.0.0.1-18443"
    );
    assert_eq!(
        default_alias_for_url("http://[::1]:18444")
            .unwrap()
            .as_str(),
        "1-18444"
    );
}

#[tokio::test]
async fn second_login_adopts_legacy_root_in_place_and_isolates_tokens_and_orgs() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let env = MapEnv::default();

    // 1. Pre-existing single-server root login (no servers.json).
    write_login(
        &paths.platform_config_dir,
        "https://codewire.sh",
        "org-prod",
        "prod-access-token",
        "user-prod",
    );
    assert!(!paths.platform_config_dir.join(SERVERS_FILE).exists());

    // 2. Prepare and commit a second server login `--as dev`.
    let target =
        prepare_login_target(Some("https://codewire-dev.sh"), Some("dev"), &paths, &env).unwrap();
    assert_eq!(
        target.adopt_existing_root.as_ref().map(ServerAlias::as_str),
        Some("codewire.sh")
    );
    assert_eq!(target.rel_dir, "servers/dev");
    write_login(
        &target.target_dir,
        &target.server_url,
        "org-dev",
        "dev-access-token",
        "user-dev",
    );
    commit_login_target(&paths.platform_config_dir, &target).unwrap();

    // Root credentials.json stayed in place for the original server.
    assert!(oauth_credentials_path(&paths.platform_config_dir).is_file());
    assert!(oauth_credentials_path(&paths.platform_config_dir.join("servers/dev")).is_file());

    // 3. Default resolution now hits active `dev`; `-s codewire.sh` and `-s https://codewire.sh` hit Prod.
    let active = resolve_platform(PlatformResolveOptions::default(), &paths, &env).unwrap();
    assert_eq!(active.server_url, "https://codewire-dev.sh");
    assert_eq!(active.server_alias.as_deref(), Some("dev"));
    assert_eq!(active.default_org.as_deref(), Some("org-dev"));
    assert_eq!(
        active
            .token_provider()
            .unwrap()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "dev-access-token"
    );

    for selector in ["codewire.sh", "https://codewire.sh"] {
        let prod = resolve_platform(
            PlatformResolveOptions {
                server_url: Some(selector.to_owned()),
                org: None,
            },
            &paths,
            &env,
        )
        .unwrap();
        assert_eq!(prod.server_url, "https://codewire.sh");
        assert_eq!(prod.server_alias.as_deref(), Some("codewire.sh"));
        assert_eq!(prod.default_org.as_deref(), Some("org-prod"));
        assert_eq!(
            prod.token_provider()
                .unwrap()
                .token()
                .await
                .unwrap()
                .expose_secret(),
            "prod-access-token"
        );
    }

    // 4. Rename `codewire.sh` -> `prod` keeps `dir: "."` untouched.
    let renamed = rename_server(
        &paths.platform_config_dir,
        &ServerAlias::parse("codewire.sh").unwrap(),
        &ServerAlias::parse("prod").unwrap(),
    )
    .unwrap();
    assert_eq!(renamed.rel_dir, ".");
    assert_eq!(renamed.dir, paths.platform_config_dir);

    set_active_server(
        &paths.platform_config_dir,
        &ServerAlias::parse("prod").unwrap(),
    )
    .unwrap();
    let switched = resolve_platform(PlatformResolveOptions::default(), &paths, &env).unwrap();
    assert_eq!(switched.server_url, "https://codewire.sh");
    assert_eq!(switched.server_alias.as_deref(), Some("prod"));

    // Hosted Mesh follows `-s dev` and active `prod` automatically.
    let dev_mesh = resolve_mesh(
        crate::config::MeshResolveOptions {
            platform_server_url: Some("dev".to_owned()),
            ..Default::default()
        },
        &paths,
        &env,
    )
    .unwrap();
    assert_eq!(dev_mesh.mesh_url, "https://mesh.codewire-dev.sh");
    assert_eq!(
        dev_mesh
            .token_provider()
            .token()
            .await
            .unwrap()
            .expose_secret(),
        "dev-access-token"
    );
}

#[test]
fn precedence_and_ambiguous_same_url_servers_behave_deterministically() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let empty_env = MapEnv::default();

    // Two distinct aliases on the same URL, plus `prod` active on another URL.
    for (alias, url, org, token, user) in [
        (
            "prod",
            "https://codewire.sh",
            "org-prod",
            "tok-prod",
            "u-prod",
        ),
        ("dev-a", "https://codewire-dev.sh", "org-a", "tok-a", "u-a"),
        ("dev-b", "https://codewire-dev.sh", "org-b", "tok-b", "u-b"),
    ] {
        let target = prepare_login_target(Some(url), Some(alias), &paths, &empty_env).unwrap();
        write_login(&target.target_dir, &target.server_url, org, token, user);
        commit_login_target(&paths.platform_config_dir, &target).unwrap();
    }
    set_active_server(
        &paths.platform_config_dir,
        &ServerAlias::parse("prod").unwrap(),
    )
    .unwrap();

    // Precedence: `-s` > CODEWIRE_API_URL > CODEWIRE_SERVER_URL > CODEWIRE_SERVER > active (`prod`).
    let env_server = MapEnv::new([(CODEWIRE_SERVER_ENV, "dev-a")]);
    assert_eq!(
        resolve_platform(PlatformResolveOptions::default(), &paths, &env_server)
            .unwrap()
            .default_org
            .as_deref(),
        Some("org-a")
    );

    let env_both = MapEnv::new([
        (CODEWIRE_SERVER_ENV, "dev-a"),
        (CODEWIRE_SERVER_URL_ENV, "https://codewire.sh"),
        (CODEWIRE_ORG_ENV, "org-override"),
    ]);
    let resolved_both =
        resolve_platform(PlatformResolveOptions::default(), &paths, &env_both).unwrap();
    assert_eq!(resolved_both.server_url, "https://codewire.sh");
    assert_eq!(resolved_both.default_org.as_deref(), Some("org-override"));

    let flag_wins = resolve_platform(
        PlatformResolveOptions {
            server_url: Some("dev-b".to_owned()),
            org: Some("org-flag".to_owned()),
        },
        &paths,
        &env_both,
    )
    .unwrap();
    assert_eq!(flag_wins.server_alias.as_deref(), Some("dev-b"));
    assert_eq!(flag_wins.default_org.as_deref(), Some("org-flag"));

    // Ambiguous URL while `prod` is active fails closed naming both aliases.
    let err = resolve_platform(
        PlatformResolveOptions {
            server_url: Some("https://codewire-dev.sh".to_owned()),
            org: None,
        },
        &paths,
        &empty_env,
    )
    .unwrap_err();
    assert!(
        matches!(err, ConfigError::AmbiguousPlatformServer { ref aliases, .. } if aliases == "dev-a, dev-b"),
        "{err}"
    );

    // With CODEWIRE_API_KEY set, raw URL works directly without OAuth disambiguation.
    let api_key_env = MapEnv::new([(CODEWIRE_API_KEY_ENV, "cw_direct_key")]);
    let keyed = resolve_platform(
        PlatformResolveOptions {
            server_url: Some("https://codewire-dev.sh".to_owned()),
            org: None,
        },
        &paths,
        &api_key_env,
    )
    .unwrap();
    assert_eq!(keyed.session_token, "cw_direct_key");
    assert!(!keyed.used_config_token);

    // Bound local VM credential directory disambiguates same-URL entries by creator user_id.
    let bound_b =
        resolve_bound_server_dir(&paths.platform_config_dir, "https://codewire-dev.sh", "u-b")
            .unwrap();
    assert_eq!(bound_b, paths.platform_config_dir.join("servers/dev-b"));

    // Removing active `prod` rotates active to `dev-a`; removing all cleans up `servers.json`.
    let next = remove_server_entry(
        &paths.platform_config_dir,
        &ServerAlias::parse("prod").unwrap(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(next.alias.as_str(), "dev-a");
    assert_eq!(
        resolve_platform_server_url(None, &paths, &empty_env).as_deref(),
        Some("https://codewire-dev.sh")
    );
    remove_server_entry(
        &paths.platform_config_dir,
        &ServerAlias::parse("dev-a").unwrap(),
    )
    .unwrap();
    let final_left = remove_server_entry(
        &paths.platform_config_dir,
        &ServerAlias::parse("dev-b").unwrap(),
    )
    .unwrap();
    assert!(final_left.is_none());
    assert!(!paths.platform_config_dir.join(SERVERS_FILE).exists());
}

#[test]
fn tampered_servers_index_with_traversal_or_duplicate_dirs_is_rejected() {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    fs::create_dir_all(&paths.platform_config_dir).unwrap();
    for bad in [
        serde_json::json!({"version": 1, "active": "dev", "servers": {"dev": {"dir": "../outside"}}}),
        serde_json::json!({"version": 1, "active": "dev", "servers": {"dev": {"dir": "/tmp/evil"}}}),
        serde_json::json!({"version": 1, "active": "a", "servers": {"a": {"dir": "."}, "b": {"dir": "."}}}),
        serde_json::json!({"version": 1, "active": "missing", "servers": {"a": {"dir": "."}}}),
    ] {
        fs::write(
            paths.platform_config_dir.join(SERVERS_FILE),
            bad.to_string(),
        )
        .unwrap();
        let err = load_servers_index(&paths.platform_config_dir).unwrap_err();
        assert!(
            matches!(err, ConfigError::InvalidServersIndex { .. }),
            "{bad}: {err}"
        );
    }
}
