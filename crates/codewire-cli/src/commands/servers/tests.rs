use super::*;
use crate::config::{MapEnv, PlatformConfig, save_platform_config};
use crate::output::Charset;
use codewire_client::{CredentialStore as _, FileCredentialStore, OAuthCredentials};

const PLAIN: Style = Style::new(false, Charset::Unicode);
const ASCII: Style = Style::new(false, Charset::Ascii);

fn paths(home: &Path) -> ResolvePaths {
    let env = MapEnv::new([("HOME", home.to_str().unwrap())]);
    ResolvePaths::from_home_and_env(home.to_path_buf(), &env).unwrap()
}

fn store_login(dir: &Path, server_url: &str, org: &str, token: &str) {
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
        token,
        format!("{token}-refresh"),
        u64::MAX,
        codewire_client::CODEWIRE_CLI_OAUTH_SCOPES,
    )
    .unwrap();
    FileCredentialStore::new(dir).save(&creds).unwrap();
}

#[test]
fn server_list_and_current_render_empty_plain_ascii_and_multi_server_states() {
    let empty = SavedServersView::default();
    assert_eq!(
        format_server_list(&empty, PLAIN),
        "Not signed in.\n→ cw login\n"
    );
    assert_eq!(
        format_server_list(&empty, ASCII),
        "Not signed in.\n-> cw login\n"
    );
    assert_eq!(
        format_server_current(None, PLAIN),
        "Not signed in.\n\n→ cw login\n"
    );

    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let env = MapEnv::default();

    for (alias, url, org, account) in [
        (
            "prod",
            "https://codewire.sh",
            "noel-labs",
            "noel@codewire.sh",
        ),
        (
            "dev",
            "https://codewire-dev.sh",
            "codewire",
            "noel@codewire-dev.sh",
        ),
    ] {
        let target = servers::prepare_login_target(Some(url), Some(alias), &paths, &env).unwrap();
        store_login(&target.target_dir, &target.server_url, org, alias);
        servers::commit_login_target_with_account(
            &paths.platform_config_dir,
            &target,
            Some(account),
        )
        .unwrap();
    }

    let view = servers::list_saved_servers(&paths.platform_config_dir).unwrap();
    let rendered = format_server_list(&view, PLAIN);
    assert!(
        !rendered.contains('\x1b'),
        "plain/piped output must have no ANSI escapes: {rendered}"
    );
    assert_eq!(
        rendered,
        concat!(
            "  NAME  SERVER                   ORG        ACCOUNT\n",
            "› dev   https://codewire-dev.sh  codewire   noel@codewire-dev.sh\n",
            "  prod  https://codewire.sh      noel-labs  noel@codewire.sh\n",
        )
    );

    let current = resolve_current_server_view(None, &paths, &env)
        .unwrap()
        .unwrap();
    assert_eq!(
        format_server_current(Some(&current), PLAIN),
        "dev · https://codewire-dev.sh\n  Org:         codewire\n  Account:     noel@codewire-dev.sh\n"
    );

    let overridden = resolve_current_server_view(Some("prod".into()), &paths, &env)
        .unwrap()
        .unwrap();
    assert_eq!(
        format_server_current(Some(&overridden), PLAIN),
        "prod · https://codewire.sh · override\n  Org:         noel-labs\n  Account:     noel@codewire.sh\n"
    );
}

#[test]
fn cross_server_guard_refuses_implicit_selection_from_another_server_and_stays_quiet_for_single_server()
 {
    let home = tempfile::tempdir().unwrap();
    let paths = paths(home.path());
    let env = MapEnv::default();

    // Single-server setup: multi_server_target_label returns None so output is unchanged.
    store_login(
        &paths.platform_config_dir,
        "https://codewire.sh",
        "org-prod",
        "t1",
    );
    let single_platform =
        config::resolve_platform(config::PlatformResolveOptions::default(), &paths, &env).unwrap();
    assert_eq!(
        multi_server_target_label(&single_platform, &paths.platform_config_dir),
        None
    );

    // Add second server `dev`.
    let target =
        servers::prepare_login_target(Some("https://codewire-dev.sh"), Some("dev"), &paths, &env)
            .unwrap();
    store_login(&target.target_dir, &target.server_url, "org-dev", "t2");
    servers::commit_login_target(&paths.platform_config_dir, &target).unwrap();
    servers::rename_server(
        &paths.platform_config_dir,
        &ServerAlias::parse("codewire.sh").unwrap(),
        &ServerAlias::parse("prod").unwrap(),
    )
    .unwrap();

    let dev_platform =
        config::resolve_platform(config::PlatformResolveOptions::default(), &paths, &env).unwrap();
    assert_eq!(
        multi_server_target_label(&dev_platform, &paths.platform_config_dir).as_deref(),
        Some("dev (codewire-dev.sh)")
    );

    let selected_on_dev = EnvironmentSelection {
        location: SelectionLocation::Cloud,
        id: "12345678-abcd-4000-9000-000000000001".to_owned(),
        name: "app".to_owned(),
        organization_id: Some("org-dev".to_owned()),
        server_url: Some("https://codewire-dev.sh".to_owned()),
    };
    assert!(
        check_cloud_selection_server(
            &selected_on_dev,
            "https://codewire-dev.sh/",
            &paths.platform_config_dir
        )
        .is_ok()
    );
    let refusal = check_cloud_selection_server(
        &selected_on_dev,
        "https://codewire.sh",
        &paths.platform_config_dir,
    )
    .unwrap_err();
    assert_eq!(
        refusal,
        "current environment app is on dev (codewire-dev.sh), while the target server is prod (codewire.sh); pass `-s dev` or run `cw use`"
    );
}
