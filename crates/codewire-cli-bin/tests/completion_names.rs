#![cfg(any(target_os = "linux", target_os = "macos"))]
#![allow(clippy::unwrap_used)]

//! End-to-end dynamic completion tests against the real `cw` binary
//! (`CW_COMPLETE=fish|zsh|bash`), verifying real cached cloud names across all
//! Slice 3 families, policy built-in rules, zero stderr/token leaks, hostile
//! candidate rejection, and bounded latency against a hung server.

use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use codewire_client::{CredentialStore as _, FileCredentialStore, OAuthCredentials};

const ACCESS_SECRET: &str = "sk-never-leak-access-token";
const REFRESH_SECRET: &str = "sk-never-leak-refresh-token";

struct Fixture {
    _dir: tempfile::TempDir,
    home: PathBuf,
    _hung_listener: TcpListener,
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir_all(&home).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server_url = format!("http://{addr}");

        // Real platform sign-in + fresh names-only cache under platform config dir.
        let config_dir = platform_config_dir(&home);
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::set_permissions(&config_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        codewire_cli::config::save_platform_config(
            &config_dir,
            &codewire_cli::config::PlatformConfig {
                server_url: server_url.clone(),
                default_org: "acme".to_owned(),
                deployment_ca: None,
            },
        )
        .unwrap();
        codewire_cli::config::save_account(
            &config_dir,
            &codewire_cli::config::SavedAccount {
                server_url: server_url.clone(),
                user_id: "user-1".to_owned(),
            },
        )
        .unwrap();
        let oauth = OAuthCredentials::new(
            &server_url,
            codewire_client::CODEWIRE_CLI_OAUTH_CLIENT_ID,
            ACCESS_SECRET,
            REFRESH_SECRET,
            now + 3600,
            codewire_client::CODEWIRE_CLI_OAUTH_SCOPES,
        )
        .unwrap();
        FileCredentialStore::new(&config_dir).save(&oauth).unwrap();

        let cache_dir = config_dir.join("completion");
        std::fs::create_dir_all(&cache_dir).unwrap();
        std::fs::set_permissions(&cache_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        write_private(
            &cache_dir.join("names-v1.json"),
            &serde_json::json!({
                "version": 1,
                "server": server_url,
                "user": "user-1",
                "organization": "acme",
                "lists": {
                    "environments": { "at_unix": now, "names": ["cloud-app", "evil;touch pwned"] },
                    "credentials": { "at_unix": now, "names": ["cloud-key", "openai/shared", "bad$(id)"] },
                    "profiles": { "at_unix": now, "names": ["cloud-prof", "-rf"] },
                    "policies": { "at_unix": now, "names": ["corp-egress"] },
                    "networks": { "at_unix": now, "names": ["corp-mesh"] },
                    "presets": { "at_unix": now, "names": ["rust-dev", "node"] },
                    "snapshots": { "at_unix": now, "names": ["golden-disk"] },
                    "organizations": { "at_unix": now, "names": ["acme", "globex"] }
                }
            })
            .to_string(),
        );

        Self {
            _dir: dir,
            home,
            _hung_listener: listener,
        }
    }

    fn complete(&self, shell: &str, words: &[&str]) -> (String, Duration) {
        let started = Instant::now();
        let mut command = Command::new(env!("CARGO_BIN_EXE_cw"));
        command
            .arg("--")
            .arg("cw")
            .args(words)
            .env_clear()
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_DATA_HOME", self.home.join(".local/share"))
            .env(
                "CODEWIRE_LOCAL_CREDENTIAL_ROOT",
                self.home.join("cred-root"),
            )
            .env("CODEWIRE_NATIVE_STATE_ROOT", self.home.join("native-state"))
            .env("CW_COMPLETE", shell);
        if shell != "fish" {
            command.env("_CLAP_COMPLETE_INDEX", words.len().to_string());
        }
        let output = command.output().unwrap();
        let elapsed = started.elapsed();
        assert!(output.status.success(), "cw exited with {}", output.status);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.is_empty(),
            "completion must never print to stderr; got: {stderr:?}"
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        for secret in [ACCESS_SECRET, REFRESH_SECRET] {
            assert!(
                !stdout.contains(secret),
                "completion leaked secret into stdout: {stdout:?}"
            );
        }
        assert!(
            !stdout.contains("pwned") && !stdout.contains("bad$(") && !stdout.contains("\n-rf"),
            "completion leaked hostile candidate: {stdout:?}"
        );
        (stdout, elapsed)
    }
}

fn platform_config_dir(home: &Path) -> PathBuf {
    home.join(".config").join("cw")
}

fn write_private(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn dynamic_completion_offers_cached_cloud_names_across_all_families_and_bounds_hung_server() {
    let fixture = Fixture::new();

    // Credentials: bare + PROVIDER/NAME, placement narrowing.
    let (creds, _) = fixture.complete("fish", &["credentials", "get", ""]);
    assert!(creds.contains("cloud-key\tcloud"), "{creds}");
    assert!(creds.contains("openai/shared\tcloud"), "{creds}");
    let (local_only_creds, _) = fixture.complete("fish", &["--local", "credentials", "get", ""]);
    assert!(
        !local_only_creds.contains("cloud-key"),
        "{local_only_creds}"
    );

    // Credential profiles on `create --profile` and `credentials --profile`.
    let (profiles, _) = fixture.complete("fish", &["create", "--profile", ""]);
    assert!(profiles.contains("cloud-prof\tcloud"), "{profiles}");
    let (cred_profiles, _) = fixture.complete("fish", &["credentials", "--profile", ""]);
    assert!(
        cred_profiles.contains("cloud-prof\tcloud"),
        "{cred_profiles}"
    );

    // Network policies: built-ins + cloud policy on `create --policy`; stored-only on `policy allow`.
    let (create_pols, _) = fixture.complete("fish", &["create", "--policy", ""]);
    assert!(create_pols.contains("open\tbuilt-in"), "{create_pols}");
    assert!(create_pols.contains("web\tbuilt-in"), "{create_pols}");
    assert!(create_pols.contains("locked\tbuilt-in"), "{create_pols}");
    assert!(create_pols.contains("corp-egress\tcloud"), "{create_pols}");

    let (allow_cloud_pols, _) = fixture.complete("fish", &["--cloud", "policy", "allow", ""]);
    assert!(
        allow_cloud_pols.contains("corp-egress\tcloud"),
        "{allow_cloud_pols}"
    );
    assert!(!allow_cloud_pols.contains("open\t"), "{allow_cloud_pols}");

    let (from_pols, _) = fixture.complete("fish", &["--cloud", "policy", "create", "--from", ""]);
    assert!(from_pols.contains("locked\tbuilt-in"), "{from_pols}");
    assert!(from_pols.contains("corp-egress\tcloud"), "{from_pols}");
    assert!(!from_pols.contains("open\t"), "{from_pols}");

    // Mesh networks, presets, snapshots, organizations.
    let (networks, _) = fixture.complete("fish", &["create", "--network", ""]);
    assert!(networks.contains("corp-mesh\tcloud"), "{networks}");

    let (presets, _) = fixture.complete("fish", &["create", "--preset", ""]);
    assert!(presets.contains("rust-dev"), "{presets}");
    assert!(presets.contains("node"), "{presets}");

    let (preset_info, _) = fixture.complete("fish", &["preset", "info", "r"]);
    assert!(preset_info.contains("rust-dev"), "{preset_info}");
    assert!(!preset_info.contains("node"), "{preset_info}");

    let (snapshots, _) = fixture.complete("fish", &["create", "--snapshot", ""]);
    assert!(snapshots.contains("golden-disk\tcloud"), "{snapshots}");

    let (orgs, _) = fixture.complete("fish", &["org", "set", ""]);
    assert!(orgs.contains("acme"), "{orgs}");
    assert!(orgs.contains("globex"), "{orgs}");

    let (attach_orgs, _) = fixture.complete("fish", &["attach", "--org", "g"]);
    assert!(attach_orgs.contains("globex"), "{attach_orgs}");
    assert!(!attach_orgs.contains("acme"), "{attach_orgs}");

    // Verify zsh and bash output formats work cleanly too.
    let (zsh_orgs, _) = fixture.complete("zsh", &["org", "set", ""]);
    assert!(zsh_orgs.contains("acme"), "{zsh_orgs}");
    let (bash_presets, _) = fixture.complete("bash", &["create", "--preset", ""]);
    assert!(bash_presets.contains("rust-dev"), "{bash_presets}");

    // Hung cloud server for uncached `--session` query stays bounded and leaves local state untouched.
    for cmd in ["attach", "msg", "logs", "steer", "interrupt"] {
        let (sessions, elapsed) =
            fixture.complete("fish", &["--cloud", cmd, "cloud-app", "--session", ""]);
        assert!(
            elapsed < Duration::from_secs(2),
            "{cmd} hung session completion must stay bounded, took {elapsed:?}"
        );
        assert!(!sessions.contains("error"), "{cmd}: {sessions}");
    }
    assert!(
        !fixture.home.join("native-state").exists(),
        "completion must never create local VM state"
    );
    assert!(
        !fixture.home.join("cred-root").exists(),
        "completion must never create local credential state"
    );
}
