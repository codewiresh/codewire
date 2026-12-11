//! Host-side process and container bootstrap for `cw proxy`:
//! - Dual CA files (`ca.pem` for appending runtimes, `ca-bundle.pem` for
//!   replacing runtimes).
//! - Isolated ephemeral agent config directories (`CLAUDE_CONFIG_DIR`,
//!   `CODEX_HOME`, Antigravity token file) that never touch `$HOME`.
//! - Git HTTPS and SSH agent environment wiring.
//! - `session.env` rendering for `cw proxy serve`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use base64::Engine as _;
use codewire_workload_secrets::{AntigravityLogin, ClaudeLogin, CodexLogin};

/// PEM-encoded ephemeral CA certificate and combined system+CA bundle.
pub(super) struct CaFiles {
    pub(super) ca_pem: PathBuf,
    pub(super) ca_bundle_pem: PathBuf,
}

/// Write `ca.pem` (just the session CA) and `ca-bundle.pem` (system CA roots +
/// session CA) into `session_dir`.
pub(super) fn write_ca_files(session_dir: &Path, ca_der: &[u8]) -> anyhow::Result<CaFiles> {
    let ca_pem_text = der_to_pem("CERTIFICATE", ca_der);
    let ca_pem = session_dir.join("ca.pem");
    write_private_file(&ca_pem, ca_pem_text.as_bytes(), 0o644)?;

    let mut bundle = load_system_ca_bundle().unwrap_or_default();
    if !bundle.is_empty() && !bundle.ends_with('\n') {
        bundle.push('\n');
    }
    bundle.push_str(&ca_pem_text);
    let ca_bundle_pem = session_dir.join("ca-bundle.pem");
    write_private_file(&ca_bundle_pem, bundle.as_bytes(), 0o644)?;

    Ok(CaFiles {
        ca_pem,
        ca_bundle_pem,
    })
}

fn der_to_pem(label: &str, der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = String::with_capacity(b64.len() + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

fn load_system_ca_bundle() -> Option<String> {
    // Respect an already-set SSL_CERT_FILE if it points to a readable bundle.
    if let Ok(path) = std::env::var("SSL_CERT_FILE")
        && let Ok(contents) = fs::read_to_string(&path)
        && contents.contains("BEGIN CERTIFICATE")
    {
        return Some(contents);
    }

    const CANDIDATES: &[&str] = &[
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    ];
    for path in CANDIDATES {
        if let Ok(contents) = fs::read_to_string(path)
            && contents.contains("BEGIN CERTIFICATE")
        {
            return Some(contents);
        }
    }

    let security_bin = Path::new("/usr/bin/security");
    if security_bin.is_file()
        && let Ok(output) = crate::process::command(security_bin, &[])
            .args([
                "find-certificate",
                "-a",
                "-p",
                "/System/Library/Keychains/SystemRootCertificates.keychain",
            ])
            .output()
        && output.status.success()
        && let Ok(contents) = String::from_utf8(output.stdout)
        && contents.contains("BEGIN CERTIFICATE")
    {
        return Some(contents);
    }

    None
}

/// Prepare an isolated `CLAUDE_CONFIG_DIR` holding only the placeholder login
/// file while symlinking non-secret user preferences from `~/.claude`.
pub(super) fn prepare_claude_config_dir(
    session_dir: &Path,
    login: &ClaudeLogin,
) -> anyhow::Result<PathBuf> {
    let dir = session_dir.join("claude");
    create_private_dir(&dir)?;

    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let user_claude = home.join(".claude");
        for entry in [
            "settings.json",
            "settings.local.json",
            "CLAUDE.md",
            "skills",
            "commands",
            "hooks",
            "projects",
        ] {
            let src = user_claude.join(entry);
            let dst = dir.join(entry);
            if src.exists() && !dst.exists() {
                let _ = symlink(&src, &dst);
            }
        }
    }

    let mut oauth = serde_json::Map::new();
    oauth.insert(
        "accessToken".to_owned(),
        serde_json::Value::String(login.access_token().to_owned()),
    );
    oauth.insert(
        "refreshToken".to_owned(),
        serde_json::Value::String(format!(
            "codewire-managed-no-refresh-token-{:032x}",
            rand::random::<u128>()
        )),
    );
    oauth.insert(
        "expiresAt".to_owned(),
        serde_json::Value::Number(login.expires_at_unix_ms().into()),
    );
    oauth.insert(
        "scopes".to_owned(),
        serde_json::Value::Array(
            login
                .scopes()
                .iter()
                .cloned()
                .map(serde_json::Value::String)
                .collect(),
        ),
    );
    if let Some(sub) = login.subscription_type() {
        oauth.insert(
            "subscriptionType".to_owned(),
            serde_json::Value::String(sub.to_owned()),
        );
    }
    if let Some(tier) = login.rate_limit_tier() {
        oauth.insert(
            "rateLimitTier".to_owned(),
            serde_json::Value::String(tier.to_owned()),
        );
    }
    let root = serde_json::json!({ "claudeAiOauth": oauth });
    let payload = serde_json::to_vec_pretty(&root).context("encode Claude placeholder login")?;
    write_private_file(&dir.join(".credentials.json"), &payload, 0o600)?;
    Ok(dir)
}

/// Prepare an isolated `CODEX_HOME` holding only the placeholder `auth.json`
/// while symlinking non-secret user preferences from `~/.codex`.
pub(super) fn prepare_codex_home(
    session_dir: &Path,
    login: &CodexLogin,
) -> anyhow::Result<PathBuf> {
    let dir = session_dir.join("codex");
    create_private_dir(&dir)?;

    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        let user_codex = home.join(".codex");
        for entry in ["config.toml", "AGENTS.md", "skills", "rules", "sessions"] {
            let src = user_codex.join(entry);
            let dst = dir.join(entry);
            if src.exists() && !dst.exists() {
                let _ = symlink(&src, &dst);
            }
        }
    }

    let last_refresh = chrono::DateTime::from_timestamp(login.refreshed_at_unix() as i64, 0)
        .unwrap_or_else(chrono::Utc::now)
        .to_rfc3339();
    let root = serde_json::json!({
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": serde_json::Value::Null,
        "tokens": {
            "id_token": login.id_token(),
            "access_token": login.access_token(),
            "refresh_token": "codewire-managed-no-refresh-token",
            "account_id": login.account_id(),
        },
        "last_refresh": last_refresh,
    });
    let payload = serde_json::to_vec_pretty(&root).context("encode Codex placeholder login")?;
    write_private_file(&dir.join("auth.json"), &payload, 0o600)?;
    Ok(dir)
}

/// Write an isolated `0600` Antigravity placeholder token file.
pub(super) fn prepare_antigravity_token_file(
    session_dir: &Path,
    login: &AntigravityLogin,
) -> anyhow::Result<PathBuf> {
    let path = session_dir.join("antigravity-oauth-token");
    write_private_file(&path, login.placeholder().as_bytes(), 0o600)?;
    Ok(path)
}

/// Merge standard localhost exemptions into any existing `NO_PROXY` value.
pub(super) fn merged_no_proxy(existing: Option<&str>) -> String {
    let mut parts: Vec<String> = existing
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    for host in ["localhost", "127.0.0.1", "::1"] {
        if !parts.iter().any(|p| p.eq_ignore_ascii_case(host)) {
            parts.push(host.to_owned());
        }
    }
    parts.join(",")
}

/// Inputs for [`build_proxy_env`].
pub(super) struct ProxyEnvInputs<'a> {
    pub(super) proxy_url: Option<&'a str>,
    pub(super) ca: Option<&'a CaFiles>,
    pub(super) ssh_auth_sock: Option<&'a Path>,
    pub(super) github_placeholder: Option<&'a str>,
    pub(super) claude_config_dir: Option<&'a Path>,
    pub(super) codex_home: Option<&'a Path>,
    pub(super) antigravity_token_file: Option<&'a Path>,
    pub(super) extra_entries: &'a BTreeMap<String, String>,
}

/// Apply proxy + CA + SSH + Git + credential placeholder + secret environment
/// variables into a map ready for child spawn or `session.env`.
pub(super) fn build_proxy_env(inputs: &ProxyEnvInputs<'_>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();

    if let Some(url) = inputs.proxy_url {
        env.insert("HTTPS_PROXY".to_owned(), url.to_owned());
        env.insert("https_proxy".to_owned(), url.to_owned());
        env.insert("HTTP_PROXY".to_owned(), url.to_owned());
        env.insert("http_proxy".to_owned(), url.to_owned());
        let no_proxy = merged_no_proxy(
            std::env::var("NO_PROXY")
                .ok()
                .or_else(|| std::env::var("no_proxy").ok())
                .as_deref(),
        );
        env.insert("NO_PROXY".to_owned(), no_proxy.clone());
        env.insert("no_proxy".to_owned(), no_proxy);
    }

    if let Some(ca) = inputs.ca {
        let ca_pem = ca.ca_pem.to_string_lossy().into_owned();
        let bundle = ca.ca_bundle_pem.to_string_lossy().into_owned();
        // Runtimes that append to system roots:
        env.insert("NODE_EXTRA_CA_CERTS".to_owned(), ca_pem.clone());
        env.insert("DENO_CERT".to_owned(), ca_pem);
        // Runtimes that replace system roots:
        env.insert("SSL_CERT_FILE".to_owned(), bundle.clone());
        env.insert("REQUESTS_CA_BUNDLE".to_owned(), bundle.clone());
        env.insert("CURL_CA_BUNDLE".to_owned(), bundle.clone());
        env.insert("GIT_SSL_CAINFO".to_owned(), bundle.clone());
        env.insert("AWS_CA_BUNDLE".to_owned(), bundle);
    }

    if let Some(sock) = inputs.ssh_auth_sock {
        env.insert(
            "SSH_AUTH_SOCK".to_owned(),
            sock.to_string_lossy().into_owned(),
        );
    }

    if let Some(token) = inputs.github_placeholder {
        env.insert("GH_TOKEN".to_owned(), token.to_owned());
        env.insert("GITHUB_TOKEN".to_owned(), token.to_owned());
        // Wire git HTTPS for github.com via env vars without touching ~/.gitconfig.
        env.insert("GIT_CONFIG_COUNT".to_owned(), "2".to_owned());
        env.insert(
            "GIT_CONFIG_KEY_0".to_owned(),
            "credential.https://github.com.username".to_owned(),
        );
        env.insert("GIT_CONFIG_VALUE_0".to_owned(), "x-access-token".to_owned());
        env.insert(
            "GIT_CONFIG_KEY_1".to_owned(),
            "credential.https://github.com.helper".to_owned(),
        );
        env.insert(
            "GIT_CONFIG_VALUE_1".to_owned(),
            format!("!f() {{ echo \"password={token}\"; }}; f"),
        );
    }

    if let Some(dir) = inputs.claude_config_dir {
        env.insert(
            "CLAUDE_CONFIG_DIR".to_owned(),
            dir.to_string_lossy().into_owned(),
        );
    }
    if let Some(dir) = inputs.codex_home {
        env.insert("CODEX_HOME".to_owned(), dir.to_string_lossy().into_owned());
    }
    if let Some(file) = inputs.antigravity_token_file {
        env.insert(
            "CODEWIRE_ANTIGRAVITY_OAUTH_TOKEN_FILE".to_owned(),
            file.to_string_lossy().into_owned(),
        );
    }

    for (k, v) in inputs.extra_entries {
        env.insert(k.clone(), v.clone());
    }

    env
}

/// Write a `0600` `session.env` file suitable for `docker run --env-file`.
pub(super) fn write_session_env_file(
    path: &Path,
    env: &BTreeMap<String, String>,
) -> anyhow::Result<()> {
    let mut out = String::new();
    for (k, v) in env {
        // Docker --env-file parses KEY=VALUE per line literally (no shell quotes).
        let sanitized = v.replace(['\r', '\n'], "");
        out.push_str(k);
        out.push('=');
        out.push_str(&sanitized);
        out.push('\n');
    }
    write_private_file(path, out.as_bytes(), 0o600)
}

pub(super) fn create_private_dir(path: &Path) -> anyhow::Result<()> {
    fs::create_dir_all(path)
        .with_context(|| format!("create private directory {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("set permissions on {}", path.display()))?;
    Ok(())
}

pub(super) fn write_private_file(path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    fs::write(path, bytes).with_context(|| format!("write {}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("set permissions on {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_no_proxy_preserves_existing_and_adds_loopback() {
        assert_eq!(merged_no_proxy(None), "localhost,127.0.0.1,::1");
        assert_eq!(
            merged_no_proxy(Some("internal.corp,localhost")),
            "internal.corp,localhost,127.0.0.1,::1"
        );
    }

    #[test]
    fn dual_ca_files_separate_append_and_replace_bundles() {
        let dir = tempfile::tempdir().unwrap();
        let files = write_ca_files(dir.path(), b"fake-der-bytes").unwrap();
        let ca_pem = fs::read_to_string(&files.ca_pem).unwrap();
        let bundle = fs::read_to_string(&files.ca_bundle_pem).unwrap();
        assert!(ca_pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(bundle.ends_with(&ca_pem));
    }
}
