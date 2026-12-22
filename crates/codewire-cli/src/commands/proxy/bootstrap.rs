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

/// PEM-encoded ephemeral CA certificate, combined system+CA bundle, optional
/// Linux single-path `SSL_CERT_DIR`, and `NODE_EXTRA_CA_CERTS` file.
pub(super) struct CaFiles {
    pub(super) ca_pem: PathBuf,
    pub(super) ca_bundle_pem: PathBuf,
    pub(super) ca_dir: Option<PathBuf>,
    pub(super) node_extra_ca_certs: PathBuf,
}

/// Write `ca.pem` (just the session CA), `ca-bundle.pem` (system CA roots +
/// any parent `SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE` + session CA), optional
/// single-path `ca.d` on Linux (`publish_hosted`), and `node-extra-ca.pem`
/// when a parent `NODE_EXTRA_CA_CERTS` PEM must be preserved.
pub(super) fn write_ca_files(
    session_dir: &Path,
    ca_der: &[u8],
    publish_ca_dir: bool,
) -> anyhow::Result<CaFiles> {
    write_ca_files_with_parent_env(
        session_dir,
        ca_der,
        publish_ca_dir,
        std::env::var("SSL_CERT_FILE").ok().as_deref(),
        std::env::var("REQUESTS_CA_BUNDLE").ok().as_deref(),
        std::env::var("NODE_EXTRA_CA_CERTS").ok().as_deref(),
    )
}

pub(super) fn write_ca_files_with_parent_env(
    session_dir: &Path,
    ca_der: &[u8],
    publish_ca_dir: bool,
    parent_ssl_cert_file: Option<&str>,
    parent_requests_ca_bundle: Option<&str>,
    parent_node_extra_ca: Option<&str>,
) -> anyhow::Result<CaFiles> {
    let ca_pem_text = der_to_pem("CERTIFICATE", ca_der);
    let ca_pem = session_dir.join("ca.pem");
    let ca_bundle_pem = session_dir.join("ca-bundle.pem");
    let ca_dir = publish_linux_ca_dir(session_dir, ca_der, publish_ca_dir, &ca_pem, &ca_bundle_pem);

    if ca_dir.is_none() {
        write_private_file(&ca_pem, ca_pem_text.as_bytes(), 0o644)?;
        let bundle = build_combined_bundle(
            load_system_ca_bundle(),
            parent_ssl_cert_file,
            parent_requests_ca_bundle,
            &ca_pem_text,
        );
        write_private_file(&ca_bundle_pem, bundle.as_bytes(), 0o644)?;
    } else if parent_ssl_cert_file.is_some() || parent_requests_ca_bundle.is_some() {
        // Merge any parent SSL_CERT_FILE / REQUESTS_CA_BUNDLE into the published
        // bundle so ambient host CA overrides are never lost.
        let existing = fs::read_to_string(&ca_bundle_pem).unwrap_or_default();
        if let Some(merged) = merge_parent_ca_files(
            existing,
            parent_ssl_cert_file,
            parent_requests_ca_bundle,
            &ca_pem_text,
        ) {
            let _ = fs::remove_file(&ca_bundle_pem);
            write_private_file(&ca_bundle_pem, merged.as_bytes(), 0o644)?;
        }
    }

    let node_extra_ca_certs = if let Some(parent_pem) = read_pem_file(parent_node_extra_ca) {
        let mut combined = parent_pem;
        if !combined.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&ca_pem_text);
        let path = session_dir.join("node-extra-ca.pem");
        write_private_file(&path, combined.as_bytes(), 0o644)?;
        path
    } else {
        ca_pem.clone()
    };

    Ok(CaFiles {
        ca_pem,
        ca_bundle_pem,
        ca_dir,
        node_extra_ca_certs,
    })
}

#[cfg(target_os = "linux")]
fn publish_linux_ca_dir(
    session_dir: &Path,
    ca_der: &[u8],
    publish_ca_dir: bool,
    ca_pem: &Path,
    ca_bundle_pem: &Path,
) -> Option<PathBuf> {
    if !publish_ca_dir {
        return None;
    }
    let cert = codewire_vmm_guest_probe::EgressCaCertificate::from_der(ca_der.to_vec()).ok()?;
    let dir = session_dir.join("ca.d");
    let cacerts = session_dir.join("cacerts.jks");
    codewire_vmm_guest_probe::guest::egress_trust::publish_hosted(
        Some(&cert),
        ca_pem,
        ca_bundle_pem,
        &dir,
        &cacerts,
    )
    .ok()
    .map(|()| dir)
}

#[cfg(not(target_os = "linux"))]
fn publish_linux_ca_dir(
    _session_dir: &Path,
    _ca_der: &[u8],
    _publish_ca_dir: bool,
    _ca_pem: &Path,
    _ca_bundle_pem: &Path,
) -> Option<PathBuf> {
    None
}

fn read_pem_file(path: Option<&str>) -> Option<String> {
    let path = path.map(str::trim).filter(|p| !p.is_empty())?;
    let contents = fs::read_to_string(path).ok()?;
    contents.contains("BEGIN CERTIFICATE").then_some(contents)
}

fn build_combined_bundle(
    system: Option<String>,
    parent_ssl_cert_file: Option<&str>,
    parent_requests_ca_bundle: Option<&str>,
    ca_pem_text: &str,
) -> String {
    let mut bundle = system.unwrap_or_default();
    for extra in [
        read_pem_file(parent_ssl_cert_file),
        read_pem_file(parent_requests_ca_bundle),
    ]
    .into_iter()
    .flatten()
    {
        if !bundle.contains(extra.trim()) {
            if !bundle.is_empty() && !bundle.ends_with('\n') {
                bundle.push('\n');
            }
            bundle.push_str(&extra);
        }
    }
    if !bundle.is_empty() && !bundle.ends_with('\n') {
        bundle.push('\n');
    }
    bundle.push_str(ca_pem_text);
    bundle
}

fn merge_parent_ca_files(
    mut base: String,
    parent_ssl_cert_file: Option<&str>,
    parent_requests_ca_bundle: Option<&str>,
    ca_pem_text: &str,
) -> Option<String> {
    let mut extras = Vec::new();
    for extra in [
        read_pem_file(parent_ssl_cert_file),
        read_pem_file(parent_requests_ca_bundle),
    ]
    .into_iter()
    .flatten()
    {
        if !base.contains(extra.trim()) {
            extras.push(extra);
        }
    }
    if extras.is_empty() {
        return None;
    }
    for extra in extras {
        if !base.is_empty() && !base.ends_with('\n') {
            base.push('\n');
        }
        base.push_str(&extra);
    }
    if !base.contains(ca_pem_text.trim()) {
        if !base.ends_with('\n') {
            base.push('\n');
        }
        base.push_str(ca_pem_text);
    }
    Some(base)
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

    let last_refresh = crate::time_util::format_rfc3339_secs(
        time::OffsetDateTime::from_unix_timestamp(login.refreshed_at_unix() as i64)
            .unwrap_or_else(|_| time::OffsetDateTime::now_utc()),
    );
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
    pub(super) bound_hosts: &'a [String],
    pub(super) codex_selected: bool,
    pub(super) for_container: bool,
    pub(super) extra_entries: &'a BTreeMap<String, String>,
}

/// Apply proxy + CA + SSH + Git + credential placeholder + secret environment
/// variables into a map ready for child spawn or `session.env`.
pub(super) fn build_proxy_env(inputs: &ProxyEnvInputs<'_>) -> BTreeMap<String, String> {
    build_proxy_env_with_parent(
        inputs,
        std::env::var("SSL_CERT_FILE")
            .ok()
            .is_some_and(|v| !v.is_empty()),
        std::env::var_os("NODE_USE_ENV_PROXY").is_some(),
        std::env::var_os("CODEX_CA_CERTIFICATE").is_some(),
        std::env::var_os("CARGO_NET_GIT_FETCH_WITH_CLI").is_some(),
    )
}

pub(super) fn build_proxy_env_with_parent(
    inputs: &ProxyEnvInputs<'_>,
    parent_has_ssl_cert_file: bool,
    parent_has_node_use_env_proxy: bool,
    parent_has_codex_ca_certificate: bool,
    parent_has_cargo_git_cli: bool,
) -> BTreeMap<String, String> {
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
        if !parent_has_node_use_env_proxy {
            env.insert("NODE_USE_ENV_PROXY".to_owned(), "1".to_owned());
        }
    }

    if let Some(ca) = inputs.ca {
        let ca_pem = ca.ca_pem.to_string_lossy().into_owned();
        let node_ca = ca.node_extra_ca_certs.to_string_lossy().into_owned();
        let bundle = ca.ca_bundle_pem.to_string_lossy().into_owned();
        // Runtimes that append to system roots:
        env.insert("NODE_EXTRA_CA_CERTS".to_owned(), node_ca);
        env.insert("DENO_CERT".to_owned(), ca_pem);
        // Single-path merged SSL_CERT_DIR on Linux hosts; SSL_CERT_FILE stays
        // set on macOS, in serve's container session.env, or when the parent
        // already had SSL_CERT_FILE set (so it cannot shadow ca.d).
        if !inputs.for_container
            && let Some(ca_dir) = &ca.ca_dir
        {
            env.insert(
                "SSL_CERT_DIR".to_owned(),
                ca_dir.to_string_lossy().into_owned(),
            );
            if parent_has_ssl_cert_file {
                env.insert("SSL_CERT_FILE".to_owned(), bundle.clone());
            }
        } else {
            env.insert("SSL_CERT_FILE".to_owned(), bundle.clone());
        }
        // Runtimes that read a combined CA bundle:
        env.insert("REQUESTS_CA_BUNDLE".to_owned(), bundle.clone());
        env.insert("CURL_CA_BUNDLE".to_owned(), bundle.clone());
        env.insert("AWS_CA_BUNDLE".to_owned(), bundle.clone());
        if inputs.codex_selected && !parent_has_codex_ca_certificate {
            env.insert("CODEX_CA_CERTIFICATE".to_owned(), bundle);
        }
    }

    if let Some(sock) = inputs.ssh_auth_sock {
        env.insert(
            "SSH_AUTH_SOCK".to_owned(),
            sock.to_string_lossy().into_owned(),
        );
    }

    // Build GIT_CONFIG_* entries for GitHub credentials and per-host sslCAInfo
    // (never global GIT_SSL_CAINFO or touching ~/.gitconfig).
    let mut git_entries: Vec<(String, String)> = Vec::new();
    if let Some(token) = inputs.github_placeholder {
        env.insert("GH_TOKEN".to_owned(), token.to_owned());
        env.insert("GITHUB_TOKEN".to_owned(), token.to_owned());
        git_entries.push((
            "credential.https://github.com.username".to_owned(),
            "x-access-token".to_owned(),
        ));
        git_entries.push((
            "credential.https://github.com.helper".to_owned(),
            format!("!f() {{ echo \"password={token}\"; }}; f"),
        ));
    }
    if let Some(ca) = inputs.ca {
        let bundle = ca.ca_bundle_pem.to_string_lossy().into_owned();
        for host in inputs.bound_hosts {
            git_entries.push((format!("http.https://{host}/.sslCAInfo"), bundle.clone()));
        }
    }
    if !git_entries.is_empty() {
        env.insert("GIT_CONFIG_COUNT".to_owned(), git_entries.len().to_string());
        for (index, (key, value)) in git_entries.into_iter().enumerate() {
            env.insert(format!("GIT_CONFIG_KEY_{index}"), key);
            env.insert(format!("GIT_CONFIG_VALUE_{index}"), value);
        }
    }
    if (inputs.github_placeholder.is_some() || !inputs.bound_hosts.is_empty())
        && !parent_has_cargo_git_cli
    {
        env.insert("CARGO_NET_GIT_FETCH_WITH_CLI".to_owned(), "true".to_owned());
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
        let files = write_ca_files(dir.path(), b"fake-der-bytes", false).unwrap();
        let ca_pem = fs::read_to_string(&files.ca_pem).unwrap();
        let bundle = fs::read_to_string(&files.ca_bundle_pem).unwrap();
        assert!(ca_pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(bundle.ends_with(&ca_pem));
        assert_eq!(files.node_extra_ca_certs, files.ca_pem);
    }
}
