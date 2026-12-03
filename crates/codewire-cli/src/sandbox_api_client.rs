//! Client helpers for the host-proxied in-sandbox Codewire API socket
//! (`/codewire/run/cw-api.sock`, #6978, `docs/dev/SANDBOX-API-AUTH.md`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

use crate::config::Env;

/// Optional override for the sandbox API Unix socket path (used in tests;
/// empty disables auto-discovery).
pub(crate) const SANDBOX_API_SOCKET_ENV: &str = "CODEWIRE_SANDBOX_API_SOCKET";

const SELF_CONTEXT_TIMEOUT: Duration = Duration::from_secs(10);

/// Live self metadata returned by `GET /_codewire/sandbox/self` on
/// `/codewire/run/cw-api.sock`.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) struct SandboxSelfContext {
    pub(crate) environment_id: String,
    pub(crate) org_id: String,
    pub(crate) server_url: String,
    pub(crate) capabilities: Vec<String>,
}

/// Discovers `/codewire/run/cw-api.sock` (or `CODEWIRE_SANDBOX_API_SOCKET`)
/// when it exists and is a Unix domain socket.
#[cfg(unix)]
pub(crate) fn discover_sandbox_api_socket(env: &impl Env) -> Option<PathBuf> {
    use std::os::unix::fs::FileTypeExt as _;

    let path = match env.var(SANDBOX_API_SOCKET_ENV) {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return None;
            }
            PathBuf::from(trimmed)
        }
        None => PathBuf::from(codewire_daemon_proto::HOSTED_API_PROXY_SOCKET),
    };
    let metadata = std::fs::symlink_metadata(&path).ok()?;
    metadata.file_type().is_socket().then_some(path)
}

#[cfg(not(unix))]
pub(crate) fn discover_sandbox_api_socket(_env: &impl Env) -> Option<PathBuf> {
    None
}

/// Queries `GET /_codewire/sandbox/self` from `pod-runtime` over `socket`.
#[cfg(unix)]
pub(crate) async fn fetch_sandbox_self_context(
    socket: &Path,
) -> anyhow::Result<SandboxSelfContext> {
    let client = codewire_client::ClientConfig::new("http://localhost")
        .context("build sandbox API socket config")?
        .http_client_builder()
        .context("build sandbox API socket client builder")?
        .unix_socket(socket)
        .no_proxy()
        .timeout(SELF_CONTEXT_TIMEOUT)
        .build()
        .context("build sandbox API socket client")?;
    let url = format!(
        "http://localhost{}",
        codewire_daemon_proto::SANDBOX_API_SELF_PATH
    );
    let response = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("contact sandbox API socket {}", socket.display()))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&body)
            && let Some(message) = parsed.get("message").and_then(serde_json::Value::as_str)
        {
            anyhow::bail!("{message}");
        }
        anyhow::bail!("sandbox API socket returned HTTP {status}");
    }
    response
        .json::<SandboxSelfContext>()
        .await
        .context("parse sandbox self context")
}

#[cfg(not(unix))]
pub(crate) async fn fetch_sandbox_self_context(
    _socket: &Path,
) -> anyhow::Result<SandboxSelfContext> {
    anyhow::bail!("sandbox API Unix socket is only supported on Unix")
}

/// Formats `cw whoami` text output when authenticated as a sandbox principal.
pub(crate) fn format_sandbox_whoami_text(
    context: &SandboxSelfContext,
    environment_name: Option<&str>,
    socket: &Path,
) -> String {
    let short_id = context
        .environment_id
        .get(..12)
        .unwrap_or(&context.environment_id);
    let identity = match environment_name.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => format!("sandbox {name} ({short_id})"),
        None => format!("sandbox {short_id}"),
    };
    let capabilities = if context.capabilities.is_empty() {
        "none".to_owned()
    } else {
        context.capabilities.join(", ")
    };
    format!(
        "Identity:     {identity}\n\
         Sandbox ID:   {}\n\
         Organization: {}\n\
         Server:       {}\n\
         Capabilities: {capabilities}\n\
         Auth:         {} (host pod-runtime)",
        context.environment_id,
        context.org_id,
        context.server_url,
        socket.display(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_sandbox_whoami_text_is_plain_and_readable() {
        let ctx = SandboxSelfContext {
            environment_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            org_id: "org-123".into(),
            server_url: "https://codewire.sh".into(),
            capabilities: vec!["self-read".into()],
        };
        let rendered = format_sandbox_whoami_text(
            &ctx,
            Some("my-sandbox"),
            Path::new("/codewire/run/cw-api.sock"),
        );
        assert!(rendered.contains("Identity:     sandbox my-sandbox (550e8400-e29)"));
        assert!(rendered.contains("Capabilities: self-read"));
        assert!(rendered.contains("Auth:         /codewire/run/cw-api.sock (host pod-runtime)"));
        assert!(!rendered.contains('\x1b'));
    }
}
