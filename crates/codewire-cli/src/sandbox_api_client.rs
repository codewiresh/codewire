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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) environment_name: Option<String>,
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
    let authority_label = match context.server_url.as_str() {
        "local://supervisor" => "host supervisor",
        "local://host-daemon" => "local host daemon",
        _ => "host pod-runtime",
    };
    format!(
        "Identity:     {identity}\n\
         Sandbox ID:   {}\n\
         Organization: {}\n\
         Server:       {}\n\
         Capabilities: {capabilities}\n\
         Auth:         {} ({authority_label})",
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
            environment_name: None,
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

    #[test]
    fn format_sandbox_whoami_text_labels_local_supervisor_authority() {
        let ctx = SandboxSelfContext {
            environment_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            environment_name: None,
            org_id: "local".into(),
            server_url: "local://supervisor".into(),
            capabilities: vec!["self-read".into()],
        };
        let rendered = format_sandbox_whoami_text(
            &ctx,
            Some("local-dev"),
            Path::new("/codewire/run/cw-api.sock"),
        );
        assert!(rendered.contains("Identity:     sandbox local-dev (550e8400-e29)"));
        assert!(rendered.contains("Organization: local"));
        assert!(rendered.contains("Server:       local://supervisor"));
        assert!(rendered.contains("Capabilities: self-read"));
        assert!(rendered.contains("Auth:         /codewire/run/cw-api.sock (host supervisor)"));
        assert!(!rendered.contains('\x1b'));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cli_clients_work_over_local_vm_h2c_sandbox_socket() {
        use axum::Router;
        use axum::routing::get;
        use codewire_proto::codewire::v1 as proto;
        use connectrpc::{ConnectError, RequestContext, handler_fn};
        use tokio::net::UnixListener;

        let env_id = "550e8400-e29b-41d4-a716-446655440000".to_owned();
        let sibling_id = "660e8400-e29b-41d4-a716-446655440000".to_owned();
        let env_id_for_self = env_id.clone();
        let env_id_for_get = env_id.clone();
        let env_id_for_ports = env_id.clone();

        let connect_router = connectrpc::Router::new()
            .route(
                "codewire.v1.EnvironmentService",
                "GetEnvironment",
                handler_fn(
                    move |_ctx: RequestContext, req: proto::GetEnvironmentRequest| {
                        let self_id = env_id_for_get.clone();
                        async move {
                            if req.environment_id != self_id && req.environment_id != "self" {
                                return Err(ConnectError::permission_denied(
                                    "a sandbox token can only inspect its own sandbox",
                                ));
                            }
                            connectrpc::Response::ok(proto::GetEnvironmentResponse {
                                environment: Some(proto::Environment {
                                    id: self_id,
                                    org_id: "local".into(),
                                    r#type: "local".into(),
                                    name: "local-dev".into(),
                                    state: proto::EnvironmentState::Running.into(),
                                    isolation_tier: proto::IsolationTier::Standard.into(),
                                    ..Default::default()
                                })
                                .into(),
                                ..Default::default()
                            })
                        }
                    },
                ),
            )
            .route(
                "codewire.v1.PortService",
                "ListPorts",
                handler_fn(move |_ctx: RequestContext, req: proto::ListPortsRequest| {
                    let self_id = env_id_for_ports.clone();
                    async move {
                        if req.environment_id != self_id {
                            return Err(ConnectError::permission_denied(
                                "a sandbox token can only inspect its own sandbox",
                            ));
                        }
                        connectrpc::Response::ok(proto::ListPortsResponse {
                            ports: vec![proto::Port {
                                id: "local-port-8080-18080".into(),
                                environment_id: self_id,
                                port: 8080,
                                label: "port-8080".into(),
                                access: proto::PortAccess::Creator.into(),
                                preview_url: Some("http://127.0.0.1:18080".into()),
                                ..Default::default()
                            }],
                            next_page_token: String::new(),
                            ..Default::default()
                        })
                    }
                }),
            );
        let connect_service = connectrpc::ConnectRpcService::new(connect_router);
        let app = Router::new()
            .route(
                codewire_daemon_proto::SANDBOX_API_SELF_PATH,
                get(move || {
                    let id = env_id_for_self.clone();
                    async move {
                        axum::Json(SandboxSelfContext {
                            environment_id: id,
                            environment_name: None,
                            org_id: "local".into(),
                            server_url: "local://supervisor".into(),
                            capabilities: vec!["self-read".into()],
                        })
                    }
                }),
            )
            .route_service(
                "/codewire.v1.EnvironmentService/GetEnvironment",
                connect_service.clone(),
            )
            .route_service("/codewire.v1.PortService/ListPorts", connect_service);

        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("cw-api.sock");
        let listener = UnixListener::bind(&sock).expect("bind sock");
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.expect("serve");
        });

        let self_ctx = fetch_sandbox_self_context(&sock)
            .await
            .expect("fetch self context");
        assert_eq!(self_ctx.environment_id, env_id);
        assert_eq!(self_ctx.org_id, "local");
        assert_eq!(self_ctx.server_url, "local://supervisor");

        let sock_str = sock.display().to_string();
        let config_str = dir.path().join("empty-config").display().to_string();
        let data_str = dir.path().join("empty-data").display().to_string();
        let env_map = crate::config::MapEnv::new([
            (SANDBOX_API_SOCKET_ENV, sock_str.as_str()),
            ("XDG_CONFIG_HOME", config_str.as_str()),
            ("XDG_DATA_HOME", data_str.as_str()),
        ]);
        let paths = crate::config::ResolvePaths::from_env(&env_map).expect("resolve paths");
        let platform = crate::config::resolve_platform(
            crate::config::PlatformResolveOptions::default(),
            &paths,
            &env_map,
        )
        .expect("resolve platform via sandbox socket");
        assert_eq!(platform.sandbox_api_socket.as_deref(), Some(sock.as_path()));
        let env_client = crate::environment_client::EnvironmentClient::new(&platform)
            .expect("env client over unix socket");

        let env = env_client
            .get_environment(&self_ctx.org_id, &self_ctx.environment_id)
            .await
            .expect("get self environment");
        assert_eq!(env.id, env_id);
        assert_eq!(env.name.as_deref(), Some("local-dev"));

        let ports = env_client
            .list_environment_ports(&self_ctx.org_id, &self_ctx.environment_id)
            .await
            .expect("list self ports");
        assert_eq!(ports.len(), 1);
        assert_eq!(ports[0].port, 8080);
        assert_eq!(ports[0].preview_url, "http://127.0.0.1:18080");

        let err = env_client
            .get_environment(&self_ctx.org_id, &sibling_id)
            .await
            .expect_err("sibling must be refused");
        assert!(
            err.to_string().contains("can only inspect its own sandbox"),
            "unexpected sibling error: {err:#}"
        );

        server.abort();
    }
}
