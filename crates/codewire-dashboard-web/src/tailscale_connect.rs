//! Dashboard Connect adapter for `TailscaleConnectionService` (#5741).

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    CreateTailscaleConnectionRequest, DeleteTailscaleConnectionRequest, EnvironmentTailscaleStatus,
    ListTailscaleConnectionsRequest, ListTailscaleConnectionsResponse, TailscaleAuthMode,
    TailscaleConnection, TailscaleConnectionServiceClient, TailscaleDesiredState,
    TailscaleProvider, TailscaleRuntimeStatus, UpdateEnvironmentTailscaleRequest,
};
use connectrpc::{ConnectError, client::ClientConfig};

use crate::{state::AppState, transport::BrowserTransport};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TailscaleConnectionRow {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) provider: String,
    pub(crate) control_url: String,
    pub(crate) auth_mode: String,
    pub(crate) client_id: String,
    pub(crate) audience: String,
    pub(crate) tag: String,
    pub(crate) required_group: String,
    pub(crate) accept_routes: bool,
    pub(crate) environments_using: u32,
}

impl TailscaleConnectionRow {
    pub(crate) fn is_headscale(&self) -> bool {
        self.provider == "headscale"
    }

    pub(crate) fn is_oidc_wif(&self) -> bool {
        self.auth_mode == "oidc_wif"
    }

    pub(crate) fn provider_label(&self) -> &'static str {
        if self.is_headscale() {
            "Headscale"
        } else {
            "Tailscale"
        }
    }

    pub(crate) fn auth_mode_label(&self) -> &'static str {
        if self.is_oidc_wif() {
            "OIDC WIF"
        } else {
            "Interactive sign-in"
        }
    }

    pub(crate) fn usage_label(&self) -> String {
        match self.environments_using {
            0 => "0 Sandboxes".to_owned(),
            1 => "1 Sandbox".to_owned(),
            n => format!("{n} Sandboxes"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct TailscaleConnectionsList {
    pub(crate) connections: Vec<TailscaleConnectionRow>,
    pub(crate) oidc_issuer_url: String,
    pub(crate) oidc_subject_pattern: String,
    pub(crate) sandbox_identity_enabled: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct EnvironmentTailscaleView {
    pub(crate) enabled: bool,
    pub(crate) connection_id: String,
    pub(crate) connection_name: String,
    pub(crate) provider: String,
    pub(crate) control_url: String,
    pub(crate) auth_mode: String,
    pub(crate) tag: String,
    pub(crate) accept_routes: bool,
    pub(crate) desired_state: String,
    pub(crate) status: String,
    pub(crate) tailnet_name: String,
    pub(crate) tailscale_ip: String,
    pub(crate) magic_dns: String,
    pub(crate) auth_url: String,
    pub(crate) transport: String,
    pub(crate) error_code: String,
    pub(crate) error_message: String,
}

impl EnvironmentTailscaleView {
    pub(crate) fn from_proto(value: &EnvironmentTailscaleStatus) -> Self {
        Self {
            enabled: value.enabled,
            connection_id: value.connection_id.clone(),
            connection_name: value.connection_name.clone(),
            provider: match value.provider.as_known() {
                Some(TailscaleProvider::Headscale) => "headscale".to_owned(),
                _ => "tailscale".to_owned(),
            },
            control_url: value.control_url.clone(),
            auth_mode: match value.auth_mode.as_known() {
                Some(TailscaleAuthMode::OidcWif) => "oidc_wif".to_owned(),
                _ => "interactive".to_owned(),
            },
            tag: value.tag.clone(),
            accept_routes: value.accept_routes,
            desired_state: match value.desired_state.as_known() {
                Some(TailscaleDesiredState::Connected) => "connected".to_owned(),
                _ => "disconnected".to_owned(),
            },
            status: match value.status.as_known() {
                Some(TailscaleRuntimeStatus::Starting) => "starting".to_owned(),
                Some(TailscaleRuntimeStatus::Connected) => "connected".to_owned(),
                Some(TailscaleRuntimeStatus::NeedsLogin) => "needs_login".to_owned(),
                Some(TailscaleRuntimeStatus::NeedsApproval) => "needs_approval".to_owned(),
                Some(TailscaleRuntimeStatus::Error) => "error".to_owned(),
                _ => "disconnected".to_owned(),
            },
            tailnet_name: value.tailnet_name.clone(),
            tailscale_ip: value.tailscale_ip.clone(),
            magic_dns: value.magic_dns.clone(),
            auth_url: value.auth_url.clone(),
            transport: value.transport.clone(),
            error_code: value.error_code.clone(),
            error_message: value.error_message.clone(),
        }
    }

    pub(crate) fn is_headscale(&self) -> bool {
        self.provider == "headscale"
    }

    pub(crate) fn is_active(&self) -> bool {
        self.enabled && (self.desired_state == "connected" || self.status != "disconnected")
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.status == "connected"
    }

    pub(crate) fn display_name(&self) -> &str {
        if !self.connection_name.is_empty() {
            &self.connection_name
        } else if !self.tailnet_name.is_empty() {
            &self.tailnet_name
        } else if self.is_headscale() {
            "Headscale"
        } else {
            "Tailscale"
        }
    }

    pub(crate) fn status_label(&self) -> &'static str {
        match self.status.as_str() {
            "connected" => "Connected",
            "starting" => "Connecting…",
            "needs_login" => "Sign in required",
            "needs_approval" => "Awaiting approval",
            "error" => "Error",
            _ => "Disconnected",
        }
    }

    pub(crate) fn status_tone(&self) -> &'static str {
        match self.status.as_str() {
            "connected" => "success",
            "starting" => "info",
            "needs_login" | "needs_approval" => "warning",
            "error" => "danger",
            _ => "neutral",
        }
    }

    pub(crate) fn summary_label(&self) -> String {
        if !self.is_active() {
            return "Disconnected".to_owned();
        }
        format!("{} · {}", self.display_name(), self.status_label())
    }

    pub(crate) fn details_label(&self) -> String {
        if !self.is_active() {
            return "Off".to_owned();
        }
        if !self.tailscale_ip.is_empty() {
            format!("{} ({})", self.display_name(), self.tailscale_ip)
        } else {
            self.summary_label()
        }
    }
}

fn client(
    state: &AppState,
    cookie: HeaderValue,
) -> TailscaleConnectionServiceClient<BrowserTransport> {
    TailscaleConnectionServiceClient::new(
        BrowserTransport {
            http: state.http.clone(),
            cookie: Some(cookie),
            origin: None,
        },
        ClientConfig::new(state.api_origin.clone())
            .with_default_timeout(std::time::Duration::from_secs(10)),
    )
}

pub(crate) async fn list(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
) -> Result<TailscaleConnectionsList, ConnectError> {
    let response: ListTailscaleConnectionsResponse = client(state, cookie)
        .list_tailscale_connections(ListTailscaleConnectionsRequest {
            org_id: org_id.to_owned(),
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(TailscaleConnectionsList {
        connections: response
            .connections
            .into_iter()
            .map(row_from_proto)
            .collect(),
        oidc_issuer_url: response.oidc_issuer_url,
        oidc_subject_pattern: response.oidc_subject_pattern,
        sandbox_identity_enabled: response.sandbox_identity_enabled,
    })
}

pub(crate) async fn create(
    state: &AppState,
    cookie: HeaderValue,
    request: CreateTailscaleConnectionRequest,
) -> Result<TailscaleConnectionRow, ConnectError> {
    let response = client(state, cookie)
        .create_tailscale_connection(request)
        .await?
        .into_owned();
    let conn = response.connection.into_option().ok_or_else(|| {
        ConnectError::internal("TailscaleConnectionService returned empty connection")
    })?;
    Ok(row_from_proto(conn))
}

pub(crate) async fn delete(
    state: &AppState,
    cookie: HeaderValue,
    org_id: &str,
    connection_id: &str,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .delete_tailscale_connection(DeleteTailscaleConnectionRequest {
            org_id: org_id.to_owned(),
            connection_id: connection_id.to_owned(),
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn update_sandbox(
    state: &AppState,
    cookie: HeaderValue,
    request: UpdateEnvironmentTailscaleRequest,
) -> Result<(), ConnectError> {
    client(state, cookie)
        .update_environment_tailscale(request)
        .await?;
    Ok(())
}

fn row_from_proto(conn: TailscaleConnection) -> TailscaleConnectionRow {
    TailscaleConnectionRow {
        id: conn.id,
        name: conn.name,
        provider: match conn.provider.as_known() {
            Some(TailscaleProvider::Headscale) => "headscale".to_owned(),
            _ => "tailscale".to_owned(),
        },
        control_url: conn.control_url,
        auth_mode: match conn.auth_mode.as_known() {
            Some(TailscaleAuthMode::OidcWif) => "oidc_wif".to_owned(),
            _ => "interactive".to_owned(),
        },
        client_id: conn.client_id,
        audience: conn.audience,
        tag: conn.tag,
        required_group: conn.required_group,
        accept_routes: conn.accept_routes,
        environments_using: conn.environments_using,
    }
}
