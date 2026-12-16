//! Managed Tailscale RPC helpers and wire conversions (#5741, #8033).

use super::*;

/// Action for `UpdateEnvironmentTailscale`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TailscaleUpdateAction {
    ConnectConnection {
        connection_id: String,
    },
    StartInteractive {
        control_url: Option<String>,
        accept_routes: bool,
    },
    Reauthenticate,
    Disconnect,
}

pub(super) fn proto_create_tailscale(
    selection: &CreateEnvironmentTailscale,
) -> rpc::CreateEnvironmentTailscaleSelection {
    match selection {
        CreateEnvironmentTailscale::Connection { connection_id } => {
            rpc::CreateEnvironmentTailscaleSelection {
                connection_id: connection_id.clone(),
                interactive: false,
                control_url: String::new(),
                accept_routes: false,
                ..Default::default()
            }
        }
        CreateEnvironmentTailscale::Interactive {
            control_url,
            accept_routes,
        } => rpc::CreateEnvironmentTailscaleSelection {
            connection_id: String::new(),
            interactive: true,
            control_url: control_url.clone().unwrap_or_default(),
            accept_routes: *accept_routes,
            ..Default::default()
        },
    }
}

pub(super) fn create_tailscale_from_proto(
    value: rpc::CreateEnvironmentTailscaleSelection,
) -> Option<CreateEnvironmentTailscale> {
    let connection_id = value.connection_id.trim();
    if !connection_id.is_empty() {
        return Some(CreateEnvironmentTailscale::Connection {
            connection_id: connection_id.to_owned(),
        });
    }
    if value.interactive {
        return Some(CreateEnvironmentTailscale::Interactive {
            control_url: empty_to_none(value.control_url),
            accept_routes: value.accept_routes,
        });
    }
    None
}

pub(super) fn environment_tailscale_from_proto(
    value: rpc::EnvironmentTailscaleStatus,
) -> EnvironmentTailscaleStatus {
    EnvironmentTailscaleStatus {
        enabled: value.enabled,
        connection_id: empty_to_none(value.connection_id),
        connection_name: empty_to_none(value.connection_name),
        provider: tailscale_provider_str(value.provider.as_known()).to_owned(),
        control_url: empty_to_none(value.control_url),
        auth_mode: tailscale_auth_mode_str(value.auth_mode.as_known()).to_owned(),
        client_id: empty_to_none(value.client_id),
        tag: empty_to_none(value.tag),
        accept_routes: value.accept_routes,
        desired_state: tailscale_desired_state_str(value.desired_state.as_known()).to_owned(),
        status: tailscale_runtime_status_str(value.status.as_known()).to_owned(),
        tailnet_name: empty_to_none(value.tailnet_name),
        tailscale_ip: empty_to_none(value.tailscale_ip),
        magic_dns: empty_to_none(value.magic_dns),
        auth_url: empty_to_none(value.auth_url),
        transport: empty_to_none(value.transport),
        error_code: empty_to_none(value.error_code),
        error_message: empty_to_none(value.error_message),
        updated_at: value.updated_at.into_option().map(timestamp_to_rfc3339),
    }
}

fn tailscale_connection_from_proto(value: rpc::TailscaleConnection) -> TailscaleConnection {
    TailscaleConnection {
        id: value.id,
        org_id: value.org_id,
        name: value.name,
        provider: tailscale_provider_str(value.provider.as_known()).to_owned(),
        control_url: empty_to_none(value.control_url),
        auth_mode: tailscale_auth_mode_str(value.auth_mode.as_known()).to_owned(),
        client_id: empty_to_none(value.client_id),
        audience: empty_to_none(value.audience),
        tag: empty_to_none(value.tag),
        required_group: empty_to_none(value.required_group),
        accept_routes: value.accept_routes,
        environments_using: value.environments_using,
        created_at: value.created_at.into_option().map(timestamp_to_rfc3339),
        created_by: empty_to_none(value.created_by),
    }
}

fn tailscale_provider_str(provider: Option<rpc::TailscaleProvider>) -> &'static str {
    match provider {
        Some(rpc::TailscaleProvider::Tailscale) => "tailscale",
        Some(rpc::TailscaleProvider::Headscale) => "headscale",
        Some(rpc::TailscaleProvider::Unspecified) | None => "",
    }
}

fn tailscale_auth_mode_str(mode: Option<rpc::TailscaleAuthMode>) -> &'static str {
    match mode {
        Some(rpc::TailscaleAuthMode::OidcWif) => "oidc_wif",
        Some(rpc::TailscaleAuthMode::Interactive) => "interactive",
        Some(rpc::TailscaleAuthMode::Unspecified) | None => "",
    }
}

fn tailscale_desired_state_str(state: Option<rpc::TailscaleDesiredState>) -> &'static str {
    match state {
        Some(rpc::TailscaleDesiredState::Connected) => "connected",
        Some(rpc::TailscaleDesiredState::Disconnected) => "disconnected",
        Some(rpc::TailscaleDesiredState::Unspecified) | None => "",
    }
}

fn tailscale_runtime_status_str(status: Option<rpc::TailscaleRuntimeStatus>) -> &'static str {
    match status {
        Some(rpc::TailscaleRuntimeStatus::Disconnected) => "disconnected",
        Some(rpc::TailscaleRuntimeStatus::Starting) => "starting",
        Some(rpc::TailscaleRuntimeStatus::Connected) => "connected",
        Some(rpc::TailscaleRuntimeStatus::NeedsLogin) => "needs_login",
        Some(rpc::TailscaleRuntimeStatus::NeedsApproval) => "needs_approval",
        Some(rpc::TailscaleRuntimeStatus::Error) => "error",
        Some(rpc::TailscaleRuntimeStatus::Unspecified) | None => "",
    }
}

/// Resolves a connection selector (exact ID or exact name) from a fetched list.
pub(crate) fn select_tailscale_connection<'a>(
    connections: &'a [TailscaleConnection],
    selector: &str,
) -> anyhow::Result<&'a TailscaleConnection> {
    let trimmed = selector.trim();
    if let Some(found) = connections
        .iter()
        .find(|conn| conn.id == trimmed || conn.name == trimmed)
    {
        return Ok(found);
    }
    anyhow::bail!(
        "Tailscale connection `{trimmed}` was not found in this organization; run `cw tailscale connections` to list available connections"
    );
}

impl EnvironmentClient {
    pub async fn list_tailscale_connections(
        &self,
        org_id: &str,
    ) -> anyhow::Result<TailscaleConnectionsList> {
        let response = self
            .inner
            .list_tailscale_connections(rpc::ListTailscaleConnectionsRequest {
                org_id: org_id.to_string(),
                ..Default::default()
            })
            .await
            .map_err(display_client_error)?;
        Ok(TailscaleConnectionsList {
            connections: response
                .connections
                .into_iter()
                .map(tailscale_connection_from_proto)
                .collect(),
            oidc_issuer_url: empty_to_none(response.oidc_issuer_url),
            oidc_subject_pattern: empty_to_none(response.oidc_subject_pattern),
            sandbox_identity_enabled: response.sandbox_identity_enabled,
        })
    }

    pub async fn resolve_tailscale_connection(
        &self,
        org_id: &str,
        selector: &str,
    ) -> anyhow::Result<TailscaleConnection> {
        let list = self.list_tailscale_connections(org_id).await?;
        select_tailscale_connection(&list.connections, selector).cloned()
    }

    pub async fn update_environment_tailscale(
        &self,
        org_id: &str,
        environment_id: &str,
        action: TailscaleUpdateAction,
    ) -> anyhow::Result<EnvironmentTailscaleStatus> {
        let request = match action {
            TailscaleUpdateAction::ConnectConnection { connection_id } => {
                rpc::UpdateEnvironmentTailscaleRequest {
                    org_id: org_id.to_string(),
                    environment_id: environment_id.to_string(),
                    action: rpc::UpdateEnvironmentTailscaleAction::ConnectConnection.into(),
                    connection_id,
                    ..Default::default()
                }
            }
            TailscaleUpdateAction::StartInteractive {
                control_url,
                accept_routes,
            } => rpc::UpdateEnvironmentTailscaleRequest {
                org_id: org_id.to_string(),
                environment_id: environment_id.to_string(),
                action: rpc::UpdateEnvironmentTailscaleAction::StartInteractive.into(),
                control_url: control_url.unwrap_or_default(),
                accept_routes,
                ..Default::default()
            },
            TailscaleUpdateAction::Reauthenticate => rpc::UpdateEnvironmentTailscaleRequest {
                org_id: org_id.to_string(),
                environment_id: environment_id.to_string(),
                action: rpc::UpdateEnvironmentTailscaleAction::Reauthenticate.into(),
                ..Default::default()
            },
            TailscaleUpdateAction::Disconnect => rpc::UpdateEnvironmentTailscaleRequest {
                org_id: org_id.to_string(),
                environment_id: environment_id.to_string(),
                action: rpc::UpdateEnvironmentTailscaleAction::Disconnect.into(),
                ..Default::default()
            },
        };
        let response = self
            .inner
            .update_environment_tailscale(request)
            .await
            .map_err(display_client_error)?;
        let status = response
            .tailscale
            .into_option()
            .ok_or_else(|| anyhow::anyhow!("server returned no Tailscale status"))?;
        Ok(environment_tailscale_from_proto(status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_tailscale_connection_matches_name_or_id() {
        let connections = vec![
            TailscaleConnection {
                id: "ts-conn-1".into(),
                name: "headscale-prod".into(),
                provider: "headscale".into(),
                auth_mode: "oidc_wif".into(),
                ..Default::default()
            },
            TailscaleConnection {
                id: "ts-conn-2".into(),
                name: "corp-tailnet".into(),
                provider: "tailscale".into(),
                auth_mode: "interactive".into(),
                ..Default::default()
            },
        ];
        assert_eq!(
            select_tailscale_connection(&connections, "headscale-prod")
                .expect("match by name")
                .id,
            "ts-conn-1"
        );
        assert_eq!(
            select_tailscale_connection(&connections, "ts-conn-2")
                .expect("match by id")
                .name,
            "corp-tailnet"
        );
        let err = select_tailscale_connection(&connections, "missing")
            .unwrap_err()
            .to_string();
        assert!(err.contains("cw tailscale connections"));
    }
}
