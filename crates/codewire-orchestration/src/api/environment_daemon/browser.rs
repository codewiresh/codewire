//! The daemon of an environment whose caller asks for its managed browser
//! (`docs/dev/SANDBOX-BROWSER.md`, #7566).
//!
//! Mutating calls (`Start`, `Stop`) require operator access to a running,
//! current, and claimed Sandbox; `Read` requires viewer access. The daemon
//! is reached with the bound Pod's credential, and what it answers is vetted
//! by `codewire_daemon_proto::vetted_browser`.

use codewire_daemon_bridge::client::DaemonClient;
use codewire_server_core::auth::AuthUser;
use codewire_server_core::{AppError, AppResult};

use super::super::proxy::{huma_error, resolve_running_sandbox_target_for_role};
use super::{DaemonRequestBudget, daemon_channel_for_endpoint};
use crate::api::ApiState;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BrowserDaemonCall {
    Start,
    Read,
    ControlOperator,
    Stop,
}

/// Connects a `DaemonClient` to the running Sandbox's daemon for a managed
/// browser RPC, applying the appropriate role check and timeout budget.
pub(crate) async fn environment_browser_daemon_core(
    state: &ApiState,
    user: &AuthUser,
    org_id: &str,
    environment_id: &str,
    call: BrowserDaemonCall,
) -> AppResult<DaemonClient> {
    let (role, budget) = match call {
        BrowserDaemonCall::Start => ("operator", DaemonRequestBudget::Launch),
        BrowserDaemonCall::ControlOperator | BrowserDaemonCall::Stop => {
            ("operator", DaemonRequestBudget::Control)
        }
        BrowserDaemonCall::Read => ("viewer", DaemonRequestBudget::Control),
    };
    let target = resolve_running_sandbox_target_for_role(state, user, org_id, environment_id, role)
        .await
        .map_err(|(status, message)| huma_error(status, message))?;
    let (channel, token) = daemon_channel_for_endpoint(
        &state.pool,
        state.runtime.as_deref(),
        &state.session_secret,
        &target.environment_id,
        state.environment_daemon_endpoints.endpoint_for_pod(
            &target.namespace,
            &target.environment_id,
            Some(&target.pod_ip),
        ),
        budget,
    )
    .await?;
    DaemonClient::from_channel(channel, token)
        .map_err(|_| AppError::InternalMsg("failed to authorize environment daemon".into()))
}
