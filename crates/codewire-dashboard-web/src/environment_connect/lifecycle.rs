//! Hosted Sandbox sleep lifecycle RPCs: suspend, resume and hibernate (#6818).

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    HibernateEnvironmentRequest, ResumeEnvironmentRequest, SuspendEnvironmentRequest,
};
use connectrpc::ConnectError;

use super::environment_client;
use crate::state::AppState;

pub(crate) async fn suspend_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    environment_id: String,
) -> Result<(), ConnectError> {
    environment_client(state, cookie)
        .suspend_environment(SuspendEnvironmentRequest {
            org_id,
            environment_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn resume_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    environment_id: String,
) -> Result<String, ConnectError> {
    let response = environment_client(state, cookie)
        .resume_environment(ResumeEnvironmentRequest {
            org_id,
            environment_id,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.status)
}

pub(crate) async fn hibernate_environment(
    state: &AppState,
    cookie: HeaderValue,
    org_id: String,
    environment_id: String,
) -> Result<(), ConnectError> {
    environment_client(state, cookie)
        .hibernate_environment(HibernateEnvironmentRequest {
            org_id,
            environment_id,
            ..Default::default()
        })
        .await?;
    Ok(())
}
