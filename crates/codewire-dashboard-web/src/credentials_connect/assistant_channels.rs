//! Connect RPC client helpers for Assistant channel credentials (Gmail, Slack,
//! and BYO Linq/Blooio messaging) (#6875).

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    AddMessagingCredentialRequest, CompleteGmailSignInRequest, CompleteNotionSignInRequest,
    CompleteSlackSignInRequest, StartGmailSignInRequest, StartNotionSignInRequest,
    StartSlackSignInRequest, VerifySendblueContactRequest,
};
use connectrpc::ConnectError;

use super::mutation_client;
use crate::state::AppState;

pub(crate) struct StartedChannelSignIn {
    pub(crate) authorize_url: String,
    pub(crate) handle: String,
    pub(crate) expires_at_unix: u64,
}

pub(crate) async fn start_gmail_sign_in(
    state: &AppState,
    cookie: HeaderValue,
    access_mode: String,
    calendar_enabled: bool,
    drive_enabled: bool,
) -> Result<StartedChannelSignIn, ConnectError> {
    let response = mutation_client(state, cookie)
        .start_gmail_sign_in(StartGmailSignInRequest {
            access_mode,
            calendar_enabled,
            drive_enabled,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(StartedChannelSignIn {
        authorize_url: response.authorize_url,
        handle: response.sign_in,
        expires_at_unix: response.expires_at_unix,
    })
}

pub(crate) async fn complete_gmail_sign_in(
    state: &AppState,
    cookie: HeaderValue,
    name: String,
    handle: String,
    authorization_code: Vec<u8>,
) -> Result<(), ConnectError> {
    mutation_client(state, cookie)
        .complete_gmail_sign_in(CompleteGmailSignInRequest {
            name,
            sign_in: handle,
            authorization_code,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn start_slack_sign_in(
    state: &AppState,
    cookie: HeaderValue,
    identity_mode: String,
) -> Result<StartedChannelSignIn, ConnectError> {
    let response = mutation_client(state, cookie)
        .start_slack_sign_in(StartSlackSignInRequest {
            identity_mode,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(StartedChannelSignIn {
        authorize_url: response.authorize_url,
        handle: response.sign_in,
        expires_at_unix: response.expires_at_unix,
    })
}

pub(crate) async fn complete_slack_sign_in(
    state: &AppState,
    cookie: HeaderValue,
    name: String,
    handle: String,
    authorization_code: Vec<u8>,
) -> Result<(), ConnectError> {
    mutation_client(state, cookie)
        .complete_slack_sign_in(CompleteSlackSignInRequest {
            name,
            sign_in: handle,
            authorization_code,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn start_notion_sign_in(
    state: &AppState,
    cookie: HeaderValue,
) -> Result<StartedChannelSignIn, ConnectError> {
    let response = mutation_client(state, cookie)
        .start_notion_sign_in(StartNotionSignInRequest::default())
        .await?
        .into_owned();
    Ok(StartedChannelSignIn {
        authorize_url: response.authorize_url,
        handle: response.sign_in,
        expires_at_unix: response.expires_at_unix,
    })
}

pub(crate) async fn complete_notion_sign_in(
    state: &AppState,
    cookie: HeaderValue,
    name: String,
    handle: String,
    authorization_code: Vec<u8>,
) -> Result<(), ConnectError> {
    mutation_client(state, cookie)
        .complete_notion_sign_in(CompleteNotionSignInRequest {
            name,
            sign_in: handle,
            authorization_code,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn add_messaging_credential(
    state: &AppState,
    cookie: HeaderValue,
    provider: String,
    name: String,
    api_key: Vec<u8>,
    allowed_recipients: Vec<String>,
) -> Result<(), ConnectError> {
    mutation_client(state, cookie)
        .add_messaging_credential(AddMessagingCredentialRequest {
            provider,
            name,
            api_key,
            allowed_recipients,
            ..Default::default()
        })
        .await?;
    Ok(())
}

pub(crate) async fn verify_sendblue_contact(
    state: &AppState,
    cookie: HeaderValue,
    phone_number: String,
) -> Result<bool, ConnectError> {
    let response = mutation_client(state, cookie)
        .verify_sendblue_contact(VerifySendblueContactRequest {
            phone_number,
            ..Default::default()
        })
        .await?
        .into_owned();
    Ok(response.accepted)
}
