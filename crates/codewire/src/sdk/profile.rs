//! Personal credential profile resolution for one-call environment binding
//! (`docs/dev/AUTH-POLICY.md`, "User tokens and the CLI").

use connectrpc::ErrorCode;

use crate::{ClientError, CodewireClient, GetAccessProfileRequest, get_access_profile_request};

use super::CredentialKind;

pub(crate) fn refuse_api_key_profile_binding() -> ClientError {
    ClientError::new(
        ErrorCode::PermissionDenied,
        "an API key cannot bind a personal credential profile; \
         use a user token (CODEWIRE_JWT_TOKEN from `cw auth token`)",
    )
}

pub(crate) fn refuse_unconfirmed_profile_binding() -> ClientError {
    ClientError::new(
        ErrorCode::FailedPrecondition,
        "confirm_personal_credentials must be true to bind a personal credential profile",
    )
}

/// Parses a profile reference (`work`, `user/work`, `platform:work`,
/// `id:<uuid>`, or `platform:id:<uuid>`) into a `GetAccessProfileRequest`
/// selector, rejecting `local:` or organization-qualified references before
/// any request is sent.
pub(crate) fn parse_profile_selector(
    raw: &str,
) -> Result<get_access_profile_request::Selector, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClientError::new(
            ErrorCode::InvalidArgument,
            "credential profile must not be empty",
        ));
    }
    if trimmed.starts_with("local:") {
        return Err(ClientError::new(
            ErrorCode::InvalidArgument,
            "cloud environments cannot use local credential profiles",
        ));
    }
    let selector = trimmed.strip_prefix("platform:").unwrap_or(trimmed);
    if let Some(id) = selector.strip_prefix("id:") {
        if id.is_empty() || id.contains('/') || id.chars().any(char::is_whitespace) {
            return Err(ClientError::new(
                ErrorCode::InvalidArgument,
                "invalid credential profile ID selector",
            ));
        }
        return Ok(get_access_profile_request::Selector::AccessProfileId(
            id.to_owned(),
        ));
    }
    let name = selector.strip_prefix("user/").unwrap_or(selector);
    if name.is_empty() {
        return Err(ClientError::new(
            ErrorCode::InvalidArgument,
            "credential profile name must not be empty",
        ));
    }
    if name.contains('/') {
        return Err(ClientError::new(
            ErrorCode::InvalidArgument,
            "organization credential profile resolution is not supported yet",
        ));
    }
    Ok(get_access_profile_request::Selector::Name(name.to_owned()))
}

/// Validates credential kind and explicit confirmation before any request,
/// then fetches the profile's current immutable revision and returns
/// `("platform:id:<id>", revision)`.
pub(crate) async fn resolve_profile_binding(
    client: &CodewireClient,
    credential: Option<CredentialKind>,
    profile: &str,
    confirm_personal_credentials: bool,
) -> Result<(String, u64), ClientError> {
    if credential == Some(CredentialKind::ApiKey) {
        return Err(refuse_api_key_profile_binding());
    }
    if !confirm_personal_credentials {
        return Err(refuse_unconfirmed_profile_binding());
    }
    let selector = parse_profile_selector(profile)?;
    let response = client
        .get_access_profile(GetAccessProfileRequest {
            selector: Some(selector),
            ..Default::default()
        })
        .await?;
    let resolved = response.access_profile.into_option().ok_or_else(|| {
        ClientError::new(
            ErrorCode::Internal,
            "the server returned no access profile metadata",
        )
    })?;
    if resolved.id.is_empty() || resolved.revision == 0 {
        return Err(ClientError::new(
            ErrorCode::Internal,
            "the server returned an access profile without an ID or revision",
        ));
    }
    Ok((format!("platform:id:{}", resolved.id), resolved.revision))
}
