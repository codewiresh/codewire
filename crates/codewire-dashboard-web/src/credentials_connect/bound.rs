//! Host-bound generic bearer (`header`) and HTTP Basic (`basic`) credential
//! RPC adapter and display formatting for Settings → Credentials (#5043).

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    AddBoundCredentialRequest, BoundCredentialBinding, CredentialAuthenticationKind,
};
use connectrpc::ConnectError;

use super::{invalid_metadata, mutation_client, validate_created_ack};
use crate::state::AppState;

/// Store a new host-bound token credential (`header` or `basic`). The token is
/// sent only to the isolated credential authority; the acknowledgement carries
/// metadata only.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn add_bound(
    state: &AppState,
    cookie: HeaderValue,
    name: String,
    hosts: Vec<String>,
    presentation: String,
    headers: Vec<String>,
    scheme: Option<String>,
    username: Option<String>,
    env_var: Option<String>,
    prefix: Option<String>,
    token: Vec<u8>,
    expires_at_unix: Option<u64>,
) -> Result<(), ConnectError> {
    let response = mutation_client(state, cookie)
        .add_bound_credential(AddBoundCredentialRequest {
            name: name.clone(),
            hosts,
            presentation,
            headers,
            scheme,
            username,
            env_var,
            prefix,
            token,
            expires_at_unix,
            ..Default::default()
        })
        .await?
        .into_owned();
    let credential = response
        .credential
        .into_option()
        .ok_or_else(invalid_metadata)?;
    validate_created_ack(
        &credential,
        &name,
        "bound",
        CredentialAuthenticationKind::AccessToken,
        expires_at_unix,
    )
}

/// Concise row subtitle for a `bound` credential in Settings → Credentials.
pub(super) fn format_bound_hint(binding: &BoundCredentialBinding) -> String {
    let hosts = binding.hosts.join(", ");
    if binding.presentation == "basic" {
        let user = binding.username.as_deref().unwrap_or("x-access-token");
        return format!("Basic ({user}) · {hosts}");
    }
    let mut parts = Vec::with_capacity(3);
    if let Some(env_var) = binding.env_var.as_deref().filter(|v| !v.is_empty()) {
        parts.push(format!("${env_var}"));
    }
    let header_list = if binding.headers.is_empty() {
        "Authorization".to_owned()
    } else {
        binding.headers.join(", ")
    };
    let header_summary = match binding.scheme.as_deref().filter(|s| !s.is_empty()) {
        Some(scheme) => format!("{header_list}: {scheme}"),
        None => header_list,
    };
    parts.push(header_summary);
    parts.push(hosts);
    parts.join(" · ")
}

/// Compact profile-picker detail for a `bound` credential checkbox.
pub(super) fn format_bound_choice_detail(binding: &BoundCredentialBinding) -> String {
    let hosts = binding.hosts.join(", ");
    if binding.presentation == "basic" {
        let user = binding.username.as_deref().unwrap_or("x-access-token");
        format!("Basic ({user}) · {hosts}")
    } else if let Some(env_var) = binding.env_var.as_deref().filter(|v| !v.is_empty()) {
        format!("${env_var} · {hosts}")
    } else {
        hosts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_header_and_basic_hints_concisely() {
        let header = BoundCredentialBinding {
            hosts: vec!["git.example.com".into()],
            presentation: "header".into(),
            headers: vec!["Authorization".into()],
            scheme: Some("token".into()),
            env_var: Some("FORGEJO_API".into()),
            ..Default::default()
        };
        assert_eq!(
            format_bound_hint(&header),
            "$FORGEJO_API · Authorization: token · git.example.com"
        );
        assert_eq!(
            format_bound_choice_detail(&header),
            "$FORGEJO_API · git.example.com"
        );

        let raw_header = BoundCredentialBinding {
            hosts: vec!["api.vendor.com".into(), "eu.vendor.com".into()],
            presentation: "header".into(),
            headers: vec!["X-Api-Key".into()],
            scheme: None,
            env_var: None,
            ..Default::default()
        };
        assert_eq!(
            format_bound_hint(&raw_header),
            "X-Api-Key · api.vendor.com, eu.vendor.com"
        );
        assert_eq!(
            format_bound_choice_detail(&raw_header),
            "api.vendor.com, eu.vendor.com"
        );

        let basic = BoundCredentialBinding {
            hosts: vec!["git.example.com".into()],
            presentation: "basic".into(),
            username: Some("forge-bot".into()),
            ..Default::default()
        };
        assert_eq!(
            format_bound_hint(&basic),
            "Basic (forge-bot) · git.example.com"
        );
        assert_eq!(
            format_bound_choice_detail(&basic),
            "Basic (forge-bot) · git.example.com"
        );
    }
}
