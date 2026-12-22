//! Host-bound generic bearer (`header`) and HTTP Basic (`basic`) credential
//! RPC adapter and display formatting for Settings → Credentials (#5043).

use axum::http::HeaderValue;
use codewire_proto::codewire::v1::{
    AddBoundCredentialRequest, BoundCredentialBinding, CredentialAuthenticationKind,
    UpdateBoundCredentialRequest,
};
use connectrpc::ConnectError;
use time::OffsetDateTime;

use super::{
    invalid_metadata, mutation_client, validate_created_ack, validate_credential_metadata,
};
use crate::{state::AppState, view::BoundCredentialEditView};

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

/// Update metadata (name, hosts, presentation, headers, scheme, username,
/// env var, prefix, optional expiry) and optionally rotate the sealed token
/// for an existing host-bound credential while preserving profile bindings.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn update_bound(
    state: &AppState,
    cookie: HeaderValue,
    credential_id: String,
    expected_revocation_generation: u64,
    name: String,
    hosts: Vec<String>,
    presentation: String,
    headers: Vec<String>,
    scheme: Option<String>,
    username: Option<String>,
    env_var: Option<String>,
    prefix: Option<String>,
    token: Option<Vec<u8>>,
    expires_at_unix: Option<u64>,
    update_expires_at: bool,
) -> Result<(), ConnectError> {
    let response = mutation_client(state, cookie)
        .update_bound_credential(UpdateBoundCredentialRequest {
            credential_id: credential_id.clone(),
            expected_revocation_generation,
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
            update_expires_at,
            ..Default::default()
        })
        .await?
        .into_owned();
    let credential = response
        .credential
        .into_option()
        .ok_or_else(invalid_metadata)?;
    validate_credential_metadata(&credential)?;
    if credential.id != credential_id
        || credential.name != name
        || credential.provider != "bound"
        || credential.authentication_kind != CredentialAuthenticationKind::AccessToken
        || credential.account_hint.is_some()
        || credential.revocation_generation <= expected_revocation_generation
        || (update_expires_at && credential.expires_at_unix != expires_at_unix)
    {
        return Err(invalid_metadata());
    }
    Ok(())
}

/// Build the non-secret pre-populated Edit form view for a `bound` credential.
pub(super) fn edit_view(
    binding: &BoundCredentialBinding,
    expires_at_unix: Option<u64>,
) -> BoundCredentialEditView {
    let is_basic = binding.presentation == "basic";
    const FMT: &[time::format_description::FormatItem<'_>] =
        time::macros::format_description!("[year]-[month]-[day]T[hour]:[minute]");
    let expiration_utc = expires_at_unix
        .and_then(|secs| i64::try_from(secs).ok())
        .and_then(|secs| OffsetDateTime::from_unix_timestamp(secs).ok())
        .and_then(|dt| dt.format(FMT).ok())
        .unwrap_or_default();
    BoundCredentialEditView {
        presentation: if is_basic {
            "basic".to_owned()
        } else {
            "header".to_owned()
        },
        hosts: binding.hosts.join("\n"),
        headers: if is_basic {
            String::new()
        } else {
            binding.headers.join(", ")
        },
        scheme: if is_basic {
            String::new()
        } else {
            binding.scheme.clone().unwrap_or_else(|| "none".to_owned())
        },
        env_var: if is_basic {
            String::new()
        } else {
            binding.env_var.clone().unwrap_or_default()
        },
        prefix: if is_basic {
            String::new()
        } else {
            binding.prefix.clone().unwrap_or_default()
        },
        username: if is_basic {
            binding.username.clone().unwrap_or_default()
        } else {
            String::new()
        },
        expiration_utc,
    }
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

    #[test]
    fn edit_view_preserves_none_scheme_basic_mode_and_expiry() {
        let raw_header = BoundCredentialBinding {
            hosts: vec!["api.vendor.com".into(), "eu.vendor.com".into()],
            presentation: "header".into(),
            headers: vec!["X-Api-Key".into()],
            scheme: None,
            env_var: Some("VENDOR_KEY".into()),
            prefix: Some("vk_".into()),
            ..Default::default()
        };
        let view = edit_view(&raw_header, Some(1_893_456_000));
        assert_eq!(view.presentation, "header");
        assert_eq!(view.hosts, "api.vendor.com\neu.vendor.com");
        assert_eq!(view.headers, "X-Api-Key");
        assert_eq!(view.scheme, "none");
        assert_eq!(view.env_var, "VENDOR_KEY");
        assert_eq!(view.prefix, "vk_");
        assert_eq!(view.username, "");
        assert_eq!(view.expiration_utc, "2030-01-01T00:00");

        let basic = BoundCredentialBinding {
            hosts: vec!["git.example.com".into()],
            presentation: "basic".into(),
            username: Some("forge-bot".into()),
            ..Default::default()
        };
        let view = edit_view(&basic, None);
        assert_eq!(view.presentation, "basic");
        assert_eq!(view.hosts, "git.example.com");
        assert_eq!(view.username, "forge-bot");
        assert_eq!(view.headers, "");
        assert_eq!(view.scheme, "");
        assert_eq!(view.expiration_utc, "");
    }
}
