//! Host-bound generic bearer (`header`) and HTTP Basic (`basic`) credential
//! enrollment (#5043; docs/dev/SECRETS-AND-CREDENTIALS.md, "Host-bound
//! credentials: generic bearer and basic (#5043)").

use codewire_access::{
    BindingError, BoundCredentialBindingError, CredentialMetadata, ReservedHosts,
    StoredBoundCredentialBinding, StoredPresentation,
};
use codewire_protected_store::ProtectedValue;
use codewire_server_core::auth::CredentialMutationAuthority;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::*;

pub(super) struct BoundCredentialInput {
    pub(super) name: String,
    pub(super) hosts: Vec<String>,
    pub(super) presentation: String,
    pub(super) headers: Vec<String>,
    pub(super) scheme: Option<String>,
    pub(super) username: Option<String>,
    pub(super) env_var: Option<String>,
    pub(super) prefix: Option<String>,
    pub(super) value: Zeroizing<Vec<u8>>,
    pub(super) expires_at_unix: Option<u64>,
}

pub(super) struct UpdateBoundCredentialInput {
    pub(super) credential_id: String,
    pub(super) expected_revocation_generation: u64,
    pub(super) name: String,
    pub(super) hosts: Vec<String>,
    pub(super) presentation: String,
    pub(super) headers: Vec<String>,
    pub(super) scheme: Option<String>,
    pub(super) username: Option<String>,
    pub(super) env_var: Option<String>,
    pub(super) prefix: Option<String>,
    pub(super) value: Option<Zeroizing<Vec<u8>>>,
    pub(super) expires_at_unix: Option<Option<u64>>,
}

impl CredentialMutationOwner {
    pub(super) async fn add_bound_credential(
        &self,
        authority: CredentialMutationAuthority,
        input: BoundCredentialInput,
    ) -> Result<CredentialMetadata, Error> {
        let BoundCredentialInput {
            name,
            hosts,
            presentation,
            headers,
            scheme,
            username,
            env_var,
            prefix,
            value,
            expires_at_unix,
        } = input;

        validate_name(&name)?;
        validate_new_name(&name)?;
        if let Some(expiry) = expires_at_unix
            && expiry <= unix_now()?
        {
            return Err(Error::InvalidInput);
        }

        let (canonical, parsed) = resolve_bound_binding(
            hosts,
            presentation,
            headers,
            scheme,
            username,
            env_var,
            prefix,
            &self.shared.reserved_hosts,
        )?;
        parsed
            .validate_value(&value)
            .map_err(|_| Error::InvalidInput)?;

        let material = ProtectedValue::from_slice(&value).map_err(|_| Error::InvalidInput)?;
        drop(value);

        let scope = Scope::new(
            authority,
            self.stop.child_token(),
            self.shared.mutation_timeout,
        )?;
        let deadline = scope.deadline;
        let cancelled = scope.cancel.clone();
        let _guard = cancelled.clone().drop_guard();
        let (sender, receiver) = oneshot::channel();
        {
            let accepting = self.accepting.lock().map_err(|_| Error::Unavailable)?;
            let permit = self.admit(*accepting)?;
            let shared = self.shared.clone();
            self.workers.spawn(async move {
                let _permit = permit;
                let result = publication::add_bound(
                    &shared,
                    &scope,
                    name,
                    canonical,
                    expires_at_unix,
                    material,
                )
                .await;
                let _ = sender.send(result);
            });
        }
        tokio::select! {
            biased;
            _ = cancelled.cancelled() => Err(Error::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(Error::PublicationUnknown),
            result = receiver => result.map_err(|_| Error::PublicationUnknown)?,
        }
    }

    pub(super) async fn update_bound_credential(
        &self,
        authority: CredentialMutationAuthority,
        input: UpdateBoundCredentialInput,
    ) -> Result<CredentialMetadata, Error> {
        let UpdateBoundCredentialInput {
            credential_id,
            expected_revocation_generation,
            name,
            hosts,
            presentation,
            headers,
            scheme,
            username,
            env_var,
            prefix,
            value,
            expires_at_unix,
        } = input;

        let id = CredentialId::parse(&credential_id).map_err(|_| Error::InvalidInput)?;
        if expected_revocation_generation == 0
            || i64::try_from(expected_revocation_generation).is_err()
        {
            return Err(Error::InvalidInput);
        }
        validate_name(&name)?;
        validate_new_name(&name)?;
        if let Some(Some(expiry)) = expires_at_unix
            && expiry <= unix_now()?
        {
            return Err(Error::InvalidInput);
        }

        let (canonical, parsed) = resolve_bound_binding(
            hosts,
            presentation,
            headers,
            scheme,
            username,
            env_var,
            prefix,
            &self.shared.reserved_hosts,
        )?;
        let replacement_material = match value {
            Some(bytes) if !bytes.is_empty() => {
                parsed
                    .validate_value(&bytes)
                    .map_err(|_| Error::InvalidInput)?;
                let material =
                    ProtectedValue::from_slice(&bytes).map_err(|_| Error::InvalidInput)?;
                drop(bytes);
                Some(material)
            }
            _ => None,
        };

        let scope = Scope::new(
            authority,
            self.stop.child_token(),
            self.shared.mutation_timeout,
        )?;
        let deadline = scope.deadline;
        let cancelled = scope.cancel.clone();
        let _guard = cancelled.clone().drop_guard();
        let (sender, receiver) = oneshot::channel();
        {
            let accepting = self.accepting.lock().map_err(|_| Error::Unavailable)?;
            let permit = self.admit(*accepting)?;
            let shared = self.shared.clone();
            self.workers.spawn(async move {
                let _permit = permit;
                let result = match replacement_material {
                    Some(material) => {
                        publication::update_bound_with_material(
                            &shared,
                            &scope,
                            id,
                            expected_revocation_generation,
                            name,
                            canonical,
                            expires_at_unix,
                            material,
                        )
                        .await
                    }
                    None => {
                        publication::update_bound_metadata(
                            &shared,
                            &scope,
                            id,
                            expected_revocation_generation,
                            name,
                            canonical,
                            expires_at_unix,
                        )
                        .await
                    }
                };
                let _ = sender.send(result);
            });
        }
        tokio::select! {
            biased;
            _ = cancelled.cancelled() => Err(Error::Cancelled),
            _ = tokio::time::sleep_until(deadline) => Err(Error::PublicationUnknown),
            result = receiver => result.map_err(|_| Error::PublicationUnknown)?,
        }
    }
}

/// Normalize and validate a host-bound credential binding from RPC fields into
/// its canonical stored form and parsed [`codewire_access::BoundCredentialBinding`].
#[allow(clippy::too_many_arguments)]
fn resolve_bound_binding(
    hosts: Vec<String>,
    presentation: String,
    headers: Vec<String>,
    scheme: Option<String>,
    username: Option<String>,
    env_var: Option<String>,
    prefix: Option<String>,
    reserved: &ReservedHosts,
) -> Result<
    (
        StoredBoundCredentialBinding,
        codewire_access::BoundCredentialBinding,
    ),
    Error,
> {
    let cleaned_hosts: Vec<String> = hosts
        .into_iter()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .collect();
    let trimmed_env_var = env_var
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let trimmed_prefix = prefix
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let cleaned_headers: Vec<String> = headers
        .into_iter()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .collect();
    let trimmed_scheme = scheme
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let trimmed_username = username
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let stored_presentation = match presentation.trim().to_ascii_lowercase().as_str() {
        "" | "header" => {
            if trimmed_username.is_some() {
                return Err(Error::InvalidInput);
            }
            let stored_scheme = match trimmed_scheme.as_deref() {
                None => Some("Bearer".to_owned()),
                Some(s) if s.eq_ignore_ascii_case("none") => None,
                Some(s) => Some(s.to_owned()),
            };
            StoredPresentation::Header {
                headers: if cleaned_headers.is_empty() {
                    vec!["Authorization".to_owned()]
                } else {
                    cleaned_headers
                },
                scheme: stored_scheme,
            }
        }
        "basic" => {
            if !cleaned_headers.is_empty() || trimmed_scheme.is_some() {
                return Err(Error::InvalidInput);
            }
            StoredPresentation::Basic {
                username: trimmed_username.unwrap_or_else(|| "x-access-token".to_owned()),
            }
        }
        _ => return Err(Error::InvalidInput),
    };

    let candidate = StoredBoundCredentialBinding {
        hosts: cleaned_hosts,
        presentation: stored_presentation,
        env_var: trimmed_env_var,
        prefix: trimmed_prefix,
    };
    let parsed = candidate.parse(reserved).map_err(|error| match error {
        BoundCredentialBindingError::Binding(BindingError::DeploymentHost(_)) => {
            Error::BoundHostReserved
        }
        _ => Error::InvalidInput,
    })?;
    let canonical = StoredBoundCredentialBinding::from(&parsed);
    Ok((canonical, parsed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_header_bearer_defaults_and_custom_scheme() {
        let reserved = ReservedHosts::default();
        let (canonical, parsed) = resolve_bound_binding(
            vec!["API.Vendor.Example.COM".into()],
            "header".into(),
            Vec::new(),
            None,
            None,
            Some("VENDOR_TOKEN".into()),
            Some("vt_".into()),
            &reserved,
        )
        .unwrap();
        assert_eq!(canonical.hosts, vec!["api.vendor.example.com"]);
        assert_eq!(canonical.env_var.as_deref(), Some("VENDOR_TOKEN"));
        assert_eq!(canonical.prefix.as_deref(), Some("vt_"));
        assert_eq!(
            canonical.presentation,
            StoredPresentation::Header {
                headers: vec!["Authorization".to_owned()],
                scheme: Some("Bearer".to_owned()),
            }
        );
        assert!(parsed.validate_value(b"real-vendor-token-123").is_ok());
    }

    #[test]
    fn resolve_basic_git_and_rejects_mismatched_fields_and_reserved_hosts() {
        let reserved = ReservedHosts::default();
        let (basic, _) = resolve_bound_binding(
            vec!["forge.example.com".into()],
            "basic".into(),
            Vec::new(),
            None,
            Some("forge-bot".into()),
            None,
            None,
            &reserved,
        )
        .unwrap();
        assert_eq!(basic.hosts, vec!["forge.example.com"]);
        assert_eq!(basic.env_var, None);
        assert_eq!(
            basic.presentation,
            StoredPresentation::Basic {
                username: "forge-bot".to_owned(),
            }
        );

        // `basic` with `env_var` is refused
        assert!(
            resolve_bound_binding(
                vec!["forge.example.com".into()],
                "basic".into(),
                Vec::new(),
                None,
                Some("forge-bot".into()),
                Some("FORGE_GIT".into()),
                None,
                &reserved,
            )
            .is_err()
        );
        // `basic` with `headers` is refused
        assert!(
            resolve_bound_binding(
                vec!["forge.example.com".into()],
                "basic".into(),
                vec!["Authorization".into()],
                None,
                Some("forge-bot".into()),
                None,
                None,
                &reserved,
            )
            .is_err()
        );
        // `header` with `username` is refused
        assert!(
            resolve_bound_binding(
                vec!["api.vendor.example.com".into()],
                "header".into(),
                Vec::new(),
                None,
                Some("bot".into()),
                None,
                None,
                &reserved,
            )
            .is_err()
        );
        // Reserved provider host is refused
        assert!(
            resolve_bound_binding(
                vec!["api.anthropic.com".into()],
                "header".into(),
                Vec::new(),
                None,
                None,
                None,
                None,
                &reserved,
            )
            .is_err()
        );
        // Wildcard host is refused
        assert!(
            resolve_bound_binding(
                vec!["*.vendor.example.com".into()],
                "header".into(),
                Vec::new(),
                None,
                None,
                None,
                None,
                &reserved,
            )
            .is_err()
        );
        // Unknown presentation (e.g. basic-user) is refused
        assert!(
            resolve_bound_binding(
                vec!["api.vendor.example.com".into()],
                "basic-user".into(),
                Vec::new(),
                None,
                None,
                None,
                None,
                &reserved,
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_bound_binding_distinguishes_deployment_reserved_hosts() {
        let reserved = ReservedHosts::new(["*.internal.example.test"]).unwrap();
        let err = resolve_bound_binding(
            vec!["api.internal.example.test".into()],
            "header".into(),
            Vec::new(),
            None,
            None,
            None,
            None,
            &reserved,
        )
        .unwrap_err();
        assert_eq!(err, Error::BoundHostReserved);

        let provider_err = resolve_bound_binding(
            vec!["api.openai.com".into()],
            "header".into(),
            Vec::new(),
            None,
            None,
            None,
            None,
            &reserved,
        )
        .unwrap_err();
        assert_eq!(provider_err, Error::InvalidInput);
    }
}
