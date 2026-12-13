//! Docker/OCI registry credential enrollment (#5967;
//! docs/dev/SECRETS-AND-CREDENTIALS.md, "Registry (Docker/OCI) credentials (#5967)").

use codewire_access::{
    BindingError, CredentialMetadata, RegistryBinding, RegistryBindingError, ReservedHosts,
    StoredRegistryBinding, registry_preset,
};
use codewire_protected_store::ProtectedValue;
use codewire_server_core::auth::CredentialMutationAuthority;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use super::*;

pub(super) struct RegistryCredentialInput {
    pub(super) name: String,
    pub(super) registry_hosts: Vec<String>,
    pub(super) username: String,
    pub(super) token_endpoint: Option<String>,
    pub(super) preset: Option<String>,
    pub(super) password: Zeroizing<Vec<u8>>,
    pub(super) expires_at_unix: Option<u64>,
}

impl CredentialMutationOwner {
    pub(super) async fn add_registry_credential(
        &self,
        authority: CredentialMutationAuthority,
        input: RegistryCredentialInput,
    ) -> Result<CredentialMetadata, Error> {
        let RegistryCredentialInput {
            name,
            registry_hosts,
            username,
            token_endpoint,
            preset,
            password,
            expires_at_unix,
        } = input;

        validate_name(&name)?;
        validate_new_name(&name)?;
        if let Some(expiry) = expires_at_unix
            && expiry <= unix_now()?
        {
            return Err(Error::InvalidInput);
        }
        RegistryBinding::validate_value(&password).map_err(|_| Error::InvalidInput)?;

        let stored_binding = resolve_registry_binding(
            registry_hosts,
            username,
            token_endpoint,
            preset,
            &self.shared.reserved_hosts,
        )?;

        let material = ProtectedValue::from_slice(&password).map_err(|_| Error::InvalidInput)?;
        drop(password);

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
                let result = publication::add_registry(
                    &shared,
                    &scope,
                    name,
                    stored_binding,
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
}

fn map_registry_binding_error(error: RegistryBindingError) -> Error {
    match error {
        RegistryBindingError::Binding(BindingError::DeploymentHost(_)) => Error::BoundHostReserved,
        _ => Error::InvalidInput,
    }
}

/// Normalize and validate a registry binding from explicit hosts/endpoint or a
/// named built-in preset (`docker-hub`, `ghcr`). Presets are validated strictly
/// and canonicalized into exact host + endpoint strings stored at creation.
fn resolve_registry_binding(
    registry_hosts: Vec<String>,
    username: String,
    token_endpoint: Option<String>,
    preset: Option<String>,
    reserved: &ReservedHosts,
) -> Result<StoredRegistryBinding, Error> {
    let trimmed_username = username.trim().to_owned();
    let trimmed_endpoint = token_endpoint
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let trimmed_preset = preset
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let cleaned_hosts: Vec<String> = registry_hosts
        .into_iter()
        .map(|h| h.trim().to_owned())
        .filter(|h| !h.is_empty())
        .collect();

    let candidate = if let Some(preset_name) = trimmed_preset.as_deref() {
        let preset_def = registry_preset(preset_name).ok_or(Error::InvalidInput)?;
        let expected = preset_def.binding(trimmed_username.clone());
        // If caller passed explicit hosts or endpoint alongside a preset, they
        // must match the preset's exact binding so display preset never lies.
        if !cleaned_hosts.is_empty() || trimmed_endpoint.is_some() {
            let explicit = StoredRegistryBinding {
                registry_hosts: if cleaned_hosts.is_empty() {
                    expected.registry_hosts.clone()
                } else {
                    cleaned_hosts
                },
                username: trimmed_username,
                token_endpoint: trimmed_endpoint.or_else(|| expected.token_endpoint.clone()),
                preset: Some(preset_def.name.to_owned()),
            };
            let parsed_explicit = explicit
                .parse(reserved)
                .map_err(map_registry_binding_error)?;
            let parsed_expected = expected
                .parse(reserved)
                .map_err(map_registry_binding_error)?;
            if parsed_explicit != parsed_expected {
                return Err(Error::InvalidInput);
            }
            let mut canonical = StoredRegistryBinding::from(&parsed_explicit);
            canonical.preset = Some(preset_def.name.to_owned());
            canonical
        } else {
            expected
        }
    } else {
        StoredRegistryBinding {
            registry_hosts: cleaned_hosts,
            username: trimmed_username,
            token_endpoint: trimmed_endpoint,
            preset: None,
        }
    };

    let parsed = candidate
        .parse(reserved)
        .map_err(map_registry_binding_error)?;
    let mut canonical = StoredRegistryBinding::from(&parsed);
    canonical.preset = candidate.preset;
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_docker_hub_and_ghcr_presets_produce_canonical_bindings() {
        let reserved = ReservedHosts::default();
        let hub = resolve_registry_binding(
            Vec::new(),
            "octocat".into(),
            None,
            Some("docker-hub".into()),
            &reserved,
        )
        .unwrap();
        assert_eq!(hub.registry_hosts, vec!["registry-1.docker.io"]);
        assert_eq!(
            hub.token_endpoint.as_deref(),
            Some("https://auth.docker.io/token")
        );
        assert_eq!(hub.username, "octocat");
        assert_eq!(hub.preset.as_deref(), Some("docker-hub"));

        let ghcr = resolve_registry_binding(
            vec!["GHCR.IO".into()],
            "octocat".into(),
            Some("https://ghcr.io/token".into()),
            Some("ghcr".into()),
            &reserved,
        )
        .unwrap();
        assert_eq!(ghcr.registry_hosts, vec!["ghcr.io"]);
        assert_eq!(
            ghcr.token_endpoint.as_deref(),
            Some("https://ghcr.io/token")
        );
        assert_eq!(ghcr.preset.as_deref(), Some("ghcr"));
    }

    #[test]
    fn resolve_rejects_mismatched_preset_and_reserved_hosts() {
        let reserved = ReservedHosts::default();
        assert!(
            resolve_registry_binding(
                vec!["evil.example.com".into()],
                "octocat".into(),
                None,
                Some("docker-hub".into()),
                &reserved,
            )
            .is_err()
        );
        assert!(
            resolve_registry_binding(
                vec!["api.openai.com".into()],
                "octocat".into(),
                None,
                None,
                &reserved,
            )
            .is_err()
        );
        assert!(
            resolve_registry_binding(
                vec!["127.0.0.1".into()],
                "octocat".into(),
                None,
                None,
                &reserved,
            )
            .is_err()
        );
        assert!(
            resolve_registry_binding(
                vec!["registry.corp.example".into()],
                "robot".into(),
                Some("http://auth.corp.example/token".into()),
                None,
                &reserved,
            )
            .is_err()
        );
    }

    #[test]
    fn resolve_custom_private_registry_with_and_without_token_endpoint() {
        let reserved = ReservedHosts::default();
        let basic_only = resolve_registry_binding(
            vec!["Registry.Example.COM".into()],
            "ci-bot".into(),
            None,
            None,
            &reserved,
        )
        .unwrap();
        assert_eq!(basic_only.registry_hosts, vec!["registry.example.com"]);
        assert_eq!(basic_only.token_endpoint, None);
        assert_eq!(basic_only.preset, None);

        let with_token = resolve_registry_binding(
            vec!["registry.example.com".into()],
            "ci-bot".into(),
            Some("https://auth.example.com/v2/token".into()),
            None,
            &reserved,
        )
        .unwrap();
        assert_eq!(
            with_token.token_endpoint.as_deref(),
            Some("https://auth.example.com/v2/token")
        );
    }

    #[test]
    fn resolve_registry_binding_distinguishes_deployment_reserved_hosts() {
        let reserved = ReservedHosts::new(["registry.internal.example.test"]).unwrap();
        let err = resolve_registry_binding(
            vec!["registry.internal.example.test".into()],
            "robot".into(),
            None,
            None,
            &reserved,
        )
        .unwrap_err();
        assert_eq!(err, Error::BoundHostReserved);
    }
}
