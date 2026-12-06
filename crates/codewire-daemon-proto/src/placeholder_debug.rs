//! `Debug` for a projected placeholder, whose `placeholder` is marked
//! `debug_redact`, which prost's derived `Debug` ignores. build.rs names it in
//! `skip_debug`.

use std::fmt;

use crate::codewire::bridge::v1::{
    CredentialBridgeBoundCredential, CredentialBridgePlaceholder,
    CredentialBridgeRegistryCredential,
};

impl fmt::Debug for CredentialBridgePlaceholder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialBridgePlaceholder")
            .field("capability_slot", &self.capability_slot)
            .field("placeholder", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for CredentialBridgeRegistryCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialBridgeRegistryCredential")
            .field("registry_hosts", &self.registry_hosts)
            .field("username", &self.username)
            .field("placeholder", &"[REDACTED]")
            .finish()
    }
}

impl fmt::Debug for CredentialBridgeBoundCredential {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialBridgeBoundCredential")
            .field("hosts", &self.hosts)
            .field("presentation", &self.presentation)
            .field("env_var", &self.env_var)
            .field("username", &self.username)
            .field("prefix", &self.prefix)
            .field("placeholder", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use crate::codewire::bridge::v1::CredentialBridgeOpen;

    use super::*;

    const MARKER: &str = "cwp1_synthetic-projected-placeholder";

    #[test]
    fn an_open_never_prints_its_placeholders() {
        let open = CredentialBridgeOpen {
            placeholders: vec![CredentialBridgePlaceholder {
                capability_slot: "anthropic".to_owned(),
                placeholder: MARKER.to_owned(),
            }],
            ..Default::default()
        };
        let printed = format!("{open:?}");
        assert!(!printed.contains(MARKER), "prints a placeholder: {printed}");
        assert!(printed.contains("[REDACTED]"), "{printed}");
        assert!(printed.contains("anthropic"), "{printed}");
    }

    #[test]
    fn an_open_never_prints_its_registry_placeholders() {
        let open = CredentialBridgeOpen {
            registry_credentials: vec![CredentialBridgeRegistryCredential {
                registry_hosts: vec!["ghcr.io".to_owned()],
                username: "octocat".to_owned(),
                placeholder: MARKER.to_owned(),
            }],
            ..Default::default()
        };
        let printed = format!("{open:?}");
        assert!(
            !printed.contains(MARKER),
            "prints a registry placeholder: {printed}"
        );
        assert!(printed.contains("[REDACTED]"), "{printed}");
        assert!(printed.contains("ghcr.io"), "{printed}");
    }

    #[test]
    fn an_open_never_prints_its_bound_credential_placeholders() {
        let open = CredentialBridgeOpen {
            bound_credentials: vec![CredentialBridgeBoundCredential {
                hosts: vec!["forge.example.com".to_owned()],
                presentation: "header".to_owned(),
                env_var: Some("FORGE_API_TOKEN".to_owned()),
                username: None,
                prefix: None,
                placeholder: MARKER.to_owned(),
            }],
            ..Default::default()
        };
        let printed = format!("{open:?}");
        assert!(
            !printed.contains(MARKER),
            "prints a bound credential placeholder: {printed}"
        );
        assert!(printed.contains("[REDACTED]"), "{printed}");
        assert!(printed.contains("forge.example.com"), "{printed}");
    }
}
