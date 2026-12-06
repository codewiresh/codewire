use super::*;
use crate::{
    BoundHeader, CredentialPlaceholder, PlaceholderKey, RegistryPlaceholder, StoredRegistryBinding,
};

fn key() -> PlaceholderKey {
    PlaceholderKey::from_slice(&[0x42; crate::PLACEHOLDER_KEY_BYTES]).expect("32-byte key")
}

fn env_id(name: &str) -> EnvironmentId {
    EnvironmentId::parse(name).expect("valid environment id")
}

fn cred_id(name: &str) -> CredentialId {
    CredentialId::parse(name).expect("valid credential id")
}

fn host(name: &str) -> BoundHost {
    BoundHost::parse(name, &ReservedHosts::default()).expect("valid host")
}

#[test]
fn header_binding_validates_bearer_token_and_no_scheme_forms() {
    let reserved = ReservedHosts::new(["registry.internal-platform.example"]).unwrap();

    // Default Authorization: Bearer
    let bearer = StoredBoundCredentialBinding {
        hosts: vec!["api.vendor.example".into()],
        presentation: StoredPresentation::Header {
            headers: vec!["Authorization".into()],
            scheme: Some("Bearer".into()),
        },
        prefix: Some("vt_".into()),
        env_var: Some("VENDOR_API_TOKEN".into()),
    }
    .parse(&reserved)
    .expect("valid bearer binding");
    assert!(bearer.is_header());
    assert!(!bearer.is_basic());
    assert!(!bearer.is_authorization_basic_header());
    assert_eq!(bearer.presentation_name(), "header");
    assert_eq!(
        bearer.env_var().map(BoundCredentialEnvVar::as_str),
        Some("VENDOR_API_TOKEN")
    );

    // Forgejo/Gitea Authorization: token
    let forge = StoredBoundCredentialBinding {
        hosts: vec!["forge.example.com".into()],
        presentation: StoredPresentation::Header {
            headers: vec!["Authorization".into()],
            scheme: Some("token".into()),
        },
        prefix: None,
        env_var: None,
    }
    .parse(&reserved)
    .expect("valid forge token binding");
    assert!(forge.is_header());
    assert!(!forge.is_authorization_basic_header());

    // Custom header with no scheme (GitLab PRIVATE-TOKEN / X-Api-Key)
    let raw = StoredBoundCredentialBinding {
        hosts: vec!["gitlab.example.com".into()],
        presentation: StoredPresentation::Header {
            headers: vec!["PRIVATE-TOKEN".into()],
            scheme: None,
        },
        prefix: None,
        env_var: Some("GITLAB_TOKEN".into()),
    }
    .parse(&reserved)
    .expect("valid raw header binding");
    assert!(raw.is_header());

    // Round-trip canonical storage
    let stored = StoredBoundCredentialBinding::from(&bearer);
    assert_eq!(stored.parse(&reserved).unwrap(), bearer);
}

#[test]
fn refuses_wildcards_ips_ports_provider_reserved_hosts_blocked_headers_and_basic_user() {
    let reserved = ReservedHosts::new(["openbao.platform.example", "*.sandbox.example"]).unwrap();

    for bad_host in [
        "*.vendor.example",
        "1.1.1.1",
        "[::1]",
        "api.vendor.example:8443",
        "localhost",
        "service.internal",
        "api.anthropic.com",
        "github.com",
        "openbao.platform.example",
        "app.sandbox.example",
    ] {
        let result = StoredBoundCredentialBinding {
            hosts: vec![bad_host.into()],
            presentation: StoredPresentation::Header {
                headers: vec!["Authorization".into()],
                scheme: Some("Bearer".into()),
            },
            prefix: None,
            env_var: None,
        }
        .parse(&reserved);
        assert!(result.is_err(), "expected host {bad_host} to be refused");
    }

    for bad_header in [
        "Host",
        "Cookie",
        "X-Forwarded-For",
        "Proxy-Authorization",
        "Codewire-Refusal",
        ":authority",
    ] {
        let result = StoredBoundCredentialBinding {
            hosts: vec!["api.vendor.example".into()],
            presentation: StoredPresentation::Header {
                headers: vec![bad_header.into()],
                scheme: Some("Bearer".into()),
            },
            prefix: None,
            env_var: None,
        }
        .parse(&reserved);
        assert!(
            result.is_err(),
            "expected header {bad_header} to be refused"
        );
    }

    // basic-user is refused for bound credentials
    let basic_user = StoredBoundCredentialBinding {
        hosts: vec!["api.vendor.example".into()],
        presentation: StoredPresentation::BasicUser,
        prefix: None,
        env_var: None,
    }
    .parse(&reserved);
    assert_eq!(
        basic_user,
        Err(BoundCredentialBindingError::UnsupportedPresentation)
    );

    // basic refuses env_var and prefix
    let basic_with_env = StoredBoundCredentialBinding {
        hosts: vec!["forge.example.com".into()],
        presentation: StoredPresentation::Basic {
            username: "git-token".into(),
        },
        prefix: None,
        env_var: Some("FORGE_GIT".into()),
    }
    .parse(&reserved);
    assert_eq!(
        basic_with_env,
        Err(BoundCredentialBindingError::BasicEnvVarUnsupported)
    );

    let basic_with_prefix = StoredBoundCredentialBinding {
        hosts: vec!["forge.example.com".into()],
        presentation: StoredPresentation::Basic {
            username: "git-token".into(),
        },
        prefix: Some("fg_".into()),
        env_var: None,
    }
    .parse(&reserved);
    assert_eq!(
        basic_with_prefix,
        Err(BoundCredentialBindingError::BasicPrefixUnsupported)
    );
}

#[test]
fn env_var_validation_and_default_derivation_refuse_reserved_names() {
    assert_eq!(
        BoundCredentialEnvVar::from_credential_name("forge-api")
            .unwrap()
            .as_str(),
        "FORGE_API"
    );
    assert_eq!(
        BoundCredentialEnvVar::from_credential_name("Amp Orb (prod)")
            .unwrap()
            .as_str(),
        "AMP_ORB_PROD"
    );

    for bad in [
        "",
        "lowercase",
        "123_BAD",
        "HAS-DASH",
        "PATH",
        "HOME",
        "LD_PRELOAD",
        "SSL_CERT_DIR",
        "NODE_EXTRA_CA_CERTS",
        "GIT_CONFIG_COUNT",
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "GH_TOKEN",
        "GEMINI_API_KEY",
        "CODEWIRE_TOKEN",
        "CW_TOKEN",
    ] {
        assert!(
            BoundCredentialEnvVar::parse(bad).is_err(),
            "expected {bad} to be refused"
        );
    }
}

#[test]
fn placeholder_derivation_is_domain_separated_and_redacted_in_debug() {
    let k = key();
    let e1 = env_id("env-1");
    let e2 = env_id("env-2");
    let c1 = cred_id("cred-1");
    let c2 = cred_id("cred-2");
    let prefix = PlaceholderPrefix::parse("amp_").unwrap();

    let p1 = BoundCredentialPlaceholder::derive(&k, &e1, &c1, None);
    let p1_prefixed = BoundCredentialPlaceholder::derive(&k, &e1, &c1, Some(&prefix));
    let p2_env = BoundCredentialPlaceholder::derive(&k, &e2, &c1, None);
    let p2_cred = BoundCredentialPlaceholder::derive(&k, &e1, &c2, None);

    assert!(p1.as_str().starts_with(CREDENTIAL_PLACEHOLDER_TAG));
    assert_eq!(p1.as_str().len(), crate::CREDENTIAL_PLACEHOLDER_LENGTH);
    assert!(p1_prefixed.as_str().starts_with("amp_cwp1_"));
    assert_eq!(
        BoundCredentialPlaceholder::parse(p1_prefixed.as_str(), Some(&prefix))
            .unwrap()
            .as_str(),
        p1_prefixed.as_str()
    );
    assert!(!p1.ct_eq(p2_env.as_str().as_bytes()));
    assert!(!p1.ct_eq(p2_cred.as_str().as_bytes()));

    // Domain separation from RegistryPlaceholder and CredentialPlaceholder
    let reg = RegistryPlaceholder::derive(&k, &e1, &c1);
    assert!(!p1.ct_eq(reg.as_str().as_bytes()));
    let slot = crate::CapabilitySlot::parse("anthropic").unwrap();
    let prov = CredentialPlaceholder::derive(&k, &e1, &slot);
    assert!(!p1.ct_eq(prov.as_str().as_bytes()));

    // Debug never leaks placeholder value
    let debug = format!("{p1:?}");
    assert!(!debug.contains(p1.as_str()));
    assert!(debug.contains("REDACTED"));
}

#[test]
fn host_table_allows_forge_header_plus_basic_pair_and_refuses_all_other_overlaps() {
    let forge = host("forge.example.com");
    let header_token = BoundCredentialBinding::new(
        HostBinding::new(
            vec![forge.clone()],
            Presentation::header(
                vec![BoundHeader::parse("Authorization").unwrap()],
                Scheme::parse("token").unwrap(),
            )
            .unwrap(),
            None,
        )
        .unwrap(),
        None,
    )
    .unwrap();
    let header_bearer = BoundCredentialBinding::new(
        HostBinding::new(vec![forge.clone()], Presentation::default_header(), None).unwrap(),
        None,
    )
    .unwrap();
    let header_auth_basic = BoundCredentialBinding::new(
        HostBinding::new(
            vec![forge.clone()],
            Presentation::header(
                vec![BoundHeader::parse("Authorization").unwrap()],
                Scheme::parse("Basic").unwrap(),
            )
            .unwrap(),
            None,
        )
        .unwrap(),
        None,
    )
    .unwrap();
    let basic_git = BoundCredentialBinding::new(
        HostBinding::new(
            vec![forge.clone()],
            Presentation::basic(Some("git")).unwrap(),
            None,
        )
        .unwrap(),
        None,
    )
    .unwrap();

    // Allowed: one non-Basic header + one basic on the same forge host
    let mut table = BoundHostTable::new();
    table.insert_bound_credential(&header_token).unwrap();
    table.insert_bound_credential(&basic_git).unwrap();
    assert_eq!(table.len(), 1);

    // Refused: adding a third credential to that forge host
    assert_eq!(
        table.insert_bound_credential(&header_bearer),
        Err(BoundHostConflict::OverlappingHost {
            host: "forge.example.com".into()
        })
    );
    assert_eq!(
        table.insert_bound_credential(&basic_git),
        Err(BoundHostConflict::OverlappingHost {
            host: "forge.example.com".into()
        })
    );

    // Refused: two header credentials on the same host
    let mut t_two_headers = BoundHostTable::new();
    t_two_headers
        .insert_bound_credential(&header_token)
        .unwrap();
    assert!(
        t_two_headers
            .insert_bound_credential(&header_bearer)
            .is_err()
    );

    // Refused: two basic credentials on the same host
    let mut t_two_basic = BoundHostTable::new();
    t_two_basic.insert_bound_credential(&basic_git).unwrap();
    assert!(t_two_basic.insert_bound_credential(&basic_git).is_err());

    // Refused: Authorization: Basic header credential beside a basic credential
    let mut t_auth_basic = BoundHostTable::new();
    assert!(header_auth_basic.is_authorization_basic_header());
    t_auth_basic
        .insert_bound_credential(&header_auth_basic)
        .unwrap();
    assert!(t_auth_basic.insert_bound_credential(&basic_git).is_err());

    // Refused: bound credential overlapping a registry credential
    let reg = StoredRegistryBinding {
        registry_hosts: vec!["forge.example.com".into()],
        username: "octocat".into(),
        token_endpoint: None,
        preset: None,
    }
    .parse(&ReservedHosts::default())
    .unwrap();
    let mut t_reg = BoundHostTable::new();
    t_reg.insert_registry(&reg).unwrap();
    assert!(t_reg.insert_bound_credential(&header_token).is_err());
    assert!(t_reg.insert_bound_credential(&basic_git).is_err());

    // Refused: bound credential overlapping a host-bound application secret
    let secret = HostBinding::new(vec![forge], Presentation::default_header(), None).unwrap();
    let mut t_secret = BoundHostTable::new();
    t_secret.insert_bound_secret(&secret).unwrap();
    assert!(t_secret.insert_bound_credential(&header_token).is_err());
    assert!(t_secret.insert_bound_credential(&basic_git).is_err());
}

#[test]
fn host_table_enforces_max_distinct_bound_hosts_cap() {
    let mut table = BoundHostTable::new();
    for i in 0..MAX_BOUND_HOSTS_PER_ENVIRONMENT {
        let binding = BoundCredentialBinding::new(
            HostBinding::new(
                vec![host(&format!("api-{i}.vendor.example"))],
                Presentation::default_header(),
                None,
            )
            .unwrap(),
            None,
        )
        .unwrap();
        table.insert_bound_credential(&binding).unwrap();
    }
    assert_eq!(table.len(), MAX_BOUND_HOSTS_PER_ENVIRONMENT);

    let overflow = BoundCredentialBinding::new(
        HostBinding::new(
            vec![host("api-overflow.vendor.example")],
            Presentation::default_header(),
            None,
        )
        .unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(
        table.insert_bound_credential(&overflow),
        Err(BoundHostConflict::TooManyHosts)
    );
}
