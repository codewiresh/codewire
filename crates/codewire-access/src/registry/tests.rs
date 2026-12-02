use super::*;
use crate::{CapabilitySlot, SecretKind, SecretPlaceholder, SecretSlot, known_answer};

fn reserved() -> ReservedHosts {
    ReservedHosts::new(["registry.internal-platform.example", "*.codewire-dev.sh"]).unwrap()
}

fn host(name: &str) -> BoundHost {
    BoundHost::parse(name, &reserved()).unwrap()
}

#[test]
fn token_endpoint_accepts_only_exact_https_host_and_safe_path() {
    let ep = RegistryTokenEndpoint::parse("https://auth.docker.io/token", &reserved()).unwrap();
    assert_eq!(ep.host().as_str(), "auth.docker.io");
    assert_eq!(ep.path(), "/token");
    assert_eq!(ep.as_url(), "https://auth.docker.io/token");
    assert!(ep.matches("auth.docker.io", "/token"));
    assert!(!ep.matches("auth.docker.io", "/token/extra"));
    assert!(!ep.matches("registry-1.docker.io", "/token"));

    let ep_443 = RegistryTokenEndpoint::parse("https://GHCR.io:443/v2/token", &reserved()).unwrap();
    assert_eq!(ep_443.host().as_str(), "ghcr.io");
    assert_eq!(ep_443.path(), "/v2/token");

    for bad in [
        "http://auth.docker.io/token",
        "https://auth.docker.io",
        "https://auth.docker.io/",
        "https://auth.docker.io:8443/token",
        "https://user:pass@auth.docker.io/token",
        "https://auth.docker.io/token?service=x",
        "https://auth.docker.io/token#frag",
        "https://auth.docker.io/v2/../token",
        "https://auth.docker.io/v2//token",
        "https://auth.docker.io/v2/%2e%2e/token",
        "https://*.docker.io/token",
        "https://127.0.0.1/token",
        "https://localhost/token",
        "https://registry.svc/token",
        "https://api.anthropic.com/token",
        "https://registry.internal-platform.example/token",
        "https://reg.codewire-dev.sh/token",
    ] {
        assert!(
            RegistryTokenEndpoint::parse(bad, &reserved()).is_err(),
            "expected refusal for {bad}"
        );
    }
}

#[test]
fn registry_binding_separates_registry_hosts_from_token_only_host() {
    let docker_hub = registry_preset("docker-hub")
        .unwrap()
        .binding("octocat")
        .parse(&reserved())
        .unwrap();
    assert!(docker_hub.allows_registry_host("registry-1.docker.io"));
    assert!(!docker_hub.allows_registry_host("auth.docker.io"));
    assert!(docker_hub.names_any_host("registry-1.docker.io"));
    assert!(docker_hub.names_any_host("auth.docker.io"));
    assert!(docker_hub.is_token_endpoint("auth.docker.io", "/token"));
    assert!(!docker_hub.is_token_endpoint("registry-1.docker.io", "/token"));
    assert_eq!(
        docker_hub.docker_config_keys(),
        vec!["https://index.docker.io/v1/"]
    );
    let all: Vec<&str> = docker_hub
        .all_bound_hosts()
        .into_iter()
        .map(BoundHost::as_str)
        .collect();
    assert_eq!(all, vec!["auth.docker.io", "registry-1.docker.io"]);

    let ghcr = registry_preset("ghcr")
        .unwrap()
        .binding("octocat")
        .parse(&reserved())
        .unwrap();
    assert!(ghcr.allows_registry_host("ghcr.io"));
    assert!(ghcr.is_token_endpoint("ghcr.io", "/token"));
    assert!(!ghcr.is_token_endpoint("ghcr.io", "/v2/"));
    assert_eq!(ghcr.docker_config_keys(), vec!["ghcr.io"]);
    assert_eq!(ghcr.all_bound_hosts().len(), 1);
}

#[test]
fn basic_only_private_registry_has_no_token_endpoint() {
    let binding =
        RegistryBinding::new(vec![host("registry.corp.example")], "ci-bot", None).unwrap();
    assert!(binding.token_endpoint().is_none());
    assert!(binding.allows_registry_host("registry.corp.example"));
    assert!(!binding.is_token_endpoint("registry.corp.example", "/token"));
    assert_eq!(binding.docker_config_keys(), vec!["registry.corp.example"]);

    let stored = StoredRegistryBinding::from(&binding);
    let round_tripped = stored.parse(&reserved()).unwrap();
    assert_eq!(round_tripped, binding);
}

#[test]
fn registry_binding_enforces_host_count_username_and_value_bounds() {
    assert!(RegistryBinding::new(vec![], "bot", None).is_err());
    assert!(
        RegistryBinding::new(
            vec![host("a.example.com"), host("a.example.com")],
            "bot",
            None
        )
        .is_err()
    );
    assert!(RegistryBinding::new(vec![host("a.example.com")], "bad:user", None).is_err());
    assert!(RegistryBinding::new(vec![host("a.example.com")], "", None).is_err());

    // 16 registry hosts + a 17th distinct token host exceeds MAX_BOUND_HOSTS.
    let sixteen: Vec<BoundHost> = (0..MAX_BOUND_HOSTS)
        .map(|i| host(&format!("reg-{i}.example.com")))
        .collect();
    let extra_token =
        RegistryTokenEndpoint::parse("https://auth.example.com/token", &reserved()).unwrap();
    assert_eq!(
        RegistryBinding::new(sixteen.clone(), "bot", Some(extra_token)),
        Err(RegistryBindingError::TooManyTotalHosts)
    );
    // Reusing one of the 16 hosts as the token host stays at 16 total.
    let shared_token =
        RegistryTokenEndpoint::parse("https://reg-0.example.com/token", &reserved()).unwrap();
    assert!(RegistryBinding::new(sixteen, "bot", Some(shared_token)).is_ok());

    assert!(RegistryBinding::validate_value(b"valid-secret_123").is_ok());
    assert!(RegistryBinding::validate_value(b"").is_err());
    assert!(RegistryBinding::validate_value(b"line1\nline2").is_err());
    assert!(RegistryBinding::validate_value(&vec![b'a'; MAX_BOUND_VALUE_BYTES + 1]).is_err());
}

#[test]
fn effective_token_ttl_caps_at_300_seconds_and_never_extends_upstream() {
    assert_eq!(RegistryBinding::effective_token_ttl_seconds(None), 60);
    assert_eq!(RegistryBinding::effective_token_ttl_seconds(Some(0)), 0);
    assert_eq!(RegistryBinding::effective_token_ttl_seconds(Some(120)), 120);
    assert_eq!(RegistryBinding::effective_token_ttl_seconds(Some(300)), 300);
    assert_eq!(
        RegistryBinding::effective_token_ttl_seconds(Some(3600)),
        MAX_REGISTRY_TOKEN_TTL_SECONDS
    );
}

#[test]
fn registry_presets_are_pinned_and_suggest_near_misses() {
    let names: Vec<&str> = REGISTRY_PRESETS.iter().map(|p| p.name).collect();
    assert_eq!(names, vec!["docker-hub", "ghcr"]);
    for preset in &REGISTRY_PRESETS {
        preset
            .binding("user")
            .parse(&ReservedHosts::default())
            .unwrap_or_else(|e| panic!("{}: {e}", preset.name));
    }
    assert_eq!(
        nearest_registry_preset("dockerhub").map(|p| p.name),
        Some("docker-hub")
    );
    assert_eq!(
        nearest_registry_preset("ghrc").map(|p| p.name),
        Some("ghcr")
    );
    assert_eq!(nearest_registry_preset("quay"), None);
}

#[test]
fn normalize_docker_server_url_maps_docker_hub_and_rejects_unsafe_urls() {
    for docker_hub in [
        "https://index.docker.io/v1/",
        "https://index.docker.io/v1",
        "index.docker.io",
        "registry-1.docker.io",
        "https://registry-1.docker.io",
        "docker.io",
    ] {
        assert_eq!(
            normalize_docker_server_url(docker_hub).as_deref(),
            Some("registry-1.docker.io"),
            "{docker_hub}"
        );
    }
    assert_eq!(
        normalize_docker_server_url("https://GHCR.IO/").as_deref(),
        Some("ghcr.io")
    );
    assert_eq!(
        normalize_docker_server_url("registry.corp.example:443").as_deref(),
        Some("registry.corp.example")
    );
    for refused in [
        "",
        "http://ghcr.io",
        "https://ghcr.io:8443",
        "https://ghcr.io/v2/repo",
        "https://user:pass@ghcr.io",
        "https://ghcr.io?a=b",
        "https://127.0.0.1",
        "https://localhost",
        "https://*.ghcr.io",
    ] {
        assert_eq!(normalize_docker_server_url(refused), None, "{refused}");
    }
}

#[test]
fn bound_credential_slot_is_disjoint_from_capability_and_secret_slots() {
    let cred_id = CredentialId::parse("0f8a4c1e-3b2d-4e5f-8a9b-1c2d3e4f5a6b").unwrap();
    let slot = BoundCredentialSlot::new(cred_id.clone());
    assert_eq!(
        slot.to_string(),
        "bound/0f8a4c1e-3b2d-4e5f-8a9b-1c2d3e4f5a6b"
    );
    assert_eq!(BoundCredentialSlot::parse(&slot.to_string()).unwrap(), slot);
    assert!(CapabilitySlot::parse(slot.to_string()).is_err());
    assert!(SecretSlot::parse(&slot.to_string()).is_err());
    for bad in ["bound/", "bound/a/b", "secret/user/a/b", "anthropic"] {
        assert!(BoundCredentialSlot::parse(bad).is_err(), "{bad}");
    }
}

#[test]
fn registry_placeholders_are_domain_separated_redacted_and_distinct() {
    let key = PlaceholderKey::from_slice(&known_answer::KEY).unwrap();
    let env_a = EnvironmentId::parse("environment-a").unwrap();
    let env_b = EnvironmentId::parse("environment-b").unwrap();
    let cred_1 = CredentialId::parse("0f8a4c1e-3b2d-4e5f-8a9b-1c2d3e4f5a6b").unwrap();
    let cred_2 = CredentialId::parse("1f8a4c1e-3b2d-4e5f-8a9b-1c2d3e4f5a6c").unwrap();

    let p1 = RegistryPlaceholder::derive(&key, &env_a, &cred_1);
    let p1_again = RegistryPlaceholder::derive(&key, &env_a, &cred_1);
    let p_other_env = RegistryPlaceholder::derive(&key, &env_b, &cred_1);
    let p_other_cred = RegistryPlaceholder::derive(&key, &env_a, &cred_2);

    assert!(p1.ct_eq(p1_again.as_str().as_bytes()));
    assert!(!p1.ct_eq(p_other_env.as_str().as_bytes()));
    assert!(!p1.ct_eq(p_other_cred.as_str().as_bytes()));
    assert!(CredentialPlaceholder::looks_like(p1.as_str()));
    assert!(!p1.as_str().contains(cred_1.as_str()));
    assert!(!format!("{p1:?}").contains(&p1.as_str()[5..]));

    // Distinct from SecretPlaceholder and provider CredentialPlaceholder.
    let app_key = crate::ApplicationSecretKey::derive(&key);
    let secret_slot =
        SecretSlot::new(SecretKind::Project, cred_1.as_str(), "REGISTRY_PASS").unwrap();
    let sp = SecretPlaceholder::derive(&app_key, &env_a, &secret_slot, &[1; 16], 1, None);
    assert_ne!(p1.as_str(), sp.as_str());

    // Epoch token placeholders differ by epoch key, scope, and counter.
    let epoch_key_1 = RegistryTokenEpochKey::from_slice(&[7; PLACEHOLDER_KEY_BYTES]).unwrap();
    let epoch_key_2 = RegistryTokenEpochKey::from_slice(&[8; PLACEHOLDER_KEY_BYTES]).unwrap();
    let t1 = RegistryTokenPlaceholder::derive(
        &epoch_key_1,
        &env_a,
        &cred_1,
        "repository:org/app:pull",
        1,
    );
    let t2 = RegistryTokenPlaceholder::derive(
        &epoch_key_1,
        &env_a,
        &cred_1,
        "repository:org/app:pull",
        2,
    );
    let t_other_scope = RegistryTokenPlaceholder::derive(
        &epoch_key_1,
        &env_a,
        &cred_1,
        "repository:org/app:pull,push",
        1,
    );
    let t_other_epoch = RegistryTokenPlaceholder::derive(
        &epoch_key_2,
        &env_a,
        &cred_1,
        "repository:org/app:pull",
        1,
    );
    assert!(CredentialPlaceholder::looks_like(t1.as_str()));
    assert!(!t1.ct_eq(p1.as_str().as_bytes()));
    assert!(!t1.ct_eq(t2.as_str().as_bytes()));
    assert!(!t1.ct_eq(t_other_scope.as_str().as_bytes()));
    assert!(!t1.ct_eq(t_other_epoch.as_str().as_bytes()));
    assert!(!format!("{t1:?}").contains(&t1.as_str()[5..]));
    assert!(!format!("{epoch_key_1:?}").contains('7'));
}

#[test]
fn extract_audit_repository_sanitizes_scope_and_ignores_unsafe_values() {
    assert_eq!(
        extract_audit_repository(Some(
            "service=ghcr.io&scope=repository%3Amyorg%2Fmy-app%3Apull"
        ))
        .as_deref(),
        Some("myorg/my-app")
    );
    assert_eq!(
        extract_audit_repository(Some("scope=repository:library/ubuntu:pull,push")).as_deref(),
        Some("library/ubuntu")
    );
    for ignored in [
        None,
        Some(""),
        Some("service=ghcr.io"),
        Some("scope=registry:catalog:*"),
        Some("scope=repository:../etc/passwd:pull"),
        Some("scope=repository:org/app%0aevil:pull"),
        Some("scope=repository:/leading/slash:pull"),
        Some("token=secret-value"),
    ] {
        assert_eq!(extract_audit_repository(ignored), None, "{ignored:?}");
    }
}
