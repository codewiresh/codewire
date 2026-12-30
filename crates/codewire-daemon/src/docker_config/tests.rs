use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use codewire_access::{
    CredentialId, DOCKER_HUB_CONFIG_KEY, DOCKER_HUB_REGISTRY_HOST, EnvironmentId,
    GHCR_REGISTRY_HOST, PLACEHOLDER_KEY_BYTES, PlaceholderKey, RegistryPlaceholder,
};
use serde_json::Value;

use super::*;

fn placeholder(suffix: &str) -> RegistryPlaceholder {
    let key = PlaceholderKey::from_slice(&[5; PLACEHOLDER_KEY_BYTES]).unwrap();
    let env = EnvironmentId::parse("a94ef1b4-bbbc-45dd-aa7f-143b8d1f8417").unwrap();
    let id = CredentialId::parse(format!("0f8a4c1e-3b2d-4e5f-8a9b-1c2d3e4f{suffix}")).unwrap();
    RegistryPlaceholder::derive(&key, &env, &id)
}

#[test]
fn sync_merges_managed_cred_helpers_without_clobbering_user_config() {
    let dir = tempfile::tempdir().unwrap();
    let docker_dir = dir.path().join(".docker");
    fs::create_dir_all(&docker_dir).unwrap();
    fs::write(
        docker_dir.join("config.json"),
        r#"{
  "auths": { "https://user-own.example": {} },
  "credHelpers": { "user-own.example": "desktop" },
  "HttpHeaders": { "User-Agent": "custom" }
}"#,
    )
    .unwrap();

    let cfg = DockerRegistryConfig::new(&docker_dir);
    let outcome = cfg
        .sync(&[
            DOCKER_HUB_CONFIG_KEY.to_owned(),
            GHCR_REGISTRY_HOST.to_owned(),
        ])
        .unwrap();
    assert_eq!(outcome, DockerConfigSync::Updated);

    let parsed: Value =
        serde_json::from_slice(&fs::read(docker_dir.join("config.json")).unwrap()).unwrap();
    // User fields preserved intact.
    assert_eq!(parsed["HttpHeaders"]["User-Agent"], "custom");
    assert!(parsed["auths"]["https://user-own.example"].is_object());
    assert_eq!(parsed["credHelpers"]["user-own.example"], "desktop");
    // Codewire managed entries added.
    assert_eq!(parsed["credHelpers"][DOCKER_HUB_CONFIG_KEY], "codewire");
    assert_eq!(parsed["credHelpers"][GHCR_REGISTRY_HOST], "codewire");
    // Pure Docker config: no non-standard top-level Codewire metadata fields.
    assert_eq!(parsed.as_object().unwrap().len(), 3);

    // Permissions are 0700 dir and 0600 file.
    let mode = fs::metadata(docker_dir.join("config.json"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);

    // Second sync with identical keys is a no-op.
    assert_eq!(
        cfg.sync(&[
            DOCKER_HUB_CONFIG_KEY.to_owned(),
            GHCR_REGISTRY_HOST.to_owned(),
        ])
        .unwrap(),
        DockerConfigSync::Unchanged
    );

    // Unselecting GHCR removes only GHCR, keeping Docker Hub and user config.
    assert_eq!(
        cfg.sync(&[DOCKER_HUB_CONFIG_KEY.to_owned()]).unwrap(),
        DockerConfigSync::Updated
    );
    let after_remove: Value =
        serde_json::from_slice(&fs::read(docker_dir.join("config.json")).unwrap()).unwrap();
    assert_eq!(
        after_remove["credHelpers"][DOCKER_HUB_CONFIG_KEY],
        "codewire"
    );
    assert!(
        after_remove["credHelpers"]
            .get(GHCR_REGISTRY_HOST)
            .is_none()
    );
    assert_eq!(after_remove["credHelpers"]["user-own.example"], "desktop");

    // Unselecting all removes remaining Codewire entry while preserving user helper.
    assert_eq!(cfg.sync(&[]).unwrap(), DockerConfigSync::Cleaned);
    let after_clear: Value =
        serde_json::from_slice(&fs::read(docker_dir.join("config.json")).unwrap()).unwrap();
    assert!(
        after_clear["credHelpers"]
            .get(DOCKER_HUB_CONFIG_KEY)
            .is_none()
    );
    assert_eq!(after_clear["credHelpers"]["user-own.example"], "desktop");
}

#[test]
fn sync_refuses_symlinked_config_file_or_directory() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("outside.json");
    fs::write(&target, b"{}").unwrap();

    // Symlinked directory refused.
    let link_dir = dir.path().join("docker-link");
    std::os::unix::fs::symlink(dir.path(), &link_dir).unwrap();
    assert!(
        DockerRegistryConfig::new(&link_dir)
            .sync(&[GHCR_REGISTRY_HOST.to_owned()])
            .is_err()
    );

    // Symlinked config.json refused without overwriting target.
    let real_dir = dir.path().join("docker-real");
    fs::create_dir_all(&real_dir).unwrap();
    std::os::unix::fs::symlink(&target, real_dir.join("config.json")).unwrap();
    assert!(
        DockerRegistryConfig::new(&real_dir)
            .sync(&[GHCR_REGISTRY_HOST.to_owned()])
            .is_err()
    );
    assert_eq!(fs::read(&target).unwrap(), b"{}");
}

#[test]
fn docker_credential_helper_answers_only_bound_registries_with_placeholders() {
    let hub_ph = placeholder("0001");
    let ghcr_ph = placeholder("0002");
    let entries = vec![
        DockerCredentialEntry {
            registry_host: DOCKER_HUB_REGISTRY_HOST.to_owned(),
            username: "octocat".to_owned(),
            placeholder: hub_ph.clone(),
        },
        DockerCredentialEntry {
            registry_host: GHCR_REGISTRY_HOST.to_owned(),
            username: "ci-bot".to_owned(),
            placeholder: ghcr_ph.clone(),
        },
    ];

    // Docker Hub lookup via index.docker.io/v1/ returns exact ServerURL + placeholder.
    let hub_out =
        handle_docker_credential_helper("get", "https://index.docker.io/v1/\n", &entries).unwrap();
    let hub_json: Value = serde_json::from_str(&hub_out).unwrap();
    assert_eq!(hub_json["ServerURL"], "https://index.docker.io/v1/");
    assert_eq!(hub_json["Username"], "octocat");
    assert_eq!(hub_json["Secret"], hub_ph.as_str());

    // GHCR lookup returns GHCR placeholder.
    let ghcr_out = handle_docker_credential_helper("get", "ghcr.io", &entries).unwrap();
    let ghcr_json: Value = serde_json::from_str(&ghcr_out).unwrap();
    assert_eq!(ghcr_json["ServerURL"], "ghcr.io");
    assert_eq!(ghcr_json["Username"], "ci-bot");
    assert_eq!(ghcr_json["Secret"], ghcr_ph.as_str());

    // Unbound host returns NotFound.
    assert_eq!(
        handle_docker_credential_helper("get", "quay.io", &entries),
        Err(DockerHelperError::NotFound)
    );
    // Unsafe URLs return NotFound.
    assert_eq!(
        handle_docker_credential_helper("get", "http://ghcr.io", &entries),
        Err(DockerHelperError::NotFound)
    );
    // Read-only: store, erase, list are refused.
    for action in ["store", "erase", "list"] {
        assert_eq!(
            handle_docker_credential_helper(action, "", &entries),
            Err(DockerHelperError::UnsupportedAction(action.to_owned()))
        );
    }
    assert_eq!(
        handle_docker_credential_helper("bogus", "", &entries),
        Err(DockerHelperError::InvalidAction("bogus".to_owned()))
    );
}

#[test]
fn sync_with_entries_round_trips_and_cleans_up_entries_file() {
    let dir = tempfile::tempdir().unwrap();
    let docker_dir = dir.path().join(".docker");
    let cfg = DockerRegistryConfig::new(&docker_dir);
    let ph = placeholder("00aa");
    let entries = vec![DockerCredentialEntry {
        registry_host: GHCR_REGISTRY_HOST.to_owned(),
        username: "octocat".to_owned(),
        placeholder: ph.clone(),
    }];

    assert_eq!(
        cfg.sync_with_entries(&entries).unwrap(),
        DockerConfigSync::Updated
    );
    let read_back = cfg.read_entries().unwrap();
    assert_eq!(read_back.len(), 1);
    assert_eq!(read_back[0].registry_host, GHCR_REGISTRY_HOST);
    assert_eq!(read_back[0].username, "octocat");
    assert_eq!(read_back[0].placeholder.as_str(), ph.as_str());

    let entries_path = docker_dir.join(".codewire-registry-entries.json");
    let mode = fs::metadata(&entries_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // Clearing entries removes the private entries file and credHelpers entry.
    assert_eq!(
        cfg.sync_with_entries(&[]).unwrap(),
        DockerConfigSync::Cleaned
    );
    assert!(!entries_path.exists());
    assert!(cfg.read_entries().unwrap().is_empty());
}

#[test]
fn refuses_symlinked_home_or_docker_dir_without_altering_target_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let canary_dir = dir.path().join("canary-target");
    fs::create_dir(&canary_dir).unwrap();
    fs::set_permissions(&canary_dir, fs::Permissions::from_mode(0o755)).unwrap();

    // Symlinked ~/.docker must fail closed and leave target permissions 0o755.
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let docker_link = home.join(".docker");
    std::os::unix::fs::symlink(&canary_dir, &docker_link).unwrap();
    let cfg = DockerRegistryConfig::new(&docker_link);
    assert!(cfg.sync(&[GHCR_REGISTRY_HOST.to_owned()]).is_err());
    assert!(cfg.sync(&[]).is_err());
    assert!(cfg.read_entries().is_err());
    assert_eq!(
        fs::metadata(&canary_dir).unwrap().permissions().mode() & 0o777,
        0o755
    );

    // Symlinked $HOME must also fail closed without altering target permissions.
    let home_link = dir.path().join("home-link");
    std::os::unix::fs::symlink(&canary_dir, &home_link).unwrap();
    let cfg_via_link = DockerRegistryConfig::new(home_link.join(".docker"));
    assert!(cfg_via_link.sync(&[GHCR_REGISTRY_HOST.to_owned()]).is_err());
    assert_eq!(
        fs::metadata(&canary_dir).unwrap().permissions().mode() & 0o777,
        0o755
    );
}

#[test]
fn for_owner_validates_directory_and_rejects_foreign_owner() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir(&home).unwrap();
    let uid = unsafe { libc::geteuid() };
    let gid = unsafe { libc::getegid() };

    let cfg = DockerRegistryConfig::new(home.join(".docker"))
        .for_owner(crate::private_files::FileOwner { uid, gid });
    assert_eq!(
        cfg.sync(&[GHCR_REGISTRY_HOST.to_owned()]).unwrap(),
        DockerConfigSync::Updated
    );
    assert_eq!(
        fs::metadata(home.join(".docker"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    // A mismatched owner must be refused even when the directory exists.
    let foreign = DockerRegistryConfig::new(home.join(".docker")).for_owner(
        crate::private_files::FileOwner {
            uid: uid.saturating_add(1),
            gid,
        },
    );
    assert!(foreign.sync(&[GHCR_REGISTRY_HOST.to_owned()]).is_err());
    assert!(foreign.read_entries().is_err());
}
