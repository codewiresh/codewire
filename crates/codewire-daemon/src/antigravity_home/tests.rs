use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};

use serde_json::json;
use tempfile::TempDir;
use zeroize::Zeroizing;

use super::*;

const NOW: u64 = 1_800_000_000;

fn placeholder(ch: char) -> String {
    format!("cwp1_{}A", ch.to_string().repeat(42))
}

fn delivered(ch: char, rev: u64, email: Option<&str>) -> AntigravityLoginDelivery {
    AntigravityLoginDelivery::Delivered(OpenedAntigravityLogin {
        binding: CodexLoginBinding {
            credential_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            revocation_generation: rev,
            material_generation: rev,
        },
        login: AntigravityLogin::new(
            Zeroizing::new(placeholder(ch)),
            email.map(str::to_owned),
            NOW,
        )
        .unwrap(),
    })
}

#[test]
fn writes_placeholder_token_file_only_when_intercepting_and_clears_on_denial() {
    let home = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let mut non_intercepting = AntigravityLoginWriter::new(home.path(), state.path(), 7, NOW);
    assert_eq!(
        non_intercepting
            .apply(delivered('A', 1, Some("dev@example.com")), NOW)
            .unwrap(),
        AntigravityLoginSync::NotIntercepted
    );
    let path = AntigravityHome::new(home.path()).token_path();
    assert!(!path.exists());

    let mut writer = AntigravityLoginWriter::new(home.path(), state.path(), 7, NOW).intercepting();
    assert_eq!(
        writer
            .apply(delivered('A', 1, Some("dev@example.com")), NOW)
            .unwrap(),
        AntigravityLoginSync::Written
    );
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let json: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(json["token"]["access_token"], placeholder('A'));
    assert_eq!(json["token"]["token_type"], "Bearer");
    assert_eq!(
        json["token"]["refresh_token"],
        ANTIGRAVITY_MANAGED_REFRESH_TOKEN
    );
    assert_eq!(json["token"]["expiry"], MANAGED_EXPIRY_RFC3339);
    assert_eq!(json["auth_method"], "consumer");
    assert_eq!(json["id_token_email"], "dev@example.com");
    assert!(is_codewire_token_file(&fs::read(&path).unwrap()));

    assert_eq!(
        writer
            .apply(delivered('A', 1, Some("dev@example.com")), NOW + 10)
            .unwrap(),
        AntigravityLoginSync::Current
    );
    assert_eq!(
        writer
            .apply(AntigravityLoginDelivery::Denied, NOW + 20)
            .unwrap(),
        AntigravityLoginSync::Denied
    );
    assert!(!path.exists());
}

#[test]
fn leaves_user_owned_file_untouched_and_refuses_symlinks() {
    let home = TempDir::new().unwrap();
    let state = TempDir::new().unwrap();
    let dir = home.path().join(".gemini/antigravity-cli");
    fs::create_dir_all(&dir).unwrap();
    let user_token = br#"{"token":{"access_token":"ya29.user","refresh_token":"1//user"},"auth_method":"consumer"}"#;
    let path = dir.join(ANTIGRAVITY_TOKEN_FILE_NAME);
    fs::write(&path, user_token).unwrap();

    let mut writer = AntigravityLoginWriter::new(home.path(), state.path(), 7, NOW).intercepting();
    assert_eq!(
        writer.apply(delivered('B', 1, None), NOW).unwrap(),
        AntigravityLoginSync::UserOwned
    );
    assert_eq!(fs::read(&path).unwrap(), user_token);
    assert_eq!(
        writer
            .apply(AntigravityLoginDelivery::Denied, NOW + 1)
            .unwrap(),
        AntigravityLoginSync::Denied
    );
    assert_eq!(fs::read(&path).unwrap(), user_token);

    // Symlinked .gemini directory receives nothing.
    let sym_home = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    symlink(outside.path(), sym_home.path().join(".gemini")).unwrap();
    let mut sym_writer =
        AntigravityLoginWriter::new(sym_home.path(), state.path(), 8, NOW).intercepting();
    assert_eq!(
        sym_writer.apply(delivered('C', 1, None), NOW).unwrap(),
        AntigravityLoginSync::UserOwned
    );
    assert_eq!(fs::read_dir(outside.path()).unwrap().count(), 0);
}

#[test]
fn sync_settings_creates_defaults_merges_preserving_user_keys_and_is_idempotent() {
    let root = TempDir::new().unwrap();
    let home_dir = root.path().join("home");
    let workspace = root.path().join("workspace");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(workspace.join("alpha/.git")).unwrap();
    fs::create_dir_all(workspace.join("team/beta/.git")).unwrap();
    fs::create_dir_all(workspace.join("plain-dir")).unwrap();

    let agy_home = AntigravityHome::new(&home_dir);
    assert_eq!(
        agy_home.sync_settings(&workspace).unwrap(),
        AntigravitySettingsSync::Created
    );

    let settings_path = agy_home.settings_path();
    assert_eq!(
        fs::symlink_metadata(&settings_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::symlink_metadata(home_dir.join(".gemini"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(home_dir.join(".gemini/antigravity-cli"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    let ws = workspace.to_string_lossy().into_owned();
    let hm = home_dir.to_string_lossy().into_owned();
    let alpha = workspace.join("alpha").to_string_lossy().into_owned();
    let beta = workspace.join("team/beta").to_string_lossy().into_owned();

    let parsed: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(
        parsed,
        json!({
            "colorScheme": ANTIGRAVITY_DEFAULT_COLOR_SCHEME,
            "consumerOnboardingComplete": true,
            "enterpriseOnboardingComplete": true,
            "trustedWorkspaces": [ws, hm, alpha, beta],
        })
    );

    // Calling again without changes is Current and does not rewrite the file.
    let before = fs::symlink_metadata(&settings_path).unwrap();
    assert_eq!(
        agy_home.sync_settings(&workspace).unwrap(),
        AntigravitySettingsSync::Current
    );
    let after = fs::symlink_metadata(&settings_path).unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.mtime_nsec(), after.mtime_nsec());

    // Existing user-configured keys, custom colorScheme, and extra trustedWorkspaces
    // are preserved without duplicates while onboarding flags and missing repos are added.
    fs::write(
        &settings_path,
        serde_json::to_vec(&json!({
            "colorScheme": "custom-dark",
            "customFlag": 42,
            "consumerOnboardingComplete": false,
            "trustedWorkspaces": ["/extra/path", alpha],
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&settings_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        agy_home.sync_settings(&workspace).unwrap(),
        AntigravitySettingsSync::Marked
    );
    assert_eq!(
        fs::symlink_metadata(&settings_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let merged: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(
        merged,
        json!({
            "colorScheme": "custom-dark",
            "customFlag": 42,
            "consumerOnboardingComplete": true,
            "enterpriseOnboardingComplete": true,
            "trustedWorkspaces": ["/extra/path", alpha, ws, hm, beta],
        })
    );
    assert_eq!(
        agy_home.sync_settings(&workspace).unwrap(),
        AntigravitySettingsSync::Current
    );

    // Non-string colorScheme is replaced with the default.
    fs::write(
        &settings_path,
        r#"{"colorScheme":null,"consumerOnboardingComplete":true,"enterpriseOnboardingComplete":true,"trustedWorkspaces":[]}"#,
    )
    .unwrap();
    assert_eq!(
        agy_home.sync_settings(&workspace).unwrap(),
        AntigravitySettingsSync::Marked
    );
    let fixed: Value = serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
    assert_eq!(fixed["colorScheme"], ANTIGRAVITY_DEFAULT_COLOR_SCHEME);
}

#[test]
fn sync_settings_leaves_invalid_files_symlinks_and_other_owners_untouched() {
    let root = TempDir::new().unwrap();
    let workspace = root.path().join("workspace");
    fs::create_dir_all(&workspace).unwrap();

    for invalid in [
        "not json",
        "[]",
        r#"{"trustedWorkspaces":"not-an-array"}"#,
        r#"{"trustedWorkspaces":[123]}"#,
    ] {
        let home_dir = TempDir::new().unwrap();
        let agy_home = AntigravityHome::new(home_dir.path());
        let path = agy_home.settings_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, invalid).unwrap();
        assert_eq!(
            agy_home.sync_settings(&workspace).unwrap(),
            AntigravitySettingsSync::UserOwned,
            "{invalid}"
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), invalid);
    }

    // Symlinked settings.json is never followed.
    let home_dir = TempDir::new().unwrap();
    let agy_home = AntigravityHome::new(home_dir.path());
    let path = agy_home.settings_path();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let target = root.path().join("outside-settings.json");
    fs::write(&target, "{}").unwrap();
    symlink(&target, &path).unwrap();
    assert_eq!(
        agy_home.sync_settings(&workspace).unwrap(),
        AntigravitySettingsSync::UserOwned
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "{}");

    // Another uid's home is never touched.
    // SAFETY: geteuid and getegid have no preconditions and cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    let other_home = TempDir::new().unwrap();
    let agy_other = AntigravityHome::new(other_home.path()).for_owner(FileOwner {
        uid: uid.wrapping_add(1),
        gid,
    });
    assert_eq!(
        agy_other.sync_settings(&workspace).unwrap(),
        AntigravitySettingsSync::UserOwned
    );
    assert!(!agy_other.settings_path().exists());

    // prepare logs and does not panic on a missing home.
    let missing = AntigravityHome::new(root.path().join("does-not-exist"));
    missing.prepare(&workspace);
    assert!(!missing.settings_path().exists());
}

#[test]
fn login_writer_with_workspace_root_syncs_settings_alongside_token() {
    let root = TempDir::new().unwrap();
    let home_dir = root.path().join("home");
    let workspace = root.path().join("workspace");
    let state = TempDir::new().unwrap();
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(workspace.join("repo/.git")).unwrap();

    let mut writer = AntigravityLoginWriter::new(&home_dir, state.path(), 7, NOW)
        .intercepting()
        .with_workspace_root(&workspace);
    assert_eq!(
        writer
            .apply(delivered('D', 1, Some("dev@example.com")), NOW)
            .unwrap(),
        AntigravityLoginSync::Written
    );
    let agy_home = AntigravityHome::new(&home_dir);
    assert!(agy_home.token_path().exists());
    let settings: Value =
        serde_json::from_slice(&fs::read(agy_home.settings_path()).unwrap()).unwrap();
    assert_eq!(settings["colorScheme"], ANTIGRAVITY_DEFAULT_COLOR_SCHEME);
    assert_eq!(settings["consumerOnboardingComplete"], true);
    assert_eq!(settings["enterpriseOnboardingComplete"], true);
    let trusted = settings["trustedWorkspaces"].as_array().unwrap();
    assert!(trusted.contains(&json!(workspace.to_string_lossy())));
    assert!(trusted.contains(&json!(home_dir.to_string_lossy())));
    assert!(trusted.contains(&json!(workspace.join("repo").to_string_lossy())));
}
