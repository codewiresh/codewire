//! Regression tests verifying credential and secret forms suppress password-manager
//! popups while genuine account-password forms remain enabled for password managers.

use std::fs;
use std::path::{Path, PathBuf};

const ACCOUNT_PASSWORD_TEMPLATES: &[&str] = &[
    "admin-account-delete.html",
    "admin-organization-delete.html",
    "auth-form.html",
    "settings.html",
];

const CREDENTIAL_AND_SECRET_TEMPLATES: &[&str] = &[
    "antigravity-sign-in-steps.html",
    "claude-sign-in-steps.html",
    "credential-dialog-api-keys.html",
    "credential-dialog-bound.html",
    "credential-dialog-claude-token.html",
    "credential-dialog-codex.html",
    "credential-dialog-registry.html",
    "credential-dialog-ssh.html",
    "credential-row-item.html",
    "organization-secret-bucket-content.html",
    "settings-credentials.html",
    "settings-secrets.html",
];

const IGNORE_ATTRS: &[&str] = &[
    "autocomplete=\"off\"",
    "data-1p-ignore",
    "data-lpignore=\"true\"",
    "data-bwignore=\"true\"",
    "data-form-type=\"other\"",
];

fn templates_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("templates")
}

/// Extract opening HTML tags matching `<tag_name ...>` from a template string.
fn extract_opening_tags<'a>(html: &'a str, tag_name: &str) -> Vec<&'a str> {
    let needle = format!("<{tag_name}");
    let mut tags = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find(&needle) {
        let after_name = &rest[start + needle.len()..];
        let boundary = after_name
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_whitespace() || ch == '>');
        if !boundary {
            rest = after_name;
            continue;
        }
        let from_start = &rest[start..];
        let Some(end) = from_start.find('>') else {
            break;
        };
        tags.push(&from_start[..=end]);
        rest = &from_start[end + 1..];
    }
    tags
}

#[test]
fn non_account_password_inputs_suppress_password_managers() {
    let dir = templates_dir();
    let mut entries: Vec<PathBuf> = fs::read_dir(&dir)
        .expect("read templates dir")
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("html"))
        .collect();
    entries.sort();
    assert!(!entries.is_empty(), "expected dashboard templates");

    let mut checked_masked_inputs = 0usize;

    for path in entries {
        let name = path
            .file_name()
            .and_then(|file| file.to_str())
            .expect("utf-8 template filename");
        let html = fs::read_to_string(&path).expect("read template");
        let is_account_password = ACCOUNT_PASSWORD_TEMPLATES.contains(&name);

        for input in extract_opening_tags(&html, "input") {
            if is_account_password {
                if input.contains("type=\"password\"") {
                    assert!(
                        !input.contains("data-1p-ignore"),
                        "genuine account password input in {name} must not carry data-1p-ignore: {input}"
                    );
                }
                continue;
            }

            assert!(
                !input.contains("autocomplete=\"new-password\""),
                "non-account template {name} must not use autocomplete=\"new-password\": {input}"
            );
            assert!(
                !input.contains("autocomplete=\"username\""),
                "non-account template {name} must not use autocomplete=\"username\": {input}"
            );

            if input.contains("type=\"password\"") {
                checked_masked_inputs += 1;
                for attr in IGNORE_ATTRS {
                    assert!(
                        input.contains(attr),
                        "masked credential/secret input in {name} missing {attr}: {input}"
                    );
                }
            }
        }
    }

    assert!(
        checked_masked_inputs >= 18,
        "expected at least 18 masked credential/secret inputs across templates, found {checked_masked_inputs}"
    );
}

#[test]
fn credential_and_secret_templates_suppress_forms_and_private_textareas() {
    let dir = templates_dir();

    for name in CREDENTIAL_AND_SECRET_TEMPLATES {
        let html = fs::read_to_string(dir.join(name)).expect("read credential/secret template");
        assert!(
            html.contains("data-1p-ignore"),
            "{name} should suppress password managers on its credential/secret forms"
        );
        assert!(
            !html.contains("autocomplete=\"new-password\""),
            "{name} must not use autocomplete=\"new-password\""
        );
        assert!(
            !html.contains("autocomplete=\"username\""),
            "{name} must not use autocomplete=\"username\""
        );

        for textarea in extract_opening_tags(&html, "textarea") {
            for attr in IGNORE_ATTRS {
                assert!(
                    textarea.contains(attr),
                    "credential/secret textarea in {name} missing {attr}: {textarea}"
                );
            }
        }
    }
}

#[test]
fn account_password_forms_stay_intact_for_password_managers() {
    let dir = templates_dir();

    let auth_form = fs::read_to_string(dir.join("auth-form.html")).expect("read auth-form.html");
    assert!(auth_form.contains("autocomplete=\"new-password\""));
    assert!(auth_form.contains("autocomplete=\"current-password\""));
    assert!(!auth_form.contains("data-1p-ignore"));

    let settings = fs::read_to_string(dir.join("settings.html")).expect("read settings.html");
    assert!(settings.contains("autocomplete=\"new-password\""));
    assert!(settings.contains("autocomplete=\"current-password\""));
    assert!(!settings.contains("data-1p-ignore"));

    for admin_delete in [
        "admin-account-delete.html",
        "admin-organization-delete.html",
    ] {
        let html = fs::read_to_string(dir.join(admin_delete)).expect("read admin delete template");
        assert!(
            html.contains("type=\"password\" autocomplete=\"current-password\""),
            "{admin_delete} must keep current-password autocomplete"
        );
        assert!(
            !html.contains("data-1p-ignore"),
            "{admin_delete} must not suppress password managers"
        );
    }
}
