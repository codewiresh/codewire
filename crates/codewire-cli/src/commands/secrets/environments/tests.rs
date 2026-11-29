use std::collections::{BTreeMap, BTreeSet};

use super::format::{format_project_key_matrix_table, format_selected_by};
use super::*;
use crate::output::{Charset, Style};
use crate::secret_client::{SecretMetadata, SelectedByEnvironment};

#[test]
fn env_name_validation_matches_design_grammar_and_copy() {
    assert!(parse_secret_project_environment_name("prod").is_ok());
    assert!(parse_secret_project_environment_name("us-east_1.a").is_ok());
    let err = parse_secret_project_environment_name("-bad").unwrap_err();
    assert_eq!(err, ENV_NAME_ERROR);
    assert!(parse_secret_project_environment_name("bad/name").is_err());
    assert!(parse_secret_project_environment_name(&"a".repeat(65)).is_err());
}

#[test]
fn unknown_environment_suggests_closest_match() {
    let existing = vec!["prod".to_owned(), "staging".to_owned()];
    assert_eq!(suggest_environment_name("prd", &existing), Some("prod"));
    assert_eq!(suggest_environment_name("stag", &existing), Some("staging"));
    assert_eq!(suggest_environment_name("zzzzz", &existing), None);
}

#[test]
fn selected_by_truncates_after_three_sandboxes() {
    let empty: Vec<SelectedByEnvironment> = vec![];
    assert_eq!(format_selected_by(&empty), "-");
    let many: Vec<SelectedByEnvironment> = (1..=5)
        .map(|i| SelectedByEnvironment {
            id: format!("id-{i}"),
            name: format!("web-{i}"),
        })
        .collect();
    assert_eq!(format_selected_by(&many), "web-1, web-2, web-3 +2");
}

#[test]
fn project_key_matrix_renders_unicode_and_ascii_charsets() {
    let secret = |key: &str| SecretMetadata {
        key: key.to_owned(),
        ..Default::default()
    };
    let proj = [secret("DATABASE_URL"), secret("SENTRY_DSN")];
    let prod = [secret("DATABASE_URL"), secret("FEATURE_X")];
    let stg: [SecretMetadata; 0] = [];
    let proj_map: BTreeMap<_, _> = proj.iter().map(|s| (s.key.as_str(), s)).collect();
    let prod_map: BTreeMap<_, _> = prod.iter().map(|s| (s.key.as_str(), s)).collect();
    let stg_map: BTreeMap<_, _> = stg.iter().map(|s| (s.key.as_str(), s)).collect();
    let all: BTreeSet<&str> = ["DATABASE_URL", "FEATURE_X", "SENTRY_DSN"].into();
    let envs = vec![("prod", prod_map), ("stg", stg_map)];

    let unicode = format_project_key_matrix_table(
        &all,
        &proj_map,
        &envs,
        false,
        Style::new(false, Charset::Unicode),
    );
    assert!(
        unicode.contains("KEY")
            && unicode.contains("PROJECT")
            && unicode.contains("prod")
            && unicode.contains("stg")
    );
    assert!(unicode.contains("DATABASE_URL  ✓        own   ·    plain"));
    assert!(unicode.contains("FEATURE_X     -        own   -    plain"));
    assert!(unicode.contains("SENTRY_DSN    ✓        ·     ·    plain"));

    let ascii = format_project_key_matrix_table(
        &all,
        &proj_map,
        &envs,
        false,
        Style::new(false, Charset::Ascii),
    );
    assert!(ascii.contains("DATABASE_URL  +        own   .    plain"));
    assert!(ascii.contains("FEATURE_X     -        own   -    plain"));
    assert!(ascii.contains("SENTRY_DSN    +        .     .    plain"));
}

#[test]
fn env_flag_without_project_produces_exact_refusal() {
    let err = env_without_project_error();
    assert_eq!(
        err.to_string(),
        "--env names an environment of a project; add --project=NAME"
    );
}

#[test]
fn secret_refs_with_env_formats_project_and_environment() {
    let bindings = codewire_project::SecretBindings {
        project: "platform:id:11111111-1111-4111-8111-111111111111".into(),
        environment: "platform:id:22222222-2222-4222-8222-222222222222".into(),
        organization: false,
        user: None,
    };
    let rendered = crate::commands::lifecycle_output::secret_refs_with_env(
        &bindings,
        Some("myapp"),
        Some("prod"),
    )
    .text();
    assert!(rendered.contains("myapp · prod"), "got: {rendered}");
}
