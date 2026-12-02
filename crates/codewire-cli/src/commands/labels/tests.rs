use clap::error::ErrorKind;

use super::*;
use crate::output::Charset;

const PLAIN: Style = Style::new(false, Charset::Unicode);

fn pairs<const N: usize>(pairs: [(&str, &str); N]) -> Vec<(String, String)> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn label_args(args: &[&str]) -> Result<LabelArgs, clap::Error> {
    let cli = crate::Cli::try_parse_from(["cw", "label"].iter().chain(args))?;
    match cli.command {
        crate::Command::Label(args) => Ok(args),
        other => panic!("parsed {other:?}"),
    }
}

#[test]
fn cw_label_takes_the_keys_to_set_and_to_remove() {
    let args = label_args(&["app", "team=search", "job=", "--remove", "owner"]).unwrap();
    assert_eq!(args.environment, "app");
    assert_eq!(args.set, pairs([("team", "search"), ("job", "")]));
    assert_eq!(args.remove, ["owner"]);
    // A value may itself hold `=`.
    let args = label_args(&["app", "url=a=b"]).unwrap();
    assert_eq!(args.set, pairs([("url", "a=b")]));
    let args = label_args(&["app", "--remove", "team", "--remove", "job"]).unwrap();
    assert!(args.set.is_empty());
    assert_eq!(args.remove, ["team", "job"]);
}

#[test]
fn a_malformed_label_is_refused_before_any_request() {
    for bad in ["team", "=search", ""] {
        let error = label_args(&["app", bad]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ValueValidation, "{bad:?}");
        assert!(
            error
                .to_string()
                .contains("expected KEY=VALUE, such as team=search"),
            "{error}"
        );
    }
    for command in [
        ["create", "--label", "team"].as_slice(),
        ["ls", "--label", "=x"].as_slice(),
    ] {
        let error = crate::Cli::try_parse_from(["cw"].iter().chain(command)).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ValueValidation, "{command:?}");
    }
    let nothing = label_args(&["app"]).unwrap_err();
    assert_eq!(nothing.kind(), ErrorKind::MissingRequiredArgument);
    let error = labels_from_args(&pairs([("team", "a"), ("job", "x"), ("team", "b")])).unwrap_err();
    assert_eq!(
        error.to_string(),
        "label team is given twice; name each key once"
    );
}

#[test]
fn create_and_ls_take_repeated_labels() {
    let cli =
        crate::Cli::try_parse_from(["cw", "create", "--label", "team=search", "--label", "job=x"])
            .unwrap();
    let crate::Command::Create(args) = cli.command else {
        panic!("expected create");
    };
    assert_eq!(
        labels_from_args(&args.labels).unwrap(),
        Labels::from([
            ("job".to_owned(), "x".to_owned()),
            ("team".to_owned(), "search".to_owned())
        ])
    );
    let cli = crate::Cli::try_parse_from(["cw", "ls", "--label", "team=search"]).unwrap();
    let crate::Command::Ls(args) = cli.command else {
        panic!("expected ls");
    };
    assert_eq!(args.labels, pairs([("team", "search")]));
}

#[test]
fn the_result_names_the_environment_and_its_labels() {
    let labels = Labels::from([
        ("team".to_owned(), "billing".to_owned()),
        ("owner".to_owned(), "ci".to_owned()),
    ]);
    assert_eq!(
        labels_result("lab-b", &labels, OutputFormat::Text).unwrap(),
        "Labels of lab-b: owner=ci, team=billing\n"
    );
    assert_eq!(
        labels_result("lab-b", &Labels::new(), OutputFormat::Text).unwrap(),
        "Labels of lab-b: none\n"
    );
    let json: serde_json::Value =
        serde_json::from_str(&labels_result("lab-b", &labels, OutputFormat::Json).unwrap())
            .unwrap();
    assert_eq!(
        json,
        serde_json::json!({"environment": "lab-b", "labels": {"owner": "ci", "team": "billing"}})
    );
}

#[test]
fn labels_read_in_key_order_with_control_characters_made_visible() {
    let mut local = std::collections::HashMap::new();
    local.insert("b".to_owned(), "2".to_owned());
    local.insert("a1".to_owned(), "x".to_owned());
    local.insert("a".to_owned(), "1".to_owned());
    assert_eq!(labels_text(&local), "a=1, a1=x, b=2");
    let escaped = labels_text(&Labels::from([("k".to_owned(), "\u{1b}[31m".to_owned())]));
    assert!(!escaped.contains('\u{1b}'), "{escaped:?}");
}

#[test]
fn a_filter_that_matches_nothing_says_so_and_how_to_label() {
    let one = Labels::from([("team".to_owned(), "nobody".to_owned())]);
    assert_eq!(
        no_match_text(&one, PLAIN),
        "No environments have the label team=nobody.\n\n→ cw label ENV team=nobody\n"
    );
    let two = Labels::from([
        ("team".to_owned(), "search".to_owned()),
        ("job".to_owned(), "nightly".to_owned()),
    ]);
    let text = no_match_text(&two, PLAIN);
    assert_eq!(
        text,
        "No environments have the labels job=nightly team=search.\n\n→ cw label ENV job=nightly team=search\n"
    );
    assert!(!text.contains('\u{1b}'));
}
