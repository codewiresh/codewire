use super::*;

fn labels<const N: usize>(pairs: [(&str, &str); N]) -> Labels {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

fn many(count: usize) -> Labels {
    (0..count)
        .map(|index| (format!("k{index}"), String::new()))
        .collect()
}

#[test]
fn at_most_64_labels() {
    assert_eq!(validate_labels(&Labels::new()), Ok(()));
    assert_eq!(validate_labels(&many(64)), Ok(()));
    assert_eq!(validate_labels(&many(65)), Err(LabelError::TooMany(65)));
}

#[test]
fn a_key_is_1_to_63_characters() {
    let longest = "k".repeat(63);
    assert_eq!(validate_labels(&labels([(longest.as_str(), "v")])), Ok(()));
    let too_long = "k".repeat(64);
    assert_eq!(
        validate_labels(&labels([(too_long.as_str(), "v")])),
        Err(LabelError::KeyLength(too_long.clone()))
    );
    assert_eq!(
        validate_labels(&labels([("", "v")])),
        Err(LabelError::KeyLength(String::new()))
    );
}

#[test]
fn a_key_starts_with_a_letter_or_digit_and_holds_only_its_characters() {
    for key in [
        "team",
        "Team",
        "9lives",
        "app.example.com/name",
        "a-b_c.d/e",
    ] {
        assert_eq!(validate_labels(&labels([(key, "v")])), Ok(()), "{key}");
    }
    // Letters are ASCII letters only.
    for key in ["-team", "_team", ".team", "/team", "\u{e9}t\u{e9}"] {
        assert_eq!(
            validate_labels(&labels([(key, "v")])),
            Err(LabelError::KeyStart(key.to_owned())),
            "{key}"
        );
    }
    for (key, bad) in [
        ("my team", ' '),
        ("team=x", '='),
        ("e\u{e9}t", '\u{e9}'),
        ("a\nb", '\n'),
    ] {
        assert_eq!(
            validate_labels(&labels([(key, "v")])),
            Err(LabelError::KeyCharacter(key.to_owned(), bad)),
            "{key:?}"
        );
    }
}

#[test]
fn a_value_is_at_most_256_characters_counted_not_bytes() {
    assert_eq!(validate_labels(&labels([("team", "")])), Ok(()));
    let longest = "v".repeat(256);
    assert_eq!(
        validate_labels(&labels([("team", longest.as_str())])),
        Ok(())
    );
    // 256 characters of two bytes each.
    let wide = "\u{e9}".repeat(256);
    assert_eq!(validate_labels(&labels([("team", wide.as_str())])), Ok(()));
    let too_long = "v".repeat(257);
    assert_eq!(
        validate_labels(&labels([("team", too_long.as_str())])),
        Err(LabelError::ValueLength("team".to_owned()))
    );
}

#[test]
fn a_value_holds_no_control_characters() {
    for value in ["a\nb", "\t", "x\u{7f}", "\u{0}", "\u{85}"] {
        assert_eq!(
            validate_labels(&labels([("team", value)])),
            Err(LabelError::ValueControl("team".to_owned())),
            "{value:?}"
        );
    }
    assert_eq!(
        validate_labels(&labels([("team", "search and rescue: ü")])),
        Ok(())
    );
}

#[test]
fn a_change_refuses_a_key_both_set_and_removed_and_a_replace_with_removals() {
    let change = LabelChange {
        set: labels([("team", "x")]),
        remove: vec!["owner".into(), "team".into()],
        replace: false,
    };
    assert_eq!(
        change.check(),
        Err(LabelError::SetAndRemoved("team".to_owned()))
    );
    let replace = LabelChange {
        set: labels([("team", "x")]),
        remove: vec!["owner".into()],
        replace: true,
    };
    assert_eq!(replace.check(), Err(LabelError::ReplaceWithRemove));
    let replace = LabelChange {
        remove: Vec::new(),
        ..replace
    };
    assert_eq!(replace.check(), Ok(()));
}

#[test]
fn a_change_sets_removes_or_replaces() {
    let current = labels([("team", "search"), ("owner", "ci")]);
    let change = LabelChange {
        set: labels([("team", "billing"), ("job", "nightly")]),
        remove: vec!["owner".into(), "absent".into()],
        replace: false,
    };
    assert_eq!(
        change.apply(current.clone()),
        labels([("team", "billing"), ("job", "nightly")])
    );
    let replace = LabelChange {
        set: labels([("job", "nightly")]),
        remove: Vec::new(),
        replace: true,
    };
    assert_eq!(replace.apply(current.clone()), labels([("job", "nightly")]));
    let clear = LabelChange {
        replace: true,
        ..Default::default()
    };
    assert_eq!(clear.apply(current), Labels::new());
}

#[test]
fn a_refusal_is_a_field_violation_naming_the_label_and_the_limit() {
    let AppError::Validation { errors } = AppError::from(LabelError::ValueLength("team".into()))
    else {
        panic!("a label refusal is a validation error");
    };
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].path, "/labels");
    assert!(
        errors[0].message.contains("\"team\""),
        "{}",
        errors[0].message
    );
    assert!(errors[0].message.contains("256"), "{}", errors[0].message);

    let AppError::Validation { errors } = AppError::from(LabelError::SetAndRemoved("team".into()))
    else {
        panic!("a label refusal is a validation error");
    };
    assert_eq!(errors[0].path, "/remove");
    assert!(
        errors[0].message.contains("\"team\""),
        "{}",
        errors[0].message
    );
}
