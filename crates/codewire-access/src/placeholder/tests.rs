use super::*;

fn slot(value: &str) -> CapabilitySlot {
    CapabilitySlot::parse(value).unwrap()
}

fn environment(value: &str) -> EnvironmentId {
    EnvironmentId::parse(value).unwrap()
}

/// A key of one repeated byte, built at run time.
fn key(byte: u8) -> PlaceholderKey {
    PlaceholderKey::from_slice(&[byte; PLACEHOLDER_KEY_BYTES]).unwrap()
}

fn derived_in(key_byte: u8, environment_id: &str, slot_name: &str) -> CredentialPlaceholder {
    CredentialPlaceholder::derive(
        &key(key_byte),
        &environment(environment_id),
        &slot(slot_name),
    )
}

fn derived(key_byte: u8, slot_name: &str) -> CredentialPlaceholder {
    derived_in(key_byte, "environment-a", slot_name)
}

/// `value` with its character at `index` replaced by `replacement`.
fn replaced(value: &str, index: usize, replacement: &str) -> String {
    format!("{}{replacement}{}", &value[..index], &value[index + 1..])
}

#[test]
fn the_wire_form_is_the_tag_and_43_base64url_characters() {
    let placeholder = derived(7, "codex");
    assert_eq!(CREDENTIAL_PLACEHOLDER_LENGTH, 48);
    assert_eq!(placeholder.as_str().len(), CREDENTIAL_PLACEHOLDER_LENGTH);
    assert!(placeholder.as_str().starts_with("cwp1_"));
    let parsed = CredentialPlaceholder::parse(placeholder.as_str()).unwrap();
    assert!(parsed.ct_eq(&placeholder));
    assert_eq!(parsed.as_str(), placeholder.as_str());
    // Built at run time: 43 zero characters encode 32 zero bytes.
    let zeros = format!("{CREDENTIAL_PLACEHOLDER_TAG}{}", "A".repeat(43));
    assert_eq!(
        CredentialPlaceholder::parse(&zeros).unwrap().as_str(),
        zeros
    );
}

#[test]
fn parse_refuses_everything_but_the_exact_form_and_looks_like_agrees() {
    let valid = derived(7, "codex").as_str().to_owned();
    let body = &valid[CREDENTIAL_PLACEHOLDER_TAG.len()..];
    let last = valid.len() - 1;
    let refused = [
        String::new(),
        CREDENTIAL_PLACEHOLDER_TAG.to_owned(),
        body.to_owned(),
        format!("cwp2_{body}"),
        format!("CWP1_{body}"),
        format!("Cwp1_{body}"),
        format!("cwp1-{body}"),
        format!("cwp1__{body}"),
        valid[..last].to_owned(),
        format!("{valid}A"),
        format!("{}=", &valid[..last]),
        format!("{valid}="),
        format!("{valid}=="),
        replaced(&valid, 10, "+"),
        replaced(&valid, 10, "/"),
        replaced(&valid, 10, "."),
        replaced(&valid, 10, "\u{e9}"),
        replaced(&valid, 10, " "),
        format!(" {valid}"),
        format!("{valid}\n"),
        format!("{}\t", &valid[..last]),
        // Canonical encodings of 32 bytes end in a character whose value is a
        // multiple of four; any other leaves stray bits.
        replaced(&valid, last, "B"),
        replaced(&valid, last, "_"),
    ];
    for value in &refused {
        assert!(
            CredentialPlaceholder::parse(value).is_err(),
            "parse accepted {value:?}"
        );
        assert!(
            !CredentialPlaceholder::looks_like(value),
            "looks_like accepted {value:?}"
        );
    }
    for value in [
        valid.clone(),
        replaced(&valid, last, "A"),
        replaced(&valid, last, "w"),
    ] {
        assert!(CredentialPlaceholder::looks_like(&value));
        assert!(CredentialPlaceholder::parse(&value).is_ok());
    }
    // Every alphabet character in every body position: the shape test and
    // the parser decide alike.
    let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for index in CREDENTIAL_PLACEHOLDER_TAG.len()..valid.len() {
        for character in alphabet.chars() {
            let value = replaced(&valid, index, &character.to_string());
            assert_eq!(
                CredentialPlaceholder::looks_like(&value),
                CredentialPlaceholder::parse(&value).is_ok(),
                "{value:?}"
            );
        }
    }
}

#[test]
fn debug_never_prints_the_value() {
    let placeholder = derived(7, "codex");
    let body = &placeholder.as_str()[CREDENTIAL_PLACEHOLDER_TAG.len()..];
    let rendered = format!("{placeholder:?}");
    assert_eq!(rendered, "CredentialPlaceholder(cwp1_[REDACTED])");
    assert!(!rendered.contains(body));
    assert!(!rendered.contains(&body[..8]));

    assert_eq!(format!("{:?}", key(0x5a)), "PlaceholderKey([REDACTED])");
}

#[test]
fn ct_eq_holds_for_equal_values_and_fails_for_any_single_character_difference() {
    let placeholder = derived(7, "codex");
    let value = placeholder.as_str();
    assert!(placeholder.ct_eq(&CredentialPlaceholder::parse(value).unwrap()));
    assert!(placeholder.ct_eq(&placeholder.clone()));
    let last = value.len() - 1;
    for index in CREDENTIAL_PLACEHOLDER_TAG.len()..value.len() {
        let current = &value[index..=index];
        let replacement = match (index == last, current) {
            (true, "A") => "E",
            (true, _) => "A",
            (false, "B") => "C",
            (false, _) => "B",
        };
        let other = CredentialPlaceholder::parse(&replaced(value, index, replacement)).unwrap();
        assert!(!placeholder.ct_eq(&other), "index {index}");
        assert!(!other.ct_eq(&placeholder), "index {index}");
    }
}

#[test]
fn derivation_is_deterministic_and_separates_every_input() {
    let base = derived_in(7, "environment-a", "codex");
    assert!(base.ct_eq(&derived_in(7, "environment-a", "codex")));
    for other in [
        derived_in(8, "environment-a", "codex"),
        derived_in(7, "environment-b", "codex"),
        derived_in(7, "environment-a", "openai"),
    ] {
        assert!(!base.ct_eq(&other));
        assert_ne!(base.as_str(), other.as_str());
        assert!(CredentialPlaceholder::looks_like(other.as_str()));
    }
}

/// One placeholder's inputs.
#[derive(Clone, Copy)]
struct Inputs {
    environment: &'static str,
    slot: &'static str,
}

impl Inputs {
    /// The documented HMAC input without the zero byte separating environment
    /// and slot.
    fn input_without_separator(self) -> Vec<u8> {
        let mut input = b"codewire.credential-placeholder/v2\0".to_vec();
        input.extend_from_slice(self.environment.as_bytes());
        input.extend_from_slice(self.slot.as_bytes());
        input
    }

    fn derived(self) -> CredentialPlaceholder {
        derived_in(7, self.environment, self.slot)
    }
}

/// Two sets of inputs whose HMAC input would be identical without the zero
/// byte between environment and slot derive different values.
#[test]
fn shifted_boundaries_between_inputs_do_not_collide() {
    let left = Inputs {
        environment: "environment-ac",
        slot: "odex",
    };
    let right = Inputs {
        environment: "environment-a",
        slot: "codex",
    };
    assert_eq!(
        left.input_without_separator(),
        right.input_without_separator(),
        "the pair must collide without the separator"
    );
    assert!(!left.derived().ct_eq(&right.derived()));
}

#[test]
fn a_key_is_exactly_32_bytes() {
    for length in [
        0,
        1,
        PLACEHOLDER_KEY_BYTES - 1,
        PLACEHOLDER_KEY_BYTES + 1,
        64,
    ] {
        assert!(
            PlaceholderKey::from_slice(&vec![7; length]).is_err(),
            "{length}"
        );
    }
    assert!(PlaceholderKey::from_slice(&[7; PLACEHOLDER_KEY_BYTES]).is_ok());
}

/// Pins the byte layout: the expected value is computed here from the
/// documented layout, independently of the implementation's own steps.
#[test]
fn derivation_matches_the_documented_layout() {
    let key_bytes = [0x2a_u8; PLACEHOLDER_KEY_BYTES];
    let mut input = Vec::new();
    input.extend_from_slice(b"codewire.credential-placeholder/v2");
    input.push(0);
    input.extend_from_slice(b"environment-a");
    input.push(0);
    input.extend_from_slice(b"codex");
    let mut mac = Hmac::<Sha256>::new_from_slice(&key_bytes).unwrap();
    mac.update(&input);
    let expected = format!(
        "cwp1_{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    );

    let placeholder = CredentialPlaceholder::derive(
        &PlaceholderKey::from_slice(&key_bytes).unwrap(),
        &environment("environment-a"),
        &slot("codex"),
    );
    assert_eq!(placeholder.as_str(), expected);
}

/// A known answer, written out: a change of dependency, encoding or layout
/// changes it. Computed independently from the documented layout.
#[test]
fn derivation_matches_a_known_answer() {
    let key_bytes: [u8; PLACEHOLDER_KEY_BYTES] = std::array::from_fn(|index| index as u8);
    assert_eq!(known_answer::KEY, key_bytes);
    let placeholder = CredentialPlaceholder::derive(
        &PlaceholderKey::from_slice(&known_answer::KEY).unwrap(),
        &environment(known_answer::ENVIRONMENT),
        &slot(known_answer::SLOT),
    );
    assert_eq!(
        placeholder.as_str(),
        "cwp1_o5Do_jZm15VkY6B6qqOqtXOKUSYBPN1fAUXgsbXq_eI"
    );
    assert_eq!(placeholder.as_str(), known_answer::PLACEHOLDER);
}

/// The Claude Code and Codex compatibility checks make their placeholders up
/// in the shape these fixtures state for `access_token` and per Anthropic
/// placement (`scripts/ci/verify/claude-login-compat.py`,
/// `scripts/ci/verify/codex-login-compat.py`), so the fixtures state the
/// exact shapes minted here (#5159).
#[test]
fn the_token_answer_fixture_states_the_shape_minted_here() {
    let bare =
        format!("{CREDENTIAL_PLACEHOLDER_TAG}<{PLACEHOLDER_ENCODED_BYTES} base64url characters>");
    let oauth = format!("{ANTHROPIC_OAUTH_PLACEHOLDER_PREFIX}{bare}");
    let api_key = format!("{ANTHROPIC_API_KEY_PLACEHOLDER_PREFIX}{bare}");

    let claude: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/claude-oauth-token/refresh-response.json"
    ))
    .unwrap();
    assert_eq!(claude["access_token"], oauth);

    let shapes: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/claude-oauth-token/placeholder-shapes.json"
    ))
    .unwrap();
    assert_eq!(shapes["login_file"], oauth);
    assert_eq!(shapes["CLAUDE_CODE_OAUTH_TOKEN"], oauth);
    assert_eq!(shapes["ANTHROPIC_AUTH_TOKEN"], oauth);
    assert_eq!(shapes["ANTHROPIC_API_KEY"], api_key);

    let codex: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/codex-oauth-token/refresh-response.json"
    ))
    .unwrap();
    assert_eq!(codex["access_token"], bare);
}

/// Anthropic placeholders keep their form's provider prefix (`sk-ant-oat01-`
/// or `sk-ant-api03-`), recognised by exact length and charset, never by
/// "starts with" (#5159). Bare `cwp1_` stays accepted during the one-release
/// changeover.
#[test]
fn anthropic_prefixed_placeholders_require_exact_shape() {
    let base = derived(7, "anthropic");
    let raw = base.as_str();
    let oauth = base.with_anthropic_prefix(AnthropicPlaceholderPrefix::OAuth);
    let api_key = base.with_anthropic_prefix(AnthropicPlaceholderPrefix::ApiKey);

    assert_eq!(oauth, format!("sk-ant-oat01-{raw}"));
    assert_eq!(api_key, format!("sk-ant-api03-{raw}"));
    assert_eq!(oauth.len(), 61);
    assert_eq!(api_key.len(), 61);

    for accepted in [&oauth, &api_key] {
        assert!(CredentialPlaceholder::looks_like_anthropic(accepted));
        assert!(CredentialPlaceholder::looks_like_anthropic_prefixed(
            accepted
        ));
        assert!(
            CredentialPlaceholder::parse_anthropic(accepted)
                .unwrap()
                .ct_eq(&base)
        );
        assert!(!CredentialPlaceholder::looks_like(accepted));
    }
    // One-release transition accepts bare `cwp1_`, while `looks_like_anthropic_prefixed` does not.
    assert!(CredentialPlaceholder::looks_like_anthropic(raw));
    assert!(!CredentialPlaceholder::looks_like_anthropic_prefixed(raw));
    assert!(
        CredentialPlaceholder::parse_anthropic(raw)
            .unwrap()
            .ct_eq(&base)
    );

    // Login-file check accepts OAuth prefix and bare transition, never API-key prefix.
    assert!(CredentialPlaceholder::looks_like_anthropic_oauth(&oauth));
    assert!(CredentialPlaceholder::looks_like_anthropic_oauth(raw));
    assert!(!CredentialPlaceholder::looks_like_anthropic_oauth(&api_key));

    let body = &raw[CREDENTIAL_PLACEHOLDER_TAG.len()..];
    let refused = [
        String::new(),
        "sk-ant-oat01-".to_owned(),
        "sk-ant-api03-".to_owned(),
        format!("sk-ant-oat01-synthetic-real-token-{}", "A".repeat(43)),
        format!("sk-ant-api03-synthetic-real-key-{}", "A".repeat(43)),
        format!("sk-ant-ort01-{raw}"),
        format!("sk-ant-api01-{raw}"),
        format!("SK-ANT-OAT01-{raw}"),
        format!("sk-ant-oat01-sk-ant-oat01-{raw}"),
        format!("sk-ant-api03-sk-ant-oat01-{raw}"),
        format!("{oauth}A"),
        format!("{api_key}A"),
        oauth[..oauth.len() - 1].to_owned(),
        api_key[..api_key.len() - 1].to_owned(),
        format!(" {oauth}"),
        format!("{oauth}\n"),
        format!("sk-ant-oat01-cwp1__{body}"),
        replaced(&oauth, oauth.len() - 1, "B"),
        replaced(&api_key, api_key.len() - 1, "_"),
        replaced(&oauth, 20, "+"),
    ];
    for value in &refused {
        assert!(
            !CredentialPlaceholder::looks_like_anthropic(value),
            "looks_like_anthropic accepted {value:?}"
        );
        assert!(
            !CredentialPlaceholder::looks_like_anthropic_prefixed(value),
            "looks_like_anthropic_prefixed accepted {value:?}"
        );
        assert!(
            !CredentialPlaceholder::looks_like_anthropic_oauth(value),
            "looks_like_anthropic_oauth accepted {value:?}"
        );
        assert!(
            CredentialPlaceholder::parse_anthropic(value).is_err(),
            "parse_anthropic accepted {value:?}"
        );
    }
}

/// An owner-local environment's key (#6191) is RFC 5869 HKDF-SHA256 Expand,
/// one block, of the owner's root with the info
/// `codewire local placeholder key v1`, a zero byte and the environment ID:
/// this vector was computed independently of the code. Each environment of
/// one root gets its own key, and another root never gives the same one.
#[test]
fn an_owner_local_key_is_the_roots_hkdf_expand_for_its_environment() {
    let expected = [
        0x12, 0x2a, 0x9d, 0xf6, 0xd8, 0xb9, 0x5d, 0x0f, 0xc8, 0x56, 0x6e, 0xc8, 0x62, 0x19, 0x07,
        0xac, 0x31, 0x5a, 0x2e, 0x65, 0xb8, 0x55, 0xb8, 0xed, 0x34, 0x59, 0x21, 0x3e, 0xd8, 0x20,
        0x24, 0x0c,
    ];
    let derived_under = |key: &PlaceholderKey, environment_id: &str| {
        CredentialPlaceholder::derive(key, &environment(environment_id), &slot("anthropic"))
    };
    let a = PlaceholderKey::owner_local(&key(7), &environment("environment-a"));
    let vector = PlaceholderKey::from_slice(&expected).unwrap();
    assert!(derived_under(&a, "environment-a").ct_eq(&derived_under(&vector, "environment-a")));
    // Deterministic for one root and environment.
    let again = PlaceholderKey::owner_local(&key(7), &environment("environment-a"));
    assert!(derived_under(&a, "environment-a").ct_eq(&derived_under(&again, "environment-a")));
    // Another environment of the same root, or the same environment of another root.
    let b = PlaceholderKey::owner_local(&key(7), &environment("environment-b"));
    let other_owner = PlaceholderKey::owner_local(&key(8), &environment("environment-a"));
    for other in [&b, &other_owner] {
        assert!(!derived_under(&a, "environment-a").ct_eq(&derived_under(other, "environment-a")));
    }
    // Never the root itself.
    assert!(!derived_under(&a, "environment-a").ct_eq(&derived_under(&key(7), "environment-a")));
    assert_eq!(format!("{a:?}"), "PlaceholderKey([REDACTED])");
}
