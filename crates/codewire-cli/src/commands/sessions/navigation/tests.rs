use super::*;

/// What one fresh default decoder (`Ctrl-]`) makes of `input`.
fn decode(input: &[u8]) -> (Option<AttachExit>, Vec<u8>) {
    AttachNavigationDecoder::default().feed(input)
}

#[test]
fn ctrl_right_bracket_starts_the_prefix_in_both_forms() {
    let cases: [(&[u8], Option<AttachExit>, &[u8]); 13] = [
        // Without the kitty keyboard protocol (0x1d = Ctrl-]).
        (b"\x1dd", Some(AttachExit::Detached), b""),
        (b"\x1dh", Some(AttachExit::PreviousSession), b""),
        (b"\x1ds", Some(AttachExit::ToggleSidebar), b""),
        (b"\x1da", Some(AttachExit::AttentionJump), b""),
        (b"\x1dc", Some(AttachExit::NewSession), b""),
        (b"\x1dn", Some(AttachExit::NewEnvironment), b""),
        (b"\x1d]", None, b"\x1d"),
        (b"\x1dx", None, b"\x1dx"),
        // With kitty keyboard protocol (`]` = 93): press, press+release, Caps Lock, repeat.
        (b"\x1b[93;5ud", Some(AttachExit::Detached), b""),
        (
            b"\x1b[93;5:1u\x1b[93;5:3ud",
            Some(AttachExit::Detached),
            b"",
        ),
        (b"\x1b[93;69ul", Some(AttachExit::NextSession), b""),
        (b"\x1b[93;5:2uj", Some(AttachExit::NextEnvironment), b""),
        // Ctrl+Shift+] is another key.
        (b"\x1b[93;6u", None, b"\x1b[93;6u"),
    ];
    for (input, action, forwarded) in cases {
        assert_eq!(
            decode(input),
            (action, forwarded.to_vec()),
            "{:?}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn ctrl_b_passes_through_under_default_prefix_for_tmux() {
    assert_eq!(decode(b"\x02d"), (None, b"\x02d".to_vec()));
    assert_eq!(decode(b"\x1b[98;5ud"), (None, b"\x1b[98;5ud".to_vec()));
}

#[test]
fn configured_prefixes_ctrl_b_ctrl_g_and_none() {
    let mut ctrl_b = AttachNavigationDecoder::with_prefix(false, NavPrefix::CtrlB);
    assert_eq!(ctrl_b.feed(b"\x02d"), (Some(AttachExit::Detached), vec![]));
    assert_eq!(ctrl_b.feed(b"\x02b"), (None, b"\x02".to_vec()));
    assert_eq!(
        ctrl_b.feed(b"\x1b[98;5uw"),
        (Some(AttachExit::OpenWorkspaces), vec![])
    );
    assert_eq!(ctrl_b.feed(b"\x1dd"), (None, b"\x1dd".to_vec()));

    let mut ctrl_g = AttachNavigationDecoder::with_prefix(false, NavPrefix::CtrlG);
    assert_eq!(
        ctrl_g.feed(b"\x07a"),
        (Some(AttachExit::AttentionJump), vec![])
    );
    assert_eq!(ctrl_g.feed(b"\x07g"), (None, b"\x07".to_vec()));
    assert_eq!(
        ctrl_g.feed(b"\x1b[103;5:1u\x1b[103;5:3uc"),
        (Some(AttachExit::NewSession), vec![])
    );

    let mut none = AttachNavigationDecoder::with_prefix(false, NavPrefix::None);
    for input in [b"\x1dd".as_slice(), b"\x02d", b"\x07d", b"\x1b[93;5ud"] {
        assert_eq!(none.feed(input), (None, input.to_vec()));
    }
}

#[test]
fn an_unused_kitty_prefix_reaches_the_session_as_it_came() {
    // `]` sends one Ctrl-], in the form the terminal used.
    assert_eq!(decode(b"\x1b[93;5u]"), (None, b"\x1b[93;5u".to_vec()));
    // Another key after it: both, unchanged, a kitty key included.
    assert_eq!(
        decode(b"\x1b[93;5u\x1b[100;5u"),
        (None, b"\x1b[93;5u\x1b[100;5u".to_vec())
    );
    assert_eq!(decode(b"\x1b[93;5uq"), (None, b"\x1b[93;5uq".to_vec()));
    // Left pending when the input ends.
    let mut decoder = AttachNavigationDecoder::default();
    assert_eq!(decoder.feed(b"\x1b[93;5:1u"), (None, Vec::new()));
    assert_eq!(decoder.finish(), b"\x1b[93;5:1u".to_vec());
    assert_eq!(decoder.finish(), Vec::<u8>::new());
}

#[test]
fn a_prefix_release_alone_is_dropped() {
    assert_eq!(decode(b"\x1b[93;5:3u"), (None, Vec::new()));
    assert_eq!(decode(b"a\x1b[93;5:3ub"), (None, b"ab".to_vec()));
}

#[test]
fn the_prefix_and_its_key_may_come_in_separate_reads() {
    let mut decoder = AttachNavigationDecoder::default();
    assert_eq!(decoder.feed(b"\x1b[93;5:1u"), (None, Vec::new()));
    assert_eq!(decoder.feed(b"\x1b[93;5:3u"), (None, Vec::new()));
    assert_eq!(decoder.feed(b"d"), (Some(AttachExit::Detached), Vec::new()));
}

#[test]
fn other_sequences_pass_through_byte_for_byte() {
    let cases: [&[u8]; 7] = [
        // An SGR mouse report.
        b"\x1b[<0;93;5M",
        // Bracketed paste around text that looks like a key.
        b"\x1b[200~93;5u\x1b[201~",
        // Cursor keys, another kitty key, and a lone Escape.
        b"\x1b[A\x1b[1;5C",
        b"\x1b[100;5u",
        b"\x1b",
        // `CSI u` with no parameters isn't a key.
        b"\x1b[u",
        // An unfinished sequence.
        b"\x1b[93;5",
    ];
    for input in cases {
        assert_eq!(
            decode(input),
            (None, input.to_vec()),
            "{:?}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn a_plain_shell_forwards_every_key() {
    let mut decoder = AttachNavigationDecoder::new(true);
    for input in [b"\x1dd".as_slice(), b"\x1b[93;5ud", b"\x1b[93;5:3u"] {
        assert_eq!(decoder.feed(input), (None, input.to_vec()));
    }
    assert_eq!(decoder.finish(), Vec::<u8>::new());
}
