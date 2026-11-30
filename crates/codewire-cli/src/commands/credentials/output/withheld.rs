//! The attention block a create, start or update prints for each credential in
//! the environment's profile that its agents can't use, for a local VM and a
//! hosted Sandbox alike (#5545, #5594).

use super::CredentialView;
use crate::commands::platform_commands::shell_word;
use crate::commands::progress::terminal_text;
use crate::output::{Capabilities, Role, Status, Style};

/// `! Claude (sign-in) 'walk' in profile work is revoked\n  cw credentials ...`,
/// or nothing for a credential its agents can use. A sign-in is reconnected
/// under its own name, and anything else is replaced in the profile.
pub(in crate::commands) fn withheld_line(
    credential: &CredentialView,
    profile: &str,
    slot: &str,
    now_unix: u64,
) -> Option<String> {
    let state = match credential.status_at(now_unix) {
        "revoked" => "is revoked",
        "expired" => "has expired",
        "refresh_failed" => "needs reconnecting",
        _ => return None,
    };
    let placement = match credential.placement {
        "cloud" => "--cloud",
        _ => "--local",
    };
    let name = terminal_text(&shell_word(&credential.name));
    let profile = terminal_text(&shell_word(profile));
    let connect =
        |provider: &str| format!("cw credentials {placement} connect {provider} --name {name}");
    let fix = match (credential.provider.as_str(), credential.authentication_kind) {
        ("anthropic", "claude_sign_in") => connect("claude"),
        ("openai", "oauth") => connect("codex"),
        ("google", "oauth") => connect("antigravity"),
        ("github", _) => connect("github"),
        _ => format!("cw credentials {placement} --profile {profile} set {slot} NAME"),
    };
    let kind = credential.kind_label();
    let display = terminal_text(&credential.name);
    Some(format!(
        "! {kind} '{display}' in profile {profile} {state}\n  {fix}"
    ))
}

/// Prints each withheld credential attention block on stderr, styled with
/// `caps.stderr_style()` (never emitting ANSI escape sequences in machine/JSON
/// mode).
pub(in crate::commands) fn print_withheld_lines(lines: &[String], caps: &Capabilities) {
    if lines.is_empty() {
        return;
    }
    let style = caps.stderr_style();
    if !caps.is_machine() {
        eprintln!();
    }
    for line in lines {
        eprint!("{}", style_withheld_line(line, style));
    }
}

fn style_withheld_line(line: &str, style: Style) -> String {
    let Some(rest) = line.strip_prefix("! ") else {
        return format!("{line}\n");
    };
    let (headline, detail) = rest.split_once("\n  ").unwrap_or((rest, ""));
    let mut out = format!("{} {headline}\n", style.status(Status::Attention));
    if !detail.is_empty() {
        out.push_str(&format!("  {}\n", style.paint(Role::Dim, detail)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MapEnv;
    use crate::output::{Charset, OutputMode, TerminalFacts};

    const ALL_TTY: TerminalFacts = TerminalFacts {
        stdin_tty: true,
        stdout_tty: true,
        stderr_tty: true,
        columns: Some(120),
        rows: Some(40),
    };

    const SAMPLE: &str = "! Claude (sign-in) 'walk' in profile work is revoked\n  cw credentials --local connect claude --name walk";

    #[test]
    fn style_withheld_line_renders_colour_plain_machine_and_ascii_modes() {
        let colour = style_withheld_line(SAMPLE, Style::new(true, Charset::Unicode));
        assert_eq!(
            colour,
            "\x1b[33m!\x1b[0m Claude (sign-in) 'walk' in profile work is revoked\n  \x1b[2mcw credentials --local connect claude --name walk\x1b[0m\n"
        );

        let expected_plain = "! Claude (sign-in) 'walk' in profile work is revoked\n  cw credentials --local connect claude --name walk\n";

        let no_color = Capabilities::detect(
            OutputMode::Text,
            &ALL_TTY,
            &MapEnv::new([("NO_COLOR", "1")]),
        )
        .stderr_style();
        assert_eq!(style_withheld_line(SAMPLE, no_color), expected_plain);

        let json_on_tty =
            Capabilities::detect(OutputMode::Machine, &ALL_TTY, &MapEnv::default()).stderr_style();
        let json_rendered = style_withheld_line(SAMPLE, json_on_tty);
        assert_eq!(json_rendered, expected_plain);
        assert!(!json_rendered.contains('\x1b'));

        let dumb =
            Capabilities::detect(OutputMode::Text, &ALL_TTY, &MapEnv::new([("TERM", "dumb")]))
                .stderr_style();
        assert_eq!(dumb.charset(), Charset::Ascii);
        let dumb_rendered = style_withheld_line(SAMPLE, dumb);
        assert_eq!(dumb_rendered, expected_plain);
        assert!(!dumb_rendered.contains('\x1b'));
    }

    #[test]
    fn style_withheld_line_handles_unprefixed_and_single_line_inputs() {
        let colour = Style::new(true, Charset::Unicode);
        assert_eq!(
            style_withheld_line("plain notice", colour),
            "plain notice\n"
        );
        assert_eq!(
            style_withheld_line("! headline only", colour),
            "\x1b[33m!\x1b[0m headline only\n"
        );
    }
}
